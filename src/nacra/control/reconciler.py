"""The reconciler: campaign spec (desired state) -> trial requests, idempotently.

The spec asks for ``k`` samples of every ``kind`` of every arm on every selected task. Each requested
trial has a key, :meth:`~nacra.core.models.TrialSpec.key` (campaign, arm, arm hash, task, dep key,
kind, sample index). Keys use the dep key, not the task version, so a task edit that does not touch the
subtrees a kind of evidence depends on keeps the existing trials. The diff against the trials that
exist is:

* **create** every requested key that no live trial has: a cancelled trial does not satisfy a key,
  and neither does a STALE one, whose evidence is re-run rather than reported as current (its dep key
  matches the head again after a revert, for example);
* **cancel** every non-terminal trial whose key is no longer requested (for example after an edit of
  ``tests/`` changed the dep key);
* **keep** the rest. Terminal trials are evidence and are never cancelled by a re-apply.

Applying the same spec twice therefore creates nothing the second time. Tasks the campaign already
stopped (``stop_when``) get no new trials.

Everything here is pure: no I/O, no clock, no ids. The control service selects the tasks, assigns trial
ids and records the result as one ``campaign.applied`` event; the projector rebuilds each trial's
:class:`~nacra.core.models.TrialSpec` from the event with :func:`build_trial_spec`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from nacra.core.models import (
    Arm,
    CampaignSpec,
    EvidenceKind,
    PlannedTrial,
    Resources,
    TaskVersion,
    Trial,
    TrialSpec,
    TrialState,
    Verdict,
)

__all__ = [
    "DesiredTrial",
    "Diff",
    "build_trial_spec",
    "desired_trials",
    "diff",
    "entry_task_resources",
    "satisfies_key",
    "task_resources_entry",
    "trial_entry",
]


def satisfies_key(trial: Trial) -> bool:
    """Whether an existing trial satisfies its key: every trial but a cancelled or a STALE one (STALE
    is terminal, so the trial stays as history and its key is planned again)."""
    return trial.state is not TrialState.CANCELLED and trial.verdict is not Verdict.STALE


def build_trial_spec(
    spec: CampaignSpec,
    arm: Arm,
    *,
    task: str,
    task_version: str,
    dep_key: str,
    kind: EvidenceKind,
    index: int,
    task_resources: Resources | None = None,
) -> TrialSpec:
    """The immutable request part of one trial of ``arm`` (shared by planning and projection).
    ``task_resources``: what the task version declares, which an arm with
    ``harness.resources.from_task`` resolves against (the spec then carries the resolved values)."""
    harness = arm.harness
    if harness.resources is not None and harness.resources.from_task:
        harness = harness.model_copy(update={"resources": harness.resources.resolve(task_resources)})
    return TrialSpec(
        campaign=spec.name,
        arm=arm.name,
        task=task,
        task_version=task_version,
        dep_key=dep_key,
        kind=EvidenceKind(kind),
        index=index,
        harness=harness,
        model=arm.model,
        accounts=list(arm.accounts),
        env=dict(arm.env),
        timeout_s=arm.timeout_s,
        max_attempts=spec.max_attempts,
        setup_timeout_s=arm.setup_timeout_s,
    )


@dataclass(frozen=True)
class DesiredTrial:
    """One trial the spec asks for."""

    spec: TrialSpec
    key: str
    labels: Mapping[str, str] = field(default_factory=dict)
    # the task version's declared resources, kept when the arm resolves against them (from_task)
    task_resources: Resources | None = None

    @property
    def planned(self) -> PlannedTrial:
        return PlannedTrial(
            arm=self.spec.arm,
            task=self.spec.task,
            task_version=self.spec.task_version,
            kind=self.spec.kind,
            index=self.spec.index,
            key=self.key,
        )


def trial_entry(trial_id: str, desired: DesiredTrial) -> dict[str, Any]:
    """Compact, secret-free description of a created trial inside a ``campaign.applied`` event."""
    s = desired.spec
    return {
        "id": trial_id,
        "key": desired.key,
        "arm": s.arm,
        "task": s.task,
        "task_version": s.task_version,
        "dep_key": s.dep_key,
        "kind": s.kind.value,
        "index": s.index,
        "labels": dict(desired.labels),
        **task_resources_entry(desired.task_resources),
    }


def task_resources_entry(resources: Resources | None) -> dict[str, Any]:
    """The ``task_resources`` of an event or plan entry: what a ``from_task`` arm resolved against,
    so the projector rebuilds the same trial spec (absent for every other trial)."""
    return {"task_resources": resources.model_dump(mode="json")} if resources is not None else {}


def entry_task_resources(entry: Mapping[str, Any]) -> Resources | None:
    """The ``task_resources`` an entry recorded (:func:`task_resources_entry`), or ``None``."""
    raw = entry.get("task_resources")
    return Resources.model_validate(raw) if raw else None


def desired_trials(
    spec: CampaignSpec, versions: Sequence[TaskVersion], *, skip_tasks: frozenset[str] = frozenset()
) -> list[DesiredTrial]:
    """Every trial the spec asks for on the head ``versions`` of the selected tasks.

    Ordered by sample index first, so a budget cut keeps early samples of every task and arm.
    """
    out: list[tuple[tuple[int, str, int, int], DesiredTrial]] = []
    for version in sorted(versions, key=lambda v: v.task):
        if version.task in skip_tasks:
            continue
        for arm_pos, arm in enumerate(spec.arms):
            for kind_pos, kind in enumerate(dict.fromkeys(arm.kinds)):
                dep_key = version.dep_key(kind)
                from_task = arm.harness.resources is not None and arm.harness.resources.from_task
                task_resources = version.resources if from_task else None
                for index in range(arm.k):
                    trial_spec = build_trial_spec(
                        spec,
                        arm,
                        task=version.task,
                        task_version=version.id,
                        dep_key=dep_key,
                        kind=kind,
                        index=index,
                        task_resources=task_resources,
                    )
                    desired = DesiredTrial(
                        spec=trial_spec,
                        key=trial_spec.key(),
                        labels=dict(version.labels),
                        task_resources=task_resources,
                    )
                    out.append(((index, version.task, arm_pos, kind_pos), desired))
    out.sort(key=lambda item: item[0])
    return [d for _, d in out]


@dataclass
class Diff:
    create: list[DesiredTrial] = field(default_factory=list)
    cancel: list[str] = field(default_factory=list)
    keep: int = 0
    warnings: list[str] = field(default_factory=list)


def diff(
    desired: Sequence[DesiredTrial],
    existing: Sequence[Trial],
    *,
    max_trials: int | None = None,
    protected_tasks: frozenset[str] = frozenset(),
) -> Diff:
    """Desired state minus actual state. ``protected_tasks`` (stopped tasks) are never cancelled.
    ``max_trials`` counts the live trials that satisfy their key (not the cancelled or STALE ones)."""
    result = Diff()
    live = {t.key: t for t in existing if satisfies_key(t)}
    stale = {t.key for t in existing if t.verdict is Verdict.STALE}
    wanted = {d.key for d in desired}
    seen: set[str] = set()
    rerun = 0
    for d in desired:
        if d.key in seen:
            continue
        seen.add(d.key)
        if d.key in live:
            result.keep += 1
        else:
            result.create.append(d)
            rerun += d.key in stale
    if rerun:
        result.warnings.append(
            f"re-running {rerun} STALE trial(s) whose dep key matches the task head again "
            "(stale evidence is re-run, not restored)"
        )
    for trial in existing:
        if trial.terminal or trial.key in wanted or trial.spec.task in protected_tasks:
            continue
        result.cancel.append(trial.id)
    if max_trials is not None:
        remaining = len(live) - len(result.cancel)
        allowed = max(0, max_trials - remaining)
        if len(result.create) > allowed:
            result.warnings.append(
                f"budget.max_trials={max_trials}: creating {allowed} of {len(result.create)} requested trials"
            )
            result.create = result.create[:allowed]
    return result
