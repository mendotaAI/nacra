"""Following verified rollouts (``nacra rollout follow``): a trainer consumes genuine rollouts as
their verdicts are ratified, instead of only from batch exports.

The event log already holds every verdict record (the same records a catalog rebuild reads,
:func:`verdict_records`). :class:`RolloutLedger` replays them in order and says when a trial starts
or stops counting:

* ``rollout``: a ratified ``GENUINE_*`` verdict, with its reward. A proposal never counts.
* ``retract``: a trial that counted no longer does: a later ``VOID`` or ``STALE`` (a task edit that
  invalidates its evidence), or any other ratified verdict that carries no reward. A
  ``GENUINE_PASS`` audited to ``GENUINE_FAIL`` (or back) is a ``retract`` then a ``rollout``.

Each change carries the ``seq`` of the event that caused it. :func:`follow_rollouts` long-polls the
log; to resume, pass the ``seq`` of the last change handled as ``after_seq``. The earlier events are
replayed silently, so the ledger knows which trials count and a later retraction of one of them is
still emitted. A consumer that stores ``seq`` with what it did with a change never handles one twice.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from nacra.core.api import EventPage
from nacra.core.events import EventKind
from nacra.core.models import Event, Trial, Verdict, VerdictRecord

__all__ = [
    "VERDICT_EVENT_KINDS",
    "RolloutChange",
    "RolloutLedger",
    "follow_rollouts",
    "verdict_records",
]

VERDICT_EVENT_KINDS: tuple[str, ...] = (
    EventKind.TRIAL_COMMITTED.value,
    EventKind.VERDICT_PROPOSED.value,
    EventKind.VERDICT_RATIFIED.value,
    EventKind.VERDICT_STALE.value,
    EventKind.TASK_VERSION_CREATED.value,
    EventKind.WORKSPACE_COMMITTED.value,
    EventKind.TRIAL_FAILED.value,
    EventKind.TRIAL_QUARANTINED.value,
    EventKind.TRIAL_REQUEUED.value,
)
"""The events that carry verdict records (commits, proposals, ratifications, STALE, the verdicts of
failed and quarantined trials, and the resets of explicit retries)."""

_ENDED = frozenset(
    {EventKind.TRIAL_FAILED.value, EventKind.TRIAL_QUARANTINED.value, EventKind.TRIAL_REQUEUED.value}
)


def verdict_records(event: Event) -> list[VerdictRecord]:
    """The verdict records ``event`` carries, in order. In a failed, quarantined or requeued event
    ``record`` is an attempt record and a verdict record travels as ``verdict`` (also in each of its
    ``retry`` entries); elsewhere it is ``record``, followed by the ``stale`` records it owes."""
    data = event.data
    if event.kind in _ENDED:
        entries = [data, *(data.get("retry") or [])]
        return [VerdictRecord.model_validate(e["verdict"]) for e in entries if e.get("verdict")]
    out = [VerdictRecord.model_validate(data["record"])] if data.get("record") else []
    out += [VerdictRecord.model_validate(s) for s in data.get("stale") or []]
    return out


Change = Literal["rollout", "retract"]


@dataclass(frozen=True)
class RolloutChange:
    """A trial starting (``rollout``) or stopping (``retract``) to count as a verified rollout.
    ``verdict``: the verdict that made it count, or the one that withdrew it; ``reward``: the
    rollout's (``None`` for a retraction). ``trial_info``: what :func:`follow_rollouts` adds to a
    rollout from the trial (arm, task, policy version, bundle)."""

    seq: int
    change: Change
    trial: str
    campaign: str | None
    verdict: Verdict
    reward: float | None = None
    contradicts_outcome: bool = False
    trial_info: dict[str, Any] = field(default_factory=dict)

    def as_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "seq": self.seq,
            "change": self.change,
            "trial": self.trial,
            "campaign": self.campaign,
            "verdict": self.verdict.value,
        }
        if self.change == "rollout":
            out["reward"] = self.reward
            out["contradicts_outcome"] = self.contradicts_outcome
        return {**out, **self.trial_info}


class RolloutLedger:
    """Which trials count as verified rollouts, from the verdict events applied in log order.
    ``campaign``: only that campaign's trials start counting (``campaign_of`` names a trial's
    campaign when its event does not)."""

    def __init__(
        self, campaign: str | None = None, *, campaign_of: Callable[[str], str | None] | None = None
    ) -> None:
        self._campaign = campaign
        self._campaign_of = campaign_of
        self.counted: dict[str, tuple[Verdict, str | None]] = {}  # trial -> (verdict, campaign)

    def apply(self, event: Event) -> list[RolloutChange]:
        changes: list[RolloutChange] = []
        for record in verdict_records(event):
            if not record.ratified:
                continue  # a proposal changes nothing
            before = self.counted.get(record.trial)
            if record.verdict.carries_reward:
                if before is not None and before[0] is record.verdict:
                    continue  # ratified again as it was: already out
                campaign = before[1] if before is not None else self._campaign_for(event, record.trial)
                if self._campaign is not None and campaign != self._campaign:
                    continue
                if before is not None:
                    changes.append(
                        RolloutChange(event.seq, "retract", record.trial, campaign, record.verdict)
                    )
                self.counted[record.trial] = (record.verdict, campaign)
                changes.append(
                    RolloutChange(
                        event.seq,
                        "rollout",
                        record.trial,
                        campaign,
                        record.verdict,
                        reward=record.reward,
                        contradicts_outcome=record.contradicts_outcome,
                    )
                )
            elif before is not None:
                del self.counted[record.trial]
                changes.append(RolloutChange(event.seq, "retract", record.trial, before[1], record.verdict))
        return changes

    def _campaign_for(self, event: Event, trial: str) -> str | None:
        if event.campaign is not None or self._campaign is None or self._campaign_of is None:
            return event.campaign
        return self._campaign_of(trial)


class _Api(Protocol):
    def events_wait(
        self, since_seq: int, kinds: list[str], timeout_s: float = 30, limit: int = 200, linger_s: float = 0
    ) -> EventPage: ...

    def trial_get(self, trial: str) -> Trial: ...


def trial_info(trial: Trial) -> dict[str, Any]:
    """What a ``rollout`` change adds from its trial: where it came from and where its bundle is."""
    spec = trial.spec
    info: dict[str, Any] = {
        "arm": spec.arm,
        "task": spec.task,
        "task_version": spec.task_version,
        "kind": spec.kind.value,
        "index": spec.index,
        "model": spec.model,
        "attempt": trial.attempt,
    }
    if trial.policy_version is not None:
        info["policy_version"] = trial.policy_version
        info["policy_seq"] = trial.policy_seq
    if trial.bundle is not None:
        info["bundle"] = {"key": trial.bundle.key, "digest": trial.bundle.digest, "size": trial.bundle.size}
        if trial.bundle.trajectory_format is not None:
            info["trajectory_format"] = trial.bundle.trajectory_format
            info["trajectory_format_version"] = trial.bundle.trajectory_format_version
    return info


def follow_rollouts(
    api: _Api,
    *,
    campaign: str | None = None,
    after_seq: int = 0,
    timeout_s: float = 30.0,
    until_idle: bool = False,
    page: int = 200,
) -> Iterator[RolloutChange]:
    """The rollout changes after ``after_seq``, as their events are appended (long-polling
    ``events_wait``). Events up to ``after_seq`` are replayed without being yielded. ``until_idle``:
    return once the log has nothing new (a batch catch-up) instead of waiting for more."""
    trials: dict[str, Trial] = {}

    def fetch(trial: str) -> Trial:
        if trial not in trials:
            trials[trial] = api.trial_get(trial)
        return trials[trial]

    ledger = RolloutLedger(campaign, campaign_of=lambda t: fetch(t).spec.campaign)
    seq = 0
    kinds = list(VERDICT_EVENT_KINDS)
    while True:
        catching_up = seq < after_seq
        got = api.events_wait(seq, kinds, timeout_s=0 if catching_up or until_idle else timeout_s, limit=page)
        if not got.events:
            if until_idle and not catching_up:
                return
            if catching_up:
                after_seq = seq  # the log ends before after_seq: everything from here on is new
            continue
        for event in got.events:
            for change in ledger.apply(event):
                if event.seq <= after_seq:
                    continue
                if change.change == "rollout":
                    trials.pop(change.trial, None)  # its latest attempt, bundle and version
                    change = RolloutChange(
                        **{**change.__dict__, "trial_info": trial_info(fetch(change.trial))}
                    )
                yield change
        seq = got.next_seq
