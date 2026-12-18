"""Placement: may this trial run on this host, and which host would the scheduler pick?

The same evaluation serves ``lease_trial`` (a polling host looks for its best queued trial) and
``explain_placement`` (every host, for one trial or a hypothetical one). Built-in checks are
mechanisms only and use ``core.*`` rule ids:

* ``core.host.state``  the host is draining, or offline (not heard from for
  ``leases.host_offline_after_s``);
* ``core.slots``       the host has no free slot;
* ``core.resources``   the trial declares ``harness.resources`` and the host cannot take it: the
  ``memory_mb`` of its active trials plus this one would pass its memory (facts ``mem_bytes``) less
  ``scheduler.memory_reserve_mb``, their ``cpus`` would pass ``cpu_count`` times
  ``scheduler.cpu_overcommit``, or its live load (a fresh lease poll's ``load``) has less memory
  available than the trial's ``memory_mb`` plus the reserve. Trials without resources count only
  against slots;
* ``core.runtime``     the harness needs a container runtime the host does not report
  (``harbor``, or ``harness.options.container_runtime``);
* ``core.adapter``     the worker reports the harness kinds it has adapters for, and this is not one;
* ``core.harness.version`` the trial pins a ``harness.version`` that the host's adapter for its kind
  does not list, and that adapter declares it runs only the versions it lists (capability
  ``exact-versions`` in the host facts' ``adapter_capabilities``; ``harness_versions`` names them);
* ``core.command``     a ``command`` harness whose program the worker's ``worker.command_allow``
  certainly refuses;
* ``core.facts``       placement policies are bound but the host has not reported facts;
* ``core.policy``      a bound placement policy is not defined or no policy engine is configured;
* ``core.policy.input`` a value of this host or campaign that a placement policy reads cannot be a
  CEL value (an int outside the signed 64-bit range in host facts or campaign params, stored before
  ingress refused it): the policies are not evaluated for this pair, and every other host and
  campaign is placed as before (round 9, C01);
* ``core.policy.time`` ``explain_placement`` only: the request spent its policy time
  (``limits.policy_request_timeout_s``) on earlier hosts, so this host's policies were not evaluated;
* ``core.account.owner`` the trial uses accounts and the host was registered by another user: the
  worker resolves credentials on its own host, so only the account owner's hosts may run it;
* ``core.host.accepts`` the trial was launched by a user the host does not accept: a host runs its
  registering user's trials, plus those of the users its worker lists in ``worker.accept_from``
  (``Host.accepts``; ``"*"`` for anyone);
* ``core.backoff`` / ``core.avoid`` a host-local release (missing credential, busy account, worker
  shutdown, a program the worker does not allow, a full work dir, a revoked worker token) backed the
  trial off for a while and keeps it off that host (``leases.host_local_backoff_s`` and
  ``leases.host_avoid_s``; the avoid entry ends when that host's worker registers again or the host
  is resumed).

Everything else is the user's placement policies (CEL), all of which must be true; an evaluation error
counts as false. The core ships no placement rules of its own. A policy's placement reason gives the
system's words first and quotes the policy's fix (naming who wrote it) or the evaluation error as
untrusted text (:func:`nacra.core.models.policy_reason`).

**Placement groups.** Trials of one campaign that share the arm, the task version, the task labels and
the launcher look the same to every check above except ``core.backoff``, ``core.avoid`` and the
policies whose source names ``trial``. So a policy that does not name ``trial`` is evaluated once per
distinct context (host, campaign, arm, task, labels, launcher, free slots) and its result is kept in
a bounded memo, and a queue scan skips the rest of a group once one of its trials failed a check the
whole group shares (:meth:`Scheduler.group_key`, :meth:`Scheduler.fails_group`). A scan reads a
queued trial's group and launcher token from its row (:class:`~nacra.control.repo.QueuedRow`) and
parses the trial only when it gets that far. Refused groups are remembered per host and campaign for
as long as nothing they were refused on changes (the host's record and free slots, the campaign's
record, the bound policies: :meth:`Scheduler.refusal_stamp`), and the launcher tokens seen in each
campaign's queue are remembered too, so later scans leave refused groups and the trials of tokens a
cap holds back out in SQL: they cost no parse and no evaluation per poll. An evaluation that ran out
of time (:data:`EVAL_TIMEOUT_MARK`) is neither kept in the memo nor remembered as a refused group:
the same inputs may pass on a less busy poll, while an idle host's refusal stamp may hold for good
(a scan's evaluations stay bounded by its policy time, below).

**Policies that name ``trial``** are evaluated per trial, and their results are kept in a memo of
their own (the same size, so per-trial entries never push out the shared ones), keyed by the
policies (names and hashes) and a digest of the whole context, ``trial`` included. A trial such a
policy refuses on a host is remembered per (host, campaign, trial) with the refusal stamp and a
digest of the trial's stored row (:meth:`Scheduler.refuse_trial`): a later scan of that host reads
the row (no parse, no evaluation) and skips the trial while the stamp and the row are the same. Any
change to the trial (a requeue with a new attempt, a retry, a verdict) or to what the stamp covers
places it again. An evaluation that ran out of time (:data:`EVAL_TIMEOUT_MARK`) is neither kept nor
remembered (it may pass on a less busy poll). These remembered refusals live in one bounded LRU
(:data:`TRIAL_REFUSALS_MAX`); unlike refused groups they still take part of the scan budget, since
only their row tells whether they changed. The first evaluation of each (trial, host) pair still
runs. Placement results and the scheduling order are the same as evaluating every trial.

**Policy time.** One evaluation is bounded by the engine (``limits.policy_eval_*``), and the policies
of one :meth:`Scheduler.place` share one deadline. A request that places many trials or hosts (a
lease poll's scan, ``explain_placement``, brief's placement check) passes one :class:`PolicyTime`
(``limits.policy_request_timeout_s`` of time spent inside evaluations, summed; database reads and
waits are not charged): once it is spent, :meth:`Scheduler.place` evaluates no more
policies and marks the host ``core.policy.time`` (not eligible), so the request stops: a scan leaves
the campaign's queue for the next poll, never recording a refusal; explain reports the remaining
hosts so; brief ends its check. Results from the memo cost no time and are still used.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Collection, Hashable, Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from datetime import datetime
from typing import Any

from nacra.control.repo import (
    ACTIVE_TRIAL_STATES,
    CampaignRecord,
    GroupKey,
    QueuedRow,
    Repo,
    RequiredProblem,
)
from nacra.core.adapter_rpc import EXACT_VERSIONS
from nacra.core.clock import format_ts
from nacra.core.errors import InvalidRequest
from nacra.core.interfaces import PolicyEngine
from nacra.core.models import (
    Arm,
    Host,
    HostLoad,
    HostPlacement,
    HostState,
    PlacementExplanation,
    Policy,
    PolicyBindings,
    PolicyHook,
    PolicyResult,
    Principal,
    Trial,
    TrialState,
    policy_reason,
)
from nacra.core.text import quote_untrusted

__all__ = [
    "CORE_FIXES",
    "POLICY_INPUT_RULE",
    "POLICY_TIME_RULE",
    "PolicyTime",
    "PolicyTimeSpent",
    "Scheduler",
    "clean",
    "principal_context",
]

_VERSIONS_SHOWN = 8  # harness versions a core.harness.version reason quotes

CORE_FIXES: dict[str, str] = {
    "core.host.state": "start a worker on a host (nacra worker), or resume a draining one",
    "core.slots": "wait for a free slot, or give the host more slots",
    "core.resources": (
        "wait for memory or CPU to free up on the host, or lower the arm's harness.resources "
        "(scheduler.memory_reserve_mb and scheduler.cpu_overcommit set the host's share)"
    ),
    "core.runtime": "run a worker on a host with the container runtime the harness needs, or change the arm",
    "core.facts": "wait for the host to report its facts (the worker probes on start)",
    "core.policy": "define the bound placement policy (policy_put), have a human owner put a required "
    "one again, or configure a policy engine",
    "core.policy.input": "have the host's worker report its facts again (nacra worker reports measured "
    "facts), or apply the campaign again with params in the signed 64-bit range; until then this "
    "host does not run this campaign's trials",
    "core.policy.time": "make the bound placement policies cheaper, or ask an owner to raise "
    "limits.policy_request_timeout_s (the policy time one request may spend on all its hosts)",
    "core.account.owner": "run a worker registered by the account's owner (credentials stay on their hosts)",
    "core.host.accepts": "run a worker of your own, or ask a host's owner to list you in worker.accept_from",
    "core.adapter": "run a worker with an adapter for this kind (worker.adapters), or fix harness.kind",
    "core.harness.version": "install the pinned harness version on a host's adapter, or pin a version "
    "a host lists (host.facts.harness_versions)",
    "core.command": "ask the worker's owner to allow the program (worker.command_allow), or change it",
    "core.backoff": "wait for the backoff to end (leases.host_local_backoff_s), after fixing what the worker "
    "released the trial for",
    "core.avoid": "fix what the worker released the trial for and restart it (it registers again), "
    "resume the host, or run it on another host",
}
"""How to resolve each built-in placement check (shown by ``brief`` for trials no host can run)."""


def command_may_run(allow: Sequence[str], program: str) -> bool:
    """Whether a worker with this ``worker.command_allow`` may start ``program`` (``harness.command[0]``
    as the spec wrote it). Conservative: the worker also matches absolute entries against the
    resolved executable, which only it can resolve, so any absolute entry counts as "may"."""
    if "*" in allow or program in allow:
        return True
    return any(os.path.isabs(os.path.expanduser(entry)) for entry in allow)


def clean(value: Any) -> Any:
    """Drop ``None`` values from nested maps: CEL sees missing fields as absent, never null."""
    if isinstance(value, Mapping):
        return {str(k): clean(v) for k, v in value.items() if v is not None}
    if isinstance(value, list | tuple):
        return [clean(v) for v in value if v is not None]
    return value


def principal_context(principal: Principal) -> dict[str, Any]:
    return clean(
        {
            "user": principal.user,
            "role": principal.role.value,
            "agent_session": principal.agent_session,
            "harness": principal.harness,
            "is_agent": principal.is_agent,
        }
    )


def arm_context(arm: Arm | None, name: str | None) -> dict[str, Any] | None:
    if arm is None:
        return {"name": name} if name else None
    return clean(
        {
            "name": arm.name,
            "model": arm.model,
            "harness": arm.harness.model_dump(mode="json"),
            "labels": dict(arm.labels),
        }
    )


Position = tuple[int, int, str]
"""A queued trial's place in scheduling order: ``(priority, created_seq, id)``."""


def _later(a: Position, b: Position) -> bool:
    """Whether position ``a`` comes after ``b`` (priority high first, then age, then id)."""
    return (-a[0], a[1], a[2]) > (-b[0], b[1], b[2])


EVAL_TIMEOUT_MARK = "limits.policy_eval_timeout_s"
"""In the error of a policy evaluation that ran out of time (``nacra.policy.cel``): unlike other
errors, the same inputs may give another result on a less busy poll."""


def _ran_out_of_time(rule: str, reason: str) -> bool:
    """Whether the placement reason of ``rule`` is that of a policy evaluation that ran out of time:
    an error (:func:`~nacra.core.models.policy_reason`) that names :data:`EVAL_TIMEOUT_MARK`, not a
    false result whose quoted fix happens to name it."""
    error = reason.partition("; fix (policy text")[0]
    return error.startswith(f"{rule}: the placement policy failed") and EVAL_TIMEOUT_MARK in error


PER_TRIAL_RULES = frozenset({"core.backoff", "core.avoid"})
"""Built-in checks that depend on the trial itself, not on its placement group."""
POLICY_TIME_RULE = "core.policy.time"
"""The placement policies were not evaluated: the request's :class:`PolicyTime` was spent."""
POLICY_INPUT_RULE = "core.policy.input"
"""A placement context a policy cannot read (:meth:`Scheduler.place`): refuses that host and
campaign pair only, never the request (round 9, C01)."""

_NAMES_TRIAL = re.compile(r"\btrial\b")
_NAMES_LOAD = re.compile(r"\bload\b")
OBSERVED_TTL_S = 30.0
"""Seconds an observed memory value (``scheduler.memory_basis: observed``) is reused before the
recent peaks are read again."""
POLICY_MEMO_SIZE = 4096
"""Placement policy results kept (one entry per distinct context and policy set; LRU). The policies
that name ``trial`` have a memo of their own of this size."""
TRIAL_REFUSALS_MAX = 16384
"""(host, campaign, trial) refusals by a policy that names ``trial`` remembered at once (LRU; about
eight hosts' full scans of :data:`~nacra.control.service.QUEUE_SCAN_MAX` trials). A memory bound
only: a trial that dropped out is placed again (its policy results may still come from the memo)."""
REFUSAL_MEMO_SIZE = 1024
"""(host, campaign, refusal stamp) entries whose refused placement groups are remembered (LRU)."""
REFUSAL_STAMPS_MAX = 8
"""Refusal stamps remembered per host and campaign (its free slots vary; older stamps are dropped)."""
EXCLUDED_GROUPS_MAX = 200
"""Refused placement groups remembered per entry and left out in SQL by a queue read (a scan skips
further refused groups after reading one of their rows)."""
LAUNCH_TOKENS_MAX = 64
"""Launcher tokens remembered per campaign, whose held trials a queue read leaves out in SQL."""


class PolicyTime:
    """The time the policy evaluations of one request may take together:
    ``limits.policy_request_timeout_s``. It counts only the wall time spent inside evaluations
    (each engine call is timed with :meth:`measure` and :meth:`charge`d), summed: listing tasks,
    reading the database, waiting for the write lock or for other threads is not charged. A request
    that evaluates once per task, host or queued trial checks :attr:`spent` before each evaluation
    and stops (fail closed) once it is, so its evaluations never take much longer than that together,
    however many it would make. (Each evaluation, and each set of policies one engine call
    evaluates, is bounded by ``limits.policy_eval_timeout_s``, so the last one overshoots by at most
    that.)

    Summed wall time inside evaluations is the safe default while the owner has not ruled on the
    meaning of the limit (the alternative is the CPU time of the evaluations); it is this class
    alone that defines it. Since the reads between evaluations are not charged, a request that
    evaluates per item reads what the evaluations need in bulk before them, never one read per item
    (campaign status reads every task's counts and first trial in one grouped read each)."""

    __slots__ = ("charged", "timeout_s")

    def __init__(self, timeout_s: float) -> None:
        self.timeout_s = timeout_s
        self.charged = 0.0  # seconds spent inside evaluations so far

    @property
    def spent(self) -> bool:
        return self.charged >= self.timeout_s

    def charge(self, seconds: float) -> None:
        """Count ``seconds`` of evaluation time."""
        self.charged += max(0.0, seconds)

    @contextmanager
    def measure(self) -> Iterator[None]:
        """Charge the wall time of the block (one engine call), also when it raises."""
        start = time.perf_counter()
        try:
            yield
        finally:
            self.charge(time.perf_counter() - start)


class PolicyTimeSpent(Exception):
    """:meth:`Scheduler.place` would evaluate placement policies after the request's
    :class:`PolicyTime` was spent."""


def uses_load(policy: Policy) -> bool:
    """Whether a placement policy may read the host's live load (its source names ``load``). Only
    such policies see ``host.load``: the load changes on every poll, so putting it in every placement
    context would defeat the policy memo and the refusal cache of policies that never read it.
    Conservative, as :func:`uses_trial`: the word anywhere in the source counts."""
    return _NAMES_LOAD.search(policy.source) is not None


def uses_trial(policy: Policy) -> bool:
    """Whether a placement policy may depend on the trial itself (its source names ``trial``), so
    it is evaluated for every trial rather than once per placement group. Conservative: the word
    anywhere in the source counts."""
    return _NAMES_TRIAL.search(policy.source) is not None


class Scheduler:
    def __init__(
        self,
        repo: Repo,
        policy: PolicyEngine | None,
        required: PolicyBindings | None = None,
        *,
        load_ttl_s: float = 90.0,
        monotonic: Callable[[], float] = time.monotonic,
        memory_reserve_mb: int = 1024,
        cpu_overcommit: float = 4.0,
        memory_basis: str = "request",
        observed_margin: float = 0.25,
        observed_min_samples: int = 5,
    ) -> None:
        self._repo = repo
        self._memory_reserve_mb = memory_reserve_mb  # scheduler.memory_reserve_mb
        self._cpu_overcommit = cpu_overcommit  # scheduler.cpu_overcommit
        self._memory_basis = memory_basis  # scheduler.memory_basis: "request" or "observed"
        self._observed_margin = observed_margin
        self._observed_min_samples = observed_min_samples
        # (campaign, arm, task version) -> (monotonic time, observed MiB or None): recent peaks change
        # only when trials commit, so a value is reused for OBSERVED_TTL_S
        self._observed: dict[tuple[str | None, str, str], tuple[float, int | None]] = {}
        self._observed_lock = threading.Lock()
        # host id -> (its latest live load, monotonic time it arrived); in memory only (volatile)
        self._loads: dict[str, tuple[HostLoad, float]] = {}
        self._load_ttl_s = load_ttl_s  # leases.host_offline_after_s: an older load is unknown
        self._monotonic = monotonic
        self._loads_lock = threading.Lock()
        self._policy = policy
        self._required = required if required is not None else PolicyBindings()  # config policies.required
        # (host id, campaign) -> where that host's last scan of the campaign's queue stopped
        self._cursors: dict[tuple[str, str | None], Position] = {}
        self._cursor_lock = threading.Lock()
        # (policies, digest of the context without `trial`) -> their results (see Placement groups)
        self._memo: OrderedDict[tuple[Any, ...], list[PolicyResult]] = OrderedDict()
        # the same for the policies that name `trial`, on the context with `trial`
        self._trial_memo: OrderedDict[tuple[Any, ...], list[PolicyResult]] = OrderedDict()
        self._memo_lock = threading.Lock()
        self.policy_evaluations = 0  # placement policy sets evaluated (not answered by the memo)
        # (host id, campaign, refusal stamp) -> placement groups refused on that host (LRU), and
        # the stamps remembered per (host id, campaign), oldest first
        self._refused: OrderedDict[tuple[str, str | None, Hashable], set[GroupKey]] = OrderedDict()
        self._stamps: dict[tuple[str, str | None], list[Hashable]] = {}
        # campaign -> launcher tokens seen in its queue (insertion order, bounded)
        self._tokens: dict[str | None, dict[str, None]] = {}
        # (host id, campaign, trial id) -> (refusal stamp, digest of the trial's stored row): trials
        # a policy that names `trial` refused on that host (LRU)
        self._trial_refused: OrderedDict[tuple[str, str | None, str], tuple[Hashable, bytes]] = OrderedDict()
        self._refused_lock = threading.Lock()

    def free_slots(self, host: Host) -> int:
        return max(0, host.slots - self._repo.active_count(host=host.id))

    # ------------------------------------------------------------------------- live host load

    def note_load(self, host_id: str, load: HostLoad | None) -> None:
        """Keep ``load`` as the host's latest live load (a lease poll sent it). A poll without one (an
        older worker, or a platform that reports none) leaves the last one to expire."""
        if load is None:
            return
        with self._loads_lock:
            self._loads[host_id] = (load, self._monotonic())

    def load_of(self, host_id: str) -> HostLoad | None:
        """The host's latest live load, or ``None`` when it sent none within ``load_ttl_s``."""
        with self._loads_lock:
            entry = self._loads.get(host_id)
            if entry is None:
                return None
            load, at = entry
            if self._monotonic() - at > self._load_ttl_s:
                del self._loads[host_id]
                return None
            return load

    # ------------------------------------------------------------------------- resources

    def observed_memory_mb(self, campaign: str | None, arm: str, version: str) -> int | None:
        """With ``scheduler.memory_basis: observed``: the p95 of the peaks measured on the latest
        committed trials of this campaign, arm and task version, plus ``observed_margin``, in MiB;
        ``None`` with fewer than ``observed_min_samples`` of them (or with the request basis)."""
        if self._memory_basis != "observed":
            return None
        key = (campaign, arm, version)
        now = self._monotonic()
        with self._observed_lock:
            cached = self._observed.get(key)
            if cached is not None and now - cached[0] < OBSERVED_TTL_S:
                return cached[1]
        peaks = sorted(self._repo.observed_peaks(campaign, arm, version))
        value: int | None = None
        if len(peaks) >= self._observed_min_samples:
            p95 = peaks[max(0, math.ceil(0.95 * len(peaks)) - 1)]
            value = max(1, math.ceil(p95 * (1 + self._observed_margin) / (1 << 20)))
        with self._observed_lock:
            if len(self._observed) >= POLICY_MEMO_SIZE:
                self._observed.clear()
            self._observed[key] = (now, value)
        return value

    def memory_mb(self, campaign: str | None, arm: str, version: str, requested: int | None) -> int | None:
        """What a trial's memory counts as: the observed value when there is one, else its request."""
        if requested is None:
            return None
        observed = self.observed_memory_mb(campaign, arm, version)
        return observed if observed is not None else requested

    def reserved(self, host_id: str) -> tuple[int, float]:
        """The memory (:meth:`memory_mb`) and ``cpus`` the host's active trials count for
        (``harness.resources``)."""
        memory, cpus = 0, 0.0
        for trial in self._repo.trials(host=host_id, state=[s.value for s in ACTIVE_TRIAL_STATES]):
            res = trial.spec.harness.resources
            if res is not None:
                spec = trial.spec
                memory += self.memory_mb(spec.campaign, spec.arm, spec.task_version, res.memory_mb) or 0
                cpus += res.cpus or 0.0
        return memory, cpus

    def resource_stamp(self, host: Host, campaign: CampaignRecord | None) -> Hashable:
        """What a ``core.resources`` refusal of the campaign's trials depends on beyond the host's
        record: the host's reservations and its live available memory in 256 MiB steps. ``None`` for a
        campaign none of whose arms declares resources, so its refusal stamps do not change at all."""
        if campaign is None or not any(arm.harness.resources is not None for arm in campaign.spec.arms):
            return None
        load = self.load_of(host.id)
        available = load.mem_available_bytes if load is not None else None
        return self.reserved(host.id), (available >> 28 if available is not None else None)

    def _resources_refusal(
        self,
        host: Host,
        harness: Any,
        reserved: tuple[int, float] | None,
        *,
        campaign: str | None = None,
        arm: str | None = None,
        version: str = "",
    ) -> list[str]:
        """Why ``host`` cannot take a trial of ``harness`` (``core.resources``); empty when it can or
        the harness declares no resources."""
        needed = harness.resources if harness is not None else None
        if needed is None or host.facts is None:
            return []
        used_mb, used_cpus = reserved if reserved is not None else self.reserved(host.id)
        reasons: list[str] = []
        memory = (
            self.memory_mb(campaign, arm, version, needed.memory_mb) if arm is not None else needed.memory_mb
        )
        if memory is not None:
            basis = (
                ""
                if memory == needed.memory_mb
                else f" (observed p95 plus margin; requested {needed.memory_mb})"
            )
            capacity = host.facts.mem_bytes // (1 << 20) - self._memory_reserve_mb
            if used_mb + memory > capacity:
                reasons.append(
                    f"needs {memory} MiB of memory{basis}; the host's active trials hold {used_mb} MiB "
                    f"of the {max(capacity, 0)} MiB it gives trials (mem_bytes less "
                    f"scheduler.memory_reserve_mb {self._memory_reserve_mb})"
                )
            load = self.load_of(host.id)
            available = load.mem_available_bytes if load is not None else None
            wanted = (memory + self._memory_reserve_mb) << 20
            if available is not None and available < wanted:
                reasons.append(
                    f"needs {memory} MiB of memory{basis} plus the {self._memory_reserve_mb} MiB reserve; "
                    f"the host reported {available >> 20} MiB available on its latest poll"
                )
        if needed.cpus is not None:
            capacity_cpus = host.facts.cpu_count * self._cpu_overcommit
            if used_cpus + needed.cpus > capacity_cpus + 1e-9:
                reasons.append(
                    f"needs {needed.cpus:g} CPUs; the host's active trials hold {used_cpus:g} of the "
                    f"{capacity_cpus:g} it gives trials (cpu_count {host.facts.cpu_count} times "
                    f"scheduler.cpu_overcommit {self._cpu_overcommit:g})"
                )
        return reasons

    def policy_load(self, host: Host, policies: tuple[list[str], list[Policy]]) -> HostLoad | None:
        """The load the placement policies see: the host's fresh load when a bound policy names
        ``load`` (:func:`uses_load`), else ``None`` (left out of the context and the refusal stamp)."""
        if not any(uses_load(p) for p in policies[1]):
            return None
        return self.load_of(host.id)

    # ------------------------------------------------------------------------- queue scans

    def queue(
        self,
        host_id: str,
        campaign: str | None,
        budget: int,
        *,
        exclude_groups: Collection[GroupKey] = (),
        exclude_tokens: Collection[str] = (),
    ) -> Iterator[QueuedRow]:
        """Up to ``budget`` (at least 2) queued trials of one campaign for a polling host: the head
        of the campaign's queue (half the budget), then the rest from where this host's previous
        scan of the campaign stopped, wrapping to the head once it reached the end. Trials of the
        placement groups in ``exclude_groups`` and of the launcher tokens in ``exclude_tokens`` are
        left out in SQL (each page of a read takes the sets as they are then, so the caller may add
        to them while it iterates); they take no part of the budget and never keep a cursor.

        The head is looked at on every poll, so the order stays priority, then age; and every trial
        deeper in the queue is looked at within ``ceil(queued / (budget / 2))`` polls, so trials at
        the front that this host cannot run never hide the rest of the campaign from it."""
        key = (host_id, campaign)
        head = max(1, budget // 2)
        last: Position | None = None
        n = 0

        def read(limit: int, after: Position | None = None) -> Iterator[QueuedRow]:
            return self._repo.queued(
                campaign,
                limit,
                after=after,
                exclude_groups=exclude_groups,
                exclude_tokens=exclude_tokens,
                max_excluded=EXCLUDED_GROUPS_MAX,
            )

        for row in read(head):
            n, last = n + 1, row.position
            yield row
        if n < head or last is None:  # the whole queue fit in the head
            self._forget(key)
            return
        with self._cursor_lock:
            cursor = self._cursors.get(key)
        start = cursor if cursor is not None and _later(cursor, last) else last
        rest = max(1, budget - head)
        m = 0
        for row in read(rest, start):
            m += 1
            with self._cursor_lock:
                self._cursors[key] = row.position
            yield row
        if m < rest:  # reached the end: the next scan goes on from the head
            self._forget(key)

    def _forget(self, key: tuple[str, str | None]) -> None:
        with self._cursor_lock:
            self._cursors.pop(key, None)

    def keep_cursors(self, host_id: str, campaigns: Sequence[str | None]) -> None:
        """Drop the host's scan positions and remembered refusals of campaigns that have no queued
        trials any more, and the launcher tokens remembered for them."""
        keep = set(campaigns)
        with self._cursor_lock:
            for key in [k for k in self._cursors if k[0] == host_id and k[1] not in keep]:
                del self._cursors[key]
        with self._refused_lock:
            for key in [k for k in self._refused if k[0] == host_id and k[1] not in keep]:
                del self._refused[key]
            for pair in [k for k in self._stamps if k[0] == host_id and k[1] not in keep]:
                del self._stamps[pair]
            for name in [c for c in self._tokens if c not in keep]:
                del self._tokens[name]

    # ------------------------------------------------------------------------- memos across scans

    @staticmethod
    def refusal_stamp(
        host: Host,
        free_slots: int,
        campaign: CampaignRecord | None,
        policies: tuple[list[str], list[Policy]],
        load: HostLoad | None = None,
        resources: Hashable = None,
    ) -> Hashable:
        """Everything a refusal that a whole placement group shares can depend on besides the group
        itself: the host's record (state, labels, facts, slots, accepted users; not ``last_seen``),
        its free slots, the campaign's record, the bound placement policies (names and hashes) and,
        when one of them names ``load``, the live load they saw (:meth:`policy_load`), and, when one of
        the campaign's arms declares resources, the host's reservations and available memory
        (:meth:`resource_stamp`). A refusal remembered under one stamp holds while the stamp is the
        same."""
        text = host.model_dump_json(exclude={"last_seen"})
        names, bound = policies
        return (
            hashlib.blake2b(text.encode("utf-8"), digest_size=16).digest(),
            free_slots,
            (campaign.version, campaign.spec_hash) if campaign is not None else None,
            tuple(names),
            tuple((p.name, p.hash) for p in bound),
            load.model_dump_json() if load is not None else None,
            resources,
        )

    def refusals(self, host_id: str, campaign: str | None, stamp: Hashable) -> set[GroupKey]:
        """The placement groups of ``campaign`` an earlier scan of this host found refused under the
        same ``stamp`` (a copy)."""
        key = (host_id, campaign, stamp)
        with self._refused_lock:
            found = self._refused.get(key)
            if found is None:
                return set()
            self._refused.move_to_end(key)
            return set(found)

    def refuse(self, host_id: str, campaign: str | None, stamp: Hashable, group: GroupKey) -> None:
        """Remember that ``group`` failed a check it shares on this host under ``stamp``."""
        key = (host_id, campaign, stamp)
        with self._refused_lock:
            groups = self._refused.get(key)
            if groups is None:
                groups = self._refused[key] = set()
                stamps = self._stamps.setdefault((host_id, campaign), [])
                if stamp in stamps:  # its entry was dropped from the LRU meanwhile
                    stamps.remove(stamp)
                stamps.append(stamp)
                while len(stamps) > REFUSAL_STAMPS_MAX:
                    self._refused.pop((host_id, campaign, stamps.pop(0)), None)
            if len(groups) < EXCLUDED_GROUPS_MAX:
                groups.add(group)
            self._refused.move_to_end(key)
            while len(self._refused) > REFUSAL_MEMO_SIZE:
                self._refused.popitem(last=False)

    @staticmethod
    def row_digest(raw: str) -> bytes:
        """A digest of a trial's stored row (``trials.data``): a remembered per-trial refusal holds
        while the row is the same."""
        return hashlib.blake2b(raw.encode("utf-8"), digest_size=16).digest()

    def refused_trial(
        self, host_id: str, campaign: str | None, stamp: Hashable, trial_id: str
    ) -> bytes | None:
        """The row digest of a trial an earlier scan of this host found refused by a policy that
        names ``trial`` under the same ``stamp`` (:meth:`refuse_trial`), else ``None``. The caller
        skips the trial only when its stored row still has that digest."""
        key = (host_id, campaign, trial_id)
        with self._refused_lock:
            found = self._trial_refused.get(key)
            if found is None or found[0] != stamp:
                return None
            self._trial_refused.move_to_end(key)
            return found[1]

    def refuse_trial(
        self, host_id: str, campaign: str | None, stamp: Hashable, trial_id: str, raw: str
    ) -> None:
        """Remember that a policy that names ``trial`` refused this trial on this host under
        ``stamp``, with its stored row ``raw`` as the scan read it."""
        key = (host_id, campaign, trial_id)
        with self._refused_lock:
            self._trial_refused[key] = (stamp, self.row_digest(raw))
            self._trial_refused.move_to_end(key)
            while len(self._trial_refused) > TRIAL_REFUSALS_MAX:
                self._trial_refused.popitem(last=False)

    def launch_tokens(self, campaign: str | None) -> list[str]:
        """The launcher tokens seen in the queue of ``campaign`` (at most :data:`LAUNCH_TOKENS_MAX`)."""
        with self._refused_lock:
            return list(self._tokens.get(campaign, ()))

    def note_token(self, campaign: str | None, token: str | None) -> None:
        if token is None:
            return
        with self._refused_lock:
            seen = self._tokens.setdefault(campaign, {})
            if token not in seen and len(seen) < LAUNCH_TOKENS_MAX:
                seen[token] = None

    def scanning(self, host_id: str, campaigns: Sequence[str | None]) -> bool:
        """Whether this host's scan of any of these campaigns stopped before the end of its queue
        (the next scan goes on from there, so it would look at trials this one did not)."""
        with self._cursor_lock:
            return any((host_id, name) in self._cursors for name in campaigns)

    # ------------------------------------------------------------------------- placement groups

    @staticmethod
    def group_key(trial: Trial, labels: Mapping[str, str], arm: Arm | None) -> Hashable:
        """What the checks a whole placement group shares read from one queued trial, besides the
        host, the campaign and its policies (fixed within one scan): the arm, the task and its
        version, the task labels and the launcher (and the trial's own harness and accounts when
        the campaign has no such arm any more)."""
        spec = trial.spec
        own = None if arm is not None else (spec.harness.model_dump_json(), tuple(spec.accounts))
        return (
            spec.arm,
            spec.task,
            spec.task_version,
            tuple(sorted(labels.items())),
            trial.launched_by.user,
            own,
        )

    @staticmethod
    def fails_group(placement: HostPlacement, policies: tuple[list[str], list[Policy]]) -> bool:
        """Whether a refused placement failed a check that every trial of its placement group
        fails alike (anything but ``core.backoff``, ``core.avoid`` and policies that name ``trial``).
        Never one whose policies were not evaluated (``core.policy.time``): nothing was decided;
        nor a policy whose evaluation ran out of time (``limits.policy_eval_timeout_s``: it may
        pass on a less busy poll, as for :meth:`fails_trial`)."""
        if placement.eligible or POLICY_TIME_RULE in placement.violated:
            return False
        per_trial = PER_TRIAL_RULES | {p.name for p in policies[1] if uses_trial(p)}
        return any(
            rule not in per_trial and not _ran_out_of_time(rule, reason)
            for rule, reason in zip(placement.violated, placement.reasons, strict=False)
        )

    @staticmethod
    def fails_trial(placement: HostPlacement, policies: tuple[list[str], list[Policy]]) -> bool:
        """Whether a refused placement failed a placement policy that names ``trial`` (false, or an
        error) in a way the same inputs repeat: the same trial, unchanged, is refused on this host
        while the refusal stamp holds (:meth:`refuse_trial`). Never one whose policies were not
        evaluated (``core.policy.time``), nor a policy whose evaluation ran out of time
        (``limits.policy_eval_timeout_s``: it may pass on a less busy poll)."""
        if placement.eligible or POLICY_TIME_RULE in placement.violated:
            return False
        own = {p.name for p in policies[1] if uses_trial(p)}
        return any(
            rule in own and not _ran_out_of_time(rule, reason)
            for rule, reason in zip(placement.violated, placement.reasons, strict=False)
        )

    def _memoized(
        self,
        memo: OrderedDict[tuple[Any, ...], list[PolicyResult]],
        policies: Sequence[Policy],
        ctx: Mapping[str, Any],
        clock: PolicyTime | None,
    ) -> list[PolicyResult]:
        """The results of ``policies`` on ``ctx``: from ``memo`` when the same policies (names and
        hashes) already saw the same context, else evaluated (once ``clock`` is spent,
        :class:`PolicyTimeSpent` instead) and kept (LRU, :data:`POLICY_MEMO_SIZE`), unless one of
        them ran out of time (``limits.policy_eval_timeout_s``): those may pass on a less busy
        poll, in either memo."""
        assert self._policy is not None
        text = json.dumps(ctx, sort_keys=True, separators=(",", ":"), default=str)
        key = (
            tuple((p.name, p.hash) for p in policies),
            hashlib.blake2b(text.encode("utf-8"), digest_size=16).digest(),
        )
        with self._memo_lock:
            found = memo.get(key)
            if found is not None:
                memo.move_to_end(key)
                return found
        if clock is not None and clock.spent:
            raise PolicyTimeSpent
        with clock.measure() if clock is not None else nullcontext():
            found = list(self._policy.check(PolicyHook.PLACEMENT, policies, ctx))
        timed_out = any(r.error and EVAL_TIMEOUT_MARK in r.error for r in found)
        with self._memo_lock:
            self.policy_evaluations += 1
            if not timed_out:
                memo[key] = found
                while len(memo) > POLICY_MEMO_SIZE:
                    memo.popitem(last=False)
        return found

    def _check_policies(
        self,
        bound: Sequence[Policy],
        ctx: Mapping[str, Any],
        trial_ctx: Mapping[str, Any] | None,
        clock: PolicyTime | None = None,
    ) -> list[PolicyResult]:
        """Results of the bound placement policies in their order: those that name ``trial`` on
        ``ctx`` plus ``trial_ctx``, the others on ``ctx`` (which has no ``trial``), each set from its
        memo when the same policies already saw the same context. Raises :class:`PolicyTimeSpent`
        instead of evaluating once ``clock`` is spent."""
        shared = [p for p in bound if not uses_trial(p)]
        own = [p for p in bound if uses_trial(p)]
        results: dict[str, PolicyResult] = {}
        if shared:
            results.update((r.policy, r) for r in self._memoized(self._memo, shared, ctx, clock))
        if own:
            full = {**ctx, "trial": trial_ctx} if trial_ctx is not None else dict(ctx)
            found = self._memoized(self._trial_memo, own, full, clock)
            results.update((r.policy, r) for r in found)
        return [results[p.name] for p in bound if p.name in results]

    def context(
        self,
        *,
        task: str,
        version: str,
        labels: Mapping[str, str],
        host: Host,
        free_slots: int,
        arm: Arm | None,
        arm_name: str | None,
        campaign: CampaignRecord | None,
        trial: Trial | None,
        launcher: str | None = None,
        load: HostLoad | None = None,
    ) -> dict[str, Any]:
        """The placement policies' variables. ``host.load`` is the host's live load, given only when a
        bound policy names ``load`` (:meth:`policy_load`); a field the host does not report is absent.
        ``host.user`` is the user who registered the host and
        ``host.accepts`` the other users its worker accepts (``worker.accept_from``); ``launcher.user``
        is the user whose trial it is (who applied its plan; for a hypothetical trial, ``launcher``),
        so a launcher can keep their trials on their own hosts (``examples/policies/own_hosts_only.cel``)."""
        ctx: dict[str, Any] = {
            "task": {"name": task, "version": version, "labels": dict(labels)},
            "host": clean(
                {
                    "id": host.id,
                    "name": host.name,
                    "state": host.state.value,
                    "labels": dict(host.labels),
                    "facts": host.facts.model_dump(mode="json") if host.facts else None,
                    "free_slots": free_slots,
                    "user": host.registered_by.user if host.registered_by is not None else None,
                    "accepts": list(host.accepts),
                }
            ),
        }
        if load is not None:
            ctx["host"]["load"] = load.model_dump(mode="json", exclude_none=True)
        user = trial.launched_by.user if trial is not None else launcher
        if user is not None:
            ctx["launcher"] = {"user": user}
        arm_ctx = arm_context(arm, arm_name)
        if arm_ctx is not None:
            ctx["arm"] = arm_ctx
        if campaign is not None:
            ctx["campaign"] = {"name": campaign.name, "labels": dict(campaign.spec.labels)}
            ctx["params"] = dict(campaign.spec.params)
        if trial is not None:
            ctx["trial"] = self.trial_context(trial)
        return ctx

    @staticmethod
    def trial_context(trial: Trial) -> dict[str, Any]:
        """The ``trial`` variable of the placement policies."""
        return {
            "id": trial.id,
            "kind": trial.spec.kind.value,
            "index": trial.spec.index,
            "attempt": trial.attempt,
            "state": trial.state.value,
            "verdict": trial.verdict.value,
        }

    def bound_policies(self, campaign: CampaignRecord | None) -> tuple[list[str], list[Policy]]:
        """Placement policies of a campaign's trials: the required ones (config ``policies.required``),
        then the spec's. A bound name that is not a defined placement policy is a ``core.policy``
        violation, so a missing required policy keeps trials from running (fail closed). So is a
        required one whose content is not a human owner's (:meth:`Repo.required_problems`)."""
        names = list(self._required.placement)
        if campaign is not None:
            names += campaign.spec.policies.for_hook(PolicyHook.PLACEMENT)
        names = list(dict.fromkeys(names))
        policies = self._repo.policies(names, hook=PolicyHook.PLACEMENT)
        if policies and self._required.placement:
            failing = {p.name for p in self._required_problems()}
            policies = [p for p in policies if p.name not in failing]
        return names, policies

    def _required_problems(self) -> list[RequiredProblem]:
        """The required placement policies that fail closed (not defined, or not a human owner's)."""
        only = PolicyBindings(placement=list(self._required.placement))
        return self._repo.required_problems(only)

    def _missing_reason(self, name: str) -> str:
        """Why a bound placement policy does not count (a ``core.policy`` reason)."""
        if name in self._required.placement:
            for problem in self._required_problems():
                if problem.name == name and problem.writer is not None:
                    return f"{problem.problem}; {problem.remedy}"
        return f"placement policy {name!r} is not defined"

    def place(
        self,
        host: Host,
        *,
        task: str,
        version: str,
        labels: Mapping[str, str],
        arm: Arm | None,
        arm_name: str | None,
        campaign: CampaignRecord | None,
        trial: Trial | None,
        free_slots: int | None = None,
        policies: tuple[list[str], list[Policy]] | None = None,
        launcher: str | None = None,
        now: datetime | None = None,
        clock: PolicyTime | None = None,
        reserved: tuple[int, float] | None = None,
    ) -> tuple[HostPlacement, list[str]]:
        """Evaluate one host. Returns the placement and the hashes of the policies evaluated.
        ``launcher``: the user a hypothetical trial (``trial=None``) would be launched by.
        ``now`` enables the time-bound checks of a trial (``core.backoff``, ``core.avoid``).
        ``clock``: the request's policy time; once it is spent, placement policies that would have
        to be evaluated are not, and the host is not eligible (``core.policy.time``, which a caller
        that places many trials takes as the end of its scan, never as a refusal)."""
        free = self.free_slots(host) if free_slots is None else free_slots
        violated: list[str] = []
        reasons: list[str] = []
        if trial is not None and now is not None:
            if trial.not_before is not None and trial.not_before > now:
                violated.append("core.backoff")
                reasons.append(f"backed off after a host-local release until {format_ts(trial.not_before)}")
            until = trial.avoid.get(host.id)
            if until is not None and until > now:
                violated.append("core.avoid")
                reasons.append(
                    f"released on this host (a host-local release); not placed here until {format_ts(until)} "
                    "(leases.host_avoid_s), or until its worker registers again or the host is resumed"
                )
        if host.state is not HostState.ACTIVE:
            violated.append("core.host.state")
            seen = f" (last seen {format_ts(host.last_seen)})" if host.last_seen is not None else ""
            reasons.append(f"host is {host.state.value}{seen}")
        user = trial.launched_by.user if trial is not None else launcher
        if user is not None and not host.accepts_user(user):
            owner = host.registered_by.user if host.registered_by is not None else "its user"
            violated.append("core.host.accepts")
            reasons.append(
                f"the host runs trials of {owner} only, not of {user} (its worker.accept_from lists "
                "other users it accepts)"
            )
        if free <= 0:
            violated.append("core.slots")
            reasons.append("no free slot")
        harness = arm.harness if arm is not None else (trial.spec.harness if trial is not None else None)
        if free > 0:  # a host with no slot is refused already; skip the reservation query
            short = self._resources_refusal(
                host,
                # the trial's own spec: an arm with resources.from_task resolves them per task
                trial.spec.harness if trial is not None else harness,
                reserved,
                campaign=campaign.name if campaign is not None else (trial.spec.campaign if trial else None),
                arm=arm_name,
                version=version,
            )
            if short:
                violated.append("core.resources")
                reasons.append("; ".join(short))
        if harness is not None:
            needed = harness.options.get("container_runtime")
            runtimes = host.facts.container_runtimes if host.facts else []
            if isinstance(needed, str) and needed and needed not in runtimes:
                violated.append("core.runtime")
                reasons.append(
                    "the harness needs a container runtime the host does not report; the runtime it "
                    f"names (spec option container_runtime, untrusted): {quote_untrusted(needed, 60)}"
                )
            elif harness.kind == "harbor" and not runtimes:
                violated.append("core.runtime")
                reasons.append("harness 'harbor' needs a container runtime")
        if harness is not None and host.facts is not None:
            kinds = host.facts.adapters
            if kinds is not None and harness.kind not in kinds:
                violated.append("core.adapter")
                reasons.append(
                    f"the worker has no adapter for harness kind {harness.kind!r} "
                    f"(it runs {', '.join(kinds) or 'none'})"
                )
            caps = (host.facts.adapter_capabilities or {}).get(harness.kind) or []
            listed = (host.facts.harness_versions or {}).get(harness.kind) or []
            if harness.version is not None and EXACT_VERSIONS in caps and harness.version not in listed:
                violated.append("core.harness.version")
                # the system's words first, then the spec's pinned value and the versions the
                # adapter reported, quoted last as untrusted text (round 11, C05)
                shown = ", ".join(quote_untrusted(v, 40) for v in listed[:_VERSIONS_SHOWN])
                if len(listed) > _VERSIONS_SHOWN:
                    shown += f" and {len(listed) - _VERSIONS_SHOWN} more"
                reasons.append(
                    f"the host's adapter for harness kind {harness.kind!r} does not list the pinned "
                    "harness version (exact-versions); pinned (spec text, untrusted): "
                    f"{quote_untrusted(harness.version, 60)}; listed (reported by the host's adapter, "
                    f"untrusted): [{shown}]"
                )
            allow = host.facts.command_allow
            program = harness.command[0] if harness.kind == "command" and harness.command else None
            if program is not None and allow is not None and not command_may_run(allow, program):
                violated.append("core.command")
                reasons.append(
                    "the harness's program is not in this worker's worker.command_allow; the program "
                    f"(harness.command[0], untrusted): {quote_untrusted(program, 80)}"
                )
        accounts = list(arm.accounts) if arm is not None else (list(trial.spec.accounts) if trial else [])
        if accounts:
            if trial is not None:
                owners = {trial.launched_by.user}
            else:
                owners = {a.owner for a in (self._repo.account(n) for n in accounts) if a is not None}
            host_user = host.registered_by.user if host.registered_by is not None else None
            if host_user is None or any(owner != host_user for owner in owners):
                violated.append("core.account.owner")
                reasons.append(
                    f"the trial uses accounts of {', '.join(sorted(owners)) or 'another user'}; only hosts "
                    "registered by that user run it (credentials are resolved on the worker)"
                )
        names, bound = policies if policies is not None else self.bound_policies(campaign)
        hashes = [p.hash for p in bound]
        missing = sorted(set(names) - {p.name for p in bound})
        for name in missing:
            violated.append("core.policy")
            reasons.append(self._missing_reason(name))
        if bound:
            if self._policy is None:
                violated.append("core.policy")
                reasons.append("no policy engine is configured")
            elif host.facts is None:
                violated.append("core.facts")
                reasons.append("host has not reported facts")
            else:
                ctx = self.context(  # without `trial`: what a whole placement group shares
                    task=task,
                    version=version,
                    labels=labels,
                    host=host,
                    free_slots=free,
                    arm=arm,
                    arm_name=arm_name,
                    campaign=campaign,
                    trial=None,
                    launcher=user,
                    load=self.policy_load(host, (names, bound)),
                )
                trial_ctx = self.trial_context(trial) if trial is not None else None
                by_name = {p.name: p for p in bound}
                try:
                    checked = self._check_policies(bound, ctx, trial_ctx, clock)
                except PolicyTimeSpent:
                    assert clock is not None
                    checked = []
                    violated.append(POLICY_TIME_RULE)
                    reasons.append(
                        f"placement policies not evaluated: this request spent its {clock.timeout_s:g} s of "
                        "policy time (limits.policy_request_timeout_s) before it reached them"
                    )
                except InvalidRequest as exc:
                    # a variable of this host or campaign is no CEL value (an int above int64 stored
                    # before ingress refused it): refuse this pair, never the lease poll or brief of
                    # every other user (round 9, C01)
                    if "variable" not in exc.details:
                        raise
                    checked = []
                    violated.append(POLICY_INPUT_RULE)
                    variable = quote_untrusted(str(exc.details["variable"]), 64)
                    field = exc.details.get("field")
                    where = (
                        f" ({quote_untrusted(str(field), 160)} is an integer outside the signed 64-bit range)"
                        if field
                        else ""
                    )
                    reasons.append(
                        f"placement policies not evaluated: policy variable {variable} of this host or "
                        f"campaign is not a value CEL holds{where}"
                    )
                for result in checked:
                    if result.error is None and result.value is True:
                        continue
                    violated.append(result.policy)
                    reasons.append(policy_reason(result.policy, by_name.get(result.policy), result))
        eligible = not violated
        score = round(free / max(1, host.slots), 6) if eligible else 0.0
        placement = HostPlacement(
            host=host.id,
            name=host.name,
            state=host.state,
            last_seen=host.last_seen,
            eligible=eligible,
            violated=violated,
            reasons=reasons,
            score=score,
            load=self.load_of(host.id),
        )
        return placement, hashes

    def explain(
        self,
        hosts: Sequence[Host],
        *,
        task: str,
        version: str,
        labels: Mapping[str, str],
        arm: Arm | None,
        arm_name: str | None,
        campaign: CampaignRecord | None,
        trial: Trial | None,
        launcher: str | None = None,
        now: datetime | None = None,
        clock: PolicyTime | None = None,
    ) -> PlacementExplanation:
        """Every host's placement. Once ``clock`` (the request's policy time) is spent, the
        remaining hosts whose placement policies would need an evaluation are not eligible
        (``core.policy.time``)."""
        policies = self.bound_policies(campaign)
        placements: list[HostPlacement] = []
        hashes: list[str] = []
        for host in hosts:
            placement, used = self.place(
                host,
                task=task,
                version=version,
                labels=labels,
                arm=arm,
                arm_name=arm_name,
                campaign=campaign,
                trial=trial,
                policies=policies,
                launcher=launcher,
                now=now,
                clock=clock,
            )
            placements.append(placement)
            hashes = used or hashes
        if not hashes:
            hashes = [p.hash for p in policies[1]]
        eligible = sorted((p for p in placements if p.eligible), key=lambda p: (-p.score, p.name))
        ran_on = None
        if trial is not None and trial.state is not TrialState.QUEUED:
            ran_on = trial.host or next((h.host for h in reversed(trial.history) if h.host), None)
        return PlacementExplanation(
            trial=trial.id if trial else None,
            task=task,
            arm=arm_name,
            campaign=campaign.name if campaign is not None else None,
            policy_hashes=hashes,
            hosts=placements,
            would_choose=eligible[0].host if eligible else None,
            ran_on=ran_on,
        )
