"""Typed reads of the projection tables (no writes: those belong to the projector)."""

from __future__ import annotations

import itertools
import json
import threading
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from nacra.control.db import Database
from nacra.core.clock import format_ts, parse_ts
from nacra.core.errors import NotFound
from nacra.core.events import EventKind
from nacra.core.models import (
    Account,
    CampaignProgress,
    CampaignSpec,
    Decision,
    Host,
    JournalNote,
    Plan,
    Policy,
    PolicyBindings,
    PolicyHook,
    Principal,
    Role,
    TokenInfo,
    Trial,
    TrialState,
    User,
    Verdict,
    WorkItem,
    Workspace,
    WorkState,
)

__all__ = [
    "ACTIVE_TRIAL_STATES",
    "SPEND_WINDOW",
    "TRIAL_CACHE_MAX",
    "CampaignRecord",
    "CampaignSpend",
    "GroupKey",
    "QueuedRow",
    "QueuedTrial",
    "Repo",
    "RequiredProblem",
    "SpendWindow",
    "TrialParseCache",
    "basis_moved",
    "campaign_wrote",
    "policy_writer",
]

ACTIVE_TRIAL_STATES: tuple[TrialState, ...] = (TrialState.LEASED, TrialState.RUNNING, TrialState.UPLOADING)

TRIAL_CACHE_MAX = 4096
"""Parsed ``Trial`` rows cached by exact JSON text (bounded FIFO, shared by ``Repo`` and ``Projector``).

Keying by the exact JSON string makes the cache a pure function of stored row content: uncommitted
writes, rollbacks, MVCC snapshots and out-of-band SQLite edits never see stale objects."""


class TrialParseCache:
    """Thread-safe bounded cache mapping ``trial_id`` to ``(raw_json, parsed Trial)``.

    Every lookup verifies exact JSON text equality (``cached_raw == raw``), so the cache remains a
    pure function of stored row content: uncommitted writes, rollbacks, MVCC snapshots and
    out-of-band SQLite edits never observe stale objects, while repeated updates to an active trial
    overwrite its single slot instead of evicting other trials."""

    __slots__ = ("_entries", "_lock", "_max")

    def __init__(self, max_entries: int = TRIAL_CACHE_MAX) -> None:
        self._max = max(0, max_entries)
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[str, Trial]] = {}

    def put(self, trial_id: str, raw: str, trial: Trial) -> None:
        if self._max <= 0:
            return
        with self._lock:
            if trial_id not in self._entries and len(self._entries) >= self._max:
                self._entries.pop(next(iter(self._entries)))
            self._entries[trial_id] = (raw, trial)

    def parse(self, trial_id: str, raw: str) -> Trial:
        if self._max <= 0:
            return Trial.model_validate_json(raw)
        with self._lock:
            hit = self._entries.get(trial_id)
        if hit is not None and hit[0] == raw:
            return hit[1]
        trial = Trial.model_validate_json(raw)
        self.put(trial_id, raw, trial)
        return trial

    def parse_many(self, rows: Sequence[tuple[str, str]]) -> list[Trial]:
        if not rows:
            return []
        if self._max <= 0:
            return [Trial.model_validate_json(raw) for _, raw in rows]
        out: list[Trial | None] = [None] * len(rows)
        misses: list[tuple[int, str, str]] = []
        with self._lock:
            entries = self._entries
            for idx, (trial_id, raw) in enumerate(rows):
                hit = entries.get(trial_id)
                if hit is not None and hit[0] == raw:
                    out[idx] = hit[1]
                else:
                    misses.append((idx, trial_id, raw))
        if misses:
            parsed = [(idx, tid, raw, Trial.model_validate_json(raw)) for idx, tid, raw in misses]
            with self._lock:
                entries = self._entries
                limit = self._max
                for idx, tid, raw, trial in parsed:
                    out[idx] = trial
                    if tid not in entries and len(entries) >= limit:
                        entries.pop(next(iter(entries)))
                    entries[tid] = (raw, trial)
        return out  # type: ignore[return-value]


_ARM_COUNTS = (
    "SELECT arm, task, verdict, state IN ('failed', 'quarantined') AS ended, state, COUNT(*) AS n"
    " FROM trials WHERE campaign = ? AND state != 'cancelled'"
)
_ARM_COUNTS_GROUP = " GROUP BY arm, task, verdict, state"


def _fold_arm_count(
    row: Any, counts: dict[str, dict[Verdict, int]], ended: dict[str, dict[TrialState, int]]
) -> None:
    """Add one grouped row of :data:`_ARM_COUNTS` to the per-arm verdict and ended counts."""
    arm = str(row["arm"])
    per_arm = counts.setdefault(arm, dict.fromkeys(Verdict, 0))
    done = ended.setdefault(arm, {TrialState.FAILED: 0, TrialState.QUARANTINED: 0})
    if row["ended"]:
        done[TrialState(row["state"])] += int(row["n"])
    else:
        per_arm[Verdict(row["verdict"])] += int(row["n"])


@dataclass(frozen=True)
class QueuedTrial:
    """A queued trial as the scheduler reads it: the trial, its task labels at creation, its stored
    row (``raw``, to re-check it unchanged) and its place in the scheduling order (``position``:
    ``(priority, created_seq, id)``)."""

    trial: Trial
    labels: dict[str, str]
    raw: str
    position: tuple[int, int, str]


GroupKey = tuple[str, str, str, str, str]
"""What a queued trial's placement group is, as its row stores it: ``(arm, task, task version, task
labels as stored, launcher user)``."""


@dataclass(frozen=True)
class QueuedRow:
    """A queued trial as a queue scan first reads it, from its row's columns without loading the
    trial: its id, its place in scheduling order (``(priority, created_seq, id)``), its placement
    group and the token it was launched with. :meth:`Repo.load_queued` loads it."""

    id: str
    position: tuple[int, int, str]
    arm: str
    task: str
    task_version: str
    labels: str  # the task labels as stored (canonical JSON text)
    launcher: str
    token: str | None

    @property
    def group(self) -> GroupKey:
        return (self.arm, self.task, self.task_version, self.labels, self.launcher)


QUEUE_PAGE_MIN = 16
QUEUE_PAGE_MAX = 512
"""Rows of a queue read fetched at once: the first page is small (a poll usually takes its first row)
and each further one twice as large, up to ``QUEUE_PAGE_MAX``."""

SPEND_WINDOW = timedelta(days=1)
"""The window of ``TokenInfo.max_usd_per_day``: attempts that ended in the last 24 hours."""


def _nano(row: Any) -> int:
    """A ``token_spend`` sum read as ``SUM(nano_usd / 1e9) AS q, SUM(nano_usd % 1e9) AS r``, in
    units of 1e-9 USD. SQLite's ``SUM`` of 64-bit integers raises ``integer overflow`` past 2**63,
    which rows that each fit can reach together (a restarted plane sums them all at once): the
    whole-USD and remainder parts each stay far inside it and Python combines them exactly
    (round 8, C01)."""
    return int(row["q"] or 0) * 1_000_000_000 + int(row["r"] or 0)


class SpendWindow:
    """The cost adapters reported (``outcome.metrics.cost_usd``) per launcher token for the attempts
    that ended in the last 24 hours, from ``token_spend`` (one row per attempt-ending event that
    reports a cost, written by the projector). Kept incrementally: a call reads only the rows added
    since the previous call and those that have left the window, so a ``max_usd_per_day`` cap costs
    about nothing per lease poll however many attempts ended in the last day. Sums are exact (whole
    units of 1e-9 USD). Thread-safe; one instance per control plane."""

    def __init__(self, db: Database, window: timedelta = SPEND_WINDOW) -> None:
        self._db = db
        self._window = window
        self._lock = threading.Lock()
        self._seq = 0  # rows up to this seq are counted, when inside the window
        self._start: str | None = None  # the counted window starts here (inclusive)
        self._sums: dict[str | None, int] = {}

    def totals(self, now: datetime) -> dict[str | None, float]:
        """USD per launcher token (``None``: trials launched without a token) in the window ending
        at ``now``. A read on an older snapshot than the previous call's, or for an earlier ``now``,
        gets the newer counts (spend only grows, so the cap is never looser). Inside this thread's
        write transaction the counts include its own writes but are not kept (it may roll back).
        The database is read without holding this object's lock (a read may need the write lock)."""
        start = format_ts(now - self._window)
        with self._lock:
            sums, seq, counted = dict(self._sums), self._seq, self._start
        row = self._db.query_one("SELECT COALESCE(MAX(seq), 0) AS n FROM token_spend")
        head = int(row["n"]) if row is not None else 0
        if counted is None:
            sums = {
                r["token"]: _nano(r)
                for r in self._db.query(
                    "SELECT token, SUM(nano_usd / 1000000000) AS q, SUM(nano_usd % 1000000000) AS r"
                    " FROM token_spend WHERE ts >= ? AND seq <= ?"
                    " GROUP BY token",
                    [start, head],
                )
            }
            seq, counted = head, start
        else:
            if start > counted:  # rows that left the window
                for r in self._db.query(
                    "SELECT token, SUM(nano_usd / 1000000000) AS q, SUM(nano_usd % 1000000000) AS r"
                    " FROM token_spend WHERE ts >= ? AND ts < ?"
                    " AND seq <= ? GROUP BY token",
                    [counted, start, seq],
                ):
                    sums[r["token"]] = sums.get(r["token"], 0) - _nano(r)
                counted = start
            if head > seq:  # rows added since
                for r in self._db.query(
                    "SELECT token, SUM(nano_usd / 1000000000) AS q, SUM(nano_usd % 1000000000) AS r"
                    " FROM token_spend WHERE seq > ? AND seq <= ?"
                    " AND ts >= ? GROUP BY token",
                    [seq, head, counted],
                ):
                    sums[r["token"]] = sums.get(r["token"], 0) + _nano(r)
                seq = head
        sums = {token: n for token, n in sums.items() if n}
        if not self._db.in_tx:
            with self._lock:  # keep the newest consistent count (another call may have moved on)
                newer = self._start is None or seq > self._seq or (seq == self._seq and counted > self._start)
                if newer:
                    self._sums, self._seq, self._start = sums, seq, counted
        return {token: n / 1e9 for token, n in sums.items()}


class CampaignSpend:
    """The cost adapters reported (``outcome.metrics.cost_usd``) per campaign, over every attempt of
    its trials that ended, from ``token_spend`` (the same index as :class:`SpendWindow`), for the
    campaign's ``budget.max_usd``: a total, with no window. Kept incrementally: a call reads only the
    rows added since the previous call, so the budget costs about nothing per lease poll. An attempt
    whose adapter reports no cost counts as nothing. Sums are exact (whole units of 1e-9 USD).
    Thread-safe; one instance per control plane."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._lock = threading.Lock()
        self._seq = 0  # rows up to this seq are counted
        self._sums: dict[str, int] = {}

    def totals(self) -> dict[str, float]:
        """USD per campaign (only campaigns with a reported cost). A read on an older snapshot than
        the previous call's gets the newer counts (spend only grows, so the budget is never looser).
        Inside this thread's write transaction the counts include its own writes but are not kept
        (it may roll back)."""
        with self._lock:
            sums, seq = dict(self._sums), self._seq
        row = self._db.query_one("SELECT COALESCE(MAX(seq), 0) AS n FROM token_spend")
        head = int(row["n"]) if row is not None else 0
        if head < seq:  # the index was filled again from the log (a rebuild): count it again
            sums, seq = {}, 0
        if head > seq:
            for r in self._db.query(
                "SELECT t.campaign AS campaign, SUM(s.nano_usd / 1000000000) AS q,"
                " SUM(s.nano_usd % 1000000000) AS r FROM token_spend s"
                " JOIN trials t ON t.id = s.trial WHERE s.seq > ? AND s.seq <= ? AND t.campaign IS NOT NULL"
                " GROUP BY t.campaign",
                [seq, head],
            ):
                sums[str(r["campaign"])] = sums.get(str(r["campaign"]), 0) + _nano(r)
            seq = head
        if not self._db.in_tx:
            with self._lock:  # keep the newest count (another call may have moved on)
                if seq >= self._seq or head < self._seq:
                    self._sums, self._seq = sums, seq
        return {campaign: n / 1e9 for campaign, n in sums.items() if n}


@dataclass(frozen=True)
class CampaignRecord:
    """The stored part of a campaign; :class:`~nacra.core.models.CampaignStatus` adds live data."""

    name: str
    spec: CampaignSpec
    spec_hash: str
    created_by: Principal
    created_at: Any
    updated_at: Any
    version: int
    decided: dict[str, bool | None]
    # by arm: the arm's current policy version and its ordinal ({"version", "seq"}), see projector
    policy_seq: dict[str, dict[str, Any]] = field(default_factory=dict)

    def policy_stamp(self, arm: str) -> dict[str, Any]:
        """What a lease of a trial of ``arm`` records about its policy version: ``policy_version``
        and ``policy_seq`` when the arm's applied spec names one, else nothing."""
        try:
            version = self.spec.arm(arm).policy_version
        except KeyError:
            return {}
        entry = self.policy_seq.get(arm)
        if version is None or entry is None or entry.get("version") != version:
            return {}
        return {"policy_version": version, "policy_seq": int(entry["seq"])}


def _in(values: Sequence[str]) -> str:
    return ",".join("?" * len(values))


def campaign_wrote(record: CampaignRecord | None, author: Principal) -> bool:
    """Whether ``author`` writes for the campaign ``record``: its creator, a user its spec lists in
    ``members``, or a human owner (any principal while nobody has applied the name, ``None``). A
    work item someone else wrote before the campaign was applied is not the campaign's own."""
    if record is None:
        return True
    if author.role is Role.OWNER and author.is_human:
        return True
    return author.user == record.created_by.user or author.user in record.spec.members


def basis_moved(recorded: Mapping[str, str], current: Mapping[str, str], campaign: str) -> str | None:
    """Why a plan recorded on ``recorded`` (``Plan.approval_basis``) is no longer judged the same
    way now (``current``, :meth:`Repo.approval_basis`), naming the first difference; ``None`` when
    nothing changed. ``plan_approve``, applying a plan by id and brief's approval items share it."""
    for key in sorted(set(recorded) | set(current)):
        if recorded.get(key) == current.get(key):
            continue
        kind, _, name = key.partition(":")
        if kind == "campaign":
            return f"campaign {campaign!r} was applied since the plan was made"
        if kind == "approval":
            return f"approval policy {name!r} changed since the plan was made"
        hook, _, policy = name.partition(":")
        now = "fails closed now" if key in current else "counts again"
        return f"required {hook} policy {policy!r} {now} (it changed since the plan was made)"
    return None


def policy_writer(policy: Policy, origin: str) -> str | None:
    """Who set a policy's current content when that is not a human owner (a label such as
    ``alice/claude-code:ses_01J...`` or ``bob (controller)``); ``None`` when it is a human owner's:
    loaded from ``policies/<name>.cel`` on the control host (origin ``file``), recorded by the
    control plane itself, or written by a human (no agent session) under the owner role. A
    required policy counts only with such content (see :meth:`Repo.required_problems`)."""
    if origin == "file":
        return None
    author = policy.updated_by
    if author is None:
        return "an unrecorded writer"
    if author.role is Role.SYSTEM or (author.is_human and author.role is Role.OWNER):
        return None
    return author.label if author.agent_session else f"{author.user} ({author.role.value})"


@dataclass(frozen=True)
class RequiredProblem:
    """A name the home's ``policies.required`` binds under ``hook`` that fails closed: not defined
    for that hook (``writer is None``), or defined with content that is not a human owner's
    (``writer`` names who set it last; ``version`` is its version)."""

    hook: PolicyHook
    name: str
    writer: str | None = None
    version: int | None = None

    @property
    def problem(self) -> str:
        """``required <hook> policy '<name>' is not defined`` or ``... was last set by <writer>, ...``."""
        head = f"required {self.hook.value} policy {self.name!r}"
        if self.writer is None:
            return f"{head} is not defined"
        return f"{head} was last set by {self.writer}, not by a human owner"

    @property
    def remedy(self) -> str:
        """The one command (or file) that ends the problem, for a human owner."""
        if self.writer is None:
            return (
                f"a human owner defines it: `nacra policy put {self.name}.cel`, or policies/{self.name}.cel "
                "on the control host and `nacra policy sync`"
            )
        return (
            f"a human owner writes it to a file (`nacra policy show {self.name} > {self.name}.cel`), "
            f"reviews it and puts it again: `nacra policy put {self.name}.cel --if-version {self.version}`"
        )


class Repo:
    def __init__(self, db: Database, *, trial_cache: TrialParseCache | None = None) -> None:
        self._db = db
        self._trial_cache = trial_cache if trial_cache is not None else TrialParseCache()

    # ------------------------------------------------------------------------------ users

    def user(self, user_id: str) -> User | None:
        row = self._db.query_one("SELECT data FROM users WHERE id = ?", [user_id])
        return User.model_validate_json(row["data"]) if row else None

    def users(self) -> list[User]:
        return [
            User.model_validate_json(r["data"]) for r in self._db.query("SELECT data FROM users ORDER BY id")
        ]

    def user_count(self) -> int:
        row = self._db.query_one("SELECT COUNT(*) AS n FROM users")
        return int(row["n"]) if row else 0

    def token(self, token_id: str) -> TokenInfo | None:
        row = self._db.query_one("SELECT data FROM tokens WHERE id = ?", [token_id])
        return TokenInfo.model_validate_json(row["data"]) if row else None

    def token_by_hash(self, secret_hash: str) -> TokenInfo | None:
        row = self._db.query_one("SELECT data FROM tokens WHERE secret_hash = ?", [secret_hash])
        return TokenInfo.model_validate_json(row["data"]) if row else None

    def tokens(self, user: str | None = None) -> list[TokenInfo]:
        if user is None:
            rows = self._db.query("SELECT data FROM tokens ORDER BY id")
        else:
            rows = self._db.query("SELECT data FROM tokens WHERE user = ? ORDER BY id", [user])
        return [TokenInfo.model_validate_json(r["data"]) for r in rows]

    # ------------------------------------------------------------------------------ system

    def paused(self) -> tuple[bool, str]:
        row = self._db.query_one("SELECT value FROM system WHERE key = 'paused'")
        if row is None:
            return False, ""
        value = json.loads(row["value"])
        return bool(value.get("paused")), str(value.get("reason", ""))

    # ------------------------------------------------------------------------------ campaigns

    def campaign(self, name: str) -> CampaignRecord | None:
        row = self._db.query_one("SELECT data, decided FROM campaigns WHERE name = ?", [name])
        if row is None:
            return None
        data = json.loads(row["data"])
        return CampaignRecord(
            name=data["name"],
            spec=CampaignSpec.model_validate(data["spec"]),
            spec_hash=data["spec_hash"],
            created_by=Principal.model_validate(data["created_by"]),
            created_at=parse_ts(data["created_at"]),
            updated_at=parse_ts(data["updated_at"]),
            version=int(data["version"]),
            decided=json.loads(row["decided"]),
            policy_seq=data.get("policy_seq") or {},
        )

    def require_campaign(self, name: str) -> CampaignRecord:
        record = self.campaign(name)
        if record is None:
            raise NotFound("campaign", name)
        return record

    def campaign_names(self) -> list[str]:
        return [r["name"] for r in self._db.query("SELECT name FROM campaigns ORDER BY name")]

    def plan(self, plan_id: str) -> tuple[Plan, CampaignSpec, list[dict[str, Any]]] | None:
        """A stored plan, its spec, and per planned trial ``{dep_key, labels}`` (same order)."""
        row = self._db.query_one("SELECT data, spec, entries FROM plans WHERE id = ?", [plan_id])
        if row is None:
            return None
        return (
            Plan.model_validate_json(row["data"]),
            CampaignSpec.model_validate_json(row["spec"]),
            json.loads(row["entries"]),
        )

    def last_applied_plan(self, campaign: str) -> str | None:
        """The id of the plan the newest ``campaign.applied`` of ``campaign`` applied (a stored plan,
        or the one an apply without ``plan_id`` made), or ``None`` (never applied). For refusal
        texts, so it reads the event log (``events_campaign``) instead of keeping a column."""
        row = self._db.query_one(
            "SELECT COALESCE(json_extract(data, '$.plan_id'), json_extract(data, '$.plan.id')) AS plan"
            " FROM events WHERE campaign = ? AND kind = ? ORDER BY seq DESC LIMIT 1",
            [campaign, EventKind.CAMPAIGN_APPLIED.value],
        )
        return str(row["plan"]) if row is not None and row["plan"] else None

    def plan_spec(self, plan_id: str) -> CampaignSpec | None:
        """The spec a stored plan was made for (without parsing the plan)."""
        row = self._db.query_one("SELECT spec FROM plans WHERE id = ?", [plan_id])
        return CampaignSpec.model_validate_json(row["spec"]) if row is not None else None

    def plans(self, campaign: str | None = None) -> list[Plan]:
        if campaign is None:
            rows = self._db.query("SELECT data FROM plans ORDER BY id")
        else:
            rows = self._db.query("SELECT data FROM plans WHERE campaign = ? ORDER BY id", [campaign])
        return [Plan.model_validate_json(r["data"]) for r in rows]

    def approval_basis(self, spec: CampaignSpec, required: PolicyBindings) -> dict[str, str]:
        """What the approval class of a plan of ``spec`` is judged on besides the plan itself, as
        ``Plan.approval_basis``: the hash of every approval policy the campaign binds (the home's
        ``required`` ones included; ``undefined`` while it is not defined for that hook) as
        ``approval:<name>``, every required policy that fails closed (any hook) as
        ``required:<hook>:<name>`` with its problem, and the applied campaign's version as
        ``campaign`` (``v<version>``; ``new`` for a name nobody applied; approval policies see its
        members, bindings, params and budget). Every ``campaign.applied`` raises the version and
        nothing lowers it, so a plan stays stale once its campaign was applied again, even when a
        later apply brings back the spec the plan was made on (its spec hash would match again). A
        stored plan whose basis differs from the current one is stale (:func:`basis_moved`)."""
        record = self.campaign(spec.name)
        basis = {"campaign": f"v{record.version}" if record is not None else "new"}
        bound = [*required.for_hook(PolicyHook.APPROVAL), *spec.policies.for_hook(PolicyHook.APPROVAL)]
        names = list(dict.fromkeys(bound))
        found = {p.name: p.hash for p in self.policies(names, hook=PolicyHook.APPROVAL)}
        for name in names:
            basis[f"approval:{name}"] = found.get(name, "undefined")
        for problem in self.required_problems(required):
            basis[f"required:{problem.hook.value}:{problem.name}"] = problem.problem
        return basis

    def pending_owner_plans(self, now: datetime, campaign: str | None = None) -> list[Plan]:
        """Unexpired, unapplied owner-class plans that no owner approved yet, selected in SQL (the
        ``plans_expiry`` index), so only those plans are parsed."""
        sql = (
            "SELECT data FROM plans"
            " WHERE julianday(json_extract(data, '$.expires_at')) > julianday(?)"
            " AND json_extract(data, '$.applied') = 0 AND json_extract(data, '$.approval') = 'owner'"
            " AND json_extract(data, '$.approved_by') IS NULL"
            # an agent session's plan of human-only changes: an approval would not let it apply
            " AND COALESCE(json_array_length(data, '$.human_only'), 0) = 0"
        )
        params: list[Any] = [format_ts(now)]
        if campaign is not None:
            sql += " AND campaign = ?"
            params.append(campaign)
        # '+id': select through plans_expiry and sort what is left, not every plan in id order
        rows = self._db.query(sql + " ORDER BY +id", params)
        return [p for p in (Plan.model_validate_json(r["data"]) for r in rows) if p.expires_at > now]

    # ------------------------------------------------------------------------------ trials

    def trial(self, trial_id: str) -> Trial | None:
        row = self._db.query_one("SELECT data FROM trials WHERE id = ?", [trial_id])
        return self._trial_cache.parse(trial_id, str(row["data"])) if row is not None else None

    def require_trial(self, trial_id: str) -> Trial:
        trial = self.trial(trial_id)
        if trial is None:
            raise NotFound("trial", trial_id)
        return trial

    def trial_extra(self, trial_id: str) -> tuple[dict[str, str], str | None]:
        """Task labels recorded at creation, and the account lease id of the current attempt."""
        row = self._db.query_one("SELECT task_labels, account_lease FROM trials WHERE id = ?", [trial_id])
        if row is None:
            return {}, None
        return json.loads(row["task_labels"]), row["account_lease"]

    def trial_account_lease(self, trial_id: str) -> str | None:
        """Account lease id of the trial's current attempt, without parsing task labels."""
        row = self._db.query_one("SELECT account_lease FROM trials WHERE id = ?", [trial_id])
        return row["account_lease"] if row is not None else None

    def trials(
        self,
        *,
        campaign: str | None = None,
        state: str | Sequence[str] | None = None,
        verdict: Verdict | str | None = None,
        task: str | None = None,
        host: str | None = None,
        arm: str | None = None,
        limit: int | None = None,
        after: str | None = None,
    ) -> list[Trial]:
        """Trials in creation order; ``after`` (a trial id) starts after that trial (keyset paging)."""
        clauses: list[str] = []
        params: list[Any] = []
        if after is not None:
            clauses.append("(created_seq, id) > (SELECT created_seq, id FROM trials WHERE id = ?)")
            params.append(after)
        if campaign is not None:
            clauses.append("campaign = ?")
            params.append(campaign)
        if state is not None:
            states = [state] if isinstance(state, str) else list(state)
            clauses.append(f"state IN ({_in(states)})")
            params += [TrialState(s).value for s in states]
        if verdict is not None:
            clauses.append("verdict = ?")
            params.append(Verdict(verdict).value)
        if task is not None:
            clauses.append("task = ?")
            params.append(task)
        if host is not None:
            clauses.append("host = ?")
            params.append(host)
        if arm is not None:
            clauses.append("arm = ?")
            params.append(arm)
        sql = "SELECT id, data FROM trials"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_seq, id"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))
        rows = self._db.query(sql, params)
        return self._trial_cache.parse_many([(str(r["id"]), str(r["data"])) for r in rows])

    def trial_exists(self, trial_id: str) -> bool:
        return self._db.query_one("SELECT 1 FROM trials WHERE id = ?", [trial_id]) is not None

    def campaign_tasks(self, campaign: str) -> list[str]:
        """The distinct tasks of a campaign's trials (any state), sorted."""
        rows = self._db.query("SELECT DISTINCT task FROM trials WHERE campaign = ? ORDER BY task", [campaign])
        return [str(r["task"]) for r in rows]

    def arm_counts(
        self, campaign: str, task: str | None = None
    ) -> tuple[dict[str, dict[Verdict, int]], dict[str, dict[TrialState, int]], int]:
        """Per arm of a campaign's trials that are not cancelled (optionally of one task): verdict
        counts of the trials that did not end ``failed`` or ``quarantined``, the counts of those
        that did (done and uncounted, whatever their INFRA verdict says), and how many distinct
        tasks the trials cover. Counted in SQL: no trial is parsed."""
        sql = _ARM_COUNTS
        params: list[Any] = [campaign]
        if task is not None:
            sql += " AND task = ?"
            params.append(task)
        counts: dict[str, dict[Verdict, int]] = {}
        ended: dict[str, dict[TrialState, int]] = {}
        tasks: set[str] = set()
        for row in self._db.query(sql + _ARM_COUNTS_GROUP, params):
            _fold_arm_count(row, counts, ended)
            tasks.add(str(row["task"]))
        return counts, ended, len(tasks)

    def arm_counts_by_task(
        self, campaign: str
    ) -> dict[str, tuple[dict[str, dict[Verdict, int]], dict[str, dict[TrialState, int]]]]:
        """:meth:`arm_counts` of each task of a campaign (its verdict and ended counts per arm),
        from one grouped read, so campaign status qualifies every task without a read per task."""
        out: dict[str, tuple[dict[str, dict[Verdict, int]], dict[str, dict[TrialState, int]]]] = {}
        for row in self._db.query(_ARM_COUNTS + _ARM_COUNTS_GROUP, [campaign]):
            counts, ended = out.setdefault(str(row["task"]), ({}, {}))
            _fold_arm_count(row, counts, ended)
        return out

    def first_trial_facts(
        self, campaign: str, task: str | None = None
    ) -> dict[str, tuple[str, dict[str, str]]]:
        """Per task of a campaign's trials (any state; optionally only ``task``): the task version
        and the task labels its first trial (in creation order) recorded, from one read (a qualify
        policy's ``task``)."""
        rows = self._db.query(
            "SELECT task, task_version, task_labels FROM (SELECT task, task_version, task_labels,"
            " ROW_NUMBER() OVER (PARTITION BY task ORDER BY created_seq, id) AS n FROM trials"
            " WHERE campaign = ? AND (? IS NULL OR task = ?)) WHERE n = 1",
            [campaign, task, task],
        )
        return {str(r["task"]): (str(r["task_version"]), json.loads(r["task_labels"])) for r in rows}

    def queued_campaigns(self) -> list[tuple[str | None, int, int]]:
        """Campaigns with queued trials in scheduling order: ``(campaign, priority, created_seq)`` with
        the highest priority of their queued trials first, then the oldest; ``None`` gathers trials
        without a campaign. One grouped read of the ``trials_queue`` index."""
        rows = self._db.query(
            "SELECT campaign, MAX(priority) AS p, MIN(created_seq) AS s FROM trials WHERE state = 'queued'"
            " GROUP BY campaign ORDER BY p DESC, s, campaign"
        )
        return [(r["campaign"], int(r["p"]), int(r["s"])) for r in rows]

    def queued(
        self,
        campaign: str | None,
        limit: int = 500,
        *,
        after: tuple[int, int, str] | None = None,
        exclude_groups: Collection[GroupKey] = (),
        exclude_tokens: Collection[str] = (),
        max_excluded: int = 200,
    ) -> Iterator[QueuedRow]:
        """Up to ``limit`` of one campaign's queued trials (``None``: those without a campaign) in
        scheduling order: priority (high first), then age. ``after`` = the :attr:`QueuedRow.position`
        of the last trial of the previous page (keyset paging). Rows of the placement groups in
        ``exclude_groups`` and of the launcher tokens in ``exclude_tokens`` (at most
        ``max_excluded`` of each) are left out in SQL. Lazy: rows are read from the
        ``trials_queued_scan`` index in small pages, each page leaving out what the sets hold by
        then (the caller may add to them while it iterates), so a scan that takes its first row
        reads a few; no trial is parsed (:meth:`load_queued` loads one)."""
        page, left, position = QUEUE_PAGE_MIN, limit, after
        while left > 0:
            size = min(page, left)
            rows = self._queued_page(
                campaign,
                size,
                position,
                list(itertools.islice(exclude_groups, max_excluded)),
                list(itertools.islice(exclude_tokens, max_excluded)),
            )
            yield from rows
            if len(rows) < size:
                return
            left -= size
            position = rows[-1].position
            page = min(page * 2, QUEUE_PAGE_MAX)

    def _queued_page(
        self,
        campaign: str | None,
        limit: int,
        after: tuple[int, int, str] | None,
        groups: Sequence[GroupKey],
        tokens: Sequence[str],
    ) -> list[QueuedRow]:
        clauses = ["state = 'queued'", "campaign IS ?"]
        params: list[Any] = [campaign]
        if after is not None:
            priority, seq, trial_id = after
            clauses.append(
                "(priority < ? OR (priority = ? AND (created_seq > ? OR (created_seq = ? AND id > ?))))"
            )
            params += [priority, priority, seq, seq, trial_id]
        if tokens:
            clauses.append(f"(launcher_token IS NULL OR launcher_token NOT IN ({_in(tokens)}))")
            params += list(tokens)
        if groups:
            values = ",".join(["(?,?,?,?,?)"] * len(groups))
            clauses.append(f"(arm, task, task_version, task_labels, launcher) NOT IN (VALUES {values})")
            params += [value for group in groups for value in group]
        where = " AND ".join(clauses)  # fixed clauses, values bound
        sql = (
            "SELECT id, priority, created_seq, arm, task, task_version, task_labels, launcher,"  # noqa: S608
            " launcher_token FROM trials WHERE " + where
        )
        rows = self._db.query(sql + " ORDER BY priority DESC, created_seq, id LIMIT ?", [*params, limit])
        return [
            QueuedRow(
                id=str(r["id"]),
                position=(int(r["priority"]), int(r["created_seq"]), str(r["id"])),
                arm=str(r["arm"]),
                task=str(r["task"]),
                task_version=str(r["task_version"]),
                labels=str(r["task_labels"]),
                launcher=str(r["launcher"]),
                token=r["launcher_token"],
            )
            for r in rows
        ]

    def load_queued(self, row: QueuedRow) -> QueuedTrial | None:
        """The trial of a :class:`QueuedRow`, parsed, if it is still queued."""
        found = self._db.query_one(
            "SELECT data, task_labels FROM trials WHERE id = ? AND state = 'queued'", [row.id]
        )
        if found is None:
            return None
        raw = str(found["data"])
        return QueuedTrial(
            trial=self._trial_cache.parse(row.id, raw),
            labels=json.loads(found["task_labels"]),
            raw=raw,
            position=row.position,
        )

    def queued_data(self, trial_id: str) -> str | None:
        """The stored row (``data``, unparsed) of a trial, if it is still queued."""
        row = self._db.query_one("SELECT data FROM trials WHERE id = ? AND state = 'queued'", [trial_id])
        return str(row["data"]) if row is not None else None

    def queued_unchanged(self, trial_id: str, raw: str) -> bool:
        """Whether the trial is still queued exactly as ``raw`` (its stored row) was read: a lease
        decided on a read snapshot re-checks this in its write transaction without parsing again."""
        return self.queued_data(trial_id) == raw

    def queued_groups(self, campaigns: Sequence[str], limit: int = 20) -> list[tuple[str, int, int]]:
        """Queued trials of ``campaigns`` grouped by what placement reads (campaign, arm, task,
        task version, task labels), highest priority first: ``(sample trial id, count, priority)``."""
        if not campaigns:
            return []
        rows = self._db.query(
            "SELECT MIN(id) AS sample, COUNT(*) AS n, MAX(priority) AS p FROM trials"  # noqa: S608
            f" WHERE state = 'queued' AND campaign IN ({_in(campaigns)})"
            " GROUP BY campaign, arm, task, task_version, task_labels"
            " ORDER BY p DESC, MIN(created_seq), sample LIMIT ?",
            [*campaigns, limit],
        )
        return [(str(r["sample"]), int(r["n"]), int(r["p"])) for r in rows]

    def active_by_campaign(self) -> dict[str, int]:
        """Leased, running and uploading trials per campaign."""
        rows = self._db.query(
            f"SELECT campaign, COUNT(*) AS n FROM trials WHERE state IN ({_in(ACTIVE_TRIAL_STATES)})"  # noqa: S608
            " AND campaign IS NOT NULL GROUP BY campaign",
            [s.value for s in ACTIVE_TRIAL_STATES],
        )
        return {str(r["campaign"]): int(r["n"]) for r in rows}

    def failure_reasons(self, campaign: str) -> dict[str, int]:
        """Failed trials of a campaign by the reason their last attempt ended."""
        rows = self._db.query(
            "SELECT json_extract(data, '$.history[#-1].reason') AS r, COUNT(*) AS n FROM trials"
            " WHERE campaign = ? AND state = 'failed' GROUP BY r ORDER BY n DESC, r",
            [campaign],
        )
        return {str(r["r"] or "unknown"): int(r["n"]) for r in rows}

    def proposal_counts(self, campaign: str) -> dict[str, int]:
        """Open (unratified) verdict proposals of a campaign, by proposed verdict."""
        rows = self._db.query(
            "SELECT json_extract(data, '$.proposal.verdict') AS v, COUNT(*) AS n FROM trials"
            " WHERE campaign = ? AND json_extract(data, '$.proposal') IS NOT NULL GROUP BY v",
            [campaign],
        )
        return {str(r["v"]): int(r["n"]) for r in rows}

    def contested_proposals(self, campaign: str, limit: int = 10) -> list[Trial]:
        """Trials whose open proposal disagrees with the adapter's classification (a VOID or INFRA
        classification proposed as something else, or an ``ok`` one proposed VOID or INFRA)."""
        rows = self._db.query(
            "SELECT data FROM trials WHERE campaign = ? AND json_extract(data, '$.proposal') IS NOT NULL"
            " AND json_extract(data, '$.classification') IS NOT NULL AND ("
            " (json_extract(data, '$.classification.kind') = 'void'"
            "  AND json_extract(data, '$.proposal.verdict') != 'VOID')"
            " OR (json_extract(data, '$.classification.kind') = 'infra'"
            "  AND json_extract(data, '$.proposal.verdict') != 'INFRA')"
            " OR (json_extract(data, '$.classification.kind') = 'ok'"
            "  AND json_extract(data, '$.proposal.verdict') IN ('VOID', 'INFRA')))"
            # '+ 0': read only the trials with a proposal (index trials_proposal) and sort them, not
            # every trial of the campaign in created_seq order
            " ORDER BY created_seq + 0, id LIMIT ?",
            [campaign, limit],
        )
        return [Trial.model_validate_json(r["data"]) for r in rows]

    def active_by_token(self) -> dict[str | None, int]:
        """Leased, running and uploading trials per launcher token (counted in SQL)."""
        rows = self._db.query(
            "SELECT launcher_token AS token, COUNT(*) AS n FROM trials"  # noqa: S608
            f" WHERE state IN ({_in(ACTIVE_TRIAL_STATES)}) GROUP BY launcher_token",
            [s.value for s in ACTIVE_TRIAL_STATES],
        )
        return {r["token"]: int(r["n"]) for r in rows}

    def observed_peaks(
        self, campaign: str | None, arm: str, task_version: str, limit: int = 200
    ) -> list[int]:
        """The ``resources.mem_peak_bytes`` the worker measured on the latest committed trials of this
        campaign, arm and task version (newest first, at most ``limit``)."""
        rows = self._db.query(
            """SELECT json_extract(data, '$.outcome.metrics."resources.mem_peak_bytes"') AS peak
               FROM trials
               WHERE campaign IS ? AND arm = ? AND task_version = ? AND state = 'committed'
                 AND json_extract(data, '$.outcome.metrics."resources.mem_peak_bytes"') IS NOT NULL
               ORDER BY created_seq DESC LIMIT ?""",
            [campaign, arm, task_version, limit],
        )
        out: list[int] = []
        for row in rows:
            value = row["peak"]
            if isinstance(value, int | float) and not isinstance(value, bool) and value > 0:
                out.append(int(value))
        return out

    def active_count(self, *, host: str | None = None, campaign: str | None = None) -> int:
        clauses = [f"state IN ({_in(ACTIVE_TRIAL_STATES)})"]
        params: list[Any] = [s.value for s in ACTIVE_TRIAL_STATES]
        if host is not None:
            clauses.append("host = ?")
            params.append(host)
        if campaign is not None:
            clauses.append("campaign = ?")
            params.append(campaign)
        row = self._db.query_one("SELECT COUNT(*) AS n FROM trials WHERE " + " AND ".join(clauses), params)  # noqa: S608
        return int(row["n"]) if row else 0

    def counts(self, campaign: str) -> CampaignProgress:
        """Trial counts of a campaign: by state, by verdict (cancelled trials left out) and the
        committed trials still PENDING (``pending_audit``)."""
        out = CampaignProgress()
        for row in self._db.query(
            "SELECT state, verdict, COUNT(*) AS n FROM trials WHERE campaign = ? GROUP BY state, verdict",
            [campaign],
        ):
            n, state, verdict = int(row["n"]), str(row["state"]), str(row["verdict"])
            out.total += n
            out.states[state] = out.states.get(state, 0) + n
            if state != TrialState.CANCELLED.value:
                out.verdicts[verdict] = out.verdicts.get(verdict, 0) + n
            if state == TrialState.COMMITTED.value and verdict == Verdict.PENDING.value:
                out.pending_audit += n
        return out

    # ------------------------------------------------------------------------------ decisions

    def decision(self, decision_id: str) -> Decision | None:
        row = self._db.query_one("SELECT data FROM decisions WHERE id = ?", [decision_id])
        return Decision.model_validate_json(row["data"]) if row else None

    def decisions(self, state: str | None = None, scope: str | None = None) -> list[Decision]:
        clauses: list[str] = []
        params: list[Any] = []
        if state is not None:
            clauses.append("state = ?")
            params.append(state)
        if scope is not None:
            clauses.append("scope = ?")
            params.append(scope)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""  # fixed clauses, values bound
        sql = "SELECT data FROM decisions" + where  # noqa: S608
        return [Decision.model_validate_json(r["data"]) for r in self._db.query(sql + " ORDER BY n", params)]

    def next_decision_number(self) -> int:
        row = self._db.query_one("SELECT COALESCE(MAX(n), 0) AS n FROM decisions")
        return (int(row["n"]) if row else 0) + 1

    # ------------------------------------------------------------------------------ journal

    def last_checkpoint(self, campaign: str | None = None) -> JournalNote | None:
        if campaign is None:
            row = self._db.query_one(
                "SELECT data FROM journal WHERE kind = 'checkpoint' ORDER BY seq DESC LIMIT 1"
            )
        else:
            row = self._db.query_one(
                "SELECT data FROM journal WHERE kind = 'checkpoint' AND campaign = ?"
                " ORDER BY seq DESC LIMIT 1",
                [campaign],
            )
        return JournalNote.model_validate_json(row["data"]) if row else None

    def newer_journal_entry(
        self, user: str, agent_session: str | None, kind: str, campaign: str | None, after: int
    ) -> int | None:
        """The ``seq`` of the first journal entry of ``kind`` (note or checkpoint) that ``user`` wrote
        from ``agent_session`` (``None``: without one) in the scope ``campaign`` (``None``: the global
        journal) after ``seq`` ``after``, or ``None``. It reads the ``journal_kind`` index from
        ``after`` on, so only newer entries are looked at."""
        row = self._db.query_one(
            "SELECT seq FROM journal WHERE kind = ? AND seq > ? AND campaign IS ?"
            " AND json_extract(data, '$.author.user') = ?"
            " AND json_extract(data, '$.author.agent_session') IS ? ORDER BY seq LIMIT 1",
            [kind, after, campaign, user, agent_session],
        )
        return int(row["seq"]) if row else None

    def journal(self, campaign: str | None = None, limit: int = 100) -> list[JournalNote]:
        if campaign is None:
            rows = self._db.query("SELECT data FROM journal ORDER BY seq DESC LIMIT ?", [limit])
        else:
            rows = self._db.query(
                "SELECT data FROM journal WHERE campaign = ? ORDER BY seq DESC LIMIT ?", [campaign, limit]
            )
        return [JournalNote.model_validate_json(r["data"]) for r in rows]

    # ------------------------------------------------------------------------------ work items

    def work(self, item_id: str) -> WorkItem | None:
        row = self._db.query_one("SELECT data FROM work_items WHERE id = ?", [item_id])
        return WorkItem.model_validate_json(row["data"]) if row else None

    def work_items(self, state: WorkState | str | None = None, limit: int = 1000) -> list[WorkItem]:
        if state is None:
            rows = self._db.query("SELECT data FROM work_items ORDER BY created_seq LIMIT ?", [limit])
        else:
            rows = self._db.query(
                "SELECT data FROM work_items WHERE state = ? ORDER BY created_seq LIMIT ?",
                [WorkState(state).value, limit],
            )
        return [WorkItem.model_validate_json(r["data"]) for r in rows]

    def avoiding(self, host_id: str) -> int:
        """Queued trials kept away from ``host_id`` (``Trial.avoid``; the entry may have lapsed)."""
        row = self._db.query_one(
            "SELECT COUNT(*) AS n FROM trials WHERE state = 'queued'"
            " AND instr(json_extract(data, '$.avoid'), ?) > 0",
            [f'"{host_id}"'],
        )
        return int(row["n"]) if row is not None else 0

    def open_work(self, limit: int = 1000) -> list[WorkItem]:
        """Open items in claim order: priority (high first), then age."""
        rows = self._db.query(
            "SELECT data FROM work_items WHERE state = 'open' ORDER BY priority DESC, created_seq LIMIT ?",
            [limit],
        )
        return [WorkItem.model_validate_json(r["data"]) for r in rows]

    # ------------------------------------------------------------------------------ accounts

    def account(self, name: str) -> Account | None:
        row = self._db.query_one("SELECT data FROM accounts WHERE name = ?", [name])
        return Account.model_validate_json(row["data"]) if row else None

    def accounts(self) -> list[Account]:
        return [
            Account.model_validate_json(r["data"])
            for r in self._db.query("SELECT data FROM accounts ORDER BY name")
        ]

    # ------------------------------------------------------------------------------ hosts

    def _with_seen(self, host: Host) -> Host:
        row = self._db.query_one("SELECT last_seen FROM host_seen WHERE host = ?", [host.id])
        return host.model_copy(update={"last_seen": parse_ts(row["last_seen"])}) if row else host

    def host(self, host_id: str) -> Host | None:
        row = self._db.query_one("SELECT data FROM hosts WHERE id = ?", [host_id])
        return self._with_seen(Host.model_validate_json(row["data"])) if row else None

    def require_host(self, host_id: str) -> Host:
        host = self.host(host_id)
        if host is None:
            raise NotFound("host", host_id)
        return host

    def host_by_name(self, name: str) -> Host | None:
        row = self._db.query_one("SELECT data FROM hosts WHERE name = ?", [name])
        return self._with_seen(Host.model_validate_json(row["data"])) if row else None

    def hosts(self) -> list[Host]:
        return [
            self._with_seen(Host.model_validate_json(r["data"]))
            for r in self._db.query("SELECT data FROM hosts ORDER BY name")
        ]

    # ------------------------------------------------------------------------------ policies

    def policy(self, name: str) -> tuple[Policy, str] | None:
        row = self._db.query_one("SELECT data, origin FROM policies WHERE name = ?", [name])
        return (Policy.model_validate_json(row["data"]), str(row["origin"])) if row else None

    def required_problems(self, required: PolicyBindings) -> list[RequiredProblem]:
        """The names ``required`` (config ``policies.required``) binds that fail closed, in hook
        order: not defined for their hook, or last set by someone other than a human owner
        (:func:`policy_writer`). A required binding is the control host's guard over every user's
        campaigns, so content an agent session or a non-owner wrote before the name was listed
        (allowed while it was not required) does not count until a human owner puts it again."""
        wanted = {hook: list(required.for_hook(hook)) for hook in PolicyHook}
        names = sorted({n for listed in wanted.values() for n in listed})
        if not names:
            return []
        sql = f"SELECT data, origin FROM policies WHERE name IN ({_in(names)})"  # noqa: S608
        found: dict[str, tuple[Policy, str]] = {}
        for row in self._db.query(sql, names):
            policy = Policy.model_validate_json(row["data"])
            found[policy.name] = (policy, str(row["origin"]))
        problems: list[RequiredProblem] = []
        for hook, listed in wanted.items():
            for name in listed:
                policy, origin = found.get(name, (None, ""))
                if policy is None or policy.hook is not hook:
                    problems.append(RequiredProblem(hook, name))
                elif (writer := policy_writer(policy, origin)) is not None:
                    problems.append(RequiredProblem(hook, name, writer, policy.version))
        return problems

    def policies(self, names: Sequence[str] | None = None, hook: PolicyHook | None = None) -> list[Policy]:
        clauses: list[str] = []
        params: list[Any] = []
        if names is not None:
            if not names:
                return []
            clauses.append(f"name IN ({_in(names)})")
            params += list(names)
        if hook is not None:
            clauses.append("hook = ?")
            params.append(PolicyHook(hook).value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""  # fixed clauses, values bound
        sql = "SELECT data FROM policies" + where  # noqa: S608
        found = {
            p.name: p
            for p in (
                Policy.model_validate_json(r["data"]) for r in self._db.query(sql + " ORDER BY name", params)
            )
        }
        if names is None:
            return list(found.values())
        return [found[n] for n in names if n in found]

    # ------------------------------------------------------------------------------ task heads

    def task_head(self, task: str) -> dict[str, Any] | None:
        """The task head as the event log has seen it: ``{version, commit, origin, workspace, seq}``."""
        row = self._db.query_one("SELECT * FROM task_heads WHERE task = ?", [task])
        return self._task_head_row(row) if row is not None else None

    def last_task_version_seq(self) -> int:
        """The seq of the newest ``task.version_created`` event (0 when none), from the
        ``events_kind`` index: an import that only relabels a task records one too, without moving
        its head commit."""
        row = self._db.query_one(
            "SELECT MAX(seq) AS seq FROM events WHERE kind = ?", [EventKind.TASK_VERSION_CREATED.value]
        )
        return int(row["seq"]) if row is not None and row["seq"] is not None else 0

    def task_heads(self) -> dict[str, dict[str, Any]]:
        return {row["task"]: self._task_head_row(row) for row in self._db.query("SELECT * FROM task_heads")}

    @staticmethod
    def _task_head_row(row: Any) -> dict[str, Any]:
        return {
            "version": row["version"],
            "commit": row["commit_id"],
            "origin": row["origin"],
            "workspace": row["workspace"],
            "seq": int(row["seq"]),
        }

    # ------------------------------------------------------------------------------ workspaces

    def workspace(self, ws_id: str) -> tuple[Workspace, bool] | None:
        row = self._db.query_one("SELECT data, closed FROM workspaces WHERE id = ?", [ws_id])
        return (Workspace.model_validate_json(row["data"]), bool(row["closed"])) if row else None

    def open_workspaces(self, task: str | None = None) -> list[Workspace]:
        if task is None:
            rows = self._db.query("SELECT data FROM workspaces WHERE closed = 0 ORDER BY id")
        else:
            rows = self._db.query(
                "SELECT data FROM workspaces WHERE closed = 0 AND task = ? ORDER BY id", [task]
            )
        return [Workspace.model_validate_json(r["data"]) for r in rows]
