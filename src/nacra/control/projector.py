"""Projections: the current state derived from the event log.

:class:`Projector` is the only code that writes projection tables. The event log calls
:meth:`Projector.apply` for every appended event inside the same transaction, and
:meth:`Projector.rebuild` replays the whole log into empty tables. Handlers read only the event and the
projections (never the clock, random ids or other stores), so a rebuild reproduces the live tables
exactly; that property is checked by a test rather than relied on at runtime.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from nacra.control import kinds as ck
from nacra.control.db import PROJECTION_TABLES, SPEND_BACKFILL_KEY, Database, dumps, recorded_cost
from nacra.control.eventlog import event_from_row
from nacra.control.reconciler import build_trial_spec, entry_task_resources

if TYPE_CHECKING:
    from nacra.control.repo import TrialParseCache
from nacra.core.bundle import BundleRef
from nacra.core.clock import format_ts, parse_ts
from nacra.core.events import EventKind as K
from nacra.core.ids import parse_decision_id
from nacra.core.models import (
    Account,
    AttemptRecord,
    CampaignSpec,
    Classification,
    Decision,
    DecisionState,
    Event,
    EvidenceKind,
    Host,
    HostFacts,
    HostState,
    JournalNote,
    Outcome,
    Plan,
    Policy,
    Principal,
    TokenInfo,
    Trial,
    TrialPhase,
    TrialState,
    User,
    VerdictRecord,
    WorkItem,
    Workspace,
    WorkState,
)

__all__ = ["Projector", "apply_verdict_record"]

Handler = Callable[[sqlite3.Connection, Event], None]


def apply_verdict_record(trial: Trial, record: VerdictRecord) -> Trial:
    """A ratified record sets the verdict (and the reward, only for GENUINE_*); a proposal is kept
    on the trial until it is ratified or replaced."""
    if record.ratified:
        reward = record.reward if record.verdict.carries_reward else None
        return trial.model_copy(
            update={
                "verdict": record.verdict,
                "verdict_by": record.ratified_by,
                "reward": reward,
                "proposal": None,
            }
        )
    return trial.model_copy(update={"proposal": record})


def _note_policy_versions(record: dict[str, Any], spec: CampaignSpec) -> None:
    """Number the policy versions applied to each arm (``record["policy_seq"]``, by arm name):
    ``{"version": v, "seq": n}``, ``n`` 1 for an arm's first version and one more at each change.
    An arm that drops its version keeps its last entry, so a later version continues the count."""
    seqs: dict[str, dict[str, Any]] = record.setdefault("policy_seq", {})
    for arm in spec.arms:
        if arm.policy_version is None:
            continue
        last = seqs.get(arm.name)
        if last is None:
            seqs[arm.name] = {"version": arm.policy_version, "seq": 1}
        elif last["version"] != arm.policy_version:
            seqs[arm.name] = {"version": arm.policy_version, "seq": int(last["seq"]) + 1}
    if not seqs:
        del record["policy_seq"]


class Projector:
    def __init__(self, *, trial_cache: TrialParseCache | None = None) -> None:
        self._trial_cache = trial_cache
        self._handlers: dict[str, Handler] = {
            ck.USER_CREATED: self._user_created,
            ck.TOKEN_CREATED: self._token_created,
            ck.TOKEN_REVOKED: self._token_revoked,
            K.SYSTEM_PAUSED: self._system_paused,
            K.SYSTEM_RESUMED: self._system_resumed,
            K.CAMPAIGN_PLANNED: self._campaign_planned,
            K.PLAN_APPROVED: self._plan_approved,
            K.CAMPAIGN_APPLIED: self._campaign_applied,
            K.CAMPAIGN_DECIDED: self._campaign_decided,
            K.TRIAL_LEASED: self._trial_leased,
            K.TRIAL_PHASE: self._trial_phase,
            K.TRIAL_COMMITTED: self._trial_committed,
            K.TRIAL_REQUEUED: self._trial_requeued,
            K.TRIAL_FAILED: self._trial_failed,
            K.TRIAL_QUARANTINED: self._trial_quarantined,
            K.TRIAL_CANCELLED: self._trial_cancelled,
            K.VERDICT_PROPOSED: self._verdict_record,
            K.VERDICT_RATIFIED: self._verdict_record,
            K.VERDICT_STALE: self._stale_records,
            K.TASK_VERSION_CREATED: self._task_version_created,
            K.WORKSPACE_OPENED: self._workspace_opened,
            K.WORKSPACE_COMMITTED: self._workspace_committed,
            K.WORKSPACE_CLOSED: self._workspace_closed,
            K.WORKSPACE_REBASED: self._workspace_rebased,
            K.POLICY_SET: self._policy_set,
            K.DECISION_PROPOSED: self._decision_proposed,
            K.DECISION_RATIFIED: self._decision_ratified,
            K.DECISION_REJECTED: self._decision_rejected,
            K.WORK_CREATED: self._work_created,
            K.WORK_CLAIMED: self._work_claimed,
            K.WORK_RELEASED: self._work_released,
            K.WORK_COMPLETED: self._work_completed,
            K.JOURNAL_NOTE: self._journal,
            K.JOURNAL_CHECKPOINT: self._journal,
            K.HOST_REGISTERED: self._host_registered,
            K.HOST_FACTS: self._host_facts,
            K.HOST_DRAINING: self._host_state,
            K.HOST_RESUMED: self._host_state,
            K.HOST_OFFLINE: self._host_state,
            K.HOST_ONLINE: self._host_state,
            K.HOST_FORGOTTEN: self._host_forgotten,
            K.ACCOUNT_SET: self._account_set,
            K.ACCOUNT_COOLDOWN: self._account_cooldown_event,
        }

    # ------------------------------------------------------------------------------ entry points

    def apply(self, conn: sqlite3.Connection, event: Event) -> None:
        handler = self._handlers.get(event.kind)
        if handler is not None:
            handler(conn, event)

    def rebuild(self, db: Database) -> int:
        """Empty every projection table and replay the whole log. Returns the number of events."""
        with db.tx() as conn:
            for table in PROJECTION_TABLES:
                conn.execute(f"DELETE FROM {table}")  # noqa: S608 (fixed table names)
            count = 0
            for row in conn.execute("SELECT * FROM events ORDER BY seq").fetchall():
                self.apply(conn, event_from_row(row))
                count += 1
        return count

    def backfill_spend(self, db: Database) -> int:
        """Fill ``token_spend`` from the attempt-ending events of the log, for a database created
        before the table existed (the projector keeps it from then on). Returns the rows written."""
        kinds = (K.TRIAL_COMMITTED.value, K.TRIAL_REQUEUED.value, K.TRIAL_FAILED.value)
        with db.tx() as conn:
            conn.execute("DELETE FROM token_spend")
            rows = conn.execute("SELECT * FROM events WHERE kind IN (?, ?, ?) ORDER BY seq", kinds).fetchall()
            written = 0
            for row in rows:
                event = event_from_row(row)
                trial = self.load_trial(conn, event.subject or "")
                if trial is not None:
                    written += self._spend(conn, event, trial)
            conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, '1') ON CONFLICT(key) DO UPDATE SET value = '1'",
                (SPEND_BACKFILL_KEY,),
            )
        return written

    # ------------------------------------------------------------------------------ row helpers

    @staticmethod
    def reported_cost(event: Event) -> float | None:
        """The cost an attempt-ending event reports (``outcome.metrics.cost_usd`` of the committed
        outcome, or of the ended attempt's record for ``trial.requeued`` and ``trial.failed``; an
        explicit retry's ``trial.requeued`` ends no attempt), when it is a positive finite number;
        a cost above :data:`~nacra.control.db.COST_USD_MAX` is that bound (the commit's outcome
        warnings name the reported value)."""
        data = event.data
        if event.kind == K.TRIAL_COMMITTED:
            outcome = data.get("outcome")
        elif "retry" in data:
            return None
        else:
            outcome = (data.get("record") or {}).get("outcome")
        usd = ((outcome or {}).get("metrics") or {}).get("cost_usd")
        return recorded_cost(usd)

    def _spend(self, conn: sqlite3.Connection, event: Event, trial: Trial) -> int:
        """Record the cost an attempt-ending event reports in ``token_spend`` (for the launcher
        token's ``max_usd_per_day``). Returns the rows written (0 or 1)."""
        usd = self.reported_cost(event)
        if usd is None:
            return 0
        conn.execute(
            "INSERT OR REPLACE INTO token_spend(seq, ts, trial, token, nano_usd) VALUES (?,?,?,?,?)",
            (event.seq, format_ts(event.ts), trial.id, trial.launched_by.token_id, round(usd * 1e9)),
        )
        return 1

    @staticmethod
    def _json(model: Any) -> str:
        return dumps(model.model_dump(mode="json"))

    def load_trial(self, conn: sqlite3.Connection, trial_id: str) -> Trial | None:
        row = conn.execute("SELECT data FROM trials WHERE id = ?", (trial_id,)).fetchone()
        if not row:
            return None
        raw = str(row["data"])
        if self._trial_cache is not None:
            return self._trial_cache.parse(trial_id, raw)
        return Trial.model_validate_json(raw)

    def _save_trial(self, conn: sqlite3.Connection, trial: Trial, event: Event, **cols: Any) -> Trial:
        trial = trial.model_copy(update={"version": trial.version + 1, "updated_at": event.ts})
        trial._reward_only_when_genuine()
        raw = self._json(trial)
        sets = ["data = ?", "state = ?", "verdict = ?", "host = ?"]
        params: list[Any] = [raw, trial.state.value, trial.verdict.value, trial.host]
        for name, value in cols.items():
            sets.append(f"{name} = ?")
            params.append(value)
        if trial.state is TrialState.QUEUED:  # a queued trial has its campaign's current priority
            sets.append(
                "priority = COALESCE((SELECT json_extract(c.data, '$.spec.priority') FROM campaigns c"
                " WHERE c.name = trials.campaign), priority)"
            )
        conn.execute(f"UPDATE trials SET {', '.join(sets)} WHERE id = ?", (*params, trial.id))  # noqa: S608
        if self._trial_cache is not None:
            self._trial_cache.put(trial.id, raw, trial)
        return trial

    def _cooldown(self, conn: sqlite3.Connection, event: Event, cooldown: dict[str, Any] | None) -> None:
        if not cooldown:
            return
        row = conn.execute("SELECT data FROM accounts WHERE name = ?", (cooldown["account"],)).fetchone()
        if row is None:
            return
        account = Account.model_validate_json(row["data"])
        account = account.model_copy(
            update={"cooldown_until": parse_ts(cooldown["until"]), "version": account.version + 1}
        )
        account = Account.model_validate(account.model_dump())
        conn.execute("UPDATE accounts SET data = ? WHERE name = ?", (self._json(account), account.name))

    # ------------------------------------------------------------------------------ users/tokens

    def _user_created(self, conn: sqlite3.Connection, event: Event) -> None:
        user = User.model_validate(event.data["user"])
        conn.execute("INSERT INTO users(id, data) VALUES (?, ?)", (user.id, self._json(user)))

    def _token_created(self, conn: sqlite3.Connection, event: Event) -> None:
        info = TokenInfo.model_validate(event.data["token"])
        conn.execute(
            "INSERT INTO tokens(id, user, secret_hash, data) VALUES (?,?,?,?)",
            (info.id, info.user, info.secret_hash, self._json(info)),
        )

    def _token_revoked(self, conn: sqlite3.Connection, event: Event) -> None:
        """The token and the tokens derived from it (``subtree``: its children, listed in the event)."""
        for token_id in [event.data["token"], *event.data.get("subtree", [])]:
            row = conn.execute("SELECT data FROM tokens WHERE id = ?", (token_id,)).fetchone()
            if row is None:
                continue
            info = TokenInfo.model_validate_json(row["data"]).model_copy(update={"revoked": True})
            conn.execute("UPDATE tokens SET data = ? WHERE id = ?", (self._json(info), info.id))

    # ------------------------------------------------------------------------------ system

    def _system_paused(self, conn: sqlite3.Connection, event: Event) -> None:
        value = {
            "paused": True,
            "reason": event.data.get("reason", ""),
            "by": event.principal.model_dump(mode="json"),
            "seq": event.seq,
        }
        conn.execute(
            "INSERT INTO system(key, value) VALUES ('paused', ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (dumps(value),),
        )

    def _system_resumed(self, conn: sqlite3.Connection, event: Event) -> None:
        value = {
            "paused": False,
            "reason": "",
            "by": event.principal.model_dump(mode="json"),
            "seq": event.seq,
        }
        conn.execute(
            "INSERT INTO system(key, value) VALUES ('paused', ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (dumps(value),),
        )

    # ------------------------------------------------------------------------------ campaigns

    def _insert_plan(self, conn: sqlite3.Connection, event: Event) -> None:
        plan = Plan.model_validate(event.data["plan"])
        conn.execute(
            "INSERT OR IGNORE INTO plans(id, campaign, spec, entries, data) VALUES (?,?,?,?,?)",
            (
                plan.id,
                plan.campaign,
                dumps(event.data["spec"]),
                dumps(event.data.get("entries") or []),
                self._json(plan),
            ),
        )

    @staticmethod
    def _prune_plans(conn: sqlite3.Connection, event: Event) -> None:
        """Drop stored plans that expired before the cutoff the event carries (the service sets it
        from ``limits.op_id_retention_days``), so a rebuild prunes exactly what the live run did."""
        cutoff = event.data.get("prune_plans_before")
        if cutoff:
            conn.execute(
                "DELETE FROM plans WHERE julianday(json_extract(data, '$.expires_at')) < julianday(?)",
                (cutoff,),
            )

    def _campaign_planned(self, conn: sqlite3.Connection, event: Event) -> None:
        self._prune_plans(conn, event)
        self._insert_plan(conn, event)

    def _update_plan(self, conn: sqlite3.Connection, plan_id: str, **update: Any) -> None:
        row = conn.execute("SELECT data FROM plans WHERE id = ?", (plan_id,)).fetchone()
        if row is None:
            return
        plan = Plan.model_validate_json(row["data"]).model_copy(update=update)
        plan = Plan.model_validate(plan.model_dump())
        conn.execute("UPDATE plans SET data = ? WHERE id = ?", (self._json(plan), plan_id))

    def _plan_approved(self, conn: sqlite3.Connection, event: Event) -> None:
        self._update_plan(conn, event.data["plan_id"], approved_by=event.principal)

    def _campaign_applied(self, conn: sqlite3.Connection, event: Event) -> None:
        spec = CampaignSpec.model_validate(event.data["spec"])
        launched_by = Principal.model_validate(event.data["launched_by"])
        row = conn.execute("SELECT data FROM campaigns WHERE name = ?", (spec.name,)).fetchone()
        if row is None:
            record = {
                "name": spec.name,
                "spec": spec.model_dump(mode="json"),
                "spec_hash": spec.spec_hash(),
                "created_by": launched_by.model_dump(mode="json"),
                "created_at": format_ts(event.ts),
                "updated_at": format_ts(event.ts),
                "version": 1,
            }
            _note_policy_versions(record, spec)
            conn.execute(
                "INSERT INTO campaigns(name, decided, data) VALUES (?, '{}', ?)", (spec.name, dumps(record))
            )
        else:
            record = json.loads(row["data"])
            record.update(
                spec=spec.model_dump(mode="json"),
                spec_hash=spec.spec_hash(),
                updated_at=format_ts(event.ts),
                version=int(record["version"]) + 1,
            )
            _note_policy_versions(record, spec)
            conn.execute("UPDATE campaigns SET data = ? WHERE name = ?", (dumps(record), spec.name))
            # A re-applied priority reaches the campaign's queued trials (a trial queued again later
            # takes it too: _save_trial); running and ended trials keep theirs (INTERFACES section 4).
            conn.execute(
                "UPDATE trials SET priority = ? WHERE campaign = ? AND state = ? AND priority != ?",
                (spec.priority, spec.name, TrialState.QUEUED.value, spec.priority),
            )
        for entry in event.data["trials"]:
            trial_spec = build_trial_spec(
                spec,
                spec.arm(entry["arm"]),
                task=entry["task"],
                task_version=entry["task_version"],
                dep_key=entry["dep_key"],
                kind=EvidenceKind(entry["kind"]),
                index=entry["index"],
                task_resources=entry_task_resources(entry),
            )
            trial = Trial(
                id=entry["id"],
                spec=trial_spec,
                key=entry["key"],
                launched_by=launched_by,
                created_at=event.ts,
                updated_at=event.ts,
            )
            conn.execute(
                "INSERT INTO trials(id, key, campaign, arm, task, kind, state, verdict, host, priority,"
                " created_seq, task_labels, task_version, launcher, launcher_token, data)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    trial.id,
                    trial.key,
                    spec.name,
                    trial_spec.arm,
                    trial_spec.task,
                    trial_spec.kind.value,
                    trial.state.value,
                    trial.verdict.value,
                    None,
                    spec.priority,
                    event.seq,
                    dumps(entry.get("labels") or {}),
                    trial_spec.task_version,
                    launched_by.user,
                    launched_by.token_id,
                    self._json(trial),
                ),
            )
        self._cancel(conn, event, event.data.get("cancelled", []), "campaign.applied")
        self._prune_plans(conn, event)
        if event.data.get("plan"):
            self._insert_plan(conn, event)  # a plan applied without a dry run is recorded too
        if event.data.get("plan_id"):
            self._update_plan(conn, event.data["plan_id"], applied=True)

    def _campaign_decided(self, conn: sqlite3.Connection, event: Event) -> None:
        name = event.campaign or event.data["campaign"]
        row = conn.execute("SELECT decided FROM campaigns WHERE name = ?", (name,)).fetchone()
        if row is not None:
            decided = json.loads(row["decided"])
            decided[event.data["task"]] = event.data.get("qualified")
            conn.execute("UPDATE campaigns SET decided = ? WHERE name = ?", (dumps(decided), name))
        self._cancel(conn, event, event.data.get("cancelled", []), "stop_when")

    # ------------------------------------------------------------------------------ trials

    def _cancel(self, conn: sqlite3.Connection, event: Event, ids: list[str], reason: str) -> None:
        for trial_id in ids:
            trial = self.load_trial(conn, trial_id)
            if trial is None or trial.terminal:
                continue
            trial = trial.model_copy(update={"state": TrialState.CANCELLED, "phase": None})
            self._save_trial(conn, trial, event, account_lease=None)

    def _trial_leased(self, conn: sqlite3.Connection, event: Event) -> None:
        trial = self.load_trial(conn, event.subject or "")
        if trial is None:
            return
        d = event.data
        trial = trial.model_copy(
            update={
                "state": TrialState.LEASED,
                "phase": None,
                "host": d["host"],
                "lease_id": d["lease_id"],
                "lease_epoch": d["epoch"],
                "attempt": d["attempt"],
                "account": d.get("account"),
                "not_before": None,
                # the arm's policy version when leased (absent: the arm has none, or an older nacrad)
                "policy_version": d.get("policy_version"),
                "policy_seq": d.get("policy_seq"),
            }
        )
        self._save_trial(conn, trial, event, account_lease=d.get("account_lease_id"))

    def _trial_phase(self, conn: sqlite3.Connection, event: Event) -> None:
        trial = self.load_trial(conn, event.subject or "")
        if trial is None:
            return
        update: dict[str, Any] = {"phase": TrialPhase(event.data["phase"])}
        if event.data.get("state"):
            update["state"] = TrialState(event.data["state"])
        self._save_trial(conn, trial.model_copy(update=update), event)

    def _trial_committed(self, conn: sqlite3.Connection, event: Event) -> None:
        trial = self.load_trial(conn, event.subject or "")
        if trial is None:
            return
        d = event.data
        trial = trial.model_copy(
            update={
                "state": TrialState.COMMITTED,
                "phase": None,
                "outcome": Outcome.model_validate(d["outcome"]),
                "outcome_warnings": list(d.get("outcome_warnings") or []),
                "classification": Classification.model_validate(d["classification"]),
                "bundle": BundleRef.model_validate(d["bundle"]),
                "facts_digest": d["facts_digest"],
                "adapter_lock": d.get("adapter_lock"),
                "transforms": list(d.get("transforms") or []),
                "committed_at": trial.committed_at or event.ts,
            }
        )
        if d.get("record"):
            trial = apply_verdict_record(trial, VerdictRecord.model_validate(d["record"]))
        self._save_trial(conn, trial, event, account_lease=None)
        self._spend(conn, event, trial)
        self._cooldown(conn, event, d.get("cooldown"))
        self._stale_records(conn, event, reopen=False)  # evidence of a task that moved while it ran

    def _end_attempt(self, trial: Trial, event: Event) -> Trial:
        record = event.data.get("record")
        history = list(trial.history)
        if record:
            history.append(AttemptRecord.model_validate(record))
        return trial.model_copy(update={"history": history})

    def _trial_requeued(self, conn: sqlite3.Connection, event: Event) -> None:
        if "retry" in event.data:
            self._trial_retried(conn, event)
            return
        trial = self.load_trial(conn, event.subject or "")
        if trial is None:
            return
        update: dict[str, Any] = {}
        # a host-local release, counted or not (a counted one carries attempt_base unchanged): backed
        # off and the host avoided; an uncounted one also keeps its attempt budget
        if "attempt_base" in event.data:
            avoid = {h: t for h, t in trial.avoid.items() if t > event.ts}
            avoid.update({h: parse_ts(t) for h, t in (event.data.get("avoid") or {}).items()})
            update = {
                "attempt_base": event.data["attempt_base"],
                "not_before": parse_ts(event.data["not_before"]) if event.data.get("not_before") else None,
                "avoid": avoid,
            }
        trial = self._end_attempt(trial, event).model_copy(
            update={
                **update,
                "state": TrialState.QUEUED,
                "attempt": event.data["attempt"],
                "phase": None,
                "host": None,
                "lease_id": None,
                "lease_epoch": None,
                "account": None,
                "outcome": None,
                "outcome_warnings": [],
                "classification": None,
                "bundle": None,
                "facts_digest": None,
                "adapter_lock": None,
                "transforms": [],
            }
        )
        self._save_trial(conn, trial, event, account_lease=None)
        self._spend(conn, event, trial)
        self._cooldown(conn, event, event.data.get("cooldown"))

    @staticmethod
    def _ended_verdict(trial: Trial, event: Event) -> Trial:
        """The outcome-derived verdict record a failed or quarantined trial carries (a proposal,
        or ratified by a confirm policy)."""
        record = event.data.get("verdict")
        return apply_verdict_record(trial, VerdictRecord.model_validate(record)) if record else trial

    def _trial_failed(self, conn: sqlite3.Connection, event: Event) -> None:
        trial = self.load_trial(conn, event.subject or "")
        if trial is None:
            return
        update: dict[str, Any] = {"state": TrialState.FAILED, "phase": None}
        if event.data.get("classification"):
            update["classification"] = Classification.model_validate(event.data["classification"])
        trial = self._end_attempt(trial, event).model_copy(update=update)
        self._save_trial(conn, self._ended_verdict(trial, event), event, account_lease=None)
        self._spend(conn, event, trial)
        self._cooldown(conn, event, event.data.get("cooldown"))

    def _trial_quarantined(self, conn: sqlite3.Connection, event: Event) -> None:
        trial = self.load_trial(conn, event.subject or "")
        if trial is None:
            return
        trial = self._end_attempt(trial, event).model_copy(
            update={"state": TrialState.QUARANTINED, "phase": None}
        )
        self._save_trial(conn, self._ended_verdict(trial, event), event, account_lease=None)

    def _trial_retried(self, conn: sqlite3.Connection, event: Event) -> None:
        """``trial.requeued`` of an explicit retry: each failed (or quarantined) trial gets a new
        attempt with a fresh attempt budget; its history keeps the ended attempts, its open proposal
        is dropped and an INFRA verdict returns to PENDING (the record travels in the event). A
        committed trial with an ``infra`` classification is retried when its entry carries the
        committed attempt (``record``), which joins the history."""
        for entry in event.data["retry"]:
            trial = self.load_trial(conn, entry["id"])
            if trial is None:
                continue
            if entry.get("record") and trial.state is TrialState.COMMITTED:
                history = [*trial.history, AttemptRecord.model_validate(entry["record"])]
                trial = trial.model_copy(update={"history": history})
            elif trial.state not in (TrialState.FAILED, TrialState.QUARANTINED):
                continue
            trial = trial.model_copy(
                update={
                    "state": TrialState.QUEUED,
                    "attempt": entry["attempt"],
                    "attempt_base": entry["attempt_base"],
                    "phase": None,
                    "host": None,
                    "lease_id": None,
                    "lease_epoch": None,
                    "account": None,
                    "outcome": None,
                    "outcome_warnings": [],
                    "classification": None,
                    "bundle": None,
                    "facts_digest": None,
                    "adapter_lock": None,
                    "transforms": [],
                    "proposal": None,
                    "not_before": None,
                    "avoid": {},
                }
            )
            if entry.get("verdict"):
                trial = apply_verdict_record(trial, VerdictRecord.model_validate(entry["verdict"]))
            self._save_trial(conn, trial, event, account_lease=None)

    def _trial_cancelled(self, conn: sqlite3.Connection, event: Event) -> None:
        self._cancel(conn, event, list(event.data.get("ids", [])), event.data.get("reason", ""))

    # ------------------------------------------------------------------------------ verdicts

    def _apply_record(self, conn: sqlite3.Connection, event: Event, data: dict[str, Any]) -> Trial | None:
        record = VerdictRecord.model_validate(data)
        trial = self.load_trial(conn, record.trial)
        if trial is None:
            return None
        return self._save_trial(conn, apply_verdict_record(trial, record), event)

    def _verdict_record(self, conn: sqlite3.Connection, event: Event) -> None:
        """The record, then the STALE records it owes (a GENUINE_* ratified for a task that moved)."""
        self._apply_record(conn, event, event.data["record"])
        self._stale_records(conn, event, reopen=False)

    def _stale_records(self, conn: sqlite3.Connection, event: Event, *, reopen: bool = True) -> None:
        """Apply the STALE records the event carries. ``reopen`` (a head move: ``task.version_created``,
        ``workspace.committed``, ``verdict.stale``): a ``stop_when`` decision expires with its
        evidence, so each campaign that had evidence of a task invalidated forgets its decision for
        that task. A re-apply then plans the new version and ``stop_when`` is evaluated again on its
        verdicts. (The STALE record of a trial ratified after the move never counted, so its event
        reopens nothing.)"""
        reopened: dict[str, set[str]] = {}
        for data in event.data.get("stale", []):
            trial = self._apply_record(conn, event, data)
            if reopen and trial is not None and trial.spec.campaign:
                reopened.setdefault(trial.spec.campaign, set()).add(trial.spec.task)
        for campaign, tasks in sorted(reopened.items()):
            row = conn.execute("SELECT decided FROM campaigns WHERE name = ?", (campaign,)).fetchone()
            if row is None:
                continue
            decided = json.loads(row["decided"])
            kept = {task: q for task, q in decided.items() if task not in tasks}
            if kept != decided:
                conn.execute("UPDATE campaigns SET decided = ? WHERE name = ?", (dumps(kept), campaign))

    @staticmethod
    def _task_head(
        conn: sqlite3.Connection,
        event: Event,
        task: str,
        version: str,
        commit: str | None,
        origin: str,
        workspace: str | None = None,
    ) -> None:
        conn.execute(
            "INSERT INTO task_heads(task, version, commit_id, origin, workspace, seq) VALUES (?,?,?,?,?,?)"
            " ON CONFLICT(task) DO UPDATE SET version = excluded.version, commit_id = excluded.commit_id,"
            " origin = excluded.origin, workspace = excluded.workspace, seq = excluded.seq",
            (task, version, commit, origin, workspace, event.seq),
        )

    def _task_version_created(self, conn: sqlite3.Connection, event: Event) -> None:
        data = event.data
        if data.get("version"):
            self._task_head(
                conn, event, data["task"], data["version"], data.get("commit"), data.get("origin", "import")
            )
        self._stale_records(conn, event)

    # ------------------------------------------------------------------------------ workspaces

    def _workspace_opened(self, conn: sqlite3.Connection, event: Event) -> None:
        ws = Workspace.model_validate(event.data["workspace"])
        conn.execute(
            "INSERT INTO workspaces(id, task, closed, data) VALUES (?,?,0,?)",
            (ws.id, ws.task, self._json(ws)),
        )

    def _workspace_committed(self, conn: sqlite3.Connection, event: Event) -> None:
        commit = event.data["commit"]
        row = conn.execute("SELECT data FROM workspaces WHERE id = ?", (commit["workspace"],)).fetchone()
        if row is not None:
            ws = Workspace.model_validate_json(row["data"]).model_copy(
                update={"base_commit": commit["commit"], "base_version": commit["version"]}
            )
            conn.execute("UPDATE workspaces SET data = ? WHERE id = ?", (self._json(ws), ws.id))
        if commit["version"] != commit["previous_version"]:  # the head moved
            task, version, head = commit["task"], commit["version"], commit["commit"]
            self._task_head(conn, event, task, version, head, "workspace", commit["workspace"])
        self._stale_records(conn, event)

    def _workspace_rebased(self, conn: sqlite3.Connection, event: Event) -> None:
        moved = Workspace.model_validate(event.data["rebase"]["workspace"])
        row = conn.execute("SELECT data FROM workspaces WHERE id = ?", (moved.id,)).fetchone()
        if row is not None:
            ws = Workspace.model_validate_json(row["data"]).model_copy(
                update={"base_commit": moved.base_commit, "base_version": moved.base_version}
            )
            conn.execute("UPDATE workspaces SET data = ? WHERE id = ?", (self._json(ws), ws.id))

    def _workspace_closed(self, conn: sqlite3.Connection, event: Event) -> None:
        conn.execute("UPDATE workspaces SET closed = 1 WHERE id = ?", (event.data["workspace"],))

    # ------------------------------------------------------------------------------ policies

    def _policy_set(self, conn: sqlite3.Connection, event: Event) -> None:
        policy = Policy.model_validate(event.data["policy"])
        conn.execute(
            "INSERT INTO policies(name, hook, origin, data) VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE"
            " SET hook = excluded.hook, origin = excluded.origin, data = excluded.data",
            (policy.name, policy.hook.value, event.data.get("origin", "api"), self._json(policy)),
        )

    # ------------------------------------------------------------------------------ decisions

    def _decision_proposed(self, conn: sqlite3.Connection, event: Event) -> None:
        decision = Decision.model_validate(event.data["decision"])
        conn.execute(
            "INSERT INTO decisions(id, n, state, scope, data) VALUES (?,?,?,?,?)",
            (
                decision.id,
                parse_decision_id(decision.id),
                decision.state.value,
                decision.scope,
                self._json(decision),
            ),
        )

    def _set_decision(self, conn: sqlite3.Connection, decision: Decision) -> None:
        conn.execute(
            "UPDATE decisions SET state = ?, data = ? WHERE id = ?",
            (decision.state.value, self._json(decision), decision.id),
        )

    def _decision_ratified(self, conn: sqlite3.Connection, event: Event) -> None:
        decision = Decision.model_validate(event.data["decision"])
        self._set_decision(conn, decision)
        if decision.supersedes:
            row = conn.execute("SELECT data FROM decisions WHERE id = ?", (decision.supersedes,)).fetchone()
            if row is not None:
                old = Decision.model_validate_json(row["data"])
                old = old.model_copy(update={"state": DecisionState.SUPERSEDED, "version": old.version + 1})
                self._set_decision(conn, old)

    def _decision_rejected(self, conn: sqlite3.Connection, event: Event) -> None:
        self._set_decision(conn, Decision.model_validate(event.data["decision"]))

    # ------------------------------------------------------------------------------ work items

    def _load_work(self, conn: sqlite3.Connection, item_id: str) -> WorkItem | None:
        row = conn.execute("SELECT data FROM work_items WHERE id = ?", (item_id,)).fetchone()
        return WorkItem.model_validate_json(row["data"]) if row else None

    def _save_work(self, conn: sqlite3.Connection, item: WorkItem, event: Event) -> None:
        item = item.model_copy(update={"version": item.version + 1, "updated_at": event.ts})
        conn.execute(
            "UPDATE work_items SET state = ?, data = ? WHERE id = ?",
            (item.state.value, self._json(item), item.id),
        )

    def _work_created(self, conn: sqlite3.Connection, event: Event) -> None:
        item = WorkItem.model_validate(event.data["item"])
        conn.execute(
            "INSERT INTO work_items(id, kind, state, campaign, priority, created_seq, data)"
            " VALUES (?,?,?,?,?,?,?)",
            (item.id, item.kind, item.state.value, item.campaign, item.priority, event.seq, self._json(item)),
        )

    def _work_claimed(self, conn: sqlite3.Connection, event: Event) -> None:
        item = self._load_work(conn, event.subject or "")
        if item is None:
            return
        item = item.model_copy(
            update={
                "state": WorkState.CLAIMED,
                "claimed_by": event.principal,
                "lease_id": event.data["lease_id"],
                "lease_epoch": event.data.get("epoch"),
            }
        )
        self._save_work(conn, item, event)

    def _work_released(self, conn: sqlite3.Connection, event: Event) -> None:
        item = self._load_work(conn, event.subject or "")
        if item is None or item.state is not WorkState.CLAIMED:
            return
        item = item.model_copy(
            update={"state": WorkState.OPEN, "claimed_by": None, "lease_id": None, "lease_epoch": None}
        )
        self._save_work(conn, item, event)

    def _work_completed(self, conn: sqlite3.Connection, event: Event) -> None:
        item = self._load_work(conn, event.subject or "")
        if item is None:
            return
        state = WorkState.DONE if event.data.get("ok", True) else WorkState.FAILED
        item = item.model_copy(update={"state": state, "result": dict(event.data.get("result") or {})})
        self._save_work(conn, item, event)

    # ------------------------------------------------------------------------------ journal

    def _journal(self, conn: sqlite3.Connection, event: Event) -> None:
        note = JournalNote.model_validate({**event.data["note"], "seq": event.seq})
        conn.execute(
            "INSERT INTO journal(id, campaign, kind, seq, data) VALUES (?,?,?,?,?)",
            (note.id, note.campaign, note.kind, event.seq, self._json(note)),
        )

    # ------------------------------------------------------------------------------ hosts

    def _host_registered(self, conn: sqlite3.Connection, event: Event) -> None:
        host = Host.model_validate(event.data["host"])
        conn.execute(
            "INSERT INTO hosts(id, name, data) VALUES (?,?,?) ON CONFLICT(id) DO UPDATE"
            " SET name = excluded.name, data = excluded.data",
            (host.id, host.name, self._json(host)),
        )
        self._clear_avoid(conn, host.id, event)

    def _host_forgotten(self, conn: sqlite3.Connection, event: Event) -> None:
        """``host_forget``: the host leaves the projection (``host list``, ``brief``, placement), with
        its last contact and the avoid entries of queued trials kept off it."""
        host_id = event.subject or ""
        self._clear_avoid(conn, host_id, event)
        conn.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
        conn.execute("DELETE FROM host_seen WHERE host = ?", (host_id,))

    def _clear_avoid(self, conn: sqlite3.Connection, host_id: str, event: Event) -> None:
        """End the ``Trial.avoid`` entries of ``host_id`` (its worker registered again, or the host
        was resumed: whatever made trials release there may be fixed)."""
        rows = conn.execute(
            "SELECT data FROM trials WHERE state = 'queued' AND instr(json_extract(data, '$.avoid'), ?) > 0",
            (f'"{host_id}"',),
        ).fetchall()
        for row in rows:
            trial = Trial.model_validate_json(row["data"])
            if host_id in trial.avoid:
                avoid = {h: t for h, t in trial.avoid.items() if h != host_id}
                self._save_trial(conn, trial.model_copy(update={"avoid": avoid}), event)

    def _load_host(self, conn: sqlite3.Connection, host_id: str) -> Host | None:
        row = conn.execute("SELECT data FROM hosts WHERE id = ?", (host_id,)).fetchone()
        return Host.model_validate_json(row["data"]) if row else None

    def _save_host(self, conn: sqlite3.Connection, host: Host) -> None:
        host = host.model_copy(update={"version": host.version + 1})
        conn.execute("UPDATE hosts SET data = ? WHERE id = ?", (self._json(host), host.id))

    def _host_facts(self, conn: sqlite3.Connection, event: Event) -> None:
        host = self._load_host(conn, event.subject or "")
        if host is not None:
            self._save_host(
                conn, host.model_copy(update={"facts": HostFacts.model_validate(event.data["facts"])})
            )

    def _host_state(self, conn: sqlite3.Connection, event: Event) -> None:
        """Liveness (``host.offline`` / ``host.online``) and the drain (``host.draining`` /
        ``host.resumed``) are kept apart: draining an offline host leaves it offline, and a host
        that comes back online stays drained. (A ``host.online`` without ``drained``, as older logs
        hold for resumes too, clears the drain.)"""
        host = self._load_host(conn, event.subject or "")
        if host is None:
            return
        drained, state = host.drained, host.state
        if event.kind == K.HOST_DRAINING:
            drained = True
            state = HostState.OFFLINE if host.state is HostState.OFFLINE else HostState.DRAINING
        elif event.kind == K.HOST_RESUMED:
            drained = False
            state = HostState(event.data.get("state") or HostState.ACTIVE.value)
            self._clear_avoid(conn, host.id, event)
        elif event.kind == K.HOST_OFFLINE:
            state = HostState.OFFLINE
        else:  # host.online
            drained = bool(event.data.get("drained", False))
            state = HostState.DRAINING if drained else HostState.ACTIVE
        self._save_host(conn, host.model_copy(update={"state": state, "drained": drained}))

    # ------------------------------------------------------------------------------ accounts

    def _account_set(self, conn: sqlite3.Connection, event: Event) -> None:
        account = Account.model_validate(event.data["account"])
        conn.execute(
            "INSERT INTO accounts(name, owner, data) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE"
            " SET owner = excluded.owner, data = excluded.data",
            (account.name, account.owner, self._json(account)),
        )

    def _account_cooldown_event(self, conn: sqlite3.Connection, event: Event) -> None:
        self._cooldown(conn, event, {"account": event.data["name"], "until": event.data["until"]})
