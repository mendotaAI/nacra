"""Fenced leases on SQLite (implements :class:`~nacra.core.interfaces.LeaseManager`).

A lease is a time-limited claim on one resource (``campaign:<name>``, ``trial:<id>``,
``account:<name>#<slot>``, ``work:<id>``, ``task:<name>``). Every grant of a resource gets
``epoch = previous epoch + 1`` (kept in ``lease_epochs`` even after the lease rows end), and every write
made under a lease presents ``(lease_id, epoch)``. A stale pair (the lease expired, was released, or a
newer grant exists) raises :class:`~nacra.core.errors.LeaseLost`, so a host that wakes up from sleep
cannot report a trial twice.

Lease rows are runtime state (renewals are not events). The control plane records grants, releases and
expiries that change projections as events, and grants one TTL of grace after a restart (a lower bound
of the outage's length to leases longer than a trial lease,
:meth:`SqliteLeaseManager.grant_restart_grace`) and the length of a freeze after one
(:meth:`SqliteLeaseManager.extend_for_pause`). It remembers the latest such outages and the times its
database refused writes, so a worker-fenced release is judged on the outage that fenced it
(:meth:`SqliteLeaseManager.outage_after`) and on the lease's last renewal before its latest gap of a
whole TTL without one (:meth:`SqliteLeaseManager.renewal_before_gap`).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from nacra.control.db import Database, dumps
from nacra.core.clock import Clock, format_ts, parse_ts
from nacra.core.errors import CampaignControlled, Conflict, InvalidRequest, LeaseLost, Unavailable
from nacra.core.events import EventKind
from nacra.core.ids import IdPrefix, new_id
from nacra.core.models import Lease, LeaseKind, Principal

__all__ = [
    "ALIVE_KEY",
    "OUTAGES_KEPT",
    "STOPPED_KEY",
    "Outage",
    "SqliteLeaseManager",
    "earlier_restarts",
    "last_sign_of_life",
    "resource_for",
    "same_holder",
    "same_token",
]

OUTAGES_KEPT = 16
"""How many of the latest restarts and freezes :attr:`SqliteLeaseManager.outages` keeps (the
database keeps as many times it refused writes, :data:`~nacra.control.db.WRITE_OUTAGES_KEPT`)."""

ALIVE_KEY = "alive_at"
"""``meta`` key of the control plane's own liveness tick (:meth:`SqliteLeaseManager.record_alive`):
the sweeper writes the time it last ran, so a restart of a control plane nothing called (one worker,
an idle nacrad) knows when it last ran (:func:`last_sign_of_life`)."""

STOPPED_KEY = "stopped_at"
"""``meta`` key of the time the control plane last stopped cleanly (:meth:`SqliteLeaseManager.record_alive`
with ``stopped``, once nothing else writes): a restart whose last sign of life it is knows its outage
exactly, not only a lower bound of it (:meth:`SqliteLeaseManager.grant_restart_grace`)."""

_PREFIX = {
    LeaseKind.CONTROLLER: "campaign:",
    LeaseKind.TRIAL: "trial:",
    LeaseKind.ACCOUNT: "account:",
    LeaseKind.WORK_ITEM: "work:",
    LeaseKind.TASK_EDIT: "task:",
}


def resource_for(kind: LeaseKind, name: str, slot: int | None = None) -> str:
    """Resource string of a lease kind: ``campaign:<name>``, ``account:<name>#<slot>``, ..."""
    kind = LeaseKind(kind)
    if kind is LeaseKind.ACCOUNT:
        return f"account:{name}#{0 if slot is None else slot}"
    return f"{_PREFIX[kind]}{name}"


_PRINCIPAL_CACHE_MAX = 512
_principal_cache_lock = threading.Lock()
_principal_cache: dict[str, Principal] = {}


def _parse_principal(raw: str) -> Principal:
    with _principal_cache_lock:
        cached = _principal_cache.get(raw)
    if cached is not None:
        return cached
    principal = Principal.model_validate_json(raw)
    with _principal_cache_lock:
        if raw not in _principal_cache and len(_principal_cache) >= _PRINCIPAL_CACHE_MAX:
            _principal_cache.pop(next(iter(_principal_cache)))
        _principal_cache[raw] = principal
    return principal


def _lease_from_row(row: sqlite3.Row) -> Lease:
    return Lease(
        id=row["id"],
        kind=LeaseKind(row["kind"]),
        resource=row["resource"],
        holder=_parse_principal(row["holder"]),
        epoch=row["epoch"],
        ttl_s=row["ttl_s"],
        acquired_at=parse_ts(row["acquired_at"]),
        renewed_at=parse_ts(row["renewed_at"]),
        expires_at=parse_ts(row["expires_at"]),
    )


def _expired_message(lease: Lease, *, swept: bool) -> str:
    """What the holder of ``lease`` is told once it expired: when, that no renewal came within its
    TTL, and (for a trial lease) what happened to the trial (round 11, C19). ``swept``: a sweep
    already expired it (and requeued or failed its trial); otherwise it is only past due and the
    next sweep will (round 11 review)."""
    if lease.kind is LeaseKind.TRIAL:
        after = (
            "; the trial was requeued, or failed when out of attempts"
            if swept
            else "; the trial will be requeued, or failed when out of attempts, by the next sweep"
        )
    else:
        after = "; the resource may be granted to another holder"
    return (
        f"lease {lease.id!r} lost: it expired at {format_ts(lease.expires_at)} "
        f"(no renewal within its {lease.ttl_s:g}s TTL){after}"
    )


def same_holder(a: Principal, b: Principal) -> bool:
    """Same human, same agent session (or both human) and same worker host."""
    return a.user == b.user and a.agent_session == b.agent_session and a.host == b.host


def same_token(a: Principal, b: Principal) -> bool:
    """Same human and the same (sub-)token: the check for writes under a worker's trial lease."""
    return a.user == b.user and a.token_id == b.token_id


@dataclass(frozen=True)
class Outage:
    """A control-plane outage the leases were compensated for (:meth:`SqliteLeaseManager.outage_after`).

    ``kind`` is ``"freeze"`` (the watchdog saw the process not run: ``start`` is ``end`` minus the
    time it can have been frozen), ``"restart"`` (``end`` is the restart; ``start`` is the last sign
    of life the database recorded before it: the newest event, lease renewal or end, host contact or
    liveness tick of the control plane itself, so the outage began at or after it; ``None`` when the
    database recorded none) or ``"writes"``
    (the database refused writes from ``start``, a full disk or a file-size limit, until ``end``,
    its first commit after that, or now while writes still fail: no lease could be renewed)."""

    kind: Literal["freeze", "restart", "writes"]
    start: datetime | None
    end: datetime


def last_sign_of_life(conn: sqlite3.Connection) -> datetime | None:
    """The newest time the database shows the control plane running: the newest event, lease
    renewal, lease end or host contact (heartbeats and lease polls are not events), or its own
    liveness tick (:data:`ALIVE_KEY`, which its sweeper records at most every
    ``leases.heartbeat_s``, so an idle control plane's last run is known too). Read on a restart
    before ``system.started`` is appended: the process stopped at or after it."""
    row = conn.execute(
        "SELECT (SELECT ts FROM events ORDER BY seq DESC LIMIT 1),"
        " (SELECT MAX(renewed_at) FROM leases), (SELECT MAX(ended_at) FROM leases),"
        " (SELECT MAX(last_seen) FROM host_seen), (SELECT value FROM meta WHERE key = ?)",
        (ALIVE_KEY,),
    ).fetchone()
    seen = [parse_ts(str(value)) for value in tuple(row) if value]
    return max(seen) if seen else None


def earlier_restarts(conn: sqlite3.Connection, limit: int = OUTAGES_KEPT) -> list[Outage]:
    """The latest restarts the event log records (oldest first, at most ``limit``): each
    ``system.started`` of a restart that names the last sign of life before it
    (``data.last_activity``, see :meth:`SqliteLeaseManager.grant_restart_grace`). One written by a
    version that did not record it is left out."""
    rows = conn.execute(
        "SELECT ts, data FROM events WHERE kind = ? ORDER BY seq DESC LIMIT ?",
        (EventKind.SYSTEM_STARTED.value, max(0, int(limit))),
    ).fetchall()
    out: list[Outage] = []
    for row in reversed(rows):
        try:
            data = json.loads(row["data"])
            if not isinstance(data, dict) or data.get("restart") is not True or "last_activity" not in data:
                continue
            start = parse_ts(data["last_activity"]) if isinstance(data["last_activity"], str) else None
            out.append(Outage("restart", start, parse_ts(row["ts"])))
        except (TypeError, ValueError):  # not written by this version: not an outage it can judge on
            continue
    return out


def _live_gap(
    renewed_at: datetime, ttl_s: float, gap_renewed_at: object, gap_ended_at: object
) -> datetime | None:
    """A lease's recorded gap (:meth:`SqliteLeaseManager.renew`): the renewal before it, while the
    lease's last renewal ``renewed_at`` is no more than a TTL after the renewal that ended it, else
    ``None`` (a row of an older database that recorded no end has none either)."""
    if not gap_renewed_at or not gap_ended_at:
        return None
    if renewed_at - parse_ts(str(gap_ended_at)) > timedelta(seconds=ttl_s):
        return None
    return parse_ts(str(gap_renewed_at))


class SqliteLeaseManager:
    def __init__(self, db: Database, clock: Clock) -> None:
        self._db = db
        self._clock = clock
        self._outages_lock = threading.Lock()
        self._outages: tuple[Outage, ...] = ()
        self.restart: Outage | None = None
        """This process's own restart (:meth:`grant_restart_grace`): ``system.started`` records its
        start as ``last_activity``, so a later restart knows it too (:func:`earlier_restarts`)."""
        self.restart_credit: timedelta | None = None
        """What :meth:`grant_restart_grace` extended leases longer than a trial lease by: a lower
        bound of the restart's outage (``None``: unknown, each got one TTL)."""

    @property
    def outages(self) -> tuple[Outage, ...]:
        """The latest outages of this control plane that active leases were compensated for (by
        :meth:`grant_restart_grace` or :meth:`extend_for_pause`), oldest first, at most
        :data:`OUTAGES_KEPT`: freezes are kept in memory, restarts are also read back from the event
        log on a restart (so a restart loop does not forget the restart that fenced a lease)."""
        return self._outages

    def _note_outage(self, *outages: Outage) -> None:
        with self._outages_lock:  # each once (a restart reads back the ones it may already know)
            self._outages = tuple(dict.fromkeys((*self._outages, *outages)))[-OUTAGES_KEPT:]

    def outage_after(self, renewed_at: datetime, slack_s: float) -> Outage | None:
        """The recorded outage a lease last renewed at ``renewed_at`` went unrenewed because of: the
        first (by its end) of the recorded restarts, freezes and times the database refused writes
        that ended at or after ``renewed_at`` and began no later than ``slack_s`` after it
        (``release_trial`` passes two heartbeat intervals, and the renewal of
        :meth:`renewal_before_gap`). Its holder may then have fenced itself for that reason, and
        ``release_trial`` does not count such a release. A lease whose holder stopped renewing more
        than ``slack_s`` before every such outage began went unrenewed while the control plane ran,
        so no outage is the reason (``None``). An outage with no known start (a restart of a
        database that recorded nothing) is taken to have begun at once."""
        latest = timedelta(seconds=max(0.0, slack_s))
        for outage in sorted((*self._outages, *self.write_outages()), key=lambda o: o.end):
            if outage.end < renewed_at:
                continue
            if outage.start is not None and outage.start > renewed_at + latest:
                continue
            return outage
        return None

    def write_outages(self) -> list[Outage]:
        """The latest times the database refused writes (:attr:`Database.write_outages`), the
        current one ending now while writes still fail."""
        now = self._clock.now()
        return [Outage("writes", start, now if end is None else end) for start, end in self._db.write_outages]

    def renewal_before_gap(
        self, lease: Lease, now: datetime | None = None, slack_s: float | None = None
    ) -> datetime:
        """The renewal a worker-fenced release of ``lease`` is judged on: its last renewal before its
        latest gap (a whole TTL without a renewal, which restart grace, a freeze extension or the
        compensation for refused writes kept it alive through), while its last renewal is no more
        than a TTL after the renewal that ended that gap and the release (at ``now``) follows that
        renewal within ``slack_s`` (``release_trial`` passes two heartbeat intervals: the worker
        fenced itself in the gap, and its heartbeat, which keeps trying, renewed the lease after
        the outage just before the release arrived), else its last renewal. A release that comes
        later than that, or once the lease has had a whole TTL of on-time renewals after the gap,
        is judged on the renewals since: its worker was not fenced by that gap, so a worker that
        went silent on its own later is not excused by it (:meth:`renew`). Without ``now`` and
        ``slack_s`` only the TTL rule applies."""
        row = self._db.query_one(
            "SELECT renewed_at, ttl_s, gap_renewed_at, gap_ended_at FROM leases WHERE id = ?", [lease.id]
        )
        if row is None:
            return lease.renewed_at
        renewed_at = parse_ts(str(row["renewed_at"]))
        gap = _live_gap(renewed_at, float(row["ttl_s"]), row["gap_renewed_at"], row["gap_ended_at"])
        if gap is None:
            return renewed_at
        if now is not None and slack_s is not None:
            ended = parse_ts(str(row["gap_ended_at"]))
            if now - ended > timedelta(seconds=max(0.0, slack_s)):  # not the release that gap fenced
                return renewed_at
        return gap

    # ---------------------------------------------------------------------------- queries

    def get(self, lease_id: str) -> Lease | None:
        row = self._db.query_one("SELECT * FROM leases WHERE id = ?", [lease_id])
        return _lease_from_row(row) if row else None

    def state(self, lease_id: str) -> str | None:
        row = self._db.query_one("SELECT state FROM leases WHERE id = ?", [lease_id])
        return str(row["state"]) if row else None

    def current(self, resource: str) -> Lease | None:
        """The active (possibly already past-due) lease of a resource."""
        row = self._db.query_one(
            "SELECT * FROM leases WHERE resource = ? AND state = 'active' ORDER BY epoch DESC LIMIT 1",
            [resource],
        )
        return _lease_from_row(row) if row else None

    def current_epoch(self, resource: str) -> int:
        row = self._db.query_one("SELECT epoch FROM lease_epochs WHERE resource = ?", [resource])
        return int(row["epoch"]) if row else 0

    def held_by(self, user: str, agent_session: str | None = None) -> list[Lease]:
        sql = "SELECT * FROM leases WHERE state = 'active' AND holder_user = ?"
        params: list[object] = [user]
        if agent_session is not None:
            sql += " AND holder_session = ?"
            params.append(agent_session)
        rows = self._db.query(sql + " ORDER BY acquired_at, id", params)
        now = self._clock.now()
        return [lease for lease in map(_lease_from_row, rows) if not lease.expired(now)]

    def active(self, kinds: Sequence[LeaseKind] = ()) -> list[Lease]:
        sql = "SELECT * FROM leases WHERE state = 'active'"
        params: list[object] = []
        if kinds:
            sql += " AND kind IN (" + ",".join("?" * len(kinds)) + ")"
            params += [LeaseKind(k).value for k in kinds]
        rows = self._db.query(sql + " ORDER BY acquired_at, id", params)
        now = self._clock.now()
        return [lease for lease in map(_lease_from_row, rows) if not lease.expired(now)]

    # ---------------------------------------------------------------------------- mutations

    def acquire(self, kind: LeaseKind, resource: str, holder: Principal, ttl_s: float) -> Lease:
        kind = LeaseKind(kind)
        if not resource.startswith(_PREFIX[kind]):
            raise InvalidRequest(f"resource {resource!r} does not belong to lease kind {kind.value}")
        if ttl_s <= 0:
            raise InvalidRequest("lease ttl must be positive")
        now = self._clock.now()
        with self._db.tx() as conn:
            existing = self.current(resource)
            if existing is not None:
                if not existing.expired(now):
                    until = format_ts(existing.expires_at)
                    if kind is LeaseKind.CONTROLLER:
                        raise CampaignControlled(
                            resource.removeprefix("campaign:"),
                            existing.holder.label,
                            lease_id=existing.id,
                            expires_at=until,
                        )
                    raise Conflict(
                        f"{resource} is held by {existing.holder.label}",
                        current=existing.holder.label,
                        resource=resource,
                        lease_id=existing.id,
                        expires_at=until,
                        fix=f"ask {existing.holder.label} to finish or close their work on {resource}, "
                        f"or wait until the lease lapses at {until} (unless renewed), then try again",
                    )
                self._end(conn, existing.id, "expired", now)
            epoch = self.current_epoch(resource) + 1
            lease = Lease(
                id=new_id(IdPrefix.LEASE),
                kind=kind,
                resource=resource,
                holder=holder,
                epoch=epoch,
                ttl_s=ttl_s,
                acquired_at=now,
                renewed_at=now,
                expires_at=now + timedelta(seconds=ttl_s),
            )
            conn.execute(
                "INSERT INTO leases(id, kind, resource, holder, holder_user, holder_session, epoch, ttl_s,"
                " acquired_at, renewed_at, expires_at, state) VALUES (?,?,?,?,?,?,?,?,?,?,?, 'active')",
                (
                    lease.id,
                    kind.value,
                    resource,
                    dumps(holder.model_dump(mode="json")),
                    holder.user,
                    holder.agent_session,
                    epoch,
                    ttl_s,
                    format_ts(now),
                    format_ts(now),
                    format_ts(lease.expires_at),
                ),
            )
            conn.execute(
                "INSERT INTO lease_epochs(resource, epoch) VALUES (?, ?)"
                " ON CONFLICT(resource) DO UPDATE SET epoch = excluded.epoch",
                (resource, epoch),
            )
        return lease

    def _check_row(
        self, lease_id: str, epoch: int, holder: Principal | None = None
    ) -> tuple[Lease, sqlite3.Row]:
        if self._db.has_write_gap and self._db.write_failure is None:  # writes work again: a
            # renewal missed while they failed is not the holder's
            with self._db.tx() as conn:
                self.compensate_write_failures(conn, self._clock.now())
        row = self._db.query_one(
            "SELECT l.*, COALESCE(e.epoch, 0) AS current_epoch"
            " FROM leases l LEFT JOIN lease_epochs e ON e.resource = l.resource"
            " WHERE l.id = ?",
            [lease_id],
        )
        if row is None:
            raise LeaseLost(lease_id, "unknown lease", epoch=epoch)
        lease = _lease_from_row(row)
        if holder is not None and not same_token(lease.holder, holder):
            raise LeaseLost(lease_id, "unknown lease", epoch=epoch)
        current = int(row["current_epoch"])
        if holder is not None and row["state"] == "expired" and lease.epoch == epoch:
            # the holder learns why: a sweep expired it (round 11, C19); others learn nothing
            raise LeaseLost(
                lease_id,
                _expired_message(lease, swept=True),
                resource=lease.resource,
                epoch=epoch,
                current_epoch=current,
                lease_state="expired",
            )
        if row["state"] != "active" or lease.epoch != epoch or current != epoch:
            raise LeaseLost(lease_id, resource=lease.resource, epoch=epoch, current_epoch=current)
        if lease.expired(self._clock.now()):
            refused = self._expired_by_refused_writes(lease)
            if refused is not None:
                raise refused
            if holder is not None:
                raise LeaseLost(
                    lease_id,
                    _expired_message(lease, swept=False),
                    resource=lease.resource,
                    epoch=epoch,
                    current_epoch=current,
                    lease_state="expired",
                )
            raise LeaseLost(
                lease_id, "lease expired", resource=lease.resource, epoch=epoch, current_epoch=current
            )
        return lease, row

    def check(self, lease_id: str, epoch: int, holder: Principal | None = None) -> Lease:
        """The lease if ``(lease_id, epoch)`` is the live grant of its resource, else ``LeaseLost``.

        ``holder``: the caller must also hold the lease (same user and same token, see
        :func:`same_token`). Lease ids and epochs are not secrets (events and trial rows show them), so
        every write made under a worker's lease passes its caller here. A caller that is not the holder
        gets the same ``LeaseLost`` as for an unknown lease, which says nothing about the lease.

        While the database refuses writes no renewal can be written, so a lease that was still live
        when writes began failing (or when a freeze began whose extension was the write that
        failed, :meth:`extend_for_pause`) and is past its expiry now is not judged by the clock: the
        call gets the database's ``Unavailable`` (``reason: disk``), the error its write would get,
        and once writes work again the lease is compensated for that time
        (:meth:`compensate_write_failures`) before it is checked. A lease already due then is
        ``LeaseLost`` as usual, also while writes fail: this check writes nothing then, and the
        service judges the caller's lease here when the sweep that would expire such a due lease
        fails (``ControlService._sweep``), instead of answering the sweep's ``Unavailable``."""
        lease, _ = self._check_row(lease_id, epoch, holder=holder)
        return lease

    def _expired_by_refused_writes(self, lease: Lease) -> Unavailable | None:
        """The database's ``Unavailable`` when ``lease`` is past its expiry only because writes
        fail now: it was still live when the time they failed (that leases are owed compensation
        for, from the freeze before it when the freeze's extension could not be written) began.
        ``None`` otherwise (writes work, or the lease was due before that time)."""
        gap = self._db.write_gap
        refused = self._db.writes_refused()
        if refused is None or gap is None or lease.expires_at < gap[0]:
            return None
        return refused

    def renew(self, lease_id: str, epoch: int, holder: Principal | None = None) -> Lease:
        """Extend by the lease TTL. A renewal more than a TTL after the previous one (the lease lived
        on through restart grace, a freeze extension or the compensation for refused writes) ends a
        gap: the lease keeps that previous renewal as ``gap_renewed_at`` and this one as
        ``gap_ended_at`` (:meth:`renewal_before_gap`). A gap that follows the renewal which ended an
        earlier one directly (no renewal between: a restart loop, while the fenced worker's release
        was still on its way) keeps the earlier gap's renewal; a gap after an on-time renewal since
        replaces it (the worker renewed on time after the earlier gap, so that one did not fence
        it), and an on-time renewal a TTL after the gap ended forgets it."""
        with self._db.tx() as conn:
            lease, row = self._check_row(lease_id, epoch, holder=holder)  # compensates write failures first
            now = self._clock.now()
            expires = now + timedelta(seconds=lease.ttl_s)
            earlier = _live_gap(lease.renewed_at, lease.ttl_s, row["gap_renewed_at"], row["gap_ended_at"])
            if now - lease.renewed_at > timedelta(seconds=lease.ttl_s):  # this renewal ends a gap
                # it continues the earlier gap only when its previous renewal ended that one
                continues = earlier is not None and lease.renewed_at == parse_ts(str(row["gap_ended_at"]))
                gap_renewed: datetime | None = earlier if continues else lease.renewed_at
                gap_ended: datetime | None = now
            elif earlier is not None:  # on time, within a TTL of the gap's end: keep it
                gap_renewed, gap_ended = earlier, parse_ts(str(row["gap_ended_at"]))
            else:  # on time a TTL after the gap ended (or no gap): forget it
                gap_renewed = gap_ended = None
            conn.execute(
                "UPDATE leases SET renewed_at = ?, expires_at = ?, gap_renewed_at = ?, gap_ended_at = ?"
                " WHERE id = ?",
                (
                    format_ts(now),
                    format_ts(expires),
                    format_ts(gap_renewed) if gap_renewed else None,
                    format_ts(gap_ended) if gap_ended else None,
                    lease_id,
                ),
            )
        return lease.model_copy(update={"renewed_at": now, "expires_at": expires})

    def release(self, lease_id: str, epoch: int) -> None:
        with self._db.tx() as conn:
            row = conn.execute(
                "SELECT state, epoch, resource FROM leases WHERE id = ?", (lease_id,)
            ).fetchone()
            if row is None:
                raise LeaseLost(lease_id, "unknown lease", epoch=epoch)
            if row["state"] != "active" or row["epoch"] != epoch:
                raise LeaseLost(
                    lease_id,
                    resource=row["resource"],
                    epoch=epoch,
                    current_epoch=self.current_epoch(row["resource"]),
                )
            self._end(conn, lease_id, "released", self._clock.now())

    def end(self, lease_id: str, state: str = "released") -> bool:
        """Unconditionally end a lease (used by the control plane for cancels and commits).
        Returns False if it was not active."""
        with self._db.tx() as conn:
            row = conn.execute("SELECT state FROM leases WHERE id = ?", (lease_id,)).fetchone()
            if row is None or row["state"] != "active":
                return False
            self._end(conn, lease_id, state, self._clock.now())
            return True

    def expire_due(self, now: datetime) -> list[Lease]:
        """End the active leases due at ``now``, after compensating them for a time the database
        refused writes (:meth:`compensate_write_failures`)."""
        with self._db.tx() as conn:
            self.compensate_write_failures(conn, now)
            rows = conn.execute(
                "SELECT * FROM leases WHERE state = 'active' AND expires_at <= ? ORDER BY expires_at, id",
                (format_ts(now),),
            ).fetchall()
            leases = [_lease_from_row(r) for r in rows]
            for lease in leases:
                self._end(conn, lease.id, "expired", now)
        return leases

    def grant_restart_grace(
        self, now: datetime, trial_ttl_s: float | None = None, tick_s: float | None = None
    ) -> int:
        """After a restart, every active lease with a TTL of at most ``trial_ttl_s`` (the control
        plane passes ``leases.trial_ttl_s``: trial and account leases) gets one TTL from ``now``
        before it can expire, already expired ones included (their workers may still run them,
        and a restore from a backup relies on it). A lease with a longer TTL (a task-edit lease,
        and a controller or work-item lease whose TTL is set longer) expires later only by a lower
        bound of the outage (:attr:`restart_credit`, :meth:`_credited_outage`), at most one TTL from
        ``now``, as after a freeze (:meth:`extend_for_pause`): so under frequent restarts a lease
        whose holder is gone still lapses within one TTL of running time after its last renewal,
        instead of a full TTL after every restart, and the up-time after the control plane's last
        liveness tick (``tick_s``, ``leases.heartbeat_s``: how often it records one) is not credited
        as outage. When the database recorded no sign of life, or ``trial_ttl_s`` is ``None``, every
        lease gets one TTL. The restart is recorded as :attr:`restart` and in :attr:`outages`, from
        the database's last sign of life before it (:func:`last_sign_of_life`: call this before the
        restart writes anything), after the earlier restarts the event log records
        (:func:`earlier_restarts`). Returns the active leases."""
        with self._db.tx() as conn:
            self.restart = Outage("restart", last_sign_of_life(conn), now)
            self._note_outage(*earlier_restarts(conn), self.restart)
            outage = self.restart_credit = self._credited_outage(conn, self.restart.start, now, tick_s)
            rows = conn.execute("SELECT id, ttl_s, expires_at FROM leases WHERE state = 'active'").fetchall()
            for row in rows:
                ttl = float(row["ttl_s"])
                expires = parse_ts(row["expires_at"])
                grace = now + timedelta(seconds=ttl)
                if trial_ttl_s is not None and ttl > trial_ttl_s and outage is not None:
                    grace = min(expires + outage, grace)  # a long lease: the outage only
                if expires < grace:
                    conn.execute(
                        "UPDATE leases SET expires_at = ? WHERE id = ?", (format_ts(grace), row["id"])
                    )
            return len(rows)

    @staticmethod
    def _credited_outage(
        conn: sqlite3.Connection, start: datetime | None, now: datetime, tick_s: float | None
    ) -> timedelta | None:
        """The part of a restart's outage (from the last sign of life ``start`` to the restart
        ``now``) the process certainly did not run: from the latest time it can have run. After a
        clean stop (:data:`STOPPED_KEY`, written last: it is the last sign of life) that is
        ``start``. Otherwise the process may have run for up to ``tick_s`` after its last liveness
        tick (:data:`ALIVE_KEY`: its sweeper records one every ``tick_s`` while writes work), or
        after ``start`` when that is later than the next tick was due; ``tick_s`` ``None`` takes
        ``start`` for the stop. ``None`` when the database recorded no sign of life."""
        if start is None:
            return None
        latest = start
        found = {
            str(row[0]): parse_ts(str(row[1]))
            for row in conn.execute(
                "SELECT key, value FROM meta WHERE key IN (?, ?)", (ALIVE_KEY, STOPPED_KEY)
            ).fetchall()
            if row[1]
        }
        stopped, tick = found.get(STOPPED_KEY), found.get(ALIVE_KEY)
        if tick_s is not None and (stopped is None or stopped < start):  # not a clean stop
            due = timedelta(seconds=max(0.0, tick_s))
            latest = (tick if tick is not None and tick + due >= start else start) + due
        return max(now - latest, timedelta(0))

    def restart_outage_s(self) -> float | None:
        """Seconds the latest restart's outage lasted (:attr:`restart`: from the last sign of life
        before it to the restart), ``None`` when unknown."""
        restart = self.restart
        if restart is None or restart.start is None:
            return None
        return max(0.0, (restart.end - restart.start).total_seconds())

    def restart_credited_s(self) -> float | None:
        """Seconds leases longer than a trial lease were extended by at the latest restart
        (:attr:`restart_credit`), ``None`` when unknown (each got one TTL)."""
        credit = self.restart_credit
        return None if credit is None else credit.total_seconds()

    def record_alive(self, now: datetime, *, stopped: bool = False) -> None:
        """Record that the control plane runs at ``now`` (:data:`ALIVE_KEY`; one small write, which
        the caller makes at most every ``leases.heartbeat_s``): a later restart's outage begins at
        or after it (:func:`last_sign_of_life`). ``stopped``: it stops cleanly now, nothing else
        writes after this (:data:`STOPPED_KEY`), so the next restart knows its outage exactly."""
        keys = (ALIVE_KEY, STOPPED_KEY) if stopped else (ALIVE_KEY,)
        with self._db.tx() as conn:
            conn.executemany(
                "INSERT INTO meta(key, value) VALUES (?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [(key, format_ts(now)) for key in keys],
            )

    def extend_for_pause(self, gap_s: float, now: datetime) -> int:
        """After the process did not run for ``gap_s`` seconds, every active lease expires that much
        later (never more than one TTL from ``now``): the freeze does not count against it, and a
        lease whose holder is gone still expires one TTL of running time after its last renewal.

        When the extension cannot be written (the database refuses writes at the thaw: this raises
        its ``Unavailable``), it stays owed: the time the leases are owed compensation for refused
        writes begins at the freeze's start instead of at the failed write (``owed_from``,
        :meth:`Database.tx`), so meanwhile a lease live when the freeze began answers
        ``unavailable``, not ``LeaseLost`` (:meth:`check`), and once writes work again
        :meth:`compensate_write_failures` extends it by the freeze and the outage together, before
        anything expires."""
        gap = timedelta(seconds=max(0.0, gap_s))
        if gap:
            self._note_outage(Outage("freeze", now - gap, now))
        with self._db.tx(owed_from=now - gap if gap else None) as conn:
            rows = conn.execute("SELECT id, ttl_s, expires_at FROM leases WHERE state = 'active'").fetchall()
            for row in rows:
                expires = parse_ts(row["expires_at"])
                moved = min(expires + gap, now + timedelta(seconds=float(row["ttl_s"])))
                if moved > expires:
                    conn.execute(
                        "UPDATE leases SET expires_at = ? WHERE id = ?", (format_ts(moved), row["id"])
                    )
            return len(rows)

    def compensate_write_failures(self, conn: sqlite3.Connection, now: datetime) -> int:
        """While the database refused writes (a full disk, a file-size limit) no lease could be
        renewed: every active lease not renewed since writes work again expires that much later
        (never more than one TTL from ``now``), as after a freeze (:meth:`extend_for_pause`), once
        per such time, in the caller's transaction (a time that ends with this transaction's commit
        counts up to ``now``). That time begins at the freeze's start when the freeze's own
        extension was the write that failed (:meth:`extend_for_pause`), so it makes up for the
        freeze too. A lease already due when that time began is not extended (its holder stopped
        renewing while writes worked; :meth:`check` answers ``LeaseLost`` for it meanwhile).
        Returns the leases extended."""
        gap = self._db.claim_write_gap()
        if gap is None:
            return 0
        start, end = gap[0], gap[1] or now
        span = end - start
        if span <= timedelta(0):
            return 0
        moved_n = 0
        rows = conn.execute(
            "SELECT id, ttl_s, expires_at, renewed_at FROM leases WHERE state = 'active'"
        ).fetchall()
        for row in rows:
            if parse_ts(row["renewed_at"]) >= end:  # renewed once writes worked again
                continue
            expires = parse_ts(row["expires_at"])
            if expires < start:  # due before writes failed: they are not why it went unrenewed
                continue
            moved = min(expires + span, now + timedelta(seconds=float(row["ttl_s"])))
            if moved > expires:
                conn.execute("UPDATE leases SET expires_at = ? WHERE id = ?", (format_ts(moved), row["id"]))
                moved_n += 1
        return moved_n

    @staticmethod
    def _end(conn: sqlite3.Connection, lease_id: str, state: str, now: datetime) -> None:
        conn.execute(
            "UPDATE leases SET state = ?, ended_at = ? WHERE id = ? AND state = 'active'",
            (state, format_ts(now), lease_id),
        )
