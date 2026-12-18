"""The control plane: shared state of one ``nacrad`` and the entry point to its services.

:class:`ControlPlane` owns the database, the event log, the op ledger, the lease manager, the
projections and the injected components of the other modules (task store, policy engine, verdict
machine, catalog, blob store, bundle reader). It authenticates tokens into principals and hands out a
:class:`~nacra.control.service.ControlService` bound to one principal; that service implements
``ControlAPI`` and ``WorkerAPI``.

Components are optional so the control plane can be tested and run in parts; an operation that needs a
missing component fails with :class:`Unavailable` (HTTP 503).
"""

from __future__ import annotations

import errno
import logging
import threading
import time
from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from nacra import __version__
from nacra.control import kinds as ck
from nacra.control.auth import generate_token, hash_token, principal_for, public_token
from nacra.control.db import SPEND_BACKFILL_KEY, Database, dumps, loads
from nacra.control.eventlog import SqliteEventLog
from nacra.control.leases import SqliteLeaseManager
from nacra.control.oplog import SqliteOpLedger
from nacra.control.projector import Projector
from nacra.control.repo import CampaignSpend, Repo, SpendWindow, TrialParseCache
from nacra.control.scheduler import Scheduler
from nacra.control.sessions import bind_session, note_human_token_use
from nacra.core.api import TokenIssued
from nacra.core.clock import Clock, SystemClock, format_ts
from nacra.core.config import NacraConfig
from nacra.core.errors import Conflict, InvalidRequest, NotFound, Unauthorized, Unavailable
from nacra.core.events import EventKind
from nacra.core.ids import IdPrefix, digest_bytes, new_id
from nacra.core.interfaces import BlobStore, BundleReader, Catalog, PolicyEngine, TaskStore, VerdictMachine
from nacra.core.models import Event, Policy, Principal, Role, TokenInfo, Trial, User, VerdictRecord

if TYPE_CHECKING:
    from pydantic import SecretStr

    from nacra.control.service import ControlService
    from nacra.core.bundle import BundleIndex

__all__ = ["Components", "ControlPlane", "Unavailable"]

log = logging.getLogger("nacra.control")

BOOTSTRAP_ROLES: tuple[Role, ...] = tuple(r for r in Role if r is not Role.SYSTEM)
CATALOG_INDEX_ATTEMPTS = 10  # flushes that may fail to read a bundle index before files are skipped
CATALOG_BACKLOG_BATCH = 250  # backlog rows written per hold of the flush lock (commits' flushes go between)
CATALOG_BACKLOG_MAX = 5000  # backlog rows one flush_catalog() call writes at most
REBUILD_INDEX_READERS = 8  # bundle indexes a catalog rebuild reads at once
CATALOG_DISK_ERRNOS = frozenset({errno.EFBIG, errno.ENOSPC, errno.EIO, errno.EDQUOT})
"""Errnos of a catalog write that fails on its disk (a file-size limit, a full disk or quota, an I/O
error): an outage like the database's, logged as one warning line without a traceback."""
CATALOG_DISK_LOG_S = 60.0  # one disk-error warning per this many seconds; the rest are counted


def catalog_disk_error(exc: BaseException) -> OSError | None:
    """The ``OSError`` with a :data:`CATALOG_DISK_ERRNOS` errno that ``exc`` is or was raised from
    (its cause or context chain), else ``None``."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, OSError) and current.errno in CATALOG_DISK_ERRNOS:
            return current
        current = current.__cause__ or current.__context__
    return None


ALIVE_TICK_S = 1.0
"""How often the daemon's watchdog calls :meth:`ControlPlane.note_alive`. A gap between two calls holds
up to this much running time (the process may have run that long after the last call before it froze)."""
PAUSE_DETECT_S = 10.0
"""A gap between liveness calls longer than this means the process was frozen. Shorter gaps are not made
up for: their frozen time counts as running time (a lease may expire that much earlier, never later)."""


def _bundle_attempts(trial: Trial, *, every: bool) -> list[int]:
    """The attempts of ``trial`` whose bundles the catalog lists: every attempt with a bundle (the
    committed one and those in its history), oldest first, or only that of its latest bundle
    (:attr:`Trial.latest_bundle`)."""
    if not every:
        latest = trial.latest_bundle
        return [latest.attempt] if latest is not None else []
    found = {h.bundle.attempt for h in trial.history if h.bundle is not None}
    if trial.bundle is not None:
        found.add(trial.bundle.attempt)
    return sorted(found)


@dataclass
class Components:
    """Implementations of the other modules' protocols, wired in by the daemon (or fakes in tests)."""

    tasks: TaskStore | None = None
    policy: PolicyEngine | None = None
    verdicts: VerdictMachine | None = None
    catalog: Catalog | None = None
    blobs: BlobStore | None = None
    bundles: BundleReader | None = None


class ControlPlane:
    def __init__(
        self,
        config: NacraConfig,
        components: Components | None = None,
        *,
        clock: Clock | None = None,
    ) -> None:
        self.config = config
        self.clock: Clock = clock or SystemClock()
        self.components = components or Components()
        self.db = Database(
            config.db_path,
            read_connections=config.server.db_read_connections,
            synchronous=config.server.db_synchronous,
            clock=self.clock,
        )
        self._trial_cache = TrialParseCache()
        self.projector = Projector(trial_cache=self._trial_cache)
        self.events = SqliteEventLog(self.db, self.clock, apply=self.projector.apply)
        self.ops = SqliteOpLedger(self.db, self.clock)
        self.leases = SqliteLeaseManager(self.db, self.clock)
        self.repo = Repo(self.db, trial_cache=self._trial_cache)
        if self.db.meta(SPEND_BACKFILL_KEY) is None:  # a home created before token_spend existed
            self.projector.backfill_spend(self.db)
        self.spend = SpendWindow(self.db)  # max_usd_per_day: the reported cost of the last 24 hours
        self.campaign_spend = CampaignSpend(self.db)  # budget.max_usd: each campaign's reported cost
        self.scheduler = Scheduler(
            self.repo,
            self.components.policy,
            required=config.policies.required,
            load_ttl_s=config.leases.host_offline_after_s,
            memory_reserve_mb=config.scheduler.memory_reserve_mb,
            cpu_overcommit=config.scheduler.cpu_overcommit,
            memory_basis=config.scheduler.memory_basis,
            observed_margin=config.scheduler.observed_margin,
            observed_min_samples=config.scheduler.observed_min_samples,
        )
        self.started_event: Event | None = None
        self.policy_file_errors: dict[str, str] = {}  # policies/*.cel that do not load, and why
        # policies/*.cel that load but are not applied, and why (their policy was last set through
        # the API since; `nacra policy sync --adopt NAME` records one)
        self.policy_ignored_files: dict[str, str] = {}
        # file name -> (policy name, digest of the file's bytes, policy version) each was judged on
        self._ignored_basis: dict[str, tuple[str, str, int]] = {}
        self._catalog_lock = threading.Lock()
        self._hosts_due: datetime | None = None  # next host-liveness check (see sweep)
        self._alive_due: datetime | None = None  # next liveness tick to record (see sweep)
        self._closed = False  # close() was called (record_stopped then records nothing)
        self.catalog_missing = 0  # trials the catalog lacked at the last check (``brief`` shows it)
        self.catalog_check_error: str | None = None  # why the last check failed, with its fix (``brief``)
        self._rebuilding = threading.Event()  # flushes wait for the next sweep while a rebuild runs
        self.monotonic = time.monotonic  # replaced in tests
        # when the last catalog disk-error warning was logged (monotonic), and those not logged since
        self._catalog_disk_logged: float | None = None
        self._catalog_disk_quiet = 0
        # last liveness tick, (monotonic, wall clock), from the daemon's watchdog (see note_alive)
        self._alive_at: tuple[float, datetime] | None = None
        self._alive_lock = threading.Lock()
        self._freeze_lock = threading.Lock()  # guards _freezes only (taken inside transactions)
        self._freezes: list[tuple[datetime, datetime]] = []
        """The freezes :meth:`note_alive` detected, ``(start, end)`` on the wall clock (``start`` is
        ``end`` less the time the process can have been frozen): host liveness does not count them
        as silence (:meth:`unheard_since`), so frozen time never makes a live host offline while a
        host that stopped calling still goes offline after that much running time."""

    # ------------------------------------------------------------------------------ lifecycle

    def start(self) -> Event:
        """Record ``system.started``; after a restart grant every active lease up to the trial TTL
        one TTL of grace and every longer one a lower bound of the outage's length (at most one TTL;
        see :meth:`~nacra.control.leases.SqliteLeaseManager.grant_restart_grace`),
        import policy files that are new or changed on disk, record task heads that moved without an
        event (:meth:`reconcile_task_heads`), prune old op-ledger entries and write the catalog rows
        that earlier mutations still owe (a crash or a failed write)."""
        system = Principal.system()
        with self.db.tx():
            # A restart means an earlier start; `nacra init` may have written events before the first one.
            restart = bool(self.events.read(0, kinds=[EventKind.SYSTEM_STARTED], limit=1))
            grace = 0
            data: dict[str, Any] = {"version": __version__, "restart": restart}
            if restart and self.config.leases.restart_grace:
                leases = self.config.leases
                grace = self.leases.grant_restart_grace(
                    self.clock.now(), leases.trial_ttl_s, tick_s=leases.heartbeat_s
                )
                outage = self.leases.restart
                # the last sign of life before the restart: its outage began at or after it (a
                # later restart reads it back to judge fenced releases, leases.earlier_restarts)
                data["last_activity"] = format_ts(outage.start) if outage and outage.start else None
                data["outage_s"] = self.leases.restart_outage_s()  # from last_activity (None: unknown)
                # what leases longer than a trial lease were extended by: the outage less the
                # up-time it can hold after the last liveness tick (None: one TTL each)
                data["credited_s"] = self.leases.restart_credited_s()
            data["lease_grace_s"] = self.config.leases.trial_ttl_s if grace else 0
            data["leases_extended"] = grace
            self.started_event = self.events.append(EventKind.SYSTEM_STARTED, principal=system, data=data)
        self.sync_policy_files()
        self.reconcile_task_heads()
        self.prune_ops()
        self.flush_catalog()
        self.check_catalog()
        return self.started_event

    def close(self) -> None:
        self._closed = True
        close_catalog = getattr(self.components.catalog, "close", None)
        if callable(close_catalog):  # the Parquet catalog keeps a query database open
            close_catalog()
        self.db.close()

    # ------------------------------------------------------------------------------ services

    def api(self, principal: Principal) -> ControlService:
        """A ``ControlAPI`` + ``WorkerAPI`` bound to ``principal``."""
        from nacra.control.service import ControlService

        return ControlService(self, principal)

    def system_api(self) -> ControlService:
        return self.api(Principal.system())

    def need(self, name: str) -> Any:
        value = getattr(self.components, name)
        if value is None:
            raise Unavailable(name)
        return value

    # ------------------------------------------------------------------------------ auth

    def authenticate(
        self, token: str | SecretStr | None, *, session: str | None = None, harness: str | None = None
    ) -> Principal:
        """The principal of a bearer token (``Unauthorized`` when missing, unknown, revoked or expired)."""
        if token is None:
            raise Unauthorized("missing bearer token")
        with self.db.read():  # one pooled connection and snapshot for the token chain (r10 C06)
            info = self.repo.token_by_hash(hash_token(token))
            if info is None:
                raise Unauthorized("unknown token")
            user = self._valid_token_user(info)
        principal = principal_for(info, user, session=session, harness=harness)
        bind_session(self.db, principal, self.clock.now())  # a session belongs to its first token
        note_human_token_use(self.db, info, principal, self.clock.now())  # brief tells the token's user
        return principal

    def check_token(self, token_id: str) -> None:
        """``Unauthorized`` unless the token is still valid (not revoked or expired, nor any token it
        derives from; its user still holds its role). Long-polls re-check this on every wake, so a
        revocation also ends a request that was authenticated before it."""
        info = self.repo.token(token_id)
        if info is None:
            raise Unauthorized("unknown token")
        principal_for(info, self._valid_token_user(info))

    def _valid_token_user(self, info: TokenInfo) -> User:
        now = self.clock.now()
        chain: TokenInfo | None = info
        while chain is not None:
            if chain.revoked:
                raise Unauthorized("token revoked")
            if chain.expires_at is not None and chain.expires_at <= now:
                raise Unauthorized("token expired")
            chain = self.repo.token(chain.derives_from) if chain.derives_from else None
        user = self.repo.user(info.user)
        if user is None:
            raise Unauthorized("token user no longer exists")
        return user

    def bootstrap(self, user: str, display_name: str = "") -> TokenIssued:
        """Create the first user (every role) and an owner token. Refused once any user exists.

        Used by ``nacra init`` in-process, before any token exists. The token is returned once."""
        system = Principal.system()
        now = self.clock.now()
        with self.db.tx():
            if self.repo.user_count() > 0:
                raise Conflict(
                    "the control plane already has users; ask an owner for a token",
                    fix="if every owner token is lost, run `nacra init --recover-owner <owner user> "
                    "--token-file <a new file>` on the control host",
                )
            try:
                record = User(
                    id=user,
                    display_name=display_name,
                    roles=list(BOOTSTRAP_ROLES),
                    created_by=system,
                    created_at=now,
                )
            except ValueError as exc:
                raise InvalidRequest(f"bad user: {exc}") from exc
            self.events.append(
                ck.USER_CREATED, principal=system, data={"user": record.model_dump(mode="json")}, subject=user
            )
            secret = generate_token()
            info = TokenInfo(
                id=new_id(IdPrefix.TOKEN),
                user=user,
                role=Role.OWNER,
                secret_hash=hash_token(secret),
                created_at=now,
            )
            self.events.append(
                ck.TOKEN_CREATED,
                principal=system,
                data={"token": info.model_dump(mode="json")},
                subject=info.id,
            )
        return TokenIssued(info=public_token(info), token=secret.get_secret_value())

    def recover_owner(self, user: str) -> TokenIssued:
        """Mint a new owner token for an existing owner user, for when every owner token is lost or
        revoked (``nacra init --recover-owner``). Like :meth:`bootstrap` it runs in-process on the
        control host, where access to the home directory is the root of trust. Recorded as
        ``token.created`` by the system with ``recovery: true``. The token is returned once."""
        system = Principal.system()
        with self.db.tx():
            record = self.repo.user(user)
            if record is None:
                raise NotFound("user", user)
            if record.disabled or Role.OWNER not in record.roles:
                raise InvalidRequest(
                    f"user {user!r} is not an active owner; recover a user with the owner role"
                )
            secret = generate_token()
            info = TokenInfo(
                id=new_id(IdPrefix.TOKEN),
                user=user,
                role=Role.OWNER,
                secret_hash=hash_token(secret),
                created_at=self.clock.now(),
            )
            self.events.append(
                ck.TOKEN_CREATED,
                principal=system,
                data={"token": info.model_dump(mode="json"), "recovery": True},
                subject=info.id,
            )
        log.warning("recovered an owner token for %s (%s)", user, info.id)
        return TokenIssued(info=public_token(info), token=secret.get_secret_value())

    # ------------------------------------------------------------------------------ housekeeping

    def note_alive(self) -> int:
        """A liveness tick (the daemon's watchdog thread calls it every :data:`ALIVE_TICK_S`). When
        the previous call is more than :data:`PAUSE_DETECT_S` old, the process did not run meanwhile
        (SIGSTOP, a paused VM, a suspended laptop) for the gap less one tick (the time it can have
        run after that call): before anything expires, every active lease expires that much later
        (at most one TTL from now; ``leases.restart_grace``), so workers whose calls queued up during
        the freeze keep their trials and finished results, while the lease of a worker that died
        still expires within one TTL of running time however often freezes recur (a freeze of
        :data:`PAUSE_DETECT_S` or less is not made up for and counts as running time).
        :meth:`sweep` checks first too, since a queued request may run before the watchdog wakes.
        When the database refuses that extension (a full disk or a file-size limit at the thaw), it
        stays owed and is applied with the compensation for the refused writes once writes work
        again (:meth:`~nacra.control.leases.SqliteLeaseManager.extend_for_pause`); the freeze is
        logged either way, once. Host liveness does not count the frozen time as silence either
        (:meth:`unheard_since`), whatever ``leases.restart_grace`` says. Returns the leases
        extended (0 while the extension is owed)."""
        with self._alive_lock:
            now_mono, now = self.monotonic(), self.clock.now()
            last, self._alive_at = self._alive_at, (now_mono, now)
            if last is None:
                return 0
            # the monotonic clock stops while a machine sleeps; the wall clock does not
            gap = max(now_mono - last[0], (now - last[1]).total_seconds())
            if gap <= PAUSE_DETECT_S:
                return 0
            frozen = gap - ALIVE_TICK_S
            with self._freeze_lock:  # before the sweep that follows checks host liveness
                self._freezes.append((now - timedelta(seconds=frozen), now))
            if not self.config.leases.restart_grace:
                return 0
            try:
                extended = self.leases.extend_for_pause(frozen, now)
            except Unavailable:
                if self.db.write_failure is None:
                    raise
                # the extension stays owed: the leases' compensation for the refused writes
                # begins at the freeze's start, so it makes up for the freeze too
                log.warning(
                    "nacrad did not run for %.0f s (a pause, a suspended machine or SIGSTOP); the "
                    "active leases' extension is owed: the database refuses writes, and once it "
                    "writes again they expire later by the freeze and the outage together",
                    frozen,
                )
                return 0
        log.warning(
            "nacrad did not run for %.0f s (a pause, a suspended machine or SIGSTOP); %d active "
            "lease(s) expire that much later",
            frozen,
            extended,
        )
        return extended

    def record_alive(self, now: datetime) -> None:
        """Record that the control plane runs (``meta`` :data:`~nacra.control.leases.ALIVE_KEY`) at
        most every ``leases.heartbeat_s`` (the daemon's sweeper runs every second), and not while
        the database refuses writes: a restart's outage then begins at the plane's last recorded
        tick, also when nothing else was written before it (one worker, an idle control plane), so
        a worker that stopped renewing more than two heartbeat intervals before the plane stopped is
        not taken for one the outage fenced. A refused write is left for the next tick."""
        due = self._alive_due
        if (due is not None and now < due) or self.db.write_failure is not None:
            return
        self._alive_due = now + timedelta(seconds=self.config.leases.heartbeat_s)
        try:
            self.leases.record_alive(now)
        except Unavailable:  # the database refuses writes: it recorded that itself
            self._alive_due = None

    def record_stopped(self) -> None:
        """Record a clean stop as the last liveness tick (``Daemon.shutdown``, once the server and
        the sweeper have stopped and nothing else writes): the next restart then credits leases
        longer than a trial lease its whole outage, not a lower bound of it
        (:meth:`~nacra.control.leases.SqliteLeaseManager.grant_restart_grace`). Skipped while the
        database refuses writes; never raises (a stop that records nothing is judged as a crash)."""
        if self._closed or self.db.write_failure is not None:
            return
        try:
            self.leases.record_alive(self.clock.now(), stopped=True)
        except Exception as exc:  # the restart then takes the lower bound, as after a crash
            log.warning("the clean stop was not recorded (%s); the next restart judges it as a crash", exc)

    def unheard_since(self, since: datetime, now: datetime) -> float:
        """Seconds between ``since`` and ``now`` in which no host's call could be recorded: the
        detected freezes (:meth:`note_alive`: no host could reach the control plane) and the times
        the database refused writes (:attr:`Database.write_outages`: a call came, but its contact
        could not be written), overlaps counted once. Host liveness does not count them as silence."""
        with self._freeze_lock:
            windows = list(self._freezes)
        windows += [(start, now if end is None else end) for start, end in self.db.write_outages]
        spans = sorted((max(start, since), min(end, now)) for start, end in windows if end > since)
        total, edge = 0.0, since
        for start, end in spans:  # their union: a part already counted is not counted again
            start = max(start, edge)
            if end > start:
                total += (end - start).total_seconds()
                edge = end
        return total

    def forget_freezes(self, before: datetime) -> None:
        """Drop the freezes that ended before ``before`` (no host's last contact is older)."""
        with self._freeze_lock:
            self._freezes = [(start, end) for start, end in self._freezes if end > before]

    def sweep(self) -> int:
        """Expire due leases and apply their consequences (requeue trials, release work items), and
        mark hosts offline that have not called for ``leases.host_offline_after_s`` (checked at most
        every few seconds). After a freeze of the process (see :meth:`note_alive`) leases get their
        grace first. It also records the control plane's own liveness tick
        (:meth:`record_alive`)."""
        if self._alive_at is not None:
            self.note_alive()
        now = self.clock.now()
        self.record_alive(now)
        if self._hosts_due is None or now >= self._hosts_due:
            leases = self.config.leases
            self._hosts_due = now + timedelta(
                seconds=max(1.0, min(leases.heartbeat_s, leases.host_offline_after_s / 4))
            )
            self.system_api().mark_hosts_offline(now)
        due = self.db.query_one(
            "SELECT 1 FROM leases WHERE state = 'active' AND expires_at <= ? LIMIT 1", [format_ts(now)]
        )
        if due is None:
            return 0
        return self.system_api().expire_leases(now)

    def reconcile_task_heads(self) -> list[str]:
        """Record git task heads the event log has not seen (a crash between the ref update and the
        SQLite commit, or a push to ``tasks.git``) as system ``task.version_created{origin:
        recovered}`` events with their STALE records. Never raises: a failure is logged and the next
        start tries again. Returns the tasks recorded."""
        if self.components.tasks is None:
            return []
        try:
            recorded = self.system_api().reconcile_task_heads()
        except Exception:
            log.exception("task heads not reconciled with the event log; will retry on the next start")
            return []
        if recorded:
            log.warning("recorded task heads that moved without an event: %s", ", ".join(recorded))
        return recorded

    # ------------------------------------------------------------------------------ catalog

    def queue_catalog(
        self, *, trials: Mapping[str, bool], verdicts: Sequence[VerdictRecord], every_bundle: bool = False
    ) -> list[int]:
        """Queue catalog writes (call inside the mutation's transaction): each verdict record, then
        each trial (``True``: with its bundle index). A trial row with an index records which
        attempts' bundles to index (``{"attempts": [...]}``), so a later attempt that ends before the
        row is flushed does not take its place: the attempt of the trial's latest bundle now (the
        attempt the mutation ended), or with ``every_bundle`` every attempt that has a bundle (a
        trial the catalog lost). Returns the queued row ids."""
        ids: list[int] = []
        with self.db.tx() as conn:
            for record in verdicts:
                cur = conn.execute(
                    "INSERT INTO catalog_pending(kind, trial, record) VALUES ('verdict', ?, ?)",
                    (record.trial, dumps(record.model_dump(mode="json"))),
                )
                ids.append(int(cur.lastrowid or 0))
            for trial, index in trials.items():
                attempts: list[int] = []
                if index and (found := self.repo.trial(trial)) is not None:
                    attempts = _bundle_attempts(found, every=every_bundle)
                cur = conn.execute(
                    "INSERT INTO catalog_pending(kind, trial, record) VALUES (?, ?, ?)",
                    (
                        "trial+index" if index else "trial",
                        trial,
                        dumps({"attempts": attempts}) if attempts else None,
                    ),
                )
                ids.append(int(cur.lastrowid or 0))
        return ids

    def catalog_backlog(self) -> int:
        row = self.db.query_one("SELECT count(*) AS n FROM catalog_pending")
        return int(row["n"]) if row is not None else 0

    def flush_catalog(self, ids: Sequence[int] | None = None) -> int:
        """Write queued catalog rows (``ids``, or the backlog: up to :data:`CATALOG_BACKLOG_MAX`
        rows, in batches of :data:`CATALOG_BACKLOG_BATCH`, so a mutation's own flush never waits for
        the whole backlog) and drop each one the catalog now has. Trials are read at flush time, so
        the catalog gets their current verdict, reward and state. A flush appends part files and
        never waits for catalog queries (see ``ParquetCatalog``). Never raises: a row that fails stays
        queued for the next flush. Returns rows written."""
        if ids is not None:
            if not ids:
                return 0
            marks = ",".join("?" * len(ids))
            sql = f"SELECT * FROM catalog_pending WHERE id IN ({marks}) ORDER BY id"  # noqa: S608
            return self._flush_catalog_rows(sql, list(ids))[0]
        written, after = 0, 0
        while written < CATALOG_BACKLOG_MAX:
            sql = "SELECT * FROM catalog_pending WHERE id > ? ORDER BY id LIMIT ?"
            batch, last = self._flush_catalog_rows(sql, [after, CATALOG_BACKLOG_BATCH], batch=True)
            written += batch
            if last is None:
                break
            after = last
        return written

    def _flush_catalog_rows(
        self, sql: str, params: Sequence[Any], *, batch: bool = False
    ) -> tuple[int, int | None]:
        """Write the queued rows ``sql`` selects, under the flush lock. Returns the rows written and,
        for a full backlog ``batch``, the last id selected (where the next batch starts)."""
        catalog = self.components.catalog
        if catalog is None or self._rebuilding.is_set():
            return 0, None  # a rebuild in progress: the rows stay queued for the sweeper
        written = 0
        with self._catalog_lock:
            rows = self.db.query(sql, params)
            done: list[int] = []
            retry: list[int] = []
            verdicts = [r for r in rows if r["kind"] == "verdict"]
            many = getattr(catalog, "record_verdicts", None)
            if len(verdicts) > 1 and callable(many):  # one part for the batch
                try:
                    many([VerdictRecord.model_validate(loads(r["record"])) for r in verdicts])
                except Exception as exc:
                    self._catalog_write_failed(
                        exc, f"catalog write of {len(verdicts)} verdict record(s) failed; they stay queued"
                    )
                else:
                    written += len(verdicts)
                    done += [int(r["id"]) for r in verdicts]
                rows_one = [r for r in rows if r["kind"] == "trial+index"]
            else:
                rows_one = [r for r in rows if r["kind"] != "trial"]
            plain = [r for r in rows if r["kind"] == "trial"]  # no bundle index: written in one batch
            for row in rows_one:
                try:
                    complete = self._write_catalog_row(catalog, row)
                except Exception as exc:
                    self._catalog_write_failed(
                        exc, f"catalog write for trial {row['trial']} failed; it stays queued"
                    )
                    continue
                written += 1
                (done if complete else retry).append(int(row["id"]))
            if plain:
                try:
                    self._write_catalog_trials(catalog, [str(r["trial"]) for r in plain])
                except Exception as exc:
                    self._catalog_write_failed(
                        exc, f"catalog write for {len(plain)} trial(s) failed; they stay queued"
                    )
                else:
                    written += len(plain)
                    done += [int(r["id"]) for r in plain]
            if done or retry:
                with self.db.tx() as conn:
                    conn.executemany("DELETE FROM catalog_pending WHERE id = ?", [(i,) for i in done])
                    conn.executemany(
                        "UPDATE catalog_pending SET tries = tries + 1 WHERE id = ?", [(i,) for i in retry]
                    )
        full = batch and len(rows) == CATALOG_BACKLOG_BATCH
        return written, (int(rows[-1]["id"]) if full else None)

    def _catalog_write_failed(self, exc: BaseException, message: str) -> None:
        """Log a failed catalog write. A disk error (:func:`catalog_disk_error`) is an outage like
        the database's: one WARNING line naming the error, at most once per
        :data:`CATALOG_DISK_LOG_S` (the next one counts those not logged); anything else is
        unexpected and logs its traceback."""
        disk = catalog_disk_error(exc)
        if disk is None:
            log.error(message, exc_info=exc)
            return
        now = self.monotonic()
        last = self._catalog_disk_logged
        if last is not None and now - last < CATALOG_DISK_LOG_S:
            self._catalog_disk_quiet += 1
            return
        quiet, self._catalog_disk_quiet = self._catalog_disk_quiet, 0
        self._catalog_disk_logged = now
        name = errno.errorcode.get(disk.errno or 0, str(disk.errno))
        log.warning(
            "%s (%s: %s; a disk error: the catalog catches up once the disk takes writes again%s)",
            message,
            name,
            disk.strerror or disk,
            f"; {quiet} more such failure(s) not logged since the last warning" if quiet else "",
        )

    def _write_catalog_trials(self, catalog: Catalog, trial_ids: Sequence[str]) -> None:
        """Trial rows without bundle indexes, as one batch when the catalog can take one."""
        trials = [t for tid in dict.fromkeys(trial_ids) if (t := self.repo.trial(tid)) is not None]
        ingest_many = getattr(catalog, "ingest_many", None)
        if callable(ingest_many):
            ingest_many(trials)
            return
        for trial in trials:
            catalog.ingest(trial, None)

    def _write_catalog_row(self, catalog: Catalog, row: Any) -> bool:
        """Write one queued row; ``False`` when the trial row was written but a bundle index could
        not be read yet (the row stays queued, up to :data:`CATALOG_INDEX_ATTEMPTS` flushes). A trial
        row with an index indexes the attempts it recorded (see :meth:`queue_catalog`; a row queued
        without them, by an older version, the trial's latest bundle), each attempt's own bundle."""
        if row["kind"] == "verdict":
            catalog.record_verdict(VerdictRecord.model_validate(loads(row["record"])))
            return True
        trial = self.repo.trial(row["trial"])
        if trial is None:
            return True
        indexes: list[BundleIndex] = []
        complete = True
        reader = self.components.bundles
        if row["kind"] == "trial+index" and reader is not None:
            recorded = loads(row["record"]).get("attempts") if row["record"] else None
            latest = trial.latest_bundle  # a failed or requeued trial's is in its history
            attempts = recorded if recorded is not None else ([latest.attempt] if latest else [])
            bundled = set(_bundle_attempts(trial, every=True))
            for attempt in [a for a in attempts if a in bundled]:
                try:
                    indexes.append(reader.index(trial.id, attempt))
                except Exception:
                    tries = int(row["tries"]) + 1
                    complete = tries >= CATALOG_INDEX_ATTEMPTS
                    log.warning(
                        "bundle index of %s attempt %d unavailable for the catalog (%s)",
                        trial.id,
                        attempt,
                        "giving up on its files" if complete else "will retry",
                    )
        for index in indexes or [None]:
            catalog.ingest(trial, index)
        return complete

    def maintain_store(self) -> int:
        """Remove partial writes a crash left in the fs tiers' temporary directories (the daemon's
        sweeper calls it hourly; ``clean_tmp`` of the blob store, when it has one). Never raises.
        Returns the files removed."""
        clean = getattr(self.components.blobs, "clean_tmp", None)
        if not callable(clean):
            return 0
        try:
            return int(clean()[0])
        except Exception:
            log.exception("store maintenance failed; the next sweep tries again")
            return 0

    def maintain_tasks(self) -> bool:
        """Let the task store pack its loose objects if it can (``GitTaskStore.maintain``: ``git gc``
        past git's own ``gc.auto`` thresholds, bounded in time, without the store lock). The daemon's
        sweeper calls it hourly, outside any database transaction; called inside one it does
        nothing, so a gc never runs while the write lock is held. Never raises."""
        maintain = getattr(self.components.tasks, "maintain", None)
        if maintain is None:
            return False
        if self.db.in_tx:
            log.warning("task store maintenance skipped: called inside a database transaction")
            return False
        try:
            return bool(maintain())
        except Exception:
            log.exception("task store maintenance failed; the next sweep tries again")
            return False

    def check_catalog(self) -> int:
        """Queue every trial the catalog lacks (lost or unreadable parts) for ingest, with its
        verdict records from the event log, and flush. Trials with verdict records in the log whose
        records the catalog lacks (only the ``verdicts`` parts were lost) get their records queued
        too: every committed trial, and every failed or quarantined one whose end carried a verdict
        (a proposal, or a verdict a confirm policy or a human ratified). Returns how many trials were
        missing or lacked their verdicts (also kept in :attr:`catalog_missing` for ``brief``)."""
        catalog = self.components.catalog
        trial_ids = getattr(catalog, "trial_ids", None)
        if not callable(trial_ids):
            return 0
        verdict_trial_ids = getattr(catalog, "verdict_trial_ids", None)
        try:
            have = trial_ids()
            have_verdicts = verdict_trial_ids() if callable(verdict_trial_ids) else None
        except Exception as exc:
            if isinstance(exc, Unavailable) and exc.details.get("reason") == "memory_limit":
                # the memory limit, not the parts (a rebuild cannot help): name the setting
                self.catalog_check_error = f"{exc.message}; fix: {exc.details.get('fix')}"
                log.error(
                    "catalog check failed: %s; trials it lacks were not queued", self.catalog_check_error
                )
            else:
                self.catalog_check_error = f"{exc}; fix: run `nacra catalog rebuild`"
                log.exception("catalog check failed; run `nacra catalog rebuild`")
            return 0
        self.catalog_check_error = None
        missing = sorted({str(r["id"]) for r in self.db.query("SELECT id FROM trials")} - have)
        lacking = set(missing)
        ended: set[str] = set()  # failed or quarantined trials that may lack their verdict records
        if have_verdicts is not None:  # every committed trial has its commit's verdict record
            committed = self.db.query("SELECT id FROM trials WHERE state = 'committed'")
            lacking |= {str(r["id"]) for r in committed} - have_verdicts
            done = self.db.query(
                "SELECT id FROM trials WHERE state IN ('failed', 'quarantined')"
                " AND (verdict != 'PENDING' OR json_extract(data, '$.proposal') IS NOT NULL)"
            )
            ended = {str(r["id"]) for r in done} - have_verdicts - lacking
        if not lacking and not ended:
            self.catalog_missing = 0
            return 0
        records = [r for r in self._verdict_records() if r.trial in lacking or r.trial in ended]
        lacking |= {r.trial for r in records} & ended  # only those the log has records of
        self.catalog_missing = len(lacking)
        if not lacking:
            return 0
        log.warning(
            "the catalog lacks %d trial(s) of the control plane and the verdict records of %d trial(s); "
            "queueing them (%d verdict record(s))",
            len(missing),
            len(lacking - set(missing)) if have_verdicts is not None else 0,
            len(records),
        )
        self.queue_catalog(trials=dict.fromkeys(missing, True), verdicts=records, every_bundle=True)
        self.flush_catalog()
        return len(lacking)

    def rebuild_catalog(self, *, principal: Principal | None = None) -> dict[str, int]:
        """Write the catalog again from the trial projection (with the index of every bundle a trial
        has: the committed one and those of its ended attempts) and every verdict record in the event
        log, then record ``catalog.rebuilt``. Queued catalog
        rows written before the rebuild started are dropped (the rebuild covers them).

        Indexes are read :data:`REBUILD_INDEX_READERS` at a time. An index that is missing or invalid
        (``NotFound``, ``Conflict``) is skipped: its trial goes in without files (``skipped_indexes``).
        A store that cannot answer (``Unavailable``: an outage or a timeout) stops the rebuild before
        anything is swapped in: the old catalog stays and the ``Unavailable`` names the tier."""
        catalog = self.need("catalog")
        reader = self.components.bundles
        if self._rebuilding.is_set():
            raise Conflict("a catalog rebuild is already running", current="rebuilding")
        self._rebuilding.set()
        try:
            return self._rebuild_catalog(catalog, reader, principal)
        finally:
            self._rebuilding.clear()

    def _rebuild_catalog(
        self, catalog: Catalog, reader: BundleReader | None, principal: Principal | None
    ) -> dict[str, int]:
        skipped = 0
        with self._catalog_lock:
            row = self.db.query_one("SELECT COALESCE(MAX(id), 0) AS n FROM catalog_pending")
            covered = int(row["n"]) if row is not None else 0
            trials = self.repo.trials()

            def read_index(trial_id: str, attempt: int) -> BundleIndex:
                # the store's index, not one a reader cached earlier (the bundle may be gone since),
                # so a rebuild's files rows do not depend on how long nacrad has run
                assert reader is not None
                if getattr(reader, "caches_indexes", False):
                    return reader.index(trial_id, attempt, cached=False)  # type: ignore[call-arg]
                return reader.index(trial_id, attempt)

            def with_indexes() -> Iterator[tuple[Trial, BundleIndex | None]]:
                nonlocal skipped
                pool = ThreadPoolExecutor(REBUILD_INDEX_READERS, thread_name_prefix="nacra-rebuild")
                window: deque[tuple[Trial, Future[BundleIndex] | None]] = deque()
                pending = iter(trials)

                def submit() -> None:
                    trial = next(pending, None)
                    if trial is None:
                        return
                    # every attempt with a bundle (the files view lists each, as live ingests do),
                    # the latest last; a trial without one goes in without files
                    found = _bundle_attempts(trial, every=True)
                    if reader is None or not found:
                        window.append((trial, None))
                        return
                    for attempt in found:
                        window.append((trial, pool.submit(read_index, trial.id, attempt)))

                failed = False
                try:
                    for _ in range(REBUILD_INDEX_READERS * 2):
                        submit()
                    while window:
                        trial, future = window.popleft()
                        submit()
                        index = None
                        if future is not None:
                            try:
                                index = future.result()
                            except Unavailable as exc:
                                failed = True
                                raise self._rebuild_unavailable(trial, exc) from None
                            except Exception as exc:  # missing or invalid: the trial goes in without files
                                skipped += 1
                                log.warning(
                                    "catalog rebuild: bundle index of %s is missing (%s)", trial.id, exc
                                )
                        yield trial, index
                finally:
                    pool.shutdown(wait=not failed, cancel_futures=True)

            verdicts = list(self._verdict_records())
            rebuild = getattr(catalog, "rebuild", None)
            if callable(rebuild):  # a trial with several bundles comes once per bundle
                _, n_verdicts = rebuild(with_indexes(), verdicts)
            else:  # a catalog without rebuild: read everything first, then clear and ingest one by one
                rows = list(with_indexes())
                clear = getattr(catalog, "clear", None)
                if callable(clear):
                    clear()
                n_verdicts = 0
                for trial, index in rows:
                    catalog.ingest(trial, index)
                for record in verdicts:
                    catalog.record_verdict(record)
                    n_verdicts += 1
            n_trials = len(trials)
            with self.db.tx() as conn:
                conn.execute("DELETE FROM catalog_pending WHERE id <= ?", (covered,))
                self.events.append(
                    EventKind.CATALOG_REBUILT,
                    principal=principal or Principal.system(),
                    data={"trials": n_trials, "verdicts": n_verdicts, "skipped_indexes": skipped},
                )
            self.catalog_missing = 0
            self.catalog_check_error = None  # the rebuilt catalog holds every trial
        if skipped:
            log.warning(
                "catalog rebuild: %d bundle index(es) missing; those attempts went in without files", skipped
            )
        return {"trials": n_trials, "verdicts": n_verdicts, "skipped_indexes": skipped}

    @staticmethod
    def _rebuild_unavailable(trial: Trial, exc: Unavailable) -> Unavailable:
        store = exc.details.get("store")
        where = f"store tier {store!r}" if store else "the blob store"
        log.error(
            "catalog rebuild stopped: %s cannot be read (%s); the old catalog is kept", where, exc.message
        )
        return Unavailable(
            "blobs",
            f"catalog rebuild stopped: {where} did not answer for the bundle index of {trial.id} "
            f"({exc.message}); nothing was swapped in, the catalog is as it was. Check `nacra store "
            "tiers` and run `nacra catalog rebuild` again once the store answers",
            store=store,
            trial=trial.id,
            fix="check `nacra store tiers`, then run `nacra catalog rebuild` again once the store answers",
        )

    def _verdict_records(self) -> Iterator[VerdictRecord]:
        """Every verdict record in the event log, in order (commits, proposals, ratifications, STALE,
        the verdicts of failed and quarantined trials, and the resets of explicit retries)."""
        # In these events ``record`` is an attempt record; a verdict record travels as ``verdict``.
        ended = {
            EventKind.TRIAL_FAILED.value,
            EventKind.TRIAL_QUARANTINED.value,
            EventKind.TRIAL_REQUEUED.value,
        }
        kinds = [
            EventKind.TRIAL_COMMITTED,
            EventKind.VERDICT_PROPOSED,
            EventKind.VERDICT_RATIFIED,
            EventKind.VERDICT_STALE,
            EventKind.TASK_VERSION_CREATED,
            EventKind.WORKSPACE_COMMITTED,
            EventKind.TRIAL_FAILED,
            EventKind.TRIAL_QUARANTINED,
            EventKind.TRIAL_REQUEUED,
        ]
        since = 0
        while True:
            events = self.events.read(since, kinds, limit=5000)
            if not events:
                return
            for event in events:
                if event.kind in ended:
                    entries = [event.data, *(event.data.get("retry") or [])]
                    for entry in entries:
                        if entry.get("verdict"):
                            yield VerdictRecord.model_validate(entry["verdict"])
                    continue
                if event.data.get("record"):
                    yield VerdictRecord.model_validate(event.data["record"])
                for stale in event.data.get("stale") or []:
                    yield VerdictRecord.model_validate(stale)
            since = events[-1].seq

    def prune_ops(self) -> int:
        """Drop op-ledger entries past the retention period and expired upload tokens."""
        now = self.clock.now()
        cutoff = now - timedelta(days=self.config.limits.op_id_retention_days)
        pruned = self.ops.prune(cutoff)
        with self.db.tx() as conn:
            conn.execute("DELETE FROM uploads WHERE expires_at < ?", (format_ts(now - timedelta(days=1)),))
        return pruned

    def sync_policy_files(self, principal: Principal | None = None, adopt: Sequence[str] = ()) -> list[str]:
        """Record ``policies/*.cel`` files as ``policy.set`` events when new, or when changed on disk
        and not since replaced through the API. Returns the names recorded.

        Each file loads on its own: a broken file never keeps the others (or the control plane) down.
        Its error is kept in :attr:`policy_file_errors` (``file name -> message``, shown by ``brief``)
        until the file loads or is removed. A changed file whose policy was last set through the API
        is never applied implicitly (a stale file must not replace a newer API edit on every start):
        it is kept in :attr:`policy_ignored_files` (``file name -> reason``, shown by ``brief`` and in
        ``PolicySync.ignored``) unless ``adopt`` names its policy (a human owner's explicit
        ``nacra policy sync --adopt NAME``), which records the file over the API version."""
        engine = self.components.policy
        directory = self.config.policies_dir
        if engine is None or not directory.is_dir():
            self.policy_file_errors = {}
            self.policy_ignored_files = {}
            self._ignored_basis = {}
            return []
        recorded: list[str] = []
        actor = principal or Principal.system()
        loaded: list[tuple[str, Policy]] = []
        errors: dict[str, str] = {}
        ignored: dict[str, str] = {}
        basis: dict[str, tuple[str, str, int]] = {}
        digests: dict[str, str] = {}
        for path in sorted(directory.glob("*.cel")):
            if path.name.startswith(".") or not path.is_file():
                continue
            try:
                digests[path.name] = digest_bytes(path.read_bytes())
                loaded.append((path.name, engine.load_file(path)))
            except InvalidRequest as exc:
                errors[path.name] = exc.message
            except OSError as exc:
                errors[path.name] = f"cannot read the file: {exc.strerror or exc}"
        self.policy_file_errors = errors
        for name, message in errors.items():
            log.error("policy file %s not loaded: %s", name, message)
        for file_name, policy in loaded:
            existing = self.repo.policy(policy.name)
            if existing is not None:
                current, origin = existing
                if current.hash == policy.hash:
                    continue
                if origin != "file" and policy.name not in adopt:
                    ignored[file_name] = _ignored_reason(current)
                    basis[file_name] = (policy.name, digests[file_name], current.version)
                    log.warning("policy file %s not applied: %s", file_name, ignored[file_name])
                    continue
            version = existing[0].version + 1 if existing else 1
            record = policy.model_copy(
                update={
                    "hash": digest_bytes(policy.source.encode("utf-8")),
                    "updated_by": actor,
                    "updated_at": self.clock.now(),
                    "version": version,
                }
            )
            self.events.append(
                EventKind.POLICY_SET,
                principal=actor,
                subject=policy.name,
                data={
                    "name": record.name,
                    "hook": record.hook.value,
                    "hash": record.hash,
                    "previous_hash": existing[0].hash if existing else None,
                    "policy": record.model_dump(mode="json"),
                    "origin": "file",
                },
            )
            recorded.append(policy.name)
        self.policy_ignored_files = ignored
        self._ignored_basis = basis
        return recorded

    def ignored_policy_files(self) -> dict[str, str]:
        """:attr:`policy_ignored_files` as they stand now (what ``brief`` shows): an entry whose file
        was removed, or whose policy was since put with the file's content, is gone, and one whose
        file or policy changed is judged again, so the remedy an owner followed (``nacra policy put
        X.cel --if-version N``, removing the file) clears the item without a ``policy sync``."""
        engine = self.components.policy
        out: dict[str, str] = {}
        for file_name, reason in self.policy_ignored_files.items():
            basis = self._ignored_basis.get(file_name)
            path = self.config.policies_dir / file_name
            existing = self.repo.policy(basis[0]) if basis is not None else None
            try:
                data = path.read_bytes()
            except OSError:
                continue  # the file is gone: nothing waits to be applied
            if basis is None or existing is None or engine is None:
                out[file_name] = reason
                continue
            current, origin = existing
            if (digest_bytes(data), current.version) == basis[1:]:
                out[file_name] = reason  # nothing changed since the sync
                continue
            try:
                policy = engine.load_file(path)
            except InvalidRequest:
                continue  # it no longer loads: the next sync reports that
            if current.hash != policy.hash and origin != "file":
                out[file_name] = _ignored_reason(current)
        return out

    def policy_from_source(self, name: str, source: str, hook: Any) -> Policy:
        """An ad-hoc policy object (``stop_when`` and task-selector expressions)."""
        return Policy(name=name, hook=hook, source=source, hash=digest_bytes(source.encode("utf-8")))


def _ignored_reason(current: Policy) -> str:
    """Why a changed ``policies/<name>.cel`` is not applied: ``current`` (its policy now) was last set
    through the API."""
    writer = current.updated_by.label if current.updated_by is not None else "an unknown writer"
    return (
        f"policy {current.name!r} was last set through the API (version {current.version}, by {writer}), "
        f"so the file is not applied: `nacra policy sync --adopt {current.name}` records it over that "
        f"version, or `nacra policy show {current.name}` prints what is in force"
    )
