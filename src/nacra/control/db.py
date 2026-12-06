"""SQLite (WAL) storage of the control plane: connection, schema and transactions.

One :class:`Database` holds one *write* connection and a small pool of read-only connections.
Every write runs on the write connection inside :meth:`Database.tx` (``BEGIN IMMEDIATE``) under a
re-entrant lock, so a mutation's event, its projection updates, its lease changes and its op-ledger
entry commit together or not at all. Reads (:meth:`Database.read`, :meth:`Database.query`) take a
pooled read-only connection and never wait for the write lock: WAL lets readers run next to the
writer, and each read block sees one consistent snapshot of the last commit. A read inside this
thread's own transaction uses the write connection, so it sees the transaction's uncommitted writes.
Waiters (``events_wait``, ``lease_trial``) block on :attr:`Database.changed` outside the lock and are
woken after every commit that appended events.

Tables fall into three groups:

* the **event log** (``events``), append-only (triggers refuse UPDATE and DELETE);
* **projections** (``users``, ``tokens``, ``campaigns``, ``plans``, ``trials``, ``decisions``,
  ``journal``, ``work_items``, ``accounts``, ``hosts``, ``policies``, ``workspaces``,
  ``task_heads``, ``system``, ``token_spend``),
  written only by :class:`~nacra.control.projector.Projector` from events, so they can be rebuilt by
  replaying the log;
* **runtime state** that is not derived from events (``ops`` op ledger, ``leases`` and
  ``lease_epochs``, ``uploads``, ``host_seen``, ``catalog_pending``, ``agent_sessions``,
  ``human_token_use``): heartbeats renew leases many times a minute and must not grow the log.
  ``catalog_pending`` holds the catalog writes a committed mutation still owes (written in the
  mutation's transaction, deleted once the catalog has them). ``agent_sessions`` binds each explicitly
  presented agent session to its token; ``human_token_use`` records the agent sessions that called
  with a human's own token (``brief`` tells that token's user).
"""

from __future__ import annotations

import json
import math
import os
import secrets
import sqlite3
import threading
from collections import deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from nacra.core.clock import Clock, SystemClock, format_ts
from nacra.core.errors import Unavailable

__all__ = [
    "HOME_FORMAT",
    "HOME_ID_KEY",
    "LEASE_COLUMNS",
    "PROJECTION_TABLES",
    "RUNTIME_TABLES",
    "SPEND_BACKFILL_KEY",
    "SYNCHRONOUS_MODES",
    "TRIAL_COLUMNS",
    "WRITE_OUTAGES_KEPT",
    "Database",
    "HomeFormatError",
    "WriteFailure",
    "check_home_format",
    "cost_text",
    "dumps",
    "is_disk_error",
    "loads",
    "new_home_id",
    "read_home_id",
    "recorded_cost",
]

SCHEMA_VERSION = 1

HOME_FORMAT = 2
"""Format of the data a home holds (``meta.home_format``), recorded when its database is created.

The format changes when data written by one development version means something else to the next
one, for example a new dep-key formula: dep keys stored with trials would no longer match the keys
the task store computes, and every result would turn STALE. Nacra 0.1 is unreleased and migrates
no development homes, so a home of another format is refused (:class:`HomeFormatError`).

* 1: homes created before the format was recorded (no ``home_format`` row).
* 2: dep keys include the ``other`` subtree (top-level task files outside the five named ones).
"""


class HomeFormatError(RuntimeError):
    """The database belongs to a home of another format (see :data:`HOME_FORMAT`)."""

    def __init__(self, path: Path, found: int) -> None:
        self.path = path
        self.found = found
        self.expected = HOME_FORMAT  # the format this version reads
        if found < HOME_FORMAT:
            message = (
                f"{path} belongs to a home created by an older development version of Nacra (home format "
                f"{found}; this version reads format {HOME_FORMAT}). Nacra 0.1 does not migrate development "
                "homes: export what you need with the version that created it (nacra query, or the "
                "Parquet files under catalog/), then move the home away and run `nacra init` again"
            )
        else:
            message = (
                f"{path} belongs to a home created by a newer version of Nacra (home format {found}; this "
                f"version reads format {HOME_FORMAT}): run that version, or upgrade this installation"
            )
        super().__init__(message)


PROJECTION_TABLES: tuple[str, ...] = (
    "users",
    "tokens",
    "campaigns",
    "plans",
    "trials",
    "decisions",
    "journal",
    "work_items",
    "accounts",
    "hosts",
    "policies",
    "workspaces",
    "task_heads",
    "system",
    "token_spend",
)
"""Tables written only by the projector (rebuildable from ``events``)."""

RUNTIME_TABLES: tuple[str, ...] = (
    "ops",
    "leases",
    "lease_epochs",
    "uploads",
    "host_seen",
    "catalog_pending",
    "agent_sessions",
    "human_token_use",
)
"""Tables of runtime state that are not derived from events."""

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- ------------------------------------------------------------------ event log (append-only)
CREATE TABLE IF NOT EXISTS events (
    seq       INTEGER PRIMARY KEY,
    kind      TEXT NOT NULL,
    ts        TEXT NOT NULL,
    op_id     TEXT,
    principal TEXT NOT NULL,
    user      TEXT NOT NULL,
    subject   TEXT,
    campaign  TEXT,
    data      TEXT NOT NULL,
    prev_hash TEXT,
    hash      TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS events_kind ON events(kind, seq);
CREATE INDEX IF NOT EXISTS events_campaign ON events(campaign, seq);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;

-- ------------------------------------------------------------------ runtime state
CREATE TABLE IF NOT EXISTS ops (
    user       TEXT NOT NULL,
    op_id      TEXT NOT NULL,
    digest     TEXT NOT NULL,
    response   TEXT NOT NULL,
    seq        INTEGER,
    created_at TEXT NOT NULL,
    PRIMARY KEY (user, op_id)
);
CREATE INDEX IF NOT EXISTS ops_created ON ops(created_at);

CREATE TABLE IF NOT EXISTS leases (
    id             TEXT PRIMARY KEY,
    kind           TEXT NOT NULL,
    resource       TEXT NOT NULL,
    holder         TEXT NOT NULL,
    holder_user    TEXT NOT NULL,
    holder_session TEXT,
    epoch          INTEGER NOT NULL,
    ttl_s          REAL NOT NULL,
    acquired_at    TEXT NOT NULL,
    renewed_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    state          TEXT NOT NULL,   -- active | released | expired
    ended_at       TEXT,
    gap_renewed_at TEXT,            -- the renewal before the lease's latest gap of a whole TTL without one
    gap_ended_at   TEXT             -- the renewal that ended that gap
);
CREATE INDEX IF NOT EXISTS leases_resource ON leases(resource, state);
CREATE INDEX IF NOT EXISTS leases_active ON leases(state, expires_at);
CREATE INDEX IF NOT EXISTS leases_holder ON leases(holder_user, state);
-- brief's lapse check (_lapsing_hosts): one host's newest trial leases, newest first
CREATE INDEX IF NOT EXISTS leases_trial_host ON leases(json_extract(holder, '$.host')) WHERE kind = 'trial';

CREATE TABLE IF NOT EXISTS lease_epochs (
    resource TEXT PRIMARY KEY,
    epoch    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS uploads (
    token      TEXT PRIMARY KEY,
    trial      TEXT NOT NULL,
    attempt    INTEGER NOT NULL,
    lease_id   TEXT NOT NULL,
    epoch      INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    digest     TEXT NOT NULL,
    size       INTEGER NOT NULL,
    key        TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    done       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS host_seen (
    host      TEXT PRIMARY KEY,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_sessions (
    session    TEXT PRIMARY KEY,   -- ses_<ULID> presented in X-Nacra-Session
    token_id   TEXT NOT NULL,      -- the token that used it first; no other token may use it
    user       TEXT NOT NULL,
    first_seen TEXT NOT NULL
);

-- agent sessions that called with a human's own token (no parent, no agent): brief tells its user
CREATE TABLE IF NOT EXISTS human_token_use (
    token_id   TEXT NOT NULL,
    session    TEXT NOT NULL,
    user       TEXT NOT NULL,
    harness    TEXT,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,      -- written at most once a minute per (token, session)
    PRIMARY KEY (token_id, session)
);
CREATE INDEX IF NOT EXISTS human_token_use_user ON human_token_use(user, last_seen);

CREATE TABLE IF NOT EXISTS catalog_pending (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    kind   TEXT NOT NULL,           -- 'trial' | 'trial+index' | 'verdict'
    trial  TEXT NOT NULL,
    record TEXT,                    -- the verdict record (JSON) for kind 'verdict'; for 'trial+index',
                                    -- {"attempts": [...]}: whose bundles to index (NULL: the latest)
    tries  INTEGER NOT NULL DEFAULT 0  -- flushes that could not read the bundle index yet
);

-- ------------------------------------------------------------------ projections
CREATE TABLE IF NOT EXISTS users (
    id   TEXT PRIMARY KEY,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tokens (
    id          TEXT PRIMARY KEY,
    user        TEXT NOT NULL,
    secret_hash TEXT NOT NULL UNIQUE,
    data        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS tokens_user ON tokens(user);

CREATE TABLE IF NOT EXISTS campaigns (
    name    TEXT PRIMARY KEY,
    decided TEXT NOT NULL DEFAULT '{}',
    data    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
    id       TEXT PRIMARY KEY,
    campaign TEXT NOT NULL,
    spec     TEXT NOT NULL,
    entries  TEXT NOT NULL DEFAULT '[]',  -- per planned trial: dep_key and task labels
    data     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS plans_campaign ON plans(campaign);
-- unexpired plans (brief) and long-expired ones (pruning) without reading every plan
CREATE INDEX IF NOT EXISTS plans_expiry ON plans(julianday(json_extract(data, '$.expires_at')));

CREATE TABLE IF NOT EXISTS trials (
    id            TEXT PRIMARY KEY,
    key           TEXT NOT NULL,
    campaign      TEXT,
    arm           TEXT NOT NULL,
    task          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    state         TEXT NOT NULL,
    verdict       TEXT NOT NULL,
    host          TEXT,
    priority      INTEGER NOT NULL DEFAULT 0,
    created_seq   INTEGER NOT NULL,
    task_labels   TEXT NOT NULL DEFAULT '{}',
    account_lease TEXT,
    -- what a queue scan reads of a placement group without loading the trial (see TRIAL_COLUMNS)
    task_version  TEXT NOT NULL DEFAULT '',
    launcher      TEXT NOT NULL DEFAULT '',  -- launched_by.user
    launcher_token TEXT,                     -- launched_by.token_id
    data          TEXT NOT NULL
);
-- per-campaign progress (brief, campaign_get) counts state and verdict from this index alone
CREATE INDEX IF NOT EXISTS trials_progress ON trials(campaign, state, verdict);
DROP INDEX IF EXISTS trials_campaign;  -- (campaign, state): a prefix of trials_progress
-- open verdict proposals per campaign (brief): only trials with a proposal are in it
CREATE INDEX IF NOT EXISTS trials_proposal ON trials(campaign, json_extract(data, '$.proposal.verdict'))
    WHERE json_extract(data, '$.proposal') IS NOT NULL;
CREATE INDEX IF NOT EXISTS trials_campaign_seq ON trials(campaign, created_seq, id);  -- trial_list pages
CREATE INDEX IF NOT EXISTS trials_seq ON trials(created_seq, id);
CREATE INDEX IF NOT EXISTS trials_key ON trials(key);
-- each campaign's queue in scheduling order (lease_trial reads one campaign at a time, no sort)
CREATE INDEX IF NOT EXISTS trials_queue ON trials(state, campaign, priority DESC, created_seq, id);
CREATE INDEX IF NOT EXISTS trials_task ON trials(task);
CREATE INDEX IF NOT EXISTS trials_host ON trials(host, state);

CREATE TABLE IF NOT EXISTS decisions (
    id    TEXT PRIMARY KEY,
    n     INTEGER NOT NULL UNIQUE,
    state TEXT NOT NULL,
    scope TEXT NOT NULL,
    data  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS journal (
    id       TEXT PRIMARY KEY,
    campaign TEXT,
    kind     TEXT NOT NULL,
    seq      INTEGER NOT NULL,
    data     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS journal_kind ON journal(kind, seq);

CREATE TABLE IF NOT EXISTS work_items (
    id         TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    state      TEXT NOT NULL,
    campaign   TEXT,
    priority   INTEGER NOT NULL,
    created_seq INTEGER NOT NULL,
    data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS work_queue ON work_items(state, priority, created_seq);

CREATE TABLE IF NOT EXISTS accounts (
    name  TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    data  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id   TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
    name   TEXT PRIMARY KEY,
    hook   TEXT NOT NULL,
    origin TEXT NOT NULL,
    data   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspaces (
    id     TEXT PRIMARY KEY,
    task   TEXT NOT NULL,
    closed INTEGER NOT NULL DEFAULT 0,
    data   TEXT NOT NULL
);

-- the task head as the event log has seen it (task.version_created, workspace.committed)
CREATE TABLE IF NOT EXISTS task_heads (
    task      TEXT PRIMARY KEY,
    version   TEXT NOT NULL,
    commit_id TEXT,
    origin    TEXT NOT NULL,   -- import | workspace | recovered
    workspace TEXT,            -- the workspace whose commit moved it (origin workspace)
    seq       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- the cost adapters reported (outcome.metrics.cost_usd) per ended attempt, for max_usd_per_day:
-- one row per trial.committed / trial.requeued / trial.failed event that reports one
CREATE TABLE IF NOT EXISTS token_spend (
    seq      INTEGER PRIMARY KEY,   -- the attempt-ending event
    ts       TEXT NOT NULL,         -- its time (canonical timestamp)
    trial    TEXT NOT NULL,
    token    TEXT,                  -- the trial's launcher token (launched_by.token_id)
    nano_usd INTEGER NOT NULL       -- the cost in units of 1e-9 USD (sums are exact)
);
CREATE INDEX IF NOT EXISTS token_spend_ts ON token_spend(ts);
"""

_TRIAL_INDEXES = """
-- the queue scan (Repo.queued): only queued trials, with every column it reads, so leaving refused
-- placement groups and held launcher tokens out reads no table row and other trial updates never touch it
CREATE INDEX IF NOT EXISTS trials_queued_scan ON trials(
    campaign, priority DESC, created_seq, id, arm, task, task_version, task_labels, launcher, launcher_token
) WHERE state = 'queued';
-- per-campaign arm/task counts (Repo.arm_counts / arm_counts_by_task) from this covering index alone
CREATE INDEX IF NOT EXISTS trials_campaign_counts ON trials(
    campaign, arm, task, verdict, state
) WHERE state != 'cancelled';
"""

TRIAL_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("task_version", "TEXT NOT NULL DEFAULT ''", "COALESCE(json_extract(data, '$.spec.task_version'), '')"),
    ("launcher", "TEXT NOT NULL DEFAULT ''", "COALESCE(json_extract(data, '$.launched_by.user'), '')"),
    ("launcher_token", "TEXT", "json_extract(data, '$.launched_by.token_id')"),
)
"""Columns of ``trials`` that copy fields of its ``data`` that never change after creation, so a queue
scan reads a trial's placement group and launcher token from the row without parsing it: ``(name,
declaration, expression that fills it from data)``. A database created before a column existed gets it
when it is opened (``ALTER TABLE`` and one ``UPDATE``); the projector writes them on insert."""

LEASE_COLUMNS: tuple[tuple[str, str], ...] = (("gap_renewed_at", "TEXT"), ("gap_ended_at", "TEXT"))
"""Columns of ``leases`` added after the table: ``(name, declaration)``. A database created before a
column existed gets it, empty, when it is opened (``ALTER TABLE``)."""

WRITE_OUTAGES_KEPT = 16
"""How many of the latest times the database refused writes :attr:`Database.write_outages` keeps."""

SPEND_BACKFILL_KEY = "token_spend_backfilled"
"""``meta`` key set once ``token_spend`` holds every reported cost of the event log (at creation for a
new database; :meth:`~nacra.control.projector.Projector.backfill_spend` for an older one)."""

COST_USD_MAX = 1e9
"""The largest cost one attempt records in ``token_spend`` (1e18 units of 1e-9 USD, inside SQLite's
64-bit INTEGER): a representation bound of the spend index, not a policy. An adapter that reports a
larger finite ``outcome.metrics.cost_usd`` is recorded at this value (it still counts toward
``budget.max_usd`` and ``max_usd_per_day``, so a budget holds) and the commit carries an outcome
warning. The sums over the index are overflow-proof whatever the rows hold (round 8, C01)."""


def recorded_cost(usd: object) -> float | None:
    """The cost ``token_spend`` records for a reported ``outcome.metrics.cost_usd``: ``None`` unless it
    is a positive finite number (not a bool), else that number as a float, at most
    :data:`COST_USD_MAX`. A metric may be a Python ``int`` of any size (``metrics`` keeps a JSON
    integer as one), so it is compared with the bound before it is converted: an integer beyond the
    float range is recorded at the bound instead of raising ``OverflowError`` (round 8 review)."""
    if isinstance(usd, bool) or not isinstance(usd, int | float):
        return None
    if not 0 < usd < float("inf"):
        return None
    return COST_USD_MAX if usd >= COST_USD_MAX else float(usd)


def cost_text(usd: float) -> str:
    """``usd`` for a message: ``{usd:g}``, or for an integer beyond the float range its order of
    magnitude (``an integer of about 1e+400``), which neither converts it to a float nor prints its
    digits."""
    try:
        return f"{usd:g}"
    except OverflowError:
        return f"an integer of about 1e+{int(int(usd).bit_length() * math.log10(2))}"


def _private_files(path: Path) -> None:
    """Create the database file owner-only (0600) and make it and its ``-wal``/``-shm`` files 0600.

    The database holds events, token hashes and results; SQLite creates the ``-wal`` and ``-shm``
    files with the database file's mode, so a private database file keeps them private too."""
    if not path.exists():
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
    for file in (path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")):
        try:
            if file.exists() and file.stat().st_mode & 0o077:
                file.chmod(0o600)
        except OSError:  # pragma: no cover - not ours to change (read-only mounts, other owners)
            pass


def _recorded_format(conn: sqlite3.Connection) -> int | None:
    """The home format a database records: ``None`` for a new database (no ``meta`` rows yet), 1 for
    one that predates the format (``meta`` without a ``home_format`` row)."""
    exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").fetchone()
    if exists is None:
        return None
    rows = {str(r[0]): str(r[1]) for r in conn.execute("SELECT key, value FROM meta").fetchall()}
    if not rows:
        return None
    raw = rows.get("home_format")
    return int(raw) if raw is not None and raw.isdigit() else 1


HOME_ID_KEY = "home_id"
"""``meta`` key of the home's id: ``home_`` and 16 random hex characters, made when a ``nacrad``
(or ``nacra init``) first opens the database, older homes included. Not a secret: ``GET /healthz``
reports it, so a client can tell that the ``nacrad`` at its URL serves another home than its own."""


def new_home_id() -> str:
    return f"home_{secrets.token_hex(8)}"


def read_home_id(path: Path | str) -> str | None:
    """The home id recorded in the database at ``path``, or ``None`` (no database, one that has none
    yet, or one that cannot be read). Reads only, like :func:`check_home_format`; never raises."""
    path = Path(path)
    if not path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"{path.absolute().as_uri()}?mode=rw", uri=True, timeout=5.0)
        try:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (HOME_ID_KEY,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    return str(row[0]) if row is not None and row[0] else None


def check_home_format(path: Path | str) -> None:
    """Raise :class:`HomeFormatError` if the database at ``path`` belongs to a home of another
    format. A missing or new database passes. Reads only, and leaves no file behind: ``nacrad``,
    ``nacra init``/``up`` and :class:`Database` check before they create anything in the home or
    switch the database to WAL, so a refused home is left as it was. (A read-write connection that
    only reads is used on purpose: on a WAL database a read-only one would leave ``-wal``/``-shm``
    files behind.) A disk error (SQLite cannot create or grow the ``-shm`` file: a full disk, a
    file-size limit) is :class:`~nacra.core.errors.Unavailable` (:func:`open_failed`)."""
    path = Path(path)
    if not path.is_file():
        return
    try:
        conn = sqlite3.connect(f"{path.absolute().as_uri()}?mode=rw", uri=True, timeout=30.0)
        try:
            found = _recorded_format(conn)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        if is_disk_error(exc):
            raise open_failed(path, exc) from exc
        raise
    if found is not None and found != HOME_FORMAT:
        raise HomeFormatError(path, found)


def dumps(obj: Any) -> str:
    """Compact, key-sorted JSON text for storage (callers pass JSON-native values)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def loads(text: str | None) -> Any:
    return None if text is None else json.loads(text)


_DISK_ERRORS = frozenset({sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL})


def is_disk_error(exc: BaseException) -> bool:
    """Whether ``exc`` is SQLite failing to write the database file: ``SQLITE_IOERR`` (a failed
    write or sync, a file-size limit) or ``SQLITE_FULL`` (no space left)."""
    if not isinstance(exc, sqlite3.Error):
        return False
    code = getattr(exc, "sqlite_errorcode", None)
    if isinstance(code, int):
        return code & 0xFF in _DISK_ERRORS
    text = str(exc).lower()
    return "disk i/o error" in text or "database or disk is full" in text


def _sqlite_error(exc: sqlite3.Error) -> str:
    """SQLite's error name and message, as errors and ``/healthz`` show them."""
    name = getattr(exc, "sqlite_errorname", None) or type(exc).__name__
    return f"{name}: {exc}"[:300]


def open_failed(path: Path, exc: sqlite3.Error) -> Unavailable:
    """The error of a disk error while the database is opened (``nacrad``'s start, ``nacra
    init``/``up``/``serve``): ``unavailable`` (``component: database``, ``reason: disk``) with
    SQLite's error and the fix, which the daemon and the CLI print as one line, not a traceback."""
    error = _sqlite_error(exc)
    return Unavailable(
        "database",
        f"cannot open the database {path} ({error})",
        reason="disk",
        error=error,
        fix=f"free disk space on the filesystem of {path.parent} (or raise the file-size limit, "
        "ulimit -f, of the process), then start it again",
    )


@dataclass(frozen=True)
class WriteFailure:
    """Writes to the database fail (:meth:`Database.tx`): since when, how often, the last error."""

    since: datetime
    last: datetime
    error: str
    failures: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "since": format_ts(self.since),
            "last": format_ts(self.last),
            "error": self.error,
            "failures": self.failures,
        }


class _Waiter:
    """A thread waiting for a pooled read connection. Each waiter sleeps on its own condition (on
    the pool's lock), so handing a connection to one waiter wakes only that thread instead of
    every queued reader (which made per-call CPU grow with the number of reads in flight)."""

    __slots__ = ("cond", "conn", "may_open")

    def __init__(self, lock: threading.Lock) -> None:
        self.cond = threading.Condition(lock)
        self.conn: sqlite3.Connection | None = None  # handed over by _checkin
        self.may_open = False  # set when a slot freed up and this waiter may open a connection

    def hand(self, conn: sqlite3.Connection) -> None:
        """Give this waiter ``conn`` and wake it (the caller holds the pool lock)."""
        self.conn = conn
        self.cond.notify()

    def allow_open(self) -> None:
        """Let this waiter open a new connection in a freed slot and wake it (pool lock held)."""
        self.may_open = True
        self.cond.notify()


SYNCHRONOUS_MODES: tuple[str, ...] = ("FULL", "NORMAL")
"""Accepted ``PRAGMA synchronous`` settings of the write connection (see :class:`Database`)."""


class Database:
    """The control-plane database (one SQLite file in WAL mode).

    ``read_connections`` bounds the pool of read-only connections (opened lazily; ``0`` makes every
    read share the write connection and its lock). ``synchronous`` is the write connection's
    ``PRAGMA synchronous``: ``FULL`` (the default) syncs the WAL on every commit; ``NORMAL`` syncs
    only at checkpoints, which in WAL mode survives a crash of the process but can lose the last
    commits on a power loss or an operating-system crash.
    """

    def __init__(
        self,
        path: Path | str,
        *,
        read_connections: int = 4,
        synchronous: str = "FULL",
        clock: Clock | None = None,
    ) -> None:
        mode = str(synchronous).upper()
        if mode not in SYNCHRONOUS_MODES:
            raise ValueError(f"synchronous must be one of {SYNCHRONOUS_MODES}, got {synchronous!r}")
        self.path = Path(path)
        check_home_format(self.path)  # before anything is created, chmod-ed or switched to WAL
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _private_files(self.path)
        try:
            self._conn = sqlite3.connect(
                str(self.path), check_same_thread=False, isolation_level=None, timeout=30.0
            )
        except sqlite3.Error as exc:
            if is_disk_error(exc):
                raise open_failed(self.path, exc) from exc
            raise
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._owner: int | None = None  # thread holding the write transaction
        self._depth = 0
        self._appended = False
        self.changed = threading.Condition(threading.Lock())
        """Notified after every commit that appended events (and after lease changes)."""
        self._clock: Clock = clock or SystemClock()
        self._write_failure: WriteFailure | None = None  # writes fail now (no commit since)
        self._write_outages: tuple[tuple[datetime, datetime | None], ...] = ()
        """The latest times writes failed, oldest first (at most :data:`WRITE_OUTAGES_KEPT`): ``(first
        failure, first commit after it)``, ``None`` as the end while they still fail (kept after they
        recover: a lease renewal or a host contact missed then). Replaced, never changed in place, so
        other threads read it without the write lock."""
        self._uncompensated: tuple[datetime, datetime | None] | None = None
        """Like the latest :attr:`_write_outages`, until leases were compensated for it
        (:meth:`claim_write_gap`); it begins earlier when the failed transaction owed leases time
        from earlier (``owed_from``, :meth:`tx`)."""
        self._compensating = False  # the current transaction compensates leases for _uncompensated
        self._owed_from: datetime | None = None  # the current transaction's ``owed_from`` (see tx)
        self._doomed: sqlite3.Error | None = None  # a disk error inside the current transaction
        self._generation = 0
        self._closing = False
        self._pool_size = max(0, int(read_connections))
        self._pool_lock = threading.Lock()  # guards the pool; each waiter sleeps on its own condition
        self._idle: list[sqlite3.Connection] = []
        self._waiters: deque[_Waiter] = deque()  # threads waiting for a read connection, oldest first
        self._opened = 0  # pooled read connections currently open (idle or in use)
        self._closed = False
        self._local = threading.local()  # .conn: the read connection of this thread's read block
        try:
            self._open(mode)
        except sqlite3.Error as exc:
            self._conn.close()
            if is_disk_error(exc):  # the WAL or -shm file cannot be created or grown: no traceback
                raise open_failed(self.path, exc) from exc
            raise

    def _open(self, mode: str) -> None:
        """Switch the new write connection to WAL and ``mode``, check the home format again and
        create or update the schema."""
        with self._lock:
            journal = self._conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if str(journal).lower() != "wal":  # pragma: no cover - depends on the filesystem
                raise RuntimeError(f"cannot enable WAL mode on {self.path} (got {journal!r})")
            _private_files(self.path)  # the -wal and -shm files that WAL mode just created
            self._conn.execute(f"PRAGMA synchronous={mode}")
            self._conn.execute("PRAGMA busy_timeout=30000")
            try:
                self._check_home_format()  # again, before the schema script touches older tables
            except HomeFormatError:
                self._conn.close()
                raise
            new = _recorded_format(self._conn) is None
            self._conn.executescript(_SCHEMA)
            self._add_lease_columns()
            self._add_trial_columns()
            self._add_trial_indexes()
            for key, value in (
                ("schema_version", SCHEMA_VERSION),
                ("home_format", HOME_FORMAT),
                (HOME_ID_KEY, new_home_id()),  # an older home gets its id on its next open
            ):
                self._conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)", (key, str(value)))
            row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (HOME_ID_KEY,)).fetchone()
            self.home_id: str = str(row[0])
            """This home's id (:data:`HOME_ID_KEY`), read once when the database opens."""
            if new:  # a new database has nothing to backfill
                done = "INSERT OR IGNORE INTO meta(key, value) VALUES (?, '1')"
                self._conn.execute(done, [SPEND_BACKFILL_KEY])

    def _add_lease_columns(self) -> None:
        """Add the :data:`LEASE_COLUMNS` a database created before them lacks (runtime state: empty)."""
        have = {str(r[1]) for r in self._conn.execute("PRAGMA table_info(leases)").fetchall()}
        for name, declaration in LEASE_COLUMNS:  # fixed names and declarations
            if name not in have:
                self._conn.execute(f"ALTER TABLE leases ADD COLUMN {name} {declaration}")

    def _add_trial_columns(self) -> None:
        """Add the :data:`TRIAL_COLUMNS` a database created before them lacks, filled from ``data``."""
        have = {str(r[1]) for r in self._conn.execute("PRAGMA table_info(trials)").fetchall()}
        missing = [c for c in TRIAL_COLUMNS if c[0] not in have]
        if not missing:
            return
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for name, declaration, fill in missing:  # fixed names and expressions
                self._conn.execute(f"ALTER TABLE trials ADD COLUMN {name} {declaration}")
                self._conn.execute(f"UPDATE trials SET {name} = {fill}")  # noqa: S608
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        self._conn.execute("COMMIT")

    def _add_trial_indexes(self) -> None:
        """Indexes on :data:`TRIAL_COLUMNS` (created once the columns exist)."""
        self._conn.executescript(_TRIAL_INDEXES)

    def meta(self, key: str) -> str | None:
        """A value of the ``meta`` table."""
        row = self.query_one("SELECT value FROM meta WHERE key = ?", [key])
        return str(row["value"]) if row is not None else None

    def _check_home_format(self) -> None:
        found = _recorded_format(self._conn)
        if found is not None and found != HOME_FORMAT:
            raise HomeFormatError(self.path, found)

    @property
    def home_format(self) -> int:
        """The format recorded in this database (:data:`HOME_FORMAT` for every database it opens)."""
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key = 'home_format'").fetchone()
        return int(row[0]) if row is not None else 1

    # ------------------------------------------------------------------------ transactions

    @contextmanager
    def tx(self, *, owed_from: datetime | None = None) -> Iterator[sqlite3.Connection]:
        """A write transaction (``BEGIN IMMEDIATE``).

        Re-entrant: a nested call runs inside a SAVEPOINT of the outer transaction, so a nested block
        that raises undoes only its own writes (even when the caller catches the error) and the outer
        transaction commits or rolls back as a whole.

        ``owed_from``: should this transaction fail to write (its begin, body or commit, also for a
        nested call's part), the time leases are owed compensation for (:attr:`write_gap`) begins
        no later than this, not at the failure: the transaction gave the leases time they are owed
        since then (a freeze's extension, :meth:`~nacra.control.leases.SqliteLeaseManager.extend_for_pause`),
        so the compensation once writes work again makes up for that time too. Set atomically with
        the failure, before another thread can judge a lease on the gap.
        """
        with self._lock:
            outer = self._depth == 0
            savepoint = f"sp{self._depth}"
            if outer:
                self._owed_from = owed_from
                if self._conn.in_transaction:  # a rollback after a failed write failed too
                    self._rollback()
                try:
                    self._conn.execute("BEGIN IMMEDIATE")
                except sqlite3.Error as exc:
                    if is_disk_error(exc):
                        raise self._write_failed(exc) from exc
                    raise
                self._appended = False
                self._compensating, self._doomed = False, None
                self._owner = threading.get_ident()
            else:
                if owed_from is not None:  # the outer transaction's failure owes it too
                    owed = self._owed_from
                    self._owed_from = owed_from if owed is None else min(owed, owed_from)
                self._conn.execute(f"SAVEPOINT {savepoint}")
            self._depth += 1
            try:
                yield self._conn
            except BaseException as exc:
                self._depth -= 1
                if outer:
                    self._end_failed()
                    failed = exc if isinstance(exc, sqlite3.Error) and is_disk_error(exc) else self._doomed
                    self._doomed = None
                    if failed is not None:
                        raise self._write_failed(failed) from exc
                    raise
                if isinstance(exc, sqlite3.Error) and is_disk_error(exc):
                    # SQLite may have rolled the whole transaction back already (SQLITE_FULL,
                    # SQLITE_IOERR): the outer transaction fails whatever its body does with this
                    self._doomed = exc
                if self._conn.in_transaction:
                    try:
                        self._conn.execute(f"ROLLBACK TO {savepoint}")
                        self._conn.execute(f"RELEASE {savepoint}")
                    except sqlite3.Error:
                        if self._doomed is None:
                            raise
                raise
            self._depth -= 1
            if not outer:
                if self._doomed is None or self._conn.in_transaction:
                    self._conn.execute(f"RELEASE {savepoint}")
                return
            try:
                if self._doomed is not None:  # a nested block's write failed (and was caught)
                    raise self._doomed
                self._conn.execute("COMMIT")
            except BaseException as exc:
                self._end_failed()
                self._doomed = None
                if isinstance(exc, sqlite3.Error) and is_disk_error(exc):
                    raise self._write_failed(exc) from exc
                raise
            self._owner, self._owed_from = None, None
            self._write_ok()
            if self._compensating:  # leases were compensated for the time writes failed
                self._compensating, self._uncompensated = False, None
            notify, self._appended = self._appended, False
            if notify:
                self.notify()

    def _end_failed(self) -> None:
        """End the outer write transaction after its body or commit failed: roll back and forget
        its notifications and its claim on the write gap (:meth:`claim_write_gap`)."""
        self._owner = None
        self._rollback()
        self._appended = False
        self._compensating = False

    def _rollback(self) -> None:
        """Roll the write transaction back; a rollback that fails itself (the disk failing) is
        logged by the caller's error, never raised over it."""
        if not self._conn.in_transaction:
            return
        with suppress(sqlite3.Error):
            self._conn.execute("ROLLBACK")

    def _write_failed(self, exc: sqlite3.Error) -> Unavailable:
        """Record that a write failed (:attr:`write_failure`) and the error the caller gets. The
        time leases are owed compensation for begins at the first failure, or at the failed
        transaction's ``owed_from`` when that is earlier (:meth:`tx`)."""
        now = self._clock.now()
        error = _sqlite_error(exc)
        owed, self._owed_from = self._owed_from, None
        failure = self._write_failure
        self._write_failure = (
            WriteFailure(since=now, last=now, error=error)
            if failure is None
            else replace(failure, last=now, error=error, failures=failure.failures + 1)
        )
        if failure is None:
            self._write_outages = (*self._write_outages, (now, None))[-WRITE_OUTAGES_KEPT:]
            start = self._uncompensated[0] if self._uncompensated is not None else now
            self._uncompensated = (start, None)
        if owed is not None and self._uncompensated is not None and owed < self._uncompensated[0]:
            self._uncompensated = (owed, self._uncompensated[1])
        return self._refused(error)

    def _refused(self, error: str) -> Unavailable:
        return Unavailable(
            "database",
            f"nacrad cannot write its database {self.path} ({error}); the call was not applied",
            reason="disk",
            error=error,
            fix=f"free disk space on the filesystem of {self.path.parent} (or raise the file-size limit of "
            "the nacrad process), then retry: until then every change is refused (reads still work; "
            "GET /healthz and brief report it)",
        )

    def writes_refused(self) -> Unavailable | None:
        """The error a write gets while writes fail (:attr:`write_failure`; ``None`` while they
        work), for a call answered before it writes: one a time writes failed decides, such as a
        lease past its expiry only because no renewal could be written
        (:meth:`~nacra.control.leases.SqliteLeaseManager.check`). It records no failure."""
        failure = self._write_failure
        return self._refused(failure.error) if failure is not None else None

    def _write_ok(self) -> None:
        if self._write_failure is None:
            return
        now = self._clock.now()
        self._write_failure = None
        if self._write_outages and self._write_outages[-1][1] is None:
            self._write_outages = (*self._write_outages[:-1], (self._write_outages[-1][0], now))
        if self._uncompensated is not None:
            self._uncompensated = (self._uncompensated[0], now)

    @property
    def write_failure(self) -> WriteFailure | None:
        """Writes fail now: since when and the last error (``None`` once a commit succeeds)."""
        return self._write_failure

    @property
    def write_outage(self) -> tuple[datetime, datetime | None] | None:
        """The latest time writes failed, ``(first failure, recovery)`` (``None`` as the end while
        they still fail)."""
        outages = self._write_outages
        return outages[-1] if outages else None

    @property
    def write_outages(self) -> tuple[tuple[datetime, datetime | None], ...]:
        """The latest times writes failed (at most :data:`WRITE_OUTAGES_KEPT`), oldest first, each
        ``(first failure, recovery)`` (``None`` as the end while they still fail). Kept in memory: a
        restart records its own outage."""
        return self._write_outages

    def claim_write_gap(self) -> tuple[datetime, datetime | None] | None:
        """The time writes failed that leases were not compensated for yet (``None`` as its end
        while they still fail), claimed by the calling transaction: once it commits, the time is
        compensated for (:meth:`~nacra.control.leases.SqliteLeaseManager.compensate_write_failures`);
        a rollback leaves it for the next one. ``None`` when there is none or the transaction
        already claimed it."""
        if not self.in_tx:
            raise RuntimeError("claim_write_gap outside a write transaction")
        if self._uncompensated is None or self._compensating:
            return None
        self._compensating = True
        return self._uncompensated

    @property
    def has_write_gap(self) -> bool:
        """Whether leases are owed compensation for a time writes failed (a cheap check)."""
        return self._uncompensated is not None

    @property
    def write_gap(self) -> tuple[datetime, datetime | None] | None:
        """The time writes failed that leases are owed compensation for (:meth:`claim_write_gap`),
        ``(first failure, recovery)`` with ``None`` as the end while they still fail; ``None`` when
        leases owe nothing. It begins before the first failure when that failure undid time the
        leases were owed from earlier (a freeze's extension: ``owed_from``, :meth:`tx`)."""
        return self._uncompensated

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        """Read access that does not wait for writers.

        Outside a transaction this takes a pooled read-only connection, and the whole block reads one
        snapshot (nested blocks of the same thread share it). Inside this thread's transaction it is
        the write connection, so the reads see the transaction's own writes.
        """
        if self._owner == threading.get_ident() or self._pool_size == 0:
            with self._lock:
                yield self._conn
            return
        held: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if held is not None:
            yield held
            return
        conn = self._checkout()
        self._local.conn = conn
        healthy = False
        try:
            conn.execute("BEGIN")  # deferred: the snapshot starts at the block's first read
            yield conn
            healthy = True
        finally:
            self._local.conn = None
            self._checkin(conn, healthy=self._end_read(conn) and healthy)

    @property
    def in_tx(self) -> bool:
        """Whether the calling thread is inside :meth:`tx`."""
        return self._owner == threading.get_ident()

    def mark_appended(self) -> None:
        """Called by the event log: wake waiters when the current transaction commits."""
        self._appended = True

    # ------------------------------------------------------------------------ read pool

    def _connect_reader(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None, timeout=30.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA busy_timeout=30000")
        except BaseException:
            conn.close()
            raise
        return conn

    def _checkout(self) -> sqlite3.Connection:
        """A read connection. Waiters are served first come, first served: a returned connection is
        handed to the oldest waiter, so a thread that reads in a tight loop cannot starve others."""
        with self._pool_lock:
            if self._closed:
                raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
            if not self._waiters and self._idle:
                return self._idle.pop()
            if not self._waiters and self._opened < self._pool_size:
                self._opened += 1
            else:
                waiter = _Waiter(self._pool_lock)
                self._waiters.append(waiter)
                try:
                    while waiter.conn is None and not waiter.may_open:
                        if self._closed:
                            raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
                        waiter.cond.wait()
                except BaseException:  # closed, or interrupted while waiting: give back what we got
                    if waiter.conn is not None:
                        got, waiter.conn = waiter.conn, None
                        if self._closed:
                            self._opened -= 1
                            got.close()
                        elif self._waiters:  # someone queued behind us gets it instead
                            self._waiters.popleft().hand(got)
                        else:
                            self._idle.append(got)
                    elif waiter.may_open:
                        self._opened -= 1
                        self._free_slot_locked()
                    else:
                        self._waiters.remove(waiter)
                    raise
                if waiter.conn is not None:
                    return waiter.conn
                # may_open: a dropped connection freed a slot (already counted in _opened)
        try:
            return self._connect_reader()
        except BaseException:
            with self._pool_lock:
                self._opened -= 1
                self._free_slot_locked()
            raise

    def _free_slot_locked(self) -> None:
        """A pooled connection was dropped: the oldest waiter may open a new one."""
        if self._waiters and not self._closed and self._opened < self._pool_size:
            self._waiters.popleft().allow_open()
            self._opened += 1

    @staticmethod
    def _end_read(conn: sqlite3.Connection) -> bool:
        """End the read snapshot; ``False`` when the connection is no longer usable."""
        try:
            if conn.in_transaction:
                conn.execute("COMMIT")
            return True
        except sqlite3.Error:
            try:
                conn.execute("ROLLBACK")
                return True
            except sqlite3.Error:
                return False

    def _checkin(self, conn: sqlite3.Connection, *, healthy: bool) -> None:
        with self._pool_lock:
            if healthy and not self._closed:
                if self._waiters:
                    self._waiters.popleft().hand(conn)  # hand over and wake only that waiter
                else:
                    self._idle.append(conn)
                return
            self._opened -= 1
            self._free_slot_locked()
        conn.close()

    @property
    def read_pool(self) -> dict[str, int]:
        """Pool counters (``size``, ``open``, ``idle``) for tests and diagnostics."""
        with self._pool_lock:
            return {"size": self._pool_size, "open": self._opened, "idle": len(self._idle)}

    # ------------------------------------------------------------------------ waiting

    @property
    def generation(self) -> int:
        with self.changed:
            return self._generation

    def notify(self) -> None:
        with self.changed:
            self._generation += 1
            self.changed.notify_all()

    def wait_changed(self, generation: int, timeout_s: float) -> int:
        """Block until :meth:`notify` moved past ``generation`` or ``timeout_s`` passed (at once
        while the control plane shuts down)."""
        with self.changed:
            if self._generation == generation and timeout_s > 0 and not self._closing:
                self.changed.wait(timeout_s)
            return self._generation

    def wait_commits(self, generation: int, count: int, timeout_s: float) -> int:
        """Block until :meth:`notify` moved at least ``count`` past ``generation`` (each commit that
        appended events moves it once), or ``timeout_s`` passed, or the control plane shuts down;
        returns the generation then. Notifications in between do not end the wait, so a waiter that
        collects a batch (``events_wait``'s linger) sleeps through a stream of commits instead of
        reading after each one."""
        with self.changed:
            if timeout_s > 0:
                need = generation + max(1, int(count))
                self.changed.wait_for(lambda: self._closing or self._generation >= need, timeout_s)
            return self._generation

    @property
    def closing(self) -> bool:
        """True once :meth:`begin_shutdown` was called: long-polls return instead of waiting."""
        return self._closing

    def begin_shutdown(self) -> None:
        """Wake every waiter for good, so open long-polls answer now and the server can stop."""
        with self.changed:
            self._closing = True
            self._generation += 1
            self.changed.notify_all()

    # ------------------------------------------------------------------------ helpers

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self.read() as conn:
            return conn.execute(sql, tuple(params)).fetchall()

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        with self.read() as conn:
            cursor = conn.execute(sql, tuple(params))
            try:
                return cursor.fetchone()
            finally:
                cursor.close()

    def close(self) -> None:
        with self._pool_lock:
            self._closed = True
            idle, self._idle = self._idle, []
            self._opened -= len(idle)
            for waiter in self._waiters:  # each one sees _closed and raises
                waiter.cond.notify()
        for conn in idle:
            conn.close()
        with self._lock:
            self._conn.close()
