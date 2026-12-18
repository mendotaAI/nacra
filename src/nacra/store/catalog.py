"""The rollout catalog: Parquet tables under ``<home>/catalog`` queried with DuckDB.

Tables (one directory of ``part-*.parquet`` files each) and the views agents query:

``trials``    one row per trial (latest ingest wins): identity, spec, state, audited verdict and
              reward (only GENUINE_* carry one; VOID/INFRA rewards are NULL, never 0), the adapter
              outcome and classification, placement, launcher, bundle digest and size, the
              outcome's warnings (contradictions such as passed=true with reward 0; NULL when none)
              and ``contradicts_outcome`` (the audited verdict overturns the outcome's ``passed``
              while ``reward`` stays the adapter's raw reward: filter on it before averaging), and
              the adapter's ``trajectory_format`` / ``trajectory_format_version`` tag.
``attempts``  one row per ended attempt (earlier attempts from ``Trial.history`` plus the current
              attempt once the trial is terminal).
``grades``    one row per attempt that produced an outcome: the adapter's raw grading
              (``outcome_reward``, ``passed``, ``exit_code``, ``metrics`` as JSON text). This is not the
              audited reward; use ``trials.reward`` for that (and filter on
              ``trials.contradicts_outcome``: a GENUINE verdict that overturns ``passed`` keeps the
              adapter's raw reward).
``verdicts``  every verdict record, append-only history: ``kind`` is ``proposal`` (not ratified:
              ``ratified_by_user`` is NULL; no audited verdict) or ``ratified``. A trial's current
              audited verdict and reward are ``trials.verdict`` and ``trials.reward``.
``files``     one row per bundle member: path, size, digest, storage (inline or cas).

Writes are append-only part files (``ingest`` and ``record_verdict`` each write one small part per
table), deduplicated at query time by key with the newest ingest revision winning (the hidden
``_rev`` column; the views do this, so a reader of the raw parts sees every revision of a row);
``compact`` rewrites each table into a single part. Once a table has more than ``max_parts`` parts a
background thread compacts it; a compaction that fails (a memory limit too small for the merge) is
logged and kept until the table compacts, :meth:`ParquetCatalog.compaction_failure` (``brief`` and
``/healthz`` show it). A write never waits for a query: appending a part takes no reader lock. A query
never waits for a compaction either: the compaction merges the parts it listed while queries keep
running, hides them from every query that starts afterwards, and deletes them once the queries that
started before have finished (so overlapping queries cannot starve it either).
The catalog is a projection: :meth:`ParquetCatalog.rebuild` (``nacra catalog rebuild``)
writes it again from the control plane's trials and verdict records into a staging directory and
swaps it in, so queries never see a half-built catalog.

A part whose Parquet footer cannot be read (a truncated or corrupt file) is moved to
``catalog/_bad/<table>/`` and logged; the other parts stay queryable and :meth:`bad_parts` lists the
moved ones (``brief`` shows them; a rebuild restores the rows and clears ``_bad/``).

:meth:`ParquetCatalog.query` runs one read-only ``SELECT``/``WITH`` statement on a fresh in-memory
DuckDB database whose file access is limited to the catalog directory and then locked, so a
query cannot read other files, write files, attach databases, load extensions or change settings.
That database and its views are built once and reused: each query runs on its own cursor, and a
view is re-created only when its table's part files changed (a write or a compaction). Concurrent
queries share its ``memory_limit`` and ``threads``. Results are capped in rows and time; a query
stopped at the time cap raises ``Unavailable`` (``reason: timeout``) that says how many other queries
ran at the same time as it at most (``concurrent_queries``, counting those that ended before it
stopped).
"""

from __future__ import annotations

import atexit
import base64
import contextlib
import fcntl
import json
import logging
import math
import os
import re
import shutil
import threading
import time
import uuid
import weakref
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from nacra.core.api import QueryResult
from nacra.core.bundle import BundleIndex
from nacra.core.clock import format_ts
from nacra.core.errors import InvalidRequest, Unavailable
from nacra.core.ids import digest_json
from nacra.core.models import TERMINAL_TRIAL_STATES, AttemptRecord, Outcome, Trial, VerdictRecord

__all__ = ["TABLES", "ParquetCatalog", "TableSpec"]

log = logging.getLogger("nacra.store.catalog")
_BAD_DIR = "_bad"
_STAGING_DIR = ".rebuild"
_REBUILD_BATCH = 2000  # trials per part file during a rebuild

_STR = pa.string()
_INT = pa.int64()
_FLOAT = pa.float64()
_BOOL = pa.bool_()
_TS = pa.timestamp("us", tz="UTC")
_SQL_TYPES = {_STR: "VARCHAR", _INT: "BIGINT", _FLOAT: "DOUBLE", _BOOL: "BOOLEAN", _TS: "TIMESTAMPTZ"}
_REV = "_rev"
_PART_RE = re.compile(r"^part-(?P<rev>[0-9]{20})-[0-9a-f]{32}\.parquet$")
_PROBE_DIR = ".probe-"  # + a random suffix: the parts of the memory-limit probe (removed after it)
_PROBE_LOCK = ".probe.lock"
"""The file under the catalog root a memory-limit probe holds an exclusive ``flock`` on while it runs
(one probe at a time, across processes): with it held, every ``.probe-*`` directory left there is
one whose process died mid-probe, and is removed."""
_PROBE_TABLES = ("trials", "files")
_PROBE_QUERIES = (  # a count, the documented export and a join, as queries run them
    "SELECT count(*) FROM trials",
    "SELECT trial_id, verdict, reward FROM trials WHERE verdict LIKE 'GENUINE%' AND NOT contradicts_outcome",
    "SELECT t.campaign, count(*), sum(f.size) FROM files f JOIN trials t USING (trial_id) GROUP BY ALL",
)
_PROBED: set[tuple[str, int, int, tuple[int, ...]]] = set()
"""``(memory_limit, threads, max_parts, rows per probe part of each probed table)`` probed in this
process."""
_PROBE_ROWS = {"trials": 64, "files": 2000}
"""The fewest rows of each probe part, per probed table: DuckDB needs about as much memory to read
and merge them as a real catalog's parts of that size. A ``trials`` part holds a commit's trial (one
row); a ``files`` part holds a row per bundle member, so 2000 stands for bundles of up to 2000 files
(64-row parts accepted limits under which a live ``files`` table of 1500-row parts could not
compact). When the catalog already has parts, the probe sizes its parts like the table's typical
part (:func:`_typical_rows`, at most :data:`_PROBE_ROWS_MAX`) when that is larger. The probe writes
``max_parts + 1`` such parts per probed table: the most a live table holds before the background
compactor merges it, so a limit that passes can query and compact the catalog at its most
fragmented. Probe sizes, not policies: an accepted limit covers a catalog of parts up to that size,
and a compaction that later needs more is reported (:meth:`ParquetCatalog.compaction_failure`)."""
_PROBE_ROWS_MAX = 20_000
"""The most rows of a probe part (it bounds the probe's time at start: about 2 s at 2000 rows and
the default 64 parts)."""
_PROBE_VALUES: dict[pa.DataType, Any] = {
    _STR: "probe-0123456789abcdef0123456789abcdef",  # about as long as an id or a digest
    _INT: 1,
    _FLOAT: 1.0,
    _BOOL: False,
    _TS: datetime(2026, 1, 1, tzinfo=UTC),
}


def _typical_rows(parts: Sequence[Path]) -> int:
    """The row count of a table's typical part: the median over its parts but the largest (a
    compaction's merged part; parts written since are each a commit's or a batch's), from the
    Parquet footers; 0 with fewer than two parts or none readable. At most :data:`_PROBE_ROWS_MAX`."""
    counts = []
    for part in parts:
        try:
            counts.append(pq.ParquetFile(part).metadata.num_rows)
        except (OSError, pa.ArrowException):
            continue
    if len(counts) < 2:
        return 0
    counts.sort()
    rest = counts[:-1]
    return min(rest[len(rest) // 2], _PROBE_ROWS_MAX)


@dataclass(frozen=True, slots=True)
class TableSpec:
    name: str
    columns: tuple[tuple[str, pa.DataType], ...]  # visible columns, in view order
    key: tuple[str, ...]  # dedupe key (newest _rev wins)
    hidden: tuple[tuple[str, pa.DataType], ...] = ()  # extra stored columns besides _rev

    @property
    def schema(self) -> pa.Schema:
        return pa.schema([*self.columns, *self.hidden, (_REV, _INT)])

    @property
    def column_names(self) -> list[str]:
        return [c for c, _ in self.columns]


TABLES: dict[str, TableSpec] = {
    spec.name: spec
    for spec in (
        TableSpec(
            "trials",
            (
                ("trial_id", _STR),
                ("campaign", _STR),
                ("arm", _STR),
                ("task", _STR),
                ("task_version", _STR),
                ("dep_key", _STR),
                ("kind", _STR),
                ("idx", _INT),
                ("attempt", _INT),
                ("state", _STR),
                ("verdict", _STR),
                ("reward", _FLOAT),
                ("outcome_status", _STR),
                ("passed", _BOOL),
                ("class_kind", _STR),
                ("class_reason", _STR),
                ("host", _STR),
                ("account", _STR),
                ("model", _STR),
                ("harness_kind", _STR),
                ("harness_version", _STR),
                ("agent", _STR),
                ("launched_by_user", _STR),
                ("launched_by_session", _STR),
                ("created_at", _TS),
                ("committed_at", _TS),
                ("duration_s", _FLOAT),
                ("bundle_digest", _STR),
                ("bundle_size", _INT),
                ("outcome_warnings", _STR),
                ("contradicts_outcome", _BOOL),  # the audited verdict overturns the outcome's passed
                ("trajectory_format", _STR),  # the adapter's tag of the bundle's trajectory (NULL: none)
                ("trajectory_format_version", _STR),
                ("policy_version", _STR),  # the arm's policy version when leased (NULL: none)
                ("policy_seq", _INT),  # that version's ordinal on the arm: differences count versions
            ),
            key=("trial_id",),
        ),
        TableSpec(
            "attempts",
            (
                ("trial_id", _STR),
                ("attempt", _INT),
                ("host", _STR),
                ("reason", _STR),
                ("class_kind", _STR),
                ("class_reason", _STR),
                ("bundle_digest", _STR),
                ("ended_at", _TS),
            ),
            key=("trial_id", "attempt"),
        ),
        TableSpec(
            "grades",
            (
                ("trial_id", _STR),
                ("attempt", _INT),
                ("outcome_status", _STR),
                ("outcome_reward", _FLOAT),
                ("passed", _BOOL),
                ("exit_code", _INT),
                ("duration_s", _FLOAT),
                ("error", _STR),
                ("metrics", _STR),
                ("class_kind", _STR),
                ("class_reason", _STR),
            ),
            key=("trial_id", "attempt"),
        ),
        TableSpec(
            "verdicts",
            (
                ("trial_id", _STR),
                ("verdict", _STR),
                ("previous", _STR),
                ("reason", _STR),
                ("reward", _FLOAT),
                ("proposed_by_user", _STR),
                ("proposed_by_session", _STR),
                ("ratified_by_user", _STR),
                ("confirm_policy", _STR),
                ("decision", _STR),
                ("at", _TS),
                ("contradicts_outcome", _BOOL),  # the verdict overturns the outcome's passed
                ("kind", _STR),
            ),
            key=("_record",),
            hidden=(("_record", _STR),),
        ),
        TableSpec(
            "files",
            (
                ("trial_id", _STR),
                ("attempt", _INT),
                ("path", _STR),
                ("size", _INT),
                ("digest", _STR),
                ("storage", _STR),
            ),
            key=("trial_id", "attempt", "path"),
        ),
    )
}


# ---------------------------------------------------------------------------------- row builders


def _val(x: Any) -> Any:
    return getattr(x, "value", x)


def _trial_row(trial: Trial) -> dict[str, Any]:
    spec = trial.spec
    outcome = trial.outcome
    cls = trial.classification
    return {
        "trial_id": trial.id,
        "campaign": spec.campaign,
        "arm": spec.arm,
        "task": spec.task,
        "task_version": spec.task_version,
        "dep_key": spec.dep_key,
        "kind": _val(spec.kind),
        "idx": spec.index,
        "attempt": trial.attempt,
        "state": _val(trial.state),
        "verdict": _val(trial.verdict),
        "reward": trial.reward if trial.verdict.carries_reward else None,
        "outcome_status": _val(outcome.status) if outcome else None,
        "passed": outcome.passed if outcome else None,
        "class_kind": _val(cls.kind) if cls else None,
        "class_reason": cls.reason if cls else None,
        "host": trial.host,
        "account": trial.account,
        "model": spec.model,
        "harness_kind": spec.harness.kind,
        "harness_version": spec.harness.version,
        "agent": spec.harness.agent,
        "launched_by_user": trial.launched_by.user,
        "launched_by_session": trial.launched_by.agent_session,
        "created_at": trial.created_at,
        # the first commit's time (Trial.committed_at), so a rebuild matches live ingest; a trial
        # projected before that field existed falls back to its last update
        "committed_at": (trial.committed_at or trial.updated_at)
        if _val(trial.state) == "committed"
        else None,
        "duration_s": outcome.duration_s if outcome else None,
        "bundle_digest": trial.bundle.digest if trial.bundle else None,
        "bundle_size": trial.bundle.size if trial.bundle else None,
        # contradictions in the outcome (JSON list of texts; NULL when none): a flag, never a verdict
        "outcome_warnings": json.dumps(trial.outcome_warnings) if trial.outcome_warnings else None,
        # the audited verdict overturns the outcome's passed; `reward` is still the raw reward
        "contradicts_outcome": trial.contradicts_outcome,
        "trajectory_format": trial.bundle.trajectory_format if trial.bundle else None,
        "trajectory_format_version": trial.bundle.trajectory_format_version if trial.bundle else None,
        "policy_version": trial.policy_version,
        "policy_seq": trial.policy_seq,
    }


def _ended_attempts(trial: Trial) -> list[AttemptRecord | Trial]:
    ended: list[AttemptRecord | Trial] = list(trial.history)
    if trial.state in TERMINAL_TRIAL_STATES:
        ended.append(trial)
    return ended


def _attempt_rows(trial: Trial) -> list[dict[str, Any]]:
    rows = []
    for rec in _ended_attempts(trial):
        cls = rec.classification
        rows.append(
            {
                "trial_id": trial.id,
                "attempt": rec.attempt,
                "host": rec.host,
                "reason": rec.reason if isinstance(rec, AttemptRecord) else _val(rec.state),
                "class_kind": _val(cls.kind) if cls else None,
                "class_reason": cls.reason if cls else None,
                "bundle_digest": rec.bundle.digest if rec.bundle else None,
                "ended_at": rec.ended_at if isinstance(rec, AttemptRecord) else rec.updated_at,
            }
        )
    return rows


def _grade_rows(trial: Trial) -> list[dict[str, Any]]:
    rows = []
    attempts: list[AttemptRecord | Trial] = [*trial.history, trial]
    for rec in attempts:
        outcome: Outcome | None = rec.outcome
        if outcome is None:
            continue
        cls = rec.classification
        rows.append(
            {
                "trial_id": trial.id,
                "attempt": rec.attempt,
                "outcome_status": _val(outcome.status),
                "outcome_reward": outcome.reward,
                "passed": outcome.passed,
                "exit_code": outcome.exit_code,
                "duration_s": outcome.duration_s,
                "error": outcome.error,
                "metrics": json.dumps(outcome.metrics, sort_keys=True, default=str),
                "class_kind": _val(cls.kind) if cls else None,
                "class_reason": cls.reason if cls else None,
            }
        )
    return rows


def _file_rows(trial_id: str, index: BundleIndex) -> list[dict[str, Any]]:
    return [
        {
            "trial_id": trial_id,
            "attempt": index.attempt,
            "path": e.path,
            "size": e.size,
            "digest": e.digest,
            "storage": _val(e.storage),
        }
        for e in index.entries
    ]


def _verdict_row(record: VerdictRecord) -> dict[str, Any]:
    return {
        "trial_id": record.trial,
        "verdict": _val(record.verdict),
        "previous": _val(record.previous) if record.previous else None,
        "reason": record.reason,
        "reward": record.reward if record.verdict.carries_reward else None,
        "proposed_by_user": record.proposed_by.user,
        "proposed_by_session": record.proposed_by.agent_session,
        "ratified_by_user": record.ratified_by.user if record.ratified_by else None,
        "confirm_policy": record.confirm_policy,
        "decision": record.decision,
        "at": record.at,
        "contradicts_outcome": record.contradicts_outcome,
        "kind": "ratified" if record.ratified else "proposal",
        # without the flag while it is false, so records written before it existed keep their key
        "_record": digest_json(
            record.model_dump(
                mode="json", exclude=None if record.contradicts_outcome else {"contradicts_outcome"}
            )
        ),
    }


# ------------------------------------------------------------------------------------- SQL


def _sql_str(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _dedupe_sql(spec: TableSpec, files: Sequence[Path], *, hidden: bool) -> str:
    """SELECT producing the current rows of ``spec`` from ``files``."""
    names = spec.column_names + ([c for c, _ in spec.hidden] + [_REV] if hidden else [])
    if not files:
        casts = ", ".join(
            f"CAST(NULL AS {_SQL_TYPES[t]}) AS {_ident(c)}"
            for c, t in [*spec.columns, *((*spec.hidden, (_REV, _INT)) if hidden else ())]
        )
        return f"SELECT {casts} WHERE false"
    # The typed empty relation gives every column, so parts written before a column was added read
    # NULL for it (DuckDB fills a column only some parts have, but fails on one that none has).
    every = [*spec.columns, *spec.hidden, (_REV, _INT)]
    typed = ", ".join(f"CAST(NULL AS {_SQL_TYPES[t]}) AS {_ident(c)}" for c, t in every)
    paths = ", ".join(_sql_str(str(f)) for f in files)
    source = (  # identifiers from TABLES, quoted file paths: no user input
        f"(SELECT * FROM read_parquet([{paths}], union_by_name=true)"  # noqa: S608
        f" UNION ALL BY NAME SELECT {typed} WHERE false)"
    )
    partition = ", ".join(_ident(k) for k in spec.key)
    extra = ""
    select = []
    for name in names:
        if spec.name == "trials" and name == "committed_at":
            select.append(f"_first_committed AS {_ident(name)}")
        elif spec.name == "verdicts" and name == "kind":  # parts written before the column existed
            select.append(
                "coalesce(kind, CASE WHEN ratified_by_user IS NULL THEN 'proposal' ELSE 'ratified' END)"
                f" AS {_ident(name)}"
            )
        else:
            select.append(_ident(name))
    if spec.name == "trials":
        extra = ", min(committed_at) OVER (PARTITION BY trial_id) AS _first_committed"
    # Identifiers come from TABLES and file paths are quoted literals; no user input reaches here.
    return (
        f"SELECT {', '.join(select)} FROM (SELECT *, row_number() OVER "  # noqa: S608
        f"(PARTITION BY {partition} ORDER BY {_REV} DESC) AS _rn{extra} FROM {source}) WHERE _rn = 1"
    )


def _first_line(exc: BaseException) -> str:
    text = str(exc).strip()
    return text.splitlines()[0] if text else type(exc).__name__


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, datetime):
        return format_ts(value if value.tzinfo else value.replace(tzinfo=UTC))
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, timedelta):
        return value.total_seconds()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, bytes | bytearray | memoryview):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_jsonable(v) for v in value]
    return str(value)


_BARE_AT = re.compile(r'(?<!["\w.])at(?!["\w])', re.IGNORECASE)


_SQL_FIX = (
    "check the SQL and its column names against the views trials, attempts, grades, verdicts and "
    'files: `DESCRIBE <view>` lists a view\'s columns (CLI: nacra query "describe trials"; MCP: '
    "results_query's description lists them too), then send it again"
)


def _sql_error(exc: Exception, sql: str) -> str:
    message = f"SQL error: {exc}"
    if isinstance(exc, duckdb.ParserException) and _BARE_AT.search(sql):
        message += '\nhint: "at" (verdicts.at) is a reserved word in DuckDB; write it quoted: "at"'
    return message


def _interrupt(con: duckdb.DuckDBPyConnection) -> None:
    with contextlib.suppress(duckdb.Error):
        con.interrupt()


class _RWLock:
    """Many concurrent queries, or one swap of the whole catalog (rebuild, clear); and reader epochs,
    so a compaction can wait for the queries that may still read the parts it retired without making
    new queries wait.

    ``exclusive`` is writer-preferring: once a swap waits, new queries wait behind it, so a stream of
    overlapping queries cannot starve it; it waits only for the queries already running (each bounded
    by the time cap). A compaction never takes it: :meth:`advance` starts a new epoch (the retired
    parts are hidden from every query that starts from then on) and :meth:`wait_older` waits only
    for the queries of earlier epochs. Not re-entrant: a thread holding ``shared`` must not ask for
    it again."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._readers = 0
        self._writer = False
        self._waiting = 0  # writers waiting for the running readers to finish
        self._epoch = 0
        self._by_epoch: dict[int, int] = {}  # running readers by the epoch they started in
        self._overlap: dict[int, int] = {}  # running reader -> most other readers running at once
        self._next_reader = 0

    @contextlib.contextmanager
    def shared(self) -> Iterator[Callable[[], int]]:
        """Hold the lock for reading; yields a function that returns the most other readers that
        ran at the same time as this one so far (every reader that starts raises the count of each
        running one), so a reader that outlived the others still counts them."""
        with self._cond:
            while self._writer or self._waiting:
                self._cond.wait()
            self._readers += 1
            epoch = self._epoch
            self._by_epoch[epoch] = self._by_epoch.get(epoch, 0) + 1
            me = self._next_reader
            self._next_reader += 1
            others = self._readers - 1
            for reader, most in self._overlap.items():
                self._overlap[reader] = max(most, others)
            self._overlap[me] = others

        def overlapped() -> int:
            with self._cond:
                return self._overlap.get(me, 0)

        try:
            yield overlapped
        finally:
            with self._cond:
                self._readers -= 1
                self._overlap.pop(me, None)
                left = self._by_epoch[epoch] - 1
                if left:
                    self._by_epoch[epoch] = left
                else:
                    del self._by_epoch[epoch]
                self._cond.notify_all()

    @property
    def readers(self) -> int:
        """Queries running now (diagnostics and error messages)."""
        with self._cond:
            return self._readers

    def advance(self, publish: Callable[[], None]) -> int:
        """Run ``publish`` (hide retired parts) and start a new epoch, atomically with respect to
        readers starting: a reader of the new epoch sees what ``publish`` did. Returns the new epoch."""
        with self._cond:
            publish()
            self._epoch += 1
            return self._epoch

    def wait_older(self, epoch: int) -> None:
        """Wait until no reader that started before ``epoch`` is running (new readers never wait)."""
        with self._cond:
            while any(e < epoch for e in self._by_epoch):
                self._cond.wait()

    @contextlib.contextmanager
    def exclusive(self) -> Iterator[None]:
        with self._cond:
            self._waiting += 1
            try:
                while self._writer or self._readers:
                    self._cond.wait()
            finally:
                self._waiting -= 1
            self._writer = True
        try:
            yield
        finally:
            with self._cond:
                self._writer = False
                self._cond.notify_all()


_OPEN: weakref.WeakSet[ParquetCatalog] = weakref.WeakSet()


@atexit.register
def _stop_compactors() -> None:
    """Let running compactions finish before the interpreter shuts down: a daemon thread still
    inside DuckDB or Arrow while Python finalizes can crash the process."""
    for catalog in list(_OPEN):
        catalog.stop_compactor()


class ParquetCatalog:
    """Implements :class:`~nacra.core.interfaces.Catalog`.

    ``max_rows_cap`` / ``timeout_cap_s`` are hard upper bounds (``limits.query_max_rows`` /
    ``limits.query_timeout_s``) applied whatever a caller asks for; ``memory_limit``
    (``limits.query_memory_limit``, DuckDB's units) and ``threads`` bound each DuckDB database the
    catalog opens. One process writes a catalog directory (nacrad); queries may run concurrently
    from many threads.
    """

    def __init__(
        self,
        root: Path,
        *,
        max_rows_cap: int = 2000,
        timeout_cap_s: float = 10.0,
        max_parts: int = 64,
        memory_limit: str = "1GB",
        threads: int = 2,
    ) -> None:
        self.root = Path(root).absolute()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name in TABLES:
            (self.root / name).mkdir(mode=0o700, exist_ok=True)
        self.max_rows_cap = max_rows_cap
        self.timeout_cap_s = timeout_cap_s
        self.max_parts = max_parts
        self.memory_limit = memory_limit
        self.threads = threads
        self._write = threading.Lock()  # serializes appends (revisions, part names)
        self._rw = _RWLock()
        self._retired: frozenset[Path] = frozenset()  # merged parts no new query lists (see _compact_tables)
        self._compact_lock = threading.Lock()  # one compaction, rebuild or clear at a time
        self._compact_cond = threading.Condition()
        self._compact_wanted: set[str] = set()  # crowded tables the background compactor owes
        self._compacting = False
        self._compactor: threading.Thread | None = None
        self._compact_stop = False
        self.compactions = 0  # tables compacted (diagnostics and tests)
        self._failure_lock = threading.Lock()
        self._compact_failures: dict[str, dict[str, Any]] = {}  # table -> its unresolved failure
        _OPEN.add(self)
        self._checked: dict[tuple[str, int, int], bool] = {}  # (path, size, mtime_ns) -> readable
        self._checked_lock = threading.Lock()
        shutil.rmtree(self.root / _STAGING_DIR, ignore_errors=True)  # an interrupted rebuild
        self._rev = self._max_rev()
        self._shared_lock = threading.Lock()  # guards the shared query database and its views
        self._shared: duckdb.DuckDBPyConnection | None = None
        self._views: dict[str, tuple[str, ...]] = {}  # table -> part file names its view reads
        self.sandboxes_built = 0  # shared query databases created (diagnostics and tests)
        self.views_built = 0  # views (re)created
        self._check_memory_limit()

    def _check_memory_limit(self) -> None:
        """Refuse a ``memory_limit`` under which DuckDB cannot read the catalog at all (a size the
        config accepts, such as ``256KB`` or ``2MB``, that leaves no room for the buffers DuckDB needs
        to read a Parquet part): every catalog query would fail. When the catalog opens, it writes
        ``max_parts + 1`` parts (:data:`_PROBE_ROWS` rows each, or as many as the table's typical
        part holds when that is more) of ``trials`` and of ``files``
        (their real schemas) into a directory of its own under the catalog root (the only place a
        query database reads), runs a count, the documented export and a join
        (:data:`_PROBE_QUERIES`) over views of them, in a database like the one queries use, and one
        compaction's merge of each table's parts, as the background compactor runs it (so an
        accepted limit can merge a table that reached ``max_parts``); cheap whatever the catalog
        holds, and done once per process for a ``(memory_limit, threads, max_parts)`` that passed.
        One probe runs at a time (it holds
        :data:`_PROBE_LOCK`), and it first removes the probe directories of a process that died
        mid-probe. A value DuckDB does not take as a
        memory limit is refused as invalid, not as too small. A query that needs more than the limit
        later (a larger catalog) is refused on its own (:meth:`_out_of_memory`)."""
        rows = tuple(max(_PROBE_ROWS[name], _typical_rows(self._parts(name))) for name in _PROBE_TABLES)
        if (self.memory_limit, self.threads, self.max_parts, rows) in _PROBED:
            return
        with self._probe_lock():
            self._run_probe(
                self.root / f"{_PROBE_DIR}{uuid.uuid4().hex}", dict(zip(_PROBE_TABLES, rows, strict=True))
            )

    @contextlib.contextmanager
    def _probe_lock(self) -> Iterator[None]:
        """Hold :data:`_PROBE_LOCK` and remove the probe directories a process that died mid-probe
        (killed, out of memory, a power loss) left under the catalog root. A lock that cannot be
        taken (a read-only catalog root, a file system without ``flock``) is logged and the probe
        runs without it, leaving any such directory in place."""
        lock = self.root / _PROBE_LOCK
        try:
            fd = os.open(lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
        except OSError as exc:
            log.warning("catalog: cannot open %s (%s); probing the memory limit without it", lock, exc)
            yield
            return
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError as exc:
                log.warning("catalog: cannot lock %s (%s); probing the memory limit without it", lock, exc)
            else:
                for left in self.root.glob(f"{_PROBE_DIR}*"):
                    log.info("catalog: removing %s, left by a memory-limit probe that did not finish", left)
                    shutil.rmtree(left, ignore_errors=True)
            yield
        finally:
            os.close(fd)  # releases the lock

    def _run_probe(self, probe: Path, rows: Mapping[str, int]) -> None:
        try:
            try:
                parts = self._probe_parts(probe, rows)
                con = self._sandbox()
                try:
                    for name in _PROBE_TABLES:  # fixed text: no user input
                        select = _dedupe_sql(TABLES[name], parts.get(name, []), hidden=False)
                        con.execute(f"CREATE VIEW {_ident(name)} AS {select}")
                    for sql in _PROBE_QUERIES:
                        con.execute(sql).fetchall()
                finally:
                    con.close()
                for name, files in parts.items():  # one compaction's merge of each, as _compact_tables
                    self._merge(TABLES[name], files)
            finally:
                shutil.rmtree(probe, ignore_errors=True)
            if parts:  # probed over real parts (not the empty views of a full disk): not again
                _PROBED.add((self.memory_limit, self.threads, self.max_parts, tuple(rows.values())))
        except duckdb.OutOfMemoryException as exc:
            _OPEN.discard(self)
            raise InvalidRequest(
                f"limits.query_memory_limit {self.memory_limit!r} is too small for the catalog's "
                f"DuckDB database to query and compact a catalog of {self.max_parts + 1} parts per table "
                f"({', '.join(f'{name} parts of {n} rows' for name, n in rows.items())}; "
                f"{_first_line(exc)})",
                field="limits.query_memory_limit",
                fix="raise limits.query_memory_limit in config.yaml (the default is 1GB), then start "
                "nacrad again",
            ) from None
        except (duckdb.ParserException, duckdb.InvalidInputException) as exc:  # not a memory limit
            _OPEN.discard(self)
            raise InvalidRequest(
                f"limits.query_memory_limit {self.memory_limit!r} is not a memory limit the catalog's "
                f"DuckDB database accepts ({_first_line(exc)})",
                field="limits.query_memory_limit",
                expected="a size with a unit (1GB, 512MiB) or a percentage (50%)",
                fix="set limits.query_memory_limit in config.yaml to a size such as 1GB (the default), "
                "then start nacrad again",
            ) from None
        except duckdb.Error as exc:
            _OPEN.discard(self)
            raise InvalidRequest(
                f"the catalog's DuckDB database cannot run a query under limits.query_memory_limit "
                f"{self.memory_limit!r} ({_first_line(exc)})",
                field="limits.query_memory_limit",
                fix="check limits.query_memory_limit in config.yaml (the default is 1GB) and that "
                f"{self.root} is readable, then start nacrad again",
            ) from None

    def _probe_parts(self, probe: Path, rows: Mapping[str, int]) -> dict[str, list[Path]]:
        """The probe's parts (``max_parts + 1`` parts of ``rows[table]`` rows of ``trials`` and
        ``files``) in ``probe``; none when they cannot be written (a full disk: the probe then reads
        empty views, as before, and nacrad still starts)."""
        parts: dict[str, list[Path]] = {}
        try:
            probe.mkdir(mode=0o700)
            for name in _PROBE_TABLES:
                spec = TABLES[name]
                (probe / name).mkdir(mode=0o700)
                row = {c: _PROBE_VALUES[t] for c, t in [*spec.columns, *spec.hidden]}
                parts[name] = [
                    self._write_part(
                        spec,
                        [{**row, "trial_id": f"tr_probe{n:04d}{i:014d}"} for i in range(rows[name])],
                        n + 1,
                        root=probe,
                    )
                    for n in range(self.max_parts + 1)
                ]
        except (OSError, pa.ArrowException) as exc:
            log.warning(
                "catalog: the memory-limit probe cannot write its parts under %s (%s); probing empty views",
                self.root,
                exc,
            )
            return {}
        return parts

    # --------------------------------------------------------------------------- files
    def _parts(self, table: str, root: Path | None = None, *, retired: bool = False) -> list[Path]:
        """Part files of ``table``; parts a compaction merged and retired are left out unless
        ``retired`` (they are deleted once the queries that may read them have finished)."""
        hidden = frozenset() if retired or root is not None else self._retired
        return sorted(
            p for p in ((root or self.root) / table).iterdir() if _PART_RE.match(p.name) and p not in hidden
        )

    def _readable(self, part: Path) -> bool:
        try:
            st = part.stat()
        except FileNotFoundError:
            return False
        key = (str(part), st.st_size, st.st_mtime_ns)
        with self._checked_lock:
            known = self._checked.get(key)
        if known is not None:
            return known
        try:
            pq.read_metadata(part)
            ok = True
        except (OSError, pa.ArrowException) as exc:
            log.error("catalog part %s is unreadable (%s); moving it to %s/", part.name, exc, _BAD_DIR)
            ok = False
        with self._checked_lock:
            if len(self._checked) > 20_000:  # parts come and go with compaction; re-check later
                self._checked.clear()
            self._checked[key] = ok
        return ok

    def _good_parts(self, table: str) -> list[Path]:
        """Parts of ``table`` with a readable footer; unreadable ones are moved to ``_bad/<table>/``."""
        good = []
        for part in self._parts(table):
            if self._readable(part):
                good.append(part)
                continue
            bad = self.root / _BAD_DIR / table
            bad.mkdir(mode=0o700, parents=True, exist_ok=True)
            with contextlib.suppress(FileNotFoundError):
                os.replace(part, bad / part.name)
        return good

    def bad_parts(self) -> list[str]:
        """Parts moved aside as unreadable, as ``<table>/<file>``."""
        root = self.root / _BAD_DIR
        if not root.is_dir():
            return []
        return sorted(f"{t.name}/{p.name}" for t in root.iterdir() if t.is_dir() for p in t.iterdir())

    def _max_rev(self) -> int:
        revs = [0]
        for table in TABLES:
            for part in self._parts(table):
                m = _PART_RE.match(part.name)
                if m:
                    revs.append(int(m["rev"]))
        return max(revs)

    def _next_rev(self) -> int:
        self._rev = max(self._rev + 1, time.time_ns())
        return self._rev

    def _write_part(
        self, spec: TableSpec, rows: list[dict[str, Any]] | pa.Table, rev: int, root: Path | None = None
    ) -> Path:
        table = (
            rows.cast(spec.schema)
            if isinstance(rows, pa.Table)
            else pa.Table.from_pylist([{**r, _REV: rev} for r in rows], schema=spec.schema)
        )
        final = (root or self.root) / spec.name / f"part-{rev:020d}-{uuid.uuid4().hex}.parquet"
        tmp = final.with_name(f".{final.name}.tmp")
        pq.write_table(table, tmp, compression="zstd")
        os.replace(tmp, final)
        return final

    def _append(self, batches: Mapping[str, list[dict[str, Any]]]) -> None:
        """Write one part per non-empty table. Takes no reader lock (a query lists the parts when it
        starts), so it never waits for queries; crowded tables are left to the background compactor."""
        with self._write:
            rev = self._next_rev()
            for name, rows in batches.items():
                if rows:
                    self._write_part(TABLES[name], rows, rev)
        crowded = [n for n in batches if batches[n] and len(self._parts(n)) > self.max_parts]
        if crowded:
            self._request_compaction(crowded)

    # ---------------------------------------------------------------------- background compaction
    def _request_compaction(self, tables: Sequence[str]) -> None:
        with self._compact_cond:
            self._compact_wanted.update(tables)
            if self._compactor is None or not self._compactor.is_alive():
                self._compact_stop = False
                self._compactor = threading.Thread(
                    target=self._compact_loop, name="nacra-catalog-compact", daemon=True
                )
                self._compactor.start()
            self._compact_cond.notify_all()

    def stop_compactor(self, timeout_s: float = 30.0) -> None:
        """Stop the background compactor after the compaction it is running (pending requests are
        dropped: the parts stay and the next crowded write asks again)."""
        with self._compact_cond:
            thread = self._compactor
            self._compact_stop = True
            self._compact_cond.notify_all()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout_s)

    def _compact_loop(self) -> None:
        while True:
            with self._compact_cond:
                while not self._compact_wanted and not self._compact_stop:
                    if not self._compact_cond.wait(30):  # idle: end; the next crowded write restarts it
                        break
                if self._compact_stop or not self._compact_wanted:
                    self._compactor = None
                    self._compact_cond.notify_all()
                    return
                tables = sorted(self._compact_wanted)
                self._compact_wanted.clear()
                self._compacting = True
            try:
                self._compact_tables(tables)
            except Exception:  # the parts stay; the next crowded write asks again (compaction_failure)
                log.exception("catalog compaction of %s failed", ", ".join(tables))
            finally:
                with self._compact_cond:
                    self._compacting = False
                    self._compact_cond.notify_all()

    def wait_compacted(self, timeout_s: float = 30.0) -> bool:
        """Wait until the background compactor has nothing left to do (tests and diagnostics)."""
        deadline = time.monotonic() + timeout_s
        with self._compact_cond:
            while (self._compact_wanted and self._compactor is not None) or self._compacting:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._compact_cond.wait(remaining)
        return True

    # ------------------------------------------------------------------------- protocol
    def ingest(self, trial: Trial, index: BundleIndex | None = None) -> None:
        """Record (or update) a trial, its ended attempts and grades, and its bundle's files."""
        if index is not None and index.trial != trial.id:
            raise InvalidRequest("bundle index belongs to another trial", trial=trial.id)
        self._append(
            {
                "trials": [_trial_row(trial)],
                "attempts": _attempt_rows(trial),
                "grades": _grade_rows(trial),
                "files": _file_rows(trial.id, index) if index is not None else [],
            }
        )

    def ingest_many(self, trials: Sequence[Trial]) -> None:
        """:meth:`ingest` of many trials without bundle indexes, as one part per table."""
        if not trials:
            return
        self._append(
            {
                "trials": [_trial_row(t) for t in trials],
                "attempts": [row for t in trials for row in _attempt_rows(t)],
                "grades": [row for t in trials for row in _grade_rows(t)],
            }
        )

    def record_verdict(self, record: VerdictRecord) -> None:
        """Append one verdict record (recording the same record twice keeps one row)."""
        self._append({"verdicts": [_verdict_row(record)]})

    def record_verdicts(self, records: Sequence[VerdictRecord]) -> None:
        """:meth:`record_verdict` of many records, as one part."""
        if records:
            self._append({"verdicts": [_verdict_row(r) for r in records]})

    def compact(self) -> None:
        """Rewrite every table into one deduplicated part."""
        self._compact_tables(list(TABLES))

    def clear(self) -> None:
        """Delete every part (before a rebuild from the control plane's state)."""
        with self._compact_lock, self._write, self._rw.exclusive():
            for name in TABLES:
                for part in self._parts(name, retired=True):
                    part.unlink()

    def rebuild(
        self, trials: Iterable[tuple[Trial, BundleIndex | None]], verdicts: Iterable[VerdictRecord]
    ) -> tuple[int, int]:
        """Replace the whole catalog with these trials (and their bundle indexes) and verdict
        records. The new parts are written to a staging directory and swapped in at once; parts moved
        to ``_bad/`` are dropped. Returns ``(trials, verdict records)`` written."""
        staging = self.root / _STAGING_DIR
        shutil.rmtree(staging, ignore_errors=True)
        for name in TABLES:
            (staging / name).mkdir(mode=0o700, parents=True)
        try:
            n_trials, n_verdicts = self._rebuild_into(staging, trials, verdicts)
        except BaseException:  # nothing was swapped in: the old parts stay
            shutil.rmtree(staging, ignore_errors=True)
            raise
        self._compact_tables(list(TABLES))
        return n_trials, n_verdicts

    def _rebuild_into(
        self,
        staging: Path,
        trials: Iterable[tuple[Trial, BundleIndex | None]],
        verdicts: Iterable[VerdictRecord],
    ) -> tuple[int, int]:
        n_trials = n_verdicts = 0
        with self._compact_lock, self._write:
            rev = self._next_rev()
            batch: dict[str, list[dict[str, Any]]] = {name: [] for name in TABLES}

            def flush() -> None:
                for name, rows in batch.items():
                    if rows:
                        self._write_part(TABLES[name], rows, rev, staging)
                        rows.clear()

            for trial, index in trials:
                if index is not None and index.trial != trial.id:
                    index = None
                batch["trials"].append(_trial_row(trial))
                batch["attempts"] += _attempt_rows(trial)
                batch["grades"] += _grade_rows(trial)
                if index is not None:
                    batch["files"] += _file_rows(trial.id, index)
                n_trials += 1
                if n_trials % _REBUILD_BATCH == 0:
                    flush()
            for record in verdicts:
                batch["verdicts"].append(_verdict_row(record))
                n_verdicts += 1
                if n_verdicts % (_REBUILD_BATCH * 5) == 0:
                    flush()
            flush()
            with self._rw.exclusive():
                for name in TABLES:
                    for part in self._parts(name, retired=True):
                        part.unlink()
                    for part in self._parts(name, staging):
                        os.replace(part, self.root / name / part.name)
                shutil.rmtree(self.root / _BAD_DIR, ignore_errors=True)
            shutil.rmtree(staging, ignore_errors=True)
        return n_trials, n_verdicts

    def trial_ids(self) -> set[str]:
        """Every trial id the ``trials`` table holds (for consistency checks)."""
        return self._distinct_trial_ids("trials")

    def verdict_trial_ids(self) -> set[str]:
        """Every trial id with at least one row in ``verdicts`` (for consistency checks)."""
        return self._distinct_trial_ids("verdicts")

    def _distinct_trial_ids(self, table: str) -> set[str]:
        with self._rw.shared():
            parts = self._good_parts(table)
            if not parts:
                return set()
            con = self._connect()
            try:
                source = (
                    "read_parquet([" + ", ".join(_sql_str(str(p)) for p in parts) + "], union_by_name=true)"
                )
                rows = con.sql(f"SELECT DISTINCT trial_id FROM {source}").fetchall()  # noqa: S608
            except duckdb.OutOfMemoryException as exc:  # the limit, not the parts: a rebuild cannot help
                raise Unavailable(
                    "catalog",
                    f"reading the trial ids of the catalog's {table} table needs more memory than "
                    f"limits.query_memory_limit ({self.memory_limit}) allows ({_first_line(exc)})",
                    reason="memory_limit",
                    memory_limit=self.memory_limit,
                    table=table,
                    fix="raise limits.query_memory_limit in config.yaml (the default is 1GB), then start "
                    "nacrad again (a catalog rebuild does not help)",
                ) from None
            except duckdb.Error as exc:
                raise InvalidRequest(f"catalog table {table} cannot be read: {exc}") from None
            finally:
                con.close()
        return {str(r[0]) for r in rows}

    def describe(self) -> dict[str, list[tuple[str, str]]]:
        """Queryable views and their ``(column, SQL type)`` lists."""
        return {name: [(c, _SQL_TYPES[t]) for c, t in spec.columns] for name, spec in TABLES.items()}

    def query(self, sql: str, *, max_rows: int = 2000, timeout_s: float = 10) -> QueryResult:
        """Run one read-only ``SELECT``/``WITH`` statement over the views.

        Raises :class:`InvalidRequest` for anything else, for SQL errors and for attempts to touch
        files outside the catalog, and :class:`Unavailable` (``reason: timeout``) when the time cap
        is exceeded.
        """
        views = "the views trials, attempts, grades, verdicts and files"
        if not isinstance(sql, str) or not sql.strip():
            raise InvalidRequest("results_query needs a SQL statement", fix=f"send one SELECT over {views}")
        max_rows = max(1, min(int(max_rows), self.max_rows_cap))
        timeout_s = max(0.001, min(float(timeout_s), self.timeout_cap_s))
        with self._rw.shared() as overlapped:
            con = self._query_cursor()
            timer = threading.Timer(timeout_s, _interrupt, args=(con,))
            try:
                try:
                    statements = con.extract_statements(sql)
                except duckdb.Error as exc:
                    raise InvalidRequest(_sql_error(exc, sql), fix=_SQL_FIX) from None
                if len(statements) != 1 or statements[0].type != duckdb.StatementType.SELECT:
                    raise InvalidRequest(
                        "results_query accepts exactly one read-only SELECT (or WITH ... SELECT) statement",
                        fix=f"send one SELECT (or WITH ... SELECT) per call over {views}; run several "
                        "queries as several calls",
                    )
                start = time.monotonic()
                timer.start()
                try:
                    rel = con.sql(sql)
                    columns = list(rel.columns)
                    rows = rel.limit(max_rows + 1).fetchall()
                except duckdb.InterruptException:
                    raise self._timed_out(timeout_s, overlapped()) from None
                except duckdb.PermissionException:
                    raise InvalidRequest(
                        "results_query can only read the catalog views (file access is disabled)",
                        fix=f"query only {views}",
                    ) from None
                except (duckdb.FatalException, duckdb.InternalException) as exc:
                    self._reset_shared()  # the database may be unusable: build a new one next time
                    raise InvalidRequest(_sql_error(exc, sql), fix=_SQL_FIX) from None
                except duckdb.OutOfMemoryException:
                    raise self._out_of_memory(overlapped()) from None
                except duckdb.Error as exc:
                    raise InvalidRequest(_sql_error(exc, sql), fix=_SQL_FIX) from None
                elapsed_ms = (time.monotonic() - start) * 1000
            finally:
                timer.cancel()
                con.close()
        truncated = len(rows) > max_rows
        return QueryResult(
            columns=columns,
            rows=[[_jsonable(v) for v in row] for row in rows[:max_rows]],
            truncated=truncated,
            elapsed_ms=elapsed_ms,
        )

    def _out_of_memory(self, others: int) -> Unavailable:
        """The error of a query that needed more than the catalog's DuckDB ``memory_limit``: not an
        error in the SQL (the same query may fit when it runs alone or narrower), so ``unavailable``
        naming the limit and ``others`` (see :meth:`_timed_out`)."""
        load = f"; up to {others} other quer{'y' if others == 1 else 'ies'} shared it" if others else ""
        return Unavailable(
            "catalog",
            f"query needed more memory than the catalog's DuckDB memory limit ({self.memory_limit}){load}",
            reason="memory_limit",
            memory_limit=self.memory_limit,
            concurrent_queries=others,
            fix=(
                "narrow the query (filter by campaign or trial, aggregate, select fewer columns) or "
                "retry when fewer queries run; the control host's owner sets the limit "
                "(limits.query_memory_limit)"
            ),
        )

    def _timed_out(self, timeout_s: float, others: int) -> Unavailable:
        """The error of a query stopped at the time cap: not an invalid request (the same query may
        finish when it runs alone), so ``unavailable`` naming the cap and ``others``, the most other
        queries that ran at the same time while it ran (also those that ended before it stopped)."""
        load = (
            f"; up to {others} other quer{'y' if others == 1 else 'ies'} ran at the same time as this "
            f"one, sharing the catalog's {self.threads} DuckDB thread(s)"
            if others
            else ""
        )
        return Unavailable(
            "catalog",
            f"query exceeded the {timeout_s:g} s time cap{load}",
            reason="timeout",
            timeout_s=timeout_s,
            concurrent_queries=others,
            fix=(
                "narrow the query (filter by campaign or trial, aggregate, select fewer columns) or "
                "retry when fewer queries run; the control host's owner sets the cap "
                "(limits.query_timeout_s)"
            ),
        )

    # ------------------------------------------------------------------------- internals
    def _connect(self) -> duckdb.DuckDBPyConnection:
        return duckdb.connect(
            ":memory:",
            config={
                "threads": self.threads,
                "memory_limit": self.memory_limit,
                "autoinstall_known_extensions": False,
                "autoload_known_extensions": False,
            },
        )

    def _sandbox(self) -> duckdb.DuckDBPyConnection:
        """A new in-memory database limited to reading the catalog directory, settings locked."""
        con = self._connect()
        try:
            con.execute("SET GLOBAL TimeZone = 'UTC'")
            con.execute(f"SET allowed_directories = [{_sql_str(str(self.root) + os.sep)}]")
            con.execute("SET enable_external_access = false")
            con.execute("SET lock_configuration = true")
        except BaseException:
            con.close()
            raise
        return con

    def _query_cursor(self) -> duckdb.DuckDBPyConnection:
        """A cursor of the shared sandbox whose views read the current part files (call it holding
        ``_rw.shared()``, so no compaction deletes them meanwhile). The caller closes it.

        Parts are listed under the lock, so views only move forward: a query never sees fewer parts
        than were written before it started. Parts with an unreadable footer are left out (and moved
        to ``_bad/``); a view that still cannot be created names its table."""
        with self._shared_lock:
            files = {name: self._good_parts(name) for name in TABLES}
            if self._shared is None:
                self._shared = self._sandbox()
                self._views = {}
                self.sandboxes_built += 1
            con = self._shared
            for name, spec in TABLES.items():
                current = tuple(p.name for p in files[name])
                if self._views.get(name) != current:
                    self._views.pop(name, None)
                    select = _dedupe_sql(spec, files[name], hidden=False)
                    try:
                        con.execute(f"CREATE OR REPLACE VIEW {_ident(name)} AS {select}")
                    except duckdb.Error as exc:
                        raise InvalidRequest(
                            f"catalog table {name} cannot be read ({exc}); run `nacra catalog rebuild`",
                            table=name,
                        ) from None
                    self._views[name] = current
                    self.views_built += 1
            return con.cursor()

    def _reset_shared(self) -> None:
        with self._shared_lock:
            con, self._shared, self._views = self._shared, None, {}
        if con is not None:
            with contextlib.suppress(duckdb.Error):
                con.close()

    def close(self) -> None:
        """Stop the background compactor and close the shared query database (a later query builds
        a new one, and a later crowded write starts a new compactor)."""
        self.stop_compactor()
        self._reset_shared()

    def _compaction_failed(self, table: str, parts: int, exc: Exception) -> None:
        """Remember that merging ``table``'s ``parts`` parts failed (shown until it compacts)."""
        now = time.time()
        with self._failure_lock:
            before = self._compact_failures.get(table)
            self._compact_failures[table] = {
                "parts": parts,
                "error": f"{type(exc).__name__}: {_first_line(exc)}"[:300],
                "memory": isinstance(exc, duckdb.OutOfMemoryException),
                "since": before["since"] if before else now,
                "last": now,
                "failures": (before["failures"] if before else 0) + 1,
            }

    def _compacted(self, table: str) -> None:
        with self._failure_lock:
            self._compact_failures.pop(table, None)

    def compaction_failure(self) -> dict[str, Any] | None:
        """Unresolved compaction failures (no I/O), ``None`` once every table that failed compacted
        (or no longer needs to): ``tables`` (each with the ``parts`` it tried to merge), the latest
        ``error``, ``since`` and ``last`` (Unix times), ``failures`` and a ``fix``. While a table
        cannot be merged its parts pile up past ``max_parts`` and every query reads them all, so
        ``brief`` shows this as a ``catalog`` item and ``/healthz`` as ``catalog``."""
        with self._failure_lock:
            failures = {name: dict(f) for name, f in self._compact_failures.items()}
        if not failures:
            return None
        latest = max(failures.values(), key=lambda f: f["last"])
        if any(f["memory"] for f in failures.values()):
            fix = (
                f"raise limits.query_memory_limit in config.yaml (now {self.memory_limit}; the default is "
                "1GB) and start nacrad again; `nacra catalog rebuild` merges the parts meanwhile"
            )
        else:
            fix = "see nacrad's log for the error; `nacra catalog rebuild` writes each table as one part"
        return {
            "ok": False,
            "tables": {name: f["parts"] for name, f in sorted(failures.items())},
            "error": latest["error"],
            "since": min(f["since"] for f in failures.values()),
            "last": latest["last"],
            "failures": sum(f["failures"] for f in failures.values()),
            "max_parts": self.max_parts,
            "memory_limit": self.memory_limit,
            "fix": fix,
        }

    def _merge(self, spec: TableSpec, parts: Sequence[Path]) -> pa.Table:
        """The newest revision of every row of ``parts``, hidden columns included: what a compaction
        writes as the merged part, read in a database of its own under the memory limit."""
        con = self._connect()
        try:
            con.execute("SET TimeZone = 'UTC'")
            return con.sql(_dedupe_sql(spec, list(parts), hidden=True)).to_arrow_table()
        finally:
            con.close()

    def _compact_tables(self, tables: Sequence[str]) -> None:
        """Merge each table's current parts into one. The merge reads the parts it listed while
        queries and appends go on (parts written meanwhile are newer and kept). Then the merged parts
        are retired: no query that starts from then on lists them, so new queries never wait for the
        compaction, and they are deleted once the queries that started before (and may read them)
        have finished. The merged part keeps the newest revision of its inputs, so a query that still
        sees an input part next to it gets identical rows (deduplicated). If the process stops before
        the deletion, the inputs are listed again next to the merged part (same rows) and compacted
        again later."""
        with self._compact_lock:
            for name in tables:
                spec = TABLES[name]
                parts = self._good_parts(name)
                if len(parts) <= 1:
                    self._compacted(name)
                    continue
                revs = [int(m["rev"]) for p in parts if (m := _PART_RE.match(p.name))]
                try:
                    self._write_part(spec, self._merge(spec, parts), max(revs))
                except Exception as exc:
                    self._compaction_failed(name, len(parts), exc)
                    raise
                self._compacted(name)
                merged = frozenset(parts)

                def retire(merged: frozenset[Path] = merged) -> None:
                    self._retired = self._retired | merged

                epoch = self._rw.advance(retire)
                try:
                    self._rw.wait_older(epoch)  # queries that may still read the merged parts
                    for part in parts:
                        part.unlink(missing_ok=True)
                finally:
                    self._retired = self._retired - merged
                self.compactions += 1
