"""The ``nacra worker`` pull loop (:class:`Worker`), on top of ``WorkerAPI`` only.

One trial attempt, from lease to prune (``docs/INTERFACES.md`` section 7)::

    lease_trial -> heartbeat thread -> stage task (read-only) -> materialize credentials (tmpfs)
      -> adapter describe/prepare/run/collect/classify -> spool files -> scrub
      -> clean:  bundle -> upload_targets -> PUT missing objects -> commit_trial -> prune
      -> leak:   quarantine_trial (findings only); spool kept 0700 under <work_dir>/quarantine/
      -> prepare failure, refused credential, shutdown: release_trial(classification)
      -> attempt directory moved or removed meanwhile (a home moved in a restore): release_trial
         (infra/work-dir-gone, a host-local release) instead of committing what is left
      -> lease lost: cancel adapter, kill its process group and labelled containers, discard
      -> fenced (no renewal for a whole TTL): stop a running adapter and release_trial
         (infra/worker-fenced) once the control plane answers; a finished result is kept and
         committed if the control plane still accepts the lease

Once the adapter's run has returned, the result is kept: uploads, the commit, quarantine and
releases retry transient failures (transport errors, 5xx, and a 408 ``RequestTimeout``: the body
did not arrive whole, so nothing was done) with backoff for ``result_retry_s``,
while the heartbeat keeps the lease alive, instead of re-running the agent; a heartbeat that reaches
the control plane again after failing ends the backoff at once. Only the control
plane's answer ends them early (``LeaseLost``: discard). A store failure that outlasts the window
releases the attempt as ``infra``/``store-unavailable`` (retryable). A commit refused with a 4xx
that every attempt would meet again releases it as ``infra``/``commit-refused`` (not retryable), so
the agent is not run again only to be refused. Before each terminal write
the queued phase changes are sent, so the control plane sees every phase, in order, before it.

Directory layout per attempt, ``<work_dir>/trials/<trial>/a<attempt>/``::

    task.tar      the task archive while it is staged (removed once unpacked)
    task/         staged task version (read-only)
    scratch/      adapter work dir (not bundled)
    spool/        bundle source: trial.json facts.json result.json classification.json adapter/ output/
    bundle/       BundleBuilder output (bundle.tar.zst, index.json, ...)

The worker holds the attempt directory open while the trial runs: when the directory at that path is
no longer the one it holds (moved or removed, as moving a home that holds the work dir does), the
attempt is ``work-dir-gone``. Files the trial removes inside the directory do not change that.

The worker kills only what it started: adapter process groups (and their recorded descendants)
and containers labelled ``nacra.trial=<id>``; never anything matched by name. Every mutation
carries an op_id derived from its inputs, so a retry after a network error is deduplicated. Lease
polls carry one too, one per poll (:class:`_LeasePolls`): a poll that got no answer is sent again
under its op_id, so a trial the control plane leased to it reaches the worker instead of lapsing.
"""

from __future__ import annotations

import contextlib
import errno
import io
import json
import logging
import os
import queue
import shutil
import signal
import stat
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Literal, Protocol, TypeVar, overload

from pydantic import ValidationError

from nacra.adapters.base import REPORTED_METRICS, AdapterError, ProgressFn, reported_metrics, trial_env
from nacra.adapters.factory import DefaultAdapterFactory
from nacra.adapters.harbor import compose_project_prefixes
from nacra.adapters.process import (
    ContainerReaper,
    ProcessJournal,
    kill_recorded,
    reap_adopted,
    recording_processes,
    trial_labels,
)
from nacra.adapters.rpc import _result_errors
from nacra.core.adapter_rpc import (
    ADAPTER_PROTOCOL,
    ADAPTER_REASON_MAX,
    EXACT_VERSIONS,
    HOST_LOCAL_PREFIX,
    AdapterDescription,
    ClassifyParams,
    CollectParams,
    MaterializedCredential,
    PrepareParams,
    ProgressParams,
    RpcErrorCode,
    RunParams,
)
from nacra.core.api import TrialAssignment, api_revision
from nacra.core.bundle import (
    RELEASE_NOTE_MARKERS,
    SCRUB_WITHHELD_NOTE,
    BundleRef,
    ScrubReport,
    UploadKind,
    UploadTarget,
)
from nacra.core.clock import Clock, SystemClock
from nacra.core.config import NacraConfig
from nacra.core.errors import (
    Conflict,
    Forbidden,
    InvalidRequest,
    LeaseLost,
    NacraError,
    NotFound,
    OpIdReused,
    Paused,
    PolicyDenied,
    RequestTimeout,
    Unauthorized,
    Unavailable,
)
from nacra.core.ids import digest_json, make_op_id
from nacra.core.interfaces import (
    Adapter,
    BuiltBundle,
    BundleBuilder,
    CredentialBroker,
    HostProbe,
    OutputChanged,
    Scrubber,
    Stopped,
    WorkerAPI,
)
from nacra.core.models import (
    FACT_ENTRY_MAX,
    FACT_LIST_MAX,
    Classification,
    ClassKind,
    Host,
    HostFacts,
    Outcome,
    OutcomeStatus,
    ReleaseLogs,
    Trial,
    TrialPhase,
    env_entry_problem,
    host_text_problem,
)
from nacra.core.secrets import Canary
from nacra.core.text import escape_bounded, escape_bounded_note, quote_untrusted
from nacra.worker.credentials import CRED_HOME_RECORD, CredentialUnavailable, LocalCredentialBroker
from nacra.worker.facts import LocalHostProbe
from nacra.worker.heartbeat import Heartbeat, lost_reason
from nacra.worker.load import LoadReader
from nacra.worker.memwatch import PEAK_METRIC, PeakMemory
from nacra.worker.ports import LoopbackPorts, default_lock_dir
from nacra.worker.staging import extract_task_archive, fetch_task_archive, make_read_only, remove_tree

__all__ = [
    "OUTCOME_ERROR_CUT",
    "OUTCOME_EXTRA_MEMBER",
    "REPORTED_METRICS",
    "SecretEnvBroker",
    "TrialReport",
    "Worker",
    "WorkerAdapterFactory",
    "WorkerOptions",
    "bound_outcome",
    "credential_namespace",
    "standard_fields",
]

log = logging.getLogger("nacra.worker")
UNAUTHORIZED_LIMIT = 3  # consecutive 401s of the lease long-poll before the worker gives up
REGISTER_STALE_HOPS = 8  # forgotten hosts a registration follows (host_forget) before it gives up

_T = TypeVar("_T")
_STDERR_TAIL = 16 * 1024
_CAS_REPAIRS = 2  # re-uploads of a corrupt or missing CAS blob before a commit gives up


# ============================================================================== extension points


class WorkerAdapterFactory(Protocol):
    """``AdapterFactory`` plus what the worker hands each adapter (credential values, log dir,
    progress callback). :class:`~nacra.adapters.factory.DefaultAdapterFactory` implements it."""

    def kinds(self) -> list[str]: ...

    def create(
        self,
        trial: Trial,
        *,
        work_dir: Path,
        secret_env: Mapping[str, str] | None = None,
        log_dir: Path | None = None,
        on_progress: ProgressFn | None = None,
    ) -> Adapter: ...


class SecretEnvBroker(CredentialBroker, Protocol):
    """``CredentialBroker`` plus the environment values of the current context."""

    def environment(self) -> dict[str, str]: ...


@dataclass
class WorkerOptions:
    work_dir: Path
    name: str | None = None
    slots: int = 1
    labels: dict[str, str] = field(default_factory=dict)
    poll_timeout_s: float = 30.0
    lease_poll_slice_s: float = 5.0  # one long-poll is sent as polls of at most this long
    probe_interval_s: float = 3600.0
    probe_samples: int = 3
    keep_spool: bool = False
    cas_threshold: int = 1 << 20
    frame_size: int = 1 << 20
    retry_window_s: float = 60.0  # how long transient failures before the result exists are retried
    # how long transient failures of the writes after the adapter finished (upload, commit,
    # quarantine, release) are retried while the lease may still hold
    result_retry_s: float = 3600.0
    retry_initial_s: float = 0.5  # first backoff delay (doubles up to max_backoff_s)
    outcome_max_bytes: int = 64 * 1024  # limits.outcome_max_bytes
    output_max_bytes: int = 16 << 30  # worker.output_max_bytes (0: no bound)
    max_backoff_s: float = 30.0
    accept_from: list[str] = field(default_factory=list)  # other users whose trials run here ("*": any)
    loopback_ports: range | None = None  # worker.loopback_ports: ports handed out to adapters
    loopback_lock_dir: Path | None = None  # worker.loopback_lock_dir (None: default_lock_dir())


@dataclass(frozen=True)
class TrialReport:
    """What happened to one trial attempt on this worker."""

    trial: str
    attempt: int
    status: Literal["committed", "quarantined", "released", "lost", "error"]
    classification: Classification | None = None
    detail: str = ""


# ============================================================================== lease polls


class _LeasePolls:
    """The op_ids of one slot's lease polls (``trial.lease:<hash of the host, this worker's run, the
    slot and the poll's number>``). A poll the worker got no answer to (a read timeout during a
    control-plane stall, a dropped connection: the control plane may have leased a trial to it) is
    sent again under the same op_id, and the control plane hands back the lease it granted to it
    while it is not renewed; any answer moves on to the next op_id."""

    def __init__(self, run: str, slot: int) -> None:
        self._run = run
        self._slot = slot
        self._n = 0

    def op_id(self, host: str) -> str:
        return make_op_id("trial.lease", host, self._run, self._slot, self._n)

    def answered(self) -> None:
        self._n += 1


# ============================================================================== per-trial state


class _Lost(Exception):
    """The trial lease is gone: stop, write nothing more, discard the spool."""


class _Fenced(Exception):
    """No lease renewal for a whole TTL while the adapter still ran: it was stopped; release."""


class _Release(Exception):
    def __init__(self, classification: Classification, detail: str) -> None:
        super().__init__(detail)
        self.classification = classification
        self.detail = detail
        self.bundle: BundleRef | None = None  # the attempt's small log bundle, uploaded
        # why it has none though one was tried: "withheld" (a scrub finding) or "not_kept", sent as
        # release_trial's logs, the structured record of the note in the detail (round 11 review)
        self.logs: ReleaseLogs | None = None
        self.note = ""  # a short, value-free summary for another release's detail (round 10, C09)


@dataclass
class _Run:
    assignment: TrialAssignment
    dir: Path
    heartbeat: Heartbeat
    adapter: Adapter | None = None
    cancelled_for_shutdown: bool = False
    result_ready: bool = False  # the adapter's run returned: there is a result worth keeping
    fence_cancelled: bool = False  # the fence stopped the adapter before it had a result
    journal: ProcessJournal | None = None  # the attempt's processes, in <dir>/procs.json
    patient_until: float | None = None  # end of the attempt's result_retry_s window (shared)
    dir_fd: int | None = None  # ``dir`` held open once it was made (:func:`_dir_gone`)
    description: AdapterDescription | None = None  # the adapter's describe answer, once it gave one
    slot: int = 0  # the worker slot running the attempt (NACRA_SLOT, PrepareParams.slot)
    release_built: BuiltBundle | None = None  # the release bundle uploaded (re-uploaded on a CAS refusal)
    trajectory_format: dict[str, str] = field(default_factory=dict)  # collect's tag of the trajectory
    trajectory_reported: str | None = None  # collect's trajectory path, as the adapter gave it
    lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def trial(self) -> Trial:
        return self.assignment.trial

    @property
    def attempt(self) -> int:
        return self.assignment.trial.attempt

    @property
    def spool(self) -> Path:
        return self.dir / "spool"


TRAJECTORY_FORMAT = "trajectory-format"
"""The feature a control plane lists when a commit's ``BundleRef`` may carry the trajectory format."""

WORKER_OFFLINE = "worker-offline"
"""The feature a control plane lists when a worker that stops cleanly may report its host offline
(``worker_offline``)."""

RELEASE_BUNDLE = "release-bundle"
"""The feature (``nacra.core.api.FEATURES``) a control plane lists when ``release_trial`` takes a
bundle."""

FACTS_DESCRIPTIONS = "host-facts.adapter-descriptions"
"""The feature (``nacra.core.api.FEATURES``) a control plane lists when it reads
``HostFacts.harness_versions`` and ``adapter_capabilities``."""

HOST_LOAD = "host-load"
"""The feature (``nacra.core.api.FEATURES``) a control plane lists when a lease poll may carry the
worker's live load (``LeaseRequest.load``, read by :class:`~nacra.worker.load.LoadReader`)."""

FACTS_API_REVISION = "host-facts.api-revision"
"""The feature (``nacra.core.api.FEATURES``) a control plane lists when it reads
``HostFacts.api_revision`` (and compares it with its own build)."""

VERSION_SKEW = "version-skew"
"""The release reason of a trial whose assignment this worker could not read (a newer ``nacrad``)."""


def _infra(reason: str, *, retryable: bool) -> Classification:
    return Classification(kind=ClassKind.INFRA, reason=reason[:200], retryable=retryable)


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def _trajectory_member(path: str | None) -> str | None:
    """The bundle member path of the trajectory the adapter reported (relative to ``output/``)."""
    if not path:
        return None
    parts = Path(path).parts
    if Path(path).is_absolute() or not parts or any(p in ("", ".", "..") for p in parts):
        return None
    return "output/" + "/".join(parts)


def _tail(path: Path, limit: int = _STDERR_TAIL) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - limit))
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


INVALID_OUTCOME = "invalid-outcome"

WORK_DIR_BUSY = "work_dir_busy"
"""The ``reason`` of the ``conflict`` :meth:`Worker.start` raises when another worker holds the work
dir's lock (``run_worker`` exits 2 for it; any other ``conflict`` at start is the registration's)."""


def _fact_entries(kind: str, name: str, values: Sequence[str]) -> list[str]:
    """An adapter's ``describe`` entries (``harness_versions`` or ``capabilities``) as the host facts
    take them: in the adapter's own order, deduplicated, at most :data:`FACT_LIST_MAX` (the first
    ones given), and without an entry that ``register_host`` and ``report_facts`` refuse
    (:func:`~nacra.core.models.host_text_problem`: longer than :data:`FACT_ENTRY_MAX` characters, a
    second line, a control, bidirectional or format character). A refused entry is dropped with a
    WARNING naming it (quoted), so one adapter's answer cannot stop every later facts report and
    the next registration (round 10, C05); entries past the first :data:`FACT_LIST_MAX` are dropped
    with a WARNING saying how many. An entry is never cut: a cut version is a version the adapter
    does not run, and the worker checks a pinned ``harness.version`` against this same list, so
    placement and the worker agree (round 11, C12)."""
    kept: dict[str, None] = {}
    for value in values:
        problem = host_text_problem(value, FACT_ENTRY_MAX)
        if problem is not None:
            log.warning(
                "dropping the %s adapter's describe entry %s from %s: host facts refuse it (it %s)",
                kind,
                quote_untrusted(value, 80),
                name,
                problem,
            )
            continue
        kept[value] = None
    entries = list(kept)
    if len(entries) > FACT_LIST_MAX:
        log.warning(
            "dropping %d of the %s adapter's %d %s from the host facts: they hold at most %d (the "
            "first ones it lists are kept)",
            len(entries) - FACT_LIST_MAX,
            kind,
            len(entries),
            name,
            FACT_LIST_MAX,
        )
    return entries[:FACT_LIST_MAX]


OUTCOME_ERROR_MAX = 4096
"""``Outcome.error``'s length bound (``max_length`` of the model field)."""


def _escaped_error(outcome: Outcome) -> Outcome:
    """``outcome`` with its ``error`` as :func:`~nacra.core.text.escape_bounded` writes it: one
    line, every control, bidirectional, format, line or paragraph separator character escaped
    (``\\x1b``, ``\\u202e``, ``\\n``), at most :data:`OUTCOME_ERROR_MAX` characters. The worker
    does this for every adapter's outcome before it writes ``result.json`` and commits, as it does
    for release details: the error is adapter (and trial) text that ``trials get``, ``brief`` and
    the catalog show (round 11, C14)."""
    if not outcome.error:
        return outcome
    escaped = escape_bounded(outcome.error, OUTCOME_ERROR_MAX)
    return outcome if escaped == outcome.error else outcome.model_copy(update={"error": escaped})


def _refused_describe_kind(field_name: Any) -> str | None:
    """The harness kind whose ``describe`` entry a refusal's ``field`` names
    (``facts.harness_versions.<kind>[i]`` or ``facts.adapter_capabilities.<kind>[i]``), else ``None``."""
    if not isinstance(field_name, str):
        return None
    for prefix in ("facts.harness_versions.", "facts.adapter_capabilities."):
        if field_name.startswith(prefix):
            kind, sep, _ = field_name[len(prefix) :].rpartition("[")
            return kind if sep and kind else None
    return None


def _describe_error(exc: BaseException) -> str:
    """A log-safe description: the error code and message for Nacra errors (their messages and
    details never carry secret values), the type with its errno name and text for ``OSError``
    (``OSError EFBIG (File too large)``; never the file name), the exception type otherwise."""
    if isinstance(exc, NacraError):
        return f"{exc.code}: {exc.message[:300]}"
    if isinstance(exc, OSError) and exc.errno is not None:
        name = errno.errorcode.get(exc.errno, f"errno {exc.errno}")
        return f"{type(exc).__name__} {name} ({exc.strerror or os.strerror(exc.errno)})"
    return type(exc).__name__


OUTPUT_TOO_LARGE = "output-too-large"
"""The release reason of an attempt whose spool is over ``worker.output_max_bytes``."""


OUTPUT_CHANGED = "output-changed"
"""The release reason of an attempt whose spool changed after the output bound was checked (a
process the trial left behind, or another program, still writing to it; round 10, C29)."""

_Stamp = dict[str, tuple[int, int, int, int]]


def _spool_stamp(root: Path) -> _Stamp:
    """``(st_mode, st_ino, st_size, st_mtime_ns)`` of every entry under ``root`` that is not a
    directory, by relative path (``lstat``: symlinks not followed). A stat walk: nothing is read.
    Two equal stamps mean the scrub, the bundle and the upload read the files the bound checked."""
    stamp: _Stamp = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        names = list(filenames) + [d for d in dirnames if (here / d).is_symlink()]
        dirnames[:] = [d for d in dirnames if not (here / d).is_symlink()]
        for name in names:
            try:
                st = (here / name).lstat()
            except OSError:  # gone meanwhile: missing from this stamp, so it differs
                continue
            stamp[(here / name).relative_to(root).as_posix()] = (
                st.st_mode,
                st.st_ino,
                st.st_size,
                st.st_mtime_ns,
            )
    return stamp


def _spool_size(stamp: _Stamp, top: int = 3) -> tuple[int, list[tuple[int, str]]]:
    """Total apparent size of the regular files in ``stamp`` (:func:`_spool_stamp`) and the
    ``top`` largest as ``(size, relative path)``, largest first. Nothing is read."""
    regular = [(entry[2], path) for path, entry in stamp.items() if stat.S_ISREG(entry[0])]
    return sum(size for size, _ in regular), sorted(regular, reverse=True)[:top]


def _stamp_sizes(stamp: _Stamp) -> dict[str, int]:
    """The size of every regular file in ``stamp``: what the scrub and the bundle may read of each
    (``sizes``; a file that holds more ends them with ``OutputChanged``, round 11, C03)."""
    return {path: entry[2] for path, entry in stamp.items() if stat.S_ISREG(entry[0])}


WORK_DIR_FULL = "work-dir-full"
"""The release reason of an attempt the worker could not write locally because its storage is full
(``ENOSPC``, ``EDQUOT``) or a file grew past this host's limit (``EFBIG``: a file-size rlimit, or
the file system's largest file). It says something about the host, not the trial: the control plane
requeues it as a host-local release (no attempt used, that host avoided for a while), at most
``leases.host_local_releases_max`` times in a row."""
_FULL_ERRNOS = frozenset(e for e in (errno.ENOSPC, getattr(errno, "EDQUOT", None), errno.EFBIG) if e)


def _work_dir_full(exc: BaseException) -> bool:
    return isinstance(exc, OSError) and exc.errno in _FULL_ERRNOS


LOOPBACK_PORTS_UNAVAILABLE = "loopback-ports-unavailable"
"""The release reason of a trial whose adapter asked for more loopback ports than this worker has
free (or no ``worker.loopback_ports`` range): host-local, so it runs on another host."""

HARNESS_VERSION_UNAVAILABLE = "harness-version-unavailable"
"""The release reason of a trial pinned to a ``harness.version`` that this host's adapter for its
kind does not list although it declares ``exact-versions`` (it runs only the versions it lists):
host-local, so it runs on a host that has the version. Placement keeps such trials off the host once
its facts list the versions (``core.harness.version``); this catches the leases before that (round 9,
C09)."""

DESCRIBED_FILE = "described.json"
"""``<work_dir>/described.json``: what each harness kind's adapter said in ``describe`` (versions,
capabilities), so a restarted worker registers with them instead of losing them until a trial of
each kind ran again."""

WORK_DIR_GONE = "work-dir-gone"
"""The release reason of an attempt whose directory (``<work_dir>/trials/<trial>/a<attempt>``) was
moved or removed while the trial ran, for example by moving a home that holds the work dir (a
restore): the adapter's output, its ``result.json`` included, went with it, so what is left would
commit as the trial's failure (``infra``/``no-result``). It says something about the host, not the
trial: the control plane requeues it as a host-local release (no attempt used, that host avoided
for a while), at most ``leases.host_local_releases_max`` times in a row."""


def _hold_dir(run: _Run) -> None:
    """Hold the attempt directory open (released by :func:`_release_dir`): while the worker holds
    it, its device and inode numbers stay its own, so a directory made again at its path (by the
    worker itself, writing after it was removed) never looks like it."""
    _release_dir(run)
    run.dir_fd = os.open(run.dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))


def _release_dir(run: _Run) -> None:
    fd, run.dir_fd = run.dir_fd, None
    if fd is not None:
        with contextlib.suppress(OSError):
            os.close(fd)


def _dir_gone(run: _Run) -> bool:
    """Whether the attempt directory made for ``run`` is no longer the one at its path: it was
    removed (no link left), or the path is gone or names another directory (it was moved). It is the
    directory's identity that counts, not what it holds: a trial that removes files in it (its own
    cleanup) does not make it gone."""
    if run.dir_fd is None:
        return False
    try:
        held = os.fstat(run.dir_fd)
        now = os.stat(run.dir)
    except OSError:
        return True
    return held.st_nlink == 0 or (held.st_dev, held.st_ino) != (now.st_dev, now.st_ino)


def _work_dir_gone(run: _Run) -> _Release:
    return _Release(
        _infra(WORK_DIR_GONE, retryable=True),
        f"the attempt directory {run.dir} was moved or removed while the trial ran (was the work dir "
        "moved, as when a home that holds it is restored?); nothing of this attempt can be committed",
    )


def _local_write_failed(exc: OSError, doing: str, work_dir: Path, fallback: Classification) -> _Release:
    """The release for a worker step that failed writing in its work dir: ``work-dir-full`` (host-local)
    when the host is out of room, else ``fallback``; the detail names the errno and the step."""
    classification = _infra(WORK_DIR_FULL, retryable=True) if _work_dir_full(exc) else fallback
    return _Release(classification, f"{_describe_error(exc)} {doing} in the work dir {work_dir}")


def _class_label(classification: Classification | None) -> str:
    if classification is None:
        return "-"
    label = classification.kind.value
    if classification.reason:
        label += f"/{classification.reason}"
    if classification.retryable:
        label += " (retryable)"
    return label


OUTCOME_EXTRA_MEMBER = "adapter/outcome-extra.json"
_MIN_OUTCOME_BYTES = 16 * 1024


def _json_size(outcome: Outcome) -> int:
    return len(outcome.model_dump_json().encode("utf-8"))


def standard_fields(outcome: Outcome) -> Outcome:
    """The outcome without the adapter's extra fields (what ``classify`` receives back)."""
    return Outcome.model_validate({name: getattr(outcome, name) for name in Outcome.model_fields})


OUTCOME_ERROR_CUT = 1000
"""Characters of ``Outcome.error`` an outcome still over the cap keeps (the full text is spilled)."""


_REPORTED_STR_MAX = 64  # a reported.* value kept on a spilled outcome is a scalar or a short string


def _small_scalar(value: object) -> bool:
    return (
        value is None
        or isinstance(value, bool | int | float)
        or (isinstance(value, str) and len(value) <= _REPORTED_STR_MAX)
    )


def _defers_teardown(trial: Trial) -> bool:
    """Whether the trial's harness keeps its environment for the worker to remove in the background
    (``harness.options.defer_teardown``)."""
    return trial.spec.harness.options.get("defer_teardown") is True


class _Janitor:
    """Removes finished trials' containers (and the images built for them) in one background
    thread, so a slot whose harness deferred its teardown takes its next trial at once. A worker
    that dies first leaves them to the reaper's sweep when a worker starts on that work dir again."""

    def __init__(self, reaper: ContainerReaper) -> None:
        self._reaper = reaper
        self._queue: queue.Queue[tuple[str, list[str]]] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def submit(self, trial_id: str, projects: Sequence[str] = ()) -> None:
        self._queue.put((trial_id, list(projects)))
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._loop, name="janitor", daemon=True)
                self._thread.start()

    def _loop(self) -> None:
        while True:
            try:
                trial_id, projects = self._queue.get(timeout=5.0)
            except queue.Empty:
                return
            try:
                self._reaper.remove_labelled(trial_id)
                if projects:  # the harness ran compose down itself: its images are found by project
                    self._reaper.remove_project_images(projects, trial_id)
            except Exception:
                log.exception("deferred teardown of trial %s failed", trial_id)
            finally:
                self._queue.task_done()

    def drain(self, timeout_s: float = 300.0) -> bool:
        """Wait until every submitted teardown ran (at most ``timeout_s``); whether they all did."""
        deadline = time.monotonic() + timeout_s
        while self._queue.unfinished_tasks:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)
        return True


def _with_peak(outcome: Outcome, peak: int | None) -> Outcome:
    """``outcome`` with the worker's measured peak memory as ``metrics[PEAK_METRIC]``; an adapter's or
    program's own metric of that name moves to ``adapter.<name>`` (the scheduler may pack by this
    number, so only the worker's measurement carries it)."""
    metrics = dict(outcome.metrics)
    if PEAK_METRIC in metrics:
        metrics[f"adapter.{PEAK_METRIC}"] = metrics.pop(PEAK_METRIC)
    if peak is not None:
        metrics[PEAK_METRIC] = peak
    if metrics == outcome.metrics:
        return outcome
    return outcome.model_copy(update={"metrics": metrics})


def stopped_run_outcome(outcome: Outcome) -> Outcome | None:
    """The outcome of a run the adapter answered with ``timed_out: true`` when its ``collect`` said
    otherwise (``None`` when it already says ``timeout``): status ``timeout``, with the collected
    ``status``, ``passed`` and ``reward`` kept only as ``metrics["reported.*"]``, the rule the
    built-in ``command`` and ``harbor`` adapters apply to a run they stopped (metrics of those names
    the adapter set itself move to ``adapter.reported.*``). So a third-party
    adapter that passes its harness's result through ``collect`` after a timeout never commits a
    counted pass: the outcome-derived verdict is PENDING (``docs/INTERFACES.md`` section 7)."""
    if outcome.status is OutcomeStatus.TIMEOUT:
        return None
    reported = {"status": outcome.status.value, "passed": outcome.passed, "reward": outcome.reward}
    # What collect said is authoritative: the worker writes reported.status/passed/reward over the
    # adapter's own metrics of those names, which move to adapter.reported.* (round 5, C20).
    metrics = reported_metrics(outcome.metrics, reported)
    error = outcome.error or (
        f"the adapter answered run with timed_out: true but collect said {outcome.status.value}; "
        "its status, passed and reward are kept as metrics reported.*"
    )
    return outcome.model_copy(
        update={
            "status": OutcomeStatus.TIMEOUT,
            "passed": None,
            "reward": None,
            "metrics": metrics,
            "error": error[:4096],
        }
    )


def bound_outcome(outcome: Outcome, limit: int) -> tuple[Outcome, dict[str, Any] | None]:
    """``outcome`` if it serializes to at most ``limit`` bytes; else a copy without its extra
    fields (then without metrics but :data:`REPORTED_METRICS`, kept when they are scalars or short
    strings, then with its error cut to :data:`OUTCOME_ERROR_CUT` characters, marked
    ``error_truncated``) marked ``extra_truncated``, plus what was moved out (``{"extra": ...,
    "metrics": ..., "error": <the full error>}``) for a bundle member."""
    size = _json_size(outcome)
    if size <= limit:
        return outcome, None
    limit = max(limit, _MIN_OUTCOME_BYTES)
    spilled: dict[str, Any] = {}
    if outcome.model_extra:
        spilled["extra"] = outcome.model_dump(mode="json", include=set(outcome.model_extra))
    markers = {"extra_truncated": True, "extra_member": OUTCOME_EXTRA_MEMBER, "extra_bytes": size}
    bounded = Outcome.model_validate({**standard_fields(outcome).model_dump(mode="json"), **markers})
    if _json_size(bounded) > limit:
        kept = {
            k: outcome.metrics[k]
            for k in REPORTED_METRICS
            if k in outcome.metrics and _small_scalar(outcome.metrics[k])
        }
        spilled["metrics"] = {k: v for k, v in outcome.metrics.items() if k not in kept}
        bounded.metrics = kept
        bounded.__pydantic_extra__["metrics_truncated"] = True  # type: ignore[index]
    if _json_size(bounded) > limit and bounded.error and len(bounded.error) > OUTCOME_ERROR_CUT:
        spilled["error"] = bounded.error
        bounded.error = bounded.error[:OUTCOME_ERROR_CUT]
        bounded.__pydantic_extra__["error_truncated"] = True  # type: ignore[index]
    return bounded, spilled


def credential_namespace(work_dir: Path) -> str:
    """The credential-home directory name of the worker on ``work_dir`` (one per work dir and user)."""
    uid = os.getuid() if hasattr(os, "getuid") else 0
    return f"nacra-cred-{uid}-{digest_json(str(Path(work_dir).absolute()))[7:23]}"


def _store_error(exc: BaseException) -> bool:
    """Whether a failed upload or commit was the blob store's fault (an error the control plane
    raised for a store operation, or a presigned upload the backend refused)."""
    if not isinstance(exc, NacraError) or exc.details.get("transport"):
        return False
    return "store" in exc.details or exc.message.startswith("presigned upload failed")


RELEASE_DETAIL_MAX = 500
"""Characters of a release's detail the worker sends (``release_trial`` stores it on the attempt)."""


class _ExactReader(io.RawIOBase):
    """A read-only stream of exactly the first ``size`` bytes of the file at ``path`` (opened
    without following a symlink), for the upload of a spool member the output bound checked (round
    11 review, C03: the CAS upload streamed spool members to EOF, so bytes a writer appended after
    the checks were read and sent). The read that would return its last bytes first checks for
    more: a file that holds more raises :class:`OutputChanged` and those bytes are never returned,
    so nothing past ``size`` is sent and the request ends before its body is complete. A file that
    holds fewer raises :class:`OutputChanged` too. ``content_length`` is ``size``, for the upload's
    ``Content-Length``; ``member`` is the member path named in the error (untrusted)."""

    def __init__(self, path: Path, size: int, member: str) -> None:
        super().__init__()
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        self._file = os.fdopen(os.open(path, flags), "rb", buffering=0)
        self._left = size
        self.content_length = size
        self.member = member

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: memoryview | bytearray) -> int:  # type: ignore[override]
        want = min(len(buffer), self._left)
        if want <= 0:
            return 0
        data = self._file.read(want)
        if not data:
            raise OutputChanged(self.member, f"fewer than its {self.content_length} bytes")
        if len(data) == self._left and self._file.read(1):
            raise OutputChanged(self.member, f"more than its {self.content_length} bytes")
        n = len(data)
        buffer[:n] = data
        self._left -= n
        return n

    def close(self) -> None:
        try:
            self._file.close()
        finally:
            super().close()


def _member_name(path: Path, spool: Path) -> str:
    """``path`` relative to ``spool`` (a member path), or its name when it is not under it."""
    try:
        return Path(path).absolute().relative_to(Path(spool).absolute()).as_posix()
    except ValueError:
        return Path(path).name


def _with_note(detail: str, note: str) -> str:
    """``detail`` with ``note`` appended, cut so the note survives :data:`RELEASE_DETAIL_MAX`."""
    note = note[: RELEASE_DETAIL_MAX // 2]
    room = RELEASE_DETAIL_MAX - len(note) - 2
    head = detail if len(detail) <= room else detail[: max(0, room - 3)] + "..."
    return f"{head}; {note}" if head else note


_CAS_REPAIR_REASONS = {
    "cas_mismatch": "was corrupt",
    "cas_missing": "is missing",
    "cas_changed": "changed while it was verified",
}


def _refused(exc: BaseException) -> bool:
    """Whether the control plane answered ``exc`` as a refusal of the request itself (a 4xx error
    other than a lost lease or a request timeout), not a transport or server failure."""
    return (
        isinstance(exc, NacraError)
        and exc.http_status < 500
        and not exc.details.get("transport")
        and not isinstance(exc, (LeaseLost, RequestTimeout))
    )


def _commit_refused(exc: NacraError) -> _Release:
    """The control plane refused the commit for a reason a new attempt would meet again (an outcome
    over its ``limits.outcome_max_bytes``, a bundle it cannot verify, a verdict the outcome may not
    set): release the attempt as ``infra/commit-refused``, not retryable, instead of running the
    agent again on every attempt."""
    return _Release(_infra("commit-refused", retryable=False), f"commit refused: {exc.code}: {exc.message}")


def _failure_class(exc: BaseException) -> Classification:
    if _store_error(exc):
        return _infra("store-unavailable", retryable=True)
    if _work_dir_full(exc):
        return _infra(WORK_DIR_FULL, retryable=True)
    return _infra("worker-error", retryable=True)


def _adapter_failure(exc: AdapterError, *, started: bool = False) -> Classification:
    """The classification of an adapter's error. ``started``: the error came from ``run``,
    ``collect`` or ``classify``, after the trial's agent may have run, so the adapter's
    ``host_local`` flag is ignored (only a ``describe`` or ``prepare`` refusal is an uncounted,
    host-local release; round 9, C25)."""
    data = exc.data or {}
    detail = data.get("reason")
    reason = detail if isinstance(detail, str) and 0 < len(detail) <= ADAPTER_REASON_MAX else None
    if reason == INVALID_OUTCOME:  # the adapter's own result is unusable: retrying gives the same
        return _infra(INVALID_OUTCOME, retryable=False)
    if (
        not started
        and data.get("host_local") is True
        and exc.code in (RpcErrorCode.PREPARE_FAILED, RpcErrorCode.UNSUPPORTED)
    ):
        # The adapter says this host cannot run it (a pinned version not installed here, a shared
        # stack that is down): requeued without using an attempt, away from this host, at most
        # leases.host_local_releases_max times in a row (the control plane bounds it).
        default = "prepare-failed" if exc.code == RpcErrorCode.PREPARE_FAILED else "unsupported"
        return _infra(HOST_LOCAL_PREFIX + (reason or default), retryable=True)
    if exc.code == RpcErrorCode.PREPARE_FAILED:
        return _infra(reason or "prepare-failed", retryable=True)
    if exc.code == RpcErrorCode.UNSUPPORTED:
        return _infra(reason or "unsupported", retryable=False)
    if exc.code == RpcErrorCode.INVALID_PARAMS:
        return _infra("adapter-invalid-params", retryable=False)
    if exc.code == RpcErrorCode.CANCELLED:
        return _infra("cancelled", retryable=False)
    if exc.code == RpcErrorCode.INVALID_RESULT:
        return _infra("adapter-protocol", retryable=False)  # the same adapter would answer the same
    return _infra("adapter-error", retryable=True)


# ===================================================================================== worker


class Worker:
    """Leases trials from the control plane and runs them, one per slot."""

    def __init__(
        self,
        api: WorkerAPI,
        *,
        options: WorkerOptions,
        probe: HostProbe,
        broker: SecretEnvBroker,
        adapters: WorkerAdapterFactory,
        scrubber: Scrubber,
        bundler: BundleBuilder,
        reaper: ContainerReaper | None = None,
        clock: Clock | None = None,
        extra_canaries: Sequence[Canary] = (),
    ) -> None:
        if options.slots < 1:
            raise ValueError("a worker needs at least one slot")
        self.api = api
        self.options = options
        self.work_dir = Path(options.work_dir).absolute()
        self.probe = probe
        self.broker = broker
        self.adapters = adapters
        self.scrubber = scrubber
        self.bundler = bundler
        self.reaper = reaper if reaper is not None else ContainerReaper()
        self.janitor = _Janitor(self.reaper)  # deferred teardown (harness.options.defer_teardown)
        self.clock = clock or SystemClock()
        self.extra_canaries = list(extra_canaries)
        self.ports = (
            LoopbackPorts(options.loopback_ports, lock_dir=default_lock_dir(options.loopback_lock_dir))
            if options.loopback_ports
            else None
        )
        self.features: frozenset[str] = frozenset()  # GET /v1/features, read when registering
        self._load = LoadReader()  # live load sent with each lease poll (feature host-load)
        # per harness kind: describe()'s harness_versions and capabilities (published in the facts)
        self._described: dict[str, tuple[list[str], list[str]]] = {}
        self._described_lock = threading.Lock()
        self.host: Host | None = None
        self.facts: HostFacts | None = None
        self._last_probe = 0.0
        self._probe_lock = threading.Lock()
        self._stop = threading.Event()
        self._drain = threading.Event()
        # Waits (_sleep, _pause) end early on what they wait for: a drain or stop, a lost lease, or
        # a heartbeat that reached the control plane again (_reachable counts those).
        self._wake = threading.Condition()
        self._reachable = 0
        self._active: dict[str, _Run] = {}
        self._active_lock = threading.Lock()
        self._processed = 0
        self._leasing = 0
        self._lock_fh: IO[str] | None = None
        self._refused = 0  # consecutive 401s of the lease long-poll
        self._run_id = os.urandom(8).hex()  # this run's lease polls get op_ids of their own
        self.fatal: str | None = None  # why the worker stopped by itself (token refused, version skew)
        if getattr(broker, "namespace", "") is None:
            # Credential homes of this worker live in a directory of their own, so a restarted
            # worker wipes exactly its own leftovers.
            broker.namespace = credential_namespace(self.work_dir)  # type: ignore[attr-defined]

    # ----------------------------------------------------------------------------- factory
    @classmethod
    def from_config(
        cls,
        cfg: NacraConfig,
        api: WorkerAPI,
        *,
        scrubber: Scrubber,
        bundler: BundleBuilder,
        harbor_executable: str | None = None,
        environ: Mapping[str, str] | None = None,
        extra_canaries: Sequence[Canary] = (),
        container_runtimes: Sequence[str] | None = None,
    ) -> Worker:
        """A worker wired from ``config.yaml`` (the CLI passes the store's scrubber and builder).

        ``container_runtimes`` limits which runtimes are probed and used for label cleanup
        (default: ``docker`` and ``podman`` when found on ``PATH``)."""
        w = cfg.worker
        runtimes = tuple(container_runtimes) if container_runtimes is not None else ("docker", "podman")
        options = WorkerOptions(
            work_dir=w.work_dir,
            name=w.name,
            slots=w.slots,
            labels=dict(w.labels),
            poll_timeout_s=w.poll_timeout_s,
            lease_poll_slice_s=w.lease_poll_slice_s,
            probe_interval_s=w.probe_interval_s,
            keep_spool=w.keep_spool,
            result_retry_s=w.result_retry_s,
            outcome_max_bytes=cfg.limits.outcome_max_bytes,
            output_max_bytes=w.output_max_bytes,
            cas_threshold=cfg.store.cas_threshold,
            frame_size=cfg.store.frame_size,
            accept_from=list(w.accept_from),
            loopback_ports=w.loopback_port_range(),
            loopback_lock_dir=w.loopback_lock_dir,
        )
        return cls(
            api,
            options=options,
            probe=LocalHostProbe(w.name, runtimes=runtimes),
            broker=LocalCredentialBroker(environ=environ),  # its namespace comes from the work dir
            adapters=DefaultAdapterFactory(
                cfg.adapters_dir,
                harbor_executable=harbor_executable,
                programs={kind: list(argv) for kind, argv in w.adapters.items()},
                environ=environ,
                command_allow=list(w.command_allow),
                command_sandbox=list(w.command_sandbox),
                message_max_bytes=cfg.limits.adapter_message_max_bytes,
                capture_max_bytes=w.capture_max_bytes,
            ),
            scrubber=scrubber,
            bundler=bundler,
            reaper=ContainerReaper(None if container_runtimes is None else list(container_runtimes)),
            extra_canaries=extra_canaries,
        )

    # --------------------------------------------------------------------------- lifecycle
    def _acquire_dir_lock(self) -> None:
        if self._lock_fh is not None:
            return
        self.work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        fh = open(self.work_dir / ".worker.lock", "a+")  # noqa: SIM115 (held for the worker's lifetime)
        try:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError:  # pragma: no cover - non-POSIX
            pass
        except OSError as exc:
            fh.close()
            raise Conflict(
                f"another worker is using {self.work_dir}; give each worker on this host its own "
                "work dir (nacra worker --work-dir <dir>, or worker.work_dir in config.yaml)",
                reason=WORK_DIR_BUSY,
            ) from exc
        self._lock_fh = fh

    def _canaries(self) -> list[Canary]:
        """The scrubber's canaries for the calling slot's trial: its own credentials and, from a
        broker that tracks them (``canaries_all``), those of the other trials this worker ran
        meanwhile, which the trial could read as the same OS user (``/proc/<pid>/environ``)."""
        every = getattr(self.broker, "canaries_all", None)
        return list(every()) if callable(every) else list(self.broker.canaries())

    def _sweep_orphans(self) -> None:
        """Clean up after a previous worker process on this work dir (we hold the lock, so nobody
        else owns its trials; their leases have lapsed or will): kill the processes its attempts
        recorded that still run, remove their labelled containers, then the trial dirs."""
        trials = self.work_dir / "trials"
        records = sorted(trials.glob(f"*/a*/{CRED_HOME_RECORD}")) if trials.is_dir() else []
        sweep = getattr(self.broker, "sweep_stale", None)
        if callable(sweep):
            with contextlib.suppress(Exception):
                sweep(records)
        if not trials.is_dir():
            return
        for child in sorted(trials.iterdir()):
            for record in sorted(child.glob("a*/procs.json")):
                with contextlib.suppress(Exception):
                    killed = kill_recorded(record)
                    if killed:
                        log.warning("trial %s: killed %d process(es) left running", child.name, len(killed))
            with contextlib.suppress(Exception):
                self.reaper.remove_labelled(child.name)
            log.info("removing leftover trial dir %s", child.name)
            remove_tree(child)

    def start(self) -> Host:
        """Lock the work dir, clean leftovers, probe the host and register it."""
        self.prepare()
        return self.register()

    def wait_stop(self, seconds: float) -> bool:
        """Wait up to ``seconds``; True when the worker was told to stop (or drain) meanwhile."""
        self._sleep(seconds)
        return self._drain.is_set()

    def prepare(self) -> None:
        """What :meth:`start` does before registering: lock the work dir and clean leftovers (a
        caller that retries the registration calls this once, then :meth:`register`)."""
        self._acquire_dir_lock()
        self._sweep_orphans()
        for sub in ("trials", "quarantine"):
            (self.work_dir / sub).mkdir(mode=0o700, exist_ok=True)
        self._load_described()
        if self.ports is not None:
            # every worker sharing (or overlapping) this range must claim ports in the same dir
            log.info(
                "loopback ports %s claimed in %s",
                self.ports.span,
                self.ports.lock_dir if self.ports.lock_dir is not None else "no lock dir (bind check only)",
            )

    def _advertise(self, facts: HostFacts) -> HostFacts:
        """Add what this worker can run to its facts: the harness kinds it has adapters for and its
        ``worker.command_allow`` (``None`` for the library default, any program, is sent as ``*``),
        its build's API revision when the control plane reads it, and, when the control plane reads
        them, what each kind's adapter said in ``describe``
        (``harness_versions``, ``adapter_capabilities``)."""
        kinds = sorted(self.adapters.kinds())
        allow = getattr(self.adapters, "command_allow", None)
        update: dict[str, Any] = {
            "adapters": kinds,
            "command_allow": ["*"] if allow is None else sorted(allow),
        }
        if FACTS_API_REVISION in self.features:  # an older control plane refuses the field
            update["api_revision"] = api_revision()
        described = dict(self._described)
        if described and FACTS_DESCRIPTIONS in self.features:
            update["harness_versions"] = {k: v for k, (v, _) in sorted(described.items())}
            update["adapter_capabilities"] = {k: c for k, (_, c) in sorted(described.items())}
        return facts.model_copy(update=update)

    def _read_features(self) -> frozenset[str]:
        """What the control plane supports beyond the wire form older workers know (``GET
        /v1/features``); none when it has no such route (older) or answers what this worker cannot
        read. A control plane that cannot be reached or answers ``unavailable`` raises:
        registering without its features would leave ``api_revision`` and the adapter descriptions
        out of the facts, so a same-build worker would be shown as an older build until it
        registered again; the registration is retried instead (round 9 review)."""
        features = getattr(self.api, "features", None)
        if features is None:
            return frozenset()
        try:
            return frozenset(features().features)
        except Unavailable:
            raise
        except Exception as exc:
            log.info("the control plane lists no features (%s)", _describe_error(exc))
            return frozenset()

    def _learn(self, kind: str, desc: AdapterDescription) -> list[str]:
        """Publish a harness kind's ``describe`` (versions, capabilities) in the host facts when it
        changed, so placement and placement policies see them (``core.harness.version``). Entries
        the host facts refuse are dropped first (:func:`_fact_entries`; round 10, C05). Returns the
        harness versions as published: what a pinned ``harness.version`` is checked against
        (round 11, C12)."""

        seen = (
            _fact_entries(kind, "harness_versions", desc.harness_versions),
            _fact_entries(kind, "capabilities", desc.capabilities),
        )
        with self._described_lock:
            if self._described.get(kind) == seen or (
                kind not in self._described and len(self._described) >= FACT_LIST_MAX
            ):
                return seen[0]
            self._described[kind] = seen
            self._save_described()
            if FACTS_DESCRIPTIONS not in self.features or self.host is None or self.facts is None:
                return seen[0]
            facts = self._advertise(self.facts)
            try:
                self.host = self.api.report_facts(self.host.id, facts)
                self.facts = facts
            except Exception as exc:  # the next registration or re-probe sends them
                log.warning("reporting the %s adapter's versions failed (%s)", kind, _describe_error(exc))
        return seen[0]

    def _adapter_identity(self, kind: str) -> str | None:
        """What the adapter factory says decides ``kind``'s ``describe`` answer
        (:meth:`DefaultAdapterFactory.identity`); ``None`` when it cannot say, and then no
        persisted answer of that kind is trusted."""
        identity = getattr(self.adapters, "identity", None)
        if identity is None:
            return None
        try:
            found = identity(kind)
        except Exception as exc:  # best effort: the next describe answers again
            log.info("could not fingerprint the %s adapter (%s)", kind, _describe_error(exc))
            return None
        return found if isinstance(found, str) else None

    def _save_described(self) -> None:
        """Write :data:`DESCRIBED_FILE` (best effort; the caller holds ``_described_lock``), each
        kind's answer with its adapter's identity (:meth:`_adapter_identity`) at the time."""
        path = self.work_dir / DESCRIBED_FILE
        data = {
            k: {"harness_versions": v, "capabilities": c, "adapter": self._adapter_identity(k)}
            for k, (v, c) in sorted(self._described.items())
        }
        try:
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, sort_keys=True))
            os.replace(tmp, path)
        except OSError as exc:
            log.info("could not record the adapters' describe answers in %s (%s)", path, exc)

    def _load_described(self) -> None:
        """Read :data:`DESCRIBED_FILE` left by an earlier run on this work dir; a file that does not
        hold the expected shape is ignored (the next ``describe`` of each kind writes it again), and
        so is a kind's entry whose adapter changed since (its identity, :meth:`_adapter_identity`,
        differs or cannot be had): an upgraded adapter may run other versions, and placement must
        not keep the host off them until a trial of that kind runs here (round 9 review). Entries
        the host facts refuse (an earlier build saved them) are dropped (:func:`_fact_entries`;
        round 10, C05)."""

        def strings(kind: str, name: str, values: Any) -> list[str] | None:
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                return None
            return _fact_entries(kind, name, values)

        path = self.work_dir / DESCRIBED_FILE
        try:
            data = json.loads(path.read_text())
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            log.info("ignoring %s (%s)", path, exc)
            return
        if not isinstance(data, dict):
            return
        kinds = set(self.adapters.kinds())
        with self._described_lock:
            for kind, entry in sorted(data.items())[:FACT_LIST_MAX]:
                if kind not in kinds or not isinstance(entry, dict):
                    continue
                current = self._adapter_identity(kind)
                if current is None or entry.get("adapter") != current:
                    log.info("the %s adapter changed since it was last described; describing it again", kind)
                    continue
                versions = strings(kind, "harness_versions", entry.get("harness_versions"))
                caps = strings(kind, "capabilities", entry.get("capabilities"))
                if versions is not None and caps is not None:
                    self._described.setdefault(kind, (versions, caps))

    def register(self) -> Host:
        """Register this host (``register_host``) with the facts the probe measures and the adapters'
        ``describe`` answers. When the control plane refuses one kind's describe entries
        (``facts.harness_versions.<kind>`` or ``facts.adapter_capabilities.<kind>``: a control plane
        with a stricter fact check than this worker's :func:`_fact_entries`), that kind's answer is
        forgotten (and removed from :data:`DESCRIBED_FILE`; its next ``describe`` answers again) and
        the registration is retried without it, at most once per kind, instead of the worker
        exiting (round 10, C05)."""
        self.features = self._read_features()
        probed = self.probe.probe(
            self.work_dir, samples=self.options.probe_samples, labels=self.options.labels
        )
        self._last_probe = time.monotonic()
        # accept_from is part of the request: a reconfigured worker sends a new op_id
        accepts = sorted(set(self.options.accept_from))
        dropped: set[str] = set()
        while True:
            facts = self._advertise(probed)
            self.facts = facts
            try:
                mutation = self._register_facts(facts, accepts)
                break
            except InvalidRequest as exc:
                kind = _refused_describe_kind(exc.details.get("field"))
                with self._described_lock:
                    if kind is None or kind in dropped or kind not in self._described:
                        raise
                    dropped.add(kind)
                    del self._described[kind]
                    self._save_described()
                log.warning(
                    "the control plane refused the %s adapter's describe answer (%s); registering "
                    "without it (its next describe answers again)",
                    kind,
                    _describe_error(exc),
                )
        self.host = mutation.result
        if self.host.registered_by is not None and hasattr(self.broker, "worker_user"):
            # Credentials are resolved on this host: only the worker user's own accounts may be used.
            self.broker.worker_user = self.host.registered_by.user
        log.info("registered host %s as %s (%d slots)", facts.host, self.host.id, self.options.slots)
        return self.host

    def _register_facts(self, facts: HostFacts, accepts: list[str]) -> Any:
        """``register_host`` with ``facts``, following forgotten hosts (``OpIdReused`` stale)."""
        parts = (facts.host, facts.digest(), *([accepts] if accepts else []))
        op_id = make_op_id("host.register", *parts)
        for hop in range(REGISTER_STALE_HOPS + 1):
            try:
                return self.api.register_host(
                    facts,
                    op_id=op_id,
                    slots=self.options.slots,
                    labels=self.options.labels,
                    accepts=accepts,
                )
            except OpIdReused as exc:
                # the host this op_id registered was forgotten since (host_forget): register it again
                # under the key after that host, the same on every restart
                after = exc.details.get("stale_result_id")
                if not exc.details.get("stale") or not isinstance(after, str) or hop == REGISTER_STALE_HOPS:
                    raise
                op_id = make_op_id("host.register", *parts, "after", after)
        raise AssertionError("unreachable")  # pragma: no cover

    def report_offline(self) -> bool:
        """Tell the control plane this worker stopped cleanly (``worker_offline``), so its host is
        offline at once and ``host_forget`` works without waiting ``leases.host_offline_s``. Only
        with no trial running here and when the control plane lists the feature ``worker-offline``;
        a refusal (a trial still leased to the host) or a failure is logged, and the host then goes
        offline by the timeout as before. Returns whether the host was reported offline."""
        if self.host is None or WORKER_OFFLINE not in self.features:
            return False
        with self._active_lock:
            if self._active:
                return False
        try:
            self.api.worker_offline(
                self.host.id, op_id=make_op_id("host.offline", self.host.id, self._run_id)
            )
        except Exception as exc:
            log.info("the host stays active until leases.host_offline_s passes (%s)", _describe_error(exc))
            return False
        log.info("reported host %s offline", self.host.name)
        return True

    def close(self) -> None:
        if self._lock_fh is not None:
            self._lock_fh.close()
            self._lock_fh = None

    def stop(self, *, drain: bool = False) -> None:
        """Stop leasing. ``drain=True`` lets running trials finish; otherwise they are cancelled
        and released as ``infra``/``worker-shutdown`` (retryable)."""
        self._drain.set()
        if not drain:
            self._stop.set()
        self._notify()
        if drain:
            return
        with self._active_lock:
            runs = list(self._active.values())
        for run in runs:
            run.cancelled_for_shutdown = True
            with run.lock:
                adapter = run.adapter
            if adapter is not None:
                with contextlib.suppress(Exception):
                    adapter.cancel()

    def install_signal_handlers(self) -> Callable[[], None]:
        """First SIGINT/SIGTERM drains, the second cancels running trials (main thread only).
        Returns a function that restores the previous handlers."""

        def handler(signum: int, _frame: Any) -> None:
            if self._drain.is_set():
                log.warning("second signal: cancelling running trials")
                self.stop(drain=False)
            else:
                log.warning("signal %d: draining (send again to cancel running trials)", signum)
                self.stop(drain=True)

        previous = {sig: signal.signal(sig, handler) for sig in (signal.SIGINT, signal.SIGTERM)}

        def restore() -> None:
            for sig, old in previous.items():
                signal.signal(sig, old)

        return restore

    # -------------------------------------------------------------------------------- loop
    def _sleep(self, seconds: float) -> None:
        """The slot loop's wait (after a failed lease request, while the host is paused): up to
        ``seconds``, less when the worker drains or stops."""
        with self._wake:
            self._wake.wait_for(self._drain.is_set, timeout=seconds)

    def _free_slots(self) -> int:
        with self._active_lock:
            return max(1, self.options.slots - len(self._active))

    def _maybe_reprobe(self) -> None:
        if self.host is None or time.monotonic() - self._last_probe < self.options.probe_interval_s:
            return
        if not self._probe_lock.acquire(blocking=False):
            return
        try:
            with self._active_lock:
                busy = bool(self._active)
            overdue = time.monotonic() - self._last_probe >= 2 * self.options.probe_interval_s
            if busy and not overdue:
                return  # measure an idle host when possible
            facts = self._advertise(
                self.probe.probe(
                    self.work_dir, samples=self.options.probe_samples, labels=self.options.labels
                )
            )
            self.host = self.api.report_facts(self.host.id, facts)
            self.facts = facts
            self._last_probe = time.monotonic()
        except Exception:
            log.exception("re-probing host facts failed")
            self._last_probe = time.monotonic()
        finally:
            self._probe_lock.release()

    def lease_once(
        self, timeout_s: float | None = None, *, polls: _LeasePolls | None = None
    ) -> TrialAssignment | None:
        """One long-poll for work (``None`` when nothing was assigned). ``polls``: the slot's poll
        op_ids (:class:`_LeasePolls`). A poll that got no answer (a transport error) or a 5xx (a
        proxy's gateway timeout, a database that refused writes) may have been granted a trial, so
        it is sent again under the same op_id; any other answer, a 4xx refusal included, moves on."""
        if self.host is None:
            raise InvalidRequest("call start() before leasing")
        timeout = min(55.0, self.options.poll_timeout_s if timeout_s is None else timeout_s)
        op_id = polls.op_id(self.host.id) if polls is not None else None
        try:
            load = self._load.read() if HOST_LOAD in self.features else None  # an older nacrad refuses it
            # passed only when there is one: a poll without it is the call it always was
            extra = {"load": load} if load is not None else {}
            assignment = self.api.lease_trial(
                self.host.id, free_slots=self._free_slots(), timeout_s=timeout, op_id=op_id, **extra
            )
        except NacraError as exc:
            if isinstance(exc, Unavailable) and exc.details.get("reason") == "version_skew":
                if polls is not None:
                    polls.answered()  # it was answered: resending the op_id would replay the same grant
                self._version_skew(exc)
            elif polls is not None and exc.http_status < 500 and not exc.details.get("transport"):
                polls.answered()  # refused (paused, unknown host, op_id_reused): nothing granted
            raise
        if polls is not None:
            polls.answered()
        return assignment

    def run_once(self, timeout_s: float | None = None) -> TrialReport | None:
        """Lease one trial and process it in this thread."""
        assignment = self.lease_once(timeout_s)
        return self.process(assignment) if assignment is not None else None

    def _lease_for_slot(self, polls: _LeasePolls | None = None) -> TrialAssignment | None:
        """One lease long-poll of up to ``poll_timeout_s`` with the loop's error handling (``None``
        on no work or an error). It is sent as polls of at most ``lease_poll_slice_s`` (the control
        plane holds each for its ``timeout_s``), and a drain is seen between them, so an idle
        worker stops within one slice instead of one whole long-poll."""
        try:
            deadline = time.monotonic() + min(55.0, self.options.poll_timeout_s)
            while True:
                started = time.monotonic()
                timeout = min(self.options.lease_poll_slice_s, deadline - started)
                assignment = self.lease_once(timeout, polls=polls)
                if assignment is not None or self._drain.is_set():
                    return assignment
                now = time.monotonic()
                if now >= deadline or now - started < timeout / 2:
                    # the long-poll is over, or the control plane answered before the slice ended
                    # (it is shutting down): the slot loop decides what comes next
                    return None
        except Paused:
            self._sleep(self.options.poll_timeout_s)
        except NotFound as exc:
            if exc.details.get("kind") == "host":
                log.warning("the control plane does not know this host; registering again")
                with contextlib.suppress(Exception):
                    self.register()
            raise
        return None

    def _slot_loop(
        self, max_trials: int | None, stop_when_idle: bool, reports: list[TrialReport], slot: int = 0
    ) -> None:
        backoff = 1.0
        polls = _LeasePolls(self._run_id, slot)  # a failed poll is retried under its op_id
        while not self._drain.is_set():
            with self._active_lock:
                if max_trials is not None and self._processed + self._leasing >= max_trials:
                    return
                self._leasing += 1  # reserve: other slots may not overshoot max_trials meanwhile
            assignment: TrialAssignment | None = None
            failed = False
            try:
                self._maybe_reprobe()
                assignment = self._lease_for_slot(polls)
                backoff = 1.0
                self._refused = 0
            except Unauthorized as exc:
                failed = True
                self._token_refused(exc)
            except Exception as exc:
                log.warning("lease request failed (%s); retrying in %.0fs", _describe_error(exc), backoff)
                failed = True
            finally:
                with self._active_lock:
                    self._leasing -= 1
                    if assignment is not None:
                        self._processed += 1
            if failed:
                self._sleep(backoff)
                backoff = min(backoff * 2, self.options.max_backoff_s)
                continue
            if assignment is None:
                if stop_when_idle:
                    return
                continue
            if self._drain.is_set():
                # The long-poll was already in flight when the drain started: hand the trial back.
                reports.append(self.release_unstarted(assignment, "worker draining"))
                continue
            reports.append(self.process(assignment, slot=slot))

    def _version_skew(self, exc: Unavailable) -> None:
        """A lease poll's answer this worker cannot read (a newer ``nacrad`` added a field to the
        assignment). Hand back the lease it granted, when the answer named it, as
        ``infra``/``version-skew`` (a host-local release: no attempt used, the trial avoids this
        host), instead of letting it lapse, and stop leasing (running trials finish): every later
        assignment would be refused the same way until this worker is upgraded."""
        granted = exc.details.get("granted")
        if isinstance(granted, dict):
            classification = _infra(VERSION_SKEW, retryable=True)
            op_id = make_op_id(
                "trial.release",
                granted["trial"],
                granted["attempt"],
                granted["epoch"],
                classification.kind.value,
                classification.reason,
            )
            try:
                self.api.release_trial(
                    granted["trial"],
                    granted["lease_id"],
                    granted["epoch"],
                    classification,
                    op_id=op_id,
                    detail=exc.message[:500],
                )
            except Exception as err:
                log.error(
                    "trial %s: release after a version skew failed (%s); its lease will lapse",
                    granted["trial"],
                    _describe_error(err),
                )
            else:
                log.warning("trial %s released as infra/%s", granted["trial"], VERSION_SKEW)
        if self.fatal is None:
            self.fatal = f"this worker cannot read the control plane's assignments ({exc.message})"
            log.error("%s; stopping. %s", self.fatal, exc.details.get("fix") or "")
            self.stop(drain=True)

    def _token_refused(self, exc: Unauthorized) -> None:
        """A 401 from the lease long-poll. A revoked or expired token (or a few 401s in a row) is
        permanent: stop the worker, cancelling its trials (the control plane requeues them), instead
        of polling forever."""
        with self._active_lock:
            self._refused += 1
            refused = self._refused
        permanent = any(word in exc.message for word in ("revoked", "expired", "disabled"))
        log.warning("lease request refused: %s", exc.message)
        if (permanent or refused >= UNAUTHORIZED_LIMIT) and self.fatal is None:
            self.fatal = f"the control plane refused this worker's token ({exc.message})"
            log.error(
                "%s; stopping. Give the worker a valid worker token (nacra token create --role worker).",
                self.fatal,
            )
            self.stop(drain=False)

    def run(self, *, max_trials: int | None = None, stop_when_idle: bool = False) -> list[TrialReport]:
        """Run ``slots`` lease loops until :meth:`stop`, ``max_trials`` trials, or (with
        ``stop_when_idle``) a long-poll (``poll_timeout_s``, all its slices) that returns no work."""
        if self.host is None:
            self.start()
        reports: list[TrialReport] = []
        threads = [
            threading.Thread(
                target=self._slot_loop,
                args=(max_trials, stop_when_idle, reports, i),
                name=f"slot-{i}",
                daemon=True,
            )
            for i in range(self.options.slots)
        ]
        for t in threads:
            t.start()
        for t in threads:
            while t.is_alive():
                t.join(timeout=0.5)
        self.janitor.drain()  # the deferred teardowns of the last trials finish before the worker exits
        return reports

    # ============================================================================== one trial
    def process(self, assignment: TrialAssignment, *, slot: int = 0) -> TrialReport:
        """Run one leased trial attempt end to end (see the module docstring). ``slot`` is the
        worker slot running it (``NACRA_SLOT``)."""
        trial = assignment.trial
        tdir = self.work_dir / "trials" / trial.id / f"a{trial.attempt}"
        heartbeat = Heartbeat(
            self.api,
            trial.id,
            assignment.lease,
            assignment.heartbeat_s,
            on_lost=lambda reason: self._on_lost(run, reason),
            on_fenced=lambda: self._on_fenced(run),
            on_reachable=self._on_reachable,
        )
        run = _Run(assignment=assignment, dir=tdir, heartbeat=heartbeat, slot=slot)
        with self._active_lock:
            self._active[trial.id] = run
        run.heartbeat.set_phase(TrialPhase.STAGING)
        run.heartbeat.start()
        log.info(
            "trial %s attempt %d leased (epoch %d, %s harness, arm %s, task %s)",
            trial.id,
            trial.attempt,
            assignment.lease.epoch,
            trial.spec.harness.kind,
            trial.spec.arm,
            trial.spec.task,
        )
        try:
            report = self._process(run)
        except _Lost:
            report = TrialReport(
                trial.id, trial.attempt, "lost", detail=run.heartbeat.lost_reason or "lease lost"
            )
        except _Fenced:
            # The lease was not renewed for a whole TTL and the adapter was stopped: hand the
            # attempt back as soon as the control plane answers, so it is requeued at once.
            report = self._release(
                run, _infra("worker-fenced", retryable=True), "no lease renewal for a whole lease TTL"
            )
        except _Release as rel:
            if _dir_gone(run) and rel.classification.reason != WORK_DIR_GONE:
                rel = _work_dir_gone(run)  # e.g. a prepare that found its files gone
            report = self._release(run, rel.classification, rel.detail, bundle=rel.bundle, logs=rel.logs)
        except Unavailable as exc:
            # The rollout store (or another control-plane component, or the control plane itself:
            # a request that got no answer past its retries, ``control-plane``) is down: an infra
            # failure that names it, not this worker's error.
            log.warning("trial %s: %s", trial.id, exc.message)
            component = str(exc.details.get("component") or "control")
            reason = "store-unavailable" if component == "blobs" else f"{component}-unavailable"
            report = self._release(run, _infra(reason, retryable=True), exc.message[:500])
        except Exception as exc:
            if _dir_gone(run):
                gone = _work_dir_gone(run)
                log.warning("trial %s: %s (%s)", trial.id, gone.detail, _describe_error(exc))
                report = self._release(run, gone.classification, gone.detail)
            else:
                log.exception("trial %s failed on this worker", trial.id)
                report = self._release(run, _failure_class(exc), _describe_error(exc))
        finally:
            run.heartbeat.stop()
            self._kill_leftovers(run)
            if _defers_teardown(trial):
                # off the slot: it takes the next trial at once; read the harness's project names now,
                # before the attempt's output is removed
                self.janitor.submit(trial.id, compose_project_prefixes(run.spool / "output"))
            else:
                with contextlib.suppress(Exception):
                    self.reaper.remove_labelled(trial.id)
            with self._active_lock:
                self._active.pop(trial.id, None)
            _release_dir(run)
        if report.status != "committed" or not self.options.keep_spool:
            remove_tree(tdir)
            with contextlib.suppress(OSError):
                tdir.parent.rmdir()
        self._log_report(report)
        return report

    def _log_report(self, report: TrialReport) -> None:
        cls = _class_label(report.classification)
        trial, attempt, detail = report.trial, report.attempt, report.detail
        if report.status == "committed":
            log.info("trial %s attempt %d committed: %s, %s", trial, attempt, cls, detail)
        elif report.status == "released":
            log.info("trial %s attempt %d released as %s: %s", trial, attempt, cls, detail)
        elif report.status == "quarantined":
            log.warning("trial %s attempt %d quarantined: %s", trial, attempt, detail)
        else:
            log.warning(
                "trial %s attempt %d %s: %s%s",
                report.trial,
                report.attempt,
                report.status,
                report.detail,
                f" ({cls})" if report.classification else "",
            )

    def release_unstarted(self, assignment: TrialAssignment, detail: str) -> TrialReport:
        """Hand back a trial this worker leased but will not start (it is draining), as
        ``infra``/``worker-shutdown`` (retryable). Nothing ran, so nothing is written but the release."""
        trial = assignment.trial
        heartbeat = Heartbeat(self.api, trial.id, assignment.lease, assignment.heartbeat_s)  # never started
        run = _Run(assignment=assignment, dir=self.work_dir / "trials" / trial.id, heartbeat=heartbeat)
        report = self._release(run, _infra("worker-shutdown", retryable=True), detail)
        self._log_report(report)
        return report

    @staticmethod
    def _kill_leftovers(run: _Run) -> None:
        """The attempt is over: kill any process it started that still runs (recorded in its
        journal), and reap what this worker adopted from finished trials."""
        if run.journal is not None:
            run.journal.close()
            with contextlib.suppress(Exception):
                run.journal.kill_survivors()
        with contextlib.suppress(Exception):
            reap_adopted()

    def _on_lost(self, run: _Run, reason: str) -> None:
        self._notify()  # a retry of this run waiting out its backoff stops at once
        with run.lock:
            adapter = run.adapter
        if adapter is not None:
            with contextlib.suppress(Exception):
                adapter.cancel()
        with contextlib.suppress(Exception):
            self.reaper.remove_labelled(run.trial.id)

    def _notify(self) -> None:
        with self._wake:
            self._wake.notify_all()

    def _on_reachable(self) -> None:
        """A heartbeat reached the control plane after failing: retries waiting out their backoff
        try again now."""
        with self._wake:
            self._reachable += 1
            self._wake.notify_all()

    def _on_fenced(self, run: _Run) -> None:
        """No renewal for a whole TTL: another worker may get this trial, so stop the adapter if it
        is still running. A finished result is kept; the control plane decides about it later."""
        with run.lock:
            if run.result_ready:
                return
            run.fence_cancelled = True
            adapter = run.adapter
        if adapter is not None:
            with contextlib.suppress(Exception):
                adapter.cancel()
        with contextlib.suppress(Exception):
            self.reaper.remove_labelled(run.trial.id)

    def _check(self, run: _Run) -> None:
        if run.heartbeat.lost.is_set():
            raise _Lost()
        with run.lock:
            fenced = run.fence_cancelled
        if fenced:
            raise _Fenced()
        if run.cancelled_for_shutdown:
            raise _Release(_infra("worker-shutdown", retryable=True), "worker shutting down")

    def _pause(self, seconds: float, run: _Run, reachable: int) -> None:
        """A retry's backoff: up to ``seconds``, less when the worker stops, ``run``'s lease is lost
        or a heartbeat reached the control plane again since ``_reachable`` was ``reachable``."""
        with self._wake:
            self._wake.wait_for(
                lambda: self._stop.is_set() or run.heartbeat.lost.is_set() or self._reachable != reachable,
                timeout=seconds,
            )

    def _retry(self, run: _Run, fn: Callable[[], _T], what: str, *, patient: bool = False) -> _T:
        """Call ``fn``; retry transport errors, server errors (5xx) and a 408 ``RequestTimeout``
        (nacrad stopped waiting for a body that stalled: nothing was done, so it is sent again under
        the same op_id) with backoff.

        Plain calls retry within ``retry_window_s``. ``patient`` calls (everything after the
        adapter finished: uploads, the commit, quarantine and releases) keep retrying for
        ``result_retry_s``, so a finished result survives a store or control-plane outage; that
        window is shared by all patient calls of the attempt, so a release after a failed commit
        does not wait a second window. Only the control plane's answer ends them early:
        ``LeaseLost`` (the lease is gone; discard) or another 4xx error than 408. A hard stop of the worker
        ends the retries after the current attempt.

        While the control plane is out, a heartbeat that reaches it again ends the backoff at once,
        and the backoff never exceeds one heartbeat interval."""
        if patient:
            if run.patient_until is None:
                run.patient_until = time.monotonic() + self.options.result_retry_s
            deadline = run.patient_until
        else:
            deadline = time.monotonic() + self.options.retry_window_s
        max_backoff = max(0.01, min(self.options.max_backoff_s, run.assignment.heartbeat_s))
        delay = min(self.options.retry_initial_s, max_backoff)
        while True:
            if run.heartbeat.lost.is_set():
                raise _Lost()
            with self._wake:
                reachable = self._reachable  # a heartbeat that succeeds from now on ends the backoff
            try:
                return fn()
            except (_Lost, _Fenced, _Release, OutputChanged):  # output that changed stays changed
                raise
            except LeaseLost as exc:
                run.heartbeat.mark_lost(lost_reason(exc))
                raise _Lost() from exc
            except NacraError as exc:
                if exc.http_status < 500 and not isinstance(exc, RequestTimeout):
                    raise
                error: Exception = exc
            except Exception as exc:
                error = exc
            if time.monotonic() >= deadline or run.cancelled_for_shutdown or self._stop.is_set():
                raise error
            wait = min(delay, max(0.0, deadline - time.monotonic()))
            log.info(
                "%s for %s failed (%s); retrying in %.1fs", what, run.trial.id, _describe_error(error), wait
            )
            self._pause(wait, run, reachable)
            delay = min(delay * 2, max_backoff)

    def _final(self, run: _Run, fn: Callable[[], _T], what: str) -> _T:
        """The terminal write of an attempt (commit, quarantine or release), retried patiently.
        Queued phase changes go out first, so the control plane gets them in order and before the
        write; after that a heartbeat refused because the write ended the lease stays quiet."""

        def attempt() -> _T:
            run.heartbeat.flush()
            if run.heartbeat.lost.is_set():
                raise _Lost()
            run.heartbeat.finish()
            return fn()

        return self._retry(run, attempt, what, patient=True)

    # ---------------------------------------------------------------------------- pipeline
    def _process(self, run: _Run) -> TrialReport:
        trial, a = run.trial, run.assignment
        facts = self.facts
        if facts is None:
            raise InvalidRequest("the worker has no host facts; call start() first")
        launcher = trial.launched_by.user
        owner = self.host.registered_by.user if self.host and self.host.registered_by else None
        accepted = {owner, *self.options.accept_from}
        if owner is not None and launcher not in accepted and "*" not in accepted:
            # The control plane enforces core.host.accepts; this is the worker's own second check.
            raise _Release(
                _infra("not-accepted", retryable=True),
                f"trial launched by {launcher!r}, who is not in worker.accept_from",
            )
        remove_tree(run.dir)
        task_dir = run.dir / "task"
        scratch = run.dir / "scratch"
        for d in (task_dir, scratch, run.spool / "adapter", run.spool / "output", run.dir / "bundle"):
            d.mkdir(parents=True, exist_ok=True)
        _hold_dir(run)

        # 1. stage the task version (read-only), through a file: the archive is never held whole
        # in memory
        archive = run.dir / "task.tar"
        try:
            self._retry(
                run,
                lambda: fetch_task_archive(self.api, trial.spec.task, trial.spec.task_version, archive),
                "task archive",
            )
        except _Lost:
            archive.unlink(missing_ok=True)
            raise
        except OSError as exc:  # writing task.tar
            archive.unlink(missing_ok=True)
            stage_failed = _infra("stage-failed", retryable=True)
            raise _local_write_failed(exc, "fetching the task", self.work_dir, stage_failed) from exc
        except Exception as exc:
            archive.unlink(missing_ok=True)
            raise _Release(
                _infra("stage-failed", retryable=True), f"fetching the task failed: {_describe_error(exc)}"
            ) from exc
        try:
            extract_task_archive(archive, task_dir)
            make_read_only(task_dir)
        except InvalidRequest as exc:  # the archive itself is refused: every attempt would be
            raise _Release(_infra("stage-refused", retryable=False), exc.message) from exc
        except OSError as exc:
            stage_failed = _infra("stage-failed", retryable=True)
            raise _local_write_failed(exc, "staging the task", self.work_dir, stage_failed) from exc
        except Exception as exc:
            raise _Release(
                _infra("stage-failed", retryable=True), f"staging failed: {type(exc).__name__}"
            ) from exc
        finally:
            archive.unlink(missing_ok=True)
        self._check(run)

        # 2. credentials + adapter
        canaries: list[Canary] = []
        try:
            with self.broker.materialize(trial, a.credentials, run.dir) as creds:
                canaries = self._canaries()
                try:
                    adapter_out = self._run_adapter(
                        run, task_dir, scratch, creds, self.broker.environment(), canaries
                    )
                except _Release as rel:
                    # scrubbed while the credentials' canaries are still known
                    self._release_bundle(run, rel, self._canaries())
                    raise
                # again, before the files go: values the harness refreshed during the trial count too,
                # and those of the trials that ran next to this one meanwhile
                canaries = self._canaries()
        except PolicyDenied as exc:
            raise _Release(_infra("credential-refused", retryable=False), exc.rule) from exc
        except CredentialUnavailable as exc:
            raise _Release(_infra("credential-unavailable", retryable=True), exc.message) from exc
        except Conflict as exc:
            raise _Release(_infra("account-busy", retryable=True), exc.message) from exc
        except LeaseLost as exc:
            raise _Release(_infra("account-lease-expired", retryable=True), exc.message) from exc
        desc, prep_lock, transforms, outcome, classification, trajectory = adapter_out
        self._check(run)
        if _dir_gone(run):  # its output went with it: what is left is no result of the trial
            raise _work_dir_gone(run)

        # 3. spool files
        spool = run.spool
        snapshot = trial.model_copy(
            update={
                "host": self.host.id if self.host else trial.host,
                "lease_id": a.lease.id,
                "lease_epoch": a.lease.epoch,
            }
        )
        try:
            _write_json(spool / "trial.json", snapshot.model_dump(mode="json"))
            _write_json(spool / "facts.json", facts.model_dump(mode="json"))
            _write_json(spool / "result.json", outcome.model_dump(mode="json"))
            _write_json(spool / "classification.json", classification.model_dump(mode="json"))
            _write_json(spool / "adapter" / "describe.json", desc.model_dump(mode="json"))
        except OSError as exc:
            raise _local_write_failed(exc, "writing the spool", self.work_dir, _failure_class(exc)) from exc

        # 4. scrub (a stat walk first: an output over worker.output_max_bytes is not read at all)
        run.heartbeat.set_phase(TrialPhase.SCRUBBING)
        all_canaries = [*canaries, *self.extra_canaries]
        checked = self._check_output_size(run, all_canaries)  # what scrub, bundle, upload read (C29, C03)
        sizes = _stamp_sizes(checked)

        def should_stop() -> bool:  # lease lost or trial cancelled, or the worker's second signal
            return run.heartbeat.lost.is_set() or run.cancelled_for_shutdown

        def unchanged() -> None:
            """Raise the ``output-changed`` release when the spool differs from ``checked``."""
            changed = self._output_changed(run, checked, all_canaries)
            if changed is not None:
                raise changed from None

        try:
            report = self.scrubber.scan(
                spool, all_canaries, exclude=desc.credential_paths, should_stop=should_stop, sizes=sizes
            )
        except Stopped:
            self._check(run)
            raise _Release(_infra("worker-shutdown", retryable=True), "scrub stopped") from None
        except OutputChanged as exc:  # a file grew past its checked size: not read further
            raise self._output_changed(run, checked, all_canaries, exc) from None
        if not report.clean:
            return self._quarantine(run, report)
        self._check(run)

        # 5. bundle
        run.heartbeat.set_phase(TrialPhase.BUNDLING)
        if trajectory is not None:
            member = spool / trajectory
            if member.is_symlink() or not member.is_file():
                trajectory = None  # the builder never packs symlinks; let it probe the defaults
        try:
            built = self.bundler.build(
                trial.id,
                spool,
                run.dir / "bundle",
                created_at=self.clock.now(),
                cas_threshold=self.options.cas_threshold,
                frame_size=self.options.frame_size,
                exclude=desc.credential_paths,
                attempt=trial.attempt,
                trajectory=trajectory,
                should_stop=should_stop,
                sizes=sizes,
            )
        except Stopped:
            self._check(run)
            raise _Release(_infra("worker-shutdown", retryable=True), "bundling stopped") from None
        except OutputChanged as exc:
            raise self._output_changed(run, checked, all_canaries, exc) from None
        except (_Lost, _Fenced, _Release):
            raise
        except OSError as exc:
            unchanged()
            raise _local_write_failed(exc, "building the bundle", self.work_dir, _failure_class(exc)) from exc
        except Exception:
            unchanged()  # a member that changed size while it was bundled, say
            raise
        unchanged()  # what was bundled is what was scrubbed
        ref = built.ref()
        if run.trajectory_format and TRAJECTORY_FORMAT in self.features:
            ref = self._tag_trajectory(run, ref, trajectory, built)
        if ref.trial != trial.id or ref.attempt != trial.attempt:
            raise _Release(
                _infra("bundle-mismatch", retryable=True),
                f"bundle is for {ref.trial} attempt {ref.attempt}, expected attempt {trial.attempt}",
            )

        # 6. upload (CAS members are read from the spool itself, never past their checked size)
        run.heartbeat.set_phase(TrialPhase.UPLOADING)
        try:
            self._upload(run, built)
        except OutputChanged as exc:
            raise self._output_changed(run, checked, all_canaries, exc) from None
        except (_Lost, _Fenced, _Release):
            raise
        except Exception:
            unchanged()  # refused as more bytes than announced, or another digest
            raise
        unchanged()

        # 7. commit (the server verifies every digest), then prune
        lease = a.lease
        op_id = make_op_id("trial.commit", trial.id, trial.attempt, lease.epoch, ref.digest)
        for repair in range(_CAS_REPAIRS + 1):
            try:
                committed = self._final(
                    run,
                    lambda: self.api.commit_trial(
                        trial.id,
                        lease.id,
                        lease.epoch,
                        outcome=outcome,
                        classification=classification,
                        bundle=ref,
                        scrub=report,
                        facts_digest=facts.digest(),
                        op_id=op_id,
                        adapter_lock=prep_lock,
                        transforms=transforms,
                    ),
                    "commit",
                )
                for warning in committed.warnings:  # outcome contradictions the control plane found
                    log.warning("trial %s committed with a warning: %s", trial.id, warning)
                break
            except Conflict as exc:
                # A shared CAS blob in the store was corrupt (the server moved it to quarantine), is
                # missing, or was uploaded again while the server hashed it: upload it again from
                # this spool (skipped when it is there) and commit within the same attempt.
                what = _CAS_REPAIR_REASONS.get(str(exc.details.get("reason")))
                if what is None:
                    raise _commit_refused(exc) from exc
                if repair == _CAS_REPAIRS:
                    raise
                log.warning(
                    "trial %s: CAS blob %s %s in the store; uploading it again",
                    trial.id,
                    exc.details.get("digest"),
                    what,
                )
                try:
                    self._upload(run, built)
                except OutputChanged as changed:
                    raise self._output_changed(run, checked, all_canaries, changed) from None
            except (InvalidRequest, Forbidden, PolicyDenied, NotFound) as exc:
                raise _commit_refused(exc) from exc
        return TrialReport(
            trial.id,
            trial.attempt,
            "committed",
            classification,
            f"outcome {outcome.status.value}, bundle {ref.size} bytes",
        )

    def _run_adapter(
        self,
        run: _Run,
        task_dir: Path,
        scratch: Path,
        creds: list[MaterializedCredential],
        secret_env: Mapping[str, str],
        canaries: Sequence[Canary],
    ) -> tuple[AdapterDescription, str | None, list[str], Outcome, Classification, str | None]:
        hb = run.heartbeat

        def on_progress(p: ProgressParams) -> None:
            hb.set_phase(p.phase, p.message)

        run.journal = ProcessJournal(run.dir / "procs.json")
        with recording_processes(run.journal):
            return self._adapter_calls(run, task_dir, scratch, creds, secret_env, canaries, on_progress)

    def _adapter_calls(
        self,
        run: _Run,
        task_dir: Path,
        scratch: Path,
        creds: list[MaterializedCredential],
        secret_env: Mapping[str, str],
        canaries: Sequence[Canary],
        on_progress: ProgressFn,
    ) -> tuple[AdapterDescription, str | None, list[str], Outcome, Classification, str | None]:
        trial = run.trial
        spec = trial.spec
        hb = run.heartbeat
        output = run.spool / "output"
        try:
            adapter = self.adapters.create(
                trial,
                work_dir=scratch,
                secret_env=secret_env,
                log_dir=run.spool / "adapter",
                on_progress=on_progress,
            )
        except InvalidRequest as exc:
            raise _Release(_infra("unsupported", retryable=False), exc.message) from exc
        except AdapterError as exc:
            raise _Release(_adapter_failure(exc), self.scrubber.redact(exc.message, canaries)) from exc
        with run.lock:
            run.adapter = adapter
        ports: list[int] = []
        try:
            try:
                desc = adapter.describe()
            except AdapterError as exc:  # the adapter already has the injected keys: redact
                raise _Release(_adapter_failure(exc), self.scrubber.redact(exc.message, canaries)) from exc
            if desc.protocol != ADAPTER_PROTOCOL:
                raise _Release(_infra("unsupported", retryable=False), f"adapter speaks {desc.protocol}")
            run.description = desc  # its credential_paths stay out of a release bundle too
            published = self._learn(spec.harness.kind, desc)  # checked as placement sees it (C12)
            pinned = spec.harness.version
            if pinned is not None and EXACT_VERSIONS in desc.capabilities and pinned not in published:
                # the system's words first, then the pinned spec text and the adapter's versions
                # quoted last as untrusted text, as placement's core.harness.version reason does
                # (round 11, C05 follow-up)
                listed = ", ".join(quote_untrusted(v, 40) for v in published[:8])
                raise _Release(
                    _infra(HARNESS_VERSION_UNAVAILABLE, retryable=True),
                    f"this host's {spec.harness.kind} adapter does not run the pinned harness version "
                    f"(exact-versions); pinned (spec text, untrusted): {quote_untrusted(pinned, 64)}; "
                    f"listed (reported by the host's adapter, untrusted): [{listed}]",
                )
            self._check(run)
            hb.set_phase(TrialPhase.PREPARING)
            ports = self._take_ports(run, desc.ports)
            env = {
                **spec.env,
                **trial_env(
                    trial_id=trial.id,
                    attempt=trial.attempt,
                    spec=spec,
                    task_dir=str(task_dir),
                    work_dir=str(scratch),
                    output_dir=str(output),
                ),
                "NACRA_SLOT": str(run.slot),
            }
            if trial.policy_version is not None:  # the arm's policy version when leased
                env["NACRA_POLICY_VERSION"] = trial.policy_version
            if ports:
                env["NACRA_PORTS"] = ",".join(str(p) for p in ports)
            # a value no exec can take fails every attempt alike (arms refuse it; specs stored before
            # that still reach here): not retried, and the detail names the key, never the value
            unusable = sorted((k, p) for k, v in env.items() if (p := env_entry_problem(k, v)) is not None)
            if unusable:
                detail = "; ".join(f"env {k} {p}" for k, p in unusable)
                raise _Release(_infra("invalid-env", retryable=False), detail[:500])
            params = PrepareParams(
                trial_id=trial.id,
                attempt=trial.attempt,
                spec=spec,
                task_dir=str(task_dir),
                work_dir=str(scratch),
                output_dir=str(output),
                credentials=creds,
                env=env,
                labels=trial_labels(trial.id, trial.attempt),
                # only to an adapter that asked for ports: an older strict one refuses the keys
                slot=run.slot if desc.ports else None,
                ports=ports,
            )
            try:
                prep = adapter.prepare(params)
            except AdapterError as exc:
                self._check(run)
                raise _Release(_adapter_failure(exc), self.scrubber.redact(exc.message, canaries)) from exc
            if not prep.ready:
                # the adapter's notes may echo an injected key: redact them like an error message
                note = self.scrubber.redact("; ".join(prep.notes), canaries)[:500]
                raise _Release(_infra("prepare-failed", retryable=True), note)
            _write_json(run.spool / "adapter" / "prepare.json", prep.model_dump(mode="json"))
            self._check(run)

            hb.set_phase(TrialPhase.RUNNING)
            outcome: Outcome
            trajectory: str | None = None
            roots = getattr(adapter, "root_pids", None)
            watch = PeakMemory(
                run.trial.id,
                roots if callable(roots) else list,
                runtimes=list(self.facts.container_runtimes) if self.facts is not None else [],
            )
            try:
                watch.start()
                try:
                    result = adapter.run(RunParams(timeout_s=spec.timeout_s))
                finally:
                    peak = watch.stop()
                self._result_ready(run)
                _write_json(run.spool / "adapter" / "run.json", result.model_dump(mode="json"))
                self._check(run)
                if result.cancelled:
                    raise _Release(
                        _infra("cancelled", retryable=False), "the adapter reported a cancelled run"
                    )
                hb.set_phase(TrialPhase.COLLECTING)
                try:
                    collected = adapter.collect(CollectParams(output_dir=str(output)))
                except ValidationError as exc:  # an in-process adapter built an invalid Outcome
                    # one line naming each field, as for an RPC adapter's result (round 8, C21)
                    raise AdapterError(
                        RpcErrorCode.INTERNAL_ERROR,
                        f"invalid collect result: {_result_errors('collect', exc)}",
                        {"reason": INVALID_OUTCOME},
                    ) from exc
                for key, value in collected.dropped_tags.items():  # the outcome is kept (C18)
                    log.warning(
                        "trial %s: the adapter's %s tag %s was dropped: it is not a short tag "
                        "(letters, digits and . _ + / -, at most 64 characters)",
                        run.trial.id,
                        key,
                        quote_untrusted(value if isinstance(value, str) else repr(value), 80),
                    )
                collected_outcome = collected.outcome
                stopped = stopped_run_outcome(collected_outcome) if result.timed_out else None
                if stopped is not None:
                    log.warning(
                        "trial %s: the adapter's run timed out but collect said %s; committing status "
                        "timeout with its status, passed and reward as metrics reported.*",
                        run.trial.id,
                        collected_outcome.status.value,
                    )
                    collected_outcome = stopped
                elif not result.timed_out and any(k in collected_outcome.metrics for k in REPORTED_METRICS):
                    # Nobody stopped this run, so reported.* would record no stopped run: the
                    # adapter's own metrics of those names move to adapter.reported.* (round 6, C25)
                    collected_outcome = collected_outcome.model_copy(
                        update={"metrics": reported_metrics(collected_outcome.metrics, None)}
                    )
                collected_outcome = _with_peak(collected_outcome, peak)
                outcome = self._bounded_outcome(run, _escaped_error(collected_outcome))
                trajectory = _trajectory_member(collected.trajectory)
                run.trajectory_reported = collected.trajectory or None
                run.trajectory_format = {
                    k: v
                    for k in ("trajectory_format", "trajectory_format_version")
                    if (v := getattr(collected, k)) is not None
                }
                tail = self.scrubber.redact(_tail(run.spool / "adapter" / "stderr.log"), canaries)[-16000:]
                classification = adapter.classify(
                    ClassifyParams(
                        outcome=standard_fields(outcome), exit_code=result.exit_code, stderr_tail=tail
                    )
                )
            except AdapterError as exc:
                # The adapter broke after prepare: commit what we have as INFRA so the logs survive.
                self._result_ready(run)
                self._check(run)
                message = self.scrubber.redact(exc.message, canaries)
                outcome = _escaped_error(
                    Outcome(status=OutcomeStatus.ERROR, error=f"adapter failed: {message}")
                )
                classification = _adapter_failure(exc, started=True)
            return (
                desc,
                prep.lock_hash or desc.lock_hash,
                list(prep.transforms),
                outcome,
                classification,
                trajectory,
            )
        finally:
            with run.lock:
                run.adapter = None
            with contextlib.suppress(Exception):
                adapter.close()
            if ports and self.ports is not None:
                self.ports.release(ports)  # after close(): the adapter's servers are gone

    def _take_ports(self, run: _Run, wanted: int) -> list[int]:
        """``wanted`` loopback ports of ``worker.loopback_ports`` for this attempt, or a host-local
        release when this worker has no range or not enough free ports in it. When ports this worker's
        other attempts hold would make up the shortage, it waits for them (the lease heartbeating
        meanwhile) for at most ``retry_window_s`` first, instead of a release that keeps the trial
        off this host for ``leases.host_avoid_s`` (round 9, C22); so it does for ports that may come
        free shortly by themselves (a lock file just re-created, or one not openable now: round 11,
        C02 and C10)."""
        if wanted <= 0:
            return []
        trial_id = run.trial.id
        if self.ports is None:
            raise _Release(
                _infra(LOOPBACK_PORTS_UNAVAILABLE, retryable=True),
                f"the adapter asks for {wanted} loopback port(s); no worker.loopback_ports range configured",
            )
        deadline = time.monotonic() + self.options.retry_window_s
        waited = False
        while True:
            got = self.ports.acquire(wanted)
            if got is not None:
                break
            census = self.ports.census()
            remaining = deadline - time.monotonic()
            waitable = census.free + census.held_here + census.soon_free
            if waitable < wanted or remaining <= 0 or self._stop.is_set():
                raise _Release(
                    _infra(LOOPBACK_PORTS_UNAVAILABLE, retryable=True),
                    f"the adapter asks for {wanted} loopback port(s); worker.loopback_ports "
                    f"{self.ports.span} has too few ({census.describe()})"
                    + (
                        f", after waiting {self.options.retry_window_s:g}s for ports to come free"
                        if waited
                        else ""
                    ),
                )
            if not waited:
                log.info(
                    "trial %s: waiting up to %.0fs for loopback ports to come free (%s)",
                    trial_id,
                    remaining,
                    census.describe(),
                )
            waited = True
            self.ports.wait_released(min(1.0, remaining))
            self._check(run)
        log.info("trial %s: loopback ports %s", trial_id, ",".join(map(str, got)))
        return got

    def _check_output_size(self, run: _Run, canaries: Sequence[Canary]) -> _Stamp:
        """Release the attempt as ``infra/output-too-large`` (not retryable) when the regular files
        in its spool add up to more than ``output_max_bytes`` (apparent sizes: a sparse file counts
        at its length), before anything reads them. The detail names the bound, the total and the
        largest files (their paths redacted like log text). Returns the stamp the check was made
        on (:func:`_spool_stamp`): the scrub and the bundle read no file past its size there, and
        the upload is refused when the spool no longer matches it (round 10 C29, round 11 C03)."""
        checked = _spool_stamp(run.spool)
        limit = self.options.output_max_bytes
        if limit <= 0:
            return checked
        total, largest = _spool_size(checked)
        if total <= limit:
            return checked
        named = ", ".join(
            f"{self.scrubber.redact(path, canaries)[:80]} ({size} bytes)" for size, path in largest
        )
        log.warning(
            "trial %s: output of %d bytes is over worker.output_max_bytes (%d)", run.trial.id, total, limit
        )
        over = _Release(
            _infra(OUTPUT_TOO_LARGE, retryable=False),
            f"the attempt's output is {total} bytes, over worker.output_max_bytes ({limit}; raise it "
            f"in the worker's config.yaml, 0: no bound); largest: {named}",
        )
        over.note = f"output {total} bytes over worker.output_max_bytes ({limit})"
        raise over

    def _tag_trajectory(self, run: _Run, ref: BundleRef, member: str | None, built: BuiltBundle) -> BundleRef:
        """``ref`` with the adapter's ``trajectory_format`` tag (``CollectResult``) when it names
        the bundle's trajectory: the file the adapter gave (``member``, a regular file under
        ``output/``) or, when it gave no path, the trajectory the builder found by default
        (``output/trajectory.json``). A tag of a path that is not a regular file in ``output/``
        (outside it, a symlink, a directory, missing), or of no trajectory at all, is dropped with
        a WARNING saying so, since it may not describe the file the bundle holds (round 10, C31)."""
        tag = run.trajectory_format
        if member is not None or (run.trajectory_reported is None and built.trajectory_path is not None):
            return ref.model_copy(update=tag)
        if run.trajectory_reported is not None:
            path = quote_untrusted(run.trajectory_reported, 120)
            why = f"its trajectory {path} is not a regular file in output/"
        else:
            why = "it gave no trajectory path and the bundle has no default trajectory"
        log.warning(
            "trial %s: the adapter's trajectory_format tag %s was dropped: %s",
            run.trial.id,
            "/".join(tag.values()),
            why,
        )
        return ref

    @overload
    def _output_changed(self, run: _Run, checked: _Stamp, canaries: Sequence[Canary]) -> _Release | None: ...
    @overload
    def _output_changed(
        self, run: _Run, checked: _Stamp, canaries: Sequence[Canary], seen: OutputChanged
    ) -> _Release: ...
    def _output_changed(
        self, run: _Run, checked: _Stamp, canaries: Sequence[Canary], seen: OutputChanged | None = None
    ) -> _Release | None:
        """The ``infra/output-changed`` release (retryable) when the spool's files differ from
        ``checked`` (:func:`_spool_stamp` taken right after :meth:`_check_output_size`), else
        ``None``. The scrub, the bundle and the upload each read the live spool, so a file that
        changed after the check was not what was scrubbed, or no longer has the size or digest the
        bundle announced: the attempt is released with this named reason instead of a commit of
        unscanned bytes or an upload refused as ``invalid`` that ended as ``infra/worker-error``
        with a traceback (round 10, C29). The detail names up to three changed paths (redacted).
        ``seen`` is the :class:`OutputChanged` a scrub or a build raised on a file larger than its
        checked size (it read no further, round 11, C03): the release is then never ``None``."""
        now = _spool_stamp(run.spool)
        if now == checked and seen is None:
            return None
        changed = sorted(k for k in checked.keys() | now.keys() if checked.get(k) != now.get(k))
        if not changed and seen is not None:
            changed = [seen.path]
        named = ", ".join(self.scrubber.redact(path, canaries)[:80] for path in changed[:3])
        log.warning(
            "trial %s: %d file(s) of the output changed after its size was checked (%s); releasing it",
            run.trial.id,
            len(changed),
            named,
        )
        rel = _Release(
            _infra(OUTPUT_CHANGED, retryable=True),
            f"the attempt's output changed after it was checked ({len(changed)} file(s): {named}; a "
            "process the trial left behind or another program still wrote to it), so nothing of it "
            "was committed",
        )
        rel.note = "output changed after it was checked"
        return rel

    def _bounded_outcome(self, run: _Run, outcome: Outcome) -> Outcome:
        """The outcome to commit, at most ``outcome_max_bytes`` serialized (the smaller of this
        worker's limit and the control plane's, which the assignment carries): larger extra fields
        (and, if still too large, the metrics, then all but the first :data:`OUTCOME_ERROR_CUT`
        characters of the error) move to the bundle member ``adapter/outcome-extra.json``."""
        limit = self.options.outcome_max_bytes
        if run.assignment.outcome_max_bytes is not None:
            limit = min(limit, run.assignment.outcome_max_bytes)
        bounded, spilled = bound_outcome(outcome, limit)
        if spilled is not None:
            _write_json(run.spool / OUTCOME_EXTRA_MEMBER, spilled)
            log.warning(
                "trial %s: the adapter's outcome is %s bytes, over limits.outcome_max_bytes (%d); "
                "moved %s to %s in the bundle",
                run.trial.id,
                bounded.model_extra.get("extra_bytes") if bounded.model_extra else "?",
                limit,
                " and ".join(sorted(spilled)),
                OUTCOME_EXTRA_MEMBER,
            )
        return bounded

    @staticmethod
    def _result_ready(run: _Run) -> None:
        """From here on a fence no longer stops the attempt: the result is kept and committed if
        the control plane still accepts the lease when it answers again."""
        with run.lock:
            if not run.fence_cancelled:
                run.result_ready = True

    def _release_bundle(self, run: _Run, rel: _Release, canaries: Sequence[Canary]) -> None:
        """Keep the logs of an attempt released after its adapter started (a failed prepare, a
        refused describe): build a bundle of the spool (``adapter/`` logs and transcript,
        ``output/``, with ``result.json`` an ``error`` outcome naming the release), scrub it,
        upload it and attach it to the release (``rel.bundle``). Only when the control plane takes
        one (feature ``release-bundle``) and the adapter left logs; a scrub finding, a failure or a
        lost lease leaves the release without one, its detail then noting why (``logs withheld:
        ...`` for a scrub finding, ``logs not kept: ...`` with a size or an error code otherwise;
        round 10, C09). As for a commit, a spool over
        ``output_max_bytes`` is not read at all (no bundle), the scrub and the build stop when the
        lease is lost, the trial cancelled or the worker stopped, and the adapter's declared
        ``credential_paths`` are left out of both (round 8 review, I3 and C12)."""
        if RELEASE_BUNDLE not in self.features or rel.classification.reason in (WORK_DIR_FULL, WORK_DIR_GONE):
            return
        trial = run.trial
        checked: _Stamp | None = None
        all_canaries = [*canaries, *self.extra_canaries]
        try:
            logs = run.spool / "adapter"
            if _dir_gone(run) or not any(p.is_file() and p.stat().st_size for p in logs.rglob("*")):
                return
            note = self.scrubber.redact(rel.detail, [*canaries, *self.extra_canaries])
            reason = rel.classification.reason or rel.classification.kind.value
            outcome = _escaped_error(
                Outcome(status=OutcomeStatus.ERROR, error=f"released ({reason}): {note}")
            )
            spool = run.spool
            snapshot = trial.model_copy(
                update={
                    "host": self.host.id if self.host else trial.host,
                    "lease_id": run.assignment.lease.id,
                    "lease_epoch": run.assignment.lease.epoch,
                }
            )
            _write_json(spool / "trial.json", snapshot.model_dump(mode="json"))
            if self.facts is not None:
                _write_json(spool / "facts.json", self.facts.model_dump(mode="json"))
            _write_json(spool / "result.json", outcome.model_dump(mode="json"))
            _write_json(spool / "classification.json", rel.classification.model_dump(mode="json"))
            try:  # the bound of a committed output holds here too: nothing over it is read
                checked = self._check_output_size(run, all_canaries)  # what is read (C29, C03)
            except _Release as over:
                log.warning("trial %s: released without its logs: %s", trial.id, over.detail)
                why = over.note or over.classification.reason
                rel.detail = _with_note(rel.detail, f"logs not kept: {why}")
                rel.logs = "not_kept"
                return
            sizes = _stamp_sizes(checked)
            exclude = run.description.credential_paths if run.description is not None else []

            def should_stop() -> bool:  # lease lost or trial cancelled, or the worker's second signal
                return run.heartbeat.lost.is_set() or run.cancelled_for_shutdown

            report = self.scrubber.scan(
                spool, all_canaries, exclude=exclude, should_stop=should_stop, sizes=sizes
            )
            if not report.clean:
                # Never uploaded; a local 0700 copy is kept as for a commit's quarantine, and the
                # release detail names the rules (never the values), so `trials get` and `brief`
                # say why the logs are missing. Whether such a hit should also end the trial (as a
                # commit's does) is an owner decision still open (round 9, C05): the attempt is
                # released as it would be otherwise.
                rules = sorted({f.rule for f in report.findings})
                kept = self._keep_locally(run)
                rel.detail = _with_note(rel.detail, f"{SCRUB_WITHHELD_NOTE}{', '.join(rules)}")
                rel.logs = "withheld"
                log.warning(
                    "trial %s: released without its logs: the scrubber found %s; local copy in %s",
                    trial.id,
                    rules,
                    kept,
                )
                return
            built = self.bundler.build(
                trial.id,
                spool,
                run.dir / "bundle",
                created_at=self.clock.now(),
                cas_threshold=self.options.cas_threshold,
                frame_size=self.options.frame_size,
                exclude=exclude,
                attempt=trial.attempt,
                should_stop=should_stop,
                sizes=sizes,
            )
            changed = self._output_changed(run, checked, all_canaries)
            if changed is not None:
                raise changed
            self._upload(run, built, patient=False)
            changed = self._output_changed(run, checked, all_canaries)
            if changed is not None:
                raise changed
            rel.bundle = built.ref()
            run.release_built = built
        except _Lost:
            return  # _release reports the lost lease
        except Stopped:
            log.warning("trial %s: released without its logs (stopped while scrubbing or bundling)", trial.id)
            rel.detail = _with_note(rel.detail, "logs not kept: stopped while scrubbing or bundling")
            rel.logs = "not_kept"
        except Exception as exc:
            if isinstance(exc, OutputChanged) and checked is not None:
                exc = self._output_changed(run, checked, all_canaries, exc)
            elif not isinstance(exc, _Release) and checked is not None:
                exc = self._output_changed(run, checked, all_canaries) or exc
            # the code only (an errno name, an exception type): the detail is stored on the attempt
            if isinstance(exc, _Release):
                code = exc.note or exc.classification.reason or exc.classification.kind.value
            else:
                code = exc.code if isinstance(exc, NacraError) else _describe_error(exc)
            why = code if isinstance(exc, _Release) else _describe_error(exc)
            log.warning("trial %s: released without its logs (%s)", trial.id, why)
            rel.detail = _with_note(rel.detail, f"logs not kept: {code}")
            rel.logs = "not_kept"

    def _upload(self, run: _Run, built: BuiltBundle, *, patient: bool = True) -> None:
        trial, lease = run.trial, run.assignment.lease
        objects = built.upload_objects()
        sizes = {(o.kind, o.digest): o.size for o in objects}
        local: dict[tuple[UploadKind, str], Path] = {}
        ref = built.ref()
        local[(UploadKind.BUNDLE, ref.digest)] = built.bundle_path
        local[(UploadKind.INDEX, ref.index_digest)] = built.index_path
        for obj in objects:
            if obj.kind is UploadKind.RESULT:
                local[(obj.kind, obj.digest)] = built.result_path
            elif obj.kind is UploadKind.TRAJECTORY and built.trajectory_path is not None:
                local[(obj.kind, obj.digest)] = built.trajectory_path
            elif obj.kind is UploadKind.CAS and obj.digest in built.cas_files:
                local[(obj.kind, obj.digest)] = Path(built.cas_files[obj.digest])
        targets: list[UploadTarget] = self._retry(
            run,
            lambda: self.api.upload_targets(trial.id, lease.id, lease.epoch, objects),
            "upload targets",
            patient=patient,
        )
        for target in sorted(targets, key=lambda t: t.kind is not UploadKind.CAS):
            if target.exists:
                continue
            path = local.get((target.kind, target.digest))
            if path is None:
                raise _Release(
                    _infra("upload-mismatch", retryable=True),
                    f"the server asked for an unknown {target.kind} object",
                )

            def put(target: UploadTarget = target, path: Path = path) -> None:
                if target.kind is UploadKind.CAS:
                    # a spool member: exactly the size the bundle announced, which the output
                    # bound checked; a file that grew meanwhile ends the upload with
                    # OutputChanged before a byte past it is sent (round 11 review, C03)
                    name = _member_name(path, run.spool)
                    with _ExactReader(path, sizes[(target.kind, target.digest)], name) as fh:
                        self.api.put_upload(target, fh)
                    return
                with open(path, "rb") as fh:
                    self.api.put_upload(target, fh)

            self._retry(run, put, f"upload of {target.kind}", patient=patient)

    def _keep_locally(self, run: _Run) -> Path:
        """Move the attempt's spool to ``<work_dir>/quarantine/<trial>/a<attempt>`` (0700), the local
        copy kept of output the scrubber found secrets in; it is never uploaded."""
        trial = run.trial
        qroot = self.work_dir / "quarantine"
        qroot.mkdir(mode=0o700, exist_ok=True)
        qroot.chmod(stat.S_IRWXU)
        dest = qroot / trial.id / f"a{trial.attempt}"
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if dest.exists():
            remove_tree(dest)
        shutil.move(str(run.spool), str(dest))
        dest.chmod(stat.S_IRWXU)
        return dest

    def _quarantine(self, run: _Run, report: ScrubReport) -> TrialReport:
        trial, lease = run.trial, run.assignment.lease
        self._keep_locally(run)
        rules = sorted({f.rule for f in report.findings})
        log.warning(
            "trial %s: scrubber found %d secret(s) %s; quarantined", trial.id, len(report.findings), rules
        )
        op_id = make_op_id("trial.quarantine", trial.id, trial.attempt, lease.epoch, digest_json(report))
        self._final(
            run,
            lambda: self.api.quarantine_trial(trial.id, lease.id, lease.epoch, report, op_id=op_id),
            "quarantine",
        )
        return TrialReport(
            trial.id, trial.attempt, "quarantined", detail=f"{len(report.findings)} finding(s)"
        )

    def _release(
        self,
        run: _Run,
        classification: Classification,
        detail: str,
        *,
        bundle: BundleRef | None = None,
        logs: ReleaseLogs | None = None,
    ) -> TrialReport:
        trial, lease = run.trial, run.assignment.lease
        if run.heartbeat.lost.is_set():
            return TrialReport(
                trial.id, trial.attempt, "lost", detail=run.heartbeat.lost_reason or "lease lost"
            )

        def send(bundle: BundleRef | None, detail: str, logs: ReleaseLogs | None) -> None:
            op_id = make_op_id(
                "trial.release",
                trial.id,
                trial.attempt,
                lease.epoch,
                classification.kind.value,
                classification.reason,
                *([bundle.digest] if bundle is not None else []),
                *([f"logs:{logs}"] if logs is not None else []),
            )
            # redacted, then with terminal controls, bidi and line characters escaped (the control
            # plane escapes them too; an older one stored them raw), cut without splitting an escape
            # and keeping the trailing "logs withheld" / "logs not kept" note whole
            redacted = self.scrubber.redact(detail, self.extra_canaries) if detail else ""
            note = (
                escape_bounded_note(redacted, RELEASE_DETAIL_MAX, RELEASE_NOTE_MARKERS) if redacted else None
            )
            later: dict[str, Any] = {"bundle": bundle} if bundle is not None else {}  # older APIs lack it
            if logs is not None:
                later["logs"] = logs
            self._final(
                run,
                lambda: self.api.release_trial(
                    trial.id, lease.id, lease.epoch, classification, op_id=op_id, detail=note, **later
                ),
                "release",
            )

        try:
            try:
                send(bundle, detail, logs)
            except Exception as exc:
                if bundle is None or not _refused(exc):
                    raise
                # The control plane refused the optional log bundle (a corrupt or missing CAS blob,
                # a frame it will not take): the release itself must not fail with it, or the
                # attempt would only end when its lease expires (round 9, C06).
                refusal = exc
                what = _CAS_REPAIR_REASONS.get(str(exc.details.get("reason")))
                if what is not None and run.release_built is not None:
                    log.warning(
                        "trial %s: CAS blob %s of the release bundle %s in the store; uploading it again",
                        trial.id,
                        exc.details.get("digest"),
                        what,
                    )
                    try:
                        self._upload(run, run.release_built, patient=False)
                        send(bundle, detail, logs)
                        return TrialReport(trial.id, trial.attempt, "released", classification, detail)
                    except _Lost:
                        raise
                    except Exception as again:  # whatever it was, the release goes without the logs
                        refusal = again
                why = (
                    f"{refusal.code}: {refusal.message}"
                    if isinstance(refusal, NacraError)
                    else _describe_error(refusal)
                )
                log.warning(
                    "trial %s: the release bundle was refused (%s); releasing without it", trial.id, why
                )
                detail = _with_note(detail, f"(logs not kept: {why[:200]})")
                send(None, detail, "not_kept")
        except _Lost:
            return TrialReport(trial.id, trial.attempt, "lost", detail="lease lost while releasing")
        except Exception as exc:
            log.error("trial %s: release failed (%s); its lease will expire", trial.id, _describe_error(exc))
            return TrialReport(trial.id, trial.attempt, "error", classification, detail)
        return TrialReport(trial.id, trial.attempt, "released", classification, detail)
