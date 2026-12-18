"""Ownership of child processes and containers: kill only what this worker started.

Every adapter program and every ``command`` child runs in its own session, so it leads a fresh
process group. :class:`ManagedProcess` remembers that group and the PIDs it has seen; termination
signals the group and then any remaining descendants found by walking parent links in ``/proc``
(processes that called ``setsid`` leave the group but are still our descendants). Nothing is ever
killed by name or command-line pattern.

On Linux each program runs under a per-trial supervisor (:mod:`nacra.adapters._supervisor`, a
stdlib-only script started with ``python -I -S`` and the fixed :data:`SUPERVISOR_ENV`, never the
worker's environment), which is the session leader the worker manages:
it is a child subreaper (``PR_SET_CHILD_SUBREAPER``), so a descendant that double-forks or calls
``setsid`` and loses its parent is re-parented to it and stays its descendant. When the worker dies
(its control pipe reaches end of file, or the parent-death signal ``PR_SET_PDEATHSIG`` arrives),
when :meth:`ManagedProcess.kill` closes that pipe, and when the program exits, the supervisor
SIGKILLs and reaps every descendant and exits, so no descendant outlives the attempt or the worker.
It ignores the signals the worker sends to the group (they reach the program) and exits with the
program's status; a program that cannot be executed raises ``OSError`` as with ``Popen``. Without
the supervisor (``supervise=False``) the child itself is made a subreaper with a parent-death
``SIGKILL``. A worker process that is itself a child subreaper (:func:`become_subreaper`) adopts
what survives a leader; :func:`reap_adopted` kills and reaps those leftovers (children in another
session that are not leaders it still manages).

A :class:`ProcessJournal` records, for one trial attempt, every process its children started (PID,
``/proc`` start time, process group) in a JSON file next to the attempt. :func:`kill_recorded` reads
such a file after a worker crash and kills the recorded processes that still run, matching each by
PID *and* start time (a reused PID is never touched), plus their descendants (a backstop for a
supervisor that was itself SIGKILLed: together with its worker, what the program started runs until
a worker starts on that work dir and calls it). Elsewhere than Linux there is no supervisor, only
process groups are signalled and nothing is recorded (best effort).

Containers are removed by the exact label ``nacra.trial=<trial id>`` (:class:`ContainerReaper`),
using the runtimes found on this host (``docker``, ``podman``). Adapters apply it to the containers
they start: an RPC adapter from ``PrepareParams.labels``; the Harbor adapter, whose containers
Harbor starts, through labelling wrappers of those runtimes' CLIs on Harbor's ``PATH``
(:mod:`nacra.adapters._runtime_shim`); a ``command`` trial's own containers carry it only when
its program or ``worker.command_sandbox`` puts it there (``NACRA_CONTAINER_LABEL``).
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

__all__ = [
    "ATTEMPT_LABEL",
    "DEFAULT_CAPTURE_MAX_BYTES",
    "TRIAL_LABEL",
    "BoundedLog",
    "ContainerReaper",
    "ManagedProcess",
    "OutputCapture",
    "ProcessJournal",
    "become_subreaper",
    "descendants",
    "kill_recorded",
    "reap_adopted",
    "recording_processes",
    "supervisor_available",
    "trial_labels",
]

log = logging.getLogger("nacra.adapters.process")

TRIAL_LABEL = "nacra.trial"
ATTEMPT_LABEL = "nacra.attempt"
_POSIX = os.name == "posix"
_LINUX = sys.platform.startswith("linux")
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_COMPOSE_PROJECT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,127}$")  # compose's own project-name rule
_COMPOSE_LABEL = "com.docker.compose.project"
_PROC = Path("/proc")
_PR_SET_PDEATHSIG = 1
_PR_SET_CHILD_SUBREAPER = 36
_PR_GET_CHILD_SUBREAPER = 37


def trial_labels(trial_id: str, attempt: int) -> dict[str, str]:
    """Container labels for one trial attempt."""
    return {TRIAL_LABEL: trial_id, ATTEMPT_LABEL: str(attempt)}


# ------------------------------------------------------------------------------------- /proc


@dataclass(frozen=True)
class _Stat:
    state: str
    ppid: int
    pgrp: int
    sid: int
    start: int  # clock ticks after boot (field 22 of /proc/<pid>/stat)


def _parse_stat(text: str) -> _Stat | None:
    # comm (field 2) may contain spaces and parentheses; the other fields follow the last ')'.
    try:
        rest = text.rsplit(")", 1)[1].split()
        return _Stat(rest[0], int(rest[1]), int(rest[2]), int(rest[3]), int(rest[19]))
    except (IndexError, ValueError):
        return None


def _proc_stat(pid: int, proc_root: Path = _PROC) -> _Stat | None:
    try:
        return _parse_stat((proc_root / str(pid) / "stat").read_text())
    except OSError:
        return None


def _scan(proc_root: Path = _PROC) -> dict[int, _Stat]:
    found: dict[int, _Stat] = {}
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return found
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            st = _parse_stat((entry / "stat").read_text())
        except OSError:
            continue
        if st is not None:
            found[int(entry.name)] = st
    return found


def _children_map(proc_root: Path = _PROC, stats: Mapping[int, _Stat] | None = None) -> dict[int, list[int]]:
    children: dict[int, list[int]] = {}
    for pid, st in (stats if stats is not None else _scan(proc_root)).items():
        children.setdefault(st.ppid, []).append(pid)
    return children


def _walk(children: Mapping[int, list[int]], pid: int) -> set[int]:
    found: set[int] = set()
    stack = list(children.get(pid, []))
    while stack:
        child = stack.pop()
        if child in found:
            continue
        found.add(child)
        stack.extend(children.get(child, []))
    return found


def descendants(pid: int, *, proc_root: Path = _PROC) -> set[int]:
    """PIDs whose parent chain leads to ``pid`` (Linux ``/proc``; empty elsewhere)."""
    if not proc_root.is_dir():
        return set()
    return _walk(_children_map(proc_root), pid)


def _boot_id(proc_root: Path = _PROC) -> str | None:
    try:
        return (proc_root / "sys" / "kernel" / "random" / "boot_id").read_text().strip() or None
    except OSError:
        return None


# ------------------------------------------------------------------------------- containment


def _load_prctl(*, release_gil: bool) -> Callable[..., int] | None:
    if not _LINUX:
        return None
    try:
        import ctypes

        lib = ctypes.CDLL(None, use_errno=True) if release_gil else ctypes.PyDLL(None)
        fn = lib.prctl
        fn.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        fn.restype = ctypes.c_int
        return fn  # type: ignore[no-any-return]
    except (OSError, AttributeError):
        return None


# Resolved once in the parent: the function that runs between fork and exec loads nothing.
_CHILD_PRCTL = _load_prctl(release_gil=False)

_SUPERVISOR = Path(__file__).with_name("_supervisor.py")
# The parent-death signal of a supervisor: a real-time signal no worker sends to a trial's group.
_SUPERVISOR_DEATHSIG = int(signal.SIGRTMAX) - 2 if _LINUX and hasattr(signal, "SIGRTMAX") else 0
SUPERVISOR_START_S = 60.0
"""How long a supervisor may take to start the program and report it."""
SUPERVISOR_STOP_S = 5.0
"""How long :meth:`ManagedProcess.kill` waits for a supervisor to kill and reap the trial."""
SUPERVISOR_ENV: Mapping[str, str] = {}
"""The whole environment of a supervisor's interpreter: constants only, never the worker's. A trial
is the supervisor's child and runs as the same OS user, and an executed process's starting
environment stays readable in ``/proc/<pid>/environ``; ``python -I -S`` with an absolute
``sys.executable`` needs no variable. The program's own environment reaches it through a descriptor
(:func:`_env_fd`)."""


def _env_blob(env: Mapping[str, str]) -> bytes:
    """``env`` for the supervisor: the length of the rest as a decimal line, then NUL-separated
    ``KEY=VALUE`` entries (so a feed cut short is detected); ``ValueError`` for what ``Popen``
    refuses."""
    entries: list[bytes] = []
    for key, value in env.items():
        k, v = os.fsencode(key), os.fsencode(value)
        if not k or b"=" in k:
            raise ValueError(f"illegal environment variable name {key!r}")
        if b"\0" in k or b"\0" in v:
            raise ValueError("embedded null byte")
        entries.append(k + b"=" + v)
    body = b"\0".join(entries)
    return str(len(body)).encode() + b"\n" + body


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _env_fd(env: Mapping[str, str]) -> tuple[int, Callable[[], None] | None]:
    """A descriptor the supervisor reads the program's environment from, and what to call once the
    supervisor started (``None`` for an anonymous memory file, which already holds it all; for a
    pipe, a writer thread that feeds it). The environment never reaches the supervisor's own
    interpreter, nor any file on disk."""
    blob = _env_blob(env)
    memfd = getattr(os, "memfd_create", None)
    if memfd is not None:
        try:
            fd = memfd("nacra-env", getattr(os, "MFD_CLOEXEC", 1))
        except OSError:
            pass
        else:
            try:
                _write_all(fd, blob)
                os.lseek(fd, 0, os.SEEK_SET)
            except BaseException:
                os.close(fd)
                raise
            return fd, None
    r, w = os.pipe()

    def feed() -> None:
        try:
            _write_all(w, blob)
        except OSError:  # the supervisor exited before reading it
            pass
        finally:
            os.close(w)

    def start() -> None:
        try:
            threading.Thread(target=feed, name="nacra-supervisor-env", daemon=True).start()
        except BaseException:
            os.close(w)  # the supervisor sees a short feed and exits
            raise

    return r, start


def _contain_preexec(parent: int, deathsig: int | None = None) -> Callable[[], None] | None:
    """The function run in a new child before it executes: subreaper, and ``deathsig`` (SIGKILL by
    default) when the worker thread that started it dies (exits at once if the worker died before
    that was armed)."""
    prctl = _CHILD_PRCTL
    if prctl is None:
        return None
    sig = int(signal.SIGKILL) if deathsig is None else deathsig

    def preexec() -> None:
        prctl(_PR_SET_PDEATHSIG, sig, 0, 0, 0)
        prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
        if os.getppid() != parent:
            os._exit(127)

    return preexec


def supervisor_available() -> bool:
    """Whether :class:`ManagedProcess` can run programs under the per-trial supervisor (Linux, a
    known interpreter and ``prctl``)."""
    return (
        _LINUX
        and _CHILD_PRCTL is not None
        and _SUPERVISOR_DEATHSIG > 0
        and bool(sys.executable)
        and _SUPERVISOR.is_file()
    )


def _read_status(fd: int, timeout_s: float) -> tuple[str, bytes]:
    """The supervisor's first status line (``P<pid>`` or ``E<errno>``), or ``""`` (EOF, timeout),
    and what was read after it (the ``X<code>`` record of a program that already ended)."""
    import select

    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    data = b""
    deadline = time.monotonic() + timeout_s
    while b"\n" not in data:
        left = deadline - time.monotonic()
        if left <= 0 or not poller.poll(left * 1000):
            return "", b""
        chunk = os.read(fd, 64)
        if not chunk:
            break
        data += chunk
    line, _, rest = data.partition(b"\n")
    return line.decode(errors="replace").strip(), rest


def become_subreaper() -> bool:
    """Make this process a child subreaper (Linux ``PR_SET_CHILD_SUBREAPER``, no privileges): a
    process that outlives the trial leader that started it is re-parented here instead of to init,
    where :func:`reap_adopted` finds it. Returns whether it took effect."""
    prctl = _load_prctl(release_gil=True)
    return prctl is not None and prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0


def _is_subreaper() -> bool:
    if not _LINUX:
        return False
    try:
        import ctypes

        fn = ctypes.CDLL(None, use_errno=True).prctl
        flag = ctypes.c_int(0)
        return int(fn(_PR_GET_CHILD_SUBREAPER, ctypes.byref(flag), 0, 0, 0)) == 0 and flag.value == 1
    except (OSError, AttributeError):
        return False


# Children this process started as ManagedProcess leaders and has not reaped yet. Starting a child
# and recording it happen under the lock, so reap_adopted never takes a new leader for a leftover.
_REGISTRY_LOCK = threading.Lock()
_LIVE: dict[int, ManagedProcess] = {}
_CONTEXT = threading.local()


def reap_adopted(*, proc_root: Path = _PROC) -> list[int]:
    """In a worker that is a child subreaper: SIGKILL and reap the processes it adopted.

    Those are its children in another session than its own that are not leaders it still
    manages. Trial leaders run in their own sessions and are managed until reaped; anything else in
    such a session became the worker's child only because the leader above it exited, so it is a
    leftover of a trial whose run already ended. Does nothing unless this process is a subreaper.
    Returns the PIDs killed or reaped."""
    if not _LINUX or not _is_subreaper():
        return []
    me, my_sid = os.getpid(), os.getsid(0)
    handled: list[int] = []
    for _ in range(5):  # killing one may orphan its own children onto us: repeat a few rounds
        with _REGISTRY_LOCK:
            managed = {pid for pid, proc in _LIVE.items() if proc.popen.returncode is None}
            adopted = [
                pid
                for pid, st in _scan(proc_root).items()
                if st.ppid == me and st.sid != my_sid and pid not in managed
            ]
        if not adopted:
            break
        for pid in adopted:
            _signal_pid(pid, signal.SIGKILL)
        deadline = time.monotonic() + 2.0
        pending = set(adopted)
        while pending and time.monotonic() < deadline:
            for pid in list(pending):
                try:
                    done, _ = os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    done = pid
                if done:
                    pending.discard(pid)
            if pending:
                time.sleep(0.01)
        handled += adopted
    if handled:
        log.info("killed and reaped %d process(es) left behind by finished trials", len(handled))
    return handled


# ------------------------------------------------------------------------------------ journal


class ProcessJournal:
    """Records the processes of one trial attempt in a JSON file, so a worker restarted after a
    crash can kill what is still running (:func:`kill_recorded`).

    Every :class:`ManagedProcess` started in this thread inside :func:`recording_processes` is
    added; a background thread snapshots their descendants every ``interval_s`` (which also lets
    the process signal descendants that left its tree since) and rewrites the file when new ones
    appeared. Each entry is a PID with its ``/proc`` start time and process group."""

    def __init__(self, path: Path, *, interval_s: float = 1.0, proc_root: Path = _PROC) -> None:
        self.path = path
        self.interval_s = interval_s
        self._proc_root = proc_root
        self._lock = threading.Lock()
        self._procs: list[ManagedProcess] = []
        self._entries: dict[int, dict[str, int | None]] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._boot = _boot_id(proc_root)

    def add(self, proc: ManagedProcess) -> None:
        with self._lock:
            self._procs.append(proc)
            start = self._thread is None and not self._stop.is_set()
            if start:
                self._thread = threading.Thread(target=self._loop, name="process-journal", daemon=True)
        self._note({proc.pid})
        if start and self._thread is not None:
            self._thread.start()

    def _note(self, pids: set[int]) -> None:
        changed = False
        with self._lock:
            for pid in sorted(pids - set(self._entries)):
                st = _proc_stat(pid, self._proc_root)
                self._entries[pid] = {
                    "pid": pid,
                    "start": st.start if st else None,
                    "pgid": st.pgrp if st else None,
                }
                changed = True
            if changed:
                self._save()

    def _save(self) -> None:
        data = {"boot_id": self._boot, "processes": [self._entries[p] for p in sorted(self._entries)]}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps(data, separators=(",", ":")) + "\n", encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning("cannot record trial processes in %s: %s", self.path, type(exc).__name__)

    def refresh(self) -> None:
        """Snapshot the descendants of every live recorded process (one ``/proc`` scan)."""
        with self._lock:
            procs = [p for p in self._procs if p.alive()]
        if not procs or not self._proc_root.is_dir():
            return
        children = _children_map(self._proc_root)
        found: set[int] = set()
        for proc in procs:
            found |= proc.remember(_walk(children, proc.pid))
        self._note(found)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval_s):
            try:
                self.refresh()
            except Exception:  # the journal must never break the trial
                log.debug("process snapshot failed", exc_info=True)

    def close(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)

    def kill_survivors(self) -> list[int]:
        """Kill every recorded process that still runs (the attempt is over)."""
        return kill_recorded(self.path, proc_root=self._proc_root)


@contextlib.contextmanager
def recording_processes(journal: ProcessJournal | None) -> Iterator[ProcessJournal | None]:
    """Record every :class:`ManagedProcess` this thread starts in ``journal`` (``None``: no-op)."""
    previous = getattr(_CONTEXT, "journal", None)
    _CONTEXT.journal = journal
    try:
        yield journal
    finally:
        _CONTEXT.journal = previous


def kill_recorded(path: Path, *, proc_root: Path = _PROC) -> list[int]:
    """SIGKILL the processes a :class:`ProcessJournal` file records that still run, and their
    descendants. A recorded PID counts only while its ``/proc`` start time (and the boot) still
    match, so a PID the kernel gave to another process since is never signalled; a recorded
    process group is signalled only while a verified process is still in it. Returns the PIDs
    signalled (empty when the file is missing or unreadable, or off Linux)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict) or not proc_root.is_dir():
        return []
    if data.get("boot_id") is None or data.get("boot_id") != _boot_id(proc_root):
        return []
    me, my_group = os.getpid(), os.getpgrp()
    verified: list[int] = []
    groups: set[int] = set()
    for entry in data.get("processes") or []:
        if not isinstance(entry, dict):
            continue
        pid, start, pgid = entry.get("pid"), entry.get("start"), entry.get("pgid")
        if not isinstance(pid, int) or not isinstance(start, int) or pid <= 1 or pid == me:
            continue
        st = _proc_stat(pid, proc_root)
        if st is None or st.start != start:
            continue
        verified.append(pid)
        if isinstance(pgid, int) and pgid > 1 and st.pgrp == pgid and pgid != my_group:
            groups.add(pgid)
    if not verified:
        return []
    for pid in verified:  # freeze them so none forks while the tree is collected
        _signal_pid(pid, signal.SIGSTOP)
    tree = set(verified)
    children = _children_map(proc_root)
    for pid in verified:
        tree |= _walk(children, pid)
    tree.discard(me)
    for pgid in groups:
        _signal_group(pgid, signal.SIGKILL)
    for pid in tree:
        _signal_pid(pid, signal.SIGKILL)
    log.info("killed %d leftover trial process(es) recorded in %s", len(tree), path)
    return sorted(tree)


def _signal_group(pgid: int, sig: int) -> bool:
    """Signal one process group we created. Refuses our own group and init."""
    if not _POSIX or pgid <= 1 or pgid == os.getpgrp():
        return False
    try:
        os.killpg(pgid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def _signal_pid(pid: int, sig: int) -> None:
    if pid <= 1 or pid == os.getpid():
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.kill(pid, sig)


class ManagedProcess:
    """A child started in its own session; terminated by process group plus recorded descendants.

    ``contain`` (default, Linux only) runs the program under the per-trial supervisor
    (:mod:`nacra.adapters._supervisor`): ``pid`` and ``pgid`` are the supervisor's,
    ``program_pid`` the program's, and the exit status is the program's. The supervisor runs with
    the fixed :data:`SUPERVISOR_ENV` (never the worker's environment, which a trial could read
    through ``/proc/<ppid>/environ``) and makes itself non-dumpable; ``env`` (``os.environ`` when
    ``None``) reaches only the program, through a descriptor the supervisor reads, so a trial's
    ``LD_PRELOAD`` or ``LD_LIBRARY_PATH`` never loads into it. Without the supervisor
    (``supervise=False``, or where it is unavailable) ``contain`` makes the child itself a
    subreaper with a parent-death ``SIGKILL`` (see the module docstring)."""

    def __init__(
        self,
        argv: Sequence[str],
        *,
        cwd: str | Path | None = None,
        env: Mapping[str, str] | None = None,
        stdin: int | IO[Any] | None = subprocess.DEVNULL,
        stdout: int | IO[Any] | None = None,
        stderr: int | IO[Any] | None = None,
        contain: bool = True,
        supervise: bool | None = None,
    ) -> None:
        if not argv:
            raise ValueError("empty argv")
        self.argv = list(argv)
        self._lock = threading.Lock()
        self._control: int | None = None  # write end of the supervisor's control pipe
        self._status_lock = threading.Lock()
        self._status: int | None = None  # read end of the supervisor's status pipe, until reaped
        self._status_data = b""
        self.reported_status: int | None = None
        """The program's status as the supervisor reported it on exit (``Popen.returncode`` form);
        ``None`` until then, and for good when the supervisor was killed before it could."""
        supervised = contain and supervisor_available() if supervise is None else supervise and contain
        argv_run, pass_fds, status_r = self.argv, (), None
        popen_env = dict(env) if env is not None else None
        feed_env: Callable[[], None] | None = None
        if supervised:
            # the program's environment goes through a descriptor, also when it is the worker's own
            # (env=None): the supervisor's interpreter starts with constants only
            ctrl_r, self._control = os.pipe()  # both ends close-on-exec in this process
            status_r, status_w = os.pipe()
            try:
                env_r, feed_env = _env_fd(os.environ if env is None else env)
            except BaseException:  # ValueError for what Popen refuses, like Popen
                for fd in (ctrl_r, status_r, status_w):
                    os.close(fd)
                self._close_control()
                raise
            pass_fds = (ctrl_r, status_w, env_r)
            popen_env = dict(SUPERVISOR_ENV)
            argv_run = [
                sys.executable,
                "-I",
                "-S",
                str(_SUPERVISOR),
                str(ctrl_r),
                str(status_w),
                str(env_r),
                str(os.getpid()),
                str(_SUPERVISOR_DEATHSIG),
                "--",
                *self.argv,
            ]
        preexec = (
            _contain_preexec(os.getpid(), _SUPERVISOR_DEATHSIG if supervised else None) if contain else None
        )
        try:
            with _REGISTRY_LOCK:
                self.popen = subprocess.Popen(
                    argv_run,
                    cwd=str(cwd) if cwd is not None else None,
                    env=popen_env,
                    stdin=stdin,
                    stdout=stdout,
                    stderr=stderr,
                    start_new_session=_POSIX,
                    close_fds=True,
                    pass_fds=pass_fds,
                    preexec_fn=preexec,  # one pre-resolved prctl call per setting, nothing else
                )
                _LIVE[self.popen.pid] = self
        except BaseException:
            self._close_control()
            if status_r is not None:
                os.close(status_r)
            raise
        finally:
            for fd in pass_fds:
                os.close(fd)
            if feed_env is not None:  # a pipe: write the environment (fails fast with no reader)
                feed_env()
        self.pid = self.popen.pid
        self.program_pid = self.pid
        self.supervised = supervised
        if status_r is not None:
            self._await_supervisor(status_r)
        self.pgid: int | None = None
        if _POSIX:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                self.pgid = os.getpgid(self.pid)
        self.started_at = time.monotonic()
        self.known_pids: set[int] = {self.pid, self.program_pid}
        journal = getattr(_CONTEXT, "journal", None)
        if journal is not None:
            journal.add(self)

    def _await_supervisor(self, status_r: int) -> None:
        """Wait for the supervisor to report the program started; raise like ``Popen`` if the
        program could not be executed."""
        try:
            line, rest = _read_status(status_r, SUPERVISOR_START_S)
        except BaseException:
            os.close(status_r)
            raise
        if line.startswith("P") and line[1:].isdigit():
            self.program_pid = int(line[1:])
            with self._status_lock:  # kept open: the supervisor reports the program's exit on it
                self._status, self._status_data = status_r, rest
            return
        os.close(status_r)
        self._close_control()
        if not line.startswith("E"):
            self.popen.kill()
        self._reaped(self.popen.wait())
        err = int(line[1:]) if line[1:].isdigit() else 0
        if err:
            raise OSError(err, os.strerror(err), self.argv[0])
        raise OSError(f"the process supervisor did not start {self.argv[0]!r}")

    def _close_control(self) -> None:
        """Close the supervisor's control pipe: it SIGKILLs and reaps the whole trial and exits."""
        with self._lock:
            fd, self._control = self._control, None
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

    # ----------------------------------------------------------------------------------- state
    def _reaped(self, code: int | None) -> int | None:
        if code is not None:
            with _REGISTRY_LOCK:
                if _LIVE.get(self.popen.pid) is self:
                    del _LIVE[self.popen.pid]
            self._close_control()
            self._read_exit_record()
        return code

    def _read_exit_record(self) -> None:
        """Once the supervisor is reaped: read what it wrote on the status pipe after ``P<pid>``
        (its writer is gone, so this never blocks) and keep the ``X<code>`` record."""
        with self._status_lock:
            fd, self._status = self._status, None
            if fd is None:
                return
            data = self._status_data
            try:
                os.set_blocking(fd, False)
                while chunk := os.read(fd, 256):
                    data += chunk
            except OSError:  # BlockingIOError: a writer we do not know of; what came is enough
                pass
            finally:
                os.close(fd)
            for line in data.decode(errors="replace").splitlines():
                text = line.strip()
                if text.startswith("X") and text[1:].lstrip("-").isdigit():
                    self.reported_status = int(text[1:])

    @property
    def supervisor_lost(self) -> bool:
        """Whether this ran under a supervisor that ended (it was reaped) without reporting the
        program's status: it was killed itself (SIGKILL, the OOM killer), so the status ``wait``
        gave is the supervisor's, and the program may have been cut short at any point."""
        if not self.supervised or self.popen.poll() is None:
            return False
        self._reaped(self.popen.returncode)
        return self.reported_status is None

    @property
    def returncode(self) -> int | None:
        return self._reaped(self.popen.poll())

    def alive(self) -> bool:
        return self._reaped(self.popen.poll()) is None

    def wait(self, timeout: float | None = None) -> int | None:
        """Exit code, or ``None`` if still running after ``timeout`` seconds."""
        try:
            return self._reaped(self.popen.wait(timeout=timeout))
        except subprocess.TimeoutExpired:
            return None

    def remember(self, pids: set[int]) -> set[int]:
        """Add ``pids`` (descendants seen by a caller's scan) to the ones signalled on termination."""
        with self._lock:
            self.known_pids |= pids
        return pids

    def snapshot_descendants(self) -> set[int]:
        """Record the current descendants so they can be signalled even after reparenting."""
        return self.remember(descendants(self.pid))

    # ----------------------------------------------------------------------------- termination
    def signal(self, sig: int) -> None:
        """Send ``sig`` to the process group (and to recorded descendants outside it)."""
        self.snapshot_descendants()
        if self.pgid is not None:
            _signal_group(self.pgid, sig)
        elif self.alive():
            with contextlib.suppress(ProcessLookupError):
                self.popen.send_signal(sig)
        with self._lock:
            pids = set(self.known_pids)
        for pid in pids - {self.pid}:
            if self.pgid is not None and (st := _proc_stat(pid)) is not None and st.pgrp == self.pgid:
                continue  # the group signal reached it: a second SIGINT could abort a graceful stop
            _signal_pid(pid, sig)

    def terminate(self, grace_s: float = 10.0, *, first_signal: int | None = None) -> int | None:
        """Ask nicely (SIGTERM by default), wait ``grace_s``, then SIGKILL everything we own."""
        sig = first_signal if first_signal is not None else signal.SIGTERM
        if self.alive():
            self.signal(sig)
            self.wait(grace_s)
        self.kill()
        return self.returncode

    def kill(self) -> None:
        """SIGKILL the group and every recorded descendant; reap the direct child. A supervisor is
        first asked (by closing its control pipe) to kill and reap every descendant it adopted."""
        kill_sig = getattr(signal, "SIGKILL", signal.SIGTERM)
        if self._control is not None:
            self.snapshot_descendants()
            self._close_control()
            self.wait(SUPERVISOR_STOP_S)
        self.signal(kill_sig)
        if self.alive():
            with contextlib.suppress(ProcessLookupError):
                self.popen.kill()
        self.wait(5.0)


DEFAULT_CAPTURE_MAX_BYTES = 16 * 1024 * 1024
"""Bytes of one captured output stream kept on disk (``worker.capture_max_bytes``)."""


class _HeadAndTail:
    """At most ``max_bytes`` of a stream in ``path``: the first half of the limit is written as it
    arrives; past it, only the last half is kept (in memory, at most that many bytes) and written at
    the end after one marker line naming how many bytes were left out, so the start and the end of
    a long log (the ``stderr_tail`` the classifier reads) both survive. The marker counts toward the
    limit: the kept tail gives up as many bytes as it needs. With ``whole_lines`` (writes that are
    whole lines) no line is ever cut: a line that does not fit goes, whole, to the tail, and the
    tail drops whole lines."""

    def __init__(
        self,
        path: Path,
        max_bytes: int,
        *,
        name: str,
        whole_lines: bool = False,
        marker: Callable[[int, int, str], bytes] | None = None,
    ) -> None:
        if max_bytes < 2:
            raise ValueError("max_bytes must be at least 2")
        self.path = path
        self.name = name
        self.max_bytes = max_bytes
        self.total = 0  # bytes the stream had
        self.omitted = 0  # bytes left out of the file
        self._whole_lines = whole_lines
        self._marker = marker or _marker_line
        self._head_left = max_bytes - max_bytes // 2
        self._tail_max = max_bytes // 2
        self._tail: list[bytes] = []
        self._tail_size = 0
        self._written = 0  # bytes of the head written to the file
        self._file: IO[bytes] = open(path, "ab")  # noqa: SIM115 (closed by _write_end)

    def _keep(self, data: bytes) -> None:
        self.total += len(data)
        if self._head_left > 0:
            if not self._whole_lines or len(data) <= self._head_left:
                head = data[: self._head_left]
                self._file.write(head)
                self._file.flush()
                self._head_left -= len(head)
                self._written += len(head)
                data = data[len(head) :]
            else:
                self._head_left = 0  # the head ends before the first line that does not fit
        if not data:
            return
        self._tail.append(data)
        self._tail_size += len(data)
        self._shrink_tail(self._tail_max)

    def _shrink_tail(self, limit: int) -> None:
        """Leave out the oldest kept bytes until the tail holds at most ``limit`` (whole chunks
        with ``whole_lines``)."""
        while self._tail and self._tail_size > limit:
            first = self._tail[0]
            excess = self._tail_size - limit
            cut = len(first) if self._whole_lines or excess >= len(first) else excess
            self._tail[0] = first[cut:]
            if not self._tail[0]:
                self._tail.pop(0)
            self._tail_size -= cut
            self.omitted += cut

    def _write_end(self) -> None:
        """Write the marker and the kept tail, within the limit, and close the file."""
        with contextlib.suppress(OSError):
            if self.omitted:
                budget = self.max_bytes - self._written
                # the longest marker it can take: one that names the whole tail as left out too
                room = len(self._marker(self.omitted + self._tail_size, self.max_bytes, self.name))
                self._shrink_tail(max(0, budget - room))
                marker = self._marker(self.omitted, self.max_bytes, self.name)
                self._file.write(marker[: budget - self._tail_size])  # cut only below ~200 bytes
            for chunk in self._tail:
                self._file.write(chunk)
            self._file.close()


def _marker_line(omitted: int, limit: int, name: str) -> bytes:
    return (
        f"\n[nacra: {omitted} bytes of {name} omitted here: over the {limit}-byte capture limit "
        "(worker.capture_max_bytes)]\n"
    ).encode()


class OutputCapture(_HeadAndTail):
    """A pipe for a child's stdout or stderr, pumped into ``path`` keeping at most ``max_bytes`` on
    disk, marker line included (the head and the tail around it, see :class:`BoundedLog`). Give
    :attr:`fd` to the child, call :meth:`started` once it runs (the parent's copy of the write end is
    closed), and :meth:`finish` after the child ended."""

    def __init__(
        self, path: Path, max_bytes: int = DEFAULT_CAPTURE_MAX_BYTES, *, name: str = "output"
    ) -> None:
        super().__init__(path, max_bytes, name=name)
        self._stop = threading.Event()
        self._read, self.fd = os.pipe()
        self._thread = threading.Thread(target=self._pump, name=f"capture-{name}", daemon=True)
        self._thread.start()

    def started(self) -> None:
        """Close the parent's write end: the pipe ends when the child's processes close theirs."""
        if self.fd >= 0:
            with contextlib.suppress(OSError):
                os.close(self.fd)
            self.fd = -1

    def _pump(self) -> None:
        import select

        poller = select.poll()  # not select(): a busy worker's descriptors can pass FD_SETSIZE
        poller.register(self._read, select.POLLIN | select.POLLHUP | select.POLLERR)
        try:
            while True:
                if poller.poll(200):
                    data = os.read(self._read, 1 << 16)
                    if not data:
                        break
                    self._keep(data)
                if self._stop.is_set():
                    break
        except OSError as exc:
            log.warning("capturing %s into %s failed: %s", self.name, self.path, type(exc).__name__)
        finally:
            self._write_end()
            with contextlib.suppress(OSError):
                os.close(self._read)

    def finish(self, timeout_s: float = 10.0) -> int:
        """Wait (up to ``timeout_s``) for the child's processes to close the pipe, then write the
        kept tail and close the file. Returns the number of bytes left out."""
        self.started()
        self._thread.join(timeout_s)
        if self._thread.is_alive():  # something still holds the pipe: keep what came so far
            self._stop.set()
            self._thread.join(5.0)
        return self.omitted


class BoundedLog(_HeadAndTail):
    """A log this process writes itself (an adapter's RPC transcript), kept in ``path`` within
    ``max_bytes`` like a captured stream: the first half as it comes, the last half at
    :meth:`close`, around one marker (``marker(omitted, max_bytes, name)``, a line naming what
    was left out). Each :meth:`write` is one whole line, and no line is ever cut. Thread-safe."""

    def __init__(
        self,
        path: Path,
        max_bytes: int = DEFAULT_CAPTURE_MAX_BYTES,
        *,
        name: str = "log",
        marker: Callable[[int, int, str], bytes] | None = None,
    ) -> None:
        super().__init__(path, max_bytes, name=name, whole_lines=True, marker=marker)
        self._lock = threading.Lock()
        self.closed = False

    def write(self, line: bytes) -> None:
        with self._lock:
            if self.closed:
                return
            try:
                self._keep(line)
            except OSError as exc:
                log.warning("writing %s into %s failed: %s", self.name, self.path, type(exc).__name__)

    def close(self) -> int:
        """Write the kept tail and close the file (idempotent). Returns the bytes left out."""
        with self._lock:
            if not self.closed:
                self.closed = True
                self._write_end()
            return self.omitted


Runner = Callable[..., subprocess.CompletedProcess[str]]


class ContainerReaper:
    """Removes containers carrying ``nacra.trial=<id>``, using the runtimes found on this host."""

    def __init__(
        self,
        runtimes: Sequence[str] | None = None,
        *,
        runner: Runner = subprocess.run,
        timeout_s: float = 60.0,
    ) -> None:
        if runtimes is None:
            runtimes = [rt for rt in ("docker", "podman") if shutil.which(rt)]
        self.runtimes = list(runtimes)
        self._run = runner
        self.timeout_s = timeout_s

    def list_labelled(self, trial_id: str) -> dict[str, list[str]]:
        """Container ids per runtime that carry this trial's label (running or stopped)."""
        if not _SAFE_ID.fullmatch(trial_id):
            raise ValueError(f"refusing to filter containers with trial id {trial_id!r}")
        found: dict[str, list[str]] = {}
        for rt in self.runtimes:
            try:
                res = self._run(
                    [rt, "ps", "-aq", "--filter", f"label={TRIAL_LABEL}={trial_id}"],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_s,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                log.warning("cannot list %s containers for %s: %s", rt, trial_id, exc)
                continue
            ids = [line.strip() for line in (res.stdout or "").splitlines() if line.strip()]
            if res.returncode == 0 and ids:
                found[rt] = ids
        return found

    def remove_labelled(self, trial_id: str) -> list[str]:
        """Force-remove this trial's containers; returns the removed ids. Then remove the images built
        for them alone (:meth:`_remove_images`), so a harness that keeps its environment (Harbor's
        ``--no-delete``, ``harness.options.defer_teardown``) leaves no image behind; a shared base
        image is never touched."""
        removed: list[str] = []
        for rt, ids in self.list_labelled(trial_id).items():
            built = self._built_images(rt, ids)
            try:
                res = self._run(
                    [rt, "rm", "-f", *ids],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_s,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                log.warning("cannot remove %s containers for %s: %s", rt, trial_id, exc)
                continue
            if res.returncode == 0:
                removed.extend(ids)
                self._remove_images(rt, built, trial_id)
            else:
                log.warning("%s rm failed for %s (exit %s)", rt, trial_id, res.returncode)
        return removed

    def remove_project_images(self, prefixes: Sequence[str], trial_id: str) -> None:
        """Remove the images compose built for projects named after these prefixes (a project equal to
        one, or starting with ``<prefix>__`` or ``<prefix>-``), when no container is left to find them
        by: a harness that ran ``compose down`` without removing its images (Harbor's ``--no-delete``)
        leaves exactly those. The same tag rule as :meth:`_remove_images` applies, so a shared base
        image is never removed. Prefixes carry the harness's own random trial names."""
        wanted = [p.lower() for p in prefixes if _COMPOSE_PROJECT.fullmatch(p.lower())]
        if not wanted:
            return
        fmt = '{{.Id}} {{index .Config.Labels "' + _COMPOSE_LABEL + '"}}'
        for rt in self.runtimes:
            try:
                res = self._run(
                    [rt, "images", "-q", "--no-trunc", "--filter", f"label={_COMPOSE_LABEL}"],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_s,
                    check=False,
                )
                ids = list(dict.fromkeys(x.strip() for x in (res.stdout or "").splitlines() if x.strip()))
                if res.returncode != 0 or not ids:
                    continue
                info = self._run(
                    [rt, "image", "inspect", "--format", fmt, *ids],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_s,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            built: dict[str, str] = {}
            for line in (info.stdout or "").splitlines():
                image, _, project = line.strip().partition(" ")
                if not image or not _COMPOSE_PROJECT.fullmatch(project):
                    continue
                if any(project == p or project.startswith((f"{p}__", f"{p}-")) for p in wanted):
                    built[image] = project
            self._remove_images(rt, built, trial_id)

    def _built_images(self, rt: str, ids: Sequence[str]) -> dict[str, str]:
        """``{image id: compose project}`` for these containers' images, where they carry a project."""
        fmt = '{{.Image}} {{index .Config.Labels "' + _COMPOSE_LABEL + '"}}'
        try:
            res = self._run(
                [rt, "inspect", "--format", fmt, *ids],
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return {}
        out: dict[str, str] = {}
        for line in (res.stdout or "").splitlines():
            image, _, project = line.strip().partition(" ")
            if image and _COMPOSE_PROJECT.fullmatch(project):
                out[image] = project
        return out

    def _remove_images(self, rt: str, built: Mapping[str, str], trial_id: str) -> None:
        """Remove each image every tag of which names its compose project (``<project>-<service>`` or
        ``<project>_<service>``): compose built it for that project alone. ``rmi`` without ``-f``
        leaves an image that another container still uses."""
        for image, project in built.items():
            try:
                res = self._run(
                    [rt, "image", "inspect", "--format", "{{json .RepoTags}}", image],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_s,
                    check=False,
                )
                tags = json.loads(res.stdout or "null") if res.returncode == 0 else None
            except (OSError, subprocess.TimeoutExpired, ValueError):
                continue
            if not isinstance(tags, list) or not tags:
                continue
            names = [str(t).rsplit(":", 1)[0].rsplit("/", 1)[-1] for t in tags]
            if not all(n.startswith((f"{project}-", f"{project}_")) for n in names):
                continue  # a tag names something else: not this project's own image
            try:
                done = self._run(
                    [rt, "rmi", image], capture_output=True, text=True, timeout=self.timeout_s, check=False
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            if done.returncode != 0:
                log.info("%s rmi of %s for %s left it (exit %s)", rt, image, trial_id, done.returncode)
