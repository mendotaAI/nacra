"""A trial's peak memory, measured by the worker while its adapter runs (``resources.mem_peak_bytes``).

Two sources, added up (Linux; elsewhere nothing is measured):

* **Processes.** Every ``interval_s`` the summed resident memory (``/proc/<pid>/statm``) of the
  adapter's root processes (:meth:`Adapter.root_pids`) and all their descendants (by ``PPid`` in
  ``/proc/<pid>/stat``); the largest sum is kept.
* **Containers.** Every ``container_interval_s`` the trial's containers (label
  ``nacra.trial=<id>``, as :class:`~nacra.adapters.process.ContainerReaper` finds them) are mapped
  to their cgroup v2 (``/proc/<container pid>/cgroup``), whose ``memory.peak`` is the container's own
  exact peak; the per-container peaks are added up. Containers run under the runtime's daemon, not
  under the worker, so the process sum never counts them twice.

The measured peak is the worker's own record: a program's metric of that name is moved aside
(:data:`PEAK_METRIC`). Nothing here raises: a sample that cannot be read is skipped.
"""

from __future__ import annotations

import os
import subprocess
import threading
from collections.abc import Callable, Sequence
from pathlib import Path

__all__ = ["CONTAINER_INTERVAL_S", "PEAK_METRIC", "SAMPLE_INTERVAL_S", "PeakMemory"]

SAMPLE_INTERVAL_S = 2.0
"""Seconds between samples of the trial's processes."""
CONTAINER_INTERVAL_S = 10.0
"""Seconds between samples of the trial's containers (each one asks the container runtime)."""

PEAK_METRIC = "resources.mem_peak_bytes"
"""The outcome metric holding the trial's measured peak memory in bytes."""

_LABEL = "nacra.trial"


class PeakMemory:
    """Samples one trial's memory in a background thread between :meth:`start` and :meth:`stop`."""

    def __init__(
        self,
        trial_id: str,
        roots: Callable[[], Sequence[int]],
        *,
        runtimes: Sequence[str] = (),
        interval_s: float | None = None,
        container_interval_s: float | None = None,
        proc: Path | str = "/proc",
        cgroup_root: Path | str = "/sys/fs/cgroup",
        runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        self.trial_id = trial_id
        self._roots = roots
        self._runtimes = [r for r in runtimes if r]
        self._interval_s = SAMPLE_INTERVAL_S if interval_s is None else interval_s
        self._container_interval_s = (
            CONTAINER_INTERVAL_S if container_interval_s is None else container_interval_s
        )
        self._proc = Path(proc)
        self._cgroup_root = Path(cgroup_root)
        self._runner = runner
        self._page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._process_peak: int | None = None
        self._container_peaks: dict[str, int] = {}  # container id -> its cgroup's memory.peak
        self._cgroups: dict[str, Path] = {}  # container id -> its cgroup directory

    # ------------------------------------------------------------------------------- lifecycle

    def start(self) -> None:
        if not self._proc.is_dir():  # not Linux: nothing to measure
            return
        self._thread = threading.Thread(target=self._loop, name=f"memwatch-{self.trial_id}", daemon=True)
        self._thread.start()

    def stop(self) -> int | None:
        """Stop sampling (one last sample first) and return the peak in bytes, ``None`` if nothing
        was measured."""
        if self._thread is not None:
            self._stop.set()
            self._thread.join(timeout=30)
            self._thread = None
        return self.peak()

    def peak(self) -> int | None:
        containers = sum(self._container_peaks.values()) if self._container_peaks else None
        values = [v for v in (self._process_peak, containers) if v is not None]
        # the containers run under the runtime's daemon, apart from the process tree: the host holds
        # both, so their peaks add up (an upper bound when they peak at different times)
        return sum(values) if values else None

    def _loop(self) -> None:
        next_containers = 0.0
        elapsed = 0.0
        while True:
            self.sample_processes()
            if self._runtimes and elapsed >= next_containers:
                self.sample_containers()
                next_containers = elapsed + self._container_interval_s
            if self._stop.wait(self._interval_s):
                self.sample_processes()
                if self._runtimes:
                    self.sample_containers()
                return
            elapsed += self._interval_s

    # ------------------------------------------------------------------------------- processes

    def sample_processes(self) -> None:
        roots = set(self._safe_roots())
        if not roots:
            return
        children: dict[int, list[int]] = {}
        try:
            entries = [e for e in os.listdir(self._proc) if e.isdigit()]
        except OSError:
            return
        for entry in entries:
            ppid = self._ppid(int(entry))
            if ppid is not None:
                children.setdefault(ppid, []).append(int(entry))
        total, seen, stack = 0, set(), list(roots)
        while stack:
            pid = stack.pop()
            if pid in seen:
                continue
            seen.add(pid)
            total += self._rss(pid)
            stack.extend(children.get(pid, ()))
        if total and (self._process_peak is None or total > self._process_peak):
            self._process_peak = total

    def _safe_roots(self) -> list[int]:
        try:
            return [int(p) for p in self._roots() if p and int(p) > 0]
        except Exception:  # an adapter that is shutting down
            return []

    def _ppid(self, pid: int) -> int | None:
        try:
            text = (self._proc / str(pid) / "stat").read_text()
        except (OSError, UnicodeDecodeError):
            return None
        # "pid (comm) state ppid ...": comm may hold spaces and parentheses, so split after the last ")"
        rest = text.rpartition(")")[2].split()
        try:
            return int(rest[1])
        except (IndexError, ValueError):
            return None

    def _rss(self, pid: int) -> int:
        try:
            fields = (self._proc / str(pid) / "statm").read_text().split()
            return int(fields[1]) * self._page
        except (OSError, UnicodeDecodeError, IndexError, ValueError):
            return 0

    # ------------------------------------------------------------------------------ containers

    def sample_containers(self) -> None:
        for runtime in self._runtimes:
            for cid in self._labelled(runtime):
                cgroup = self._cgroups.get(cid) or self._cgroup_of(runtime, cid)
                if cgroup is None:
                    continue
                self._cgroups[cid] = cgroup
                peak = self._read_int(cgroup / "memory.peak")
                if peak is None:  # kernels before 5.19: the current usage is the best sample
                    peak = self._read_int(cgroup / "memory.current")
                if peak is not None and peak > self._container_peaks.get(cid, 0):
                    self._container_peaks[cid] = peak

    def _run(self, argv: list[str]) -> str | None:
        try:
            done = self._runner(argv, capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        return done.stdout if done.returncode == 0 else None

    def _labelled(self, runtime: str) -> list[str]:
        out = self._run([runtime, "ps", "-q", "--no-trunc", "--filter", f"label={_LABEL}={self.trial_id}"])
        return [line.strip() for line in (out or "").splitlines() if line.strip()]

    def _cgroup_of(self, runtime: str, cid: str) -> Path | None:
        out = self._run([runtime, "inspect", "--format", "{{.State.Pid}}", cid])
        try:
            pid = int((out or "").strip())
        except ValueError:
            return None
        if pid <= 0:
            return None
        try:
            lines = (self._proc / str(pid) / "cgroup").read_text().splitlines()
        except (OSError, UnicodeDecodeError):
            return None
        for line in lines:
            if line.startswith("0::"):  # the cgroup v2 entry
                path = (self._cgroup_root / line[3:].lstrip("/")).resolve()
                if path.is_relative_to(self._cgroup_root.resolve()):
                    return path
        return None

    @staticmethod
    def _read_int(path: Path) -> int | None:
        try:
            return int(path.read_text().strip())
        except (OSError, UnicodeDecodeError, ValueError):
            return None
