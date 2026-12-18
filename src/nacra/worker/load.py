"""The worker's live load, sent with each lease poll (``LeaseRequest.load``) for placement.

Read from Linux's ``/proc``: ``MemAvailable`` (``/proc/meminfo``), memory pressure (PSI,
``/proc/pressure/memory``: the share of the last 10 s in which some or all tasks stalled on memory)
and the share of CPU time spent idle since the previous read (``/proc/stat``; unknown on the first
read). A file that is missing or unreadable leaves its fields ``None``; a host with none of them
(macOS, a kernel without PSI and no ``/proc``) reports no load at all. Values are clamped into the
ranges ``HostLoad`` accepts, so a quirk of one kernel never fails a poll.
"""

from __future__ import annotations

import threading
from pathlib import Path

from nacra.core.models import HostLoad
from nacra.core.types import INT64_MAX

__all__ = ["LoadReader"]


class LoadReader:
    """Reads :class:`~nacra.core.models.HostLoad` from ``root`` (``/`` on a real host; a test points
    it at a directory holding ``proc/...`` files). Thread-safe: slots poll concurrently."""

    def __init__(self, root: Path | str = "/") -> None:
        self._root = Path(root)
        self._lock = threading.Lock()
        self._cpu: tuple[int, int] | None = None  # (idle, total) jiffies at the previous read

    def read(self) -> HostLoad | None:
        mem = self._mem_available()
        some, full = self._memory_pressure()
        idle = self._cpu_idle()
        if mem is None and some is None and full is None and idle is None:
            return None
        return HostLoad(
            mem_available_bytes=mem,
            mem_pressure_some_avg10=some,
            mem_pressure_full_avg10=full,
            cpu_idle_frac=idle,
        )

    # ------------------------------------------------------------------------------------ parts

    def _text(self, rel: str) -> str | None:
        try:
            return (self._root / rel).read_text()
        except (OSError, UnicodeDecodeError):
            return None

    def _mem_available(self) -> int | None:
        text = self._text("proc/meminfo")
        for line in (text or "").splitlines():
            if line.startswith("MemAvailable:"):
                parts = line.split()
                try:
                    kib = int(parts[1])
                except (IndexError, ValueError):
                    return None
                return max(0, min(kib * 1024, INT64_MAX))
        return None

    def _memory_pressure(self) -> tuple[float | None, float | None]:
        text = self._text("proc/pressure/memory")
        found: dict[str, float] = {}
        for line in (text or "").splitlines():
            kind, _, rest = line.partition(" ")
            for field in rest.split():
                name, _, value = field.partition("=")
                if name == "avg10":
                    try:
                        number = float(value)
                    except ValueError:
                        break
                    if number == number:  # not NaN
                        found[kind] = max(0.0, min(number, 100.0))
                    break
        return found.get("some"), found.get("full")

    def _cpu_idle(self) -> float | None:
        text = self._text("proc/stat")
        line = next((ln for ln in (text or "").splitlines() if ln.startswith("cpu ")), None)
        if line is None:
            return None
        try:
            # user nice system idle iowait irq softirq steal (guest time is already in user/nice)
            ticks = [int(v) for v in line.split()[1:9]]
        except ValueError:
            return None
        if len(ticks) < 5:
            return None
        idle, total = ticks[3] + ticks[4], sum(ticks)
        with self._lock:
            previous, self._cpu = self._cpu, (idle, total)
        if previous is None:
            return None
        d_idle, d_total = idle - previous[0], total - previous[1]
        if d_total <= 0 or d_idle < 0:
            return None
        return max(0.0, min(d_idle / d_total, 1.0))
