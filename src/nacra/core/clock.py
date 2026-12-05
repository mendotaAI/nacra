"""Time helpers. Every timestamp in Nacra is timezone-aware UTC.

Modules that deal with TTLs (leases, plans, cooldowns) take a :class:`Clock` so tests can use
:class:`FakeClock` instead of sleeping.
"""

from __future__ import annotations

import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Protocol, runtime_checkable

__all__ = ["Clock", "FakeClock", "SystemClock", "format_ts", "human_ts", "parse_ts", "utcnow"]


def utcnow() -> datetime:
    """Current time as an aware UTC datetime."""
    return datetime.now(UTC)


def format_ts(dt: datetime) -> str:
    """Canonical text form used in hashes and on the wire: ``2026-01-02T03:04:05.123456Z``.

    Naive datetimes are rejected so a local time can never be hashed by mistake.
    """
    if dt.tzinfo is None:
        raise ValueError("naive datetime; Nacra timestamps must be timezone-aware UTC")
    utc = dt if dt.tzinfo is UTC else dt.astimezone(UTC)
    return utc.isoformat(timespec="microseconds")[:-6] + "Z"


def human_ts(value: datetime | str) -> str:
    """The text form people read (CLI tables and messages, ``brief`` summaries):
    ``2026-01-02T03:04:05Z``, UTC to the second. ``value`` may be a stored :func:`format_ts` string.
    Wire values and hashed data keep :func:`format_ts` (round 11, C26)."""
    dt = parse_ts(value) if isinstance(value, str) else value
    if dt.tzinfo is None:
        raise ValueError("naive datetime; Nacra timestamps must be timezone-aware UTC")
    utc = dt if dt.tzinfo is UTC else dt.astimezone(UTC)
    return utc.isoformat(timespec="seconds")[:-6] + "Z"


def parse_ts(text: str) -> datetime:
    """Inverse of :func:`format_ts`; also accepts any ISO 8601 string with an offset."""
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError(f"timestamp without timezone: {text!r}")
    return dt if dt.tzinfo is UTC else dt.astimezone(UTC)


@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime:
        """Aware UTC wall-clock time."""
        ...

    def monotonic(self) -> float:
        """Seconds from an arbitrary origin; never goes backwards."""
        ...


class SystemClock:
    def now(self) -> datetime:
        return utcnow()

    def monotonic(self) -> float:
        return time.monotonic()


class FakeClock:
    """Deterministic clock for tests: time only moves when :meth:`advance` is called."""

    def __init__(self, start: datetime | None = None) -> None:
        self._now = start or datetime(2026, 1, 1, tzinfo=UTC)
        if self._now.tzinfo is None:
            raise ValueError("FakeClock start must be timezone-aware")
        self._mono = 0.0
        self._lock = threading.Lock()

    def now(self) -> datetime:
        with self._lock:
            return self._now

    def monotonic(self) -> float:
        with self._lock:
            return self._mono

    def advance(self, seconds: float) -> datetime:
        if seconds < 0:
            raise ValueError("FakeClock cannot go backwards")
        with self._lock:
            self._now += timedelta(seconds=seconds)
            self._mono += seconds
            return self._now
