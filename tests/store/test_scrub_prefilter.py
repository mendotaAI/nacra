"""The RE2 prefilter in :mod:`nacra.store.scrub` must never miss what the pure-Python scan finds."""

from __future__ import annotations

import pytest

from nacra.store.scrub import EXTENDED_PATTERNS, CanaryScrubber


def test_re2_prefilters_miss_nothing_the_pure_python_scan_finds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every built-in pattern, with each byte value written over or inserted at each position, is
    found by the RE2 prefilter path exactly when the pure-Python fallback finds it (an RE2 class
    that differs from Python's, like ``\\s`` without the vertical tab, would show up here)."""
    from nacra.store import scrub as scrub_module

    fast = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    monkeypatch.setattr(scrub_module, "_re2", None)
    slow = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    monkeypatch.undo()
    a = b"AbCdEf1234567890GhIjKlMnOpQrStUvWxYz0123456789abcdefghij"
    samples = [
        b"x sk-ant-" + a[:30],
        b"x sk-or-v1-" + a[:40],
        b"x sk-proj-" + a[:40],
        b"x sk-" + a[:40],
        b"x ya29." + a[:30],
        b"x 1//0" + a[:40],
        b"x AIza" + a[:35] + b" ",
        b'{"refresh_token": "' + a[:20] + b'"}',
        b"x AKIA" + b"ABCDEFGHIJKLMNOP" + b" ",  # split so secret scanners skip the fake key
        b"x ghp_" + a[:40],
        b"x github_pat_" + a[:30],
        b"x xoxb-123456-abcdef",
        b"Authorization: Bearer " + a[:30],
        b"-----BEGIN RSA PRIVATE KEY-----\n" + a[:50] + b"\n",
        b"x eyJ" + a[:12] + b".eyJ" + a[:12] + b"." + a[:12],
    ]

    def rules(scrubber: CanaryScrubber, data: bytes) -> list[str]:
        return sorted(f.rule for f in scrubber.scan_bytes(data, []))

    assert all(rules(fast, s) for s in samples)
    missed: list[bytes] = []
    for sample in samples:
        for pos in range(len(sample)):
            for byte in range(256):
                for data in (
                    sample[:pos] + bytes([byte]) + sample[pos + 1 :],
                    sample[:pos] + bytes([byte]) + sample[pos:],
                ):
                    if rules(fast, data) != rules(slow, data):
                        missed.append(data)
    assert missed == []
