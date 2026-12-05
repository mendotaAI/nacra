from __future__ import annotations

import pytest

from nacra.core.errors import InvalidRequest
from nacra.core.ids import (
    IdPrefix,
    check_op_id,
    digest_bytes,
    digest_json,
    is_digest,
    is_ulid,
    make_op_id,
    new_id,
    new_ulid,
    parse_decision_id,
    parse_id,
)


def test_ulids_are_monotonic_and_valid() -> None:
    ids = [new_ulid() for _ in range(2000)]
    assert all(is_ulid(u) for u in ids)
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)


def test_entity_ids_round_trip() -> None:
    tid = new_id(IdPrefix.TRIAL)
    prefix, ulid = parse_id(tid)
    assert prefix == "tr" and is_ulid(ulid)
    with pytest.raises(ValueError):
        parse_id("tr-not-an-id")
    assert parse_decision_id("D-12") == 12


def test_op_ids_derive_from_intent_and_inputs() -> None:
    a = make_op_id("trial.cancel", ["tr_1", "tr_2"], "duplicate")
    b = make_op_id("trial.cancel", ["tr_1", "tr_2"], "duplicate")
    c = make_op_id("trial.cancel", ["tr_1"], "duplicate")
    assert a == b != c
    assert a.startswith("trial.cancel:")
    assert check_op_id(a).warning is None
    with pytest.raises(InvalidRequest):
        make_op_id("Trial Cancel", "x")
    with pytest.raises(InvalidRequest):
        make_op_id("trial.cancel")


def test_op_id_without_intent_is_accepted_with_warning() -> None:
    info = check_op_id("0f3a9c")
    assert info.intent is None and info.warning
    assert "'<intent>:<hash of the inputs" in info.warning and "make_op_id" not in info.warning  # C60
    with pytest.raises(InvalidRequest):
        check_op_id("")


def test_digests() -> None:
    d = digest_bytes(b"hello")
    assert is_digest(d)
    assert digest_json({"b": 1, "a": [1, 2]}) == digest_json({"a": [1, 2], "b": 1})


def test_clock_format_and_parse_match_canonical_utc() -> None:
    from datetime import UTC, datetime, timedelta, timezone

    from nacra.core.clock import format_ts, human_ts, parse_ts

    for dt in (
        datetime(1, 1, 1, 0, 0, 0, 0, tzinfo=UTC),
        datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=UTC),
        datetime(2026, 12, 31, 23, 59, 59, 999999, tzinfo=timezone(timedelta(hours=8))),
        datetime(9999, 12, 31, 18, 59, 59, 0, tzinfo=timezone(timedelta(hours=-5))),
    ):
        assert format_ts(dt) == dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        assert human_ts(dt) == dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        assert human_ts(format_ts(dt)) == dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        assert parse_ts(format_ts(dt)) == dt.astimezone(UTC)
    with pytest.raises(ValueError, match="naive"):
        format_ts(datetime(2026, 1, 1))
    with pytest.raises(ValueError, match="naive"):
        human_ts(datetime(2026, 1, 1))
    with pytest.raises(ValueError, match="timezone"):
        parse_ts("2026-01-01T00:00:00")
