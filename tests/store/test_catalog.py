from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from nacra.core.bundle import BundleEntry, BundleIndex, BundleRef, EntryStorage
from nacra.core.errors import InvalidRequest, Unavailable
from nacra.core.ids import digest_bytes
from nacra.core.interfaces import Catalog
from nacra.core.models import (
    AttemptRecord,
    Classification,
    ClassKind,
    Outcome,
    OutcomeStatus,
    Principal,
    Role,
    Trial,
    TrialState,
    Verdict,
    VerdictRecord,
)
from nacra.store.catalog import TABLES, ParquetCatalog

MakeTrial = Callable[..., Trial]
T0 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
WORKER = Principal(user="alice", role=Role.WORKER, host="h_01JD3Z7K2M8Q4W5X6Y7Z8A9B0E")
OWNER = Principal(user="bob", role=Role.OWNER)


@pytest.fixture
def catalog(tmp_path: Path) -> ParquetCatalog:
    return ParquetCatalog(tmp_path / "catalog")


def _ref(trial: str, attempt: int = 1) -> BundleRef:
    return BundleRef(
        trial=trial,
        attempt=attempt,
        key=f"bundles/{trial}/a{attempt}/bundle.tar.zst",
        digest=digest_bytes(f"{trial}{attempt}".encode()),
        size=1234,
        index_digest=digest_bytes(b"i"),
        entries=2,
    )


def _index(trial: str, attempt: int = 1) -> BundleIndex:
    return BundleIndex(
        trial=trial,
        attempt=attempt,
        created_at=T0,
        entries=[
            BundleEntry(
                path="output/big.bin", size=2 << 20, digest=digest_bytes(b"big"), storage=EntryStorage.CAS
            ),
            BundleEntry(path="result.json", size=40, digest=digest_bytes(b"r"), offset=512),
        ],
    )


def _rows(catalog: ParquetCatalog, sql: str) -> list[list[object]]:
    return catalog.query(sql).rows


def test_implements_protocol(catalog: ParquetCatalog) -> None:
    assert isinstance(catalog, Catalog)


def test_empty_catalog_has_typed_views(catalog: ParquetCatalog) -> None:
    for name, spec in TABLES.items():
        result = catalog.query(f"SELECT * FROM {name}")
        assert result.columns == spec.column_names and result.rows == []
    assert catalog.describe()["trials"][0] == ("trial_id", "VARCHAR")


def test_ingest_and_query(catalog: ParquetCatalog, make_trial: MakeTrial) -> None:
    passed = make_trial(
        trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B01", bundle=_ref("tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B01")
    )
    void = make_trial(
        trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B02",
        index=1,
        verdict=Verdict.VOID,
        outcome=Outcome(status=OutcomeStatus.ERROR, reward=0.0, passed=False, metrics={"steps": 3}),
        classification=Classification(kind=ClassKind.VOID, reason="verifier-crash"),
    )
    catalog.ingest(passed, _index(passed.id))
    catalog.ingest(void)
    rows = _rows(
        catalog,
        "SELECT trial_id, verdict, reward, state, launched_by_user, launched_by_session, "
        "harness_kind, bundle_size, committed_at FROM trials ORDER BY trial_id",
    )
    assert rows == [
        [
            passed.id,
            "GENUINE_PASS",
            1.0,
            "committed",
            "alice",
            "ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C",
            "command",
            1234,
            "2026-01-02T03:04:05.000000Z",
        ],
        [
            void.id,
            "VOID",
            None,
            "committed",
            "alice",
            "ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C",
            "command",
            None,
            "2026-01-02T03:04:05.000000Z",
        ],
    ]
    # VOID carries no reward: absent, never 0 -- even though the adapter graded 0.0
    assert _rows(catalog, "SELECT avg(reward), count(reward) FROM trials") == [[1.0, 1]]
    grade = _rows(
        catalog,
        f"SELECT outcome_reward, passed, metrics, class_kind FROM grades WHERE trial_id = '{void.id}'",
    )
    assert grade == [[0.0, False, '{"steps": 3}', "void"]]
    files = _rows(catalog, "SELECT path, size, storage FROM files ORDER BY path")
    assert files == [["output/big.bin", 2 << 20, "cas"], ["result.json", 40, "inline"]]
    assert _rows(catalog, "SELECT count(*) FROM attempts") == [[2]]


def test_latest_ingest_wins_and_first_commit_time_is_kept(
    catalog: ParquetCatalog, make_trial: MakeTrial
) -> None:
    tid = "tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B03"
    catalog.ingest(make_trial(trial_id=tid, state=TrialState.RUNNING, verdict=Verdict.PENDING))
    catalog.ingest(make_trial(trial_id=tid, verdict=Verdict.GENUINE_FAIL, reward=0.0))
    later = T0 + timedelta(hours=1)
    catalog.ingest(make_trial(trial_id=tid, verdict=Verdict.STALE, updated_at=later))
    rows = _rows(catalog, "SELECT verdict, reward, committed_at FROM trials")
    assert rows == [["STALE", None, "2026-01-02T03:04:05.000000Z"]]
    catalog.compact()
    assert _rows(catalog, "SELECT verdict, reward, committed_at FROM trials") == rows
    assert len(list((catalog.root / "trials").glob("part-*.parquet"))) == 1
    catalog.ingest(make_trial(trial_id=tid, verdict=Verdict.PENDING, updated_at=later))
    assert _rows(catalog, "SELECT verdict, committed_at FROM trials") == [
        ["PENDING", "2026-01-02T03:04:05.000000Z"]
    ]


def test_attempt_history(catalog: ParquetCatalog, make_trial: MakeTrial) -> None:
    tid = "tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B04"
    infra = Classification(kind=ClassKind.INFRA, reason="quota", retryable=True)
    history = [
        AttemptRecord(
            attempt=1,
            host="h_01JD3Z7K2M8Q4W5X6Y7Z8A9B0F",
            outcome=Outcome(status=OutcomeStatus.ERROR),
            classification=infra,
            bundle=_ref(tid, 1),
            reason="infra:quota",
            ended_at=T0,
        )
    ]
    trial = make_trial(trial_id=tid, attempt=2, history=history, bundle=_ref(tid, 2))
    catalog.ingest(trial)
    catalog.ingest(trial)  # idempotent
    rows = _rows(catalog, "SELECT attempt, reason, class_kind, class_reason FROM attempts ORDER BY attempt")
    assert rows == [[1, "infra:quota", "infra", "quota"], [2, "committed", "ok", None]]
    assert _rows(catalog, "SELECT attempt, outcome_status FROM grades ORDER BY attempt") == [
        [1, "error"],
        [2, "completed"],
    ]
    running = make_trial(
        trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B05", state=TrialState.RUNNING, verdict=Verdict.PENDING
    )
    catalog.ingest(running)
    assert _rows(catalog, f"SELECT count(*) FROM attempts WHERE trial_id = '{running.id}'") == [[0]]


def test_verdict_history(catalog: ParquetCatalog) -> None:
    tid = "tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B06"
    proposal = VerdictRecord(trial=tid, verdict=Verdict.GENUINE_PASS, reward=1.0, proposed_by=WORKER, at=T0)
    ratified = proposal.model_copy(update={"ratified_by": OWNER, "at": T0 + timedelta(minutes=1)})
    void = VerdictRecord(
        trial=tid,
        verdict=Verdict.VOID,
        previous=Verdict.GENUINE_PASS,
        reason="exploit",
        proposed_by=OWNER,
        ratified_by=OWNER,
        decision="D-3",
        at=T0 + timedelta(minutes=2),
    )
    for rec in (proposal, ratified, ratified, void):
        catalog.record_verdict(rec)
    sql = "SELECT verdict, previous, reward, proposed_by_user, ratified_by_user, decision FROM verdicts"
    with pytest.raises(InvalidRequest, match='quoted: "at"'):
        catalog.query(sql + " ORDER BY at")  # reserved word: the error tells the agent how to fix it
    rows = _rows(catalog, sql + ' ORDER BY "at"')
    assert rows == [
        ["GENUINE_PASS", None, 1.0, "alice", None, None],
        ["GENUINE_PASS", None, 1.0, "alice", "bob", None],
        ["VOID", "GENUINE_PASS", None, "bob", "bob", "D-3"],
    ]


def test_verdict_rows_say_whether_they_are_ratified(catalog: ParquetCatalog, tmp_path: Path) -> None:
    """The verdicts table holds proposals next to ratified verdicts; ``kind`` tells them apart, also
    for parts written before the column existed (round 4: R4-ST-3)."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    tid = "tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B06"
    proposal = VerdictRecord(trial=tid, verdict=Verdict.GENUINE_PASS, reward=1.0, proposed_by=WORKER, at=T0)
    by_policy = proposal.model_copy(
        update={
            "ratified_by": Principal(user="system", role=Role.OWNER),
            "confirm_policy": "confirm_completed",
            "at": T0 + timedelta(minutes=1),
        }
    )
    for rec in (proposal, by_policy):
        catalog.record_verdict(rec)
    rows = _rows(catalog, 'SELECT kind, ratified_by_user, confirm_policy FROM verdicts ORDER BY "at"')
    assert rows == [["proposal", None, None], ["ratified", "system", "confirm_completed"]]
    # a part of an older version, without the column
    spec = TABLES["verdicts"]
    old = pa.schema([f for f in spec.schema if f.name != "kind"])
    other = "tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B07"
    rows_old = [
        {"trial_id": other, "verdict": "GENUINE_FAIL", "reward": 0.0, "proposed_by_user": "alice",
         "ratified_by_user": ratified, "at": T0, "_record": f"r{i}", "_rev": 1}
        for i, ratified in enumerate((None, "bob"))
    ]  # fmt: skip
    part = tmp_path / "catalog" / "verdicts" / f"part-{1:020d}-{'0' * 32}.parquet"
    pq.write_table(pa.Table.from_pylist(rows_old, schema=old), part)
    sql = f"SELECT kind, ratified_by_user FROM verdicts WHERE trial_id = '{other}' ORDER BY 2 NULLS FIRST"
    assert _rows(catalog, sql) == [["proposal", None], ["ratified", "bob"]]


def test_read_only_enforcement(catalog: ParquetCatalog, make_trial: MakeTrial, tmp_path: Path) -> None:
    catalog.ingest(make_trial())
    secret = tmp_path / "outside.csv"
    secret.write_text("a,b\n1,2\n")
    bad = [
        "DELETE FROM trials",
        "CREATE TABLE x AS SELECT 1",
        "SELECT 1; SELECT 2",
        f"COPY trials TO '{tmp_path / 'leak.csv'}'",
        f"ATTACH '{tmp_path / 'x.db'}'",
        "INSTALL httpfs",
        "SET enable_external_access = true",
        "PRAGMA version",
        "EXPLAIN SELECT 1",
        f"SELECT * FROM read_csv('{secret}')",
        f"SELECT * FROM read_text('{catalog.root}/../outside.csv')",
        "SELECT * FROM glob('/*')",
        "SELECT getenv('HOME')",
        "SELEKT 1",
        "",
    ]
    for sql in bad:
        with pytest.raises(InvalidRequest) as err:
            catalog.query(sql)
        if not err.value.message.startswith("SQL error:"):  # refusals say what to send instead (C60)
            assert "grades, verdicts and files" in err.value.details["fix"], sql
        else:  # SQL errors name the views to check against (R4-NC-10, C24)
            assert "results_query's description" in err.value.details["fix"], sql
    with pytest.raises(InvalidRequest) as err:
        catalog.query("SELECT no_such_column FROM trials")
    assert err.value.message.startswith("SQL error:") and "nacra query" in err.value.details["fix"]
    assert not (tmp_path / "leak.csv").exists()
    ok = catalog.query("WITH t AS (SELECT * FROM trials) SELECT count(*) AS n FROM t;")
    assert ok.columns == ["n"] and ok.rows == [[1]]
    assert catalog.query("FROM trials SELECT trial_id").rows


def test_row_cap_and_time_cap(tmp_path: Path) -> None:
    catalog = ParquetCatalog(tmp_path / "c", max_rows_cap=50, timeout_cap_s=0.5)
    big = catalog.query("SELECT * FROM range(1000) t(x) ORDER BY x DESC", max_rows=10_000)
    assert big.truncated and len(big.rows) == 50 and big.rows[0] == [999]
    small = catalog.query("SELECT * FROM range(5) t(x)", max_rows=10)
    assert not small.truncated and len(small.rows) == 5
    with pytest.raises(Unavailable, match="time cap"):
        catalog.query("SELECT count(*) FROM range(100000000000) a", timeout_s=60)
    assert catalog.query("SELECT 1 AS x").rows == [[1]]  # the shared database survives an interrupt
    assert catalog.sandboxes_built == 1


def test_values_are_json_safe(catalog: ParquetCatalog) -> None:
    row = catalog.query(
        "SELECT 1.5::DECIMAL(5,2), INTERVAL 90 SECOND, 'ab'::BLOB, [1, 2], {'k': 1}, DATE '2026-01-02', "
        "'nan'::DOUBLE, TIMESTAMPTZ '2026-01-02 03:04:05+00'"
    ).rows[0]
    assert row == [1.5, 90.0, "YWI=", [1, 2], {"k": 1}, "2026-01-02", None, "2026-01-02T03:04:05.000000Z"]


def test_auto_compaction_and_restart(tmp_path: Path, make_trial: MakeTrial) -> None:
    catalog = ParquetCatalog(tmp_path / "c", max_parts=4)
    ids = [f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A9C{i:02d}" for i in range(10)]
    for tid in ids:
        catalog.ingest(make_trial(trial_id=tid, verdict=Verdict.PENDING))
    assert catalog.wait_compacted(30)  # the background compactor merged the crowded tables
    assert len(list((catalog.root / "trials").glob("part-*.parquet"))) <= 5
    reopened = ParquetCatalog(tmp_path / "c", max_parts=4)
    reopened.ingest(make_trial(trial_id=ids[0], verdict=Verdict.GENUINE_PASS))
    assert reopened.query(f"SELECT verdict FROM trials WHERE trial_id = '{ids[0]}'").rows == [
        ["GENUINE_PASS"]
    ]
    assert reopened.query("SELECT count(*) FROM trials").rows == [[10]]
    reopened.clear()
    assert reopened.query("SELECT count(*) FROM trials").rows == [[0]]


def test_concurrent_queries_and_compaction(catalog: ParquetCatalog, make_trial: MakeTrial) -> None:
    for i in range(5):
        catalog.ingest(make_trial(trial_id=f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A9D{i:02d}"))
    errors: list[BaseException] = []

    def query() -> None:
        try:
            for _ in range(10):
                assert catalog.query("SELECT count(*) FROM trials").rows == [[5]]
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=query) for _ in range(4)]
    for t in threads:
        t.start()
    for _ in range(3):
        catalog.compact()
    for t in threads:
        t.join()
    assert errors == []


def test_index_must_match_trial(catalog: ParquetCatalog, make_trial: MakeTrial) -> None:
    with pytest.raises(InvalidRequest):
        catalog.ingest(
            make_trial(trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B07"), _index("tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B08")
        )


def test_an_unreadable_part_is_moved_aside_and_other_rows_stay_queryable(
    catalog: ParquetCatalog, make_trial: MakeTrial
) -> None:
    import os

    trials = [make_trial(trial_id=f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B{i}C") for i in range(3)]
    for t in trials:
        catalog.ingest(t, _index(t.id))
    assert catalog.query("select count(*) from files").rows == [[6]]
    victim = catalog._parts("trials")[-1]
    with open(victim, "r+b") as f:
        f.truncate(os.path.getsize(victim) // 2)
    assert catalog.query("select count(*) from files").rows == [[6]]  # other tables are untouched
    assert catalog.query("select count(*) from trials").rows == [[2]]  # the bad part's row is missing
    assert catalog.bad_parts() == [f"trials/{victim.name}"]
    assert not victim.exists() and (catalog.root / "_bad" / "trials" / victim.name).exists()
    assert catalog.trial_ids() == {t.id for t in trials[:2]}


def test_view_errors_name_the_table(catalog: ParquetCatalog, make_trial: MakeTrial, monkeypatch) -> None:
    catalog.ingest(make_trial(), None)
    monkeypatch.setattr(catalog, "_readable", lambda part: True)  # a part that passes the footer check
    part = catalog._parts("trials")[-1]
    part.write_bytes(b"PAR1" + b"\0" * 64 + b"PAR1")
    with pytest.raises(InvalidRequest, match="catalog table trials cannot be read"):
        catalog.query("select count(*) from files")


def test_rebuild_swaps_in_a_complete_catalog(catalog: ParquetCatalog, make_trial: MakeTrial) -> None:
    trials = [make_trial(trial_id=f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B{i}C") for i in range(5)]
    record = VerdictRecord(
        trial=trials[0].id, verdict=Verdict.GENUINE_PASS, reward=1.0, reason="ok", proposed_by=OWNER, at=T0
    )
    catalog.ingest(make_trial(trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9BZZ"), None)  # not in the new state
    (catalog.root / "_bad" / "trials").mkdir(parents=True)
    (catalog.root / "_bad" / "trials" / "part-x.parquet").write_bytes(b"junk")
    n_trials, n_verdicts = catalog.rebuild(((t, _index(t.id)) for t in trials), [record, record])
    assert (n_trials, n_verdicts) == (5, 2)
    assert catalog.query("select count(*) from trials").rows == [[5]]
    assert catalog.query("select count(*) from files").rows == [[10]]
    assert catalog.query("select count(*) from verdicts").rows == [[1]]  # the same record once
    assert catalog.bad_parts() == [] and not (catalog.root / ".rebuild").exists()
    assert catalog.trial_ids() == {t.id for t in trials}


def test_ingest_many_writes_one_part_per_table(catalog: ParquetCatalog, make_trial: MakeTrial) -> None:
    trials = [
        make_trial(trial_id=f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B{i}C", state=TrialState.QUEUED, outcome=None)
        for i in range(4)
    ]
    catalog.ingest_many(trials)
    assert len(catalog._parts("trials")) == 1
    assert catalog.query("select count(*), max(state) from trials").rows == [[4, "queued"]]


def test_queries_reuse_one_sandbox_until_the_parts_change(
    catalog: ParquetCatalog, make_trial: MakeTrial
) -> None:
    catalog.ingest(make_trial(trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9E01"))
    assert catalog.query("SELECT count(*) FROM trials").rows == [[1]]
    built, views = catalog.sandboxes_built, catalog.views_built
    assert built == 1 and views == len(TABLES)
    for _ in range(3):
        assert catalog.query("SELECT count(*) FROM trials").rows == [[1]]
    assert (catalog.sandboxes_built, catalog.views_built) == (built, views)  # nothing rebuilt
    catalog.record_verdict(
        VerdictRecord(
            trial="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9E01",
            verdict=Verdict.GENUINE_PASS,
            previous=Verdict.PENDING,
            reason="ok",
            reward=1.0,
            proposed_by=OWNER,
            ratified_by=OWNER,
            at=T0,
        )
    )
    assert catalog.query("SELECT count(*) FROM verdicts").rows == [[1]]
    assert catalog.views_built == views + 1  # only the verdicts view read new parts
    catalog.ingest(make_trial(trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9E02"))
    catalog.compact()
    assert catalog.query("SELECT count(*) FROM trials").rows == [[2]]
    assert catalog.sandboxes_built == built
    # The reused database keeps its sandbox: settings stay locked, UTC, no outside files.
    assert catalog.query("SELECT current_setting('TimeZone') AS tz").rows == [["UTC"]]
    with pytest.raises(InvalidRequest):
        catalog.query("SELECT * FROM read_csv('/etc/hostname')")
    catalog.close()
    assert catalog.query("SELECT count(*) FROM trials").rows == [[2]]
    assert catalog.sandboxes_built == built + 1


def test_a_query_sees_every_write_made_before_it(tmp_path: Path, make_trial: MakeTrial) -> None:
    catalog = ParquetCatalog(tmp_path / "c", max_parts=6)  # compactions run meanwhile too
    errors: list[BaseException] = []

    def writer(n: int) -> None:
        try:
            for i in range(6):
                tid = f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A9F{n}{i}"
                catalog.ingest(make_trial(trial_id=tid))
                assert catalog.query(f"SELECT count(*) FROM trials WHERE trial_id = '{tid}'").rows == [[1]]
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert errors == []
    assert catalog.query("SELECT count(*) FROM trials").rows == [[24]]
    assert catalog.sandboxes_built == 1


# ------------------------------------------------------------------ writes never wait for queries


def test_compaction_is_not_starved_by_overlapping_queries(tmp_path: Path, make_trial: MakeTrial) -> None:
    catalog = ParquetCatalog(tmp_path / "c")
    for i in range(3):
        catalog.ingest(make_trial(trial_id=f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A9G{i:02d}"))
    stop = threading.Event()

    def reader(delay: float) -> None:  # overlapping queries: some reader is always running
        time.sleep(delay)
        while not stop.is_set():
            with catalog._rw.shared():
                time.sleep(0.05)
            catalog.query("SELECT count(*) FROM trials")

    readers = [threading.Thread(target=reader, args=(i * 0.015,), daemon=True) for i in range(4)]
    for t in readers:
        t.start()
    time.sleep(0.2)
    done = threading.Event()
    compactor = threading.Thread(target=lambda: (catalog.compact(), done.set()), daemon=True)
    started = time.monotonic()
    compactor.start()
    finished = done.wait(5)
    elapsed = time.monotonic() - started
    stop.set()
    for t in readers:
        t.join(5)
    compactor.join(10)
    assert finished and elapsed < 2, elapsed
    assert len(list((catalog.root / "trials").glob("part-*.parquet"))) == 1
    assert catalog.query("SELECT count(*) FROM trials").rows == [[3]]


def test_an_append_never_waits_for_a_running_query(tmp_path: Path, make_trial: MakeTrial) -> None:
    catalog = ParquetCatalog(tmp_path / "c", max_parts=2)
    holding, release = threading.Event(), threading.Event()

    def long_query() -> None:  # a query that runs for a while (bounded by the time cap in real use)
        with catalog._rw.shared():
            holding.set()
            release.wait(10)

    query = threading.Thread(target=long_query, daemon=True)
    query.start()
    assert holding.wait(5)
    started = time.monotonic()
    ids = [f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A9H{i:02d}" for i in range(8)]
    for tid in ids:  # every table is crowded after the third write: compaction is due
        catalog.ingest(make_trial(trial_id=tid))
    elapsed = time.monotonic() - started
    release.set()
    query.join(10)
    assert elapsed < 2, elapsed
    assert catalog.wait_compacted(30)
    assert catalog.query("SELECT count(*) FROM trials").rows == [[8]]
    assert len(list((catalog.root / "trials").glob("part-*.parquet"))) <= 3


def test_compaction_never_delays_a_new_query(tmp_path: Path, make_trial: MakeTrial) -> None:
    """A compaction waiting to delete the parts it merged (for a long query that may still read them)
    never makes a new query wait: new queries no longer list those parts."""
    catalog = ParquetCatalog(tmp_path / "c")
    for i in range(4):
        catalog.ingest(make_trial(trial_id=f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A9J{i:02d}"))
    holding, release = threading.Event(), threading.Event()

    def long_query() -> None:  # a query that started before the compaction and runs for a while
        with catalog._rw.shared():
            holding.set()
            release.wait(10)

    query = threading.Thread(target=long_query, daemon=True)
    query.start()
    assert holding.wait(5)
    done = threading.Event()
    compactor = threading.Thread(target=lambda: (catalog.compact(), done.set()), daemon=True)
    compactor.start()
    parts = catalog.root / "trials"
    deadline = time.monotonic() + 5
    while len(list(parts.glob("part-*.parquet"))) < 5 and time.monotonic() < deadline:
        time.sleep(0.01)  # the merged part is written: the compaction now waits to delete its inputs
    time.sleep(0.05)
    try:
        for _ in range(3):  # new queries run at once and see the merged rows once
            rows: list[object] = []
            small = threading.Thread(
                target=lambda rows=rows: rows.append(catalog.query("SELECT count(*) FROM trials").rows)
            )
            small.start()
            small.join(2)
            assert not small.is_alive() and rows == [[[4]]]
        assert not done.is_set()  # the deletion still waits for the long query
    finally:
        release.set()
    query.join(10)
    assert done.wait(10)
    compactor.join(10)
    assert len(list(parts.glob("part-*.parquet"))) == 1
    assert catalog.query("SELECT count(*) FROM trials").rows == [[4]]


def test_a_query_timeout_is_not_invalid(tmp_path: Path) -> None:
    """A query stopped at the time cap is unavailable (a timeout), not an invalid request, and says
    how many other queries shared the catalog meanwhile."""
    catalog = ParquetCatalog(tmp_path / "c", timeout_cap_s=0.3)
    holding, release = threading.Event(), threading.Event()

    def other_query() -> None:
        with catalog._rw.shared():
            holding.set()
            release.wait(10)

    other = threading.Thread(target=other_query, daemon=True)
    other.start()
    assert holding.wait(5)
    try:
        with pytest.raises(Unavailable) as err:
            catalog.query("SELECT count(*) FROM range(100000000000) a")
    finally:
        release.set()
        other.join(10)
    assert err.value.code == "unavailable" and err.value.http_status == 503
    details = err.value.details
    assert details["reason"] == "timeout" and details["timeout_s"] == 0.3
    assert details["concurrent_queries"] == 1 and "1 other query ran at the same time" in err.value.message
    assert "narrow the query" in details["fix"] and "retry" in details["fix"]
    with pytest.raises(Unavailable) as alone:
        catalog.query("SELECT count(*) FROM range(100000000000) a")
    assert alone.value.details["concurrent_queries"] == 0 and "other" not in alone.value.message


def test_a_timed_out_query_counts_queries_that_overlapped_it(tmp_path: Path) -> None:
    """A query that ran alongside another for part of its run, the other one ending first, still
    reports it (the most other queries running at once), not the count at the time cap (round 4:
    r4-soak-5)."""
    catalog = ParquetCatalog(tmp_path / "c", timeout_cap_s=1.0)
    caught: list[Unavailable] = []

    def heavy() -> None:
        try:
            catalog.query("SELECT count(*) FROM range(100000000000) a")
        except Unavailable as exc:
            caught.append(exc)

    query = threading.Thread(target=heavy, daemon=True)
    query.start()
    deadline = time.monotonic() + 5
    while catalog._rw.readers < 1 and time.monotonic() < deadline:
        time.sleep(0.005)
    for _ in range(2):  # two at once, then they end long before the heavy query stops
        with catalog._rw.shared(), catalog._rw.shared():
            time.sleep(0.05)
    query.join(10)
    assert caught and caught[0].details["concurrent_queries"] == 2
    assert "up to 2 other queries ran at the same time as this one" in caught[0].message
    assert catalog._rw.readers == 0 and catalog._rw._overlap == {}


def test_outcome_warnings_column_reads_null_in_parts_written_before_it(
    catalog: ParquetCatalog, make_trial: MakeTrial
) -> None:
    import pyarrow.parquet as pq

    older = make_trial(trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B07")
    catalog.ingest(older)
    # a part as an older Nacra wrote it: without the outcome_warnings column
    (part,) = (catalog.root / "trials").glob("part-*.parquet")
    table = pq.read_table(part)
    pq.write_table(table.drop_columns(["outcome_warnings"]), part)
    assert "outcome_warnings" not in pq.read_schema(part).names
    assert _rows(catalog, "SELECT trial_id, outcome_warnings FROM trials") == [[older.id, None]]

    warned = make_trial(
        trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B08",
        reward=None,
        outcome=Outcome(status=OutcomeStatus.COMPLETED, reward=0.0, passed=True),
        outcome_warnings=["tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B08: outcome passed=True disagrees with reward 0"],
    )
    catalog.ingest(warned)
    rows = _rows(catalog, "SELECT trial_id, outcome_warnings FROM trials ORDER BY trial_id")
    assert rows == [
        [older.id, None],
        [warned.id, '["tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B08: outcome passed=True disagrees with reward 0"]'],
    ]
    catalog.compact()  # merging the older part keeps the rows
    assert _rows(catalog, "SELECT count(*) FROM trials WHERE outcome_warnings IS NOT NULL") == [[1]]


def test_the_trials_view_flags_an_audited_verdict_that_overturns_the_outcome(
    catalog: ParquetCatalog, make_trial: MakeTrial
) -> None:
    """R4 review (C15): docs send consumers to `trials` for audited rewards and say to filter on the
    flag before averaging, but only `verdicts` had it. A GENUINE_FAIL of a passed run keeps the raw
    reward 1.0 and is now flagged in `trials` too, so the documented query leaves it out."""
    overturned = make_trial(trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B01", verdict=Verdict.GENUINE_FAIL)
    upheld = make_trial(
        trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B02",
        index=1,
        verdict=Verdict.GENUINE_FAIL,
        reward=0.0,
        outcome=Outcome(status=OutcomeStatus.COMPLETED, reward=0.0, passed=False),
    )
    passed = make_trial(trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B03", index=2)
    unknown = make_trial(
        trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B04",
        index=3,
        verdict=Verdict.GENUINE_PASS,
        outcome=Outcome(status=OutcomeStatus.COMPLETED, reward=1.0),  # no passed: contradicts nothing
    )
    assert overturned.contradicts_outcome and not upheld.contradicts_outcome
    assert not passed.contradicts_outcome and not unknown.contradicts_outcome
    for trial in (overturned, upheld, passed, unknown):
        catalog.ingest(trial)
    assert "contradicts_outcome" in TABLES["trials"].column_names
    rows = _rows(catalog, "SELECT trial_id, reward, contradicts_outcome FROM trials ORDER BY trial_id")
    assert rows == [
        [overturned.id, 1.0, True],
        [upheld.id, 0.0, False],
        [passed.id, 1.0, False],
        [unknown.id, 1.0, False],
    ]
    (average,) = _rows(
        catalog,
        "SELECT avg(reward) FROM trials WHERE verdict LIKE 'GENUINE%' AND NOT contradicts_outcome",
    )
    assert average == [2 / 3]


def test_sql_error_fix_names_describe(catalog: ParquetCatalog) -> None:
    """A SQL error's fix gives a CLI user a way to see the columns (R5-NC-8): DESCRIBE, which the
    query route accepts, lists every view's columns."""
    with pytest.raises(InvalidRequest) as err:
        catalog.query("SELECT id FROM trials")
    fix = err.value.details["fix"]
    assert 'nacra query "describe trials"' in fix and "DESCRIBE <view>" in fix
    assert "trials, attempts, grades, verdicts and files" in fix
    for view, columns in catalog.describe().items():
        described = catalog.query(f"describe {view}")
        assert [row[0] for row in described.rows] == [name for name, _ in columns], view


def _real_catalog(root: Path, make_trial: MakeTrial, n: int = 70) -> None:
    """A small catalog of committed trials with their files, compacted to one part per table."""
    catalog = ParquetCatalog(root)
    for i in range(n):
        trial_id = f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A{i:02d}C"
        catalog.ingest(make_trial(trial_id=trial_id, index=i, bundle=_ref(trial_id)), _index(trial_id))
    catalog.compact()
    catalog.close()


def test_a_memory_limit_too_small_to_read_a_part_is_refused_at_open(
    tmp_path: Path, make_trial: MakeTrial
) -> None:
    """R6-ST-3: the open probe counted over an empty view, which needs none of DuckDB's buffers for
    a Parquet part, so 1MB-3MB started nacrad with a catalog that answered no query (4MB-8MB only a
    count). It now reads small real parts: every limit it accepts answers a count, the documented
    export and a join over a small real catalog, and the probe leaves nothing behind."""
    root = tmp_path / "catalog"
    _real_catalog(root, make_trial)
    for tiny in ("1MB", "2MB", "4MB"):
        with pytest.raises(InvalidRequest) as refused:
            ParquetCatalog(root, memory_limit=tiny)
        assert f"limits.query_memory_limit '{tiny}' is too small" in refused.value.message
        assert refused.value.details["field"] == "limits.query_memory_limit"
    accepted = []
    for limit in ("6MB", "8MB", "16MB", "32MB", "128MB", "256MB"):
        try:
            catalog = ParquetCatalog(root, memory_limit=limit)
        except InvalidRequest:
            continue
        accepted.append(limit)
        assert catalog.query("SELECT count(*) FROM trials").rows == [[70]], limit
        export = (
            "SELECT trial_id, verdict, reward FROM trials"
            " WHERE verdict LIKE 'GENUINE%' AND NOT contradicts_outcome"
        )
        assert len(catalog.query(export).rows) == 70, limit
        join = "SELECT t.arm, count(*), sum(f.size) FROM files f JOIN trials t USING (trial_id) GROUP BY ALL"
        assert catalog.query(join).rows, limit
        catalog.close()
    assert "256MB" in accepted  # 2000-row probe parts of files (round 8, C14) need more than 32MB
    assert sorted(p.name for p in root.iterdir()) == sorted([*TABLES, ".probe.lock"])  # no probe directory


def test_a_probe_directory_left_by_a_dead_process_is_removed_at_the_next_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 6 review: a process killed mid-probe (out of memory, kill -9, a power loss) left its
    ``.probe-<uuid>`` directory and parts under the catalog root for good. The next probe holds the
    probe lock, so every such directory is a dead one, and removes them; a probe running in another
    process holds the lock, so its directory is never taken for a leftover."""
    import fcntl

    from nacra.store import catalog as catalog_mod

    root = tmp_path / "catalog"
    ParquetCatalog(root).close()
    left = root / ".probe-0123456789abcdef0123456789abcdef"
    (left / "trials").mkdir(parents=True)
    (left / "trials" / "part-x.parquet").write_bytes(b"PAR1")
    monkeypatch.setattr(catalog_mod, "_PROBED", set())  # a new process
    held: list[bool] = []

    def run_probe(self: ParquetCatalog, probe: Path, rows) -> None:  # another process cannot lock now
        fd = os.open(root / ".probe.lock", os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(True)
        finally:
            os.close(fd)
        real_run_probe(self, probe, rows)

    real_run_probe = ParquetCatalog._run_probe
    monkeypatch.setattr(ParquetCatalog, "_run_probe", run_probe)
    catalog = ParquetCatalog(root)
    assert held == [True]
    assert not left.exists()
    assert sorted(p.name for p in root.iterdir()) == sorted([*TABLES, ".probe.lock"])
    assert catalog.query("SELECT count(*) FROM trials").rows == [[0]]
    catalog.close()


def test_a_probe_that_cannot_write_its_parts_still_opens_the_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A full disk at start does not keep nacrad from opening the catalog: the probe then reads
    empty views, as before, which still refuses a limit no query runs under."""
    from nacra.store import catalog as catalog_mod

    def full(*args: object, **kwargs: object) -> Path:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(ParquetCatalog, "_write_part", full)
    catalog = ParquetCatalog(tmp_path / "catalog", memory_limit="999MB", threads=3)  # not probed before
    assert catalog.query("SELECT count(*) FROM trials").rows == [[0]]
    assert (
        "999MB",
        3,
        64,
    ) not in catalog_mod._PROBED  # probed again over real parts once they can be written
    with pytest.raises(InvalidRequest):
        ParquetCatalog(tmp_path / "catalog", memory_limit="10KB")


def test_reading_trial_ids_over_the_memory_limit_names_the_limit(
    tmp_path: Path, make_trial: MakeTrial
) -> None:
    """The start-up check's read of every trial id runs under the memory limit too: over it, the
    error is `unavailable` (memory_limit) naming limits.query_memory_limit, not 'cannot be read',
    for which the check advised a rebuild that cannot help (R6-ST-3)."""
    root = tmp_path / "catalog"
    _real_catalog(root, make_trial, n=3)
    catalog = ParquetCatalog(root)
    catalog.memory_limit = "1MB"  # as if the catalog had outgrown the limit since it opened
    with pytest.raises(Unavailable) as refused:
        catalog.trial_ids()
    err = refused.value
    assert err.details["reason"] == "memory_limit" and err.details["table"] == "trials"
    assert "limits.query_memory_limit (1MB)" in err.message and "rebuild does not help" in err.details["fix"]


# --------------------------------------- round 7: the memory limit must cover a compaction (R7-ST-3)


def _fragmented_catalog(
    root: Path, make_trial: MakeTrial, parts: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A live catalog that reached ``parts`` parts per table: one ingest per trial, never compacted."""
    with monkeypatch.context() as patched:
        patched.setattr(ParquetCatalog, "_request_compaction", lambda self, tables: None)
        catalog = ParquetCatalog(root)
        for i in range(parts):
            trial_id = f"tr_01JD3Z7K2M8Q4W5X6Y7Z8{i:03d}C"
            catalog.ingest(make_trial(trial_id=trial_id, index=i, bundle=_ref(trial_id)), _index(trial_id))
        catalog.close()
    assert len(list((root / "trials").glob("part-*.parquet"))) == parts


def test_memory_limit_probe_refuses_a_limit_that_cannot_compact_max_parts(
    tmp_path: Path, make_trial: MakeTrial, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R7-ST-3: 12MB passed the open probe (one 64-row part per table), but a live catalog of 11-18
    parts per table could not join or compact under it: parts piled up past max_parts and the
    documented export failed. The probe now writes max_parts + 1 parts per table and runs one
    compaction's merge of them too, so 12MB is refused at open, and every accepted limit queries and
    compacts a catalog that reached max_parts."""
    import shutil

    from nacra.store import catalog as catalog_mod

    monkeypatch.setattr(catalog_mod, "_PROBED", set())  # a new process
    with pytest.raises(InvalidRequest) as refused:
        ParquetCatalog(tmp_path / "small", memory_limit="12MB")
    assert "query and compact a catalog of 65 parts per table" in refused.value.message
    assert refused.value.details["field"] == "limits.query_memory_limit"
    live = tmp_path / "live"
    _fragmented_catalog(live, make_trial, 65, monkeypatch)
    accepted = []
    for limit in ("16MB", "32MB", "64MB", "256MB"):
        root = tmp_path / f"copy-{limit}"
        shutil.copytree(live, root)
        try:
            catalog = ParquetCatalog(root, memory_limit=limit)
        except InvalidRequest:
            continue
        accepted.append(limit)
        assert catalog.query("SELECT count(*) FROM trials").rows == [[65]], limit
        join = "SELECT t.arm, count(*), sum(f.size) FROM files f JOIN trials t USING (trial_id) GROUP BY ALL"
        assert catalog.query(join).rows, limit
        catalog.compact()
        assert len(list((root / "trials").glob("part-*.parquet"))) == 1, limit
        assert catalog.compaction_failure() is None
        catalog.close()
    assert "256MB" in accepted


def test_compaction_failure_is_reported(tmp_path: Path, make_trial: MakeTrial) -> None:
    """R7-ST-3: a background compaction that failed (OutOfMemoryException under the limit) was only
    logged; parts piled up past max_parts and nothing said why. The failure is kept until the table
    compacts (compaction_failure: tables and their parts, error, since, a fix naming
    limits.query_memory_limit), for brief and /healthz."""
    catalog = ParquetCatalog(tmp_path / "catalog", max_parts=3)
    try:
        catalog.memory_limit = "1MB"  # as if the catalog had outgrown the limit since it opened
        for i in range(5):
            trial_id = f"tr_01JD3Z7K2M8Q4W5X6Y7Z8A{i:02d}C"
            catalog.ingest(make_trial(trial_id=trial_id, index=i, bundle=_ref(trial_id)), _index(trial_id))
        assert catalog.wait_compacted(30)
        failure = catalog.compaction_failure()
        assert failure is not None and failure["ok"] is False
        assert failure["tables"] and all(n > 3 for n in failure["tables"].values())
        assert "OutOfMemory" in failure["error"] and failure["failures"] >= 1
        assert failure["since"] <= failure["last"] and failure["max_parts"] == 3
        assert "limits.query_memory_limit" in failure["fix"] and "1MB" in failure["fix"]
        catalog.memory_limit = "1GB"
        catalog.compact()
        assert catalog.compaction_failure() is None
    finally:
        catalog.close()


def test_the_trials_view_has_the_trajectory_format_tag(
    catalog: ParquetCatalog, make_trial: MakeTrial
) -> None:
    """Item I6: the bundle's trajectory format tag reaches the catalog's trials view (NULL without
    one, also in parts written before the columns existed)."""
    tid = "tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B05"
    tagged = _ref(tid).model_copy(
        update={"trajectory_format": "openai-messages", "trajectory_format_version": "1"}
    )
    catalog.ingest(make_trial(trial_id=tid, bundle=tagged), _index(tid))
    plain = "tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B06"
    catalog.ingest(make_trial(trial_id=plain, index=1, bundle=_ref(plain)), _index(plain))
    rows = _rows(
        catalog, "SELECT trial_id, trajectory_format, trajectory_format_version FROM trials ORDER BY trial_id"
    )
    assert rows == [[tid, "openai-messages", "1"], [plain, None, None]]


def test_policy_versions_are_columns_to_filter_and_group_by(
    catalog: ParquetCatalog, make_trial: MakeTrial
) -> None:
    old = make_trial(trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B11", policy_version="step-100", policy_seq=1)
    new = make_trial(
        trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B12", index=1, policy_version="step-300", policy_seq=3
    )
    plain = make_trial(trial_id="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B13", index=2)
    for trial in (old, new, plain):
        catalog.ingest(trial)
    behind = _rows(  # versions behind the one a trainer names, from the ordinals
        catalog,
        "SELECT trial_id, policy_version, "
        "(SELECT max(policy_seq) FROM trials WHERE policy_version = 'step-300') - policy_seq AS behind "
        "FROM trials ORDER BY trial_id",
    )
    assert behind == [
        ["tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B11", "step-100", 2],
        ["tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B12", "step-300", 0],
        ["tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B13", None, None],
    ]
