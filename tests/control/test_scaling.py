"""Costs that must not grow with history: stats in SQL, bounded pages, lazy queue scans, pruned plans."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from control_fakes import ALICE, ALICE_AGENT, WORKER, Env, host_facts, make_env, spec
from starlette.testclient import TestClient

from nacra.control import plane as plane_module
from nacra.control import service as service_module
from nacra.control.app import create_app
from nacra.control.client import HttpControlClient
from nacra.control.db import SPEND_BACKFILL_KEY
from nacra.control.repo import QUEUE_PAGE_MIN, SpendWindow
from nacra.core.bundle import ScrubReport
from nacra.core.clock import FakeClock
from nacra.core.config import NacraConfig
from nacra.core.errors import InvalidRequest, NotFound
from nacra.core.models import (
    Classification,
    ClassKind,
    Outcome,
    OutcomeStatus,
    Plan,
    Principal,
    Role,
    Trial,
    TrialState,
    Verdict,
)
from nacra.store.catalog import ParquetCatalog


class _Parses:
    """Counts ``Trial.model_validate_json`` calls while installed."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.n = 0
        original = Trial.model_validate_json

        def counted(data: Any, *args: Any, **kwargs: Any) -> Trial:
            self.n += 1
            return original(data, *args, **kwargs)

        monkeypatch.setattr(Trial, "model_validate_json", counted)


def _commit_with_cost(env: Env, assignment: Any, usd: float) -> None:
    assert assignment is not None
    env.api(WORKER).commit_trial(
        assignment.trial.id,
        assignment.lease.id,
        assignment.lease.epoch,
        outcome=Outcome(status=OutcomeStatus.COMPLETED, passed=True, reward=1.0, metrics={"cost_usd": usd}),
        classification=Classification(kind=ClassKind.OK),
        bundle=env.upload(assignment),
        scrub=ScrubReport(clean=True),
        facts_digest=host_facts().digest(),
        op_id=env.op(),
    )


def _old_arm_stats(env: Env, campaign: str) -> dict[str, dict[str, int]]:
    """The arm statistics as computed before they moved to SQL (parse every trial)."""
    record = env.plane.repo.require_campaign(campaign)
    trials = [t for t in env.plane.repo.trials(campaign=campaign) if t.state is not TrialState.CANCELLED]
    task_count = max(1, len({t.spec.task for t in trials}))
    out = {}
    for arm in record.spec.arms:
        counts = dict.fromkeys(Verdict, 0)
        for t in trials:
            if t.spec.arm == arm.name:
                counts[t.verdict] += 1
        out[arm.name] = {
            "planned": arm.k * len(set(arm.kinds)) * task_count,
            "genuine_pass": counts[Verdict.GENUINE_PASS],
            "genuine_fail": counts[Verdict.GENUINE_FAIL],
            "void": counts[Verdict.VOID],
            "infra": counts[Verdict.INFRA],
            "stale": counts[Verdict.STALE],
            "pending": counts[Verdict.PENDING],
        }
    return out


def test_campaign_get_counts_in_sql_without_parsing_trials(env: Env, monkeypatch) -> None:
    for i in range(50):
        env.task(f"t{i:02d}")
    env.policy("confirm_completed", "confirm", "outcome.status == 'completed'")
    host = env.host(slots=8)
    env.apply_as_human(spec(k=100, policies={"confirm": ["confirm_completed"]}))  # 5,000 trials
    for passed in (True, True, False):
        assignment = env.lease(host)
        assert assignment is not None
        env.commit(assignment, passed=passed)
    queued = env.plane.repo.trials(campaign="camp", state="queued", limit=4)
    env.api(ALICE_AGENT).trial_cancel([t.id for t in queued], "not needed", env.op("trial.cancel"))
    expected = _old_arm_stats(env, "camp")

    parses = _Parses(monkeypatch)
    status = env.api(ALICE_AGENT).campaign_get("camp")
    listed = env.api(ALICE_AGENT).campaign_list()
    assert parses.n == 0
    for got in (status.stats, listed[0].stats):
        assert {s.arm: s.model_dump(include=set(expected["model-a"])) for s in got} == expected
    assert expected["model-a"]["genuine_pass"] == 2 and expected["model-a"]["genuine_fail"] == 1
    assert expected["model-a"]["pending"] == 5000 - 3 - 4


def test_trial_list_pages_with_after(env: Env) -> None:
    env.task("t1")
    env.task("t2")
    env.apply(spec(k=5))
    api = env.api(ALICE_AGENT)
    everything = [t.id for t in api.trial_list(campaign="camp")]
    assert len(everything) == 10
    pages, after = [], None
    while True:
        page = api.trial_list(campaign="camp", limit=4, after=after)
        if not page:
            break
        pages.append([t.id for t in page])
        after = page[-1].id
    assert [len(p) for p in pages] == [4, 4, 2]
    assert [i for p in pages for i in p] == everything
    assert (
        api.trial_list(campaign="camp", state="queued", after=everything[7])
        == api.trial_list(campaign="camp")[8:]
    )
    with pytest.raises(InvalidRequest) as err:
        api.trial_list(after="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C")
    assert err.value.details["field"] == "after"


@pytest.fixture
def small_pages(config: NacraConfig, clock: FakeClock) -> Iterator[Env]:
    limits = config.limits.model_copy(update={"trial_page_max": 3})
    environment = make_env(config.model_copy(update={"limits": limits}), clock)
    environment.plane.bootstrap("alice")
    yield environment
    environment.plane.close()


def test_trial_list_page_is_capped_and_pages_over_http(small_pages: Env) -> None:
    env = small_pages
    env.task("t1")
    env.apply(spec(k=5))
    owner = env.plane.repo.tokens("alice")[0]
    owner_api = env.api(ALICE.model_copy(update={"token_id": owner.id}))
    token = owner_api.token_create(Role.VIEWER, env.op()).result
    with TestClient(create_app(env.plane), base_url="http://testserver") as http:
        viewer = HttpControlClient("http://testserver", token.token, http=http)
        first = viewer.trial_list(campaign="camp", limit=1000)
        assert len(first) == 3  # limits.trial_page_max
        rest = viewer.trial_list(campaign="camp", limit=1000, after=first[-1].id)
        assert [t.id for t in first + rest] == [t.id for t in env.plane.repo.trials(campaign="camp")]


def test_lease_parses_only_the_trials_it_considers(env: Env, monkeypatch) -> None:
    for i in range(10):
        env.task(f"t{i}")
    host = env.host(slots=4)
    env.apply(spec(k=100))  # 1,000 queued trials
    first = env.plane.repo.trials(campaign="camp", limit=1)[0]
    parses = _Parses(monkeypatch)
    assignment = env.lease(host)
    assert assignment is not None and assignment.trial.id == first.id  # scheduling order kept
    assert parses.n <= 3  # the candidate, the projector's update, the leased trial


# ------------------------------------------------------------------------------ placement groups


def test_unplaceable_groups_are_evaluated_once_per_poll(env: Env) -> None:
    """2000 queued trials in 2 placement groups that no host can run, ahead of a placeable campaign:
    a poll evaluates the placement policy once per group, not once per trial."""
    env.task("t1")
    env.task("t2")
    env.policy("needs_gpu", "placement", "host.labels.get('gpu') == 'yes'")
    host = env.host(slots=4)
    env.apply(spec("blocked", k=1000, priority=10, policies={"placement": ["needs_gpu"]}))
    env.apply(spec("victim", k=1))
    before = env.engine.evaluations
    assignment = env.lease(host)
    assert assignment is not None and assignment.trial.spec.campaign == "victim"
    groups, hosts = 2, 1
    assert env.engine.evaluations - before <= groups * hosts


def test_an_idle_poll_does_not_re_evaluate_unchanged_groups(env: Env, monkeypatch) -> None:
    env.task("t1")
    env.policy("needs_gpu", "placement", "host.labels.get('gpu') == 'yes'")
    host = env.host(slots=4)
    env.apply(spec("blocked", k=50, priority=10, policies={"placement": ["needs_gpu"]}))
    assert env.lease(host) is None
    evaluated = env.engine.evaluations
    assert env.lease(host) is None  # the same host, nothing changed: the memo answers
    assert env.engine.evaluations == evaluated
    # a waiting long-poll does not scan again on wakes when nothing changed
    scans: list[int] = []
    original = service_module.ControlService._find_candidate

    def find(self, host_id, free_slots):  # type: ignore[no-untyped-def]
        scans.append(1)
        return original(self, host_id, free_slots)

    monkeypatch.setattr(service_module.ControlService, "_find_candidate", find)
    started = time.monotonic()
    assert env.api(WORKER).lease_trial(host, timeout_s=2.5) is None
    assert time.monotonic() - started >= 2.4  # it waited (and woke at least twice)
    assert len(scans) == 1
    # a host that changes (here: it gets a GPU label) is a new context: evaluated again, and placed
    facts = env.plane.repo.require_host(host).facts
    assert facts is not None
    env.api(WORKER).register_host(facts, env.op(), slots=4, labels={"gpu": "yes"})
    assignment = env.lease(host)
    assert assignment is not None and assignment.trial.spec.campaign == "blocked"
    assert env.engine.evaluations > evaluated


def test_a_policy_using_trial_is_still_evaluated_per_trial(env: Env) -> None:
    env.task("t1")
    env.policy("late_ones", "placement", "trial.index >= 7")
    host = env.host(slots=4)
    env.apply(spec(k=10, policies={"placement": ["late_ones"]}))
    before = env.engine.evaluations
    assignment = env.lease(host)
    assert assignment is not None and assignment.trial.spec.index == 7
    assert env.engine.evaluations - before >= 8  # trials 0..7 each, plus the lease's re-check


def test_a_backed_off_trial_does_not_hide_the_rest_of_its_group(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=4)
    env.apply(spec(k=3))
    first = env.lease(host)
    assert first is not None
    busy = Classification(kind=ClassKind.INFRA, reason="credential-unavailable", retryable=True)
    env.api(WORKER).release_trial(first.trial.id, first.lease.id, first.lease.epoch, busy, env.op())
    assert env.plane.repo.require_trial(first.trial.id).not_before is not None  # at the queue's head
    second = env.lease(host)
    assert second is not None and second.trial.id != first.trial.id


def _capped_launcher(env: Env, **caps: Any) -> Principal:
    issued = env.api(ALICE).token_create(Role.CONTROLLER, env.op("token.create"), **caps).result
    return Principal(user="alice", role=Role.CONTROLLER, token_id=issued.info.id)


class _Rows:
    """Counts the queued rows the scans read, per campaign (``Repo.queued``)."""

    def __init__(self, env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
        self.read: list[str | None] = []
        original = env.plane.repo.queued

        def counted(campaign: str | None, *args: Any, **kwargs: Any) -> Iterator[Any]:
            for row in original(campaign, *args, **kwargs):  # as lazily as the scan reads them
                self.read.append(campaign)
                yield row

        monkeypatch.setattr(env.plane.repo, "queued", counted)


def test_held_and_unplaceable_groups_cost_one_row_per_group(env: Env, monkeypatch) -> None:
    """A token cap that holds a campaign back and a placement policy that refuses another, both
    ahead of a placeable campaign: a poll parses one trial per refused placement group and none of
    the held ones, and later polls leave both out in SQL (no row read, parsed or evaluated)."""
    env.task("t1")
    env.task("t2")
    host = env.host(slots=2)
    env.apply(spec("capped", k=300, priority=10), principal=_capped_launcher(env, max_concurrent_trials=0))
    env.policy("never", "placement", "False")
    env.apply(spec("blocked", k=300, priority=10, policies={"placement": ["never"]}))  # 2 groups
    rows = _Rows(env, monkeypatch)
    parses = _Parses(monkeypatch)
    svc = env.api(WORKER)
    assert svc.lease_trial(host, timeout_s=0) is None
    assert parses.n <= 2  # one trial of each blocked group; no held trial is parsed
    # what a scan learns on its first page (the token is held, the groups are refused) leaves the
    # rest out in SQL: one page of each campaign is read, not its share of the scan budget
    assert rows.read.count("capped") <= QUEUE_PAGE_MIN and rows.read.count("blocked") <= QUEUE_PAGE_MIN
    rows.read.clear()
    parses.n = 0
    evaluated = env.engine.evaluations
    assert svc.lease_trial(host, timeout_s=0) is None
    assert (rows.read, parses.n, env.engine.evaluations) == ([], 0, evaluated)
    assert svc._scan_partial is False  # a waiting poll does not rescan on every wake
    env.apply(spec("victim", k=1))
    parses.n = 0
    assignment = env.lease(host)
    assert assignment is not None and assignment.trial.spec.campaign == "victim"
    assert set(rows.read) == {"victim"} and parses.n <= 3


def test_a_refused_group_is_evaluated_again_once_the_host_changes(env: Env, monkeypatch) -> None:
    env.task("t1")
    env.policy("needs_gpu", "placement", "host.labels.get('gpu') == 'yes'")
    host = env.host(slots=2)
    env.apply(spec("blocked", k=20, priority=10, policies={"placement": ["needs_gpu"]}))
    assert env.lease(host) is None
    rows = _Rows(env, monkeypatch)
    assert env.lease(host) is None and rows.read == []  # remembered, left out in SQL
    facts = env.plane.repo.require_host(host).facts
    assert facts is not None
    env.api(WORKER).register_host(facts, env.op(), slots=2, labels={"gpu": "yes"})
    assignment = env.lease(host)
    assert assignment is not None and assignment.trial.spec.campaign == "blocked"


def test_a_held_token_runs_again_once_its_cap_allows(env: Env, monkeypatch) -> None:
    env.task("t1")
    host = env.host(slots=4)
    env.apply(spec("capped", k=20, priority=10), principal=_capped_launcher(env, max_concurrent_trials=1))
    first = env.lease(host)
    assert first is not None and env.lease(host) is None
    rows = _Rows(env, monkeypatch)
    assert env.lease(host) is None and rows.read == []  # the held token's trials are left out in SQL
    env.commit(first)
    second = env.lease(host)
    assert second is not None and second.trial.spec.campaign == "capped"


def test_the_refusal_memo_is_bounded(env: Env) -> None:
    from nacra.control.scheduler import EXCLUDED_GROUPS_MAX, REFUSAL_STAMPS_MAX

    scheduler = env.plane.scheduler
    group = ("arm", "task", "version", "{}", "alice")
    for i in range(REFUSAL_STAMPS_MAX + 5):  # the host's free slots or facts kept changing
        scheduler.refuse("h_1", "camp", ("stamp", i), group)
    kept = [k for k in scheduler._refused if k[:2] == ("h_1", "camp")]
    assert len(kept) == REFUSAL_STAMPS_MAX
    assert scheduler.refusals("h_1", "camp", ("stamp", 0)) == set()  # the oldest went first
    last = ("stamp", REFUSAL_STAMPS_MAX + 4)
    for n in range(EXCLUDED_GROUPS_MAX + 50):
        scheduler.refuse("h_1", "camp", last, ("arm", "task", f"v{n}", "{}", "alice"))
    assert len(scheduler.refusals("h_1", "camp", last)) == EXCLUDED_GROUPS_MAX
    scheduler.keep_cursors("h_1", [])  # the campaign has no queued trials any more
    assert scheduler.refusals("h_1", "camp", last) == set()


def test_usd_cap_spend_is_read_from_the_index_not_the_event_log(env: Env, monkeypatch) -> None:
    """A max_usd_per_day cap far from reached reads the spend index, incrementally: no event is read
    by a scan or by the lease's write transaction, and a poll reads only the costs added since."""
    env.task("t1")
    host = env.host(slots=4)
    spender = _capped_launcher(env, max_usd_per_day=1_000_000.0)
    env.apply(spec("costly", k=6), principal=spender)
    for usd in (0.25, 0.5):
        assignment = env.lease(host)
        assert assignment is not None
        _commit_with_cost(env, assignment, usd)
    statements: list[str] = []
    monkeypatch.setattr(env.plane.db, "_pool_size", 0)  # every read on the traced write connection
    env.plane.db._conn.set_trace_callback(statements.append)
    try:
        assert env.lease(host) is not None
    finally:
        env.plane.db._conn.set_trace_callback(None)
    # the only read of the log is the event log's own chain head (for the lease's event)
    reads = [q for q in statements if "FROM events" in q and not q.startswith("SELECT seq, hash FROM events")]
    assert statements and reads == []
    assert any("token_spend" in q for q in statements)
    assert env.plane.spend.totals(env.clock.now()) == {spender.token_id: 0.75}


def test_spend_window_counts_the_last_24_hours_incrementally(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=4)
    spender = _capped_launcher(env, max_usd_per_day=1.0)
    env.apply(spec("costly", k=6), principal=spender)
    window = env.plane.spend
    _commit_with_cost(env, env.lease(host), 0.6)
    assert window.totals(env.clock.now()) == {spender.token_id: 0.6}
    env.clock.advance(3600)
    _commit_with_cost(env, env.lease(host), 0.3)
    assert window.totals(env.clock.now()) == {spender.token_id: 0.9}
    assert env.lease(host) is not None  # 0.9 < 1.0
    env.clock.advance(86400 - 1800)  # the first attempt left the window, the second has not
    assert window.totals(env.clock.now()) == {spender.token_id: 0.3}
    env.clock.advance(3600)
    assert window.totals(env.clock.now()) == {}
    fresh = SpendWindow(env.plane.db)  # the same answer counted from scratch
    assert fresh.totals(env.clock.now()) == window.totals(env.clock.now())


def test_campaign_spend_is_summed_from_the_index_incrementally(env: Env, monkeypatch) -> None:
    """A1: a campaign's budget.max_usd reads its reported cost from the spend index: a poll with
    nothing new reads only the index's head, and a rebuild of the projections keeps the sums."""
    env.task("t1")
    host = env.host(slots=4)
    env.apply(spec("costly", k=4, budget={"max_usd": 100.0}))
    for usd in (0.25, 0.5):
        _commit_with_cost(env, env.lease(host), usd)
    spend = env.plane.campaign_spend
    assert spend.totals() == {"costly": 0.75}
    statements: list[str] = []
    monkeypatch.setattr(env.plane.db, "_pool_size", 0)  # every read on the traced write connection
    env.plane.db._conn.set_trace_callback(statements.append)
    try:
        assert spend.totals() == {"costly": 0.75}
    finally:
        env.plane.db._conn.set_trace_callback(None)
    assert [q for q in statements if q.startswith("SELECT")] == [
        "SELECT COALESCE(MAX(seq), 0) AS n FROM token_spend"
    ]
    env.plane.projector.rebuild(env.plane.db)  # token_spend is filled again from the log
    assert spend.totals() == {"costly": 0.75}
    _commit_with_cost(env, env.lease(host), 0.25)
    assert spend.totals() == {"costly": 1.0}


def test_a_home_from_before_the_spend_index_and_scan_columns_is_filled_in(
    config: NacraConfig, clock: FakeClock
) -> None:
    """A database created before ``token_spend`` and the trials' scan columns existed gets both when
    it is opened, from the event log and the trial rows, and caps and scans work as before."""
    env = make_env(config, clock)
    env.plane.bootstrap("alice")
    env.task("t1")
    host = env.host(slots=4)
    spender = _capped_launcher(env, max_usd_per_day=1.0)
    env.apply(spec("costly", k=4), principal=spender)
    _commit_with_cost(env, env.lease(host), 0.6)
    _commit_with_cost(env, env.lease(host), 0.6)
    live = [tuple(r) for r in env.plane.db.query("SELECT * FROM token_spend ORDER BY seq")]
    columns = [
        tuple(r) for r in env.plane.db.query("SELECT id, task_version, launcher, launcher_token FROM trials")
    ]
    env.plane.close()
    conn = sqlite3.connect(config.db_path)
    conn.execute("DELETE FROM token_spend")
    conn.execute("DELETE FROM meta WHERE key = ?", [SPEND_BACKFILL_KEY])
    conn.execute("DROP INDEX trials_queued_scan")
    for name in ("task_version", "launcher", "launcher_token"):
        conn.execute(f"ALTER TABLE trials DROP COLUMN {name}")
    conn.commit()
    conn.close()
    env = make_env(config, clock)
    try:
        assert [tuple(r) for r in env.plane.db.query("SELECT * FROM token_spend ORDER BY seq")] == live
        assert sorted(
            tuple(r)
            for r in env.plane.db.query("SELECT id, task_version, launcher, launcher_token FROM trials")
        ) == sorted(columns)
        plan = env.plane.db.query(
            "EXPLAIN QUERY PLAN SELECT id, launcher, launcher_token FROM trials"
            " WHERE state = 'queued' AND campaign IS ? ORDER BY priority DESC, created_seq, id",
            ["costly"],
        )
        assert any("trials_queued_scan" in row[3] for row in plan)
        assert env.lease(host) is None  # 1.2 USD in the last 24 hours
        env.clock.advance(86401)
        assert env.lease(host) is not None
    finally:
        env.plane.close()


# ------------------------------------------------------------------------------ catalog writes


def test_a_commit_returns_while_a_long_query_holds_the_catalog(env: Env, tmp_path: Path) -> None:
    catalog = ParquetCatalog(tmp_path / "catalog", max_parts=2)  # compaction is due after every write
    env.plane.components.catalog = catalog
    env.task("t1")
    host = env.host(slots=4)
    env.apply(spec(k=4))
    holding, release = threading.Event(), threading.Event()

    def long_query() -> None:
        with catalog._rw.shared():
            holding.set()
            release.wait(20)

    query = threading.Thread(target=long_query, daemon=True)
    query.start()
    assert holding.wait(5)
    committed = []
    started = time.monotonic()
    try:
        for _ in range(3):
            assignment = env.lease(host)
            assert assignment is not None
            committed.append(env.commit(assignment).id)
        elapsed = time.monotonic() - started
    finally:
        release.set()
        query.join(10)
    assert elapsed < 5, elapsed  # before: the first commit's catalog flush waited for the query
    # fresh: the commits are in the catalog as soon as they returned
    rows = catalog.query("SELECT trial_id FROM trials WHERE state = 'committed' ORDER BY 1").rows
    assert [r[0] for r in rows] == sorted(committed)
    assert env.plane.catalog_backlog() == 0


class _CountingLock:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.taken = 0

    def __enter__(self) -> None:
        self._lock.acquire()
        self.taken += 1

    def __exit__(self, *exc: object) -> None:
        self._lock.release()


def test_the_backlog_is_written_in_short_batches(env: Env, monkeypatch) -> None:
    """A mutation's own flush waits for one backlog batch at most, never for the whole backlog."""
    monkeypatch.setattr(plane_module, "CATALOG_BACKLOG_BATCH", 2)
    env.task("t1")
    catalog = env.plane.components.catalog
    env.plane.components.catalog = None  # rows are queued while the catalog is missing
    env.plane.queue_catalog(trials=dict.fromkeys([f"tr_{i}" for i in range(5)], False), verdicts=[])
    env.plane.components.catalog = catalog
    lock = _CountingLock()
    env.plane._catalog_lock = lock  # type: ignore[assignment]
    assert env.plane.catalog_backlog() == 5
    assert env.plane.flush_catalog() == 5  # unknown trial ids are written as nothing and dropped
    assert env.plane.catalog_backlog() == 0 and lock.taken == 3


# ------------------------------------------------------------------------------ stored plans


def _plan_rows(env: Env) -> list[tuple]:
    return [tuple(r) for r in env.plane.db.query("SELECT * FROM plans ORDER BY id")]


def test_brief_parses_only_pending_owner_plans(env: Env, monkeypatch) -> None:
    env.task("t1")
    env.policy("big_plans", "approval", "'owner' if plan.create > 1 else 'controller'")
    api = env.api(ALICE_AGENT)
    for k in (1, 1, 1):  # controller-class plans
        api.campaign_apply(spec(k=k, policies={"approval": ["big_plans"]}), env.op())
    stale = api.campaign_apply(spec(k=2, policies={"approval": ["big_plans"]}), env.op()).result
    env.clock.advance(env.plane.config.limits.plan_ttl_s + 1)  # that owner-class plan expired
    pending = api.campaign_apply(spec(k=3, policies={"approval": ["big_plans"]}), env.op()).result
    approved = api.campaign_apply(spec(k=4, policies={"approval": ["big_plans"]}), env.op()).result
    env.api(ALICE).plan_approve(approved.id, env.op())
    assert len(_plan_rows(env)) == 6
    parsed: list[str] = []
    original = Plan.model_validate_json

    def counted(data: Any, *args: Any, **kwargs: Any) -> Plan:
        plan = original(data, *args, **kwargs)
        parsed.append(plan.id)
        return plan

    monkeypatch.setattr(Plan, "model_validate_json", counted)
    items = [a for a in env.api(ALICE).brief().attention if a.kind == "approval"]
    assert [a.subject for a in items] == [pending.id]
    assert parsed == [pending.id]  # filtered in SQL: no other plan was parsed
    assert stale.id not in parsed
    plan_sql = env.plane.db.query(
        "EXPLAIN QUERY PLAN SELECT data FROM plans"
        " WHERE julianday(json_extract(data, '$.expires_at')) > julianday(?)",
        ["2026-01-01T00:00:00.000000Z"],
    )
    assert any("plans_expiry" in row[3] for row in plan_sql)


def test_global_brief_cost_is_bounded_with_many_committed_trials(env: Env, monkeypatch) -> None:
    """r4-soak-3: a global brief read every trial of every campaign (progress, open proposals, the
    contested ones in created_seq order) and every plan. Each of its trial queries now reads an
    index range bounded by what it counts: progress from a covering index, proposals from the index
    of trials that have one, queued placement groups from queued trials' columns alone."""
    from nacra.control.db import Database

    env.task("t1")
    host = env.host()
    void = Classification(kind=ClassKind.VOID, reason="verifier-broken")
    for n in range(3):
        env.apply(spec(f"c{n}", k=4))
        for _ in range(3):
            env.commit(env.lease(host), passed=None, reward=None, classification=void)  # VOID proposals
    env.policy("big_plans", "approval", "'owner' if plan.create > 1 else 'controller'")
    env.api(ALICE_AGENT).campaign_apply(spec("c3", k=3, policies={"approval": ["big_plans"]}), env.op())
    seen: list[tuple[str, list[Any]]] = []
    query = Database.query

    def recorded(self: Database, sql: str, params: Any = ()) -> list[sqlite3.Row]:
        seen.append((sql, list(params)))
        return query(self, sql, params)

    monkeypatch.setattr(Database, "query", recorded)
    brief = env.api(ALICE).brief(budget_tokens=100_000)
    monkeypatch.setattr(Database, "query", query)
    assert sum(a.kind == "proposal" for a in brief.attention) >= 3 and brief.progress["c0"].total == 4
    plans: dict[str, list[str]] = {}
    for sql, params in seen:
        if " trials" in sql or " plans" in sql:
            plans[sql] = [str(r[3]) for r in env.plane.db.query("EXPLAIN QUERY PLAN " + sql, params)]
    assert plans
    for sql, plan in plans.items():
        assert not any(step.startswith(("SCAN trials", "SCAN plans")) for step in plan), (sql, plan)
        assert not any("trials_campaign_seq" in step for step in plan), (sql, plan)  # all of a campaign
    progress = next(p for q, p in plans.items() if q.startswith("SELECT state, verdict, COUNT(*)"))
    assert any("COVERING INDEX trials_progress" in step for step in progress)
    sql, groups = next((q, p) for q, p in plans.items() if q.startswith("WITH g AS"))
    assert "json_extract" not in sql  # the task_version column, which the queue scan's index holds
    assert any("trials_queued_scan" in step or "state=?" in step for step in groups), groups  # queued only
    proposals = [p for q, p in plans.items() if "'$.proposal') IS NOT NULL" in q]
    assert len(proposals) == 2 and all(any("trials_proposal" in s for s in p) for p in proposals)


def test_plans_are_pruned_after_the_retention_and_rebuild_agrees(env: Env) -> None:
    env.task("t1")
    api = env.api(ALICE_AGENT)
    old = api.campaign_apply(spec(k=1), env.op()).result
    limits = env.plane.config.limits
    env.clock.advance(limits.plan_ttl_s + 1)
    recent = api.campaign_apply(spec(k=2), env.op()).result  # `old` expired, but within retention
    assert env.plane.repo.plan(old.id) is not None
    env.clock.advance(limits.op_id_retention_days * 86400)
    kept = api.campaign_apply(spec(k=3), env.op()).result
    assert env.plane.repo.plan(old.id) is None  # expired longer than op_id_retention_days ago
    assert env.plane.repo.plan(recent.id) is not None and env.plane.repo.plan(kept.id) is not None
    env.control()
    with pytest.raises(NotFound):
        api.campaign_apply(spec(k=1), env.op(), dry_run=False, plan_id=old.id)
    env.clock.advance(limits.plan_ttl_s + 2)
    env.control()  # the first lease expired meanwhile
    api.campaign_apply(spec(k=1), env.op(), dry_run=False)  # an apply without a dry run prunes too
    assert env.plane.repo.plan(recent.id) is None and env.plane.repo.plan(kept.id) is not None
    live = _plan_rows(env)
    env.plane.projector.rebuild(env.plane.db)
    assert _plan_rows(env) == live


# ============================== R5 C10: planning lists the task store outside the write transaction


def _record_store_reads(env: Env, monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, bool]]:
    """Every ``list``/``version``/``get`` of the task store, with whether it ran inside the write
    transaction."""
    seen: list[tuple[str, bool]] = []
    for name in ("list", "version", "get"):
        original = getattr(env.tasks, name)

        def spy(*args: Any, _name: str = name, _original: Any = original, **kwargs: Any) -> Any:
            seen.append((_name, env.plane.db.in_tx))
            return _original(*args, **kwargs)

        monkeypatch.setattr(env.tasks, name, spy)
    return seen


def test_a_dry_run_lists_tasks_outside_the_write_transaction(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """r5-soak-2: a dry run, the apply of its plan and an owner's approval list the tasks (and read
    every version) before the write transaction; inside it they only compare the task stamp."""
    for name in ("t1", "t2", "t3"):
        env.task(name)
    env.policy("gate", "approval", "'owner'")
    seen = _record_store_reads(env, monkeypatch)
    plan = env.api(ALICE_AGENT).campaign_apply(spec("camp", policies={"approval": ["gate"]}), env.op()).result
    assert set(plan.task_versions) == {"t1", "t2", "t3"}
    assert seen and not [read for read in seen if read[1]]  # nothing read inside the transaction
    seen.clear()
    env.api(ALICE).plan_approve(plan.id, env.op())
    env.control("camp")
    applied = env.api(ALICE_AGENT).campaign_apply(None, env.op(), dry_run=False, plan_id=plan.id).result
    assert applied.applied and len(applied.create) == 6
    assert seen and not [read for read in seen if read[1]]


def test_a_plan_is_made_again_inside_when_a_task_moved_meanwhile(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass before the transaction read the task stamp before listing: a task that moves while
    it lists changes the stamp, so the transaction lists again and plans on the new head."""
    env.task("t1")
    env.task("t2")
    original = env.tasks.list
    moved: dict[str, str] = {}
    inside: list[bool] = []

    def moving_list(labels=None):  # type: ignore[no-untyped-def]
        inside.append(env.plane.db.in_tx)
        listed = original(labels)
        if not moved:  # the first listing (before the transaction): t1 moves right after it
            moved["t1"] = env.task("t1", **{"instruction.md": "Write hello.txt twice\n"}).id
        return listed

    monkeypatch.setattr(env.tasks, "list", moving_list)
    plan = env.api(ALICE_AGENT).campaign_apply(spec("camp"), env.op(), dry_run=True).result
    assert plan.task_versions["t1"] == moved["t1"]
    assert {p.task_version for p in plan.create if p.task == "t1"} == {moved["t1"]}
    assert inside == [False, True]  # listed again inside, once


def test_arm_counts_uses_covering_index_without_temp_btree(env: Env) -> None:
    """Repo.arm_counts should be answered directly from trials_campaign_counts without touching the
    table heap or building a temp B-tree for GROUP BY."""
    plan = [
        str(r["detail"])
        for r in env.plane.db.query(
            "EXPLAIN QUERY PLAN SELECT arm, task, verdict, state IN ('failed', 'quarantined') AS ended,"
            " state, COUNT(*) AS n FROM trials WHERE campaign = 'camp' AND state != 'cancelled'"
            " GROUP BY arm, task, verdict, state"
        )
    ]
    assert any("COVERING INDEX trials_campaign_counts" in step for step in plan), plan
    assert not any("TEMP B-TREE" in step for step in plan), plan


def test_trial_parse_cache_revalidates_on_row_change(env: Env) -> None:
    """The content-keyed TrialParseCache serves unchanged rows without re-parsing and immediately
    re-parses if the stored JSON changes (including an out-of-band SQLite edit)."""
    env.task("t1")
    env.apply(spec(k=2))
    first = env.plane.repo.trials(campaign="camp")
    second = env.plane.repo.trials(campaign="camp")
    assert first == second
    tid = first[0].id
    updated = first[0].model_copy(update={"version": first[0].version + 99})
    with env.plane.db.tx() as conn:
        conn.execute(
            "UPDATE trials SET data = ? WHERE id = ?",
            (env.plane.projector._json(updated), tid),
        )
    reloaded = env.plane.repo.require_trial(tid)
    assert reloaded.version == updated.version
