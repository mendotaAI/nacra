"""Ended trials: cancel feedback, brief progress counts, failed trials and explicit retries."""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path

import pytest
from control_fakes import ALICE, ALICE_AGENT, ALICE_AGENT_2, WORKER, Env, spec

from nacra.control.db import PROJECTION_TABLES
from nacra.control.plane import ControlPlane
from nacra.core.bundle import ScrubFinding, ScrubReport
from nacra.core.clock import format_ts
from nacra.core.errors import CampaignControlled, InvalidRequest, OpIdReused, Unavailable
from nacra.core.models import Classification, ClassKind, Outcome, OutcomeStatus, Trial, TrialState, Verdict
from nacra.store.catalog import ParquetCatalog

NO_RESULT = Classification(kind=ClassKind.INFRA, reason="no-result", retryable=True)
IMAGE_GONE = Classification(kind=ClassKind.INFRA, reason="image-not-found", retryable=False)


def _projections(env: Env) -> dict[str, list[tuple]]:
    return {
        table: [tuple(row) for row in env.plane.db.query(f"SELECT * FROM {table} ORDER BY 1")]
        for table in PROJECTION_TABLES
    }


def test_cancelling_ended_trials_warns_with_their_state(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=2))
    committed = env.commit(env.lease(host))
    queued = next(t for t in env.plane.repo.trials(campaign="camp") if t.state is TrialState.QUEUED)
    api = env.api(ALICE_AGENT)
    result = api.trial_cancel([committed.id, queued.id], "duplicate", env.op("trial.cancel"))
    assert result.result == [queued.id]
    assert any(f"{committed.id} (committed)" in w for w in result.warnings)
    again = api.trial_cancel([committed.id, queued.id], "duplicate", env.op("trial.cancel"))
    assert again.result == [] and again.seq is None
    assert any(f"{queued.id} (cancelled)" in w and "skipped 2" in w for w in again.warnings)


def test_brief_progress_counts_verdicts_of_live_trials_only(env: Env) -> None:
    """Cancelling most of a campaign leaves its PENDING verdict count at the trials still wanted."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=60))
    env.commit(env.lease(host), passed=True, reward=1.0)  # committed, its verdict still PENDING
    env.control("camp")
    env.api(ALICE_AGENT).campaign_apply(spec(k=11), env.op("campaign.apply"), dry_run=False)
    progress = env.api(ALICE).brief().progress["camp"]
    assert progress.total == 60 and progress.states["cancelled"] == 49
    assert progress.states["queued"] == 10 and progress.states["committed"] == 1
    assert progress.verdicts == {"PENDING": 11}  # never the 60 that a cancelled trial would add
    assert progress.pending_audit == 1


def _lose_every_lease(env: Env, host: str, attempts: int) -> Trial:
    trial = None
    for _ in range(attempts):
        assignment = env.lease(host)
        assert assignment is not None
        trial = assignment.trial
        env.clock.advance(1)  # its worker started it (a lease never renewed lapses uncounted) ...
        env.api(WORKER).heartbeat(trial.id, assignment.lease.id, assignment.lease.epoch)
        env.clock.advance(env.plane.config.leases.trial_ttl_s + 1)  # ... and then went away
        env.plane.sweep()
    assert trial is not None
    return env.plane.repo.require_trial(trial.id)


def test_a_trial_out_of_attempts_is_failed_with_an_infra_proposal_and_can_be_retried(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=2))
    failed = _lose_every_lease(env, host, attempts=2)
    assert failed.state is TrialState.FAILED and failed.attempt == 2
    assert failed.verdict is Verdict.PENDING and failed.reward is None
    assert failed.proposal is not None and failed.proposal.verdict is Verdict.INFRA
    assert failed.proposal.reason == "lease_lost" and not failed.proposal.ratified
    assert [h.reason for h in failed.history] == ["lease_lost", "lease_lost"]

    (stats,) = env.api(ALICE).campaign_get("camp").stats
    assert (stats.failed, stats.pending, stats.infra, stats.remaining) == (1, 0, 0, 0)
    brief = env.api(ALICE).brief()
    (item,) = [a for a in brief.attention if a.kind == "failed"]
    assert item.subject == "camp" and "1 failed trial(s)" in item.summary and '"lease_lost" 1' in item.summary

    # re-apply keeps the failed trial (its key is satisfied); a retry is explicit
    plan = env.api(ALICE_AGENT).campaign_apply(spec(k=1, max_attempts=2), env.op("campaign.apply")).result
    assert plan.create == [] and plan.keep == 1
    retried = env.api(ALICE_AGENT).trial_retry([failed.id], "worker fixed", env.op("trial.retry"))
    assert retried.result == [failed.id]
    again = env.plane.repo.require_trial(failed.id)
    assert again.state is TrialState.QUEUED and again.attempt == 3 and again.attempt_base == 2
    assert again.proposal is None and len(again.history) == 2  # the ended attempts stay for audit
    assert again.attempts_left == 1  # a fresh budget of max_attempts=2
    assignment = env.lease(host)
    assert assignment is not None and assignment.trial.id == failed.id
    committed = env.commit(assignment)
    assert committed.state is TrialState.COMMITTED and committed.attempt == 3
    assert not [a for a in env.api(ALICE).brief().attention if a.kind == "failed"]


def test_retry_needs_the_controller_and_skips_trials_that_did_not_fail(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=2, max_attempts=1))
    failed = _lose_every_lease(env, host, attempts=1)
    queued = next(t for t in env.plane.repo.trials(campaign="camp") if t.state is TrialState.QUEUED)
    with pytest.raises(CampaignControlled):
        env.api(ALICE_AGENT_2).trial_retry([failed.id], "fixed", env.op("trial.retry"))
    result = env.api(ALICE_AGENT).trial_retry([queued.id], "fixed", env.op("trial.retry"))
    assert result.result == [] and result.seq is None
    assert any(f"{queued.id} is queued" in w for w in result.warnings)


def test_a_quarantined_trial_is_done_and_retried_only_on_request(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1))
    assignment = env.lease(host)
    leak = ScrubReport(clean=False, findings=[ScrubFinding(path="output/x", rule="regex:token")])
    env.api(WORKER).quarantine_trial(
        assignment.trial.id, assignment.lease.id, assignment.lease.epoch, leak, env.op("trial.quarantine")
    )
    trial = env.plane.repo.require_trial(assignment.trial.id)
    assert trial.state is TrialState.QUARANTINED and [h.reason for h in trial.history] == ["quarantined"]
    assert trial.proposal is not None and trial.proposal.verdict is Verdict.INFRA
    (stats,) = env.api(ALICE).campaign_get("camp").stats
    assert (stats.quarantined, stats.pending, stats.remaining) == (1, 0, 0)
    api = env.api(ALICE_AGENT)
    plain = api.trial_retry([trial.id], "fixed the leak", env.op("trial.retry"))
    assert plain.result == [] and any("quarantined=true; CLI: --quarantined" in w for w in plain.warnings)
    assert api.trial_retry([trial.id], "fixed the leak", env.op("trial.retry"), quarantined=True).result == [
        trial.id
    ]
    assert env.plane.repo.require_trial(trial.id).state is TrialState.QUEUED


def test_a_confirm_policy_may_ratify_the_infra_verdict_of_a_failed_trial(env: Env) -> None:
    """There is no built-in ratification; a user's confirm policy may ratify the INFRA proposal, and a
    retry then returns the verdict to PENDING."""
    env.task("t1")
    host = env.host()
    env.policy("confirm_completed", "confirm", "outcome.status == 'completed'")
    env.apply_as_human(spec(k=1, max_attempts=1, policies={"confirm": ["confirm_completed"]}))
    failed = _lose_every_lease(env, host, attempts=1)
    assert failed.verdict is Verdict.PENDING and failed.proposal is not None  # status error: not confirmed
    env.policy("confirm_infra", "confirm", "outcome.status == 'error'")
    lease = env.api(ALICE_AGENT).controller_acquire("camp", env.op("controller.acquire")).result
    env.api(ALICE_AGENT).controller_release("camp", lease.id, env.op("controller.release"))
    env.apply_as_human(spec(k=1, max_attempts=1, policies={"confirm": ["confirm_infra"]}))
    env.api(ALICE_AGENT).trial_retry([failed.id], "again", env.op("trial.retry"))
    failed = _lose_every_lease(env, host, attempts=1)
    assert failed.state is TrialState.FAILED and failed.verdict is Verdict.INFRA and failed.reward is None
    env.api(ALICE_AGENT).trial_retry([failed.id], "again", env.op("trial.retry"))
    again = env.plane.repo.require_trial(failed.id)
    assert again.state is TrialState.QUEUED and again.verdict is Verdict.PENDING
    assert env.catalog.verdicts[-1].verdict is Verdict.PENDING and env.catalog.verdicts[-1].reason == "retry"


# ---------------------------------------------------------------- INFRA outcomes out of attempts


def test_a_retryable_infra_outcome_on_the_last_attempt_fails_the_trial(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=2))
    first = env.commit(env.lease(host), passed=None, reward=None, classification=NO_RESULT)
    assert first.state is TrialState.QUEUED and first.attempt == 2  # an attempt was left
    last = env.lease(host)
    assert last is not None
    failed = env.commit(last, passed=None, reward=None, classification=NO_RESULT)
    # out of attempts it ends like a lost lease: failed, never committed
    assert failed.state is TrialState.FAILED and failed.outcome is None and failed.bundle is None
    assert failed.classification == NO_RESULT
    assert [h.reason for h in failed.history] == ["infra:no-result", "infra:no-result"]
    assert failed.history[-1].outcome is not None and failed.history[-1].bundle is not None
    assert failed.proposal is not None and failed.proposal.verdict is Verdict.INFRA
    assert failed.proposal.reason == "no-result" and failed.verdict is Verdict.PENDING
    assert "trial.failed" in env.events(["trial.failed"]) and not env.events(["trial.committed"])
    (stats,) = env.api(ALICE).campaign_get("camp").stats
    assert (stats.failed, stats.pending, stats.remaining) == (1, 0, 0)
    (item,) = [a for a in env.api(ALICE).brief().attention if a.kind == "failed"]
    assert '"infra:no-result" 1' in item.summary and item.untrusted


def test_retry_requeues_a_trial_that_ran_out_of_attempts_on_infra(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=2, max_attempts=1))
    failed = env.commit(env.lease(host), passed=None, reward=None, classification=NO_RESULT)
    assert failed.state is TrialState.FAILED
    # a home from before this fix holds the other kind: committed with an INFRA classification
    committed = env.commit(env.lease(host), passed=None, reward=None, classification=IMAGE_GONE)
    assert committed.state is TrialState.COMMITTED and committed.proposal is not None
    bundle = committed.bundle
    ids = [failed.id, committed.id]
    result = env.api(ALICE_AGENT).trial_retry(ids, "image pushed", env.op("trial.retry"))
    assert sorted(result.result) == sorted(ids) and not result.warnings
    for trial_id in (failed.id, committed.id):
        again = env.plane.repo.require_trial(trial_id)
        assert again.state is TrialState.QUEUED and again.attempt == 2 and again.attempt_base == 1
        assert again.proposal is None and again.verdict is Verdict.PENDING and again.outcome is None
    moved = env.plane.repo.require_trial(committed.id)
    (attempt,) = moved.history  # the committed attempt joins the history
    assert attempt.reason == "infra:image-not-found" and attempt.bundle == bundle
    assert attempt.classification == IMAGE_GONE and attempt.outcome is not None
    before = _projections(env)
    env.plane.projector.rebuild(env.plane.db)
    assert _projections(env) == before
    # a committed trial with an ok classification is evidence, never retried
    graded = env.commit(env.lease(host))
    skipped = env.api(ALICE_AGENT).trial_retry([graded.id], "again", env.op("trial.retry"))
    assert skipped.result == [] and any(f"{graded.id} is committed" in w for w in skipped.warnings)


def test_a_non_retryable_infra_outcome_still_commits(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=3))
    trial = env.commit(env.lease(host), passed=None, reward=None, classification=IMAGE_GONE)
    assert trial.state is TrialState.COMMITTED and trial.attempt == 1 and not trial.history
    assert trial.proposal is not None and trial.proposal.verdict is Verdict.INFRA
    assert trial.classification == IMAGE_GONE and trial.bundle is not None


# -------------------------------------------------------- op_ids whose result stopped holding


def test_a_retry_repeated_after_the_trial_failed_again_is_stale(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    failed = _lose_every_lease(env, host, attempts=1)
    api = env.api(ALICE_AGENT)
    op_id = "trial.retry:fixed"  # hash(ids, reason) alone, as AGENTS.md used to suggest
    assert api.trial_retry([failed.id], "fixed", op_id).result == [failed.id]
    assert api.trial_retry([failed.id], "fixed", op_id).replayed  # still queued: the retry holds
    again = _lose_every_lease(env, host, attempts=1)
    assert again.state is TrialState.FAILED
    with pytest.raises(OpIdReused) as err:  # never "retried 1" while nothing was requeued
        api.trial_retry([failed.id], "fixed", op_id)
    assert f"{failed.id} (failed)" in err.value.details["stale"]
    assert api.trial_retry([failed.id], "fixed", op_id + ":2").result == [failed.id]
    assert env.plane.repo.require_trial(failed.id).state is TrialState.QUEUED


def test_a_cancel_repeated_after_a_retry_is_stale(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=2, max_attempts=1))
    failed = _lose_every_lease(env, host, attempts=1)
    queued = next(t for t in env.plane.repo.trials(campaign="camp") if t.state is TrialState.QUEUED)
    api = env.api(ALICE_AGENT)
    op_id = "trial.cancel:both"
    first = api.trial_cancel([queued.id, failed.id], "enough", op_id)
    assert first.result == [queued.id]  # the failed one had ended: skipped
    assert api.trial_cancel([queued.id, failed.id], "enough", op_id).replayed
    api.trial_retry([failed.id], "one more", env.op("trial.retry"))
    with pytest.raises(OpIdReused) as err:  # the retried trial runs again: the cancel no longer holds
        api.trial_cancel([queued.id, failed.id], "enough", op_id)
    assert f"{failed.id} (queued)" in err.value.details["stale"]
    assert api.trial_cancel([queued.id, failed.id], "enough", op_id + ":2").result == [failed.id]


def test_a_propose_repeated_after_a_ratify_is_stale(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1))
    trial = env.commit(env.lease(host), passed=None, reward=None, classification=IMAGE_GONE)
    agent = env.api(ALICE_AGENT)
    op_id = "verdict.propose:void"
    made = agent.verdict_propose(trial.id, Verdict.VOID, op_id, reason="bad image", supersedes=Verdict.INFRA)
    assert agent.verdict_propose(
        trial.id, Verdict.VOID, op_id, reason="bad image", supersedes=Verdict.INFRA
    ).replayed  # the proposal is still open
    env.api(ALICE).verdict_ratify(trial.id, Verdict.VOID, env.op("verdict.ratify"))
    with pytest.raises(OpIdReused) as err:
        agent.verdict_propose(trial.id, Verdict.VOID, op_id, reason="bad image", supersedes=Verdict.INFRA)
    assert "no longer open" in err.value.details["stale"] and "VOID" in err.value.details["stale"]
    assert made.result.verdict is Verdict.VOID
    assert env.plane.repo.require_trial(trial.id).verdict is Verdict.VOID


def test_a_contradictory_outcome_warning_is_recorded_on_the_event(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1))
    assignment = env.lease(host)
    assert assignment is not None
    committed = env.commit(assignment, passed=True, reward=0.0)
    (event,) = env.plane.events.read(0, ["trial.committed"])
    (warning,) = event.data["outcome_warnings"]
    assert "passed=True disagrees with reward 0" in warning
    assert committed.outcome_warnings == [warning]
    env.plane.projector.rebuild(env.plane.db)
    assert env.plane.repo.require_trial(committed.id).outcome_warnings == [warning]


# ------------------------------------------------------------------ fenced releases after an outage

FENCED = Classification(kind=ClassKind.INFRA, reason="worker-fenced", retryable=True)


def _frozen(env: Env, seconds: float) -> None:
    """The control plane does not run for ``seconds`` and its watchdog then sees the gap."""
    mono = [1000.0]
    env.plane.monotonic = lambda: mono[0]
    env.plane.note_alive()
    env.clock.advance(seconds)
    mono[0] += seconds
    env.plane.note_alive()


def _fence(env: Env, assignment) -> Trial:  # type: ignore[no-untyped-def]
    env.api(WORKER).release_trial(
        assignment.trial.id, assignment.lease.id, assignment.lease.epoch, FENCED, env.op()
    )
    return env.plane.repo.require_trial(assignment.trial.id)


def test_a_fenced_release_after_a_control_plane_pause_keeps_the_attempt(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    first = env.lease(host)
    assert first is not None
    _frozen(env, 45)  # longer than the worker waits without a renewal, in a real freeze
    trial = _fence(env, first)
    assert trial.state is TrialState.QUEUED and trial.attempt == 2 and trial.attempt_base == 1
    assert trial.not_before is None and trial.avoid == {}  # the host was not at fault
    last = trial.history[-1]
    assert last.reason == "released:worker-fenced" and last.counted is False
    assert last.detail is not None and last.detail.startswith("not counted against max_attempts: nacrad")
    env.clock.advance(1)
    second = env.lease(host)  # at once, on the same host
    assert second is not None and second.trial.id == trial.id
    # leased after the outage: a fenced release of this attempt counts (and it was the last one)
    assert _fence(env, second).state is TrialState.FAILED


def test_a_fenced_release_renewed_since_the_pause_uses_the_attempt(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    _frozen(env, 45)
    env.clock.advance(1)
    env.api(WORKER).heartbeat(assignment.trial.id, assignment.lease.id, assignment.lease.epoch)
    trial = _fence(env, assignment)  # it could renew after the outage: the fence was its own
    assert trial.state is TrialState.FAILED and trial.history[-1].counted is True


def _restart(env: Env, down_s: float) -> None:
    """nacrad stops, stays down for ``down_s`` and starts again (restart grace on)."""
    env.plane.close()
    env.clock.advance(down_s)
    env.plane = ControlPlane(env.plane.config, env.plane.components, clock=env.clock)
    env.plane.start()


def _beat(env: Env, assignment) -> None:  # type: ignore[no-untyped-def]
    env.api(WORKER).heartbeat(assignment.trial.id, assignment.lease.id, assignment.lease.epoch)


def test_a_fenced_release_after_a_restart_keeps_the_attempt_though_the_heartbeat_renewed_first(
    env: Env,
) -> None:
    """R5-CH-1: the worker fenced itself during a restart longer than the lease TTL; its heartbeat,
    which keeps trying, renewed the lease (kept alive by restart grace) before its release arrived.
    The release is judged on the renewal before that gap, so the outage keeps the attempt."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    leased = env.clock.now()
    _restart(env, env.plane.config.leases.trial_ttl_s + 5)  # 80 s: a real worker fences meanwhile
    env.clock.advance(1)
    _beat(env, assignment)  # the retrying heartbeat gets through first
    trial = _fence(env, assignment)
    assert trial.state is TrialState.QUEUED and trial.attempts_left == 0
    last = trial.history[-1]
    assert last.reason == "released:worker-fenced" and last.counted is False
    assert last.detail is not None and "nacrad restarted at" in last.detail
    assert f"last renewal before it went a whole lease TTL without one at {format_ts(leased)}" in last.detail


def test_a_fenced_release_after_a_long_freeze_keeps_the_attempt_though_the_heartbeat_renewed_first(
    env: Env,
) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    _frozen(env, env.plane.config.leases.trial_ttl_s + 15)  # 90 s: longer than the TTL
    env.clock.advance(1)
    _beat(env, assignment)
    trial = _fence(env, assignment)
    assert trial.state is TrialState.QUEUED and trial.history[-1].counted is False
    assert "(a freeze)" in (trial.history[-1].detail or "")


def test_a_fenced_release_after_refused_writes_keeps_the_attempt_though_the_heartbeat_renewed_first(
    env: Env,
) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    env.clock.advance(5)
    _disk_full_for(env, 90, assignment)
    env.plane.sweep()  # writes work again: the lease is compensated for the time they failed
    env.clock.advance(1)
    _beat(env, assignment)  # renewed 96 s after the last renewal, after the outage ended
    trial = _fence(env, assignment)
    assert trial.state is TrialState.QUEUED and trial.history[-1].counted is False
    assert "could not write its database from" in (trial.history[-1].detail or "")


def test_a_renewal_within_a_ttl_after_the_gap_keeps_the_renewal_judged(env: Env) -> None:
    """The renewal before the gap is judged while the release follows the renewal that ended the
    gap within the fence slack (two heartbeat intervals): the worker fenced in that gap, whatever
    its heartbeat renewed since."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    leased = env.clock.now()
    _restart(env, 80)
    for _ in range(2):  # on-time renewals after the gap
        env.clock.advance(15)
        _beat(env, assignment)
    lease = env.plane.leases.get(assignment.lease.id)
    assert lease is not None and lease.renewed_at > leased
    assert env.plane.leases.renewal_before_gap(lease) == leased
    assert _fence(env, assignment).history[-1].counted is False


def test_a_fenced_release_long_after_a_survived_gap_is_judged_on_the_renewals_since(env: Env) -> None:
    """R5 review: the lease survived a restart (its heartbeat hung through it and then renewed), ran
    on for ten minutes, then the worker went silent on its own while nacrad ran for 60 s before an
    unrelated restart. The fenced release counts: the old gap no longer decides."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    _restart(env, 80)
    env.clock.advance(1)
    _beat(env, assignment)  # the first gap ends; the worker never fenced
    for _ in range(40):
        env.clock.advance(15)
        _beat(env, assignment)
    env.clock.advance(60)
    env.api(ALICE).journal_append("still running", env.op())
    _restart(env, 30)
    env.clock.advance(1)
    _beat(env, assignment)
    trial = _fence(env, assignment)
    assert trial.state is TrialState.FAILED and trial.history[-1].counted is True


@pytest.mark.parametrize("renewed_first", [False, True], ids=["released-at-once", "heartbeat-first"])
def test_a_fence_long_after_a_survived_gap_and_an_own_stall_is_charged(env: Env, renewed_first: bool) -> None:
    """R6-CH-3 (E4b): the lease survived a restart (its heartbeat renewed right after it, so the
    worker never fenced), renewed on time once more, then its worker stalled on its own while
    nacrad ran for longer than the fence slack, before an unrelated restart. The fenced release
    counts, whether it comes at once or after a heartbeat that got through first: the old gap no
    longer decides once the release does not follow it within the slack, nor once a later on-time
    renewal started a gap of its own."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    _restart(env, 80)  # restart 1: a gap of a whole TTL
    env.clock.advance(1)
    _beat(env, assignment)  # ends the gap: the worker never fenced
    env.clock.advance(15)
    _beat(env, assignment)  # on time; then the worker stalls
    for _ in range(4):  # nacrad up and busy for 40 s, more than two heartbeat intervals
        env.clock.advance(10)
        env.api(ALICE).journal_append("still running", env.op())
    _restart(env, 80)  # restart 2, unrelated to the stall
    env.clock.advance(1)
    if renewed_first:
        _beat(env, assignment)
    trial = _fence(env, assignment)
    assert trial.state is TrialState.FAILED and trial.history[-1].counted is True


def test_a_fenced_release_after_a_restart_loop_with_one_renewal_between_keeps_the_attempt(env: Env) -> None:
    """The worker fenced in restart 1; its heartbeat got through once before restart 2, and again
    after it, before the release: the release is judged on the renewal before restart 1."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    leased = env.clock.now()
    _restart(env, 80)
    env.clock.advance(1)
    _beat(env, assignment)  # the release is still on its way
    env.clock.advance(1)
    _restart(env, 80)
    env.clock.advance(1)
    _beat(env, assignment)
    trial = _fence(env, assignment)
    assert trial.state is TrialState.QUEUED and trial.history[-1].counted is False
    assert f"without one at {format_ts(leased)}" in (trial.history[-1].detail or "")


def test_a_fenced_release_after_a_restart_loop_is_judged_on_the_outage_that_fenced_it(env: Env) -> None:
    """R5-CH-2: nacrad was down for 35 s, came back for 3 s while the workers could not get
    through, and went down again. The second restart's outage began at the first one's start (more
    than two heartbeat intervals after the lease's renewal), but the first restart, read back from
    the log, fenced the lease: the release keeps the attempt."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    leased = env.clock.now()
    _restart(env, 35)  # restart 1: its outage began at the lease grant
    first = env.plane.started_event
    assert first is not None and first.data["last_activity"] == format_ts(leased)
    env.clock.advance(3)
    _restart(env, 20)  # restart 2: its last sign of life is restart 1's start
    assert env.plane.leases.restart is not None and env.plane.leases.restart.start == first.ts
    env.clock.advance(1)
    trial = _fence(env, assignment)
    assert trial.state is TrialState.QUEUED and trial.history[-1].counted is False
    assert f"nacrad restarted at {format_ts(first.ts)}" in (trial.history[-1].detail or "")


def test_a_fenced_release_after_a_restart_keeps_the_attempt(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    env.plane.close()
    env.clock.advance(20)
    env.plane = ControlPlane(env.plane.config, env.plane.components, clock=env.clock)
    env.plane.start()  # the restart grace keeps the lease, and the restart is the outage
    trial = _fence(env, assignment)
    assert trial.state is TrialState.QUEUED and trial.attempts_left == 0
    assert trial.history[-1].detail is not None and "nacrad restarted at" in trial.history[-1].detail


def test_a_fenced_release_counts_when_the_worker_stopped_renewing_before_the_restart(env: Env) -> None:
    """The control plane ran and wrote events for 60 s (four heartbeat intervals) after the lease's
    last renewal, then restarted: the worker went silent on its own, so its fenced release counts."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    for _ in range(6):  # nacrad up and busy, the worker silent
        env.clock.advance(10)
        env.api(ALICE).journal_append("busy", env.op())
    env.plane.close()
    env.clock.advance(10)
    env.plane = ControlPlane(env.plane.config, env.plane.components, clock=env.clock)
    env.plane.start()
    trial = _fence(env, assignment)
    assert trial.state is TrialState.FAILED
    assert trial.history[-1].reason == "released:worker-fenced" and trial.history[-1].counted is True


def test_a_fenced_release_counts_when_only_other_hosts_kept_calling_before_the_restart(env: Env) -> None:
    """Heartbeats and lease polls are not events: another host's calls show the control plane ran."""
    env.task("t1")
    host, other = env.host(), env.host("other")
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    for _ in range(3):
        env.clock.advance(15)
        assert env.lease(other) is None  # nothing to lease, but the poll is a host contact
    env.plane.close()
    env.clock.advance(5)
    env.plane = ControlPlane(env.plane.config, env.plane.components, clock=env.clock)
    env.plane.start()
    assert _fence(env, assignment).history[-1].counted is True


def test_a_worker_that_stalled_before_a_restart_of_an_idle_plane_is_charged(env: Env) -> None:
    """R6-CH-2: one worker and nothing else calling. The worker renewed, then stalled; nacrad's
    sweeper ran on for 40 s (more than two heartbeat intervals) before it was killed. Its own
    liveness tick is the restart's outage start, so the fenced release counts instead of being
    excused as if the worker had renewed until the restart (C16)."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    env.clock.advance(5)
    _beat(env, assignment)  # the last renewal
    for _ in range(8):  # the worker is stalled; the daemon's sweeper runs (every second; here 5 s)
        env.clock.advance(5)
        env.plane.sweep()
    ticked = env.clock.now()
    _restart(env, 60)
    assert env.plane.started_event is not None
    assert env.plane.started_event.data["last_activity"] == format_ts(ticked)
    trial = _fence(env, assignment)
    assert trial.state is TrialState.FAILED and trial.history[-1].counted is True


def test_the_liveness_tick_is_not_written_while_the_database_refuses_writes(env: Env) -> None:
    env.plane.sweep()
    before = env.plane.db.meta("alive_at")
    assert before is not None
    db = env.plane.db
    full = _FullDisk(db._conn)
    db._conn = full  # type: ignore[assignment]
    try:
        env.clock.advance(20)
        env.plane.sweep()  # tries once, the write fails: recorded as a write failure, not raised
        assert db.write_failure is not None
        failures = db.write_failure.failures
        env.clock.advance(20)
        env.plane.sweep()  # skipped while writes fail
        assert db.write_failure.failures == failures
    finally:
        db._conn = full.conn  # type: ignore[assignment]
    assert env.plane.db.meta("alive_at") == before
    env.clock.advance(1)
    env.api(ALICE).journal_append("disk freed", env.op())  # a write works again
    env.plane.sweep()
    assert env.plane.db.meta("alive_at") == format_ts(env.clock.now())


def test_restart_grace_lets_a_controller_lease_lapse_under_frequent_restarts(env: Env) -> None:
    """R6-NC-7: a controller lease (300 s, longer than the 75 s trial TTL) whose holder is gone
    lapses after 300 s of running time although nacrad restarts every 100 s: each restart extends
    it by its outage only, not by a whole TTL (C18)."""
    env.control("camp")
    lease = env.plane.leases.current("campaign:camp")
    assert lease is not None
    for _ in range(4):  # runs 100 s (its sweeper ticking), then is down for 10 s
        for _ in range(10):
            env.clock.advance(10)
            env.plane.sweep()
        _restart(env, 10)
        started = env.plane.started_event
        assert started is not None  # the outage from its last liveness tick (one per heartbeat_s)
        assert 10 <= started.data["outage_s"] <= 10 + env.plane.config.leases.heartbeat_s
    env.plane.sweep()
    assert env.plane.leases.state(lease.id) == "expired"
    assert "controller.expired" in env.events(["controller."])


def test_a_fenced_release_counts_when_the_worker_stopped_renewing_before_a_freeze(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    env.clock.advance(31)  # more than two heartbeat intervals without a renewal while nacrad ran
    _frozen(env, 30)
    assert _fence(env, assignment).history[-1].counted is True


def test_a_fenced_release_after_a_restart_names_the_last_recorded_activity(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    env.clock.advance(15)
    env.api(WORKER).heartbeat(assignment.trial.id, assignment.lease.id, assignment.lease.epoch)
    renewed = env.clock.now()
    env.clock.advance(20)  # the worker's next heartbeat was due when nacrad stopped
    env.plane.close()
    env.clock.advance(300)
    env.plane = ControlPlane(env.plane.config, env.plane.components, clock=env.clock)
    env.plane.start()
    last = _fence(env, assignment).history[-1]
    assert last.counted is False and last.detail is not None
    assert f"last activity recorded at {format_ts(renewed)}" in last.detail


class _FullDisk:
    """The write connection of a database whose disk is full: every commit fails as SQLite's would."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def execute(self, sql: str, *args: object) -> sqlite3.Cursor:
        if sql == "COMMIT":
            raise sqlite3.OperationalError("database or disk is full")
        return self.conn.execute(sql, *args)

    def __getattr__(self, name: str) -> object:
        return getattr(self.conn, name)


def _disk_full_for(env: Env, seconds: float, assignment) -> None:  # type: ignore[no-untyped-def]
    """Writes fail for ``seconds`` (longer than the trial TTL), with heartbeats and sweeps trying."""
    db = env.plane.db
    full = _FullDisk(db._conn)
    db._conn = full  # type: ignore[assignment]
    try:
        for _ in range(int(seconds // 15)):
            env.clock.advance(15)
            with pytest.raises(Unavailable):
                env.api(WORKER).heartbeat(assignment.trial.id, assignment.lease.id, assignment.lease.epoch)
            with contextlib.suppress(Unavailable):  # once a lease is due, its expiry fails too
                env.plane.sweep()
        assert db.write_failure is not None
    finally:
        db._conn = full.conn  # type: ignore[assignment]


def test_leases_are_compensated_for_a_time_the_database_refused_writes(env: Env) -> None:
    """NEW-4: while the database refused writes no lease could be renewed; once writes work again
    the leases expire that much later (as after a freeze), so the trial is not lost."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    env.clock.advance(5)
    _disk_full_for(env, 120, assignment)  # longer than the 75 s TTL
    env.clock.advance(1)
    env.plane.sweep()  # writes work again: compensated before anything expires
    assert env.plane.db.write_failure is None
    trial = env.plane.repo.require_trial(assignment.trial.id)
    assert trial.state is TrialState.LEASED and trial.lease_id == assignment.lease.id
    env.api(WORKER).heartbeat(assignment.trial.id, assignment.lease.id, assignment.lease.epoch)
    env.clock.advance(70)
    env.plane.sweep()  # compensated once: the renewed lease runs on as usual
    assert env.plane.repo.require_trial(assignment.trial.id).state is TrialState.LEASED


def test_a_fenced_release_after_the_database_refused_writes_keeps_the_attempt(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    env.clock.advance(5)
    _disk_full_for(env, 90, assignment)
    trial = _fence(env, assignment)  # the worker fenced itself: no renewal for a TTL
    assert trial.state is TrialState.QUEUED and trial.history[-1].counted is False
    assert "could not write its database from" in (trial.history[-1].detail or "")


def test_a_heartbeat_during_a_long_write_outage_keeps_the_trial(env: Env) -> None:
    """R6-CH-1: while writes fail for longer than the lease TTL, the worker's heartbeat and its
    upload_targets are answered ``unavailable`` (it keeps its finished result and retries), never
    ``lease_lost`` for a lease past its expiry only because no renewal could be written; once
    writes work again the heartbeat renews and the result commits, its attempt not charged."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    trial_id, lease = assignment.trial.id, assignment.lease
    env.clock.advance(5)
    db = env.plane.db
    full = _FullDisk(db._conn)
    db._conn = full  # type: ignore[assignment]
    try:
        for _ in range(8):  # 120 s, longer than the 75 s TTL
            env.clock.advance(15)
            with pytest.raises(Unavailable):
                env.api(WORKER).heartbeat(trial_id, lease.id, lease.epoch)
            with pytest.raises(Unavailable) as err:  # no sweep first: the lease check answers
                env.api(WORKER).upload_targets(trial_id, lease.id, lease.epoch, [])
            assert err.value.details["reason"] == "disk"
        assert db.write_failure is not None
    finally:
        db._conn = full.conn  # type: ignore[assignment]
    env.clock.advance(1)
    env.api(WORKER).heartbeat(trial_id, lease.id, lease.epoch)  # compensated, then renewed
    trial = env.commit(assignment)
    assert trial.state is TrialState.COMMITTED and trial.attempt == 1 and trial.history == []


def _frozen_then_disk_full(env: Env, frozen_s: float, outage_s: float, assignment) -> None:  # type: ignore[no-untyped-def]
    """nacrad is frozen for ``frozen_s`` and its database then refuses writes for ``outage_s``
    (R7-CH-1, chaos E14): the worker's heartbeat, which keeps trying, is answered ``unavailable``
    from the thaw on (its first call's sweep sees the freeze but cannot write its extension)."""
    mono = [1000.0]
    env.plane.monotonic = lambda: mono[0]
    env.plane.note_alive()
    env.clock.advance(frozen_s)
    mono[0] += frozen_s
    db = env.plane.db
    full = _FullDisk(db._conn)
    db._conn = full  # type: ignore[assignment]
    try:
        for _ in range(int(outage_s // 5)):
            with pytest.raises(Unavailable) as err:  # never lease_lost: the lease was live at the freeze
                _beat(env, assignment)
            assert err.value.details["reason"] == "disk"
            env.clock.advance(5)
            mono[0] += 5
        assert db.write_failure is not None
    finally:
        db._conn = full.conn  # type: ignore[assignment]
    env.clock.advance(1)
    mono[0] += 1


def test_heartbeat_after_a_freeze_and_a_write_outage_keeps_the_trial(env: Env) -> None:
    """R7-CH-1: a freeze longer than the TTL whose thaw meets a full disk: the freeze's extension
    stays owed, so the worker's heartbeat is answered ``unavailable`` through the outage, and once
    writes work again it renews the lease and the result commits, its attempt not charged."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    env.clock.advance(5)
    _beat(env, assignment)
    _frozen_then_disk_full(env, env.plane.config.leases.trial_ttl_s + 15, 20, assignment)
    _beat(env, assignment)  # compensated for the freeze and the outage, then renewed
    trial = env.commit(assignment)
    assert trial.state is TrialState.COMMITTED and trial.attempt == 1 and trial.history == []


def test_a_fenced_release_after_a_freeze_and_a_write_outage_keeps_the_attempt(env: Env) -> None:
    """The same outage, but the worker fenced itself meanwhile (no renewal for a whole TTL): its
    release, once writes work again, is judged on the freeze and does not use an attempt."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)
    assert assignment is not None
    env.clock.advance(5)
    _beat(env, assignment)
    _frozen_then_disk_full(env, env.plane.config.leases.trial_ttl_s + 15, 20, assignment)
    env.plane.sweep()  # writes work again: nothing expires
    trial = _fence(env, assignment)
    assert trial.state is TrialState.QUEUED and trial.attempts_left == 0
    last = trial.history[-1]
    assert last.reason == "released:worker-fenced" and last.counted is False
    assert "(a freeze)" in (last.detail or "")


def test_a_lease_its_host_never_renewed_expires_uncounted(env: Env) -> None:
    """r6-soak-2: a lease granted to a poll its worker gave up on (or right before the worker
    restarted) is never renewed: it lapses as ``lease_lost`` without using an attempt (no backoff,
    no host avoided), so a trial with max_attempts 1 does not fail without ever having run. A
    lease its worker renewed once and then left lapses counted, as before."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    assignment = env.lease(host)  # granted, but (as after a worker-side ReadTimeout) never seen
    assert assignment is not None
    env.clock.advance(env.plane.config.leases.trial_ttl_s + 1)  # no heartbeat, no phase, ever
    env.plane.sweep()
    after = env.plane.repo.require_trial(assignment.trial.id)
    assert after.state is TrialState.QUEUED and after.attempt == 2 and after.attempt_base == 1
    last = after.history[-1]
    assert (last.reason, last.counted) == ("lease_lost", False)
    assert "never renewed this lease" in (last.detail or "")
    assert after.not_before is None and after.avoid == {}
    second = env.lease(host)
    assert second is not None and second.trial.id == after.id
    env.clock.advance(5)
    env.api(WORKER).heartbeat(second.trial.id, second.lease.id, second.lease.epoch)  # it ran ...
    env.clock.advance(env.plane.config.leases.trial_ttl_s + 1)  # ... and its worker went away
    env.plane.sweep()
    failed = env.plane.repo.require_trial(after.id)
    assert failed.state is TrialState.FAILED and failed.history[-1].counted is True


def test_never_renewed_leases_stop_being_free_after_a_while(env: Env) -> None:
    """A host that keeps losing leases it never renews still uses the trial's attempts up: they are
    free for ``leases.host_local_releases_max`` lapses in a row, like host-local releases."""
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    free = env.plane.config.leases.host_local_releases_max
    for n in range(free + 1):
        assert env.lease(host) is not None, n
        env.clock.advance(env.plane.config.leases.trial_ttl_s + 1)
        env.plane.sweep()
    (trial,) = env.plane.repo.trials(campaign="camp")
    assert trial.state is TrialState.FAILED  # the ninth counted, and max_attempts is 1
    assert [h.counted for h in trial.history].count(False) == free


def test_fenced_releases_after_outages_stop_being_free_after_a_while(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=1))
    for n in range(env.plane.config.leases.host_local_releases_max + 1):
        assignment = env.lease(host)
        assert assignment is not None, n
        _frozen(env, 45)
        trial = _fence(env, assignment)
    assert trial.state is TrialState.FAILED  # the ninth counted, and max_attempts is 1
    assert [h.counted for h in trial.history].count(False) == env.plane.config.leases.host_local_releases_max


# ------------------------------------------------------------------ bundles of ended attempts


def test_a_failed_trials_bundle_is_in_the_files_view(env: Env, tmp_path: Path) -> None:
    """A trial whose last attempt committed an INFRA outcome is failed with its bundle only in its
    history: the catalog's files view lists it (as it lists every attempt's bundle), a rebuild
    agrees, and rollout reads serve it by default or any attempt asked for."""
    catalog = ParquetCatalog(tmp_path / "catalog")
    env.plane.components.catalog = catalog
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=2))
    first = env.lease(host)
    assert first is not None
    tid = first.trial.id
    env.bundles.attempts[(tid, 1)] = {"adapter/stderr.log": b"attempt one", "result.json": b"{}"}
    env.bundles.attempts[(tid, 2)] = {"adapter/stderr.log": b"attempt two", "result.json": b"{}"}
    env.commit(first, passed=None, reward=None, classification=NO_RESULT)  # requeued, bundle in history
    second = env.lease(host)
    assert second is not None and second.trial.attempt == 2
    failed = env.commit(second, passed=None, reward=None, classification=NO_RESULT)
    assert failed.state is TrialState.FAILED and failed.bundle is None
    assert failed.latest_bundle is not None and failed.latest_bundle.attempt == 2
    sql = f"SELECT attempt, path FROM files WHERE trial_id = '{tid}' ORDER BY 1, 2"
    listed = catalog.query(sql).rows
    assert listed == [
        [1, "adapter/stderr.log"],
        [1, "result.json"],
        [2, "adapter/stderr.log"],
        [2, "result.json"],
    ]
    api = env.api(ALICE)
    latest = api.rollout_read(tid, "adapter/stderr.log")
    assert (latest.attempt, latest.data) == (2, "attempt two")
    earlier = api.rollout_read(tid, "adapter/stderr.log", attempt=1)
    assert (earlier.attempt, earlier.data) == (1, "attempt one")
    assert [e.path for e in api.rollout_list(tid, attempt=1)] == ["adapter/stderr.log", "result.json"]
    with pytest.raises(InvalidRequest):
        api.rollout_read(tid, "result.json", attempt=0)
    env.api(ALICE).catalog_rebuild()  # a rebuild lists every attempt's bundle too
    assert catalog.query(sql).rows == listed


def test_queued_catalog_rows_index_the_attempt_they_were_queued_for(
    env: Env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Attempt 1 ends with a bundle and attempt 2 ends with one before the catalog takes either row
    (an outage, a backlog): each queued row indexes its own attempt's bundle, not whichever is
    latest at flush time, so attempt 1's files reach the files view without a rebuild. A trial the
    catalog lost is queued again with every attempt's bundle."""
    catalog = ParquetCatalog(tmp_path / "catalog")
    env.plane.components.catalog = catalog
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1, max_attempts=2))
    first = env.lease(host)
    assert first is not None
    tid = first.trial.id
    env.bundles.attempts[(tid, 1)] = {"one.log": b"attempt one"}
    env.bundles.attempts[(tid, 2)] = {"two.log": b"attempt two"}

    def down(*args: object, **kwargs: object) -> None:
        raise OSError("catalog volume unavailable")

    ingest = catalog.ingest
    monkeypatch.setattr(catalog, "ingest", down)
    env.commit(first, passed=None, reward=None, classification=NO_RESULT)  # requeued, bundle in history
    second = env.lease(host)
    assert second is not None and second.trial.attempt == 2
    env.commit(second, passed=True, reward=1.0)
    assert env.plane.catalog_backlog() >= 2
    monkeypatch.setattr(catalog, "ingest", ingest)
    env.plane.flush_catalog()
    assert env.plane.catalog_backlog() == 0
    sql = f"SELECT attempt, path FROM files WHERE trial_id = '{tid}' ORDER BY 1, 2"
    listed = [[1, "one.log"], [2, "two.log"]]
    assert catalog.query(sql).rows == listed
    catalog.clear()  # the catalog lost its parts: the check queues the trial with every bundle
    assert env.plane.check_catalog() >= 1
    assert catalog.query(sql).rows == listed


def test_a_completed_outcome_from_a_program_ended_by_a_signal_warns() -> None:
    from nacra.control.service import _outcome_warnings

    killed = Outcome(status=OutcomeStatus.COMPLETED, passed=True, reward=1.0, exit_code=-9)
    (warning,) = _outcome_warnings("tr_x", killed)
    assert "ended by signal 9" in warning
    assert _outcome_warnings("tr_x", killed.model_copy(update={"exit_code": 0})) == []
    assert _outcome_warnings("tr_x", killed.model_copy(update={"exit_code": None})) == []


def test_a_completed_pass_from_a_program_that_exited_non_zero_warns() -> None:
    """A pass with a non-zero exit warns (the program went wrong after it wrote its result); a
    failure with one does not (a test runner exits 1 when a test fails). A warning, never a decision."""
    from nacra.control.service import _outcome_warnings

    crashed = Outcome(status=OutcomeStatus.COMPLETED, passed=True, reward=1.0, exit_code=1)
    (warning,) = _outcome_warnings("tr_x", crashed)
    assert "passed=true although the program exited 1" in warning
    failed = crashed.model_copy(update={"passed": False, "reward": 0.0})
    assert _outcome_warnings("tr_x", failed) == []
    unknown = crashed.model_copy(update={"passed": None})
    assert _outcome_warnings("tr_x", unknown) == []


def test_a_stopped_run_whose_adapter_reported_completed_warns() -> None:
    """A timeout (or cancel) outcome whose adapter's own result said completed (kept as
    reported.status) is committed with a warning, so the stopped pass is visible (R4 C20)."""
    from nacra.control.service import _outcome_warnings

    stopped = Outcome(
        status=OutcomeStatus.TIMEOUT,
        metrics={"reported.status": "completed", "reported.passed": True, "reported.reward": 1.0},
    )
    (warning,) = _outcome_warnings("tr_x", stopped)
    assert "stopped (timeout) but the adapter's result said completed" in warning
    cancelled = stopped.model_copy(update={"status": OutcomeStatus.CANCELLED})
    assert "stopped (cancelled)" in _outcome_warnings("tr_x", cancelled)[0]
    errored = stopped.model_copy(update={"metrics": {"reported.status": "error"}})
    assert _outcome_warnings("tr_x", errored) == []
    assert _outcome_warnings("tr_x", Outcome(status=OutcomeStatus.TIMEOUT)) == []


def test_trial_list_refusals_name_their_next_step(env: Env) -> None:
    """An unknown state lists the states; an unknown after says which id continues a page (R4 C24)."""
    api = env.api(ALICE)
    with pytest.raises(InvalidRequest) as err:
        api.trial_list(state="bogus")
    assert err.value.details["field"] == "state"
    fix = err.value.details["fix"]
    assert fix.startswith("use one of queued, ") and "committed" in fix
    with pytest.raises(InvalidRequest) as err:
        api.trial_list(after="tr_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C")
    assert "last trial of the previous page" in err.value.details["fix"]
