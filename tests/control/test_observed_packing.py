"""Packing by observed peaks (#12): with ``scheduler.memory_basis: observed`` a trial's memory counts
as the p95 of the peaks the worker measured on the latest committed trials of the same campaign, arm
and task version, plus ``observed_margin``; with fewer than ``observed_min_samples``, its request."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from control_fakes import ALICE, ALICE_AGENT, WORKER, Env, host_facts, make_env, spec

from nacra.core.bundle import ScrubReport
from nacra.core.clock import FakeClock
from nacra.core.config import NacraConfig, SchedulerConfig
from nacra.core.models import CampaignSpec, Classification, ClassKind, Outcome, OutcomeStatus, Role

MIB = 1 << 20


@pytest.fixture
def observed_env(config: NacraConfig, clock: FakeClock) -> Iterator[Env]:
    cfg = config.model_copy(
        update={
            "scheduler": SchedulerConfig(
                memory_basis="observed", observed_min_samples=3, observed_margin=0.25
            )
        }
    )
    env = make_env(cfg, clock)
    env.plane.bootstrap("alice")
    env.api(ALICE).user_create("bob", [Role.CONTROLLER, Role.AUDITOR], env.op("user.create"))
    yield env
    env.plane.close()


def _sized(memory_mb: int, k: int) -> CampaignSpec:
    base = spec(k=k).model_dump(mode="json")
    base["arms"][0]["harness"]["resources"] = {"memory_mb": memory_mb}
    return CampaignSpec.model_validate(base)


def _commit_with_peak(env: Env, assignment, peak_bytes: int) -> None:
    ref = env.upload(assignment)
    env.api(WORKER).commit_trial(
        assignment.trial.id,
        assignment.lease.id,
        assignment.lease.epoch,
        outcome=Outcome(
            status=OutcomeStatus.COMPLETED,
            passed=True,
            reward=1.0,
            metrics={"resources.mem_peak_bytes": peak_bytes},
        ),
        classification=Classification(kind=ClassKind.OK),
        bundle=ref,
        scrub=ScrubReport(clean=True, scanned_files=2),
        facts_digest=host_facts().digest(),
        op_id=env.op("trial.commit"),
    )


def test_packing_follows_the_observed_peaks_once_there_are_enough(observed_env: Env) -> None:
    env = observed_env
    env.task("t1")
    host = env.host(slots=8)
    env.apply(_sized(memory_mb=6000, k=8))  # 15360 MiB for trials: 2 fit by request
    scheduler = env.plane.scheduler
    trial = env.plane.repo.trials(campaign="camp")[0]
    key = ("camp", trial.spec.arm, trial.spec.task_version)
    assert scheduler.observed_memory_mb(*key) is None  # no samples yet: the request counts
    for _ in range(3):  # three trials that peaked at 1000 MiB
        _commit_with_peak(env, env.lease(host), 1000 * MIB)
    scheduler._observed.clear()  # skip the 30 s reuse of the cached value
    assert scheduler.observed_memory_mb(*key) == 1250  # p95 1000 MiB plus 25%
    leased = [env.lease(host) for _ in range(5)]
    assert all(a is not None for a in leased)  # 5 x 1250 MiB: far more than 2 x 6000 would allow
    queued = (
        next(t for t in env.plane.repo.trials(campaign="camp") if t.host is None)
        if any(t.host is None for t in env.plane.repo.trials(campaign="camp"))
        else None
    )
    assert queued is None  # all 8 trials placed


def test_too_few_samples_keep_the_request(observed_env: Env) -> None:
    env = observed_env
    env.task("t1")
    host = env.host(slots=8)
    env.apply(_sized(memory_mb=6000, k=4))
    _commit_with_peak(env, env.lease(host), 1000 * MIB)  # one sample, three needed
    env.plane.scheduler._observed.clear()
    assert env.lease(host) is not None and env.lease(host) is not None
    assert env.lease(host) is None  # still packed by the 6000 MiB request
    queued = next(t for t in env.plane.repo.trials(campaign="camp") if t.host is None)
    (placement,) = env.api(ALICE_AGENT).explain_placement(trial=queued.id).hosts
    assert "needs 6000 MiB" in placement.reasons[0] and "observed" not in placement.reasons[0]


def test_the_request_basis_ignores_peaks(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=8)
    env.apply(_sized(memory_mb=6000, k=6))
    for _ in range(3):
        _commit_with_peak(env, env.lease(host), 1000 * MIB)
    assert env.plane.scheduler.observed_memory_mb("camp", "model-a", "x") is None
    assert [env.lease(host) is not None for _ in range(3)] == [True, True, False]
