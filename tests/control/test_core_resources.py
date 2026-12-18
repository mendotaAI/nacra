"""core.resources (#11): trials that declare ``harness.resources`` are packed by memory (the host's
``mem_bytes`` less ``scheduler.memory_reserve_mb``), CPU is overcommitted up to ``cpu_count`` times
``scheduler.cpu_overcommit``, a fresh live load with too little memory available refuses, and trials
without resources count only against slots. The fake host has 8 CPUs and 16 GiB (15360 MiB for trials
with the default 1024 MiB reserve; 32 CPUs with the default overcommit of 4)."""

from __future__ import annotations

from control_fakes import ALICE_AGENT, WORKER, Env, spec

from nacra.core.models import CampaignSpec, HostLoad


def _sized(resources: dict | None, k: int = 4) -> CampaignSpec:
    base = spec(k=k).model_dump(mode="json")
    if resources is not None:
        base["arms"][0]["harness"]["resources"] = resources
    return CampaignSpec.model_validate(base)


def _leases(env: Env, host: str, n: int) -> list:
    return [env.lease(host) for _ in range(n)]


def test_trials_are_packed_by_memory(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=4)
    env.apply(_sized({"memory_mb": 6000}))
    first, second, third = _leases(env, host, 3)
    assert first is not None and second is not None
    assert third is None  # 18000 MiB > 15360: memory, not slots, is what is short
    queued = next(t for t in env.plane.repo.trials(campaign="camp") if t.host is None)
    (placement,) = env.api(ALICE_AGENT).explain_placement(trial=queued.id).hosts
    assert placement.violated == ["core.resources"]
    assert "needs 6000 MiB" in placement.reasons[0] and "12000 MiB" in placement.reasons[0]
    env.commit(first)  # memory frees up: the refusal remembered for this group no longer holds
    assert env.lease(host) is not None


def test_cpu_is_overcommitted_up_to_its_bound(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=4)
    env.apply(_sized({"cpus": 12}))
    leased = _leases(env, host, 3)
    assert leased[0] is not None and leased[1] is not None and leased[2] is None  # 36 > 8 * 4
    queued = next(t for t in env.plane.repo.trials(campaign="camp") if t.host is None)
    (placement,) = env.api(ALICE_AGENT).explain_placement(trial=queued.id).hosts
    assert "needs 12 CPUs" in placement.reasons[0] and "of the 32" in placement.reasons[0]


def test_a_host_short_of_live_memory_is_refused(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=4)
    env.apply(_sized({"memory_mb": 2048}))
    low = HostLoad(mem_available_bytes=2500 << 20)  # < 2048 + 1024 MiB
    assert env.api(WORKER).lease_trial(host, timeout_s=0, load=low) is None
    queued = env.plane.repo.trials(campaign="camp")[0]
    (placement,) = env.api(ALICE_AGENT).explain_placement(trial=queued.id).hosts
    assert placement.violated == ["core.resources"] and "2500 MiB available" in placement.reasons[0]
    roomy = HostLoad(mem_available_bytes=8 << 30)
    assert env.api(WORKER).lease_trial(host, timeout_s=0, load=roomy) is not None


def test_trials_without_resources_count_only_against_slots(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=3)
    env.apply(_sized(None))
    tight = HostLoad(mem_available_bytes=1 << 20)  # no resources declared: live memory is not checked
    leased = [env.api(WORKER).lease_trial(host, timeout_s=0, load=tight) for _ in range(4)]
    assert [a is not None for a in leased] == [True, True, True, False]  # the fourth: no slot


def test_the_reserve_and_overcommit_come_from_config(env: Env) -> None:
    scheduler = env.plane.scheduler
    assert scheduler._memory_reserve_mb == env.plane.config.scheduler.memory_reserve_mb == 1024
    assert scheduler._cpu_overcommit == env.plane.config.scheduler.cpu_overcommit == 4.0
