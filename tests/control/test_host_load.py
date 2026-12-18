"""Live host load (#9): a lease poll's ``load`` reaches placement policies that name ``load`` as
``host.load``, is forgotten once older than ``leases.host_offline_after_s``, and stays out of the
context (and the refusal stamp) of policies that never read it."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime

import control_fakes
import pytest
from control_fakes import ALICE, ALICE_AGENT, WORKER, Env, spec

from nacra.control.plane import Components, ControlPlane
from nacra.core.clock import FakeClock
from nacra.core.config import NacraConfig
from nacra.core.models import HostLoad, Role
from nacra.policy import CelPolicyEngine, PolicyVerdictMachine

CALM = "calm_memory"
CALM_SOURCE = "!has(host.load.mem_pressure_some_avg10) || host.load.mem_pressure_some_avg10 < 10.0"


@pytest.fixture
def real_env(config: NacraConfig) -> Iterator[Env]:
    """A control plane with the real CEL engine (``has()`` on an absent ``host.load`` is CEL's)."""
    clock = FakeClock(datetime(2026, 1, 1, tzinfo=UTC))
    tasks = control_fakes.FakeTaskStore(clock)
    engine = CelPolicyEngine()
    blobs = control_fakes.FakeBlobStore()
    components = Components(
        tasks=tasks,
        policy=engine,
        verdicts=PolicyVerdictMachine(engine),
        catalog=control_fakes.FakeCatalog(),
        blobs=blobs,
        bundles=control_fakes.FakeBundleReader(blobs, clock),
    )
    plane = ControlPlane(config, components, clock=clock)
    plane.start()
    env = Env(plane, clock, tasks, engine, blobs, components.bundles, components.catalog)  # type: ignore[arg-type]
    plane.bootstrap("alice")
    env.api(ALICE).user_create("bob", [Role.CONTROLLER, Role.AUDITOR], env.op("user.create"))
    yield env
    plane.close()


def _poll(env: Env, host: str, load: HostLoad | None):
    return env.api(WORKER).lease_trial(host, timeout_s=0, load=load)


def _setup(env: Env, policy_source: str = CALM_SOURCE) -> str:
    env.task("t1")
    env.policy(CALM, "placement", policy_source, fix="wait until the host's memory pressure drops")
    host = env.host(slots=2)
    env.apply(spec(k=2, policies={"placement": [CALM]}))
    return host


def test_a_placement_policy_reads_the_hosts_live_load(real_env: Env) -> None:
    env = real_env
    host = _setup(env)
    assert _poll(env, host, HostLoad(mem_pressure_some_avg10=42.0)) is None  # under pressure: refused
    trial = env.plane.repo.trials(campaign="camp")[0]
    (placement,) = env.api(ALICE_AGENT).explain_placement(trial=trial.id).hosts
    assert placement.violated == [CALM] and placement.load.mem_pressure_some_avg10 == 42.0
    # the next poll reports calm memory: the remembered refusal does not hold (the stamp has the load)
    assigned = _poll(env, host, HostLoad(mem_pressure_some_avg10=1.5, mem_available_bytes=8 << 30))
    assert assigned is not None


def test_a_load_older_than_the_offline_timeout_is_unknown(real_env: Env) -> None:
    env = real_env
    host = _setup(env)
    now = [1000.0]
    env.plane.scheduler._monotonic = lambda: now[0]  # the scheduler's clock for load ages
    assert _poll(env, host, HostLoad(mem_pressure_some_avg10=80.0)) is None
    assert _poll(env, host, None) is None  # a poll without load keeps the last one, still fresh
    now[0] += env.plane.config.leases.host_offline_after_s + 1
    assert env.plane.scheduler.load_of(host) is None
    assert _poll(env, host, None) is not None  # unknown load: the policy's has() lets it through


def test_load_stays_out_of_policies_that_do_not_name_it(real_env: Env) -> None:
    env = real_env
    host_id = _setup(env, policy_source="host.free_slots > 0")
    scheduler = env.plane.scheduler
    scheduler.note_load(host_id, HostLoad(mem_pressure_some_avg10=99.0))
    host = env.plane.repo.require_host(host_id)
    record = env.plane.repo.campaign("camp")
    policies = scheduler.bound_policies(record)
    assert scheduler.policy_load(host, policies) is None
    stamp = scheduler.refusal_stamp(host, 2, record, policies, scheduler.policy_load(host, policies))
    scheduler.note_load(host_id, HostLoad(mem_pressure_some_avg10=1.0))
    again = scheduler.refusal_stamp(host, 2, record, policies, scheduler.policy_load(host, policies))
    assert stamp == again  # a load change does not reset refusals of policies that never read it
    ctx = scheduler.context(
        task="t1", version="v", labels={}, host=host, free_slots=2, arm=None, arm_name=None,
        campaign=record, trial=None, load=scheduler.policy_load(host, policies),
    )  # fmt: skip
    assert "load" not in ctx["host"]
    assert _poll(env, host_id, HostLoad(mem_pressure_some_avg10=99.0)) is not None


def test_load_values_outside_their_range_are_refused() -> None:
    from pydantic import ValidationError

    for bad in (
        {"mem_pressure_some_avg10": 101.0},
        {"cpu_idle_frac": 1.5},
        {"mem_available_bytes": -1},
        {"cpu_idle_frac": float("nan")},
        {"mem_pressure_full_avg10": float("inf")},
    ):
        with pytest.raises(ValidationError):
            HostLoad(**bad)
