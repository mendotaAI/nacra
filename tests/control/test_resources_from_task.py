"""Resources from the task (#10): an arm with ``harness.resources.from_task`` takes each task's own
``task.toml`` ``[environment]`` ``memory_mb`` and ``cpus`` for what it leaves out. Each trial's spec
carries the values it resolved to, so placement packs a mixed suite task by task; arms that do not
opt in key exactly as before, whatever their tasks declare."""

from __future__ import annotations

from control_fakes import ALICE_AGENT, Env, spec

from nacra.core.models import CampaignSpec, Resources

BIG = '[metadata]\nsuite = "toy"\n[environment]\nmemory_mb = 6000\ncpus = 1\n'
SMALL = '[metadata]\nsuite = "toy"\n[environment]\nmemory_mb = 1000\ncpus = 0.5\n'
NONE = '[metadata]\nsuite = "toy"\n'


def _arm_resources(resources: dict | None, k: int = 1) -> CampaignSpec:
    base = spec(k=k).model_dump(mode="json")
    if resources is not None:
        base["arms"][0]["harness"]["resources"] = resources
    return CampaignSpec.model_validate(base)


def _needs(env: Env) -> dict[str, Resources | None]:
    return {t.spec.task: t.spec.harness.resources for t in env.plane.repo.trials(campaign="camp")}


def test_each_trial_takes_its_tasks_resources(env: Env) -> None:
    env.task("big", **{"task.toml": BIG})
    env.task("small", **{"task.toml": SMALL})
    env.task("plain", **{"task.toml": NONE})
    env.apply(_arm_resources({"from_task": True}))
    assert _needs(env) == {
        "big": Resources(memory_mb=6000, cpus=1),
        "small": Resources(memory_mb=1000, cpus=0.5),
        "plain": None,  # declares nothing: counts only against slots
    }


def test_the_arms_values_win_over_the_tasks(env: Env) -> None:
    env.task("big", **{"task.toml": BIG})
    env.task("plain", **{"task.toml": NONE})
    env.apply(_arm_resources({"from_task": True, "cpus": 2}))
    assert _needs(env) == {"big": Resources(memory_mb=6000, cpus=2), "plain": Resources(cpus=2)}


def test_placement_packs_a_mixed_suite_task_by_task(env: Env) -> None:
    env.task("big", **{"task.toml": BIG})
    env.task("small", **{"task.toml": SMALL})
    host = env.host(slots=8)
    env.apply(_arm_resources({"from_task": True}, k=4))
    leased = [a for a in (env.lease(host) for _ in range(8)) if a is not None]
    by_task = [a.trial.spec.task for a in leased]
    used = sum(a.trial.spec.harness.resources.memory_mb for a in leased)  # type: ignore[union-attr]
    assert used <= 15360  # 16 GiB less the 1024 MiB reserve
    assert by_task.count("big") == 2 and by_task.count("small") == 3  # 2*6000 + 3*1000 = 15000
    queued = next(
        t for t in env.plane.repo.trials(campaign="camp") if t.host is None and t.spec.task == "big"
    )
    (placement,) = env.api(ALICE_AGENT).explain_placement(trial=queued.id).hosts
    assert placement.violated == ["core.resources"] and "needs 6000 MiB" in placement.reasons[0]


def test_arms_that_do_not_opt_in_key_as_before(env: Env) -> None:
    env.task("big", **{"task.toml": BIG})
    applied = env.apply(_arm_resources(None)).result
    (trial,) = env.plane.repo.trials(campaign="camp")
    assert trial.spec.harness.resources is None  # the task's [environment] is not read
    assert "resources" not in trial.spec.harness.model_dump(mode="json")
    assert [p.key for p in applied.create] == [trial.key]


def test_a_stored_plan_applies_to_the_same_keys(env: Env) -> None:
    env.task("big", **{"task.toml": BIG})
    env.task("small", **{"task.toml": SMALL})
    env.control("camp")
    s = _arm_resources({"from_task": True}, k=2)
    api = env.api(ALICE_AGENT)
    plan = api.campaign_apply(s, env.op("campaign.plan"), dry_run=True).result
    applied = api.campaign_apply(s, env.op("campaign.apply"), dry_run=False, plan_id=plan.id).result
    assert sorted(p.key for p in applied.create) == sorted(p.key for p in plan.create)
    stored = {t.key: t.spec.harness.resources for t in env.plane.repo.trials(campaign="camp")}
    assert sorted(stored) == sorted(p.key for p in plan.create)  # the projector built the same specs
    assert {r.memory_mb for r in stored.values() if r is not None} == {6000, 1000}


def test_re_applying_the_same_spec_changes_nothing(env: Env) -> None:
    env.task("big", **{"task.toml": BIG})
    s = _arm_resources({"from_task": True}, k=2)
    env.apply(s)
    again = env.apply(s).result
    assert (len(again.create), len(again.cancel)) == (0, 0)
