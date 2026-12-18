"""Difficulty-aware sampling (#22) with the mechanisms Nacra already has: ``k`` is the cap, the lease
queue runs every task's sample 0 before any task's sample 1 (trials are leased in the order a plan
creates them, sample index first), and ``stop_when: {mode: expr}`` is the per-task CEL hook that
stops a task, cancelling its queued samples, once its pass rate so far says it carries little signal.
A simulation: tasks an agent always or never solves stop after ``min_samples``; tasks near 50% get
the whole cap."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from control_fakes import Env

from nacra.core.models import CampaignSpec
from nacra.mcp.shaping import parse_campaign_spec

EXAMPLE = Path(__file__).parents[2] / "examples" / "campaign-rl.yaml"
# whether the agent solves each sample of each task, in sample order (1: pass)
OUTCOMES = {
    "always": "111111111111",
    "never": "000000000000",
    "mostly": "111110111101",
    "rarely": "000001000010",
    "half-a": "101001011010",  # about 50%: every prefix of 4 or more stays within [0.2, 0.8]
    "half-b": "011010110101",
}
K = 12


def _example(*, adaptive: bool) -> CampaignSpec:
    """The shipped example with a cap of ``K``; without ``adaptive``, its stop_when is dropped."""
    data = parse_campaign_spec(EXAMPLE.read_text()).model_dump(mode="json")
    data["arms"][0]["k"] = K
    data["budget"] = {}  # one host with one slot runs it one trial at a time anyway
    if not adaptive:
        data["stop_when"] = "complete"
    return CampaignSpec.model_validate(data)


def _run(env: Env, campaign: CampaignSpec) -> Counter[str]:
    """Run the campaign to the end, one trial at a time, and count each task's genuine trials."""
    env.policy("confirm_completed", "confirm", 'outcome.status == "completed"')
    for task in OUTCOMES:
        env.task(task)
    host = env.host(slots=1)
    env.apply_as_human(campaign)
    done: Counter[str] = Counter()
    while (assignment := env.lease(host)) is not None:
        task = assignment.trial.spec.task
        passed = OUTCOMES[task][assignment.trial.spec.index] == "1"
        env.commit(assignment, passed=passed, reward=1.0 if passed else 0.0)
        done[task] += 1
    return done


def test_fixed_k_spends_the_same_on_every_task(cel_env: Env) -> None:
    assert _run(cel_env, _example(adaptive=False)) == dict.fromkeys(OUTCOMES, K)


def test_the_cap_goes_to_tasks_near_the_middle(cel_env: Env) -> None:
    env = cel_env
    done = _run(env, _example(adaptive=True))
    assert done["half-a"] == done["half-b"] == K  # informative: never stopped
    for easy_or_hard in ("always", "never", "mostly", "rarely"):
        assert done[easy_or_hard] == 4, done  # stopped as soon as min_samples showed it
    total = sum(done.values())
    assert total == 2 * K + 4 * 4  # 40 trials instead of 72
    mid_share = (done["half-a"] + done["half-b"]) / total
    assert mid_share > 2 / len(OUTCOMES)  # 0.6 of the trials, against 1/3 with a fixed k
    cancelled = Counter(
        t.spec.task for t in env.plane.repo.trials(campaign="rl-data") if t.state.value == "cancelled"
    )
    assert cancelled == dict.fromkeys(("always", "never", "mostly", "rarely"), K - 4)


def test_the_trials_of_an_apply_are_leased_sample_index_first(env: Env) -> None:
    """The contract the sampling relies on (docs/INTERFACES.md, ties: priority, then age)."""
    from control_fakes import spec

    for task in ("t1", "t2", "t3"):
        env.task(task)
    host = env.host(slots=9)
    env.apply(spec(k=3))
    order = [(a.trial.spec.index, a.trial.spec.task) for a in (env.lease(host) for _ in range(9)) if a]
    assert order == [(i, t) for i in range(3) for t in ("t1", "t2", "t3")]
