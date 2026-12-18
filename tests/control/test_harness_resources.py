"""Trials declare what they need from a host (#10): ``harness.resources`` on an arm reaches every
trial of that arm, and a spec without it keys exactly as before (omit-when-unset)."""

from __future__ import annotations

import pytest
from control_fakes import Env, spec
from pydantic import ValidationError

from nacra.core.models import CampaignSpec, HarnessSpec, Resources


def _with_resources(resources: dict | None) -> CampaignSpec:
    base = spec(k=2).model_dump(mode="json")
    if resources is not None:
        base["arms"][0]["harness"]["resources"] = resources
    return CampaignSpec.model_validate(base)


def test_an_arms_resources_reach_its_trials(env: Env) -> None:
    env.task("t1")
    env.apply(_with_resources({"memory_mb": 1536, "cpus": 0.5}))
    trials = env.plane.repo.trials(campaign="camp")
    assert trials and all(t.spec.harness.resources == Resources(memory_mb=1536, cpus=0.5) for t in trials)


def test_resources_change_trial_keys_only_when_set() -> None:
    plain = HarnessSpec(kind="command", command=["python3", "agent.py"])
    assert "resources" not in plain.model_dump(mode="json")  # serialized byte for byte as before
    sized = plain.model_copy(update={"resources": Resources(memory_mb=512)})
    assert sized.model_dump(mode="json")["resources"] == {"memory_mb": 512, "cpus": None}
    assert _with_resources(None).arms[0].harness == plain


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"memory_mb": 0},
        {"memory_mb": 1 << 25},
        {"cpus": 0},
        {"cpus": -1},
        {"cpus": float("nan")},
        {"gpus": 1},
    ],
)
def test_bad_resources_are_refused(bad: dict) -> None:
    with pytest.raises(ValidationError):
        _with_resources(bad)
