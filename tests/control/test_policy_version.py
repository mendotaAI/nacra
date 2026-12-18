"""Policy versions (#23): an arm's ``policy_version`` is stamped on each trial when it is leased,
with its ordinal on the arm (``policy_seq``). It is not part of any trial key, so a trainer that
applies a new version cancels and creates nothing: queued trials take the new version when they are
leased, and leased ones keep theirs."""

from __future__ import annotations

import json

import pytest
from control_fakes import Env, spec
from pydantic import ValidationError

from nacra.core.models import CampaignSpec


def _versioned(version: str | None, k: int = 3) -> CampaignSpec:
    base = spec(k=k).model_dump(mode="json")
    if version is not None:
        base["arms"][0]["policy_version"] = version
    return CampaignSpec.model_validate(base)


def test_a_leased_trial_records_the_arms_policy_version(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=3)
    env.apply(_versioned("step-100"))
    assignment = env.lease(host)
    assert assignment is not None
    assert (assignment.trial.policy_version, assignment.trial.policy_seq) == ("step-100", 1)
    committed = env.commit(assignment)
    assert (committed.policy_version, committed.policy_seq) == ("step-100", 1)


def test_a_new_version_changes_no_trial_and_reaches_trials_leased_after_it(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=3)
    env.apply(_versioned("step-100"))
    first = env.lease(host)
    assert first is not None
    keys = sorted(t.key for t in env.plane.repo.trials(campaign="camp"))
    applied = env.apply(_versioned("step-200"))
    assert (len(applied.result.create), len(applied.result.cancel)) == (0, 0)  # in no key: nothing re-planned
    assert sorted(t.key for t in env.plane.repo.trials(campaign="camp")) == keys
    second = env.lease(host)
    assert second is not None
    assert (second.trial.policy_version, second.trial.policy_seq) == ("step-200", 2)
    held = env.plane.repo.require_trial(first.trial.id)
    assert (held.policy_version, held.policy_seq) == ("step-100", 1)  # leased before: keeps its own


def test_every_change_counts_even_back_to_an_earlier_version(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=3)
    for version in ("a", "b", "a"):
        env.apply(_versioned(version))
    env.apply(_versioned("a"))  # the same version again is no change
    assignment = env.lease(host)
    assert assignment is not None
    assert (assignment.trial.policy_version, assignment.trial.policy_seq) == ("a", 3)


def test_an_arm_without_a_version_keeps_every_wire_form(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=1)
    plain = _versioned(None)
    assert "policy_version" not in plain.model_dump(mode="json")["arms"][0]
    env.apply(plain)
    assignment = env.lease(host)
    assert assignment is not None
    form = json.loads(assignment.model_dump_json())
    assert "policy_version" not in form["trial"] and "policy_seq" not in form["trial"]
    assert _versioned("v1").arms[0].policy_version == "v1"


def test_dropping_the_version_stops_stamping_and_a_later_one_continues_the_count(env: Env) -> None:
    env.task("t1")
    host = env.host(slots=3)
    env.apply(_versioned("v1"))
    env.apply(_versioned(None))
    unstamped = env.lease(host)
    assert unstamped is not None and unstamped.trial.policy_version is None
    env.apply(_versioned("v2"))
    stamped = env.lease(host)
    assert stamped is not None and (stamped.trial.policy_version, stamped.trial.policy_seq) == ("v2", 2)


@pytest.mark.parametrize("bad", ["", " step", "a b", "-x", "x" * 129, "v1\n"])
def test_a_version_is_a_short_token(bad: str) -> None:
    with pytest.raises(ValidationError):
        _versioned(bad)


@pytest.mark.parametrize("good", ["step-1200", "sha256:ab12", "org/model@rev", "v1.2+3", "1200"])
def test_common_version_forms_are_accepted(good: str) -> None:
    assert _versioned(good).arms[0].policy_version == good
