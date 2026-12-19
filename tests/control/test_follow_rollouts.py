"""Following verified rollouts (#24): ``follow_rollouts`` emits a ``rollout`` when a trial's verdict
is ratified GENUINE_* and a ``retract`` when a trial that counted stops counting, each once, with
the seq of its event; resuming after a seq replays the earlier events silently."""

from __future__ import annotations

from control_fakes import ALICE, BOB_AGENT, CAROL, Env, spec

from nacra.control.rollouts import RolloutChange, follow_rollouts
from nacra.core.models import Verdict

CONFIRM = {"confirm": ["confirm_completed"]}


def _changes(env: Env, **kw: object) -> list[RolloutChange]:
    return list(follow_rollouts(env.api(ALICE), until_idle=True, **kw))  # type: ignore[arg-type]


def _short(changes: list[RolloutChange]) -> list[tuple[str, str, str]]:
    return [(c.change, c.trial, c.verdict.value) for c in changes]


def _run(env: Env, name: str = "camp", k: int = 3, host: str | None = None, task: str = "t1") -> list:
    if env.plane.repo.policy("confirm_completed") is None:
        env.policy("confirm_completed", "confirm", "outcome.status == 'completed'")
    env.task(task)
    host = host or env.host()
    env.apply_as_human(spec(name, k=k, policies=CONFIRM))
    return [env.commit(env.lease(host), passed=True, reward=1.0) for _ in range(k)]


def _overturn(env: Env, trial: str, verdict: Verdict, reason: str) -> None:
    """Overturning a genuine verdict needs a ratified decision (the machine's invariant)."""
    n = len(env.events(["decision.proposed"])) + 1
    env.api(BOB_AGENT).decision_propose(reason, env.op(), links=[f"trial:{trial}"])
    env.api(CAROL).decision_ratify(f"D-{n}", env.op())
    env.api(BOB_AGENT).verdict_propose(trial, verdict, env.op(), reason=reason, decision=f"D-{n}")
    env.api(ALICE).verdict_ratify(trial, verdict, env.op())


def test_each_genuine_trial_is_one_rollout_with_where_it_came_from(env: Env) -> None:
    trials = _run(env)
    changes = _changes(env)
    assert _short(changes) == [("rollout", t.id, "GENUINE_PASS") for t in trials]
    first = changes[0].as_json()
    assert first["reward"] == 1.0 and first["campaign"] == "camp" and first["task"] == "t1"
    assert first["bundle"]["digest"] == trials[0].bundle.digest and first["arm"] == "model-a"
    assert [c.seq for c in changes] == sorted({c.seq for c in changes})  # one event each


def test_a_proposal_is_not_a_rollout_until_it_is_ratified(env: Env) -> None:
    env.task("t1")
    host = env.host()
    env.apply(spec(k=1))  # no confirm policy: verdicts wait for a human
    trial = env.commit(env.lease(host), passed=True, reward=1.0)
    env.api(BOB_AGENT).verdict_propose(trial.id, Verdict.GENUINE_PASS, env.op(), reason="looks fine")
    assert _changes(env) == []
    env.api(ALICE).verdict_ratify(trial.id, Verdict.GENUINE_PASS, env.op())
    assert _short(_changes(env)) == [("rollout", trial.id, "GENUINE_PASS")]


def test_void_and_audit_flips_are_retracted(env: Env) -> None:
    a, b, _ = _run(env)
    _overturn(env, a.id, Verdict.VOID, "exploit")
    _overturn(env, b.id, Verdict.GENUINE_FAIL, "the check was too lenient")
    tail = _short(_changes(env))[3:]
    assert tail == [
        ("retract", a.id, "VOID"),
        ("retract", b.id, "GENUINE_FAIL"),
        ("rollout", b.id, "GENUINE_FAIL"),
    ]
    flipped = [c for c in _changes(env) if c.trial == b.id and c.change == "rollout"][-1]
    assert flipped.as_json()["reward"] == 1.0  # the adapter's raw reward, flagged as contradicted
    assert flipped.contradicts_outcome is True


def test_stale_evidence_is_retracted(env: Env) -> None:
    (trial,) = _run(env, k=1)
    builder = env.api(ALICE)
    ws = builder.workspace_open("t1", env.op()).result
    (env.plane.config.workspaces_dir / ws.id / "tests" / "test.sh").write_text("test -s hello.txt\n")
    builder.workspace_commit(ws.id, "stricter test", ws.base_commit, env.op())
    assert _short(_changes(env)) == [("rollout", trial.id, "GENUINE_PASS"), ("retract", trial.id, "STALE")]


def test_resuming_after_a_seq_yields_only_later_changes_and_still_retracts(env: Env) -> None:
    a, b, c = _run(env)
    before = _changes(env)
    _overturn(env, a.id, Verdict.VOID, "exploit")
    resumed = _changes(env, after_seq=before[-1].seq)
    assert _short(resumed) == [("retract", a.id, "VOID")]  # a was emitted before the cursor
    assert _changes(env, after_seq=resumed[-1].seq) == []
    assert _short(_changes(env, after_seq=before[0].seq)) == [
        ("rollout", b.id, "GENUINE_PASS"),
        ("rollout", c.id, "GENUINE_PASS"),
        ("retract", a.id, "VOID"),
    ]


def test_a_campaign_filter_keeps_other_campaigns_out(env: Env) -> None:
    host = env.host(slots=4)
    ours = _run(env, "ours", k=2, host=host)
    theirs = _run(env, "theirs", k=1, host=host, task="t2")
    _overturn(env, theirs[0].id, Verdict.VOID, "exploit")
    assert _short(_changes(env, campaign="ours")) == [("rollout", t.id, "GENUINE_PASS") for t in ours]
    everything = _short(_changes(env))
    assert ("retract", theirs[0].id, "VOID") in everything and len(everything) == 4


def test_the_example_consumer_keeps_what_counts_and_its_cursor(env: Env, tmp_path) -> None:
    import json
    import subprocess
    import sys
    from pathlib import Path

    a, *_ = _run(env)
    _overturn(env, a.id, Verdict.VOID, "exploit")
    lines = "".join(json.dumps(ch.as_json()) + "\n" for ch in _changes(env))
    script = Path(__file__).parents[2] / "examples" / "consume_rollouts.py"
    cursor = tmp_path / "cursor"
    done = subprocess.run(
        [sys.executable, str(script), "--cursor", str(cursor)],
        input=lines,
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout.splitlines()[-1] == f"- {a.id} (VOID)"
    assert done.stderr.strip() == "2 rollout(s) count"
    assert int(cursor.read_text()) == _changes(env)[-1].seq
