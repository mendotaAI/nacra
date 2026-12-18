from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from nacra.adapters.base import AdapterError
from nacra.adapters.factory import DefaultAdapterFactory
from nacra.adapters.harbor import HarborAdapter, classify_exception, parse_trial_result
from nacra.adapters.rpc import RpcTimeouts, SubprocessAdapter
from nacra.core.adapter_rpc import (
    ClassifyParams,
    CollectParams,
    MaterializedCredential,
    RpcErrorCode,
    RunParams,
)
from nacra.core.models import ClassKind, EvidenceKind, Outcome, OutcomeStatus


def _adapter(tmp_path: Path, env: dict, harbor: Path | None = None, uv: str = "uv") -> HarborAdapter:
    return HarborAdapter(
        adapters_dir=tmp_path / "home" / "adapters",
        uv=uv,
        harbor_executable=str(harbor) if harbor else None,
        base_env=env,
        kill_grace_s=3.0,
    )


def _session(adapter, params, timeout_s: float = 30):
    adapter.describe()
    prep = adapter.prepare(params)
    run = adapter.run(RunParams(timeout_s=timeout_s))
    collected = adapter.collect(CollectParams(output_dir=params.output_dir))
    cls = adapter.classify(ClassifyParams(outcome=collected.outcome, exit_code=run.exit_code))
    adapter.close()
    return prep, run, collected, cls


def _seen(params) -> dict:
    return json.loads(next(Path(params.output_dir, "harbor").glob("*/seen.json")).read_text())


def _harbor_trial(make_trial, mode: str | None = None, **kw):
    options = dict(kw.pop("options", {}))
    if mode:
        options.setdefault("agent_kwargs", {})["mode"] = mode
    return make_trial(
        kind="harbor", version="0.27.0", agent=kw.pop("agent", "terminus-2"), options=options, **kw
    )


def test_pass_maps_reward_and_records_the_invocation(
    tmp_path, make_trial, make_params, fake_harbor, base_env
):
    trial = _harbor_trial(make_trial, "pass", agent_version="2.1.0")
    params = make_params(trial)
    prep, run, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert run.exit_code == 0
    out = collected.outcome
    assert out.status is OutcomeStatus.COMPLETED and out.reward == 1.0 and out.passed is True
    assert out.metrics["reward.reward"] == 1.0 and out.metrics["n_input_tokens"] == 120
    assert out.model_extra["harbor"]["agent"] == "terminus-2"
    assert collected.trajectory is not None and collected.trajectory.endswith("agent/trajectory.json")
    assert cls.kind is ClassKind.OK
    argv = _seen(params)["argv"]
    assert argv[:5] == ["run", "--path", params.task_dir, "--agent", "terminus-2"]
    assert argv[argv.index("--model") : argv.index("--model") + 2] == ["--model", "model-a"]
    assert "version=2.1.0" in argv and f"{trial.id}-a1" in argv
    assert prep.notes == ["pre-installed harbor"] and prep.lock_hash is None


def test_oracle_and_nop_use_harbors_own_agents(tmp_path, make_trial, make_params, fake_harbor, base_env):
    trial = _harbor_trial(make_trial, None, evidence=EvidenceKind.ORACLE)
    params = make_params(trial)
    _, _, collected, _ = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    argv = _seen(params)["argv"]
    assert argv[argv.index("--agent") + 1] == "oracle" and "--model" not in argv
    assert collected.outcome.passed is True


@pytest.mark.parametrize(
    ("mode", "kind", "reason", "passed"),
    [
        ("fail", ClassKind.OK, None, False),
        ("partial", ClassKind.OK, None, None),
        ("legacy", ClassKind.OK, None, True),
        ("verifier_error", ClassKind.VOID, "verifier-error", None),
        ("env_error", ClassKind.INFRA, "environment", None),
        ("agent_timeout", ClassKind.OK, None, False),
        ("no_reward", ClassKind.VOID, "no-reward", None),
        ("crash", ClassKind.INFRA, "harness-error", None),
    ],
)
def test_result_and_error_mapping(
    tmp_path, make_trial, make_params, fake_harbor, base_env, mode, kind, reason, passed
):
    params = make_params(_harbor_trial(make_trial, mode))
    _, _, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert (cls.kind, cls.reason) == (kind, reason)
    assert collected.outcome.passed is passed
    if kind is ClassKind.INFRA:
        assert cls.retryable


def test_quota_in_agent_logs_counts_only_when_the_arm_opts_in(
    tmp_path, make_trial, make_params, fake_harbor, base_env
):
    params = make_params(_harbor_trial(make_trial, "quota", agent="claude-code"))
    _, _, _, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert cls.kind is ClassKind.OK  # free text is the agent's and the task's, not the provider's


def test_task_output_about_429_is_a_genuine_failure_by_default(
    tmp_path, make_trial, make_params, fake_harbor, base_env
):
    params = make_params(_harbor_trial(make_trial, "task_says_429"))
    _, _, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert cls.kind is ClassKind.OK and collected.outcome.passed is False


def test_rate_limit_exception_type_is_infra_quota(tmp_path, make_trial, make_params, fake_harbor, base_env):
    params = make_params(_harbor_trial(make_trial, "rate_limit"))
    before = time.time()
    _, _, _, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "quota", True)
    assert cls.account_cooldown_until is not None
    assert 60 < cls.account_cooldown_until.timestamp() - before < 200


def test_quota_in_agent_logs_with_opt_in_is_infra_with_cooldown(
    tmp_path, make_trial, make_params, fake_harbor, base_env
):
    params = make_params(
        _harbor_trial(make_trial, "quota", agent="claude-code", options={"quota_patterns": True})
    )
    before = time.time()
    _, _, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert collected.outcome.reward == 0.0  # Harbor graded it, but it must never count
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "quota", True)
    assert cls.account_cooldown_until is not None
    assert 3000 < cls.account_cooldown_until.timestamp() - before < 3700


@pytest.mark.parametrize(
    ("options", "kind"), [({}, ClassKind.INFRA), ({"quota_on_pass": "count"}, ClassKind.OK)]
)
def test_a_rate_limited_pass_is_infra_unless_the_arm_counts_it(
    tmp_path, make_trial, make_params, fake_harbor, base_env, options, kind
):
    params = make_params(_harbor_trial(make_trial, "rate_limit_pass", options=options))
    _, _, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert collected.outcome.reward == 1.0 and collected.outcome.passed is True
    assert cls.kind is kind
    if kind is ClassKind.INFRA:
        assert (cls.reason, cls.retryable) == ("quota", True) and cls.account_cooldown_until is not None


@pytest.mark.parametrize(
    ("mode", "options", "reward", "kind"),
    [
        ("string_reward", {}, 1.0, ClassKind.OK),
        ("bool_reward", {}, 1.0, ClassKind.OK),
        ("multi_reward", {}, None, ClassKind.VOID),
        ("multi_reward", {"reward_key": "accuracy"}, 1.0, ClassKind.OK),
        ("nested_reward", {"reward_key": "metrics.score"}, 1.0, ClassKind.OK),
        ("multi_reward", {"reward_key": "missing"}, None, ClassKind.VOID),
        ("null_reward", {}, None, ClassKind.VOID),
    ],
)
def test_reward_formats_and_the_reward_key(
    tmp_path, make_trial, make_params, fake_harbor, base_env, mode, options, reward, kind
):
    params = make_params(_harbor_trial(make_trial, mode, options=options))
    _, _, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    out = collected.outcome
    assert out.reward == reward and cls.kind is kind
    if kind is ClassKind.VOID:
        assert cls.reason == "no-reward"
    if mode == "multi_reward" and not options:
        assert out.metrics["harbor.reward_keys"] == "accuracy,style" and "reward_key" in out.error


def test_the_trial_that_finished_last_wins(tmp_path, make_trial, make_params, fake_harbor, base_env):
    params = make_params(_harbor_trial(make_trial, "retried"))
    _, _, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    out = collected.outcome
    assert out.reward == 0.0 and out.passed is False  # the later retry failed; its name sorts first
    assert out.metrics["harbor.trials"] == 2 and len(out.model_extra["harbor"]["trials"]) == 2
    assert cls.kind is ClassKind.OK


@pytest.mark.parametrize("mode", ["job_level_only", "timestamp_job_dir"])
def test_other_job_dir_layouts(tmp_path, make_trial, make_params, fake_harbor, base_env, mode):
    params = make_params(_harbor_trial(make_trial, mode))
    _, _, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert collected.outcome.reward == 1.0 and collected.outcome.passed is True
    assert cls.kind is ClassKind.OK
    if mode == "timestamp_job_dir":
        assert collected.trajectory is not None


@pytest.mark.parametrize("mode", ["context_length", "agent_parse_error"])
def test_agent_exceptions_without_a_reward_are_retried_not_voided(
    tmp_path, make_trial, make_params, fake_harbor, base_env, mode
):
    params = make_params(_harbor_trial(make_trial, mode))
    _, _, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert collected.outcome.status is OutcomeStatus.ERROR
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "harness-error", True)


def test_pass_threshold_is_the_users_choice(tmp_path, make_trial, make_params, fake_harbor, base_env):
    params = make_params(_harbor_trial(make_trial, "partial", options={"pass_threshold": 0.5}))
    _, _, collected, _ = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert collected.outcome.reward == 0.5 and collected.outcome.passed is True
    assert collected.outcome.metrics["reward.style"] == 0.25


def test_credentials_reach_harbor_only_through_the_environment(
    tmp_path, make_trial, make_params, fake_harbor, base_env
):
    home = tmp_path / "cred-home"
    home.mkdir()
    creds = [
        MaterializedCredential(account="my-login", provider="claude-code", env=["CLAUDE_CODE_OAUTH_TOKEN"]),
        MaterializedCredential(
            account="my-files",
            provider="claude-code",
            files=[str(home / ".credentials.json")],
            home=str(home),
        ),
    ]
    trial = _harbor_trial(make_trial, "pass", agent="claude-code")
    params = make_params(trial, credentials=creds)
    env = {**base_env, "CLAUDE_CODE_OAUTH_TOKEN": "sk-test-FAKE-oauth-0001"}
    _session(_adapter(tmp_path, env, fake_harbor), params)
    seen = _seen(params)
    assert {"CLAUDE_CODE_OAUTH_TOKEN", "NACRA_CREDENTIAL_HOME", "CLAUDE_CONFIG_DIR"} <= set(seen["env_set"])
    assert "sk-test-FAKE-oauth-0001" not in json.dumps(seen)


def test_a_credential_the_worker_did_not_inject_fails_prepare(
    tmp_path, make_trial, make_params, fake_harbor, base_env
):
    creds = [MaterializedCredential(account="my-key", provider="openrouter", env=["OPENROUTER_API_KEY"])]
    adapter = _adapter(tmp_path, base_env, fake_harbor)
    with pytest.raises(AdapterError) as exc:
        adapter.prepare(make_params(_harbor_trial(make_trial, "pass"), credentials=creds))
    assert exc.value.code == RpcErrorCode.PREPARE_FAILED


def test_base_url_of_an_openai_compatible_account(tmp_path, make_trial, make_params, fake_harbor, base_env):
    creds = [
        MaterializedCredential(
            account="gpu-box", provider="openai-compatible", base_url="http://127.0.0.1:8000/v1"
        )
    ]
    params = make_params(_harbor_trial(make_trial, "pass"), credentials=creds)
    _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert "OPENAI_BASE_URL" in _seen(params)["env_set"]


def test_version_pin_must_match_and_be_exact(tmp_path, make_trial, make_params, fake_harbor, base_env):
    adapter = _adapter(tmp_path, base_env, fake_harbor)
    with pytest.raises(AdapterError) as exc:
        adapter.prepare(make_params(make_trial(kind="harbor", version="0.26.1", agent="terminus-2")))
    assert exc.value.code == RpcErrorCode.UNSUPPORTED
    for bad in ("0.27.*", ">=0.27", "0.27,0.28", "latest"):
        with pytest.raises(AdapterError):
            _adapter(tmp_path, base_env, fake_harbor).prepare(
                make_params(make_trial(kind="harbor", version=bad, agent="terminus-2"))
            )


def test_agent_arm_needs_an_agent(tmp_path, make_trial, make_params, fake_harbor, base_env):
    with pytest.raises(AdapterError) as exc:
        _adapter(tmp_path, base_env, fake_harbor).prepare(
            make_params(make_trial(kind="harbor", version="0.27.0"))
        )
    assert exc.value.code == RpcErrorCode.UNSUPPORTED


def test_secret_looking_agent_kwargs_are_refused(tmp_path, make_trial, make_params, fake_harbor, base_env):
    trial = _harbor_trial(make_trial, None, options={"agent_kwargs": {"api_key": "sk-test-FAKE"}})
    with pytest.raises(AdapterError) as exc:
        _adapter(tmp_path, base_env, fake_harbor).prepare(make_params(trial))
    assert exc.value.code == RpcErrorCode.INVALID_PARAMS


@pytest.mark.parametrize(("options", "no_delete"), [({"defer_teardown": True}, 1), ({}, 0)])
def test_defer_teardown_keeps_harbors_environment(
    options, no_delete, tmp_path, make_trial, make_params, fake_harbor, base_env
):
    params = make_params(_harbor_trial(make_trial, None, options=options))
    _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert _seen(params)["argv"].count("--no-delete") == no_delete


def test_defer_teardown_must_be_a_boolean(tmp_path, make_trial, make_params, fake_harbor, base_env):
    bad = _harbor_trial(make_trial, None, options={"defer_teardown": "yes"})
    with pytest.raises(AdapterError) as exc:
        _adapter(tmp_path, base_env, fake_harbor).prepare(make_params(bad))
    assert exc.value.code == RpcErrorCode.INVALID_PARAMS


def test_argv_template_override(tmp_path, make_trial, make_params, fake_harbor, base_env):
    template = [
        "run",
        "--path",
        "{task_dir}",
        "--agent",
        "{agent}",
        "--jobs-dir",
        "{jobs_dir}",
        "--job-name",
        "{job_name}",
    ]
    trial = _harbor_trial(make_trial, None, options={"argv": template})
    params = make_params(trial)
    _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert _seen(params)["argv"] == [
        "run",
        "--path",
        params.task_dir,
        "--agent",
        "terminus-2",
        "--jobs-dir",
        str(Path(params.output_dir) / "harbor"),
        "--job-name",
        f"{trial.id}-a1",
    ]


def test_transforms_apply_to_a_private_copy(
    tmp_path, make_trial, make_params, fake_harbor, base_env, task_dir
):
    toml = task_dir / "task.toml"
    toml.write_text(toml.read_text().replace("timeout_sec = 120.0", "timeout_sec = 120.0\nseparate = true"))
    original = toml.read_text()
    trial = _harbor_trial(
        make_trial,
        "pass",
        transforms=["strip-verifier-extras", "pin-image-digest"],
        options={"image_digests": {"example/toy:1": "example/toy@sha256:" + "ab" * 32}},
    )
    params = make_params(trial)
    prep, _, _, _ = _session(_adapter(tmp_path, base_env, fake_harbor), params)
    assert prep.transforms == ["strip-verifier-extras", "pin-image-digest"]
    seen = _seen(params)
    assert "separate" not in seen["task_toml"] and "@sha256:" in seen["task_toml"]
    assert seen["argv"][2] != params.task_dir  # harbor ran on the copy
    assert toml.read_text() == original


def test_timeout_interrupts_harbor(tmp_path, make_trial, make_params, fake_harbor, base_env):
    params = make_params(_harbor_trial(make_trial, "sleep"))
    _, run, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params, timeout_s=1.0)
    assert run.timed_out
    assert collected.outcome.status is OutcomeStatus.TIMEOUT
    assert (cls.kind, cls.reason) == (ClassKind.INFRA, "harness-timeout")
    with pytest.raises(ProcessLookupError):
        os.kill(_seen(params)["pid"], 0)


def test_a_result_written_before_the_timeout_is_only_a_report(
    tmp_path, make_trial, make_params, fake_harbor, base_env
):
    params = make_params(_harbor_trial(make_trial, "pass_then_hang"))
    _, run, collected, cls = _session(_adapter(tmp_path, base_env, fake_harbor), params, timeout_s=1.5)
    assert run.timed_out
    out = collected.outcome
    assert out.status is OutcomeStatus.TIMEOUT and out.passed is None and out.reward is None
    assert out.metrics["reported.passed"] is True and out.metrics["reported.reward"] == 1.0
    assert cls.kind is ClassKind.OK  # status timeout: the outcome-derived verdict is PENDING


def test_uv_venv_environment_is_locked_and_reused(tmp_path, make_trial, make_params, fake_uv, base_env):
    uv, log = fake_uv
    env = {**base_env, "FAKE_UV_LOG": str(log)}
    params = make_params(_harbor_trial(make_trial, "pass"))
    prep, _, collected, _ = _session(_adapter(tmp_path, env, uv=str(uv)), params)
    assert prep.lock_hash and prep.lock_hash.startswith("blake3:")
    env_dir = tmp_path / "home" / "adapters" / prep.lock_hash.removeprefix("blake3:")[:32]
    assert (env_dir / "ready.json").is_file() and (env_dir / "requirements.lock").is_file()
    assert collected.outcome.passed is True
    assert _seen(params)["version"] == "0.27.0"
    # a second trial with the same pin reuses the environment: no new resolution or install
    second = _adapter(tmp_path, env, uv=str(uv))
    prep2 = second.prepare(make_params(_harbor_trial(make_trial, "pass")))
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert sum(1 for c in calls if c[:2] == ["pip", "compile"]) == 1
    assert prep2.lock_hash == prep.lock_hash
    assert second.describe().harness_versions == ["0.27.0"]


def test_uvx_launcher(tmp_path, make_trial, make_params, fake_uv, base_env):
    uv, log = fake_uv
    env = {**base_env, "FAKE_UV_LOG": str(log)}
    params = make_params(_harbor_trial(make_trial, "pass", options={"launcher": "uvx"}))
    prep, _, collected, _ = _session(_adapter(tmp_path, env, uv=str(uv)), params)
    assert prep.lock_hash is None
    first = json.loads(log.read_text().splitlines()[0])
    assert first[:2] == ["tool", "run"] and "harbor==0.27.0" in first
    assert collected.outcome.passed is True


def test_through_the_factory_as_a_subprocess(tmp_path, make_trial, fake_harbor, task_dir):
    environ = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "NACRA_TOKEN": "sk-test-FAKE-worker-token",
        "ANTHROPIC_API_KEY": "sk-test-FAKE-ambient-key",
    }
    factory = DefaultAdapterFactory(
        tmp_path / "adapters",
        harbor_executable=str(fake_harbor),
        environ=environ,
        kill_grace_s=3.0,
        timeouts=RpcTimeouts(describe=30, prepare=30, run_grace=30, collect=30, classify=30, shutdown=10),
    )
    trial = _harbor_trial(make_trial, "pass")
    out = tmp_path / "spool" / "output"
    out.mkdir(parents=True)
    adapter = factory.create(
        trial,
        work_dir=tmp_path / "scratch",
        log_dir=tmp_path / "spool" / "adapter",
        secret_env={"OPENROUTER_API_KEY": "sk-test-FAKE-leased-key"},
    )
    assert isinstance(adapter, SubprocessAdapter)
    from nacra.core.adapter_rpc import PrepareParams

    params = PrepareParams(
        trial_id=trial.id,
        attempt=1,
        spec=trial.spec,
        task_dir=str(task_dir),
        work_dir=str(tmp_path / "scratch"),
        output_dir=str(out),
        credentials=[
            MaterializedCredential(account="my-key", provider="openrouter", env=["OPENROUTER_API_KEY"])
        ],
    )
    _, _, collected, cls = _session(adapter, params)
    assert collected.outcome.passed is True and cls.kind is ClassKind.OK
    seen = _seen(params)
    assert "OPENROUTER_API_KEY" in seen["env_set"]
    assert "NACRA_TOKEN" not in seen["env_set"] and "ANTHROPIC_API_KEY" not in seen["env_set"]
    rpc = (tmp_path / "spool" / "adapter" / "rpc.jsonl").read_text()
    assert "sk-test-FAKE" not in rpc


def test_parse_trial_result_tolerates_shapes():
    outcome, exc = parse_trial_result(
        {
            "verifier_result": {"rewards": {"score": 1}},
            "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:01:30+00:00",
        }
    )
    assert outcome.reward == 1.0 and outcome.passed is True and outcome.duration_s == 90.0 and exc is None
    outcome, exc = parse_trial_result({"exception_info": {"exception_type": "AgentTimeoutError"}})
    assert outcome.status is OutcomeStatus.TIMEOUT and exc == "AgentTimeoutError" and outcome.reward is None
    # only the agent's own timeout is a timeout; an environment that did not start is an error
    outcome, _ = parse_trial_result({"exception_info": {"exception_type": "EnvironmentStartTimeoutError"}})
    assert outcome.status is OutcomeStatus.ERROR
    outcome, _ = parse_trial_result({"verifier_result": {"rewards": {"reward": "nan"}}})
    assert outcome.reward is None


@pytest.mark.parametrize("bad", [None, "n/a", "", {"main": 1.0}, [1.0]])
def test_a_null_or_string_reward_is_no_reward_not_another_metric(bad):
    outcome, _ = parse_trial_result({"verifier_result": {"rewards": {"reward": bad, "partial_credit": 1.0}}})
    assert outcome.reward is None and outcome.passed is None
    assert outcome.status is OutcomeStatus.COMPLETED  # -> void/no-reward, never another metric's pass
    assert outcome.metrics["harbor.reward_invalid"] == "reward" and "not a number" in outcome.error
    assert outcome.metrics["reward.partial_credit"] == 1.0  # numeric entries are still kept
    assert "reward.reward" not in outcome.metrics


def test_a_nested_map_and_a_scalar_are_ambiguous():
    outcome, _ = parse_trial_result(
        {"verifier_result": {"rewards": {"scores": {"main": 1.0, "aux": 0.0}, "style": 0.5}}}
    )
    assert outcome.reward is None and outcome.passed is None
    assert outcome.metrics["harbor.reward_keys"] == "scores,style"  # every key, numeric or not
    assert outcome.metrics["reward.style"] == 0.5 and "reward_key" in outcome.error
    # the user names the reward explicitly
    outcome, _ = parse_trial_result(
        {"verifier_result": {"rewards": {"scores": {"main": 1.0, "aux": 0.0}, "style": 0.5}}},
        reward_key="scores.main",
    )
    assert outcome.reward == 1.0 and outcome.passed is True


def test_a_single_numeric_entry_is_still_the_reward():
    outcome, _ = parse_trial_result({"verifier_result": {"rewards": {"accuracy": "0.0"}}})
    assert outcome.reward == 0.0 and outcome.passed is False
    outcome, _ = parse_trial_result({"verifier_result": {"rewards": {"reward": 1, "style": "n/a"}}})
    assert outcome.reward == 1.0 and outcome.passed is True and outcome.error is None
    # a single entry that is not a number is no reward
    outcome, _ = parse_trial_result({"verifier_result": {"rewards": {"scores": {"main": 1.0}}}})
    assert outcome.reward is None and outcome.metrics["harbor.reward_invalid"] == "scores"
    outcome, _ = parse_trial_result({"verifier_result": {"rewards": {}}})
    assert outcome.reward is None and "no rewards" in (outcome.error or "")


def test_exception_rules():
    assert classify_exception("AgentSetupTimeoutError") == (ClassKind.INFRA, "agent-setup")
    assert classify_exception("AgentTimeoutError") == (ClassKind.OK, None)
    assert classify_exception("VerifierTimeoutError") == (ClassKind.VOID, "verifier-error")
    assert classify_exception("DockerBuildError") == (ClassKind.INFRA, "environment")
    assert classify_exception("SomethingElse") is None
    assert classify_exception("ParseError") is None  # an agent's parse error is not the verifier's
    assert classify_exception("VerifierOutputParseError") == (ClassKind.VOID, "verifier-error")
    assert classify_exception(None) is None


@pytest.mark.parametrize(
    ("data", "options", "says"),
    [
        ({"verifier_result": {"rewards": [1.0]}}, {}, "rewards is a list, not a map"),
        ({"verifier_result": "passed"}, {}, "verifier_result is a string, not an object"),
        ({"verifier_result": {"rewards": {}}}, {}, "no rewards"),
        ({"verifier_result": {}}, {}, "neither rewards nor a reward"),
        ({"verifier_result": {"reward": "n/a"}}, {}, "reward is not a number"),
        ({}, {}, "no verifier_result"),
        (
            {"verifier_result": {"rewards": {"reward": 1.0, "style": 0.5}}},
            {"reward_key": "accuracy"},
            "reward_key 'accuracy' was not found among the verifier's rewards (keys: reward, style)",
        ),
        ({"verifier_result": {"rewards": {"accuracy": None}}}, {"reward_key": "accuracy"}, "is not a number"),
    ],
)
def test_void_results_say_why(data, options, says):
    """A completed trial without a reward (``void``/``no-reward``) always says why in its error."""
    outcome, exc = parse_trial_result(data, **options)
    assert exc is None and outcome.reward is None and outcome.passed is None
    assert outcome.status is OutcomeStatus.COMPLETED  # -> void/no-reward, as before
    assert says in (outcome.error or ""), outcome.error


# ---- R7-T1 (round 7, C03): Harbor's result.json files and logs are read only as regular files


def test_a_trial_result_json_symlink_is_not_followed(tmp_path):
    from nacra.adapters._files import NotRegularFile, TooLarge
    from nacra.adapters.harbor import find_trial_results

    secret = tmp_path / "secret.json"
    secret.write_text(json.dumps({"trial_name": "t", "verifier_result": {"rewards": {"reward": 1}}}))
    jobs = tmp_path / "jobs"
    (jobs / "job" / "t").mkdir(parents=True)
    (jobs / "job" / "t" / "result.json").symlink_to(secret)
    [(path, data)] = find_trial_results(jobs, "job")
    assert path == jobs / "job" / "t" / "result.json" and isinstance(data, NotRegularFile)
    # a trial directory that is a symlink is refused the same way
    (jobs / "job" / "t" / "result.json").unlink()
    real = tmp_path / "real-trial"
    real.mkdir()
    (real / "result.json").write_text(secret.read_text())
    (jobs / "job" / "t").rmdir()
    (jobs / "job" / "t").symlink_to(real)
    [(_, data)] = find_trial_results(jobs, "job")
    assert isinstance(data, NotRegularFile)
    # and a regular one is read, within the bound
    (jobs / "job" / "t").unlink()
    (jobs / "job" / "t").mkdir()
    (jobs / "job" / "t" / "result.json").write_text(secret.read_text())
    [(_, data)] = find_trial_results(jobs, "job")
    assert data["trial_name"] == "t"
    [(_, data)] = find_trial_results(jobs, "job", max_bytes=16)
    assert isinstance(data, TooLarge)


def test_a_symlinked_trial_result_is_unreadable_not_a_pass(
    tmp_path, make_trial, make_params, fake_harbor, base_env
):
    params = make_params(_harbor_trial(make_trial, "pass"))
    adapter = _adapter(tmp_path, base_env, fake_harbor)
    adapter.describe()
    adapter.prepare(params)
    run = adapter.run(RunParams(timeout_s=30))
    [result] = Path(params.output_dir, "harbor").glob("*/*/result.json")
    moved = tmp_path / "elsewhere.json"
    result.rename(moved)
    result.symlink_to(moved)
    collected = adapter.collect(CollectParams(output_dir=params.output_dir))
    cls = adapter.classify(ClassifyParams(outcome=collected.outcome, exit_code=run.exit_code))
    adapter.close()
    out = collected.outcome
    assert out.passed is None and out.reward is None and out.status is OutcomeStatus.ERROR
    assert "not a regular file (a symlink)" in out.error
    assert (cls.kind, cls.reason) == (ClassKind.INFRA, "harness-error")


def test_agent_logs_that_are_fifos_or_symlinks_are_not_read(tmp_path, make_trial, make_params, base_env):
    import threading

    secret = tmp_path / "secret.txt"
    secret.write_text("429 Too Many Requests: rate limit exceeded")
    jobs = tmp_path / "out" / "harbor"
    agent = jobs / "job" / "t" / "agent"
    agent.mkdir(parents=True)
    (agent / "a.log").symlink_to(secret)
    os.mkfifo(agent / "b.log")
    (agent / "c.log").write_text("plain agent log")
    adapter = _adapter(tmp_path, base_env)
    adapter._jobs_dir, adapter._trial_dir = jobs, jobs / "job" / "t"
    params = ClassifyParams(outcome=Outcome(status=OutcomeStatus.COMPLETED), exit_code=0)
    box: dict = {}
    thread = threading.Thread(target=lambda: box.update(t=adapter._evidence_texts(params)), daemon=True)
    thread.start()
    thread.join(2.0)
    try:
        assert not thread.is_alive(), "reading the agent logs blocked on a FIFO"
    finally:
        if thread.is_alive():
            os.close(os.open(agent / "b.log", os.O_WRONLY | os.O_NONBLOCK))
            thread.join(5)
    assert box["t"] == ["plain agent log"]


@pytest.mark.parametrize(
    ("text", "says"),
    [
        (
            '{"trial_name": "t", "verifier_result": {"rewards": {"reward": ' + "7" * 5000 + "}}}",
            "4300 digits",
        ),
        ("[" * 100000 + "]" * 100000, "nested too deeply"),
    ],
)
def test_a_trial_result_python_cannot_read_is_a_read_problem(tmp_path, text, says):
    """R8-T5: Harbor's result.json with a 5000-digit integer or 100k nested arrays raised out of
    collect (RecursionError was not caught); it is now that file's read error, named."""
    from nacra.adapters._files import BadJson
    from nacra.adapters.harbor import _read_problem, find_trial_results

    jobs = tmp_path / "jobs"
    (jobs / "job" / "t").mkdir(parents=True)
    (jobs / "job" / "t" / "result.json").write_text(text)
    [(_, data)] = find_trial_results(jobs, "job")
    assert isinstance(data, BadJson) and says in _read_problem(data)
