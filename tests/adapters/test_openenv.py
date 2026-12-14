"""The built-in OpenEnv adapter (``harness.kind: openenv``).

Real OpenEnv and a real model are never used: the environment server is a dependency-free ASGI app
(``fake_openenv_app.py``) served by the real ``uvicorn`` start-up path, and the episode driver is
``fake_openenv_driver.py``, which writes the ``episode.json`` facts a test asks for. What is under
test is the adapter's own job: refusing tasks it cannot run, starting and stopping the server,
enforcing ``timeout_s``, and grading the driver's facts into an outcome and a classification.
"""

from __future__ import annotations

import argparse
import json
import shutil
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from nacra.adapters.base import AdapterError
from nacra.adapters.factory import DefaultAdapterFactory
from nacra.adapters.openenv import OpenEnvAdapter
from nacra.core.adapter_rpc import (
    ClassifyParams,
    CollectParams,
    MaterializedCredential,
    RpcErrorCode,
    RunParams,
)
from nacra.core.models import ClassKind, EvidenceKind, OutcomeStatus

HERE = Path(__file__).resolve().parent
ENDPOINT = "http://127.0.0.1:9/v1"  # never called: the fake driver does not talk to a model

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the OpenEnv adapter uses flock and process groups"
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _port_free(port: int) -> bool:
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _toml(value: Any) -> str:
    return json.dumps(value)  # strings, numbers, booleans and string lists read the same in TOML


@pytest.fixture
def task_dir(tmp_path: Path) -> Path:
    """An OpenEnv-layout task: ``environment/openenv.toml`` and the env server's module."""
    d = tmp_path / "task"
    (d / "environment").mkdir(parents=True)
    (d / "tests").mkdir()
    (d / "instruction.md").write_text("Reach the goal.\n")
    shutil.copy(HERE / "fake_openenv_app.py", d / "environment" / "envapp.py")
    _configure(d)
    return d


def _configure(
    task: Path,
    *,
    app: str = "envapp:app",
    reset: dict[str, Any] | None = None,
    grading: dict[str, Any] | None = None,
    pins: list[str] | None = None,
    server: bool = True,
) -> None:
    lines = []
    if server:
        lines += ["[server]", f"app = {_toml(app)}", ""]
    if pins is not None:
        lines += ["[requires]", f"pins = {_toml(pins)}", ""]
    lines += ["[episode]", "max_turns = 4", "", "[episode.reset]"]
    lines += [f"{k} = {_toml(v)}" for k, v in (reset or {"scenario": "ok"}).items()]
    (task / "environment" / "openenv.toml").write_text("\n".join(lines) + "\n")
    grading_file = task / "tests" / "grading.toml"
    if grading:
        grading_file.write_text("".join(f"{k} = {_toml(v)}\n" for k, v in grading.items()))
    else:
        grading_file.unlink(missing_ok=True)


def _episode(task: Path, **facts: Any) -> None:
    """Make the fake driver write ``episode.json`` with ``facts``."""
    path = task.parent / "episode.json"
    path.write_text(json.dumps(facts))
    _configure(task, reset={"scenario": "episode", "episode_file": str(path)})


def _adapter(tmp_path: Path, port: int | None = None, progress: list | None = None) -> OpenEnvAdapter:
    port = port or _free_port()
    args = argparse.Namespace(
        python=sys.executable,
        driver=str(HERE / "fake_openenv_driver.py"),
        ports=f"{port}-{port}",
        lock_dir=str(tmp_path / "port-locks"),
        openenv_version="0.15.0",
    )
    return OpenEnvAdapter((progress.append if progress is not None else lambda _p: None), args)


def _trial(make_trial, evidence: EvidenceKind = EvidenceKind.AGENT, **options: Any):
    options.setdefault("llm_base_url", ENDPOINT)
    return make_trial(kind="openenv", options=options, evidence=evidence)


def _session(adapter: OpenEnvAdapter, params, timeout_s: float = 30):
    adapter.describe()
    prep = adapter.prepare(params)
    run = adapter.run(RunParams(timeout_s=timeout_s))
    collected = adapter.collect(CollectParams(output_dir=params.output_dir))
    cls = adapter.classify(ClassifyParams(outcome=collected.outcome, exit_code=run.exit_code))
    adapter.close()
    return prep, run, collected, cls


def _seen(params) -> dict:
    return json.loads(Path(params.output_dir, "seen.json").read_text())


# ------------------------------------------------------------------------------ a clean episode


def test_clean_episode_is_graded_from_the_env_reward(tmp_path, make_trial, make_params):
    port = _free_port()
    seen_progress: list = []
    trial = _trial(make_trial)
    params = make_params(trial)
    prep, run, collected, cls = _session(_adapter(tmp_path, port, seen_progress), params)

    assert prep.ready and f"port {port}" in prep.notes and prep.lock_hash.startswith("sha256:")
    assert run.exit_code == 0 and not run.timed_out
    out = collected.outcome
    assert (out.status, out.reward, out.passed) == (OutcomeStatus.COMPLETED, 1.0, True)
    assert cls.kind is ClassKind.OK
    assert out.metrics["openenv.steps_recorded"] == 2 and out.metrics["openenv.return"] == 1.5
    assert out.metrics["openenv.server_alive_after_episode"] is True
    assert collected.trajectory == "trajectory.json"
    assert {"env-server.log", "driver-config.json", "adapter-run.json", "episode.json"} <= set(
        collected.files
    )
    seen = _seen(params)
    assert seen["health"] == 200  # the driver ran against a live environment server
    assert seen["episode_id"] == f"{trial.id}-a1"
    assert any("episode" in p.message for p in seen_progress)  # driver progress is forwarded
    assert _port_free(port)  # the server was stopped and the port lease released


def test_reward_mode_return_and_pass_threshold_come_from_the_arm(tmp_path, make_trial, make_params):
    params = make_params(_trial(make_trial, reward_mode="return", pass_threshold=1.2))
    _, _, collected, _ = _session(_adapter(tmp_path), params)
    assert (collected.outcome.reward, collected.outcome.passed) == (1.5, True)

    params = make_params(_trial(make_trial, reward_mode="return", pass_threshold=2.0))
    _, _, collected, _ = _session(_adapter(tmp_path), params)
    assert (collected.outcome.reward, collected.outcome.passed) == (1.5, False)


def test_a_threshold_reward_without_done_does_not_pass(tmp_path, make_trial, make_params, task_dir):
    _episode(
        task_dir, status="ok", done=False, valid_steps=4, saw_reward=True, final_reward=0.9, rewards=[0.9]
    )
    params = make_params(_trial(make_trial, pass_threshold=0.5))
    _, _, collected, cls = _session(_adapter(tmp_path), params)
    assert (collected.outcome.reward, collected.outcome.passed, cls.kind) == (0.9, False, ClassKind.OK)


def test_final_reward_falls_back_to_the_newest_step_that_had_one(tmp_path, make_trial, make_params, task_dir):
    _episode(
        task_dir,
        status="ok",
        done=True,
        valid_steps=3,
        saw_reward=True,
        final_reward=None,
        rewards=[0.0, 1.0],
    )
    _, _, collected, _ = _session(_adapter(tmp_path), make_params(_trial(make_trial)))
    assert (collected.outcome.reward, collected.outcome.passed) == (1.0, True)


# ------------------------------------------------------------------- the classification table


@pytest.mark.parametrize(
    ("facts", "status", "kind", "reason", "retryable"),
    [
        (
            {"status": "env_error", "error_code": "EXECUTION_ERROR", "phase": "step"},
            OutcomeStatus.ERROR,
            ClassKind.VOID,
            "env-execution-error",
            False,
        ),
        (
            {"status": "env_error", "error_code": "CAPACITY_REACHED", "phase": "reset"},
            OutcomeStatus.ERROR,
            ClassKind.INFRA,
            "env-capacity-reached",
            True,
        ),
        (
            {"status": "env_error", "error_code": "SESSION_ERROR", "phase": "step"},
            OutcomeStatus.ERROR,
            ClassKind.INFRA,
            "env-session-error",
            True,
        ),
        (
            {"status": "env_error", "error_code": None, "phase": "step"},
            OutcomeStatus.ERROR,
            ClassKind.INFRA,
            "env-session-lost",
            True,
        ),
        ({"status": "model_error", "http_status": 429}, OutcomeStatus.ERROR, ClassKind.INFRA, "quota", True),
        (
            {"status": "model_error", "http_status": None},
            OutcomeStatus.ERROR,
            ClassKind.INFRA,
            "model-endpoint-unreachable",
            True,
        ),
        (
            {"status": "model_error", "http_status": 503},
            OutcomeStatus.ERROR,
            ClassKind.INFRA,
            "model-endpoint-5xx",
            True,
        ),
        (
            {"status": "model_error", "http_status": 401},
            OutcomeStatus.ERROR,
            ClassKind.INFRA,
            "model-endpoint-401",
            False,
        ),
        ({"status": "malformed"}, OutcomeStatus.COMPLETED, ClassKind.VOID, "malformed-env-data", False),
        (
            {"status": "ok", "saw_reward": False, "valid_steps": 3},
            OutcomeStatus.COMPLETED,
            ClassKind.VOID,
            "no-reward",
            False,
        ),
        ({"status": "driver_error"}, OutcomeStatus.ERROR, ClassKind.INFRA, "driver-error", False),
    ],
)
def test_episode_facts_map_to_outcome_and_classification(
    tmp_path, make_trial, make_params, task_dir, facts, status, kind, reason, retryable
):
    _episode(task_dir, error="details", **facts)
    _, _, collected, cls = _session(_adapter(tmp_path), make_params(_trial(make_trial)))
    out = collected.outcome
    assert out.status is status
    assert (cls.kind, cls.reason, cls.retryable) == (kind, reason, retryable)
    assert out.reward is None  # a trial that is not a genuine result never carries a reward


def test_no_accepted_action_is_a_genuine_failure(tmp_path, make_trial, make_params, task_dir):
    _episode(task_dir, status="ok", saw_reward=False, valid_steps=0, invalid_actions=4)
    _, _, collected, cls = _session(_adapter(tmp_path), make_params(_trial(make_trial)))
    assert (collected.outcome.passed, collected.outcome.reward, cls.kind) == (False, None, ClassKind.OK)


def test_server_that_dies_mid_episode_is_infra(tmp_path, make_trial, make_params, task_dir):
    path = task_dir.parent / "episode.json"
    path.write_text(
        json.dumps({"status": "env_error", "error_code": None, "phase": "step", "error": "ws closed"})
    )
    _configure(task_dir, reset={"scenario": "episode", "episode_file": str(path), "kill_server": True})
    _, _, collected, cls = _session(_adapter(tmp_path), make_params(_trial(make_trial)))
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "env-server-crashed", True)
    assert collected.outcome.metrics["openenv.server_exit_code"] == 7


def test_driver_crash_without_episode_json_is_retryable_infra(tmp_path, make_trial, make_params, task_dir):
    _configure(task_dir, reset={"scenario": "crash"})
    _, run, collected, cls = _session(_adapter(tmp_path), make_params(_trial(make_trial)))
    assert run.exit_code == 3
    assert collected.outcome.status is OutcomeStatus.ERROR and collected.outcome.reward is None
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "driver-no-result", True)


# ----------------------------------------------------------------------- environment server start


def test_server_import_error_is_a_config_error_not_retried(tmp_path, make_trial, make_params, task_dir):
    _configure(task_dir, app="no_such_module:app")
    params = make_params(_trial(make_trial))
    _, run, collected, cls = _session(_adapter(tmp_path), params)
    assert run.exit_code not in (0, None)
    assert collected.outcome.status is OutcomeStatus.ERROR
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "env-server-config", False)
    assert "before /health answered" in collected.outcome.error
    assert not Path(params.output_dir, "seen.json").exists()  # the driver never started


def test_server_that_never_becomes_healthy_is_retryable(tmp_path, make_trial, make_params, task_dir):
    _configure(task_dir, app="envapp:sick")
    params = make_params(_trial(make_trial, health_timeout_s=1))
    t0 = time.monotonic()
    _, _, collected, cls = _session(_adapter(tmp_path), params)
    assert time.monotonic() - t0 < 15
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "env-server-start", True)
    assert "did not answer /health within 1s" in collected.outcome.error


# ---------------------------------------------------------------------------- timeout and cancel


def test_timeout_stops_driver_and_server_without_a_grade(tmp_path, make_trial, make_params, task_dir):
    _configure(task_dir, reset={"scenario": "sleep"})
    port = _free_port()
    t0 = time.monotonic()
    _, run, collected, cls = _session(_adapter(tmp_path, port), make_params(_trial(make_trial)), timeout_s=3)
    assert time.monotonic() - t0 < 20
    assert run.timed_out and not run.cancelled
    out = collected.outcome
    assert out.status is OutcomeStatus.TIMEOUT and out.reward is None and out.passed is None
    assert cls.kind is ClassKind.OK  # the worker keeps a timeout PENDING; it is not an infra fault
    assert out.metrics["openenv.steps_recorded"] == 1  # what the driver streamed before it was stopped
    assert _port_free(port)


def test_cancel_during_the_episode(tmp_path, make_trial, make_params, task_dir):
    _configure(task_dir, reset={"scenario": "sleep"})
    adapter = _adapter(tmp_path)
    params = make_params(_trial(make_trial))
    adapter.prepare(params)
    threading.Timer(2.0, adapter.cancel).start()
    t0 = time.monotonic()
    run = adapter.run(RunParams(timeout_s=60))
    assert run.cancelled and time.monotonic() - t0 < 20
    collected = adapter.collect(CollectParams(output_dir=params.output_dir))
    cls = adapter.classify(ClassifyParams(outcome=collected.outcome))
    adapter.close()
    assert collected.outcome.status is OutcomeStatus.CANCELLED
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "cancelled", False)


def test_cancel_while_the_server_starts_is_not_a_start_failure(tmp_path, make_trial, make_params, task_dir):
    _configure(task_dir, app="envapp:sick")  # never healthy: the run waits in the start-up loop
    adapter = _adapter(tmp_path)
    params = make_params(_trial(make_trial, health_timeout_s=30))
    adapter.prepare(params)
    threading.Timer(1.0, adapter.cancel).start()
    run = adapter.run(RunParams(timeout_s=60))
    collected = adapter.collect(CollectParams(output_dir=params.output_dir))
    cls = adapter.classify(ClassifyParams(outcome=collected.outcome))
    adapter.close()
    assert run.cancelled and not run.timed_out
    assert collected.outcome.status is OutcomeStatus.CANCELLED
    assert collected.outcome.reward is None and collected.outcome.passed is None
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "cancelled", False)
    assert not Path(params.output_dir, "seen.json").exists()  # the driver never started


def test_cancel_before_server_launch_is_preserved_when_collecting(tmp_path, make_trial, make_params):
    adapter = _adapter(tmp_path)
    adapter.on_progress = lambda _: adapter.cancel()
    params = make_params(_trial(make_trial))
    _, run, collected, cls = _session(adapter, params)
    assert run.cancelled and adapter.server is None
    assert collected.outcome.status is OutcomeStatus.CANCELLED
    assert collected.outcome.reward is None and collected.outcome.passed is None
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "cancelled", False)


# ------------------------------------------------------------------------------------ verifier


def test_verifier_reward_source(tmp_path, make_trial, make_params, task_dir):
    _configure(task_dir, grading={"reward_source": "verifier", "pass_threshold": 0.5})
    (task_dir / "tests" / "verify.py").write_text(
        "import json, sys\n"
        "name = sys.argv[1].rsplit('/', 1)[-1]\n"
        "print(json.dumps({'reward': 0.7, 'detail': 'checked ' + name}))\n"
    )
    _, _, collected, cls = _session(_adapter(tmp_path), make_params(_trial(make_trial)))
    out = collected.outcome
    assert (out.reward, out.passed, cls.kind) == (0.7, True, ClassKind.OK)
    assert out.metrics["openenv.verifier"] == "checked trajectory.json"


def test_verifier_without_a_reward_voids_the_trial(tmp_path, make_trial, make_params, task_dir):
    _configure(task_dir, grading={"reward_source": "verifier"})
    (task_dir / "tests" / "verify.py").write_text("import sys\nsys.exit(1)\n")
    _, _, collected, cls = _session(_adapter(tmp_path), make_params(_trial(make_trial)))
    assert collected.outcome.reward is None
    assert (cls.kind, cls.reason) == (ClassKind.VOID, "verifier-no-reward")


# ---------------------------------------------------------------------- model endpoint and keys


def test_leased_account_endpoint_and_key_reach_only_the_driver(
    tmp_path, make_trial, make_params, monkeypatch
):
    secret = "sk-test-FAKE-openenv-key"
    monkeypatch.setenv("FAKE_OPENAI_KEY", secret)
    cred = MaterializedCredential(
        account="lab", provider="openai-compatible", env=["FAKE_OPENAI_KEY"], base_url="http://127.0.0.1:8/v1"
    )
    params = make_params(_trial(make_trial), credentials=[cred])
    _session(_adapter(tmp_path), params)
    config = Path(params.output_dir, "driver-config.json").read_text()
    assert json.loads(config)["llm_base_url"] == "http://127.0.0.1:8/v1"  # the account wins over the option
    assert json.loads(config)["api_key_env"] == "FAKE_OPENAI_KEY"
    assert _seen(params)["api_key_present"] is True
    for f in Path(params.output_dir).rglob("*"):  # the value is in no file that goes into the bundle
        if f.is_file():
            assert secret not in f.read_text(errors="replace"), f.name


def test_server_does_not_inherit_ambient_secrets(tmp_path, make_trial, make_params, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-FAKE-ambient")
    params = make_params(_trial(make_trial))
    _session(_adapter(tmp_path), params)
    assert "ANTHROPIC_API_KEY" not in _seen(params)["env_names"]


# ------------------------------------------------------------------------- oracle, nop, refusals


def test_oracle_runs_the_task_policy_and_nop_needs_no_model(tmp_path, make_trial, make_params, task_dir):
    (task_dir / "solution").mkdir()
    (task_dir / "solution" / "policy.py").write_text("def act(obs):\n    return {}\n")
    params = make_params(make_trial(kind="openenv", evidence=EvidenceKind.ORACLE, options={}))
    _session(_adapter(tmp_path), params)
    assert _seen(params)["policy"] == "script"

    params = make_params(make_trial(kind="openenv", evidence=EvidenceKind.NOP, options={}))
    _session(_adapter(tmp_path), params)
    assert _seen(params)["policy"] == "nop"


@pytest.mark.parametrize(
    ("setup", "options", "evidence", "reason"),
    [
        ("plain", {"llm_base_url": ENDPOINT, "temperature": 0.2}, EvidenceKind.AGENT, "openenv-options"),
        ("no_toml", {"llm_base_url": ENDPOINT}, EvidenceKind.AGENT, "openenv-task"),
        ("no_app", {"llm_base_url": ENDPOINT}, EvidenceKind.AGENT, "openenv-task"),
        ("bad_pin", {"llm_base_url": ENDPOINT}, EvidenceKind.AGENT, "openenv-env-missing"),
        ("plain", {}, EvidenceKind.AGENT, "no-model-endpoint"),
        ("plain", {}, EvidenceKind.ORACLE, "openenv-no-solution"),
    ],
)
def test_prepare_refuses_what_it_cannot_run(
    tmp_path, make_trial, make_params, task_dir, setup, options, evidence, reason
):
    if setup == "no_toml":
        (task_dir / "environment" / "openenv.toml").unlink()
    elif setup == "no_app":
        _configure(task_dir, server=False)
    elif setup == "bad_pin":
        _configure(task_dir, pins=["pydantic==0.0.1", "no-such-distribution"])
    adapter = _adapter(tmp_path)
    with pytest.raises(AdapterError) as err:
        adapter.prepare(make_params(make_trial(kind="openenv", options=options, evidence=evidence)))
    adapter.close()
    assert err.value.code == RpcErrorCode.UNSUPPORTED
    assert err.value.data["reason"] == reason


def test_satisfied_pins_are_accepted(tmp_path, make_trial, make_params, task_dir):
    import pydantic

    _configure(task_dir, pins=[f"pydantic=={pydantic.VERSION}", "pyyaml"])
    adapter = _adapter(tmp_path)
    assert adapter.prepare(make_params(_trial(make_trial))).ready
    adapter.close()


def test_port_pool_is_shared_between_trials(tmp_path, make_trial, make_params):
    port = _free_port()
    first = _adapter(tmp_path, port)
    first.prepare(make_params(_trial(make_trial)))
    second = _adapter(tmp_path, port)
    with pytest.raises(AdapterError) as err:
        second.prepare(make_params(_trial(make_trial)))
    assert err.value.code == RpcErrorCode.PREPARE_FAILED and err.value.data["reason"] == "openenv-no-port"
    first.close()
    third = _adapter(tmp_path, port)
    assert third.prepare(make_params(_trial(make_trial))).notes[0] == f"port {port}"
    third.close()


def test_port_held_outside_the_pool_is_skipped(tmp_path, make_trial, make_params):
    port = _free_port()
    with socket.socket() as squatter:
        squatter.bind(("127.0.0.1", port))
        squatter.listen()
        adapter = _adapter(tmp_path, port)
        with pytest.raises(AdapterError) as err:
            adapter.prepare(make_params(_trial(make_trial)))
        adapter.close()
    assert err.value.data["reason"] == "openenv-no-port"


# ---------------------------------------------------------------------------- as a worker sees it


def test_factory_starts_it_as_an_rpc_program(tmp_path, make_trial):
    factory = DefaultAdapterFactory(tmp_path / "adapters")
    adapter = factory.create(make_trial(kind="openenv"), work_dir=tmp_path / "w", log_dir=tmp_path / "logs")
    try:
        description = adapter.describe()
    finally:
        adapter.close()
    assert description.name == "openenv"
    assert {"cancel", "trajectory", "oracle", "nop"} <= set(description.capabilities)
