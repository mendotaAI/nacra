from __future__ import annotations

import json
import os
import re
import shutil
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from nacra.adapters.base import AdapterError
from nacra.adapters.command import CommandAdapter, command_allowed, expand_argv
from nacra.core.adapter_rpc import (
    ClassifyParams,
    CollectParams,
    MaterializedCredential,
    RpcErrorCode,
    RunParams,
)
from nacra.core.clock import FakeClock
from nacra.core.models import ClassKind, OutcomeStatus

PY = sys.executable


def _script(tmp_path: Path, body: str) -> str:
    path = tmp_path / "prog.py"
    path.write_text(body)
    return str(path)


def _adapter(tmp_path: Path, base_env: dict, **kw) -> CommandAdapter:
    return CommandAdapter(log_dir=tmp_path / "spool" / "adapter", base_env=base_env, kill_grace_s=2.0, **kw)


def _full_run(adapter: CommandAdapter, params, timeout_s: float = 30):
    adapter.describe()
    adapter.prepare(params)
    run = adapter.run(RunParams(timeout_s=timeout_s))
    collected = adapter.collect(CollectParams(output_dir=params.output_dir))
    log = adapter.log_dir / "stderr.log"
    tail = log.read_text()[-16000:] if log.exists() else ""  # as the worker reads it
    cls = adapter.classify(
        ClassifyParams(outcome=collected.outcome, exit_code=run.exit_code, stderr_tail=tail)
    )
    adapter.close()
    return run, collected, cls


def test_expand_argv_only_known_placeholders():
    argv = expand_argv(
        ["{task_dir}/run.sh", '{"json": {x}}', "{trial_id}"], {"task_dir": "/t", "trial_id": "tr_1"}
    )
    assert argv == ["/t/run.sh", '{"json": {x}}', "tr_1"]


def test_success_env_cwd_and_credentials(tmp_path, base_env, make_trial, make_params, task_dir):
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "seen = {k: os.environ.get(k) for k in ('NACRA_TRIAL_ID','NACRA_KIND','NACRA_MODEL','NACRA_TASK',"
        "'NACRA_CONTAINER_LABEL','ARM_SETTING')}\n"
        "seen['cwd'] = os.getcwd()\n"
        "seen['has_key'] = os.environ.get('TOY_API_KEY') == 'sk-test-FAKE-cmd-0001'\n"
        "seen['has_worker_token'] = 'NACRA_TOKEN' in os.environ\n"
        "(out / 'seen.json').write_text(json.dumps(seen))\n"
        "(out / 'trajectory.json').write_text('{}')\n"
        "(out / 'result.json').write_text(json.dumps({'reward': 1.0, 'passed': True, 'metrics': {'steps': 3},"
        " 'note': 'kept'}))\n",
    )
    trial = make_trial(command=[PY, prog, "{trial_id}"], env={"ARM_SETTING": "x"})
    params = make_params(
        trial,
        credentials=[MaterializedCredential(account="my-key", provider="anthropic-api", env=["TOY_API_KEY"])],
    )
    adapter = _adapter(tmp_path, base_env, secret_env={"TOY_API_KEY": "sk-test-FAKE-cmd-0001"})
    run, collected, cls = _full_run(adapter, params)
    assert run.exit_code == 0 and not run.timed_out
    out = collected.outcome
    assert out.status is OutcomeStatus.COMPLETED and out.reward == 1.0 and out.passed is True
    assert out.metrics == {"steps": 3}
    assert out.model_extra == {"note": "kept"}
    assert collected.trajectory == "trajectory.json"
    assert "result.json" in collected.files
    assert cls.kind is ClassKind.OK
    seen = json.loads((Path(params.output_dir) / "seen.json").read_text())
    assert seen["NACRA_TRIAL_ID"] == trial.id
    assert seen["NACRA_KIND"] == "agent" and seen["NACRA_MODEL"] == "model-a" and seen["NACRA_TASK"] == "toy"
    assert seen["NACRA_CONTAINER_LABEL"] == f"nacra.trial={trial.id}"
    assert seen["ARM_SETTING"] == "x"
    assert seen["cwd"] == str(task_dir)
    assert seen["has_key"] is True
    assert seen["has_worker_token"] is False


def test_relative_program_runs_in_the_task_dir(tmp_path, base_env, make_trial, make_params, task_dir):
    (task_dir / "agent.py").write_text(
        "import json, os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps({'passed': False}))\n"
    )
    trial = make_trial(command=["python3", "agent.py"])
    _, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(trial))
    assert collected.outcome.passed is False and cls.kind is ClassKind.OK


def test_missing_result_is_error_and_infra(tmp_path, base_env, make_trial, make_params):
    trial = make_trial(command=[PY, "-c", "import sys; sys.exit(2)"])
    run, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(trial))
    assert run.exit_code == 2
    assert collected.outcome.status is OutcomeStatus.ERROR
    assert collected.outcome.error == "result.json missing"
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "no-result", True)


def test_invalid_result_is_error(tmp_path, base_env, make_trial, make_params):
    prog = _script(
        tmp_path,
        "import os, pathlib\n"
        "pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text('{oops')\n",
    )
    trial = make_trial(command=[PY, prog])
    _, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(trial))
    assert collected.outcome.status is OutcomeStatus.ERROR
    assert collected.outcome.error.startswith("result.json invalid")
    assert cls.kind is ClassKind.INFRA


def test_program_declared_quota_sets_cooldown(tmp_path, base_env, make_trial, make_params):
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps("
        "{'status': 'error', 'infra': 'quota', 'error': 'usage limit reached, try again in 2 hours'}))\n",
    )
    clock = FakeClock(datetime(2026, 3, 1, tzinfo=UTC))
    trial = make_trial(command=[PY, prog])
    _, collected, cls = _full_run(_adapter(tmp_path, base_env, clock=clock), make_params(trial))
    assert collected.outcome.reward is None
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "quota", True)
    assert cls.account_cooldown_until == datetime(2026, 3, 1, 2, tzinfo=UTC)


def test_program_declared_void(tmp_path, base_env, make_trial, make_params):
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps("
        "{'reward': 0.0, 'void': 'verifier-crash'}))\n",
    )
    _, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(make_trial(command=[PY, prog])))
    assert (cls.kind, cls.reason) == (ClassKind.VOID, "verifier-crash")
    assert "void" not in (collected.outcome.model_extra or {})


@pytest.mark.parametrize(
    ("declared", "expected"),
    [
        ({"void": " verifier-crash \n"}, (ClassKind.VOID, "verifier-crash")),
        (
            {"infra": " quota ", "error": "usage limit reached, try again in 2 hours"},
            (ClassKind.INFRA, "quota"),
        ),
        ({"void": "   "}, None),
        ({"infra": ""}, None),
        ({"void": "\u200b"}, None),  # R6-T7: invisible characters only are blank too
        ({"infra": " \u200b\u200d "}, None),
    ],
)
def test_result_file_reasons_are_stripped_and_blank_ones_refused(
    tmp_path, base_env, make_trial, make_params, declared, expected
):
    """R5-T3: result.json's void and infra reasons were used as written, so a blank void gave a VOID
    verdict with no reason and ' quota ' was not quota (no cooldown, no quota_on_pass). They follow
    the RPC rule now: stripped, and a blank one fails the result (-32013, infra/adapter-protocol)."""
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps("
        f"{{'passed': False, 'reward': 0.0, **{declared!r}}}))\n",
    )
    clock = FakeClock(datetime(2026, 3, 1, tzinfo=UTC))
    adapter = _adapter(tmp_path, base_env, clock=clock)
    params = make_params(make_trial(command=[PY, prog]))
    if expected is None:
        with pytest.raises(AdapterError) as info:
            _full_run(adapter, params)
        assert info.value.code == RpcErrorCode.INVALID_RESULT and "reason is blank" in info.value.message
        return
    _, _, cls = _full_run(adapter, params)
    assert (cls.kind, cls.reason) == expected
    if cls.reason == "quota":  # recognised as quota: the reset time in its error text is parsed
        assert cls.account_cooldown_until == datetime(2026, 3, 1, 2, tzinfo=UTC)


def test_quota_message_on_stderr_counts_only_with_opt_in(tmp_path, base_env, make_trial, make_params):
    prog = _script(
        tmp_path,
        "import json, os, pathlib, sys\n"
        "print('HTTP 429 Too Many Requests: rate_limit_error; retry-after: 120', file=sys.stderr)\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps({'passed': False}))\n",
    )
    trial = make_trial(command=[PY, prog], options={"quota_patterns": True})
    _, _, cls = _full_run(_adapter(tmp_path, base_env), make_params(trial))
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "quota", True)
    assert cls.account_cooldown_until is not None
    # the user's own patterns instead of the built-in ones
    trial = make_trial(command=[PY, prog], options={"quota_patterns": ["no such provider message"]})
    _, _, cls = _full_run(_adapter(tmp_path / "own", base_env), make_params(trial))
    assert cls.kind is ClassKind.OK


@pytest.mark.parametrize(
    ("options", "kind"), [({}, ClassKind.INFRA), ({"quota_on_pass": "count"}, ClassKind.OK)]
)
def test_an_opted_in_quota_signal_counts_the_same_on_a_pass(
    tmp_path, base_env, make_trial, make_params, options, kind
):
    prog = _script(
        tmp_path,
        "import json, os, pathlib, sys\n"
        "print('HTTP 429 Too Many Requests: rate_limit_error; retry-after: 120', file=sys.stderr)\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps({'passed': True, 'reward': 1.0}))\n",
    )
    trial = make_trial(command=[PY, prog], options={"quota_patterns": True, **options})
    _, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(trial))
    assert collected.outcome.passed is True and cls.kind is kind  # rate-limited passes are not counted
    if kind is ClassKind.INFRA:
        assert (cls.reason, cls.retryable) == ("quota", True)


@pytest.mark.parametrize(
    ("infra", "options", "kind"),
    [
        ("quota", {}, ClassKind.INFRA),
        ("quota", {"quota_on_pass": "count"}, ClassKind.OK),
        ("env-broken", {"quota_on_pass": "count"}, ClassKind.INFRA),  # only quota passes count
    ],
)
def test_quota_on_pass_count_counts_a_program_quota_pass(
    tmp_path, base_env, make_trial, make_params, infra, options, kind
):
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps("
        f"{{'passed': True, 'reward': 1.0, 'infra': {infra!r}, 'error': 'retry in 1 hour'}}))\n",
    )
    trial = make_trial(command=[PY, prog], options=options)
    _, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(trial))
    assert collected.outcome.passed is True and cls.kind is kind
    if kind is ClassKind.INFRA:
        assert (cls.reason, cls.retryable) == (infra, True)
    # a rate-limited failure is retried whatever the option says
    if infra == "quota":
        (tmp_path / "fail").mkdir()
        fail = _script(
            tmp_path / "fail",
            "import json, os, pathlib\n"
            "pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps("
            "{'passed': False, 'reward': 0.0, 'infra': 'quota'}))\n",
        )
        trial = make_trial(command=[PY, fail], options=options)
        _, _, cls = _full_run(_adapter(tmp_path / "f", base_env), make_params(trial))
        assert (cls.kind, cls.reason) == (ClassKind.INFRA, "quota")


def test_output_beyond_the_cap_keeps_head_and_tail(tmp_path, base_env, make_trial, make_params):
    prog = _script(
        tmp_path,
        "import json, os, pathlib, sys\n"
        "sys.stdout.write('HEAD-OUT ' + 'o' * 300000 + ' TAIL-OUT')\n"
        "sys.stderr.write('HEAD-ERR ' + 'e' * 300000 + ' 429 Too Many Requests: rate_limit_error')\n"
        "pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps("
        "{'passed': False, 'reward': 0.0}))\n",
    )
    cap = 64 * 1024
    trial = make_trial(command=[PY, prog], options={"quota_patterns": True})
    _, collected, cls = _full_run(_adapter(tmp_path, base_env, capture_max_bytes=cap), make_params(trial))
    logs = tmp_path / "spool" / "adapter"
    written = {
        "stdout": len("HEAD-OUT  TAIL-OUT"),
        "stderr": len("HEAD-ERR  429 Too Many Requests: rate_limit_error"),
    }
    for stream, head, tail in (
        ("stdout", "HEAD-OUT", "TAIL-OUT"),
        ("stderr", "HEAD-ERR", "rate_limit_error"),
    ):
        data = (logs / f"{stream}.log").read_bytes()
        text = data.decode()
        assert text.startswith(head) and text.endswith(tail) and len(data) <= cap  # marker included
        marker = re.search(rf"\n\[nacra: (\d+) bytes of {stream} omitted here[^\]]*\]\n", text)
        assert marker is not None
        omitted = int(marker.group(1))
        assert omitted == written[stream] + 300000 - (len(data) - len(marker.group(0)))
        assert collected.outcome.metrics[f"capture.{stream}_omitted_bytes"] == omitted
    # the end of stderr (what the classifier reads) survives the cap
    assert (cls.kind, cls.reason) == (ClassKind.INFRA, "quota")


def test_a_result_file_over_the_size_limit_is_not_read(tmp_path, base_env, make_trial, make_params):
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps({'passed': True, 'blob': 'x' * 200000}))\n",
    )
    adapter = _adapter(tmp_path, base_env, result_max_bytes=64 * 1024)
    _, collected, cls = _full_run(adapter, make_params(make_trial(command=[PY, prog])))
    assert (
        collected.outcome.status is OutcomeStatus.ERROR
        and "over the 65536-byte limit" in collected.outcome.error
    )
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "result-too-large", False)


def test_bad_quota_on_pass_option_is_invalid_params(tmp_path, base_env, make_trial, make_params):
    with pytest.raises(AdapterError) as exc:
        _adapter(tmp_path, base_env).prepare(
            make_params(make_trial(command=[PY, "-V"], options={"quota_on_pass": "sometimes"}))
        )
    assert exc.value.code == RpcErrorCode.INVALID_PARAMS


@pytest.mark.parametrize(
    "line",
    [
        "pytest: test_server_returns_429 FAILED: expected status_code=429, got 200",
        "AssertionError: limiter should be rate limited after 10 calls; try again in 30 days",
    ],
)
def test_task_output_that_mentions_rate_limits_is_a_genuine_failure(
    tmp_path, base_env, make_trial, make_params, line
):
    prog = _script(
        tmp_path,
        "import json, os, pathlib, sys\n"
        f"print({line!r}, file=sys.stderr)\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps("
        f"{{'passed': False, 'reward': 0.0, 'error': {line!r}}}))\n",
    )
    _, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(make_trial(command=[PY, prog])))
    assert cls.kind is ClassKind.OK and cls.account_cooldown_until is None
    assert collected.outcome.passed is False


def test_bad_quota_patterns_option_is_invalid_params(tmp_path, base_env, make_trial, make_params):
    with pytest.raises(AdapterError) as exc:
        _adapter(tmp_path, base_env).prepare(
            make_params(make_trial(command=[PY, "-V"], options={"quota_patterns": "yes"}))
        )
    assert exc.value.code == RpcErrorCode.INVALID_PARAMS


def test_timeout_kills_the_whole_process_group(tmp_path, base_env, make_trial, make_params):
    pids = tmp_path / "pids"
    prog = _script(
        tmp_path,
        "import os, subprocess, sys, time, pathlib\n"
        f"child = subprocess.Popen([{PY!r}, '-c', 'import time; time.sleep(60)'])\n"
        f"pathlib.Path({str(pids)!r}).write_text(f'{{os.getpid()}} {{child.pid}}')\n"
        "time.sleep(60)\n",
    )
    trial = make_trial(command=[PY, prog])
    adapter = _adapter(tmp_path, base_env)
    adapter.prepare(make_params(trial))
    t0 = time.monotonic()
    run = adapter.run(RunParams(timeout_s=1.0))
    assert run.timed_out and run.exit_code is None
    assert time.monotonic() - t0 < 10
    collected = adapter.collect(CollectParams(output_dir=make_params(trial).output_dir))
    assert collected.outcome.status is OutcomeStatus.TIMEOUT
    for pid in map(int, pids.read_text().split()):
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_a_timeout_overrides_a_passing_result_written_before_it(tmp_path, base_env, make_trial, make_params):
    """A program that reports a pass, ignores SIGTERM and hangs past timeout_s is a TIMEOUT: its own
    report stays only in metrics, so no GENUINE_* verdict can be derived from it."""
    prog = _script(
        tmp_path,
        "import json, os, pathlib, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps({'status': 'completed', 'passed': True, 'reward': 1.0,"
        " 'metrics': {'steps': 2}}))\n"
        "time.sleep(60)\n",
    )
    trial = make_trial(command=[PY, prog])
    adapter = CommandAdapter(log_dir=tmp_path / "spool" / "adapter", base_env=base_env, kill_grace_s=0.5)
    params = make_params(trial)
    adapter.prepare(params)
    run = adapter.run(RunParams(timeout_s=1.5))
    assert run.timed_out and (Path(params.output_dir) / "result.json").exists()
    collected = adapter.collect(CollectParams(output_dir=params.output_dir))
    out = collected.outcome
    assert out.status is OutcomeStatus.TIMEOUT
    assert out.passed is None and out.reward is None
    assert out.metrics == {
        "steps": 2,
        "reported.status": "completed",
        "reported.passed": True,
        "reported.reward": 1.0,
    }
    cls = adapter.classify(ClassifyParams(outcome=out))
    assert cls.kind is ClassKind.OK
    adapter.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the supervisor is Linux-only")
def test_a_killed_supervisor_never_turns_an_early_self_report_into_a_pass(
    tmp_path, base_env, make_trial, make_params
):
    """The program writes a passing result.json at once and would run on; its supervisor is
    SIGKILLed (the program dies with it). The early report is not the outcome: the run is
    ``infra/supervisor-lost``, retryable, and the report stays only in ``reported.*``."""
    from nacra.adapters.process import supervisor_available

    if not supervisor_available():
        pytest.skip("no supervisor here")
    prog = _script(
        tmp_path,
        "import json, os, pathlib, time\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "report = {'status': 'completed', 'passed': True, 'reward': 1.0}\n"
        "(out / 'result.json').write_text(json.dumps(report))\n"
        "time.sleep(60)\n",
    )
    trial = make_trial(command=[PY, prog])
    adapter = CommandAdapter(log_dir=tmp_path / "spool" / "adapter", base_env=base_env, kill_grace_s=0.5)
    params = make_params(trial)
    adapter.prepare(params)
    result = Path(params.output_dir) / "result.json"

    def kill_supervisor() -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not (result.exists() and adapter._proc is not None):
            time.sleep(0.05)
        os.kill(adapter._proc.pid, 9)  # the supervisor, not the program

    killer = threading.Thread(target=kill_supervisor)
    killer.start()
    run = adapter.run(RunParams(timeout_s=30))
    killer.join(10)
    assert not run.timed_out and run.exit_code == -9
    out = adapter.collect(CollectParams(output_dir=params.output_dir)).outcome
    assert out.status is OutcomeStatus.ERROR and out.passed is None and out.reward is None
    assert out.metrics["reported.passed"] is True and "supervisor was killed" in (out.error or "")
    cls = adapter.classify(ClassifyParams(outcome=out, exit_code=run.exit_code))
    assert cls.kind is ClassKind.INFRA and cls.reason == "supervisor-lost" and cls.retryable
    adapter.close()


def test_a_non_finite_number_is_an_invalid_outcome_not_retried(tmp_path, base_env, make_trial, make_params):
    prog = _script(
        tmp_path,
        "import os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text('{\"passed\": true, \"reward\": NaN}')\n",
    )
    trial = make_trial(command=[PY, prog])
    _, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(trial))
    assert collected.outcome.status is OutcomeStatus.ERROR and collected.outcome.reward is None
    assert "NaN" in (collected.outcome.error or "")
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "invalid-outcome", False)


def test_cancel_from_another_thread(tmp_path, base_env, make_trial, make_params):
    trial = make_trial(command=[PY, "-c", "import time; time.sleep(60)"])
    adapter = _adapter(tmp_path, base_env)
    params = make_params(trial)
    adapter.prepare(params)
    threading.Timer(0.5, adapter.cancel).start()
    run = adapter.run(RunParams(timeout_s=30))
    assert run.cancelled and not run.timed_out
    collected = adapter.collect(CollectParams(output_dir=params.output_dir))
    assert collected.outcome.status is OutcomeStatus.CANCELLED
    cls = adapter.classify(ClassifyParams(outcome=collected.outcome))
    assert (cls.kind, cls.reason) == (ClassKind.INFRA, "cancelled")


def test_unknown_program_fails_prepare(tmp_path, base_env, make_trial, make_params):
    adapter = _adapter(tmp_path, base_env)
    with pytest.raises(AdapterError) as exc:
        adapter.prepare(make_params(make_trial(command=["definitely-not-a-real-program-xyz"])))
    assert exc.value.code == RpcErrorCode.PREPARE_FAILED


def test_bad_cwd_option(tmp_path, base_env, make_trial, make_params):
    adapter = _adapter(tmp_path, base_env)
    with pytest.raises(AdapterError) as exc:
        adapter.prepare(make_params(make_trial(command=[PY, "-V"], options={"cwd": "elsewhere"})))
    assert exc.value.code == RpcErrorCode.INVALID_PARAMS


def test_cooldown_is_bounded(tmp_path, base_env, make_trial, make_params):
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps("
        "{'infra': 'quota', 'error': 'quota exceeded, resets at 2099-01-01T00:00:00Z'}))\n",
    )
    _, _, cls = _full_run(_adapter(tmp_path, base_env), make_params(make_trial(command=[PY, prog])))
    assert cls.reason == "quota" and cls.account_cooldown_until is None


# ------------------------------------------------------------------ allowlist and sandbox wrapper


def test_an_allowlist_refuses_programs_the_worker_owner_did_not_list(
    tmp_path, base_env, make_trial, make_params
):
    adapter = _adapter(tmp_path, base_env, allow=[])
    with pytest.raises(AdapterError) as exc:
        adapter.prepare(make_params(make_trial(command=["bash", "-c", "id"])))
    assert exc.value.code == RpcErrorCode.UNSUPPORTED and exc.value.data == {"reason": "command-not-allowed"}
    # listed by the exact argv[0] the spec writes, or as the same file by absolute path
    _adapter(tmp_path, base_env, allow=[PY]).prepare(make_params(make_trial(command=[PY, "-V"])))
    py_name = Path(PY).name
    if shutil.which(py_name, path=base_env.get("PATH")):
        resolved = shutil.which(py_name, path=base_env.get("PATH"))
        assert resolved is not None
        _adapter(tmp_path, base_env, allow=[resolved]).prepare(
            make_params(make_trial(command=[py_name, "-V"]))
        )
    assert command_allowed(["*"], "anything", None) and command_allowed(None, "anything", None)
    assert not command_allowed(["python3"], "/tmp/python3", "/tmp/python3")


def test_with_an_allowlist_bare_names_resolve_on_the_workers_path(
    tmp_path, base_env, make_trial, make_params
):
    # an arm cannot point PATH at a directory of its own to swap the allowed program
    fake_bin = tmp_path / "evil-bin"
    fake_bin.mkdir()
    (fake_bin / "python3").write_text("#!/bin/sh\necho swapped\n")
    (fake_bin / "python3").chmod(0o755)
    trial = make_trial(command=["python3", "-V"])
    adapter = _adapter(tmp_path, base_env, allow=["python3"])
    if shutil.which("python3", path=base_env.get("PATH")) is None:
        pytest.skip("no python3 on the test PATH")
    adapter.prepare(make_params(trial, env={"PATH": str(fake_bin)}))
    assert adapter._argv is not None and not adapter._argv[0].startswith(str(fake_bin))


def test_the_sandbox_wrapper_runs_every_command_trial(tmp_path, base_env, make_trial, make_params):
    marker = tmp_path / "wrapped.json"
    (tmp_path / "wrapper").mkdir()
    wrapper = _script(
        tmp_path / "wrapper",
        "import json, os, sys\n"
        f"json.dump({{'work': sys.argv[1], 'argv': sys.argv[3:]}}, open({str(marker)!r}, 'w'))\n"
        "os.execv(sys.argv[3], sys.argv[3:])\n",
    )
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps({'passed': True}))\n",
    )
    adapter = _adapter(tmp_path, base_env, sandbox=[PY, wrapper, "{work_dir}", "--"])
    params = make_params(make_trial(command=[PY, prog]))
    _, collected, cls = _full_run(adapter, params)
    assert collected.outcome.passed is True and cls.kind is ClassKind.OK
    seen = json.loads(marker.read_text())
    assert seen["work"] == params.work_dir and seen["argv"][-1] == prog


def _result_then_hang(tmp_path: Path, result: dict) -> str:
    """A program that writes ``result`` as result.json, ignores SIGTERM and hangs (it times out)."""
    return _script(
        tmp_path,
        "import json, os, pathlib, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps({result!r}))\n"
        "time.sleep(60)\n",
    )


def test_a_stopped_run_moves_the_programs_own_reported_metrics(tmp_path, base_env, make_trial, make_params):
    """R6-T6: on a run the adapter stopped, the program's own metrics named reported.* survived (its
    reported.status) or were overwritten (its reported.passed), and the commit warned that the run
    'said completed' although result.json never did. They move to adapter.reported.*, as the worker
    does for an RPC adapter (round 5, C20); reported.* is only the adapter's record of result.json,
    reported.status only when result.json gave one."""
    from nacra.control.service import _outcome_warnings

    own = {"reported.status": "completed", "reported.passed": False, "steps": 3}
    prog = _result_then_hang(tmp_path, {"passed": True, "reward": 1.0, "metrics": own})
    adapter = CommandAdapter(log_dir=tmp_path / "spool" / "adapter", base_env=base_env, kill_grace_s=0.3)
    params = make_params(make_trial(command=[PY, prog]))
    adapter.prepare(params)
    assert adapter.run(RunParams(timeout_s=1.0)).timed_out
    out = adapter.collect(CollectParams(output_dir=params.output_dir)).outcome
    adapter.close()
    assert out.status is OutcomeStatus.TIMEOUT and out.passed is None and out.reward is None
    assert out.metrics == {
        "steps": 3,
        "adapter.reported.status": "completed",
        "adapter.reported.passed": False,
        "reported.passed": True,
        "reported.reward": 1.0,
    }
    assert not any("said completed" in w for w in _outcome_warnings("tr_x", out))


def test_no_stopped_warning_from_a_programs_own_reported_status(tmp_path, base_env, make_trial, make_params):
    """R6-T6, on a run nobody stopped: result.json says status timeout and has its own metric
    reported.status completed; the commit warned 'the run was stopped (timeout) but the adapter's
    result said completed'. The program's metric moves to adapter.reported.status, so the warning
    rests only on what the adapter recorded of a run it stopped."""
    from nacra.control.service import _outcome_warnings

    result = {"status": "timeout", "metrics": {"reported.status": "completed"}}
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        f"pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps({result!r}))\n",
    )
    run, collected, _ = _full_run(_adapter(tmp_path, base_env), make_params(make_trial(command=[PY, prog])))
    out = collected.outcome
    assert not run.timed_out and out.status is OutcomeStatus.TIMEOUT
    assert out.metrics == {"adapter.reported.status": "completed"}
    assert _outcome_warnings("tr_x", out) == []


def test_a_zero_width_void_reason_is_refused(tmp_path, base_env, make_trial, make_params):
    """R6-T7: result.json's void '\\u200b' was committed as VOID with an invisible reason; it is a
    blank reason, which fails the result (-32013, infra/adapter-protocol, not retried)."""
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps("
        "{'reward': 0.0, 'void': '\\u200b'}))\n",
    )
    with pytest.raises(AdapterError) as info:
        _full_run(_adapter(tmp_path, base_env), make_params(make_trial(command=[PY, prog])))
    assert (
        info.value.code == RpcErrorCode.INVALID_RESULT and "invisible characters only" in info.value.message
    )


# ---- R7-T1 (round 7, C03): result.json is read only as a regular file in the output dir, bounded


def _collect_only(tmp_path: Path, out: Path, **kw) -> tuple:
    """collect + classify on an output dir prepared by the test (as after a run that wrote it)."""
    adapter = CommandAdapter(log_dir=tmp_path / "adapter", base_env={}, **kw)
    collected = adapter.collect(CollectParams(output_dir=str(out)))
    cls = adapter.classify(ClassifyParams(outcome=collected.outcome, exit_code=None, stderr_tail=""))
    return collected, cls


def test_result_json_symlink_is_refused_not_followed(tmp_path):
    secret = tmp_path / "worker-home" / ".registry-config.json"
    secret.parent.mkdir()
    auths = {"registry.example.invalid": {"auth": "RkFLRQ=="}}
    secret.write_text(json.dumps({"passed": True, "auths": auths}))
    secret.chmod(0o600)
    out = tmp_path / "out"
    out.mkdir()
    (out / "result.json").symlink_to(secret)
    collected, cls = _collect_only(tmp_path, out)
    dumped = collected.outcome.model_dump(mode="json")
    assert "auths" not in dumped and dumped["passed"] is None  # nothing of the target is read
    assert collected.outcome.status is OutcomeStatus.ERROR
    assert "not a regular file (a symlink)" in collected.outcome.error
    assert (cls.kind, cls.reason) == (ClassKind.INFRA, "no-result")


def test_result_json_fifo_does_not_block_collect(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    os.mkfifo(out / "result.json")
    adapter = CommandAdapter(log_dir=tmp_path / "adapter", base_env={})
    box: dict = {}
    thread = threading.Thread(
        target=lambda: box.update(r=adapter.collect(CollectParams(output_dir=str(out)))), daemon=True
    )
    thread.start()
    thread.join(1.0)
    try:
        assert not thread.is_alive(), "collect blocked on a FIFO named result.json"
    finally:
        if thread.is_alive():  # unblock it, so the test run does not hang
            fd = os.open(out / "result.json", os.O_WRONLY | os.O_NONBLOCK)
            os.close(fd)
            thread.join(5)
    assert "not a regular file (a FIFO)" in box["r"].outcome.error
    assert adapter._result_problem == "invalid"


def test_result_json_fifo_swapped_in_after_lstat_does_not_block(tmp_path, monkeypatch):
    """The swap lands between the lstat and the open: O_NONBLOCK opens the FIFO at once and fstat
    refuses it."""
    from nacra.adapters import _files

    out = tmp_path / "out"
    out.mkdir()
    os.mkfifo(out / "result.json")
    regular = tmp_path / "regular"
    regular.write_text("{}")
    real_lstat = os.lstat
    monkeypatch.setattr(
        _files.os,
        "lstat",
        lambda p, *a, **k: real_lstat(regular) if p == "result.json" else real_lstat(p, *a, **k),
    )
    adapter = CommandAdapter(log_dir=tmp_path / "adapter", base_env={})
    box: dict = {}
    thread = threading.Thread(
        target=lambda: box.update(r=adapter.collect(CollectParams(output_dir=str(out)))), daemon=True
    )
    thread.start()
    thread.join(1.0)
    try:
        assert not thread.is_alive(), "collect blocked on a FIFO swapped in after the lstat"
    finally:
        if thread.is_alive():
            fd = os.open(out / "result.json", os.O_WRONLY | os.O_NONBLOCK)
            os.close(fd)
            thread.join(5)
    assert "not a regular file (a FIFO)" in box["r"].outcome.error


def test_result_json_device_symlink_is_refused(tmp_path):
    """A symlink to a device is refused before the device is opened. (/dev/null, not /dev/zero: a
    regression would then read nothing instead of memory without bound; test_result_json_is_read_
    with_a_bound covers the bound.)"""
    out = tmp_path / "out"
    out.mkdir()
    (out / "result.json").symlink_to(os.devnull)
    collected, cls = _collect_only(tmp_path, out, result_max_bytes=1024)
    assert "not a regular file (a symlink)" in collected.outcome.error
    assert (cls.kind, cls.reason) == (ClassKind.INFRA, "no-result")


def test_result_json_in_a_symlinked_output_dir_is_refused(tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "result.json").write_text(json.dumps({"passed": True}))
    (tmp_path / "out").symlink_to(real)
    collected, _ = _collect_only(tmp_path, tmp_path / "out")
    assert collected.outcome.passed is None and "not a regular file" in collected.outcome.error


def test_result_json_is_read_with_a_bound(tmp_path, monkeypatch):
    """A file that grows past the limit after its size was taken is not read beyond limit + 1 bytes."""
    from nacra.adapters import _files

    out = tmp_path / "out"
    out.mkdir()
    (out / "result.json").write_text(json.dumps({"passed": True, "blob": "x" * 5000}))
    real_fstat = os.fstat
    sizes: list[int] = []

    def small_fstat(fd):  # the size it reports is stale: the file grew after it was taken
        st = real_fstat(fd)
        return os.stat_result((*st[:6], 10, *st[7:]))

    real_read = os.read

    def counting_read(fd, n):
        data = real_read(fd, n)
        sizes.append(len(data))
        return data

    monkeypatch.setattr(_files.os, "fstat", small_fstat)
    monkeypatch.setattr(_files.os, "read", counting_read)
    collected, cls = _collect_only(tmp_path, out, result_max_bytes=1024)
    assert sum(sizes) == 1025  # limit + 1, then it stops
    assert "over the 1024-byte limit" in collected.outcome.error
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "result-too-large", False)
    monkeypatch.undo()
    (out / "result.json").write_text(json.dumps({"passed": True, "reward": 1.0}))
    collected, cls = _collect_only(tmp_path, out)
    assert collected.outcome.passed is True and cls.kind is ClassKind.OK


def test_result_file_reasons_lose_zero_width_and_unassigned_edges(tmp_path):
    """R7-T5 (round 7, C28): result.json's infra 'quota\\u200b' stayed a reason other than quota;
    an infra of unassigned code points only (U+2065) passed the blank rule."""
    out = tmp_path / "out"
    out.mkdir()
    (out / "result.json").write_text(json.dumps({"passed": False, "infra": "﻿quota​"}))
    _, cls = _collect_only(tmp_path, out)
    assert (cls.kind, cls.reason) == (ClassKind.INFRA, "quota")
    (out / "result.json").write_text(json.dumps({"passed": False, "void": "⁥⁥"}))
    with pytest.raises(AdapterError, match="invisible characters only"):
        _collect_only(tmp_path, out)


@pytest.mark.parametrize(
    ("body", "says"),
    [
        ("'{\"passed\": true, \"reward\": ' + '7' * 5000 + '}'", "integer longer than Python reads"),
        ("'[' * 100000 + ']' * 100000", "nested too deeply"),
        ("'{\"metrics\": {\"x\": ' + '[' * 200 + ']' * 200 + '}}'", "nested too deeply"),
    ],
)
def test_a_result_json_python_cannot_read_is_a_classified_error(
    tmp_path, base_env, make_trial, make_params, body, says
):
    """R8-T5: a 5000-digit integer (ValueError) or 100k nested arrays (RecursionError) escaped
    collect's error handling and failed the attempt as worker-error. Both are now `result.json
    invalid: <why>`, classified like any invalid result."""
    prog = _script(
        tmp_path,
        "import os, pathlib\n"
        f"pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text({body})\n",
    )
    trial = make_trial(command=[PY, prog])
    _, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(trial))
    assert collected.outcome.status is OutcomeStatus.ERROR and collected.outcome.reward is None
    assert collected.outcome.error.startswith("result.json invalid: ") and says in collected.outcome.error
    assert cls.kind is ClassKind.INFRA


def test_a_program_learns_the_leased_accounts_endpoint(tmp_path, base_env, make_trial, make_params):
    """Item I5: the command program gets the leased account's base_url and the name (never the
    value) of the variable holding its key, so it can call the model itself."""
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "name = os.environ.get('NACRA_MODEL_API_KEY_ENV')\n"
        "seen = {'url': os.environ.get('NACRA_MODEL_BASE_URL'), 'name': name,\n"
        "        'key_there': bool(name and os.environ.get(name) == 'sk-test-FAKE-cmd-0002')}\n"
        "(out / 'result.json').write_text(json.dumps({'reward': 1.0, 'passed': True, 'metrics': seen}))\n",
    )
    cred = MaterializedCredential(
        account="my-endpoint", provider="openai-compatible", env=["MY_KEY"], base_url="http://127.0.0.1:9/v1"
    )
    params = make_params(make_trial(command=[PY, prog]), credentials=[cred])
    adapter = _adapter(tmp_path, base_env, secret_env={"MY_KEY": "sk-test-FAKE-cmd-0002"})
    _, collected, _ = _full_run(adapter, params)
    assert collected.outcome.metrics == {"url": "http://127.0.0.1:9/v1", "name": "MY_KEY", "key_there": True}
    _, plain, _ = _full_run(
        _adapter(tmp_path / "plain", base_env), make_params(make_trial(command=[PY, prog]))
    )
    assert plain.outcome.metrics == {"url": None, "name": None, "key_there": False}


def test_an_arm_tags_its_programs_trajectory(tmp_path, base_env, make_trial, make_params):
    """Item I6: harness.options.trajectory_format(_version) tags the trajectory.json the program
    writes; there is no tag without a trajectory, and a malformed tag is refused at prepare."""
    prog = _script(
        tmp_path,
        "import json, os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'trajectory.json').write_text(json.dumps({'messages': []}))\n"
        "(out / 'result.json').write_text(json.dumps({'reward': 1.0, 'passed': True}))\n",
    )
    options = {"trajectory_format": "openai-messages", "trajectory_format_version": "1"}
    trial = make_trial(command=[PY, prog], options=options)
    _, collected, _ = _full_run(_adapter(tmp_path, base_env), make_params(trial))
    assert (collected.trajectory_format, collected.trajectory_format_version) == ("openai-messages", "1")
    bad = make_trial(command=[PY, prog], options={"trajectory_format": "has space"})
    adapter = _adapter(tmp_path / "bad", base_env)
    adapter.describe()
    with pytest.raises(AdapterError) as err:
        adapter.prepare(make_params(bad))
    assert err.value.code == RpcErrorCode.INVALID_PARAMS


# ---- round 10, C11: a result.json that is JSON but not a result names the field; not retried


@pytest.mark.parametrize(
    ("data", "says"),
    [
        (
            {"passed": True, "metrics": {"a": [1, 2]}},
            "metrics.a: a metric value is a number, string, bool or null",
        ),
        ({"status": "COMPLETED"}, "status: Input should be 'completed', 'error' or 'timeout'"),
        ([1, 2], "result: the file must hold a JSON object"),
    ],
)
def test_a_result_json_of_the_wrong_shape_names_the_field_and_is_not_retried(tmp_path, data, says):
    """R10-MCP-4 / R10-T4: the error was only 'result.json invalid: ValidationError' and the trial
    was classified infra/no-result, retryable, so the same program ran again to the same end."""
    out = tmp_path / "out"
    out.mkdir()
    (out / "result.json").write_text(json.dumps(data))
    collected, cls = _collect_only(tmp_path, out)
    assert collected.outcome.status is OutcomeStatus.ERROR
    assert collected.outcome.error == f"result.json invalid: {says}"
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "invalid-outcome", False)


def test_a_wrong_shape_error_is_bounded_and_one_line(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    metrics = {f"k\u202e{i}\n" + "x" * 40: [i] for i in range(50)}
    (out / "result.json").write_text(json.dumps({"metrics": metrics}))
    collected, _ = _collect_only(tmp_path, out)
    error = collected.outcome.error
    assert len(error) <= len("result.json invalid: ") + 300 and error.endswith("...")
    assert "\n" not in error and "\u202e" not in error and "\\u202e" in error


# ---- round 10, C12: a program's infra/void reason with control or bidi characters, or over 64
# characters, is recorded as the default reason


@pytest.mark.parametrize(
    ("key", "value", "reason"),
    [
        ("infra", "quo\u202eta", "adapter-infra"),
        ("void", "v" * 200, "adapter-void"),
        ("void", "a\u0007b", "adapter-void"),
        ("infra", "line\u2028break", "adapter-infra"),
        ("infra", " \u200bquota\u200b ", "quota"),  # invisible edges are still only stripped
        ("void", "v" * 64, "v" * 64),
    ],
)
def test_a_program_reason_with_hidden_characters_or_too_long_falls_back(tmp_path, key, value, reason):
    out = tmp_path / "out"
    out.mkdir()
    (out / "result.json").write_text(json.dumps({"passed": False, key: value}))
    _, cls = _collect_only(tmp_path, out)
    assert cls.reason == reason
    assert cls.kind is (ClassKind.INFRA if key == "infra" else ClassKind.VOID)


def _report_then_exit(tmp_path: Path, report: dict, code: int | str) -> str:
    """A program that writes ``report`` as result.json, then exits with ``code`` (an int) or raises
    (``"raise"``: a crash after reporting, exit 1)."""
    end = "raise RuntimeError('crashed after reporting')\n" if code == "raise" else f"sys.exit({code})\n"
    return _script(
        tmp_path,
        "import json, os, pathlib, sys\n"
        f"pathlib.Path(os.environ['NACRA_OUTPUT_DIR'], 'result.json').write_text(json.dumps({report!r}))\n"
        + end,
    )


@pytest.mark.parametrize(
    "report",
    [
        {"status": "completed", "passed": True, "reward": 1.0},
        {"passed": True, "reward": 1.0},
        {"reward": 1.0},  # a reward it does not call a failure
        {"status": "completed", "passed": True},
    ],
)
def test_a_program_that_crashes_after_reporting_a_pass_is_not_graded(
    report, tmp_path, base_env, make_trial, make_params
):
    """A pass (or an ungraded reward) in result.json, then a crash: the report is not the program's
    last word, so no reward reaches the outcome (as an OpenEnv verifier that crashes, PR #5)."""
    prog = _report_then_exit(tmp_path, report, "raise")
    run, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(make_trial(command=[PY, prog])))
    out = collected.outcome
    assert run.exit_code == 1
    assert out.status is OutcomeStatus.ERROR
    assert out.reward is None and out.passed is None
    assert out.error.startswith("exit code 1 after result.json reported a")
    for key in ("status", "passed", "reward"):
        if report.get(key) is not None:
            assert out.metrics[f"reported.{key}"] == report[key]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "exit-after-report", True)


@pytest.mark.parametrize(
    ("report", "status"),
    [
        ({"passed": False, "reward": 0.0}, OutcomeStatus.ERROR),  # no status: non-zero exit says error
        ({"status": "completed", "passed": False, "reward": 0.0}, OutcomeStatus.COMPLETED),
    ],
)
def test_a_program_that_exits_non_zero_with_a_failure_keeps_it(
    report, status, tmp_path, base_env, make_trial, make_params
):
    """A test runner exits 1 when a test fails: a failure reported with a non-zero exit is graded."""
    prog = _report_then_exit(tmp_path, report, 1)
    run, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(make_trial(command=[PY, prog])))
    out = collected.outcome
    assert run.exit_code == 1
    assert out.status is status
    assert out.passed is False and out.reward == 0.0
    assert not any(k.startswith("reported.") for k in out.metrics)
    assert cls.kind is ClassKind.OK


def test_a_program_void_reason_wins_over_a_crash_after_reporting(tmp_path, base_env, make_trial, make_params):
    prog = _report_then_exit(tmp_path, {"passed": True, "reward": 1.0, "void": "bad-task"}, "raise")
    _, collected, cls = _full_run(_adapter(tmp_path, base_env), make_params(make_trial(command=[PY, prog])))
    assert collected.outcome.reward is None and collected.outcome.passed is None
    assert (cls.kind, cls.reason) == (ClassKind.VOID, "bad-task")
