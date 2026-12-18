"""A stand-in for the Harbor CLI, used only by the adapter tests (the real Harbor is never run).

Understands ``--version`` and ``run`` with the flags the harbor adapter passes. Behaviour is chosen
with the agent kwarg ``mode`` (``--agent-kwarg mode=<mode>``); the agent name ``oracle`` passes.
It writes a Harbor-style job directory: ``<jobs-dir>/<job-name>/result.json`` (job level) and
``<jobs-dir>/<job-name>/<task>__<id>/result.json`` (trial level) plus ``agent/`` logs. It records
what it saw in ``<job>/seen.json``: argv and which credential variables were *set* (never values).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path

VERSION = os.environ.get("FAKE_HARBOR_VERSION", "0.27.0")
WATCHED = (
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "OPENROUTER_API_KEY",
    "OPENAI_BASE_URL",
    "NACRA_TOKEN",
    "NACRA_CREDENTIAL_HOME",
    "CLAUDE_CONFIG_DIR",
    "NACRA_TRIAL_ID",
)


def main(argv: list[str]) -> int:
    if argv[:1] == ["--version"]:
        print(f"harbor {VERSION}")
        return 0
    if not argv or argv[0] != "run":
        print(f"fake harbor: unknown command {argv[:1]}", file=sys.stderr)
        return 2
    p = argparse.ArgumentParser(prog="harbor run")
    p.add_argument("--path", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--model")
    p.add_argument("--jobs-dir", required=True)
    p.add_argument("--job-name", required=True)
    p.add_argument("--n-concurrent")
    p.add_argument("--n-attempts")
    p.add_argument("--agent-kwarg", action="append", default=[])
    p.add_argument("--env")
    p.add_argument("--delete", action=argparse.BooleanOptionalAction, default=True)  # Harbor 0.27
    args = p.parse_args(argv[1:])
    kwargs = dict(kv.split("=", 1) for kv in args.agent_kwarg)
    mode = kwargs.get("mode", "pass")
    task = Path(args.path)
    job = Path(args.jobs_dir) / args.job_name
    trial_dir = job / f"{task.name}__abc123"
    (trial_dir / "agent").mkdir(parents=True)
    (trial_dir / "verifier").mkdir()
    toml = task / "task.toml"
    seen = {
        "argv": argv,
        "version": VERSION,
        "env_set": sorted(k for k in WATCHED if os.environ.get(k)),
        "task_toml": toml.read_text() if toml.exists() else None,
        "pid": os.getpid(),
    }
    (job / "seen.json").write_text(json.dumps(seen))
    print(f"fake harbor {VERSION} running {args.agent} in mode {mode}", file=sys.stderr)

    if mode == "crash":
        print("Traceback (most recent call last):\nRuntimeError: boom", file=sys.stderr)
        return 1
    if mode == "sleep":
        time.sleep(60)
        return 0
    if mode == "containers":  # start a container and a compose project, as Harbor's CLI use would
        import subprocess

        runtime = kwargs.get("runtime", "docker")
        subprocess.run([runtime, "run", "-d", "task-image"], check=True, capture_output=True)
        compose = job / "compose.json"
        compose.write_text(json.dumps({"services": {"main": {"image": "task-image"}}}))
        project = ["compose", "-p", trial_dir.name.lower(), "-f", str(compose)]
        subprocess.run([runtime, *project, "up", "-d"], check=True, capture_output=True)
        subprocess.run([runtime, *project, "exec", "-T", "main", "true"], check=True, capture_output=True)

    now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    result: dict = {
        "id": "00000000-0000-0000-0000-000000000001",
        "task_name": task.name,
        "trial_name": trial_dir.name,
        "trial_uri": trial_dir.as_uri(),
        "agent_info": {"name": args.agent, "version": kwargs.get("version", "1.0")},
        "agent_result": {"n_input_tokens": 120, "n_output_tokens": 30, "cost_usd": 0.01},
        "verifier_result": {"rewards": {"reward": 1.0}},
        "exception_info": None,
        "started_at": now,
        "finished_at": now,
    }
    agent_log = trial_dir / "agent" / f"{args.agent}.txt"
    agent_log.write_text("step 1: looked around\nstep 2: done\n")
    if args.agent == "oracle" or mode in ("pass", "pass_then_hang", "containers"):
        pass
    elif mode == "fail":
        result["verifier_result"] = {"rewards": {"reward": 0.0}}
    elif mode == "partial":
        result["verifier_result"] = {"rewards": {"reward": 0.5, "style": 0.25}}
    elif mode == "legacy":
        result["verifier_result"] = {"reward": 1.0}
    elif mode == "quota":
        reset = int(time.time()) + 3600
        agent_log.write_text(
            json.dumps(
                {"type": "result", "is_error": True, "result": f"Claude AI usage limit reached|{reset}"}
            )
            + "\n"
        )
        result["verifier_result"] = {"rewards": {"reward": 0.0}}
    elif mode == "verifier_error":
        result["verifier_result"] = None
        result["exception_info"] = {
            "exception_type": "RewardFileNotFoundError",
            "exception_message": "reward.txt not found",
        }
    elif mode == "env_error":
        result["verifier_result"] = None
        result["exception_info"] = {
            "exception_type": "EnvironmentStartTimeoutError",
            "exception_message": "environment did not start",
        }
    elif mode == "rate_limit":
        # The provider SDK's error surfaced as Harbor's structured exception type.
        result["verifier_result"] = {"rewards": {"reward": 0.0}}
        result["exception_info"] = {
            "exception_type": "RateLimitError",
            "exception_message": "Error code: 429 - rate_limit_error; retry-after: 120",
        }
        (trial_dir / "exception.txt").write_text("RateLimitError: rate_limit_error; retry-after: 120\n")
    elif mode == "task_says_429":
        # The task's own tests talk about 429: a genuine failure, whatever the logs say.
        agent_log.write_text("pytest: test_server_returns_429 FAILED: expected status_code=429, got 200\n")
        result["verifier_result"] = {"rewards": {"reward": 0.0}}
    elif mode == "agent_timeout":
        result["verifier_result"] = {"rewards": {"reward": 0.0}}
        result["exception_info"] = {
            "exception_type": "AgentTimeoutError",
            "exception_message": "agent timed out",
        }
    elif mode == "no_reward":
        result["verifier_result"] = None
    elif mode == "rate_limit_pass":
        # Rate limited, yet the verifier still passed what the agent left behind.
        result["exception_info"] = {
            "exception_type": "RateLimitError",
            "exception_message": "Error code: 429 - rate_limit_error; retry-after: 120",
        }
    elif mode == "multi_reward":
        result["verifier_result"] = {"rewards": {"accuracy": 1.0, "style": 0.0}}
    elif mode == "nested_reward":
        result["verifier_result"] = {"rewards": {"metrics": {"score": "1.0"}, "style": 0.0}}
    elif mode == "null_reward":
        result["verifier_result"] = {"rewards": {"reward": None, "partial_credit": 1.0}}
    elif mode == "string_reward":
        result["verifier_result"] = {"rewards": {"reward": "1.0"}}
    elif mode == "bool_reward":
        result["verifier_result"] = {"rewards": {"reward": True}}
    elif mode == "context_length":
        result["verifier_result"] = None
        result["exception_info"] = {
            "exception_type": "ContextLengthExceededError",
            "exception_message": "prompt too long",
        }
    elif mode == "agent_parse_error":
        result["verifier_result"] = None
        result["exception_info"] = {
            "exception_type": "ParseError",
            "exception_message": "agent produced unparseable output",
        }
    elif mode == "retried":
        # Harbor retried the trial: the retry, which finished later, failed. Its directory name
        # sorts first, so only the timestamps tell which one is final.
        first = dict(result, trial_name=f"{task.name}__zzz-first", started_at=_ts(-60), finished_at=_ts(-30))
        (job / first["trial_name"] / "agent").mkdir(parents=True)
        (job / first["trial_name"] / "result.json").write_text(json.dumps(first))
        result.update(
            trial_name=trial_dir.name,
            verifier_result={"rewards": {"reward": 0.0}},
            started_at=_ts(-20),
            finished_at=_ts(0),
        )
    elif mode in ("job_level_only", "timestamp_job_dir"):
        pass  # handled below
    else:
        print(f"fake harbor: unknown mode {mode}", file=sys.stderr)
        return 2
    (trial_dir / "agent" / "trajectory.json").write_text(
        json.dumps({"schema_version": "ATIF-v1.2", "steps": []})
    )
    if mode == "job_level_only":
        # only a job-level result.json, embedding the trial results
        shutil.rmtree(trial_dir)
        (job / "result.json").write_text(json.dumps({"stats": {"n_trials": 1}, "trial_results": [result]}))
        return 0
    if mode == "timestamp_job_dir":
        # a version that ignores --job-name and names the job directory by time
        timed = Path(args.jobs_dir) / time.strftime("%Y-%m-%d__%H-%M-%S", time.gmtime())
        shutil.move(str(job), str(timed))
        trial_dir = timed / trial_dir.name
        job = timed
    (trial_dir / "result.json").write_text(json.dumps(result))
    (job / "result.json").write_text(json.dumps({"n_total_trials": 1, "stats": {"n_trials": 1}}))
    if mode == "pass_then_hang":  # a result on disk, then the process never ends
        time.sleep(60)
    return 0


def _ts(offset_s: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + offset_s))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
