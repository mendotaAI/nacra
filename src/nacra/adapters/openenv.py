"""Built-in ``nacra-adapter/1`` program for ``harness.kind: openenv``.

Registered on a worker (``config.yaml``)::

    worker:
      adapters:
        openenv: [<nacra python>, -B, <lab>/adapter/openenv_adapter.py,
                  --python, <lab>/venv/bin/python, --driver, <lab>/driver/episode.py,
                  --ports, 7881-7884, --lock-dir, <lab>/run/ports]

Host facts (where the OpenEnv interpreter lives, which loopback ports this worker may bind) are
the worker owner's and sit in this argv; the task says what to run; the arm says which model and
the policy-neutral knobs (``harness.options``).

One trial = one OpenEnv episode:

- ``prepare`` reads the task's ``environment/openenv.toml`` (env server app, server env vars, reset
  kwargs, tool mode, turn cap, pinned distributions) and ``tests/grading.toml`` (reward source,
  reward mode, pass threshold, optional verifier), checks the OpenEnv interpreter has the pinned
  distributions, picks the model endpoint (a leased ``openai-compatible`` account's ``base_url``,
  else ``harness.options.llm_base_url``) and leases a loopback port from the pool (``flock``).
- ``run`` starts the environment server (``python -m uvicorn <app> --host 127.0.0.1 --port P``)
  as a child process, waits for ``/health``, runs the episode driver (OpenEnv venv) and enforces
  ``timeout_s`` itself; it then stops the server. Server start-up happens in ``run`` and not in
  ``prepare`` on purpose: a ``prepare`` failure is *released* without a bundle, so its logs would
  be lost, while a failed ``run`` is committed with ``output/env-server.log`` in the bundle.
- ``collect`` grades the facts the driver wrote (``episode.json``) and keeps the trajectory.
- ``classify`` maps env/model/data failures to ``infra`` / ``void`` (table in ``_grade``).
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.request
from pathlib import Path
from typing import Any

from nacra.adapters.base import AdapterError, ProgressFn, progress
from nacra.adapters.rpc import serve_stdio
from nacra.core.adapter_rpc import (
    AdapterDescription,
    ClassifyParams,
    CollectParams,
    CollectResult,
    PrepareParams,
    PrepareResult,
    RunParams,
    RunResult,
)
from nacra.core.models import Classification, ClassKind, Outcome, OutcomeStatus, TrialPhase

ADAPTER_VERSION = "0.1.0-lab"
CHILD_ENV = ("PATH", "HOME", "LANG", "LANGUAGE", "TZ", "USER", "LOGNAME")
OPTION_KEYS = {
    "llm_base_url",
    "max_turns",
    "reward_mode",
    "pass_threshold",
    "model_max_retries",
    "model_timeout_s",
    "env_message_timeout_s",
    "health_timeout_s",
}
# OpenEnv error frame codes that say the server, not the agent, failed (retry elsewhere/later)
INFRA_CODES = {"CAPACITY_REACHED", "FACTORY_ERROR", "SESSION_ERROR"}
CONFIG_MARKERS = ("ModuleNotFoundError", "ImportError", "Error loading ASGI app", "AttributeError")


def _ports(spec: str) -> list[int]:
    lo, _, hi = spec.partition("-")
    return list(range(int(lo), int(hi or lo) + 1))


def _tail(path: Path, n: int = 4000) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-n:].decode("utf-8", "replace")


def _kill_group(proc: subprocess.Popen | None, grace: float = 5.0) -> int | None:
    """SIGTERM the child's process group, SIGKILL after ``grace``; returns its exit code."""
    if proc is None:
        return None
    if proc.poll() is None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
    return proc.returncode


class OpenEnvAdapter:
    def __init__(self, on_progress: ProgressFn, args: argparse.Namespace) -> None:
        self.on_progress = on_progress
        self.args = args
        self.params: PrepareParams | None = None
        self.cancelled = threading.Event()
        self.lock = threading.Lock()
        self.server: subprocess.Popen | None = None
        self.driver: subprocess.Popen | None = None
        self.port: int | None = None
        self._port_fd: int | None = None
        self.env_cfg: dict[str, Any] = {}
        self.grading: dict[str, Any] = {}
        self.versions: dict[str, str] = {}
        self.llm_base_url = ""
        self.api_key_env: str | None = None
        self.run_facts: dict[str, Any] = {}
        self.classification = Classification(kind=ClassKind.OK)

    # ------------------------------------------------------------------------------ describe
    def describe(self) -> AdapterDescription:
        return AdapterDescription(
            name="openenv",
            version=ADAPTER_VERSION,
            harness_versions=[f"openenv=={self.args.openenv_version}"],
            capabilities=["cancel", "trajectory", "oracle", "nop"],
        )

    # ------------------------------------------------------------------------------- prepare
    def prepare(self, params: PrepareParams) -> PrepareResult:
        self.params = params
        task = Path(params.task_dir)
        opts = dict(params.spec.harness.options)
        unknown = sorted(set(opts) - OPTION_KEYS)
        if unknown:
            raise AdapterError.unsupported(
                f"unknown harness.options for openenv: {unknown}", reason="openenv-options"
            )
        try:
            self.env_cfg = tomllib.loads((task / "environment" / "openenv.toml").read_text())
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise AdapterError.unsupported(
                f"task has no valid environment/openenv.toml: {exc}", reason="openenv-task"
            )
        grading_file = task / "tests" / "grading.toml"
        self.grading = tomllib.loads(grading_file.read_text()) if grading_file.exists() else {}
        for key in ("reward_mode", "pass_threshold"):  # arm-level overrides of the task's grading
            if key in opts:
                self.grading[key] = opts[key]
        if "max_turns" in opts:
            self.env_cfg.setdefault("episode", {})["max_turns"] = int(opts["max_turns"])
        if not self.env_cfg.get("server", {}).get("app"):
            raise AdapterError.unsupported(
                "environment/openenv.toml needs [server] app", reason="openenv-task"
            )

        # the OpenEnv interpreter must hold exactly the pinned distributions (host facts vs task pins)
        pins = list(self.env_cfg.get("requires", {}).get("pins", []))
        if params.spec.harness.version:
            pins.append(f"openenv=={params.spec.harness.version}")
        probe = subprocess.run(
            [
                self.args.python,
                "-I",
                "-c",
                "import json, importlib.metadata as m;"
                "print(json.dumps({d.metadata['Name'].lower().replace('_','-'): d.version for d in m.distributions()}))",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=self._child_env(params),
        )
        if probe.returncode != 0:
            raise AdapterError.prepare_failed(f"OpenEnv interpreter probe failed: {probe.stderr[-500:]}")
        self.versions = json.loads(probe.stdout)
        missing = []
        for pin in pins:
            name, _, want = pin.partition("==")
            have = self.versions.get(name.lower().replace("_", "-"))
            if have is None or (want and have != want):
                missing.append(f"{pin} (have {have})")
        if missing:
            raise AdapterError.unsupported(
                f"the OpenEnv interpreter on this worker lacks {missing}", reason="openenv-env-missing"
            )

        # model endpoint: a leased openai-compatible account, else a non-secret option
        for cred in params.credentials:
            if cred.base_url:
                self.llm_base_url = cred.base_url
                self.api_key_env = cred.env[0] if cred.env else None
                break
        else:
            self.llm_base_url = str(opts.get("llm_base_url") or "")
        if not self.llm_base_url and params.spec.kind.value == "agent":
            raise AdapterError.unsupported(
                "no model endpoint: lease an openai-compatible account with base_url or set "
                "harness.options.llm_base_url",
                reason="no-model-endpoint",
            )
        if params.spec.kind.value == "oracle" and not (task / "solution" / "policy.py").exists():
            raise AdapterError.unsupported(
                "oracle trials need solution/policy.py", reason="openenv-no-solution"
            )
        self.port = self._lease_port()
        lock_hash = "sha256:" + hashlib.sha256(json.dumps(sorted(self.versions.items())).encode()).hexdigest()
        return PrepareResult(
            ready=True,
            lock_hash=lock_hash,
            notes=[
                f"port {self.port}",
                f"openenv=={self.versions.get('openenv')}",
                f"app {self.env_cfg['server']['app']}",
            ],
        )

    def _lease_port(self) -> int:
        lock_dir = Path(self.args.lock_dir)
        lock_dir.mkdir(parents=True, exist_ok=True)
        for port in _ports(self.args.ports):
            fd = os.open(lock_dir / f"{port}.lock", os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                continue
            with socket.socket() as s:  # someone outside the pool may hold it
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind(("127.0.0.1", port))
                except OSError:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    os.close(fd)
                    continue
            self._port_fd = fd
            return port
        raise AdapterError.prepare_failed(
            f"no free loopback port in {self.args.ports} (all leased by other trials)",
            reason="openenv-no-port",
        )

    def _child_env(self, params: PrepareParams) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k in CHILD_ENV or k.startswith("LC_")}
        tmp = Path(params.work_dir) / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        env["TMPDIR"] = str(tmp)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    # ----------------------------------------------------------------------------------- run
    def run(self, params: RunParams) -> RunResult:
        assert self.params is not None and self.port is not None
        p = self.params
        t0 = time.monotonic()
        deadline = t0 + params.timeout_s
        out = Path(p.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        task = Path(p.task_dir)
        server_cfg = self.env_cfg["server"]
        episode_cfg = self.env_cfg.get("episode", {})
        facts = self.run_facts = {"port": self.port, "app": server_cfg["app"]}

        # 1. the environment server, a local process on the leased loopback port
        app_dir = task / "environment" / server_cfg.get("app_dir", ".")
        senv = self._child_env(p)
        senv.update({str(k): str(v) for k, v in server_cfg.get("env", {}).items()})
        senv.setdefault("MAX_CONCURRENT_ENVS", "1")
        argv = [
            self.args.python,
            "-I",
            "-m",
            "uvicorn",
            server_cfg["app"],
            "--app-dir",
            str(app_dir),
            "--host",
            "127.0.0.1",
            "--port",
            str(self.port),
            "--log-level",
            "info",
        ]
        log = open(out / "env-server.log", "wb")
        progress(
            self.on_progress, TrialPhase.RUNNING, f"starting env server {server_cfg['app']} on :{self.port}"
        )
        with self.lock:
            if self.cancelled.is_set():
                return RunResult(duration_s=0.0, cancelled=True)
            self.server = subprocess.Popen(
                argv,
                cwd=p.work_dir,
                env=senv,
                stdout=log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        health_timeout = float(
            p.spec.harness.options.get("health_timeout_s", server_cfg.get("health_timeout_s", 60))
        )
        url = f"http://127.0.0.1:{self.port}"
        up = False
        while time.monotonic() < min(deadline, t0 + health_timeout):
            if self.cancelled.is_set():
                self._stop_all()
                return RunResult(duration_s=time.monotonic() - t0, cancelled=True)
            if self.server.poll() is not None:
                break
            try:
                with urllib.request.urlopen(url + "/health", timeout=2) as r:
                    up = r.status == 200
            except OSError:
                up = False
            if up:
                break
            time.sleep(0.25)
        facts["server_start_s"] = round(time.monotonic() - t0, 3)
        if not up and self.cancelled.is_set():  # cancel() killed the server: not a start failure
            self._stop_all()
            return RunResult(duration_s=time.monotonic() - t0, cancelled=True)
        if not up:
            code = self.server.poll()
            self._stop_all()
            tail = _tail(out / "env-server.log")
            facts["start_failed"] = True
            facts["server_exit_code"] = code
            facts["start_error"] = (
                f"env server exited with {code} before /health answered"
                if code is not None
                else f"env server did not answer /health within {health_timeout:g}s"
            )
            facts["config_error"] = code is not None and any(m in tail for m in CONFIG_MARKERS)
            timed_out = facts["timed_out"] = time.monotonic() >= deadline
            facts["duration_s"] = round(time.monotonic() - t0, 3)
            (out / "adapter-run.json").write_text(json.dumps(facts, indent=1))
            return RunResult(duration_s=time.monotonic() - t0, timed_out=timed_out, exit_code=code)

        # 2. the episode driver (OpenEnv venv): model <-> env loop, writes episode.json + trajectory
        instruction = (task / "instruction.md").read_text() if (task / "instruction.md").exists() else ""
        dcfg = {
            "out_dir": str(out),
            "base_url": url,
            "llm_base_url": self.llm_base_url,
            "model": p.spec.model or "",
            "api_key_env": self.api_key_env,  # a name; the value is only in the driver's environment
            "instruction": instruction,
            "reset": {**episode_cfg.get("reset", {}), "episode_id": f"{p.trial_id}-a{p.attempt}"},
            "max_turns": int(episode_cfg.get("max_turns", 12)),
            "tools": episode_cfg.get("tools", "action"),
            "stop_on_final_answer": bool(episode_cfg.get("stop_on_final_answer", False)),
        }
        kind = p.spec.kind.value  # agent: the arm's model; oracle: solution/policy.py; nop: never acts
        if kind == "oracle":
            dcfg.update(policy="script", script_path=str(task / "solution" / "policy.py"))
        elif kind == "nop":
            dcfg["policy"] = "nop"
        for key in ("model_max_retries", "model_timeout_s", "env_message_timeout_s"):
            if key in p.spec.harness.options:
                dcfg[key] = p.spec.harness.options[key]
        cfg_path = out / "driver-config.json"
        cfg_path.write_text(json.dumps(dcfg, indent=1))
        denv = self._child_env(p)
        if self.api_key_env and self.api_key_env in os.environ:
            denv[self.api_key_env] = os.environ[self.api_key_env]
        dlog = open(out / "driver.log", "wb")
        with self.lock:
            if self.cancelled.is_set():
                self._stop_all()
                return RunResult(duration_s=time.monotonic() - t0, cancelled=True)
            self.driver = subprocess.Popen(
                [self.args.python, "-I", self.args.driver, str(cfg_path)],
                cwd=p.work_dir,
                env=denv,
                stdout=subprocess.PIPE,
                stderr=dlog,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        reader = threading.Thread(target=self._forward_progress, args=(self.driver,), daemon=True)
        reader.start()
        timed_out = cancelled = False
        while True:
            try:
                self.driver.wait(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                pass
            if self.cancelled.is_set():
                cancelled = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
        # cancel() kills the driver itself, so the wait above can return before the flag is read
        cancelled = cancelled or (not timed_out and self.cancelled.is_set())
        if timed_out or cancelled:
            _kill_group(self.driver, grace=2.0)
        facts["timed_out"], facts["cancelled"] = timed_out, cancelled
        rc = self.driver.returncode
        facts["server_exit_code_after_episode"] = self.server.poll()  # not None: it died mid-episode
        facts["server_alive_after_episode"] = facts["server_exit_code_after_episode"] is None
        self._stop_all()
        reader.join(timeout=2)
        facts["duration_s"] = round(time.monotonic() - t0, 3)
        (out / "adapter-run.json").write_text(json.dumps(facts, indent=1))
        return RunResult(
            exit_code=rc, duration_s=time.monotonic() - t0, timed_out=timed_out, cancelled=cancelled
        )

    def _forward_progress(self, proc: subprocess.Popen) -> None:
        last = 0.0
        assert proc.stdout is not None
        for raw in proc.stdout:
            try:
                msg = json.loads(raw).get("progress")
            except (ValueError, AttributeError):
                continue
            now = time.monotonic()
            if msg and (now - last >= 1.0 or msg.startswith("episode")):
                last = now
                progress(self.on_progress, TrialPhase.RUNNING, msg)

    def _stop_all(self) -> None:
        _kill_group(self.driver, grace=2.0)
        _kill_group(self.server, grace=5.0)

    # ------------------------------------------------------------------------------- collect
    def collect(self, params: CollectParams) -> CollectResult:
        out = Path(params.output_dir)
        outcome, self.classification = self._grade(out)
        traj = (
            "trajectory.json"
            if (out / "trajectory.json").exists()
            else ("trajectory.jsonl" if (out / "trajectory.jsonl").exists() else None)
        )
        files = sorted(str(f.relative_to(out)) for f in out.rglob("*") if f.is_file())
        return CollectResult(outcome=outcome, trajectory=traj, files=files)

    def _grade(self, out: Path) -> tuple[Outcome, Classification]:
        """The outcome and classification table:

        env server never answered /health      -> error,     infra/env-server-start (retryable),
                                                   infra/env-server-config if it died of an import error
        run stopped at timeout_s / cancelled    -> timeout / cancelled (the worker keeps it PENDING)
        env socket lost + server process dead   -> error,     infra/env-server-crashed (retryable)
        env socket lost, server still alive     -> error,     infra/env-session-lost (retryable)
        OpenEnv CAPACITY/FACTORY/SESSION_ERROR  -> error,     infra/env-<code> (retryable)
        OpenEnv EXECUTION_ERROR                 -> error,     void/env-execution-error
        malformed step data (reward NaN, ...)   -> completed, void/malformed-env-data
        model HTTP 5xx / unreachable            -> error,     infra/model-endpoint-5xx|unreachable (retryable)
        model HTTP 429                          -> error,     infra/quota (retryable)
        model HTTP 4xx                          -> error,     infra/model-endpoint-4xx
        no reward on any executed step          -> completed, void/no-reward
        otherwise                               -> completed, reward, passed (threshold), ok
        """
        assert self.params is not None
        facts = self.run_facts
        g = self.grading
        metrics: dict[str, Any] = {
            "openenv.version": self.versions.get("openenv"),
            "openenv.app": facts.get("app"),
            "openenv.port": facts.get("port"),
            "openenv.server_start_s": facts.get("server_start_s"),
            "openenv.reward_source": g.get("reward_source", "env"),
            "openenv.reward_mode": g.get("reward_mode", "final"),
            "openenv.pass_threshold": g.get("pass_threshold"),
        }
        # Startup cancellation returns before the episode's final facts are recorded.
        cancelled = facts.get("cancelled", self.cancelled.is_set())
        if facts.get("timed_out") or cancelled:
            # stopped by us: whatever the driver streamed so far stays in trajectory.jsonl, but no
            # grade (the worker commits status timeout with a PENDING verdict)
            status = OutcomeStatus.TIMEOUT if facts.get("timed_out") else OutcomeStatus.CANCELLED
            metrics["openenv.steps_recorded"] = sum(
                1
                for line in _tail(out / "trajectory.jsonl", 1 << 20).splitlines()
                if '"type": "step"' in line
            )
            where = "while the env server started" if facts.get("start_failed") else "mid-episode"
            return (
                Outcome(
                    status=status,
                    duration_s=facts.get("duration_s"),
                    metrics=metrics,
                    error=f"stopped at timeout_s={self.params.spec.timeout_s} {where}",
                ),
                Classification(kind=ClassKind.OK)
                if status is OutcomeStatus.TIMEOUT
                else Classification(kind=ClassKind.INFRA, reason="cancelled", retryable=False),
            )
        if facts.get("start_failed"):
            metrics["openenv.server_exit_code"] = facts.get("server_exit_code")
            reason = "env-server-config" if facts.get("config_error") else "env-server-start"
            return (
                Outcome(
                    status=OutcomeStatus.ERROR,
                    error=facts["start_error"] + ": " + _tail(out / "env-server.log", 1500),
                    metrics=metrics,
                ),
                Classification(kind=ClassKind.INFRA, reason=reason, retryable=reason == "env-server-start"),
            )
        ep: dict[str, Any] = {}
        with contextlib.suppress(OSError, ValueError):
            ep = json.loads((out / "episode.json").read_text())
        steps = 0
        with contextlib.suppress(OSError):
            steps = sum(
                1 for line in (out / "trajectory.jsonl").read_text().splitlines() if '"type": "step"' in line
            )
        metrics["openenv.steps_recorded"] = steps
        metrics["openenv.server_alive_after_episode"] = facts.get("server_alive_after_episode")
        for k in (
            "ended_by",
            "done",
            "truncated",
            "turns",
            "valid_steps",
            "invalid_actions",
            "final_reward",
            "return",
            "saw_reward",
            "tools_mode",
        ):
            if k in ep:
                metrics[f"openenv.{k}"] = ep[k]
        state = ep.get("state") or {}
        if isinstance(state, dict):
            metrics["openenv.step_count"] = state.get("step_count")
            metrics["openenv.episode_id"] = state.get("episode_id")
        dur = facts.get("duration_s")
        if not ep:
            err = "the episode driver wrote no episode.json (it crashed); see output/driver.log"
            return (
                Outcome(status=OutcomeStatus.ERROR, error=err, duration_s=dur, metrics=metrics),
                Classification(kind=ClassKind.INFRA, reason="driver-no-result", retryable=True),
            )
        st = ep.get("status")
        err = ep.get("error")
        if st == "env_error":
            code = ep.get("error_code")
            metrics["openenv.error_code"] = code
            metrics["openenv.error_phase"] = ep.get("phase")
            if code == "EXECUTION_ERROR":
                cls = Classification(kind=ClassKind.VOID, reason="env-execution-error")
            elif code in INFRA_CODES:
                cls = Classification(
                    kind=ClassKind.INFRA, reason=f"env-{code.lower().replace('_', '-')}", retryable=True
                )
            elif not facts.get("server_alive_after_episode", True):
                metrics["openenv.server_exit_code"] = facts.get("server_exit_code_after_episode")
                cls = Classification(kind=ClassKind.INFRA, reason="env-server-crashed", retryable=True)
            else:
                cls = Classification(kind=ClassKind.INFRA, reason="env-session-lost", retryable=True)
            return Outcome(status=OutcomeStatus.ERROR, error=err, duration_s=dur, metrics=metrics), cls
        if st == "model_error":
            http = ep.get("http_status")
            metrics["openenv.model_http_status"] = http
            if http == 429:
                cls = Classification(kind=ClassKind.INFRA, reason="quota", retryable=True)
            elif http is None:
                cls = Classification(
                    kind=ClassKind.INFRA, reason="model-endpoint-unreachable", retryable=True
                )
            elif http >= 500:
                cls = Classification(kind=ClassKind.INFRA, reason="model-endpoint-5xx", retryable=True)
            else:
                cls = Classification(kind=ClassKind.INFRA, reason=f"model-endpoint-{http}", retryable=False)
            return Outcome(status=OutcomeStatus.ERROR, error=err, duration_s=dur, metrics=metrics), cls
        if st == "malformed":
            return (
                Outcome(status=OutcomeStatus.COMPLETED, error=err, duration_s=dur, metrics=metrics),
                Classification(kind=ClassKind.VOID, reason="malformed-env-data"),
            )
        if st != "ok":
            return (
                Outcome(status=OutcomeStatus.ERROR, error=err, duration_s=dur, metrics=metrics),
                Classification(kind=ClassKind.INFRA, reason="driver-error", retryable=False),
            )

        # a clean episode: grade it
        reward: float | None
        if g.get("reward_source", "env") == "verifier":
            reward, detail = self._verify(out)
            metrics["openenv.verifier"] = detail[:200]
            if reward is None:
                return (
                    Outcome(
                        status=OutcomeStatus.COMPLETED,
                        error=f"verifier gave no reward: {detail}",
                        duration_s=dur,
                        metrics=metrics,
                    ),
                    Classification(kind=ClassKind.VOID, reason="verifier-no-reward"),
                )
        else:
            if not ep.get("saw_reward"):
                if ep.get("valid_steps", 0) == 0:
                    return (
                        Outcome(
                            status=OutcomeStatus.COMPLETED,
                            passed=False,
                            duration_s=dur,
                            metrics=metrics,
                            error="the model made no action the environment accepted",
                        ),
                        Classification(kind=ClassKind.OK),
                    )
                return (
                    Outcome(
                        status=OutcomeStatus.COMPLETED,
                        duration_s=dur,
                        metrics=metrics,
                        error="the environment returned no reward for any executed step",
                    ),
                    Classification(kind=ClassKind.VOID, reason="no-reward"),
                )
            reward = (
                float(ep["return"]) if g.get("reward_mode", "final") == "return" else ep.get("final_reward")
            )
            if reward is None:  # the last executed step had none: the newest step that had one
                reward = (ep.get("rewards") or [None])[-1]
        threshold = g.get("pass_threshold")
        if threshold is not None:
            need_done = bool(g.get("require_done", g.get("reward_source", "env") == "env"))
            passed: bool | None = (
                reward is not None
                and float(reward) >= float(threshold)
                and (bool(ep.get("done")) or not need_done)
            )
        else:
            passed = True if reward == 1.0 else False if reward == 0.0 else None
        return (
            Outcome(
                status=OutcomeStatus.COMPLETED,
                reward=reward,
                passed=passed,
                exit_code=0,
                duration_s=dur,
                metrics=metrics,
            ),
            Classification(kind=ClassKind.OK),
        )

    def _verify(self, out: Path) -> tuple[float | None, str]:
        assert self.params is not None
        task = Path(self.params.task_dir)
        verifier = task / self.grading.get("verifier", "tests/verify.py")
        try:
            r = subprocess.run(
                [self.args.python, "-I", str(verifier), str(out / "trajectory.json"), str(task / "tests")],
                capture_output=True,
                text=True,
                timeout=120,
                env=self._child_env(self.params),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, f"verifier did not run: {exc}"
        (out / "verifier.json").write_text(r.stdout or "{}")
        (out / "verifier.log").write_text(r.stderr or "")
        try:
            data = json.loads(r.stdout)
            reward = data.get("reward")
            return (float(reward) if reward is not None else None), str(data.get("detail", ""))
        except (ValueError, TypeError, AttributeError):
            return None, f"verifier exit {r.returncode}, unreadable output"

    # ------------------------------------------------------------------------------ classify
    def classify(self, params: ClassifyParams) -> Classification:
        return self.classification

    # ------------------------------------------------------------------------- cancel, close
    def cancel(self) -> None:
        self.cancelled.set()
        with self.lock:
            self._stop_all()

    def close(self) -> None:
        self._stop_all()
        if self._port_fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._port_fd, fcntl.LOCK_UN)
                os.close(self._port_fd)
            self._port_fd = None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--python",
        default=os.environ.get("NACRA_OPENENV_PYTHON", sys.executable),
        help="interpreter of the OpenEnv venv",
    )
    ap.add_argument(
        "--driver", default=str(Path(__file__).with_name("openenv_driver.py")), help="episode driver script"
    )
    ap.add_argument(
        "--ports",
        default=os.environ.get("NACRA_OPENENV_PORTS", "7881-7884"),
        help="loopback port pool, e.g. 7881-7884",
    )
    ap.add_argument(
        "--lock-dir",
        default=os.environ.get(
            "NACRA_OPENENV_LOCK_DIR", str(Path(tempfile.gettempdir()) / "nacra-openenv-ports")
        ),
        help="directory of the port pool's lock files",
    )
    ap.add_argument("--openenv-version", default="0.15.0", help="advertised in describe")
    args = ap.parse_args()
    Path(args.lock_dir).mkdir(parents=True, exist_ok=True)
    return serve_stdio(lambda on_progress: OpenEnvAdapter(on_progress, args))


if __name__ == "__main__":
    sys.exit(main())
