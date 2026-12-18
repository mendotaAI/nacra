"""The ``harbor`` adapter: run one trial with a pinned Harbor version and map its result.

The worker starts this module as an adapter program (``python -m nacra.adapters.harbor``) and
talks ``nacra-adapter/1`` to it over stdio. The adapter runs Harbor's CLI from the environment
that pins ``harness.version`` exactly (:mod:`nacra.adapters.harbor_env`) and targets Harbor's
public contract only: the CLI, the job directory and each trial's ``result.json``. It never
imports Harbor.

**Invocation.** By default::

    harbor run --path <task> --agent <agent> --jobs-dir <output>/harbor --job-name <trial>-a<n>
               --n-concurrent 1 --n-attempts 1 [--model <model>] [--agent-kwarg k=v ...] [--env <type>]

``oracle`` and ``nop`` evidence run Harbor's ``oracle`` and ``nop`` agents. ``harness.options``
(non-secret) may set ``agent_kwargs`` (map), ``env`` (environment type), ``extra_args`` (list),
``argv`` (a full argument template with ``{task_dir}``, ``{jobs_dir}``, ``{job_name}``,
``{agent}``, ``{model}`` placeholders, for Harbor versions with other flags), ``launcher``
(``venv`` default, or ``uvx``), ``python`` (interpreter for the environment), ``with`` (extra exact
pins), ``pass_threshold`` (reward at or above which ``passed`` is true; without it only a binary
0/1 reward sets ``passed``), ``reward_key`` (which entry of the verifier's rewards is *the* reward,
a key or a dotted path into nested maps; default ``reward``, or the only entry),
``quota_on_pass`` (``infra`` default, or ``count``; see **Classification**), ``quota_patterns``,
``label_containers`` (``true`` default; see **Containers**), ``defer_teardown`` (``false`` default:
``true`` runs Harbor with ``--no-delete``, and the worker removes the trial's containers and the
images built for them after the trial is committed, in the background, so the slot is free at once;
measured on a short Docker task, Harbor's own teardown took about 5 s of a 27 s trial) and the
options of the staging transforms (:mod:`nacra.adapters.transforms`).

**Containers.** The worker removes a trial's containers by the label ``nacra.trial=<trial id>``,
after every attempt and, after a crash, when a worker starts on that work dir again; Harbor starts
the containers itself and labels none. So :func:`install_runtime_shims` puts a wrapper named like
each runtime the reaper uses (``docker``, ``podman``) first on Harbor's ``PATH``, which adds the
trial's labels where that CLI starts containers (:mod:`nacra.adapters._runtime_shim`; every other
command, and any command line it does not understand, runs unchanged). A Harbor that starts
containers through a runtime's API rather than its CLI is not labelled.
``harness.options.label_containers: false`` turns the wrappers off.

**Results.** The adapter reads Harbor's per-trial ``result.json`` (a ``TrialResult``) from the job
directory ``<output>/harbor/<job name>/<trial>/``, only as a regular file reached from the jobs
directory without following a symlink, and at most ``--result-max-bytes`` of it (the worker's
``limits.adapter_message_max_bytes``): one that is a symlink, FIFO or device, or larger, is
unreadable (``status=error``, ``infra``/``harness-error``). The logs it reads for classification
(``exception.txt``, the agent's logs, Harbor's stderr) are read the same way, their tails only. The
jobs directory belongs to this attempt alone, so a Harbor version that names the job directory
itself (by time) is found too, and when no trial directory has a result, the trial results a
job-level ``result.json`` embeds (``trial_results``) are used. Of several trials (Harbor's own
retries) the one that finished last wins (by ``finished_at``, then ``started_at``, then file time);
all of them are listed in ``outcome.harbor.trials``. Reward values may be numbers, numeric strings
(``"1.0"``) or booleans (``true`` is 1.0). Several rewards without a ``reward`` entry and without
``reward_key`` give no reward (``void``/``no-reward``); their keys are listed in
``metrics["harbor.reward_keys"]``. When the entry that is the reward (``reward_key``, ``reward`` or
the only entry) is null, a map or a non-numeric string, there is no reward either: another entry
never stands in for it (``metrics["harbor.reward_invalid"]`` names it;
``metrics["harbor.reward_key_missing"]`` names a ``reward_key`` with no number). Every completed
trial without a reward says why in ``outcome.error``: several rewards, an entry that is not a
number, a ``reward_key`` that is not there (with the keys that are), empty ``rewards``, ``rewards``
that are not a map, a ``verifier_result`` that is not an object or is missing.

**Stopped runs.** When this adapter stops Harbor (the arm's ``timeout_s`` ran out, or a cancel), the
outcome status is ``timeout`` (``cancelled``) even if Harbor wrote a trial result first; its
``passed`` and ``reward`` stay only as ``metrics["reported.passed"]`` / ``["reported.reward"]``, so
the outcome-derived verdict is PENDING.

**Credentials.** Leased credential values reach Harbor only through the environment the worker gave
this process (API keys such as ``ANTHROPIC_API_KEY`` or ``OPENROUTER_API_KEY`` for terminus-2,
``CLAUDE_CODE_OAUTH_TOKEN`` for claude-code). File credentials live in a read-only tmpfs home,
exported as ``NACRA_CREDENTIAL_HOME`` (plus ``CLAUDE_CONFIG_DIR`` / ``CODEX_HOME`` for those
providers); an account's ``base_url`` sets the provider's usual base-URL variable.

**Classification** (in this order):

=====================================================  ==========================================
Harbor's exception type reports a provider quota or    ``infra``/``quota``, retryable, cooldown
rate limit (``RateLimitError``, ...), whatever the     until the reset time its message states
reward
opt-in (``harness.options.quota_patterns``): a quota   ``infra``/``quota``, as above
message in the exception, stderr or the agent's logs
cancelled                                              ``infra``/``cancelled``
no trial ``result.json``                               ``infra``/``harness-error`` (retryable)
agent setup or environment exceptions                  ``infra``/``agent-setup`` | ``environment``
verifier or reward-file exceptions (``Verifier...``,   ``void``/``verifier-error``
``RewardFile...``, ``...Reward...``, ``Grading...``)
agent timeout, or other exceptions with a reward       ``ok`` (counted)
other exceptions without a reward (for example         ``infra``/``harness-error`` (retryable)
``ContextLengthExceededError`` or an agent's
``ParseError``)
completed without any reward                           ``void``/``no-reward``
otherwise                                              ``ok``
=====================================================  ==========================================

A quota signal on a passing outcome is ``infra``/``quota`` like any other, so quota hits never
bias pass rates upwards; ``harness.options.quota_on_pass: count`` counts such passes instead (and
still retries rate-limited failures). Only an agent timeout gives ``outcome.status=timeout``; an
environment or verifier timeout is an ``error``.
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import math
import os
import re
import shlex
import shutil
import signal
import stat
import sys
import threading
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nacra import __version__
from nacra.adapters._files import (
    BadJson,
    NotRegularFile,
    TooLarge,
    load_json,
    read_regular,
    read_regular_tail,
)
from nacra.adapters.base import AdapterError, ProgressFn, credential_home_env, progress
from nacra.adapters.harbor_env import (
    FixedInstaller,
    HarborInstall,
    HarborInstaller,
    Runner,
    UvToolInstaller,
    UvVenvInstaller,
    check_exact_version,
)
from nacra.adapters.process import (
    ATTEMPT_LABEL,
    DEFAULT_CAPTURE_MAX_BYTES,
    TRIAL_LABEL,
    ManagedProcess,
    OutputCapture,
)
from nacra.adapters.quota import (
    QUOTA_EXCEPTION,
    QUOTA_REASON,
    parse_reset_time,
    quota_classification,
    quota_on_pass,
    text_quota_patterns,
)
from nacra.adapters.rpc import serve_stdio
from nacra.adapters.transforms import TransformError, apply_transforms
from nacra.core.adapter_rpc import (
    AdapterDescription,
    ClassifyParams,
    CollectParams,
    CollectResult,
    PrepareParams,
    PrepareResult,
    RpcErrorCode,
    RunParams,
    RunResult,
)
from nacra.core.clock import Clock, SystemClock
from nacra.core.models import Classification, ClassKind, EvidenceKind, Outcome, OutcomeStatus, TrialPhase

__all__ = [
    "DEFAULT_ARGS",
    "KNOWN_AGENTS",
    "HarborAdapter",
    "classify_exception",
    "find_trial_results",
    "main",
    "parse_trial_result",
]

log = logging.getLogger("nacra.adapters.harbor")

KNOWN_AGENTS = (
    "terminus-2",
    "claude-code",
    "codex",
    "gemini-cli",
    "openhands",
    "mini-swe-agent",
    "oracle",
    "nop",
)
"""Agents commonly run through Harbor (informational; any agent name is passed through)."""

DEFAULT_ARGS = (
    "run",
    "--path",
    "{task_dir}",
    "--agent",
    "{agent}",
    "--jobs-dir",
    "{jobs_dir}",
    "--job-name",
    "{job_name}",
    "--n-concurrent",
    "1",
    "--n-attempts",
    "1",
)

_HOME_ENV = {"claude-code": "CLAUDE_CONFIG_DIR", "codex": "CODEX_HOME"}
_BASE_URL_ENV = {
    "openai-compatible": ("OPENAI_BASE_URL", "OPENAI_API_BASE"),
    "openai-api": ("OPENAI_BASE_URL", "OPENAI_API_BASE"),
    "anthropic-api": ("ANTHROPIC_BASE_URL",),
    "claude-code": ("ANTHROPIC_BASE_URL",),
}
_KWARG_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_SECRETISH = re.compile(r"(token|secret|password|passwd|api[_-]?key|credential)", re.IGNORECASE)
_TEMPLATE = re.compile(r"\{(task_dir|jobs_dir|job_name|agent|model|trial_id|attempt)\}")
_PY_VERSION = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
_TAIL_BYTES = 16 * 1024
_MAX_LOG_FILES = 20
_RUNTIME_SHIM = Path(__file__).with_name("_runtime_shim.py")
SHIMMED_RUNTIMES = ("docker", "podman")
"""The container runtimes the worker's reaper removes labelled containers with (the ones it finds
on ``PATH``): each one Harbor would find gets a labelling wrapper (:func:`install_runtime_shims`)."""
_LABEL_PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
RESULT_MAX_BYTES = 16 * 1024 * 1024
"""Default bound on one Harbor ``result.json`` read (the default ``limits.adapter_message_max_bytes``;
the worker passes its configured value with ``--result-max-bytes``)."""

# Harbor exception class names -> classification. First match wins.
_EXCEPTION_RULES: tuple[tuple[re.Pattern[str], ClassKind, str | None], ...] = (
    (re.compile(r"AgentSetup|AgentInstall|InstallAgent"), ClassKind.INFRA, "agent-setup"),
    (re.compile(r"AgentTimeout"), ClassKind.OK, None),
    (re.compile(r"Verifier|RewardFile|Reward|Grading"), ClassKind.VOID, "verifier-error"),
    (
        re.compile(
            r"Environment|Docker|Container|Image|Build|Sandbox|Daytona|Modal|E2B|Runloop|Network|Connection"
        ),
        ClassKind.INFRA,
        "environment",
    ),
)


def classify_exception(exception_type: str | None) -> tuple[ClassKind, str | None] | None:
    """Map a Harbor exception class name to ``(kind, reason)``; ``None`` if no rule matches."""
    if not exception_type:
        return None
    for pattern, kind, reason in _EXCEPTION_RULES:
        if pattern.search(exception_type):
            return kind, reason
    return None


def _num(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if math.isfinite(value) else None


def _reward_value(value: Any) -> float | None:
    """A reward as Harbor's verifiers write it: a number, a numeric string or a boolean."""
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, str):
        try:
            value = float(value.strip())
        except ValueError:
            return None
    return _num(value)


def _json_type(value: Any) -> str:
    """The JSON name of a parsed value's type (for error text)."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list | tuple):
        return "list"
    return "map" if isinstance(value, Mapping) else type(value).__name__


def _present(rewards: Mapping[str, Any], key: str) -> bool:
    """Whether ``key`` (or the dotted path ``key``) is an entry of ``rewards``, null or not."""
    if key in rewards:
        return True
    node: Any = rewards
    for part in key.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return False
        node = node[part]
    return True


def _lookup(rewards: Mapping[str, Any], key: str) -> Any:
    """``rewards[key]``, else the dotted path ``key`` into nested maps (``None`` if absent)."""
    if key in rewards:
        return rewards[key]
    node: Any = rewards
    for part in key.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return None
        node = node[part]
    return node


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _agent_timeout(exc_type: str) -> bool:
    return "Timeout" in exc_type and classify_exception(exc_type) == (ClassKind.OK, None)


def parse_trial_result(
    data: Mapping[str, Any], *, pass_threshold: float | None = None, reward_key: str | None = None
) -> tuple[Outcome, str | None]:
    """Map one Harbor trial ``result.json`` to an :class:`Outcome` and the exception class name.

    Tolerant of version differences: ``verifier_result.rewards`` (a map; ``reward_key``, else
    ``reward``, else its only entry is the reward; every numeric entry is kept as
    ``metrics["reward.<name>"]``) or a scalar ``verifier_result.reward``; reward values may be
    numbers, numeric strings or booleans; ``exception_info.{exception_type, exception_message}``;
    token and cost counters from ``agent_result``. The rules look at the raw map: when the entry
    they pick is null, a map or a non-numeric string there is no reward (``void``/``no-reward``),
    and no other entry stands in for it.
    """
    metrics: dict[str, float | int | str | bool | None] = {}
    verifier = data.get("verifier_result")
    reward: float | None = None
    no_reward: str | None = None  # why there is no reward, for outcome.error
    if verifier is None:
        no_reward = "the trial result has no verifier_result (the verifier did not run or wrote nothing)"
    elif not isinstance(verifier, Mapping):
        no_reward = (
            f"the verifier_result is a {_json_type(verifier)}, not an object, so the trial has no reward"
        )
    else:
        rewards = verifier.get("rewards")
        if isinstance(rewards, Mapping):
            # The rules apply to the raw map: a null or non-numeric entry never lets another
            # entry stand in for the reward.
            numeric = {str(k): _reward_value(v) for k, v in rewards.items()}
            for k, v in sorted(numeric.items()):
                if v is not None:
                    metrics[f"reward.{k}"] = v
            if reward_key:
                raw = _lookup(rewards, reward_key)
                reward = _reward_value(raw)
                if reward is None:
                    metrics["harbor.reward_key_missing"] = reward_key
                    keys = ", ".join(sorted(numeric))[:500] or "none"
                    no_reward = (
                        f"reward_key {reward_key!r} was not found among the verifier's rewards (keys: {keys})"
                        if raw is None and not _present(rewards, reward_key)
                        else f"the verifier's reward entry {reward_key!r} (reward_key) is not a number "
                        "(null, a map or a non-numeric string), so the trial has no reward"
                    )
            elif "reward" in numeric:
                reward = numeric["reward"]
                if reward is None:
                    metrics["harbor.reward_invalid"] = "reward"
            elif len(numeric) == 1:
                ((only, reward),) = numeric.items()
                if reward is None:
                    metrics["harbor.reward_invalid"] = only[:200]
            elif numeric:
                metrics["harbor.reward_keys"] = ",".join(sorted(numeric))[:500]
            else:
                no_reward = "the verifier reported no rewards (verifier_result.rewards is empty)"
        elif rewards is not None:
            no_reward = (
                f"verifier_result.rewards is a {_json_type(rewards)}, not a map of reward names to values, "
                "so the trial has no reward"
            )
        elif _reward_value(verifier.get("reward")) is not None:
            reward = _reward_value(verifier.get("reward"))
        elif verifier.get("reward") is not None:
            no_reward = "verifier_result.reward is not a number, so the trial has no reward"
        else:
            no_reward = "the verifier_result has neither rewards nor a reward"
    agent_result = data.get("agent_result") or {}
    if isinstance(agent_result, Mapping):
        for key in ("n_input_tokens", "n_cache_tokens", "n_output_tokens", "cost_usd"):
            if _num(agent_result.get(key)) is not None:
                metrics[key] = agent_result[key]
    exc = data.get("exception_info") or {}
    exc_type = exc.get("exception_type") if isinstance(exc, Mapping) else None
    exc_msg = exc.get("exception_message") if isinstance(exc, Mapping) else None
    if exc_type:
        metrics["harbor.exception"] = str(exc_type)[:200]

    if reward is not None:
        status = OutcomeStatus.COMPLETED
    elif exc_type and _agent_timeout(str(exc_type)):
        status = OutcomeStatus.TIMEOUT
    elif exc_type:
        status = OutcomeStatus.ERROR
    else:
        status = OutcomeStatus.COMPLETED

    passed: bool | None = None
    if reward is not None:
        if pass_threshold is not None:
            passed = reward >= pass_threshold
        elif reward in (0.0, 1.0):
            passed = reward == 1.0  # a binary reward is unambiguous; anything else is for policies

    duration = None
    started, finished = _parse_time(data.get("started_at")), _parse_time(data.get("finished_at"))
    if started and finished and finished >= started:
        duration = round((finished - started).total_seconds(), 3)

    error = None
    if exc_type:
        error = f"{exc_type}: {exc_msg}" if exc_msg else str(exc_type)
    elif "harbor.reward_keys" in metrics:
        error = (
            f"the verifier reported several rewards ({metrics['harbor.reward_keys']}) and none is "
            "named 'reward'; set harness.options.reward_key to the one that is the reward"
        )
    elif "harbor.reward_invalid" in metrics:
        error = (
            f"the verifier's reward entry {metrics['harbor.reward_invalid']!r} is not a number "
            "(null, a map or a non-numeric string), so the trial has no reward"
        )
    elif reward is None and no_reward is not None:
        error = no_reward
    agent_info = data.get("agent_info") if isinstance(data.get("agent_info"), Mapping) else {}
    extras = {
        "harbor": {
            "trial_name": data.get("trial_name"),
            "task_name": data.get("task_name"),
            "agent": agent_info.get("name") if agent_info else None,
            "agent_version": agent_info.get("version") if agent_info else None,
        }
    }
    outcome = Outcome(
        status=status,
        reward=reward,
        passed=passed,
        duration_s=duration,
        error=error[:4096] if error else None,
        metrics=metrics,
        **extras,
    )
    return outcome, str(exc_type) if exc_type else None


def _read_problem(data: Any) -> str:
    """Why a result file gave no trial result: not an object, or its read error."""
    if isinstance(data, NotRegularFile):
        return f"not a regular file ({data.what}); it is read only as a regular file, never through a symlink"
    if isinstance(data, TooLarge):
        return f"over the {data.max_bytes}-byte limit (limits.adapter_message_max_bytes)"
    if isinstance(data, BadJson):
        return str(data)
    return type(data).__name__ if isinstance(data, Exception) else "not an object"


def _is_trial_result(data: Any) -> bool:
    return isinstance(data, Mapping) and any(
        k in data for k in ("verifier_result", "exception_info", "agent_result", "trial_name")
    )


def _read_json(jobs_dir: Path, path: Path, max_bytes: int) -> Any:
    """``path`` (under ``jobs_dir``) parsed, read only as a regular file reached without a symlink,
    at most ``max_bytes`` (:func:`nacra.adapters._files.read_regular`): the agent's environment
    writes into the jobs directory too (round 7, C03)."""
    return load_json(read_regular(jobs_dir, path.relative_to(jobs_dir), max_bytes))


def _listed(path: Path) -> bool:
    """A result file to read: a file, or a symlink (read as an error, never followed)."""
    return path.is_symlink() or path.is_file()


def find_trial_results(
    jobs_dir: Path, job_name: str, *, max_bytes: int = RESULT_MAX_BYTES
) -> list[tuple[Path | None, Any]]:
    """Harbor trial results of one job: ``(result file or None, data or the read error)``.

    Trial directories ``<jobs_dir>/<job_name>/*/result.json`` first; when ``<job_name>`` does not
    exist, any job directory in ``jobs_dir`` (it belongs to this attempt alone). Without trial
    results, those a job-level ``result.json`` embeds (``trial_results``), or the job-level file
    itself when it is shaped like a trial result. Each file is read only as a regular file, reached
    from ``jobs_dir`` without following a symlink, and at most ``max_bytes`` of it
    (:class:`~nacra.adapters._files.NotRegularFile` / :class:`~nacra.adapters._files.TooLarge`
    as its read error otherwise)."""
    job_dirs = (
        [jobs_dir / job_name]
        if (jobs_dir / job_name).is_dir()
        else sorted(p for p in jobs_dir.glob("*") if p.is_dir())
    )
    found: list[tuple[Path | None, Any]] = []
    for job in job_dirs:
        for path in sorted(p for p in job.glob("*/result.json") if _listed(p)):
            try:
                found.append((path, _read_json(jobs_dir, path, max_bytes)))
            except (OSError, ValueError) as exc:
                found.append((path, exc))
    if found:
        return found
    for job in job_dirs:
        path = job / "result.json"
        if not _listed(path):
            continue
        try:
            data = _read_json(jobs_dir, path, max_bytes)
        except (OSError, ValueError) as exc:
            found.append((path, exc))
            continue
        embedded = data.get("trial_results") if isinstance(data, Mapping) else None
        if isinstance(embedded, list):
            found += [(None, item) for item in embedded if isinstance(item, Mapping)]
        elif _is_trial_result(data):
            found.append((path, data))
    return found


def _finished_key(item: tuple[Path | None, Any]) -> tuple[float, float, float]:
    path, data = item
    times = [0.0, 0.0]
    if isinstance(data, Mapping):
        for i, key in enumerate(("finished_at", "started_at")):
            parsed = _parse_time(data.get(key))
            if parsed is not None:
                times[i] = parsed.timestamp()
    mtime = 0.0
    if path is not None:
        with contextlib.suppress(OSError):
            mtime = path.lstat().st_mtime
    return times[0], times[1], mtime


def _tail(root: Path, path: Path, limit: int = _TAIL_BYTES) -> str:
    """The last ``limit`` bytes of ``path`` (under ``root``) as text, read only as a regular file
    reached without a symlink; "" when it is missing, unreadable or not a regular file."""
    try:
        return read_regular_tail(root, path.relative_to(root), limit).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def install_runtime_shims(
    work_dir: Path, path: str, labels: Mapping[str, str], *, python: str = sys.executable
) -> str:
    """Put a wrapper named like each container runtime of :data:`SHIMMED_RUNTIMES` found on ``path`` into
    ``<work_dir>/.nacra-runtime/bin`` and return the ``PATH`` that finds the wrappers first (``path``
    itself when no runtime is on it): the wrapper runs :mod:`nacra.adapters._runtime_shim`, which
    adds ``labels`` (the trial's ``nacra.trial`` and ``nacra.attempt``) to the containers Harbor
    starts with that runtime's CLI, so the worker's reaper finds and removes them after a cancel or a
    crash (A6 of the round-7 review). A command that starts no container goes straight to the runtime.
    Harbor that starts containers some other way (a runtime's API rather than its CLI) is not
    labelled."""
    for key, value in labels.items():
        if not (_LABEL_PART.fullmatch(key) and _LABEL_PART.fullmatch(value)):
            raise AdapterError(RpcErrorCode.INVALID_PARAMS, f"container label {key}={value!r} is not plain")
    root = work_dir / ".nacra-runtime"
    bindir = root / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    pairs = [f"{k}={v}" for k, v in sorted(labels.items())]
    wrapped: list[str] = []
    for name in SHIMMED_RUNTIMES:
        real = shutil.which(name, path=path)
        if real is None or Path(real).parent == bindir:
            continue
        shim = [python, "-I", "-S", str(_RUNTIME_SHIM), real, str(root / "state"), *pairs, "--"]
        script = (
            "#!/bin/sh\n"
            "# nacra: label the containers this trial starts (see nacra.adapters._runtime_shim)\n"
            'case " $* " in\n'
            f'*" run "*|*" create "*|*" up "*) exec {shlex.join(shim)} "$@" ;;\n'
            "esac\n"
            f'exec {shlex.quote(real)} "$@"\n'
        )
        target = bindir / name
        target.write_text(script)
        target.chmod(0o755)
        wrapped.append(name)
    if not wrapped:
        return path
    return f"{bindir}{os.pathsep}{path}" if path else str(bindir)


def _make_writable(root: Path) -> None:
    for path in [root, *root.rglob("*")]:
        if path.is_symlink():
            continue
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IWUSR | (stat.S_IXUSR if path.is_dir() else 0))


def compose_project_prefixes(output_dir: Path) -> list[str]:
    """The names of the Harbor trials under ``<output_dir>/harbor/<job>/``, lowercased: Harbor names
    each trial's compose project after it (``<trial name>__env``), so these find the images a trial
    run with ``--no-delete`` left (:meth:`~nacra.adapters.process.ContainerReaper.remove_project_images`).
    Each name carries Harbor's random suffix. Directories are listed, never followed through a symlink."""
    out: list[str] = []
    jobs = output_dir / "harbor"
    try:
        for job in sorted(jobs.iterdir()):
            if job.is_symlink() or not job.is_dir():
                continue
            for trial in sorted(job.iterdir()):
                if trial.is_dir() and not trial.is_symlink() and (trial / "config.json").is_file():
                    out.append(trial.name.lower())
    except OSError:
        return out
    return out


class HarborAdapter:
    """Adapter-side implementation of ``nacra-adapter/1`` for Harbor (one trial per process)."""

    def __init__(
        self,
        *,
        adapters_dir: Path,
        uv: str = "uv",
        python: str = "3.12",
        harbor_executable: str | None = None,
        base_env: Mapping[str, str] | None = None,
        on_progress: ProgressFn | None = None,
        kill_grace_s: float = 30.0,
        runner: Runner | None = None,
        clock: Clock | None = None,
        capture_max_bytes: int = DEFAULT_CAPTURE_MAX_BYTES,
        result_max_bytes: int = RESULT_MAX_BYTES,
    ) -> None:
        self.adapters_dir = adapters_dir
        self.capture_max_bytes = capture_max_bytes
        self.result_max_bytes = result_max_bytes
        self.uv = uv
        self.python = python
        self.harbor_executable = harbor_executable
        self._base_env = dict(os.environ if base_env is None else base_env)
        self._on_progress = on_progress
        self.kill_grace_s = kill_grace_s
        self._runner = runner
        self._clock = clock or SystemClock()
        self._cancelled = threading.Event()
        self._lock = threading.Lock()
        self._proc: ManagedProcess | None = None
        self._params: PrepareParams | None = None
        self._install: HarborInstall | None = None
        self._argv: list[str] | None = None
        self._env: dict[str, str] | None = None
        self._jobs_dir: Path | None = None
        self._job_name: str | None = None
        self._run: RunResult | None = None
        self._omitted: dict[str, int] = {}  # bytes of Harbor's stdout/stderr left out of its logs
        self._trial_dir: Path | None = None
        self._exc_type: str | None = None
        self._quota_patterns: tuple[re.Pattern[str], ...] = ()
        self._count_quota_passes = False  # harness.options.quota_on_pass: count
        self._no_result = False

    # ----------------------------------------------------------------------------- installers
    def _installer(self, options: Mapping[str, Any]) -> HarborInstaller:
        kw: dict[str, Any] = {"runner": self._runner} if self._runner is not None else {}
        if self.harbor_executable:
            return FixedInstaller(self.harbor_executable, **kw)
        python = options.get("python", self.python)
        if python is not None and not _PY_VERSION.fullmatch(str(python)):
            raise AdapterError(
                RpcErrorCode.INVALID_PARAMS, f"harness.options.python must look like '3.12', not {python!r}"
            )
        launcher = options.get("launcher", "venv")
        if launcher == "venv":
            return UvVenvInstaller(self.adapters_dir, uv=self.uv, python=python, **kw)
        if launcher == "uvx":
            return UvToolInstaller(uv=self.uv, python=python)
        raise AdapterError(RpcErrorCode.INVALID_PARAMS, "harness.options.launcher must be 'venv' or 'uvx'")

    def _installed_versions(self) -> list[str]:
        try:
            return self._installer({}).installed_versions()
        except AdapterError:
            return []

    # ------------------------------------------------------------------------------ describe
    def describe(self) -> AdapterDescription:
        return AdapterDescription(
            name="harbor",
            version=__version__,
            harness_versions=self._installed_versions(),
            agents=list(KNOWN_AGENTS),
            capabilities=["cancel", "trajectory", "oracle", "nop", "transforms"],
        )

    # ------------------------------------------------------------------------------- prepare
    def _agent(self, params: PrepareParams) -> str:
        kind = params.spec.kind
        if kind is EvidenceKind.ORACLE:
            return "oracle"
        if kind is EvidenceKind.NOP:
            return "nop"
        if not params.spec.harness.agent:
            raise AdapterError.unsupported("an agent arm on the harbor harness needs harness.agent")
        return params.spec.harness.agent

    def _args(
        self, params: PrepareParams, agent: str, task_dir: Path, jobs_dir: Path, job_name: str
    ) -> list[str]:
        spec, options = params.spec, params.spec.harness.options
        values = {
            "task_dir": str(task_dir),
            "jobs_dir": str(jobs_dir),
            "job_name": job_name,
            "agent": agent,
            "model": spec.model or "",
            "trial_id": params.trial_id,
            "attempt": str(params.attempt),
        }

        def expand(items: Any, what: str) -> list[str]:
            if not isinstance(items, list | tuple) or not all(
                isinstance(x, str | int | float) for x in items
            ):
                raise AdapterError(
                    RpcErrorCode.INVALID_PARAMS, f"harness.options.{what} must be a list of strings"
                )
            return [_TEMPLATE.sub(lambda m: values[m.group(1)], str(x)) for x in items]

        if "argv" in options:
            return expand(options["argv"], "argv")
        args = expand(list(DEFAULT_ARGS), "argv")
        is_agent = spec.kind is EvidenceKind.AGENT
        if spec.model and is_agent:
            args += ["--model", spec.model]
        kwargs: dict[str, Any] = {}
        if spec.harness.agent_version and is_agent:
            kwargs["version"] = spec.harness.agent_version
        extra_kwargs = options.get("agent_kwargs") or {}
        if not isinstance(extra_kwargs, Mapping):
            raise AdapterError(RpcErrorCode.INVALID_PARAMS, "harness.options.agent_kwargs must be a map")
        kwargs.update(extra_kwargs)
        for key, value in sorted(kwargs.items()):
            if not _KWARG_KEY.fullmatch(str(key)) or _SECRETISH.search(str(key)):
                raise AdapterError(
                    RpcErrorCode.INVALID_PARAMS,
                    f"agent kwarg {key!r} is not allowed (secrets go through accounts, never options)",
                )
            if not isinstance(value, str | int | float | bool):
                raise AdapterError(RpcErrorCode.INVALID_PARAMS, f"agent kwarg {key!r} must be a scalar")
            args += ["--agent-kwarg", f"{key}={value}"]
        if options.get("env"):
            args += ["--env", str(options["env"])]
        if "extra_args" in options:
            args += expand(options["extra_args"], "extra_args")
        defer = options.get("defer_teardown", False)
        if not isinstance(defer, bool):
            raise AdapterError(
                RpcErrorCode.INVALID_PARAMS, "harness.options.defer_teardown must be a boolean"
            )
        if defer and "--no-delete" not in args:
            # Harbor keeps the environment; the worker removes its containers and the images built
            # for them after the trial is committed, off the slot's critical path
            args.append("--no-delete")
        return args

    def _child_env(self, params: PrepareParams) -> dict[str, str]:
        env = dict(self._base_env)
        env.update(params.env)
        for cred in params.credentials:
            missing = [name for name in cred.env if not env.get(name)]
            if missing:
                raise AdapterError.prepare_failed(
                    f"credential variables {missing} of account {cred.account!r} were not provided"
                )
            if cred.base_url:
                for name in _BASE_URL_ENV.get(cred.provider, ()):
                    env.setdefault(name, cred.base_url)
            if cred.home and cred.files and cred.provider in _HOME_ENV:
                env.setdefault(_HOME_ENV[cred.provider], cred.home)
        env.update(credential_home_env(params.credentials))
        return env

    def prepare(self, params: PrepareParams) -> PrepareResult:
        harness = params.spec.harness
        if harness.kind != "harbor":
            raise AdapterError.unsupported(f"the harbor adapter cannot run harness kind {harness.kind!r}")
        version = check_exact_version(harness.version)
        agent = self._agent(params)
        options = harness.options
        try:
            self._quota_patterns = text_quota_patterns(options.get("quota_patterns"))
            self._count_quota_passes = quota_on_pass(options.get("quota_on_pass")) == "count"
        except ValueError as exc:
            raise AdapterError(RpcErrorCode.INVALID_PARAMS, str(exc)) from exc
        reward_key = options.get("reward_key")
        if reward_key is not None and (not isinstance(reward_key, str) or not reward_key.strip()):
            raise AdapterError(RpcErrorCode.INVALID_PARAMS, "harness.options.reward_key must be a key name")
        installer = self._installer(options)
        with_pins = options.get("with", [])
        if not isinstance(with_pins, list):
            raise AdapterError(
                RpcErrorCode.INVALID_PARAMS, "harness.options.with must be a list of exact pins"
            )
        progress(self._on_progress, TrialPhase.PREPARING, f"ensuring harbor {version}")
        install = installer.ensure(version, with_pins=[str(p) for p in with_pins])

        task_dir = Path(params.task_dir)
        applied: list[str] = []
        notes = list(install.notes)
        if harness.transforms:
            staged = Path(params.work_dir) / "task"
            if staged.exists():
                shutil.rmtree(staged)
            shutil.copytree(task_dir, staged, symlinks=True)
            _make_writable(staged)
            try:
                applied = apply_transforms(harness.transforms, staged, options)
            except TransformError as exc:
                raise AdapterError(RpcErrorCode.INVALID_PARAMS, str(exc)) from exc
            notes += [f"transform {n}: no change" for n in harness.transforms if n not in applied]
            task_dir = staged

        jobs_dir = Path(params.output_dir) / "harbor"
        jobs_dir.mkdir(parents=True, exist_ok=True)
        job_name = f"{params.trial_id}-a{params.attempt}"
        args = self._args(params, agent, task_dir, jobs_dir, job_name)
        env = self._child_env(params)
        Path(params.work_dir).mkdir(parents=True, exist_ok=True)
        label = options.get("label_containers", True)
        if not isinstance(label, bool):
            raise AdapterError(
                RpcErrorCode.INVALID_PARAMS, "harness.options.label_containers must be a boolean"
            )
        if label:
            labels = dict(params.labels) or {TRIAL_LABEL: params.trial_id, ATTEMPT_LABEL: str(params.attempt)}
            env["PATH"] = install_runtime_shims(Path(params.work_dir), env.get("PATH", os.defpath), labels)
        self._params, self._install, self._env = params, install, env
        self._argv = [*install.argv, *args]
        self._jobs_dir, self._job_name = jobs_dir, job_name
        log.info("prepared harbor %s agent %s (lock %s)", version, agent, install.lock_hash or "none")
        return PrepareResult(ready=True, transforms=applied, lock_hash=install.lock_hash, notes=notes)

    # ----------------------------------------------------------------------------------- run
    def run(self, params: RunParams) -> RunResult:
        if self._params is None or self._argv is None or self._env is None:
            raise AdapterError.prepare_failed("run called before a successful prepare")
        if self._cancelled.is_set():
            self._run = RunResult(duration_s=0.0, cancelled=True)
            return self._run
        out = Path(self._params.output_dir)
        t0 = time.monotonic()
        # bounded capture of Harbor's own output (the first and last capture_max_bytes/2 are kept)
        stdout = OutputCapture(out / "harbor.stdout.log", self.capture_max_bytes, name="harbor stdout")
        stderr = OutputCapture(out / "harbor.stderr.log", self.capture_max_bytes, name="harbor stderr")
        try:
            try:
                proc = ManagedProcess(
                    self._argv, cwd=self._params.work_dir, env=self._env, stdout=stdout.fd, stderr=stderr.fd
                )
            except OSError as exc:
                raise AdapterError.prepare_failed(f"cannot start harbor: {exc}") from exc
            stdout.started()
            stderr.started()
            with self._lock:
                self._proc = proc
            progress(
                self._on_progress,
                TrialPhase.RUNNING,
                f"harbor {self._install.version if self._install else ''}",
            )
            code = proc.wait(params.timeout_s)
            timed_out = code is None and not self._cancelled.is_set()
            if code is None:
                # SIGINT first: Harbor tears down the environments it started when interrupted.
                proc.terminate(self.kill_grace_s, first_signal=signal.SIGINT)
                code = proc.returncode
            else:
                proc.kill()
        finally:
            self._omitted = {"stdout": stdout.finish(), "stderr": stderr.finish()}
        cancelled = self._cancelled.is_set()
        self._run = RunResult(
            exit_code=None if (timed_out or cancelled) else code,
            duration_s=round(time.monotonic() - t0, 3),
            timed_out=timed_out,
            cancelled=cancelled,
        )
        return self._run

    # ------------------------------------------------------------------------------- collect
    def collect(self, params: CollectParams) -> CollectResult:
        out = Path(params.output_dir)
        run = self._run
        found: list[tuple[Path | None, Any]] = []
        if self._jobs_dir is not None and self._job_name is not None:
            found = find_trial_results(self._jobs_dir, self._job_name, max_bytes=self.result_max_bytes)
        options = self._params.spec.harness.options if self._params else {}
        threshold = _num(options.get("pass_threshold"))
        reward_key = options.get("reward_key") if isinstance(options.get("reward_key"), str) else None
        outcome: Outcome | None = None
        if found:
            path, data = max(found, key=_finished_key)
            self._trial_dir = self._trial_dir_of(path, data)
            if isinstance(data, Mapping):
                outcome, self._exc_type = parse_trial_result(
                    data, pass_threshold=threshold, reward_key=reward_key
                )
            else:
                problem = _read_problem(data)
                outcome = Outcome(
                    status=OutcomeStatus.ERROR, error=f"harbor result.json unreadable: {problem}"
                )
                self._no_result = True
            if len(found) > 1:
                outcome.metrics["harbor.trials"] = len(found)
                names = [d.get("trial_name") for _, d in found if isinstance(d, Mapping)]
                extra = outcome.model_extra if outcome.model_extra is not None else {}
                if isinstance(extra.get("harbor"), dict):
                    extra["harbor"]["trials"] = [str(n) for n in names if n][:50]
        else:
            self._no_result = True
            if run is not None and run.cancelled:
                status = OutcomeStatus.CANCELLED
            elif run is not None and run.timed_out:
                status = OutcomeStatus.TIMEOUT
            else:
                status = OutcomeStatus.ERROR
            outcome = Outcome(status=status, error="harbor wrote no trial result")
        if run is not None:
            outcome.exit_code = run.exit_code
            if outcome.duration_s is None:
                outcome.duration_s = run.duration_s
            if run.cancelled or run.timed_out:
                # Stopped by the adapter: a result Harbor wrote before is a self-report, not a result.
                reported = {"passed": outcome.passed, "reward": outcome.reward}
                outcome.metrics.update({f"reported.{k}": v for k, v in reported.items() if v is not None})
                outcome.passed = outcome.reward = None
                outcome.status = OutcomeStatus.CANCELLED if run.cancelled else OutcomeStatus.TIMEOUT
        for stream, omitted in self._omitted.items():
            if omitted:
                outcome.metrics[f"capture.harbor_{stream}_omitted_bytes"] = omitted
        trajectory = None
        if self._trial_dir is not None:
            candidate = self._trial_dir / "agent" / "trajectory.json"
            if candidate.is_file():
                trajectory = candidate.relative_to(out).as_posix()
        files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
        return CollectResult(outcome=outcome, trajectory=trajectory, files=files[:1000])

    def _trial_dir_of(self, path: Path | None, data: Any) -> Path | None:
        """The trial directory of the chosen result (its logs, ``exception.txt``, trajectory)."""
        jobs = self._jobs_dir
        if jobs is None:
            return None
        if path is not None and path.parent.parent.parent == jobs:
            return path.parent  # <jobs>/<job>/<trial>/result.json
        named = data.get("trial_name") if isinstance(data, Mapping) else None
        if isinstance(named, str) and named and "/" not in named and named not in (".", ".."):
            for job in sorted(jobs.glob("*")):
                if (job / named).is_dir():
                    return job / named
        return None

    # ------------------------------------------------------------------------------ classify
    def _evidence_texts(self, params: ClassifyParams) -> list[str]:
        texts = [params.outcome.error or "", params.stderr_tail]
        if self._params is not None:
            out = Path(self._params.output_dir)
            texts.append(_tail(out, out / "harbor.stderr.log"))
        if self._trial_dir is not None and self._jobs_dir is not None:
            texts.append(_tail(self._jobs_dir, self._trial_dir / "exception.txt"))
            agent_dir = self._trial_dir / "agent"
            logs = sorted(
                p
                for p in agent_dir.rglob("*")
                if p.is_file() and p.suffix in (".txt", ".log", ".jsonl", ".out")
            )[:_MAX_LOG_FILES]
            texts += [_tail(self._jobs_dir, p) for p in logs]
        return [t for t in texts if t]

    def _quota(self, params: ClassifyParams) -> Classification | None:
        """Quota from Harbor's structured error type (the provider SDK's exception class), or from
        free text only when the arm opted in with ``harness.options.quota_patterns``."""
        now = self._clock.now()
        if self._exc_type and QUOTA_EXCEPTION.search(self._exc_type):
            message = ""
            if self._trial_dir is not None and self._jobs_dir is not None:
                message = _tail(self._jobs_dir, self._trial_dir / "exception.txt")
            message = message or params.outcome.error or ""
            return Classification(
                kind=ClassKind.INFRA,
                reason=QUOTA_REASON,
                retryable=True,
                account_cooldown_until=parse_reset_time(message, now),
            )
        if self._quota_patterns:
            return quota_classification(self._evidence_texts(params), now, self._quota_patterns)
        return None

    def classify(self, params: ClassifyParams) -> Classification:
        outcome = params.outcome
        if outcome.passed is not True or not self._count_quota_passes:
            quota = self._quota(params)
            if quota is not None:
                return quota
        if self._cancelled.is_set() or outcome.status is OutcomeStatus.CANCELLED:
            return Classification(kind=ClassKind.INFRA, reason="cancelled")
        if self._no_result:
            reason = "harness-timeout" if outcome.status is OutcomeStatus.TIMEOUT else "harness-error"
            return Classification(kind=ClassKind.INFRA, reason=reason, retryable=True)
        mapped = classify_exception(self._exc_type)
        if mapped is not None:
            kind, reason = mapped
            if kind is ClassKind.INFRA:
                return Classification(kind=kind, reason=reason, retryable=True)
            if kind is ClassKind.VOID:
                return Classification(kind=kind, reason=reason)
            return Classification(kind=ClassKind.OK)
        if self._exc_type and outcome.reward is None:
            return Classification(kind=ClassKind.INFRA, reason="harness-error", retryable=True)
        if outcome.reward is None and outcome.status is OutcomeStatus.COMPLETED:
            return Classification(kind=ClassKind.VOID, reason="no-reward")
        return Classification(kind=ClassKind.OK)

    # --------------------------------------------------------------------------- cancel/close
    def cancel(self) -> None:
        self._cancelled.set()
        with self._lock:
            proc = self._proc
        if proc is not None and proc.alive():
            proc.signal(signal.SIGINT)
            timer = threading.Timer(self.kill_grace_s, proc.kill)
            timer.daemon = True
            timer.start()

    def close(self) -> None:
        with self._lock:
            proc = self._proc
        if proc is not None and proc.alive():
            proc.terminate(self.kill_grace_s, first_signal=signal.SIGINT)


def main(argv: list[str] | None = None) -> int:
    """Entry point of the adapter program (started by the worker; speaks JSON-RPC on stdio)."""
    parser = argparse.ArgumentParser(
        prog="python -m nacra.adapters.harbor", description=__doc__.split("\n")[0]
    )
    parser.add_argument(
        "--adapters-dir", type=Path, required=True, help="where pinned harbor environments live"
    )
    parser.add_argument("--uv", default="uv", help="uv executable")
    parser.add_argument("--python", default="3.12", help="Python version for harbor environments")
    parser.add_argument(
        "--harbor-executable", default=None, help="use this pre-installed harbor instead of uv"
    )
    parser.add_argument("--kill-grace", type=float, default=30.0, help="seconds between SIGINT and SIGKILL")
    parser.add_argument(
        "--capture-max-bytes",
        type=int,
        default=DEFAULT_CAPTURE_MAX_BYTES,
        help="bytes of Harbor's stdout and of its stderr kept in the logs (head and tail)",
    )
    parser.add_argument(
        "--result-max-bytes",
        type=int,
        default=RESULT_MAX_BYTES,
        help="largest Harbor result.json read (limits.adapter_message_max_bytes)",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(
        stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    return serve_stdio(
        lambda on_progress: HarborAdapter(
            adapters_dir=args.adapters_dir,
            uv=args.uv,
            python=args.python,
            harbor_executable=args.harbor_executable,
            on_progress=on_progress,
            kill_grace_s=args.kill_grace,
            capture_max_bytes=max(2, args.capture_max_bytes),
            result_max_bytes=max(1, args.result_max_bytes),
        )
    )


if __name__ == "__main__":  # pragma: no cover - exercised through the subprocess tests
    sys.exit(main())
