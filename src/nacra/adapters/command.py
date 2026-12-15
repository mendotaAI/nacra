"""The built-in ``command`` adapter: run any program that writes ``$NACRA_OUTPUT_DIR/result.json``.

It runs in the worker process (no RPC hop) and implements the same five calls as every adapter.
The program gets ``harness.command`` as argv (no shell) and runs in the staged task directory
(read-only; ``harness.options.cwd: work`` selects the trial's scratch dir instead). It sees the
``NACRA_*`` variables (``NACRA_CREDENTIAL_HOME`` when file credentials were leased;
``NACRA_MODEL_BASE_URL`` and ``NACRA_MODEL_API_KEY_ENV`` for a leased account's endpoint:
:func:`model_endpoint_env`), the arm's
non-secret ``env`` and the leased credentials' variables, on top of an allowlisted base environment
(the worker's own token never reaches it). Its stdout and stderr go to
``adapter/stdout.log`` and ``adapter/stderr.log`` in the trial spool, each bounded by
``worker.capture_max_bytes``, marker included (the first half and the end are kept around a marker line, and
``metrics["capture.stdout_omitted_bytes"]`` / ``["capture.stderr_omitted_bytes"]`` say how much was
left out); it runs in its own process group, which is the only thing the adapter ever kills.

**This is arbitrary code on the worker.** The program, and whatever the task gives it to run, runs as
the worker's OS user and can read what that user can read. Two worker settings bound it:
``allow`` (``worker.command_allow``) lists the programs a campaign may start (``"*"``: any;
``None``: any, for library use; empty: none), and ``sandbox`` (``worker.command_sandbox``) is an argv
prefix every trial runs under, such as a dedicated OS user, a user-namespace sandbox or a container
runtime. Without a sandbox, treat every command campaign as code you run yourself.

argv items may use the placeholders ``{task_dir}``, ``{work_dir}``, ``{output_dir}``,
``{trial_id}``, ``{attempt}``, ``{task}``, ``{task_version}``, ``{kind}``, ``{model}`` and
``{index}``.

``result.json`` is a :class:`~nacra.core.adapter_rpc.CommandResultFile`. It is read only as a regular
file at that path in the output dir (:func:`nacra.adapters._files.read_regular`): opened without
following a symlink and without blocking on a FIFO, and at most the size limit of it is read, so a
symlink (to any file the worker's user can read), FIFO, socket, device or directory named
``result.json`` is an invalid file, never read through. A missing or invalid
file gives ``status=error`` and is classified ``infra`` (``no-result``, retryable); a file with a NaN
or infinite number, or JSON that is not a result (a metric that is a list, an unknown ``status``, a
top-level array: the outcome error names each field, ``metrics.x: a metric value is ...``), is
``infra`` (``invalid-outcome``, not retried, as for an RPC adapter's ``collect`` result that does
not validate); a file over the size limit
(``limits.adapter_message_max_bytes``) is not read and is ``infra`` (``result-too-large``, not
retried); a program can declare its own ``infra`` or ``void`` reason (stripped of surrounding
whitespace and zero-width or unassigned characters; a blank one, empty or only such characters,
fails the result as ``infra/adapter-protocol``, not retried; one that still holds a control, bidi
or separator character, or is over 64 characters, is recorded as ``adapter-infra`` /
``adapter-void``: the rules of an RPC adapter's classify reasons). A run the adapter stopped
(``timeout_s`` reached, or cancelled) has status ``timeout`` (``cancelled``) whatever the file says:
its ``passed`` and ``reward`` are kept only as ``metrics["reported.passed"]`` /
``["reported.reward"]`` (and ``["reported.status"]`` when the file gave a status), so the
outcome-derived verdict is PENDING. Metrics of those names the program wrote itself move to
``adapter.reported.*`` on every run, so ``reported.*`` is only ever the adapter's record of a run it
stopped (:func:`nacra.adapters.base.reported_metrics`, which the worker applies to an RPC adapter's
outcome too, unless the adapter stopped the run and collected it as ``timeout`` itself). A
run whose per-trial supervisor was killed (it ended without reporting the program's status, which
the program then shares) has status ``error`` the same way and is ``infra`` (``supervisor-lost``,
retryable): a result.json written early is never taken for the program's final report. A
program reports a provider quota failure with ``infra: "quota"`` (the reset time is parsed from its
``error`` text); free-text quota messages on stderr count only when the arm opts in with
``harness.options.quota_patterns`` (see :mod:`nacra.adapters.quota`), because a task's own output
can say "429" too. A quota signal makes the trial ``infra``/``quota`` whatever its reward or
``passed``; ``harness.options.quota_on_pass: count`` counts passing outcomes with a quota signal
instead (the program's own ``infra: "quota"`` and opted-in pattern matches alike; other ``infra``
reasons are never counted).
"""

from __future__ import annotations

import difflib
import logging
import math
import os
import re
import shutil
import signal
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from nacra import __version__
from nacra.adapters._files import BadJson, NotRegularFile, TooLarge, load_json, read_regular
from nacra.adapters.base import (
    AdapterError,
    ProgressFn,
    credential_home_env,
    merge_child_env,
    progress,
    reported_metrics,
    trial_env,
)
from nacra.adapters.process import DEFAULT_CAPTURE_MAX_BYTES, ManagedProcess, OutputCapture
from nacra.adapters.quota import (
    QUOTA_REASON,
    parse_reset_time,
    quota_classification,
    quota_on_pass,
    text_quota_patterns,
)
from nacra.core.adapter_rpc import (
    ADAPTER_REASON_MAX,
    PORTS_MAX,
    AdapterDescription,
    ClassifyParams,
    CollectParams,
    CollectResult,
    CommandResultFile,
    MaterializedCredential,
    PrepareParams,
    PrepareResult,
    RpcErrorCode,
    RunParams,
    RunResult,
    classify_reason,
)
from nacra.core.clock import Clock, SystemClock
from nacra.core.models import (
    RESERVED_ENV_PREFIX,
    Classification,
    ClassKind,
    Outcome,
    OutcomeStatus,
    TrialPhase,
)
from nacra.core.text import escape_unsafe, has_visible, strip_invisible_edges

__all__ = [
    "MODEL_BASE_URL_ENV",
    "MODEL_KEY_ENV",
    "CommandAdapter",
    "command_allowed",
    "command_option_problems",
    "command_option_warnings",
    "expand_argv",
    "model_endpoint_env",
]

_PLACEHOLDER = re.compile(
    r"\{(task_dir|work_dir|output_dir|trial_id|attempt|task|task_version|kind|model|index)\}"
)
_SANDBOX_PLACEHOLDER = re.compile(r"\{(task_dir|work_dir|output_dir|credential_home|trial_id)\}")
_MAX_LISTED_FILES = 1000
INVALID_OUTCOME = "invalid-outcome"
_BAD_SHAPE = "bad-shape"  # result.json is JSON but not a CommandResultFile (a _result_problem)
log = logging.getLogger("nacra.adapters.command")


def _file_reason(key: str, value: str) -> str:
    """A ``void`` or ``infra`` reason of ``result.json``, under the rule an RPC adapter's classify
    reasons follow: stripped of surrounding whitespace, format characters such as U+200B and
    unassigned code points (:func:`nacra.core.text.strip_invisible_edges`), and a blank one
    (empty, or only whitespace and invisible characters: :func:`nacra.core.text.has_visible`)
    fails the result (``-32013``, which the worker ends as ``infra/adapter-protocol``, not retried)
    instead of classifying a trial with no reason to read. One that still holds a control, format
    (bidi override, zero-width) or separator character, or is longer than 64 characters, is
    recorded as ``adapter-infra`` / ``adapter-void`` instead
    (:func:`nacra.core.adapter_rpc.classify_reason`; round 10, C12)."""
    reason = strip_invisible_edges(value)
    # Refusing a blank reason is the round-5 default the owner has not ruled on yet (C21); the other
    # option, classifying from the outcome as if the key were absent, is a change here alone.
    if not has_visible(reason):
        raise AdapterError(
            RpcErrorCode.INVALID_RESULT,
            f"result.json {key} reason is blank (empty, or invisible characters only): a {key} reason "
            "must say why (leave the key out, or set it to null, when there is none)",
        )
    kept = classify_reason(reason, key)
    if kept != reason:
        log.warning(
            "result.json %s reason refused (a control, bidi or separator character, or over %d "
            "characters), recorded as %s: %s",
            key,
            ADAPTER_REASON_MAX,
            kept,
            escape_unsafe(reason[:200], allow=""),
        )
    return kept


_RESULT_ERRORS_MAX = 300
_METRIC_VALUE = "a metric value is a number, string, bool or null"


def _result_file_errors(exc: ValidationError) -> str:
    """Why ``result.json`` does not match :class:`~nacra.core.adapter_rpc.CommandResultFile`, one
    line of ``<field>: <message>`` parts (``; ``-separated, the program's key names escaped, at
    most about 300 characters), so the trial's outcome error says what to fix (round 10, C11)."""
    parts: list[str] = []
    for error in exc.errors(include_url=False, include_input=False, include_context=False):
        loc = tuple(str(p) for p in error["loc"])
        if not loc:
            part = "result: the file must hold a JSON object"
        elif loc[0] == "metrics" and len(loc) >= 2:
            part = f"metrics.{loc[1]}: {_METRIC_VALUE}"  # one line for the union's four members
        else:
            part = f"{'.'.join(loc)}: {str(error['msg']).removeprefix('Value error, ')}"
        part = escape_unsafe(part, allow="")
        if part not in parts:
            parts.append(part)
    text = "; ".join(parts)
    return text if len(text) <= _RESULT_ERRORS_MAX else text[: _RESULT_ERRORS_MAX - 3] + "..."


def _has_non_finite(value: Any) -> bool:
    """NaN or infinity anywhere in parsed JSON (Python's ``json`` accepts both; JSON cannot carry them)."""
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(_has_non_finite(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_non_finite(v) for v in value)
    return False


MODEL_BASE_URL_ENV = "NACRA_MODEL_BASE_URL"
MODEL_KEY_ENV = "NACRA_MODEL_API_KEY_ENV"


def model_endpoint_env(credentials: Sequence[MaterializedCredential]) -> dict[str, str]:
    """Where the leased account's model endpoint is, for a program that calls it itself: the
    account's ``base_url`` as ``NACRA_MODEL_BASE_URL`` and the *name* of the variable that holds
    its injected key as ``NACRA_MODEL_API_KEY_ENV`` (never the value; the key itself is in that
    variable), each from the first leased credential that has one. Nothing when no account is
    leased.

    A key injected under the reserved ``NACRA_`` prefix (an account stored before ``account_put``
    refused that, round 11, C11) is never named: the trial's own ``NACRA_*`` variables win over
    it, so ``NACRA_MODEL_API_KEY_ENV`` would point at the wrong value; a WARNING names the
    account instead."""
    env: dict[str, str] = {}
    for cred in credentials:
        if cred.base_url and MODEL_BASE_URL_ENV not in env:
            env[MODEL_BASE_URL_ENV] = cred.base_url
        names = [name for name in cred.env if not name.startswith(RESERVED_ENV_PREFIX)]
        if len(names) < len(cred.env):
            log.warning(
                "account %s injects its key as %s, a reserved NACRA_* name the trial's own variables "
                "override; %s does not name it: re-register the account with another --env name",
                cred.account,
                ", ".join(n for n in cred.env if n.startswith(RESERVED_ENV_PREFIX)),
                MODEL_KEY_ENV,
            )
        if names and MODEL_KEY_ENV not in env:
            env[MODEL_KEY_ENV] = names[0]
    return env


_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+/-]{0,63}$")


_TAG_KEYS = ("trajectory_format", "trajectory_format_version")
_PORTS_PROBLEM = f"harness.options.ports must be a whole number from 0 to {PORTS_MAX}"
_CWD_PROBLEM = "harness.options.cwd must be 'task' or 'work'"


def _ports_problem(ports: object) -> str | None:
    if isinstance(ports, bool) or not isinstance(ports, int) or not 0 <= ports <= PORTS_MAX:
        return _PORTS_PROBLEM
    return None


def _tag_problem(key: str, value: object) -> str | None:
    if value is None or (isinstance(value, str) and _TAG.fullmatch(value)):
        return None
    return f"harness.options.{key} must be a short tag such as 'openai-messages' or '1'"


def command_option_problems(options: Mapping[str, Any]) -> list[tuple[str, str]]:
    """``(option, message)`` for each ``harness.options`` value of a ``command`` arm this adapter
    refuses (``ports``, ``trajectory_format``, ``trajectory_format_version``, ``cwd``,
    ``quota_patterns``, ``quota_on_pass``): the same checks ``describe`` and ``prepare`` run on the
    worker, as a pure function, so the control plane refuses such an arm when the campaign is
    planned instead of every trial failing at run time (round 9, C26). Unknown keys are not
    refused (the command adapter never passes options to the program; a plan warns about them:
    :func:`command_option_warnings`)."""
    problems: list[tuple[str, str]] = []
    if (problem := _ports_problem(options.get("ports", 0))) is not None:
        problems.append(("ports", problem))
    for key in _TAG_KEYS:
        if (problem := _tag_problem(key, options.get(key))) is not None:
            problems.append((key, problem))
    if options.get("cwd", "task") not in ("task", "work"):
        problems.append(("cwd", _CWD_PROBLEM))
    for key, check in (("quota_patterns", text_quota_patterns), ("quota_on_pass", quota_on_pass)):
        try:
            check(options.get(key))
        except ValueError as exc:
            problems.append((key, str(exc)))
    return problems


COMMAND_OPTIONS = (
    "ports",
    *_TAG_KEYS,
    "cwd",
    "quota_patterns",
    "quota_on_pass",
    "container_runtime",  # read by placement (core.runtime) for any harness kind
)
"""The ``harness.options`` keys a ``command`` arm uses; the program itself never sees options."""


def command_option_warnings(options: Mapping[str, Any]) -> list[tuple[str, str]]:
    """``(option, message)`` (the key escaped) for each ``harness.options`` key of a ``command``
    arm the adapter does not read (a typo such as ``port`` for ``ports``): it never passes options
    to the program, so such a key does nothing there (a policy may still read it). A plan warns
    about each one, never refuses it (round 10, C34)."""
    warnings: list[tuple[str, str]] = []
    for key in options:
        if str(key) in COMMAND_OPTIONS:
            continue
        name = escape_unsafe(str(key)[:80], allow="")  # the spec author's key, shown on one line
        close = difflib.get_close_matches(name, COMMAND_OPTIONS, n=1, cutoff=0.7)
        hint = f" (did you mean {close[0]!r}?)" if close else ""
        known = ", ".join(COMMAND_OPTIONS)
        warnings.append(
            (
                name,
                f"harness.options.{name} is not an option of the command harness{hint}: the "
                f"adapter ignores it and never passes options to the program (it reads {known}; "
                "pass the program's settings in harness.command or env)",
            )
        )
    return warnings


def _trajectory_tag(options: Mapping[str, Any]) -> dict[str, str]:
    """``harness.options.trajectory_format`` and ``trajectory_format_version``: the arm's tag of the
    ``trajectory.json`` its program writes (``CollectResult.trajectory_format``)."""
    tag: dict[str, str] = {}
    for key in _TAG_KEYS:
        value = options.get(key)
        if (problem := _tag_problem(key, value)) is not None:
            raise AdapterError(RpcErrorCode.INVALID_PARAMS, problem)
        if value is not None:
            tag[key] = value
    return tag


def expand_argv(argv: list[str], values: Mapping[str, str]) -> list[str]:
    """Replace the known ``{placeholder}`` tokens; any other braces are left alone."""
    return [_PLACEHOLDER.sub(lambda m: values.get(m.group(1), ""), arg) for arg in argv]


def command_allowed(allow: Sequence[str] | None, program: str, resolved: str | None) -> bool:
    """Whether ``allow`` (``worker.command_allow``) lets a campaign start ``program``
    (``harness.command[0]`` exactly as the spec wrote it).

    ``None`` or ``"*"`` allows anything. An entry equal to ``program`` matches (``python3``,
    ``./run.sh``); an absolute entry also matches when it and the ``resolved`` executable are the
    same file."""
    if allow is None or "*" in allow:
        return True
    if program in allow:
        return True
    if resolved is None:
        return False
    target = os.path.realpath(resolved)
    return any(
        os.path.isabs(os.path.expanduser(entry)) and os.path.realpath(os.path.expanduser(entry)) == target
        for entry in allow
    )


class CommandAdapter:
    """In-process adapter for ``harness.kind == "command"``."""

    def __init__(
        self,
        *,
        log_dir: Path,
        base_env: Mapping[str, str],
        secret_env: Mapping[str, str] | None = None,
        on_progress: ProgressFn | None = None,
        kill_grace_s: float = 10.0,
        clock: Clock | None = None,
        allow: Sequence[str] | None = None,
        sandbox: Sequence[str] = (),
        result_max_bytes: int = 16 * 1024 * 1024,
        capture_max_bytes: int = DEFAULT_CAPTURE_MAX_BYTES,
        ports: object = 0,
    ) -> None:
        self.log_dir = log_dir
        self._ports = ports  # harness.options.ports, checked by describe()
        self.result_max_bytes = result_max_bytes
        self.capture_max_bytes = capture_max_bytes
        self._omitted: dict[str, int] = {}  # bytes of stdout/stderr left out of the logs
        self.allow = list(allow) if allow is not None else None
        self.sandbox = list(sandbox)
        self._clock = clock or SystemClock()
        self._base_env = dict(base_env)
        self._secret_env = dict(secret_env or {})
        self._on_progress = on_progress
        self.kill_grace_s = kill_grace_s
        self._params: PrepareParams | None = None
        self._cwd: str | None = None
        self._argv: list[str] | None = None
        self._env: dict[str, str] | None = None
        self._proc: ManagedProcess | None = None
        self._run: RunResult | None = None
        self._file: CommandResultFile | None = None
        self._result_problem: str | None = None
        self._supervisor_lost = False  # the trial's supervisor was killed before the program ended
        self._exit_after_report = False  # exited non-zero after result.json reported a pass or reward
        self._quota_patterns: tuple[re.Pattern[str], ...] = ()
        self._trajectory_tag: dict[str, str] = {}  # harness.options.trajectory_format(_version)
        self._trial_id = "?"  # for log lines
        self._count_quota_passes = False  # harness.options.quota_on_pass: count
        self._cancelled = threading.Event()
        self._lock = threading.Lock()

    # ------------------------------------------------------------------------------ describe
    def describe(self) -> AdapterDescription:
        ports = self._ports
        if (problem := _ports_problem(ports)) is not None:
            raise AdapterError(RpcErrorCode.INVALID_PARAMS, problem)
        assert isinstance(ports, int)
        return AdapterDescription(
            name="command",
            version=__version__,
            capabilities=["cancel", "oracle", "nop", "trajectory"],
            ports=ports,
        )

    # ------------------------------------------------------------------------------- prepare
    def prepare(self, params: PrepareParams) -> PrepareResult:
        command = params.spec.harness.command
        if not command:
            raise AdapterError.unsupported("the command harness needs 'command' (an argv list)")
        values = {
            "task_dir": params.task_dir,
            "work_dir": params.work_dir,
            "output_dir": params.output_dir,
            "trial_id": params.trial_id,
            "attempt": str(params.attempt),
            "task": params.spec.task,
            "task_version": params.spec.task_version,
            "kind": params.spec.kind.value,
            "model": params.spec.model or "",
            "index": str(params.spec.index),
        }
        argv = expand_argv(list(command), values)
        nacra = trial_env(
            trial_id=params.trial_id,
            attempt=params.attempt,
            spec=params.spec,
            task_dir=params.task_dir,
            work_dir=params.work_dir,
            output_dir=params.output_dir,
        )
        nacra.update(credential_home_env(params.credentials))
        nacra.update(model_endpoint_env(params.credentials))
        # params.env already holds spec.env + NACRA_*; the NACRA_* contract always wins.
        env = merge_child_env(self._base_env, params.env, self._secret_env, nacra)
        self._trajectory_tag = _trajectory_tag(params.spec.harness.options)
        self._trial_id = params.trial_id
        cwd_mode = params.spec.harness.options.get("cwd", "task")
        if cwd_mode not in ("task", "work"):
            raise AdapterError(RpcErrorCode.INVALID_PARAMS, _CWD_PROBLEM)
        try:
            self._quota_patterns = text_quota_patterns(params.spec.harness.options.get("quota_patterns"))
            self._count_quota_passes = (
                quota_on_pass(params.spec.harness.options.get("quota_on_pass")) == "count"
            )
        except ValueError as exc:
            raise AdapterError(RpcErrorCode.INVALID_PARAMS, str(exc)) from exc
        cwd = params.task_dir if cwd_mode == "task" else params.work_dir
        exe = argv[0]
        restricted = self.allow is not None and "*" not in self.allow
        if "/" not in exe:
            # With an allowlist, bare names resolve on the worker's own PATH, never the arm's.
            search = self._base_env.get("PATH") if restricted else env.get("PATH")
            found = shutil.which(exe, path=search)
            if found is None:
                raise AdapterError.prepare_failed(f"command {exe!r} not found on PATH")
            argv[0] = found
        elif not Path(cwd, exe).exists():  # relative paths resolve against the child's cwd
            raise AdapterError.prepare_failed(f"command {exe!r} does not exist")
        if not command_allowed(self.allow, command[0], str(Path(cwd, argv[0]))):
            raise AdapterError.unsupported(
                f"program {command[0]!r} is not in this worker's worker.command_allow list",
                reason="command-not-allowed",
            )
        if self.sandbox:
            home = next((c.home for c in params.credentials if c.home), "")
            wrapper_values = {
                "task_dir": params.task_dir,
                "work_dir": params.work_dir,
                "output_dir": params.output_dir,
                "credential_home": home,
                "trial_id": params.trial_id,
            }
            wrapper = [
                _SANDBOX_PLACEHOLDER.sub(lambda m: wrapper_values[m.group(1)], arg) for arg in self.sandbox
            ]
            if "/" not in wrapper[0]:
                found = shutil.which(wrapper[0], path=self._base_env.get("PATH"))
                if found is None:
                    raise AdapterError.prepare_failed(f"sandbox program {wrapper[0]!r} not found on PATH")
                wrapper[0] = found
            argv = [*wrapper, *argv]
        Path(params.work_dir).mkdir(parents=True, exist_ok=True)
        Path(params.output_dir).mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self._params, self._cwd, self._argv, self._env = params, cwd, argv, env
        return PrepareResult(ready=True)

    # ----------------------------------------------------------------------------------- run
    def run(self, params: RunParams) -> RunResult:
        if self._cwd is None or self._argv is None or self._env is None:
            raise AdapterError.prepare_failed("run called before a successful prepare")
        if self._cancelled.is_set():
            self._run = RunResult(exit_code=None, duration_s=0.0, cancelled=True)
            return self._run
        t0 = time.monotonic()
        # bounded capture: the first and last capture_max_bytes/2 of each stream reach the logs
        stdout = OutputCapture(self.log_dir / "stdout.log", self.capture_max_bytes, name="stdout")
        stderr = OutputCapture(self.log_dir / "stderr.log", self.capture_max_bytes, name="stderr")
        try:
            try:
                proc = ManagedProcess(
                    self._argv, cwd=self._cwd, env=self._env, stdout=stdout.fd, stderr=stderr.fd
                )
            except OSError as exc:
                raise AdapterError.prepare_failed(f"cannot start {self._argv[0]!r}: {exc}") from exc
            stdout.started()
            stderr.started()
            with self._lock:
                self._proc = proc
            progress(self._on_progress, TrialPhase.RUNNING, f"started pid {proc.program_pid}")
            code = proc.wait(params.timeout_s)
            timed_out = code is None and not self._cancelled.is_set()
            # ended without the supervisor's report of the program's status: the supervisor itself
            # was killed, and the program with it, so neither status nor result.json can be trusted
            self._supervisor_lost = code is not None and proc.supervisor_lost
            if code is None:
                proc.terminate(self.kill_grace_s)
                code = proc.returncode
            else:
                proc.kill()  # reap anything the program left behind in its group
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
        exit_code = run.exit_code if run else None
        self._file, self._result_problem = None, None
        error: str | None = None
        extras: dict[str, Any] = {}
        try:
            # Only a regular file at that very path, read with a bound: the program (outside any
            # worker.command_sandbox, the worker's user reads it) could have put a symlink to a
            # file of the worker's user, a FIFO or a device there (round 7, C03).
            raw = read_regular(out, "result.json", self.result_max_bytes)
            data = load_json(raw)
            if _has_non_finite(data):
                self._result_problem = INVALID_OUTCOME
                error = "result.json invalid: a number is NaN or infinite"
            else:
                self._file = CommandResultFile.model_validate(data)
        except TooLarge as exc:
            self._result_problem = "too-large"
            error = (
                f"result.json is {exc.size} bytes, over the {self.result_max_bytes}-byte limit "
                "(limits.adapter_message_max_bytes); put large data in other files of the output dir"
            )
        except FileNotFoundError:
            self._result_problem = "missing"
            error = "result.json missing"
        except NotRegularFile as exc:
            self._result_problem = "invalid"
            error = (
                f"result.json invalid: not a regular file ({exc.what}); it is read only as a regular "
                "file in the output dir, never through a symlink"
            )
        except BadJson as exc:  # a 5000-digit integer, 100k nested arrays, not JSON (round 8, C20)
            # not UTF-8, too deep, a number too long: the same program writes it again, so it is
            # not retried (round 11, C15, the round 10 C11 default); an empty or cut-short file may
            # be a writer that did not finish, and stays a retryable no-result
            self._result_problem = INVALID_OUTCOME if exc.deterministic else "invalid"
            error = f"result.json invalid: {exc}"
        except ValidationError as exc:  # JSON, not the shape of a result: the program's bug
            self._result_problem = _BAD_SHAPE
            error = f"result.json invalid: {_result_file_errors(exc)}"
        except OSError as exc:
            self._result_problem = "invalid"
            error = f"result.json invalid: {type(exc).__name__}"

        # A run the adapter stopped (timeout, cancel) never takes the program's own status: what it
        # wrote before it was stopped is its self-report, kept in metrics as ``reported.*``. So is a
        # run whose supervisor was killed: the program was cut short by it at an unknown point.
        stopped = (run is not None and (run.cancelled or run.timed_out)) or self._supervisor_lost
        # A program that exits non-zero may still report a failure (a test runner exits 1 when a
        # test fails), but not a pass or a reward it does not call a failure: it ended at an unknown
        # point after writing result.json, so that report is not its last word. Kept as reported.*.
        self._exit_after_report = (
            not stopped
            and exit_code not in (0, None)
            and self._file is not None
            and self._file.passed is not False
            and (self._file.passed is True or self._file.reward is not None)
        )
        if self._supervisor_lost or self._exit_after_report:
            status = OutcomeStatus.ERROR
        elif run is not None and run.cancelled:
            status = OutcomeStatus.CANCELLED
        elif run is not None and run.timed_out:
            status = OutcomeStatus.TIMEOUT
        elif self._file is not None and self._file.status is not None:
            status = OutcomeStatus(self._file.status)
        elif self._file is not None:
            status = OutcomeStatus.COMPLETED if exit_code == 0 else OutcomeStatus.ERROR
        else:
            status = OutcomeStatus.ERROR

        reward = passed = None
        metrics: dict[str, Any] = {}
        if self._file is not None:
            reward, passed, metrics = self._file.reward, self._file.passed, dict(self._file.metrics)
            error = self._file.error
            extras = {
                k: v
                for k, v in (self._file.model_extra or {}).items()
                if k not in Outcome.model_fields and k not in ("infra", "void")
            }
            # The program's own reported.* metrics move to adapter.reported.* on every run: a
            # reported.* metric is only ever Nacra's record of a report it did not grade (a run it
            # stopped, round 6 C25, which the control plane's "stopped but reported completed"
            # warning reads; or a program that exited non-zero after reporting a pass or reward).
            untrusted = stopped or self._exit_after_report
            reported = (
                {"status": self._file.status, "passed": passed, "reward": reward} if untrusted else None
            )
            metrics = reported_metrics(metrics, reported)
            if untrusted:
                reward = passed = None
        if self._supervisor_lost:
            error = (
                f"the trial's process supervisor was killed (exit {exit_code}) before it could report "
                "the program's status; the program died with it, so its own report is not used"
            )
        if self._exit_after_report:
            claim = "a pass" if self._file is not None and self._file.passed else "a reward"
            error = (
                f"exit code {exit_code} after result.json reported {claim}; a program that fails "
                "after reporting is not graded on that report" + (f" ({error})" if error else "")
            )
        if exit_code not in (0, None) and error is None:
            error = f"exit code {exit_code}"
        for stream, omitted in self._omitted.items():
            if omitted:  # the log keeps its head and tail; say how much is not in it
                metrics[f"capture.{stream}_omitted_bytes"] = omitted
        outcome = Outcome(
            status=status,
            reward=reward,
            passed=passed,
            exit_code=exit_code,
            duration_s=run.duration_s if run else None,
            error=error[:4096] if error else None,
            metrics=metrics,
            **extras,
        )
        trajectory = "trajectory.json" if (out / "trajectory.json").is_file() else None
        if self._trajectory_tag and trajectory is None:  # as the worker says for an RPC adapter (C17)
            log.warning(
                "trial %s: the adapter's trajectory_format tag %s was dropped: the program wrote no "
                "trajectory.json in its output dir",
                self._trial_id,
                "/".join(self._trajectory_tag.values()),
            )
        files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
        return CollectResult(
            outcome=outcome,
            trajectory=trajectory,
            files=files[:_MAX_LISTED_FILES],
            **(self._trajectory_tag if trajectory is not None else {}),
        )

    # ------------------------------------------------------------------------------ classify
    def classify(self, params: ClassifyParams) -> Classification:
        now = self._clock.now()
        outcome = params.outcome
        if self._supervisor_lost:  # nothing the program reported is known to be its final word
            return Classification(kind=ClassKind.INFRA, reason="supervisor-lost", retryable=True)
        file = self._file
        if self._exit_after_report and file is not None and file.void is None and file.infra is None:
            # as a missing result.json: no trustworthy result, and the failure may not recur (the
            # program's own void or infra reason, checked next, still wins)
            return Classification(kind=ClassKind.INFRA, reason="exit-after-report", retryable=True)
        if self._file is not None and self._file.void is not None:
            return Classification(kind=ClassKind.VOID, reason=_file_reason("void", self._file.void))
        if self._file is not None and self._file.infra is not None:
            reason = _file_reason("infra", self._file.infra)
            counted = reason == QUOTA_REASON and outcome.passed is True and self._count_quota_passes
            if not counted:  # quota_on_pass: count counts a rate-limited pass, as for Harbor's signal
                until = None
                if reason == QUOTA_REASON:  # the program's own report: its error text may say when
                    until = parse_reset_time(self._file.error, now)
                return Classification(
                    kind=ClassKind.INFRA, reason=reason, retryable=True, account_cooldown_until=until
                )
        texts = [outcome.error, params.stderr_tail]
        if (
            self._quota_patterns
            and (outcome.passed is not True or not self._count_quota_passes)
            and (quota := quota_classification(texts, now, self._quota_patterns)) is not None
        ):
            return quota
        if outcome.status is OutcomeStatus.CANCELLED:
            return Classification(kind=ClassKind.INFRA, reason="cancelled", retryable=False)
        if self._result_problem in (INVALID_OUTCOME, _BAD_SHAPE):
            # deterministic: the program wrote NaN/infinity or a file that is not a result (a metric
            # that is a list, an unknown status, a top-level array), or one no JSON reader here
            # takes (not UTF-8, nested too deeply, an integer too long: round 11, C15); retrying
            # runs it to the same end. Not retried is the safe default the owner has not ruled on
            # (round 10, C11).
            return Classification(kind=ClassKind.INFRA, reason=INVALID_OUTCOME, retryable=False)
        if self._result_problem == "too-large":
            return Classification(kind=ClassKind.INFRA, reason="result-too-large", retryable=False)
        if self._result_problem is not None and outcome.status is not OutcomeStatus.TIMEOUT:
            return Classification(kind=ClassKind.INFRA, reason="no-result", retryable=True)
        return Classification(kind=ClassKind.OK)

    # --------------------------------------------------------------------------- cancel/close
    def cancel(self) -> None:
        self._cancelled.set()
        with self._lock:
            proc = self._proc
        if proc is not None and proc.alive():
            proc.signal(signal.SIGTERM)
            timer = threading.Timer(self.kill_grace_s, proc.kill)
            timer.daemon = True
            timer.start()

    def close(self) -> None:
        with self._lock:
            proc = self._proc
        if proc is not None and proc.alive():
            proc.terminate(self.kill_grace_s)
