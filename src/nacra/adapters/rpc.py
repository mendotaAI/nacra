"""``nacra-adapter/1`` over stdio: JSON-RPC 2.0, one JSON object per line.

* :class:`AdapterServer` / :func:`serve_stdio` turn any :class:`~nacra.core.interfaces.Adapter`
  into an adapter program. A reader thread handles the ``cancel`` notification while a long call
  (``run``) is executing; end of input while a call runs also cancels it (the worker went away).
* :class:`SubprocessAdapter` is the worker side: it starts the program in its own process group,
  implements the ``Adapter`` protocol by sending requests, forwards ``progress`` notifications,
  writes the RPC transcript (``rpc.jsonl``) and the program's stderr (``stderr.log``) to the
  trial's ``adapter/`` directory, each bounded by ``capture_max_bytes`` (head and tail; the
  transcript keeps whole entries around a ``{"dir": "omitted", "bytes": N}`` line), and kills only
  that process group (and its descendants). It
  validates every result strictly: an answer that does not match the protocol, or a message line
  over ``max_message_bytes`` (skipped without being held in memory), fails the call with
  ``INVALID_RESULT`` (-32013), which the worker does not retry; a ``describe`` naming another
  protocol version fails with ``UNSUPPORTED``.

Both sides enforce the call order: each method at most once, in protocol order (later methods may
be skipped, ``shutdown`` may come at any time). Secret values never travel over RPC: credentials are
named in ``PrepareParams`` and their values sit in the program's environment or in a tmpfs.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, BinaryIO

from pydantic import BaseModel, ValidationError

from nacra.adapters.base import AdapterError, ProgressFn
from nacra.adapters.process import DEFAULT_CAPTURE_MAX_BYTES, BoundedLog, ManagedProcess, OutputCapture
from nacra.core.adapter_rpc import (
    ADAPTER_PROTOCOL,
    METHODS,
    AdapterDescription,
    ClassifyParams,
    CollectParams,
    CollectResult,
    PrepareParams,
    PrepareResult,
    ProgressParams,
    RpcErrorCode,
    RunParams,
    RunResult,
    adapter_reason,
    classify_reason,
)
from nacra.core.interfaces import Adapter
from nacra.core.models import ADAPTER_RESULT_CONTEXT, Classification, ClassKind
from nacra.core.text import escape_unsafe

__all__ = [
    "DEFAULT_MESSAGE_MAX_BYTES",
    "PARAM_MODELS",
    "RESULT_MODELS",
    "AdapterServer",
    "CallOrder",
    "RpcTimeouts",
    "SubprocessAdapter",
    "serve_stdio",
]

log = logging.getLogger("nacra.adapters.rpc")

PARAM_MODELS: dict[str, type[BaseModel] | None] = {
    "describe": None,
    "prepare": PrepareParams,
    "run": RunParams,
    "collect": CollectParams,
    "classify": ClassifyParams,
    "shutdown": None,
}
RESULT_MODELS: dict[str, type[BaseModel] | None] = {
    "describe": AdapterDescription,
    "prepare": PrepareResult,
    "run": RunResult,
    "collect": CollectResult,
    "classify": Classification,
    "shutdown": None,
}
_ORDER = {m: i for i, m in enumerate(METHODS)}
DEFAULT_MESSAGE_MAX_BYTES = 16 * 1024 * 1024
_TRANSCRIPT_ENTRY_MAX = 64 * 1024  # longer transcript entries are recorded as a truncated head


def _transcript_marker(omitted: int, limit: int, name: str) -> bytes:
    """The transcript's marker where entries were left out: a JSON line like the others."""
    note = f"over the {limit}-byte capture limit (worker.capture_max_bytes)"
    entry = {"dir": "omitted", "bytes": omitted, "note": note}
    return json.dumps(entry, separators=(",", ":")).encode() + b"\n"


class CallOrder:
    """Each method at most once and never after a later one; ``shutdown`` is always allowed."""

    def __init__(self) -> None:
        self._last = -1
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def check(self, method: str) -> None:
        with self._lock:
            if method not in _ORDER:
                raise AdapterError(RpcErrorCode.METHOD_NOT_FOUND, f"unknown method {method!r}")
            if method in self._seen:
                raise AdapterError(RpcErrorCode.INVALID_REQUEST, f"{method} was already called")
            idx = _ORDER[method]
            if method != "shutdown" and idx < self._last:
                raise AdapterError(RpcErrorCode.INVALID_REQUEST, f"{method} called out of order")
            self._seen.add(method)
            if method != "shutdown":
                self._last = idx

    def seen(self, method: str) -> bool:
        with self._lock:
            return method in self._seen


def _encode(msg: Mapping[str, Any]) -> bytes:
    return (json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _dump(value: Any) -> Any:
    return value.model_dump(mode="json") if isinstance(value, BaseModel) else value


# ======================================================================================== server


_EOF = object()


class AdapterServer:
    """Serves one :class:`Adapter` on a pair of binary streams (normally stdin/stdout)."""

    def __init__(self, stdin: BinaryIO, stdout: BinaryIO) -> None:
        self._in = stdin
        self._out = stdout
        self._write_lock = threading.Lock()
        self._queue: queue.Queue[Any] = queue.Queue()
        self._order = CallOrder()
        self._busy = threading.Event()
        self._shutdown_requested = False
        self.adapter: Adapter | None = None

    # ---------------------------------------------------------------------------- outgoing
    def send(self, msg: Mapping[str, Any]) -> None:
        data = _encode(msg)
        with self._write_lock:
            self._out.write(data)
            self._out.flush()

    def notify(self, method: str, params: Mapping[str, Any]) -> None:
        self.send({"jsonrpc": "2.0", "method": method, "params": dict(params)})

    def progress(self, params: ProgressParams) -> None:
        """A :data:`ProgressFn` the adapter can call from any thread."""
        self.notify("progress", params.model_dump(mode="json"))

    # ---------------------------------------------------------------------------- incoming
    def _cancel(self) -> None:
        if self.adapter is not None:
            try:
                self.adapter.cancel()
            except Exception:  # cancel must never kill the reader
                log.exception("adapter cancel failed")

    def _reader(self) -> None:
        for raw in iter(self._in.readline, b""):
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.send(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": RpcErrorCode.PARSE_ERROR, "message": "parse error"},
                    }
                )
                continue
            if isinstance(msg, dict) and "id" not in msg:
                if msg.get("method") == "cancel":
                    self._cancel()
                continue  # other notifications are ignored
            if isinstance(msg, dict) and msg.get("method") == "shutdown":
                self._shutdown_requested = True  # the worker closes stdin right after shutdown
            self._queue.put(msg)
        if self._busy.is_set() and not self._shutdown_requested:
            self._cancel()  # the worker went away mid-call
        self._queue.put(_EOF)

    def _dispatch(self, method: str, params: Any) -> Any:
        assert self.adapter is not None
        self._order.check(method)
        model = PARAM_MODELS[method]
        arg = None
        if model is not None:
            try:
                arg = model.model_validate(params if params is not None else {})
            except ValidationError as exc:
                raise AdapterError(
                    RpcErrorCode.INVALID_PARAMS, f"invalid params for {method}: {exc}"
                ) from exc
        if method == "shutdown":
            return None
        fn: Callable[..., Any] = getattr(self.adapter, method)
        return _dump(fn(arg) if arg is not None else fn())

    def serve(self, adapter: Adapter) -> int:
        """Handle requests until ``shutdown`` or end of input; always closes the adapter."""
        self.adapter = adapter
        reader = threading.Thread(target=self._reader, name="adapter-rpc-reader", daemon=True)
        reader.start()
        try:
            while True:
                msg = self._queue.get()
                if msg is _EOF:
                    break
                req_id = msg.get("id") if isinstance(msg, dict) else None
                if (
                    not isinstance(msg, dict)
                    or msg.get("jsonrpc") != "2.0"
                    or not isinstance(msg.get("method"), str)
                ):
                    self.send(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": RpcErrorCode.INVALID_REQUEST, "message": "invalid request"},
                        }
                    )
                    continue
                method = msg["method"]
                self._busy.set()
                try:
                    result = self._dispatch(method, msg.get("params"))
                    self.send({"jsonrpc": "2.0", "id": req_id, "result": result})
                except AdapterError as exc:
                    self.send({"jsonrpc": "2.0", "id": req_id, "error": exc.to_rpc()})
                except Exception as exc:
                    log.exception("adapter %s failed", method)
                    self.send(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": RpcErrorCode.INTERNAL_ERROR,
                                "message": f"{type(exc).__name__}: {str(exc)[:500]}",
                            },
                        }
                    )
                finally:
                    self._busy.clear()
                if method == "shutdown":
                    break
        finally:
            with contextlib.suppress(Exception):
                adapter.close()
        return 0


def _flush_and_exit(code: int) -> None:  # pragma: no cover - ends the process
    """Flush logging, stdout and stderr, then end the process at once with ``os._exit``. A normal
    interpreter exit can block for about a second (and abort with ``_enter_buffered_busy``) while
    the daemon reader thread still sits in a read of stdin; the explicit flushes keep the last log
    lines that ``os._exit`` would otherwise drop."""
    logging.shutdown()
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.flush()
    os._exit(code)


def serve_stdio(make_adapter: Callable[[ProgressFn], Adapter], *, exit_process: bool = True) -> int:
    """Run an adapter program on this process's stdin/stdout. ``make_adapter`` receives the
    progress callback. Logging goes to stderr, which the worker captures.

    After ``shutdown`` (or end of input) and the adapter's ``close()``, the process ends at once
    with ``os._exit`` once logging, stdout and stderr are flushed (``atexit`` handlers do not run:
    clean up in ``close()``). Pass ``exit_process=False`` to get the exit code back instead."""
    server = AdapterServer(sys.stdin.buffer, sys.stdout.buffer)
    adapter = make_adapter(server.progress)
    code = server.serve(adapter)
    if exit_process:
        _flush_and_exit(code)
    return code


# ======================================================================================== client


_RESULT_ERRORS_MAX = 10
_LOC_MAX = 80
_MSG_MAX = 200


def _classification_error(msg: str) -> tuple[str, str]:
    """The field and wording of one of :class:`~nacra.core.models.Classification`'s own checks,
    which pydantic reports for the whole model (no field)."""
    if "needs a reason" in msg and "invisible" in msg:
        return "reason", "classify reason is blank (empty or invisible characters only)"
    if "needs a reason" in msg or "carries no reason" in msg:
        return "reason", msg
    if "retryable or set a cooldown" in msg:
        return "retryable/account_cooldown_until", msg
    return "", msg


def _result_errors(method: str, exc: ValidationError) -> str:
    """The errors of an adapter result that does not validate, one line: ``<field>: <message>``
    for each (``; ``-separated, at most 10), without pydantic's URLs or the input it got. A
    check of the whole model names the field it is about (a blank classify reason is ``reason``);
    an adapter's own key names are escaped, so the line stays one line (round 7, C40)."""
    parts: list[str] = []
    errors = exc.errors(include_url=False, include_input=False, include_context=False)
    for error in errors[:_RESULT_ERRORS_MAX]:
        loc = ".".join(str(p) for p in error["loc"])
        msg = str(error["msg"]).removeprefix("Value error, ")
        if not loc and method == "classify":
            loc, msg = _classification_error(msg)
        loc = escape_unsafe(loc[:_LOC_MAX], allow="") or "result"
        parts.append(f"{loc}: {escape_unsafe(msg[:_MSG_MAX], allow='')}")
    more = len(errors) - _RESULT_ERRORS_MAX
    return "; ".join(parts) + (f"; and {more} more" if more > 0 else "")


@dataclass(frozen=True)
class RpcTimeouts:
    """Seconds to wait for each call (``run`` waits ``timeout_s + run_grace``)."""

    describe: float = 60.0
    prepare: float = 3600.0  # may install a pinned harness environment
    run_grace: float = 300.0
    collect: float = 600.0
    classify: float = 120.0
    shutdown: float = 30.0


class _Pending:
    __slots__ = ("done", "error", "result")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.result: Any = None
        self.error: AdapterError | None = None


class SubprocessAdapter:
    """Worker-side client of an adapter program (implements :class:`Adapter`)."""

    def __init__(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        cwd: Path,
        log_dir: Path,
        on_progress: ProgressFn | None = None,
        timeouts: RpcTimeouts | None = None,
        cancel_grace_s: float = 30.0,
        max_message_bytes: int = DEFAULT_MESSAGE_MAX_BYTES,
        capture_max_bytes: int = DEFAULT_CAPTURE_MAX_BYTES,
    ) -> None:
        self.timeouts = timeouts or RpcTimeouts()
        self.cancel_grace_s = cancel_grace_s
        self.max_message_bytes = max_message_bytes
        self._on_progress = on_progress
        self._order = CallOrder()
        self._pending: dict[int, _Pending] = {}
        self._lock = threading.Lock()
        self._next_id = 1
        self._closed = False
        self._cancel_timer: threading.Timer | None = None
        log_dir.mkdir(parents=True, exist_ok=True)
        cwd.mkdir(parents=True, exist_ok=True)
        self.stderr_path = log_dir / "stderr.log"
        self.transcript_path = log_dir / "rpc.jsonl"
        # the program's stderr and the transcript, bounded: their first and last capture_max_bytes/2
        # reach the logs (the transcript keeps whole entries, so it stays JSON lines)
        self._stderr = OutputCapture(self.stderr_path, capture_max_bytes, name="adapter stderr")
        self._transcript = BoundedLog(
            self.transcript_path, capture_max_bytes, name="adapter rpc", marker=_transcript_marker
        )
        self._t0 = time.monotonic()
        try:
            self.process = ManagedProcess(
                argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._stderr.fd
            )
        except OSError as exc:
            self._stderr.finish()
            self._transcript.close()
            raise AdapterError(
                RpcErrorCode.PREPARE_FAILED, f"cannot start adapter {argv[0]!r}: {exc}"
            ) from exc
        self._stderr.started()
        self._reader = threading.Thread(target=self._read_loop, name="adapter-rpc-client", daemon=True)
        self._reader.start()

    # ---------------------------------------------------------------------------- transcript
    def _record(self, direction: str, msg: Any = None, raw: str | None = None) -> None:
        entry: dict[str, Any] = {"t": round(time.monotonic() - self._t0, 3), "dir": direction}
        if raw is not None:
            entry["raw"] = raw[:2000]
        else:
            entry["msg"] = msg
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        if len(line) > _TRANSCRIPT_ENTRY_MAX:
            head = json.dumps(msg, ensure_ascii=False, separators=(",", ":"))[:2000]
            line = json.dumps(
                {"t": entry["t"], "dir": direction, "truncated": True, "bytes": len(line), "raw": head},
                ensure_ascii=False,
                separators=(",", ":"),
            )
        self._transcript.write((line + "\n").encode())  # thread-safe; ignored once closed

    # ---------------------------------------------------------------------------------- I/O
    def _send(self, msg: Mapping[str, Any]) -> None:
        stdin = self.process.popen.stdin
        if stdin is None or stdin.closed:
            raise AdapterError(RpcErrorCode.INTERNAL_ERROR, "adapter stdin is closed")
        self._record("send", dict(msg))
        try:
            stdin.write(_encode(msg))
            stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise AdapterError(RpcErrorCode.INTERNAL_ERROR, f"adapter is gone: {exc}") from exc

    def _close_stdin(self) -> None:
        stdin = self.process.popen.stdin
        if stdin is not None:
            with contextlib.suppress(OSError, ValueError):
                stdin.close()

    def _fail_pending(self, error: AdapterError) -> None:
        with self._lock:
            pendings = list(self._pending.values())
            self._pending.clear()
        for pending in pendings:
            pending.error = error
            pending.done.set()

    def _skip_long_line(self, stdout: IO[bytes], head: bytes) -> None:
        """Drop the rest of a message over ``max_message_bytes`` (never held in memory) and fail
        the call that waits for it: an oversized answer breaks the protocol."""
        size = len(head)
        while not head.endswith(b"\n"):
            head = stdout.readline(1 << 20)
            if not head:
                break
            size += len(head)
        self._record("recv", raw=f"<a message of {size} bytes was dropped: over {self.max_message_bytes}>")
        self._fail_pending(
            AdapterError(
                RpcErrorCode.INVALID_RESULT,
                f"the adapter sent a message of {size} bytes, over the {self.max_message_bytes}-byte "
                "limit (limits.adapter_message_max_bytes)",
            )
        )

    def _read_loop(self) -> None:
        stdout = self.process.popen.stdout
        assert stdout is not None
        limit = self.max_message_bytes
        while raw := stdout.readline(limit + 1):
            if len(raw) > limit and not raw.endswith(b"\n"):
                self._skip_long_line(stdout, raw)
                continue
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
                self._record("recv", msg)
            except (ValueError, RecursionError):  # not JSON, or nested deeper than json can parse
                self._record("recv", raw=text)
                continue
            try:
                self._dispatch(msg)
            except Exception:  # one malformed message never ends the reader: later answers count
                log.debug("ignored a malformed adapter message", exc_info=True)
        rc = self.process.wait(5.0)
        self._fail_pending(AdapterError(RpcErrorCode.INTERNAL_ERROR, f"adapter exited (code {rc})"))

    def _dispatch(self, msg: Any) -> None:
        """Hand one decoded message to the call waiting for it (or to the progress callback)."""
        if not isinstance(msg, dict):
            return
        if "id" in msg and ("result" in msg or "error" in msg):
            with self._lock:
                pending = self._pending.pop(msg["id"], None) if isinstance(msg["id"], int) else None
            if pending is None:
                return
            if isinstance(msg.get("error"), dict):
                err = msg["error"]
                code = err.get("code")
                data = err.get("data") if isinstance(err.get("data"), dict) else None
                if data is not None and isinstance(data.get("reason"), str):
                    # the program's own reason never names one the control plane gives a meaning
                    data = {**data, "reason": adapter_reason(data["reason"])}
                pending.error = AdapterError(
                    code
                    if isinstance(code, int) and not isinstance(code, bool)
                    else RpcErrorCode.INTERNAL_ERROR,
                    str(err.get("message", "adapter error"))[:2000],
                    data,
                )
            else:
                pending.result = msg.get("result")
            pending.done.set()
        elif msg.get("method") == "progress" and self._on_progress is not None:
            try:
                self._on_progress(ProgressParams.model_validate(msg.get("params") or {}))
            except Exception:  # a bad notification or callback never breaks the reader
                log.debug("ignored malformed progress notification")

    def _call(self, method: str, params: BaseModel | None, timeout: float) -> Any:
        self._order.check(method)
        pending = _Pending()
        with self._lock:
            req_id = self._next_id
            self._next_id += 1
            self._pending[req_id] = pending
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params.model_dump(mode="json")
        try:
            self._send(msg)
        except AdapterError:
            with self._lock:
                self._pending.pop(req_id, None)
            raise
        if method == "shutdown":
            # End of input right after shutdown: the program's reader thread sees EOF and its
            # interpreter can exit at once instead of waiting out a blocked read of stdin (about a
            # second per trial with an adapter built on an older library). The reply still arrives
            # on stdout.
            self._close_stdin()
        if not pending.done.wait(timeout):
            with self._lock:
                self._pending.pop(req_id, None)
            self.process.terminate(grace_s=min(self.cancel_grace_s, 10.0))
            if method == "prepare":  # the setup budget ran out (infra/setup-timeout, retryable)
                raise AdapterError(
                    RpcErrorCode.PREPARE_FAILED,
                    f"adapter did not answer prepare within {timeout:.0f}s (the arm's setup_timeout_s, "
                    "else the worker's prepare timeout)",
                    {"reason": "setup-timeout"},
                )
            raise AdapterError(
                RpcErrorCode.INTERNAL_ERROR, f"adapter did not answer {method} within {timeout:.0f}s"
            )
        if pending.error is not None:
            raise pending.error
        model = RESULT_MODELS[method]
        if model is None:
            return None
        result = pending.result
        if (
            method == "describe"
            and isinstance(result, dict)
            and result.get("protocol", ADAPTER_PROTOCOL) != ADAPTER_PROTOCOL
        ):
            # Read before the strict validation: another protocol version (or an explicit null) is
            # "unsupported"; an omitted protocol is the documented default, nacra-adapter/1.
            spoken = str(result.get("protocol"))[:64]
            message = f"the adapter speaks {spoken!r}; this worker speaks {ADAPTER_PROTOCOL}"
            raise AdapterError(RpcErrorCode.UNSUPPORTED, message)
        try:
            return model.model_validate(result, context=ADAPTER_RESULT_CONTEXT)
        except ValidationError as exc:
            # An unusable collect result (e.g. a NaN reward) is not retried: the worker classifies
            # it infra/invalid-outcome.
            data = {"reason": "invalid-outcome"} if method == "collect" else None
            raise AdapterError(
                RpcErrorCode.INVALID_RESULT,
                f"the adapter's {method} result does not match the protocol: {_result_errors(method, exc)}",
                data,
            ) from exc

    # ------------------------------------------------------------------------ Adapter protocol
    def describe(self) -> AdapterDescription:
        return self._call("describe", None, self.timeouts.describe)

    def prepare(self, params: PrepareParams) -> PrepareResult:
        # the arm's setup budget, else the worker's default (it may install a pinned environment)
        budget = params.spec.setup_timeout_s
        return self._call("prepare", params, float(budget) if budget else self.timeouts.prepare)

    def run(self, params: RunParams) -> RunResult:
        return self._call("run", params, params.timeout_s + self.timeouts.run_grace)

    def collect(self, params: CollectParams) -> CollectResult:
        result: CollectResult = self._call("collect", params, self.timeouts.collect)
        if self._stderr.omitted:  # so far: the adapter program keeps running until close()
            result.outcome.metrics["capture.adapter_stderr_omitted_bytes"] = self._stderr.omitted
        if self._transcript.omitted:  # so far, likewise (the tail's marker room comes at close)
            result.outcome.metrics["capture.adapter_rpc_omitted_bytes"] = self._transcript.omitted
        return result

    def classify(self, params: ClassifyParams) -> Classification:
        """The adapter's classification; an ``infra`` or ``void`` reason holding a control, bidi or
        separator character, or longer than 64 characters, becomes ``adapter-infra`` /
        ``adapter-void`` (:func:`nacra.core.adapter_rpc.classify_reason`; round 10, C12)."""
        result: Classification = self._call("classify", params, self.timeouts.classify)
        if result.kind is not ClassKind.OK and result.reason is not None:
            kept = classify_reason(result.reason, result.kind.value)
            if kept != result.reason:
                log.warning(
                    "adapter classify reason refused (a control, bidi or separator character, or "
                    "over 64 characters), recorded as %s: %s",
                    kept,
                    escape_unsafe(result.reason[:200], allow=""),
                )
                result = result.model_copy(update={"reason": kept})
        return result

    def cancel(self) -> None:
        """Send ``cancel``; kill the process group if it is still alive after the grace period."""
        if not self.process.alive():
            return
        with contextlib.suppress(AdapterError):
            self._send({"jsonrpc": "2.0", "method": "cancel", "params": {}})
        with self._lock:
            if self._cancel_timer is None:
                timer = threading.Timer(self.cancel_grace_s, self.process.kill)
                timer.daemon = True
                self._cancel_timer = timer
                timer.start()

    def close(self) -> None:
        """``shutdown`` if possible (stdin is closed right after the request is written), then make
        sure the process group is gone. Idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        if self.process.alive() and not self._order.seen("shutdown"):
            with contextlib.suppress(AdapterError):
                self._call("shutdown", None, self.timeouts.shutdown)
        self._close_stdin()
        if self.process.wait(min(self.cancel_grace_s, 10.0)) is None:
            self.process.terminate(grace_s=5.0)
        else:
            self.process.kill()  # the program exited; reap anything it left in its group
        with self._lock:
            if self._cancel_timer is not None:
                self._cancel_timer.cancel()
        self._reader.join(timeout=10.0)
        self._transcript.close()
        self._stderr.finish()
        stdout = self.process.popen.stdout
        if stdout is not None:
            with contextlib.suppress(OSError):
                stdout.close()

    @property
    def pid(self) -> int:
        return self.process.pid

    def root_pids(self) -> list[int]:
        """The adapter process: every process of the trial descends from it (the worker measures
        their memory, ``resources.mem_peak_bytes``)."""
        return [self.process.pid]
