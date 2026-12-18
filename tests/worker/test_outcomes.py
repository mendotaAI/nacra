"""Adapter answers at the worker boundary: outcome size caps and protocol violations."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tarfile

import pytest

from nacra.adapters.factory import DefaultAdapterFactory
from nacra.adapters.process import ContainerReaper
from nacra.core.models import ClassKind, Outcome, OutcomeStatus
from nacra.worker import LocalCredentialBroker, LocalHostProbe, Worker, WorkerOptions
from nacra.worker.loop import (
    OUTCOME_ERROR_CUT,
    OUTCOME_EXTRA_MEMBER,
    bound_outcome,
    stopped_run_outcome,
)

PY = sys.executable

# answers each call with a canned result from the JSON file argv[1]
RAW_ADAPTER = """\
import json, sys
answers = json.load(open(sys.argv[1]))
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    reply = {"jsonrpc": "2.0", "id": msg["id"], "result": answers.get(msg["method"])}
    sys.stdout.write(json.dumps(reply) + "\\n")
    sys.stdout.flush()
    if msg["method"] == "shutdown":
        break
"""

DESCRIBE = {"protocol": "nacra-adapter/1", "name": "raw", "version": "1"}
RUN = {"exit_code": 0, "duration_s": 0.1}
PASS = {"status": "completed", "reward": 1.0, "passed": True}


@pytest.fixture(autouse=True)
def _no_peak_memory(monkeypatch):
    """These tests pin an outcome's metrics exactly; the worker's measured peak memory (Linux) is
    tested on its own (test_memwatch.py, test_loop.py)."""

    class _Unmeasured:
        def __init__(self, *_a, **_kw) -> None: ...

        def start(self) -> None: ...

        def stop(self) -> None:
            return None

    monkeypatch.setattr("nacra.worker.loop.PeakMemory", _Unmeasured)


@pytest.fixture
def make_worker(tmp_path, api, scrubber, bundler, worker_environ):
    def make(answers: dict | None = None, **kw):
        def runner(argv, **_):
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        canned = tmp_path / "answers.json"
        canned.write_text(json.dumps(answers or {}))
        programs = {"raw": [PY, "-c", RAW_ADAPTER, str(canned)]}
        options = WorkerOptions(
            work_dir=tmp_path / "work",
            name="test-host",
            poll_timeout_s=0.05,
            probe_samples=1,
            retry_window_s=1.0,
            keep_spool=True,
            outcome_max_bytes=kw.pop("outcome_max_bytes", 64 * 1024),
        )
        return Worker(
            api,
            options=options,
            probe=LocalHostProbe("test-host", runtimes=(), fsync_rounds=2, write_bytes=0),
            broker=LocalCredentialBroker(base_dir=tmp_path / "creds", environ=worker_environ),
            adapters=DefaultAdapterFactory(
                tmp_path / "adapters", environ=worker_environ, kill_grace_s=2.0, programs=programs
            ),
            scrubber=scrubber,
            bundler=bundler,
            reaper=ContainerReaper(["docker"], runner=runner),
        )

    return make


def _spool(worker: Worker, trial) -> object:
    return worker.work_dir / "trials" / trial.id / "a1" / "spool"


def test_a_huge_extra_field_goes_to_the_bundle_not_the_outcome(api, builders, make_worker):
    worker = make_worker()
    worker.start()
    program = (
        "import json, os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps("
        "{'status': 'completed', 'reward': 1.0, 'passed': True, 'huge': 'x' * (5 * 1024 * 1024)}))\n"
    )
    trial = builders["trial"](command=[PY, "-c", program])
    api.queue.append(builders["assignment"](trial))

    assert worker.run_once().status == "committed"

    outcome = api.last("commit_trial")["outcome"]
    assert len(outcome.model_dump_json()) <= 64 * 1024
    assert outcome.reward == 1.0 and outcome.passed is True  # the standard fields are kept
    extra = outcome.model_extra
    assert extra["extra_truncated"] is True and extra["extra_member"] == OUTCOME_EXTRA_MEMBER
    assert "huge" not in extra
    member = json.loads((_spool(worker, trial) / OUTCOME_EXTRA_MEMBER).read_text())
    assert len(member["extra"]["huge"]) == 5 * 1024 * 1024  # bundled (and scrubbed) like the rest
    committed = json.loads((_spool(worker, trial) / "result.json").read_text())
    assert committed["extra_truncated"] is True


def test_classify_gets_the_outcome_without_extra_fields(api, builders, make_worker):
    big = {"outcome": {**PASS, "blob": "y" * 200_000}}
    answers = {"describe": DESCRIBE, "prepare": {}, "run": RUN, "collect": big, "classify": {"kind": "ok"}}
    worker = make_worker(answers)
    worker.start()
    trial = builders["trial"](kind="raw")
    api.queue.append(builders["assignment"](trial))

    assert worker.run_once().status == "committed"

    sent = [
        json.loads(line)
        for line in (_spool(worker, trial) / "adapter" / "rpc.jsonl").read_text().splitlines()
    ]
    classify = next(
        e["msg"] for e in sent if e["dir"] == "send" and e.get("msg", {}).get("method") == "classify"
    )
    assert "blob" not in classify["params"]["outcome"] and classify["params"]["outcome"]["reward"] == 1.0


def test_an_adapter_of_another_protocol_version_is_released_as_unsupported(api, builders, make_worker):
    worker = make_worker({"describe": {**DESCRIBE, "protocol": "nacra-adapter/2", "streams": True}})
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](kind="raw")))

    assert worker.run_once().status == "released"

    cls = api.last("release_trial")["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "unsupported", False)


def test_a_classification_that_breaks_the_protocol_is_not_retried(api, builders, make_worker):
    answers = {
        "describe": DESCRIBE,
        "prepare": {},
        "run": RUN,
        "collect": {"outcome": PASS},
        "classify": {"kind": "maybe"},  # not a ClassKind
    }
    worker = make_worker(answers)
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](kind="raw")))

    assert worker.run_once().status == "committed"  # committed as infra, so the logs survive

    cls = api.last("commit_trial")["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "adapter-protocol", False)


def test_a_blank_classification_reason_breaks_the_protocol(api, builders, make_worker):
    """classify answering infra with a reason of only whitespace is -32013: committed as
    infra/adapter-protocol, not retried, instead of retrying under reason '   ' (R4 C54)."""
    answers = {
        "describe": DESCRIBE,
        "prepare": {},
        "run": RUN,
        "collect": {"outcome": PASS},
        "classify": {"kind": "infra", "reason": "   ", "retryable": True},
    }
    worker = make_worker(answers)
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](kind="raw")))

    assert worker.run_once().status == "committed"

    cls = api.last("commit_trial")["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "adapter-protocol", False)


def test_a_timed_out_run_is_committed_as_timeout(api, builders, make_worker, caplog):
    """An RPC adapter that answers run with timed_out: true and then collects a completed pass gets
    the built-in adapters' rule: status timeout, the pass kept only as reported.* (R4 C20)."""
    answers = {
        "describe": DESCRIBE,
        "prepare": {},
        "run": {"exit_code": None, "duration_s": 20.0, "timed_out": True},
        "collect": {"outcome": {**PASS, "metrics": {"steps": 3}}},
        "classify": {"kind": "ok"},
    }
    worker = make_worker(answers)
    worker.start()
    trial = builders["trial"](kind="raw")
    api.queue.append(builders["assignment"](trial))

    with caplog.at_level("WARNING"):
        assert worker.run_once().status == "committed"

    outcome = api.last("commit_trial")["outcome"]
    assert outcome.status is OutcomeStatus.TIMEOUT and outcome.passed is None and outcome.reward is None
    assert outcome.metrics == {
        "steps": 3,
        "reported.status": "completed",
        "reported.passed": True,
        "reported.reward": 1.0,
    }
    assert "timed_out: true but collect said completed" in (outcome.error or "")
    assert "run timed out but collect said completed" in caplog.text
    sent = [
        json.loads(line)
        for line in (_spool(worker, trial) / "adapter" / "rpc.jsonl").read_text().splitlines()
    ]
    classify = next(
        e["msg"] for e in sent if e["dir"] == "send" and e.get("msg", {}).get("method") == "classify"
    )
    assert classify["params"]["outcome"]["status"] == "timeout"  # classify sees what is committed


def test_a_timed_out_run_whose_collect_says_timeout_is_kept(api, builders, make_worker):
    answers = {
        "describe": DESCRIBE,
        "prepare": {},
        "run": {"exit_code": None, "duration_s": 20.0, "timed_out": True},
        "collect": {"outcome": {"status": "timeout", "error": "agent ran out of time"}},
        "classify": {"kind": "ok"},
    }
    worker = make_worker(answers)
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](kind="raw")))

    assert worker.run_once().status == "committed"

    outcome = api.last("commit_trial")["outcome"]
    assert outcome == Outcome(status=OutcomeStatus.TIMEOUT, error="agent ran out of time")


def test_a_cut_error_is_kept_in_outcome_extra(api, builders, make_worker):
    """An outcome still over the cap after its extras and metrics moved has its error cut to 1000
    characters; the full text goes to adapter/outcome-extra.json and the outcome says so (R3 C65)."""
    worker = make_worker()
    worker.start()
    program = (
        "import json, os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps("
        "{'status': 'completed', 'reward': 1.0, 'passed': True, 'error': '\\U0001F600' * 4096}))\n"
    )
    trial = builders["trial"](command=[PY, "-c", program])
    assignment = builders["assignment"](trial).model_copy(update={"outcome_max_bytes": 16 * 1024})
    api.queue.append(assignment)

    assert worker.run_once().status == "committed"

    outcome = api.last("commit_trial")["outcome"]
    assert len(outcome.model_dump_json().encode()) <= 16 * 1024
    assert outcome.error == "\U0001f600" * OUTCOME_ERROR_CUT
    assert outcome.model_extra["error_truncated"] is True and outcome.reward == 1.0
    member = json.loads((_spool(worker, trial) / OUTCOME_EXTRA_MEMBER).read_text())
    assert member["error"] == "\U0001f600" * 4096  # the whole error, bundled (and scrubbed)


def test_bound_outcome_spills_metrics_too_when_needed():
    small = Outcome(status=OutcomeStatus.COMPLETED, reward=1.0)
    assert bound_outcome(small, 64 * 1024) == (small, None)
    metrics = {f"m{i}": i for i in range(10_000)}
    outcome = Outcome(status=OutcomeStatus.COMPLETED, reward=0.5, metrics=metrics, note="n" * 100)
    bounded, spilled = bound_outcome(outcome, 16 * 1024)
    assert spilled is not None and spilled["metrics"] == metrics and spilled["extra"] == {"note": "n" * 100}
    assert bounded.metrics == {} and bounded.model_extra["metrics_truncated"] is True
    assert len(bounded.model_dump_json()) <= 16 * 1024 and bounded.reward == 0.5


def test_stopped_run_reported_keys_override_adapter_metrics(api, builders, make_worker):
    """R5-CH-6: after a timed_out run, an adapter's own metrics['reported.status'] ('timeout') won
    over what collect said ('completed'), contradicting the commit's error and suppressing the
    'stopped but reported completed' warning. What collect said is written over them now; the
    adapter's own values move to adapter.reported.*."""
    own = {"reported.status": "timeout", "reported.reward": 0.0, "reported.other": "x", "steps": 2}
    answers = {
        "describe": DESCRIBE,
        "prepare": {},
        "run": {"exit_code": None, "duration_s": 20.0, "timed_out": True},
        "collect": {"outcome": {**PASS, "metrics": own}},
        "classify": {"kind": "ok"},
    }
    worker = make_worker(answers)
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](kind="raw")))

    assert worker.run_once().status == "committed"

    outcome = api.last("commit_trial")["outcome"]
    assert outcome.status is OutcomeStatus.TIMEOUT
    assert outcome.metrics == {
        "steps": 2,
        "reported.other": "x",  # not one of the three the worker writes: left as it is
        "adapter.reported.status": "timeout",
        "adapter.reported.reward": 0.0,
        "reported.status": "completed",
        "reported.passed": True,
        "reported.reward": 1.0,
    }
    # collect's passed was None: the adapter's reported.passed still moves, never passes for collect's
    unset = stopped_run_outcome(Outcome(status=OutcomeStatus.COMPLETED, metrics={"reported.passed": True}))
    assert unset is not None and unset.metrics == {
        "adapter.reported.passed": True,
        "reported.status": "completed",
    }


def test_bound_outcome_keeps_reported_keys_when_metrics_spill():
    """R5-T2: a stopped outcome over the cap moved all its metrics to the bundle, reported.* with
    them, so the control plane's warning (which reads reported.status) was lost. The three small
    reported.* values stay on the outcome; a long string one moves with the rest."""
    metrics = {f"m{i}": i for i in range(10_000)}
    reported = {"reported.status": "completed", "reported.passed": True, "reported.reward": 1.0}
    stopped = Outcome(status=OutcomeStatus.TIMEOUT, metrics={**metrics, **reported})
    bounded, spilled = bound_outcome(stopped, 16 * 1024)
    assert spilled is not None and spilled["metrics"] == metrics
    assert bounded.metrics == reported and bounded.model_extra["metrics_truncated"] is True
    assert len(bounded.model_dump_json()) <= 16 * 1024
    long = Outcome(status=OutcomeStatus.TIMEOUT, metrics={**metrics, "reported.status": "c" * 100})
    bounded, spilled = bound_outcome(long, 16 * 1024)
    assert (
        bounded.metrics == {} and spilled is not None and spilled["metrics"]["reported.status"] == "c" * 100
    )


def test_a_blank_command_result_reason_ends_as_adapter_protocol(api, builders, make_worker):
    """R5-T3 at the worker: a command program's blank void reason is refused like an RPC adapter's
    (infra/adapter-protocol, not retried), never a VOID verdict without a reason."""
    worker = make_worker()
    worker.start()
    program = (
        "import json, os, pathlib\n"
        "out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR'])\n"
        "(out / 'result.json').write_text(json.dumps({'reward': 0.0, 'void': '   '}))\n"
    )
    api.queue.append(builders["assignment"](builders["trial"](command=[PY, "-c", program])))

    assert worker.run_once().status == "committed"

    commit = api.last("commit_trial")
    cls = commit["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "adapter-protocol", False)
    assert "result.json void reason is blank" in (commit["outcome"].error or "")


def test_an_adapters_own_reported_metrics_move_on_a_run_nobody_stopped(api, builders, make_worker):
    """Round-6 merge (C25 follow-up): reported.* is only ever the record of a stopped run. An RPC
    adapter whose run answer says neither timed_out nor cancelled and whose collect carries its own
    reported.* metrics has them moved to adapter.reported.*, as the command adapter does for its
    program, so the 'stopped but reported completed' warning never rests on them."""
    from nacra.control.service import _outcome_warnings

    own = {"reported.status": "completed", "reported.passed": True, "steps": 4}
    answers = {
        "describe": DESCRIBE,
        "prepare": {},
        "run": RUN,
        "collect": {"outcome": {"status": "timeout", "error": "the harness gave up", "metrics": own}},
        "classify": {"kind": "ok"},
    }
    worker = make_worker(answers)
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](kind="raw")))

    assert worker.run_once().status == "committed"

    outcome = api.last("commit_trial")["outcome"]
    assert outcome.status is OutcomeStatus.TIMEOUT and outcome.error == "the harness gave up"
    assert outcome.metrics == {
        "steps": 4,
        "adapter.reported.status": "completed",
        "adapter.reported.passed": True,
    }
    assert _outcome_warnings("tr_x", outcome) == []


def test_an_adapter_that_stopped_its_own_run_keeps_its_reported_metrics(api, builders, make_worker):
    """A run answered with timed_out: true whose collect already says timeout is the adapter's own
    record of a run it stopped: its reported.* metrics stay, and a reported completed still warns."""
    from nacra.control.service import _outcome_warnings

    own = {"reported.status": "completed", "reported.reward": 1.0}
    answers = {
        "describe": DESCRIBE,
        "prepare": {},
        "run": {"exit_code": None, "duration_s": 20.0, "timed_out": True},
        "collect": {"outcome": {"status": "timeout", "metrics": own}},
        "classify": {"kind": "ok"},
    }
    worker = make_worker(answers)
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](kind="raw")))

    assert worker.run_once().status == "committed"

    outcome = api.last("commit_trial")["outcome"]
    assert outcome.status is OutcomeStatus.TIMEOUT and outcome.metrics == own
    assert any("said completed" in w for w in _outcome_warnings("tr_x", outcome))


# ------------------------------------------------------- the logs of a failed prepare (item I3)

FAILING_PREPARE = """\
import json, sys
print("starting the environment server on port 0", file=sys.stderr, flush=True)
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "describe":
        reply = {"result": {"protocol": "nacra-adapter/1", "name": "raw", "version": "1"}}
    elif msg["method"] == "prepare":
        print("Traceback: the server exited with status 3", file=sys.stderr, flush=True)
        error = {"code": -32010, "message": "server did not start", "data": {"reason": "env-start"}}
        reply = {"error": error}
    else:
        reply = {"result": None}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], **reply}) + "\\n")
    sys.stdout.flush()
    if msg["method"] == "shutdown":
        break
"""


@pytest.mark.parametrize("supported", [True, False])
def test_a_failed_prepare_keeps_its_logs_in_a_release_bundle(
    api, builders, make_worker, bundler, monkeypatch, supported
):
    from nacra.core.api import FEATURES, Features

    if supported:
        api.features = lambda: Features(features=list(FEATURES))
    worker = make_worker()
    monkeypatch.setitem(worker.adapters.programs, "raw", [PY, "-c", FAILING_PREPARE])
    worker.start()
    trial = builders["trial"](kind="raw")
    api.queue.append(builders["assignment"](trial))
    report = worker.run_once()
    assert report.status == "released"
    release = api.last("release_trial")
    assert release["classification"].reason == "env-start" and release["classification"].retryable
    if not supported:  # an older control plane: the release as before, no bundle built
        assert "bundle" not in release and bundler.built == []
        return
    ref = release["bundle"]
    assert ref.trial == trial.id and ref.attempt == 1
    assert ref.digest in api.blobs  # uploaded before the release
    with tarfile.open(fileobj=io.BytesIO(api.blobs[ref.digest])) as tar:  # the fake builder's plain tar
        members = {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}
    assert b"server exited with status 3" in members["adapter/stderr.log"]
    assert "adapter/rpc.jsonl" in members and "classification.json" in members
    result = json.loads(members["result.json"])
    assert result["status"] == "error" and "env-start" in result["error"]
    assert release["op_id"] != make_release_op(trial)  # the bundle is part of the op_id


def make_release_op(trial) -> str:
    from nacra.core.ids import make_op_id

    return make_op_id("trial.release", trial.id, 1, 1, "infra", "env-start")
