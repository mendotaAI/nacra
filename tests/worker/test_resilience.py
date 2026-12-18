"""The worker keeps finished results through store and control-plane outages, reports every phase
before its terminal write, and hands back a trial its in-flight long-poll returned while draining."""

from __future__ import annotations

import errno
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

from nacra.adapters.factory import DefaultAdapterFactory
from nacra.adapters.process import ContainerReaper
from nacra.core.api import TrialAssignment
from nacra.core.errors import LeaseLost, NacraError, OpIdReused, Unavailable
from nacra.core.models import ClassKind, TrialPhase
from nacra.worker import LocalCredentialBroker, LocalHostProbe, Worker, WorkerOptions
from nacra.worker.loop import _LeasePolls

PY = sys.executable
AGENT = [PY, "agent.py"]


def _outage_class(base: type) -> type:
    class OutageAPI(base):  # type: ignore[misc, valid-type]
        """A ``FakeWorkerAPI`` that can be unreachable for a while, fail its store, or end leases."""

        def __init__(self) -> None:
            super().__init__()
            self.down_until = 0.0  # monotonic time until which every call fails with a transport error
            self.down_on: str | None = None  # start an outage of ``down_for`` seconds at this call
            self.down_for = 0.0
            self.store_down_until = 0.0
            self.store_fail_calls = 0  # transient store failures of upload_targets before it works
            self.commit_lease_lost = False
            self.committed = False
            self.ttl_s: float | None = None  # keep the lease TTL of the assignment on renewals
            self.disk_full = False  # the outage is nacrad's database refusing writes, not the network

        def _gate(self, name: str) -> None:
            now = time.monotonic()
            if self.down_on == name:
                self.down_on = None
                self.down_until = now + self.down_for
            if now < self.down_until and self.disk_full:
                raise Unavailable(  # what nacrad answers while it cannot write its database
                    "database",
                    "nacrad cannot write its database /home/nacra.db (SQLITE_FULL: database or disk "
                    "is full); the call was not applied",
                    reason="disk",
                    error="SQLITE_FULL: database or disk is full",
                )
            if now < self.down_until:
                raise Unavailable(  # what HttpControlClient raises for a request without an answer
                    "control-plane",
                    "cannot reach the control plane at http://test: ConnectError",
                    transport=True,
                )

        def heartbeat(self, trial, lease_id, epoch, phase=None, message=""):
            self._gate("heartbeat")
            if self.committed:
                raise LeaseLost(lease_id)  # the commit ended the lease
            lease = super().heartbeat(trial, lease_id, epoch, phase, message)
            if self.ttl_s is not None:
                lease = lease.model_copy(update={"ttl_s": self.ttl_s})
            return lease

        def upload_targets(self, trial, lease_id, epoch, objects):
            self._gate("upload_targets")
            if time.monotonic() < self.store_down_until or self.store_fail_calls > 0:
                self.store_fail_calls = max(0, self.store_fail_calls - 1)
                self._record("upload_targets_failed", trial=trial)
                raise NacraError("blob store 'local': exists 'cas/x' failed: Unexpected", store="local")
            return super().upload_targets(trial, lease_id, epoch, objects)

        def put_upload(self, target, data):
            self._gate("put_upload")
            return super().put_upload(target, data)

        def commit_trial(self, trial, lease_id, epoch, **kw):
            self._gate("commit_trial")
            if self.commit_lease_lost:
                self._record("commit_refused", trial=trial)
                raise LeaseLost(lease_id)
            result = super().commit_trial(trial, lease_id, epoch, **kw)
            self.committed = True
            return result

        def release_trial(self, trial, lease_id, epoch, classification, op_id, detail=None):
            self._gate("release_trial")
            return super().release_trial(trial, lease_id, epoch, classification, op_id, detail=detail)

    return OutageAPI


@pytest.fixture
def outage_api(api) -> Any:
    """The shared ``FakeWorkerAPI`` fake, extended with outages."""
    return _outage_class(type(api))()


@pytest.fixture
def make_worker(tmp_path, outage_api, scrubber, bundler, worker_environ):
    def make(**kw):
        def runner(argv, **_):
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        options = WorkerOptions(
            work_dir=tmp_path / "work",
            name="test-host",
            poll_timeout_s=0.05,
            probe_samples=1,
            retry_window_s=kw.pop("retry_window_s", 0.05),
            result_retry_s=kw.pop("result_retry_s", 30.0),
            retry_initial_s=0.05,
            max_backoff_s=0.1,
        )
        return Worker(
            outage_api,
            options=options,
            probe=LocalHostProbe("test-host", runtimes=(), fsync_rounds=2, write_bytes=0),
            broker=LocalCredentialBroker(base_dir=tmp_path / "creds", environ=worker_environ),
            adapters=DefaultAdapterFactory(tmp_path / "adapters", environ=worker_environ, kill_grace_s=2.0),
            scrubber=scrubber,
            bundler=bundler,
            reaper=ContainerReaper(["docker"], runner=runner),
        )

    return make


def _assignment(builders, trial, *, ttl_s: float = 75.0, heartbeat_s: float = 0.05) -> TrialAssignment:
    lease = builders["lease"](f"trial:{trial.id}", ttl_s=ttl_s)
    return TrialAssignment(
        trial=trial,
        lease=lease,
        heartbeat_s=heartbeat_s,
        credentials=[],
        task_archive=f"/v1/tasks/{trial.spec.task}/archive?version={trial.spec.task_version}",
    )


def test_a_store_outage_longer_than_the_retry_window_keeps_the_result(
    outage_api, builders, make_worker, bundler
):
    worker = make_worker()
    worker.start()
    outage_api.store_down_until = time.monotonic() + 1.0  # 20x the plain retry window
    outage_api.queue.append(_assignment(builders, builders["trial"](command=AGENT)))

    report = worker.run_once()

    assert report.status == "committed", report
    assert "release_trial" not in outage_api.names()
    assert outage_api.names().count("upload_targets_failed") >= 3
    assert len(bundler.built) == 1  # the agent ran once; its finished spool was kept and re-sent


def test_a_store_outage_past_the_result_window_releases_as_store_unavailable(
    outage_api, builders, make_worker
):
    worker = make_worker(result_retry_s=0.3)
    worker.start()
    outage_api.store_down_until = time.monotonic() + 60
    outage_api.queue.append(_assignment(builders, builders["trial"](command=AGENT)))

    report = worker.run_once()

    assert report.status == "released"
    cls = outage_api.last("release_trial")["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "store-unavailable", True)


@pytest.mark.parametrize("disk_full", [False, True], ids=["unreachable", "database-refuses-writes"])
def test_a_control_plane_outage_past_the_ttl_after_the_run_still_commits(
    outage_api, builders, make_worker, caplog, disk_full
):
    """Also when nacrad answers ``unavailable`` (its database refuses writes, R6-CH-1) for longer
    than a TTL: the worker keeps the finished result and commits it once writes work again."""
    worker = make_worker()
    worker.start()
    outage_api.disk_full = disk_full
    outage_api.ttl_s = 0.3
    outage_api.down_on, outage_api.down_for = "upload_targets", 1.0  # starts once the result exists
    outage_api.queue.append(_assignment(builders, builders["trial"](command=AGENT), ttl_s=0.3))

    with caplog.at_level("INFO", logger="nacra.worker"):
        report = worker.run_once()

    assert report.status == "committed", report
    assert "no lease renewal" in caplog.text  # the worker fenced itself meanwhile ...
    assert "release_trial" not in outage_api.names()  # ... and the control plane accepted the result


def test_a_finished_result_refused_after_the_outage_is_discarded(outage_api, builders, make_worker):
    worker = make_worker()
    worker.start()
    outage_api.ttl_s = 0.3
    outage_api.down_on, outage_api.down_for = "upload_targets", 1.0
    outage_api.commit_lease_lost = True  # the lease expired meanwhile and the trial was requeued
    outage_api.queue.append(_assignment(builders, builders["trial"](command=AGENT), ttl_s=0.3))

    report = worker.run_once()

    assert report.status == "lost"
    assert "commit_refused" in outage_api.names()
    assert "release_trial" not in outage_api.names()


def test_a_fenced_running_trial_is_stopped_and_released_after_reconnecting(
    tmp_path, outage_api, builders, make_worker
):
    import os

    worker = make_worker()
    worker.start()
    outage_api.ttl_s = 0.3
    pid_file = tmp_path / "agent.pid"
    trial = builders["trial"](command=AGENT, env={"TOY_MODE": "sleep", "TOY_PID_FILE": str(pid_file)})
    outage_api.queue.append(_assignment(builders, trial, ttl_s=0.3))

    def go_down_when_running():
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not pid_file.exists():
            time.sleep(0.02)
        outage_api.down_until = time.monotonic() + 1.0

    threading.Thread(target=go_down_when_running, daemon=True).start()
    t0 = time.monotonic()
    report = worker.run_once()

    assert report.status == "released" and time.monotonic() - t0 < 20
    cls = outage_api.last("release_trial")["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "worker-fenced", True)
    assert "commit_trial" not in outage_api.names()
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text()), 0)


def test_every_phase_reaches_the_control_plane_before_the_commit(outage_api, builders, make_worker, caplog):
    worker = make_worker()
    worker.start()
    outage_api.queue.append(_assignment(builders, builders["trial"](command=AGENT), heartbeat_s=0.01))

    with caplog.at_level("INFO"):
        report = worker.run_once()

    assert report.status == "committed"
    assert outage_api.phases == list(TrialPhase)  # all 7, in order
    assert "lease lost" not in caplog.text  # heartbeats refused after the commit stay quiet


def test_a_trial_leased_while_draining_is_handed_back_unstarted(outage_api, builders, make_worker):
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=AGENT)
    original = outage_api.lease_trial

    def lease_then_drain(host, free_slots=1, timeout_s=30, op_id=None):
        worker.stop(drain=True)  # the drain signal arrives while this long-poll is in flight
        outage_api.queue.append(_assignment(builders, trial))
        return original(host, free_slots, timeout_s, op_id)

    outage_api.lease_trial = lease_then_drain  # type: ignore[method-assign]
    reports = worker.run()

    assert [r.status for r in reports] == ["released"]
    cls = outage_api.last("release_trial")["classification"]
    assert (cls.reason, cls.retryable) == ("worker-shutdown", True)
    assert "task_archive" not in outage_api.names()  # the adapter never started


def test_a_stalled_upload_put_fails_after_upload_stall_s_instead_of_hanging(stalling_backend, caplog):
    from nacra.control.client import HttpControlClient
    from nacra.core.bundle import UploadKind, UploadTarget
    from nacra.core.ids import digest_bytes

    backend = stalling_backend(stall=2)
    client = HttpControlClient("http://127.0.0.1:9", "sk-test-FAKE-worker-token", upload_stall_s=0.3)
    # a small object waits for an answer that never comes; a large one blocks writing
    for payload in (b"small bundle", b"x" * (32 << 20)):
        target = UploadTarget(kind=UploadKind.BUNDLE, digest=digest_bytes(payload), key="k", url=backend.url)
        t0 = time.monotonic()
        with caplog.at_level("WARNING", logger="nacra"), pytest.raises(NacraError) as err:
            client.put_upload(target, payload)
        assert time.monotonic() - t0 < 10
        assert err.value.http_status >= 500 and err.value.details["transport"] is True  # transient
        assert "stalled" in err.value.message and "FAKE-sig" not in err.value.message
    assert caplog.text.count("made no progress for 0.3s") == 2
    third = UploadTarget(kind=UploadKind.BUNDLE, digest=digest_bytes(b"third"), key="k", url=backend.url)
    client.put_upload(third, b"third")  # the backend answers again
    assert backend.bodies == [b"third"]


def test_a_stalled_presigned_put_times_out_and_is_retried(
    outage_api, builders, make_worker, stalling_backend, caplog
):
    from nacra.control.client import HttpControlClient

    backend = stalling_backend(stall=1)
    client = HttpControlClient("http://127.0.0.1:9", "sk-test-FAKE-worker-token", upload_stall_s=0.3)
    targets, record = outage_api.upload_targets, outage_api.put_upload

    def presigned_targets(trial, lease_id, epoch, objects):
        return [t.model_copy(update={"url": backend.url}) for t in targets(trial, lease_id, epoch, objects)]

    def put_presigned(target, data):
        raw = data if isinstance(data, bytes) else data.read()
        client.put_upload(target, raw)  # the real PUT, with its stall limit
        record(target, raw)  # what the fake keeps of the upload

    outage_api.upload_targets = presigned_targets  # type: ignore[method-assign]
    outage_api.put_upload = put_presigned  # type: ignore[method-assign]
    worker = make_worker()
    worker.start()
    outage_api.queue.append(_assignment(builders, builders["trial"](command=AGENT)))

    t0 = time.monotonic()
    with caplog.at_level("INFO", logger="nacra"):
        report = worker.run_once()

    assert report.status == "committed", report
    assert time.monotonic() - t0 < 30
    assert backend.connections >= 2 and backend.bodies  # the stalled PUT was sent again
    own = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("nacra"))
    assert "stalled" in own and "retrying" in own and "FAKE-sig" not in own


def test_a_lease_poll_answered_after_the_worker_gave_up_is_replayed_on_retry(
    outage_api, builders, make_worker
):
    """r6-soak-2: the control plane leases a trial to a poll whose answer never reaches the worker
    (a read timeout while it stalled). The worker sends that poll again under the same op_id, gets
    the lease granted to it back and runs the trial; its next poll has an op_id of its own."""
    assignment = _assignment(builders, builders["trial"](command=AGENT))
    granted: dict[str, TrialAssignment] = {}
    sent: list[str | None] = []

    def lease_trial(host, free_slots=1, timeout_s=30, op_id=None, load=None):
        sent.append(op_id)
        if op_id in granted:  # the same poll: the lease granted to it, which nobody renewed yet
            return granted[op_id]
        if len(sent) == 1:  # granted, but the answer is lost
            granted[op_id] = assignment
            raise Unavailable(
                "control-plane",
                "the control plane at http://test did not answer within 20 s (ReadTimeout); the "
                "request may have been applied",
                transport=True,
            )
        return None

    outage_api.lease_trial = lease_trial
    worker = make_worker()
    worker.start()

    reports = worker.run(max_trials=1)

    assert [r.status for r in reports] == ["committed"]
    assert sent[0] is not None and sent[0].startswith("trial.lease:")
    assert sent[1] == sent[0]  # the retry is the same poll
    polls = _LeasePolls("run", 0)
    worker.lease_once(0, polls=polls)
    assert sent[2] not in (None, sent[0])  # a new poll of another run: its own op_id

    def refused(host, free_slots=1, timeout_s=30, op_id=None):
        sent.append(op_id)
        raise OpIdReused(op_id, "op_id used for another host")

    outage_api.lease_trial = refused
    for _ in range(2):
        with pytest.raises(OpIdReused):
            worker.lease_once(0, polls=polls)
    assert len({sent[2], sent[3], sent[4]}) == 3  # a refusal is an answer: the next poll is new


def test_a_terminal_write_retries_as_soon_as_a_heartbeat_succeeds(outage_api, builders, make_worker):
    worker = make_worker()
    worker.options.retry_initial_s = worker.options.max_backoff_s = 5.0  # a long backoff
    worker.start()
    outage_api.down_on, outage_api.down_for = "commit_trial", 3600.0  # until the test lifts it
    trial = builders["trial"](command=AGENT)
    outage_api.queue.append(_assignment(builders, trial, heartbeat_s=5.0))
    reports: list[Any] = []
    runner = threading.Thread(target=lambda: reports.append(worker.run_once()), daemon=True)
    runner.start()
    deadline = time.monotonic() + 30
    while outage_api.down_on is not None and time.monotonic() < deadline:  # the first commit failed
        time.sleep(0.01)
    time.sleep(0.2)  # the commit now waits out its 5 s backoff
    heartbeat = worker._active[trial.id].heartbeat
    heartbeat.beat()  # fails: the control plane is still out
    outage_api.down_until = 0.0
    lifted = time.monotonic()
    heartbeat.beat()  # the first renewal after the outage

    runner.join(timeout=30)
    assert reports and reports[0].status == "committed", reports
    assert time.monotonic() - lifted < 2.5  # retried at once, not after the 5 s backoff
    assert outage_api.names().count("commit_trial") == 1


def _closed_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_upload_transport_errors_are_unavailable(stalling_backend, caplog):
    """An upload PUT that gets no answer is Unavailable with transport, like every other call: the
    control plane's component through nacrad, the blob store's for a presigned URL, whose host is
    named but never its signed path or query (R4 C30)."""
    from nacra.control.client import TRANSPORT_COMPONENT, HttpControlClient
    from nacra.core.bundle import UploadKind, UploadTarget
    from nacra.core.ids import digest_bytes

    port = _closed_port()
    client = HttpControlClient(f"http://127.0.0.1:{port}", "sk-test-FAKE-worker-token", upload_stall_s=0.3)
    digest = digest_bytes(b"bundle")
    through = UploadTarget(kind=UploadKind.BUNDLE, digest=digest, key="k", url="/v1/uploads/tok")
    with pytest.raises(Unavailable) as err:
        client.put_upload(through, b"bundle")
    assert err.value.details["component"] == TRANSPORT_COMPONENT and err.value.details["transport"] is True
    assert err.value.message == f"cannot reach the control plane at http://127.0.0.1:{port}: ConnectError"
    assert "start the control plane" in err.value.details["fix"]

    signed = f"http://127.0.0.1:{port}/cas/x?X-Amz-Signature=FAKE-sig"
    presigned = UploadTarget(kind=UploadKind.CAS, digest=digest, key="cas/x", url=signed)
    with pytest.raises(Unavailable) as err:
        client.put_upload(presigned, b"bundle")
    assert (err.value.details["component"], err.value.details["transport"]) == ("blobs", True)
    assert f"store backend at http://127.0.0.1:{port} (presigned URL)" in err.value.message
    assert "ConnectError" in err.value.message and "FAKE-sig" not in str(err.value.to_dict())

    backend = stalling_backend(stall=1)
    stalled = presigned.model_copy(update={"url": backend.url})
    with caplog.at_level("WARNING", logger="nacra"), pytest.raises(Unavailable) as err:
        client.put_upload(stalled, b"bundle")
    assert err.value.details["component"] == "blobs" and "made no progress for 0.3s" in err.value.message
    assert "FAKE-sig" not in str(err.value.to_dict()) and "FAKE-sig" not in caplog.text


def test_an_unreachable_presigned_backend_releases_as_store_unavailable(outage_api, builders, make_worker):
    from nacra.control.client import HttpControlClient

    port = _closed_port()
    client = HttpControlClient("http://127.0.0.1:9", "sk-test-FAKE-worker-token", upload_stall_s=0.3)
    targets = outage_api.upload_targets
    signed = f"http://127.0.0.1:{port}/b?X-Amz-Signature=FAKE-sig"

    def presigned_targets(trial, lease_id, epoch, objects):
        return [t.model_copy(update={"url": signed}) for t in targets(trial, lease_id, epoch, objects)]

    outage_api.upload_targets = presigned_targets  # type: ignore[method-assign]
    outage_api.put_upload = lambda target, data: client.put_upload(target, data)  # type: ignore[method-assign]
    worker = make_worker(result_retry_s=0.3)
    worker.start()
    outage_api.queue.append(_assignment(builders, builders["trial"](command=AGENT)))

    report = worker.run_once()

    assert report.status == "released"
    release = outage_api.last("release_trial")
    cls = release["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "store-unavailable", True)
    assert "presigned URL" in release["detail"] and "FAKE-sig" not in release["detail"]


@pytest.mark.parametrize(
    ("code", "name"), [(errno.EFBIG, "EFBIG (File too large)"), (errno.ENOSPC, "ENOSPC (No space left")]
)
def test_a_full_work_dir_is_a_host_local_release_with_errno(
    outage_api, builders, make_worker, bundler, monkeypatch, code, name
):
    """A worker that cannot write its bundle (disk full, file-size rlimit) releases work-dir-full,
    a host-local release, with the errno and the step in the detail, not worker-error 'OSError' (R4 C34)."""
    import os

    def full(*_a, **_k):
        raise OSError(code, os.strerror(code), "/work/trials/tr_x/a1/bundle/bundle.tar.zst")

    monkeypatch.setattr(bundler, "build", full)
    worker = make_worker()
    worker.start()
    outage_api.queue.append(_assignment(builders, builders["trial"](command=AGENT)))

    report = worker.run_once()

    assert report.status == "released"
    release = outage_api.last("release_trial")
    cls = release["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "work-dir-full", True)
    assert (
        release["detail"].startswith(f"OSError {name}")
        and "building the bundle in the work dir" in release["detail"]
    )
    assert "bundle.tar.zst" not in release["detail"]  # never a file name


# the trial's program moves its attempt directory away while it runs, as moving a home that holds
# the work dir does (README, Backup and restore), or removes all of it (its read-only task copy
# too): its result.json has nowhere to go
MOVE_AWAY = (
    "import os, pathlib, shutil, sys\n"
    "attempt = pathlib.Path(os.environ['NACRA_OUTPUT_DIR']).parents[1]\n"
    "if sys.argv[1] == 'move':\n"
    "    os.rename(attempt, attempt.with_name('moved-away'))\n"
    "else:\n"
    "    for root, _dirs, _files in os.walk(attempt):\n"
    "        os.chmod(root, 0o755)\n"
    "    shutil.rmtree(attempt)\n"
)


@pytest.mark.parametrize("how", ["move", "remove"])
def test_a_vanished_spool_is_released_uncounted(outage_api, builders, make_worker, tmp_path, how):
    """R5 C12: an attempt whose directory was moved or removed while the trial ran lost its output;
    the worker releases it as infra/work-dir-gone, a host-local release (no attempt used), instead
    of committing the command adapter's infra/no-result, which used up an attempt."""
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=[PY, "-c", MOVE_AWAY, how])
    outage_api.queue.append(_assignment(builders, trial))

    report = worker.run_once()

    assert report.status == "released"
    assert "commit_trial" not in outage_api.names() and "upload_targets" not in outage_api.names()
    release = outage_api.last("release_trial")
    cls = release["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "work-dir-gone", True)
    assert "was moved or removed while the trial ran" in release["detail"]
    # what the worker wrote at the old path afterwards (the adapter's run.json) is cleaned up
    assert not (tmp_path / "work" / "trials" / trial.id / f"a{trial.attempt}").exists()


def test_a_trial_that_writes_no_result_in_its_own_directory_still_commits_no_result(
    outage_api, builders, make_worker
):
    """The work-dir-gone check is about the attempt directory only: a program that just writes no
    result.json still commits infra/no-result."""
    worker = make_worker()
    worker.start()
    outage_api.queue.append(_assignment(builders, builders["trial"](command=[PY, "-c", "pass"])))

    report = worker.run_once()

    assert report.status == "committed"
    assert outage_api.last("commit_trial")["classification"].reason == "no-result"


# the trial's own cleanup removes every file it can reach in its attempt directory, as a careless
# `rm ../*` from its scratch directory would
CLEAN_UP_PARENT = (
    "import os, pathlib\n"
    "attempt = pathlib.Path(os.environ['NACRA_OUTPUT_DIR']).parents[1]\n"
    "for entry in attempt.iterdir():\n"
    "    if entry.is_file():\n"
    "        entry.unlink()\n"
)


def test_files_a_trial_removes_in_its_attempt_directory_do_not_make_it_gone(
    outage_api, builders, make_worker
):
    """R5 review: work-dir-gone (not counted) was decided by a token file in the attempt directory,
    which the trial's own program could remove, so a failing trial was rerun for free. The worker
    now judges the directory's identity, held open: the trial's no-result commits and counts."""
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=[PY, "-c", CLEAN_UP_PARENT])
    outage_api.queue.append(_assignment(builders, trial))

    report = worker.run_once()

    assert report.status == "committed"
    assert outage_api.last("commit_trial")["classification"].reason == "no-result"
    assert "release_trial" not in outage_api.names()


def test_other_os_errors_name_their_errno(outage_api, builders, make_worker, bundler, monkeypatch):
    def denied(*_a, **_k):
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(bundler, "build", denied)
    worker = make_worker()
    worker.start()
    outage_api.queue.append(_assignment(builders, builders["trial"](command=AGENT)))

    assert worker.run_once().status == "released"
    release = outage_api.last("release_trial")
    assert (release["classification"].reason, release["classification"].retryable) == ("worker-error", True)
    assert release["detail"].startswith("PermissionError EACCES (Permission denied) building the bundle")
