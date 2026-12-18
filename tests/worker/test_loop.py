from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from nacra.adapters.factory import DefaultAdapterFactory
from nacra.adapters.process import ContainerReaper
from nacra.control.service import HOST_LOCAL_RELEASES
from nacra.core.bundle import UploadKind
from nacra.core.errors import Conflict, RequestTimeout, Unauthorized
from nacra.core.ids import make_op_id
from nacra.core.models import ClassKind, TrialPhase
from nacra.worker import LocalCredentialBroker, LocalHostProbe, Worker, WorkerOptions
from nacra.worker.loop import UNAUTHORIZED_LIMIT
from nacra.worker.ports import LoopbackPorts

PY = sys.executable
AGENT = [PY, "agent.py"]  # agent.py ships in the toy task; the command runs in the task dir


@pytest.fixture
def make_worker(tmp_path, api, scrubber, bundler, worker_environ):
    def make(**kw):
        calls: list[list[str]] = []

        def runner(argv, **_):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        ports = kw.pop("loopback_ports", None)
        lock_dir = kw.pop("loopback_lock_dir", tmp_path / "port-locks")
        if ports and not lock_dir.exists():
            # lock files an earlier run left (old): a pool no longer dates back the ones it creates,
            # so a first claim of a new one waits out the fresh-file grace (round 11 review)
            lock_dir.mkdir(mode=0o700)
            for port in ports:
                (lock_dir / f"port-{port}.lock").touch(mode=0o600)
                os.utime(lock_dir / f"port-{port}.lock", times=(0, 0))
        options = WorkerOptions(
            work_dir=tmp_path / "work",
            name="test-host",
            slots=kw.pop("slots", 1),
            poll_timeout_s=0.05,
            probe_samples=1,
            retry_window_s=kw.pop("retry_window_s", 5.0),
            result_retry_s=kw.pop("result_retry_s", WorkerOptions.result_retry_s),
            cas_threshold=kw.pop("cas_threshold", 1 << 20),
            keep_spool=kw.pop("keep_spool", False),
            loopback_ports=ports,
            # not the shared /tmp default: lock files other test runs just created would wait out
            # the fresh-file grace (round 11, C02)
            loopback_lock_dir=lock_dir,
        )
        worker = Worker(
            api,
            options=options,
            probe=LocalHostProbe("test-host", runtimes=(), fsync_rounds=2, write_bytes=0),
            broker=LocalCredentialBroker(base_dir=tmp_path / "creds", environ=worker_environ),
            adapters=DefaultAdapterFactory(tmp_path / "adapters", environ=worker_environ, kill_grace_s=2.0),
            scrubber=scrubber,
            bundler=bundler,
            reaper=ContainerReaper(["docker"], runner=runner),
            **kw,
        )
        worker.reaper_calls = calls  # type: ignore[attr-defined]
        return worker

    return make


def _no_trial_dirs(worker: Worker) -> bool:
    return not any((worker.work_dir / "trials").iterdir())


def test_register_uses_a_derived_op_id(api, make_worker):
    worker = make_worker()
    host = worker.start()
    call = api.last("register_host")
    facts = call["facts"]
    assert call["op_id"] == make_op_id("host.register", "test-host", facts.digest())
    assert host.id == api.host.id and facts.host == "test-host"


def test_happy_path_commits_uploads_and_prunes(tmp_path, api, builders, make_worker, bundler):
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=AGENT, env={"TOY_MODE": "pass"})
    source = tmp_path / "user-secrets" / "settings.json"
    source.parent.mkdir()
    source.write_text('{"oauth": {"accessToken": "sk-test-FAKE-oauth-access-000000"}}')
    creds = [builders["credential_lease"](), builders["file_credential_lease"](source)]
    api.queue.append(builders["assignment"](trial, credentials=creds))

    report = worker.run_once()

    assert report is not None and report.status == "committed", report
    commit = api.last("commit_trial")
    assert commit["op_id"].startswith("trial.commit:")
    assert commit["classification"].kind is ClassKind.OK
    outcome = commit["outcome"]
    assert outcome.reward == 1.0 and outcome.passed is True
    assert outcome.metrics["key_present"] is True  # the leased credential reached the program
    assert outcome.metrics["worker_token_present"] is False  # the worker's own token did not
    assert outcome.metrics["cred_file_readable"] is True
    assert outcome.metrics["cred_file_writable"] is False  # read-only for the trial
    assert commit["facts_digest"] == worker.facts.digest()
    assert commit["bundle"].attempt == 1 and commit["bundle"].trial == trial.id
    uploaded = {kw["kind"] for n, kw in api.calls if n == "put_upload"}
    assert uploaded == {UploadKind.BUNDLE, UploadKind.INDEX, UploadKind.RESULT}
    # the phases were reported in order (the first beat carries STAGING; a phase the trial left before
    # the heartbeat thread woke may be reported late, and the last one may end before it is reported)
    order = list(TrialPhase)
    reported = [p for p in api.phases if p is not None]
    assert reported[0] is TrialPhase.STAGING
    assert reported == sorted(reported, key=order.index)
    # the bundle source had the documented layout
    _, src = bundler.built[0]
    assert src.name == "spool"
    # spool pruned, credential dir wiped
    assert _no_trial_dirs(worker)
    assert not any((tmp_path / "creds").iterdir())
    # containers were cleaned by exact label
    assert ["docker", "ps", "-aq", "--filter", f"label=nacra.trial={trial.id}"] in worker.reaper_calls


def test_spool_layout_and_keep_spool(api, builders, make_worker):
    worker = make_worker(keep_spool=True)
    worker.start()
    trial = builders["trial"](command=AGENT)
    api.queue.append(builders["assignment"](trial))
    assert worker.run_once().status == "committed"
    spool = worker.work_dir / "trials" / trial.id / "a1" / "spool"
    names = sorted(p.relative_to(spool).as_posix() for p in spool.rglob("*") if p.is_file())
    for expected in (
        "trial.json",
        "facts.json",
        "result.json",
        "classification.json",
        "output/result.json",
        "adapter/stderr.log",
        "adapter/describe.json",
        "adapter/prepare.json",
    ):
        assert expected in names
    snapshot = json.loads((spool / "trial.json").read_text())
    assert (
        snapshot["id"] == trial.id
        and snapshot["lease_epoch"] == 1
        and snapshot["launched_by"]["user"] == "alice"
    )
    task_dir = worker.work_dir / "trials" / trial.id / "a1" / "task"
    assert not os.access(task_dir, os.W_OK)  # staged read-only


def test_leaked_secret_quarantines_and_is_never_uploaded(api, builders, make_worker):
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=AGENT, env={"TOY_MODE": "leak"})
    api.queue.append(builders["assignment"](trial, credentials=[builders["credential_lease"]()]))

    report = worker.run_once()

    assert report.status == "quarantined"
    assert "put_upload" not in api.names() and "commit_trial" not in api.names()
    scrub = api.last("quarantine_trial")["scrub"]
    assert not scrub.clean
    assert {f.path for f in scrub.findings} == {"output/transcript.txt"}
    assert "sk-test-FAKE" not in scrub.model_dump_json()  # findings never carry the value
    qdir = worker.work_dir / "quarantine" / trial.id / "a1"
    assert (qdir / "output" / "transcript.txt").is_file()
    assert stat.S_IMODE((worker.work_dir / "quarantine").stat().st_mode) == 0o700
    assert stat.S_IMODE(qdir.stat().st_mode) == 0o700
    assert _no_trial_dirs(worker)


def test_cas_objects_already_stored_are_skipped(api, builders, make_worker):
    worker = make_worker(cas_threshold=1024)
    worker.start()
    trial = builders["trial"](command=AGENT, env={"TOY_MODE": "big"})
    from nacra.core.ids import digest_bytes

    api.existing.add(digest_bytes(b"x" * 4096))
    api.queue.append(builders["assignment"](trial))
    assert worker.run_once().status == "committed"
    commit = api.last("commit_trial")
    assert digest_bytes(b"x" * 4096) in commit["bundle"].cas
    uploaded = {kw["digest"] for n, kw in api.calls if n == "put_upload"}
    assert digest_bytes(b"x" * 4096) not in uploaded  # the store already had it (CAS dedupe)
    assert commit["bundle"].digest in uploaded


def test_a_cas_member_that_grows_during_its_upload_is_not_read_past_its_size(api, builders, make_worker):
    """Round 11 review (C03): the CAS upload streamed the spool member to EOF, so bytes a writer
    appended after the checks were read and sent (to a presigned backend, before the commit's
    verification refused them). The upload now reads exactly the checked size: the file that grew
    ends it with OutputChanged before a byte past it is read, and the attempt is released as
    output-changed with nothing committed."""
    from nacra.core.bundle import UploadKind
    from nacra.core.ids import digest_bytes

    worker = make_worker(cas_threshold=1024, result_retry_s=2.0)  # a retried upload fails the test fast
    worker.start()
    real = api.put_upload
    read: list[int] = []

    def growing(target, data):
        if target.kind is not UploadKind.CAS or data.member != "output/blob.bin":
            return real(target, data)
        assert data.content_length == 4096
        member = next((worker.work_dir).rglob("blob.bin"))
        with member.open("ab") as f:
            f.write(b"SECRET-APPENDED" * 100)
        try:
            while chunk := data.read(1000):
                read.append(len(chunk))
        finally:
            read.append(-1)

    api.put_upload = growing
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT, env={"TOY_MODE": "big"})))
    report = worker.run_once()
    assert report.status == "released" and report.classification.reason == "output-changed"
    assert sum(n for n in read if n > 0) < 4096 and read[-1] == -1  # the last bytes were never returned
    assert "commit_trial" not in api.names() and digest_bytes(b"x" * 4096) not in api.blobs
    assert "output/blob.bin" in api.last("release_trial")["detail"]


def test_quota_is_committed_as_infra(api, builders, make_worker):
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=AGENT, env={"TOY_MODE": "quota"}, options={"quota_patterns": True})
    api.queue.append(builders["assignment"](trial))
    assert worker.run_once().status == "committed"
    cls = api.last("commit_trial")["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "quota", True)
    assert cls.account_cooldown_until is not None


def test_quota_text_on_stderr_counts_only_when_the_arm_opts_in(api, builders, make_worker):
    # A task's own output may say "429"; by default it is a genuine result, never hidden as INFRA.
    worker = make_worker()
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT, env={"TOY_MODE": "quota"})))
    assert worker.run_once().status == "committed"
    assert api.last("commit_trial")["classification"].kind is ClassKind.OK


def test_prepare_failure_releases_the_trial(api, builders, make_worker):
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=["no-such-program-anywhere"])
    api.queue.append(builders["assignment"](trial))
    report = worker.run_once()
    assert report.status == "released"
    release = api.last("release_trial")
    assert (release["classification"].reason, release["classification"].retryable) == ("prepare-failed", True)
    assert release["op_id"].startswith("trial.release:")
    assert "commit_trial" not in api.names()
    assert _no_trial_dirs(worker)


def test_an_env_value_no_exec_can_take_is_released_not_retried(api, builders, make_worker):
    """A stored spec from before arms refused them: a NUL byte or an over-long KEY=VALUE fails every
    attempt alike, so the attempt is released infra/invalid-env (not retried), never as a retryable
    worker-error, and the detail names the key, not the value (R4 C33)."""
    worker = make_worker()
    worker.start()
    for env in ({"CHAOS_NUL": "a\0b"}, {"CHAOS_BIG": "x" * 140_000}):
        trial = builders["trial"](command=AGENT, env=env)
        api.queue.append(builders["assignment"](trial))
        assert worker.run_once().status == "released"
        release = api.last("release_trial")
        cls = release["classification"]
        assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "invalid-env", False)
        (key,) = env
        assert release["detail"].startswith(f"env {key} ") and "xxxx" not in release["detail"]
    assert "commit_trial" not in api.names()


def test_cross_user_credential_is_refused(tmp_path, api, builders, make_worker):
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=AGENT, user="alice")
    api.queue.append(builders["assignment"](trial, credentials=[builders["credential_lease"](owner="bob")]))
    report = worker.run_once()
    assert report.status == "released"
    cls = api.last("release_trial")["classification"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "credential-refused", False)
    assert report.detail == "core.account.owner"
    assert not (tmp_path / "creds").exists() or not any((tmp_path / "creds").iterdir())


def test_missing_credential_on_this_host_is_retryable(api, builders, make_worker):
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=AGENT)
    api.queue.append(
        builders["assignment"](trial, credentials=[builders["credential_lease"](locator="NOT_EXPORTED")])
    )
    worker.run_once()
    cls = api.last("release_trial")["classification"]
    assert (cls.reason, cls.retryable) == ("credential-unavailable", True)


def test_lost_lease_kills_the_trial_and_writes_nothing(tmp_path, api, builders, make_worker):
    worker = make_worker()
    worker.start()
    pid_file = tmp_path / "agent.pid"
    trial = builders["trial"](command=AGENT, env={"TOY_MODE": "sleep", "TOY_PID_FILE": str(pid_file)})
    api.queue.append(builders["assignment"](trial, heartbeat_s=0.1))

    def lose_when_running():
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not pid_file.exists():
            time.sleep(0.05)
        api.lose_lease_after = api.heartbeats + 1

    threading.Thread(target=lose_when_running, daemon=True).start()
    t0 = time.monotonic()
    report = worker.run_once()
    assert report.status == "lost"
    assert time.monotonic() - t0 < 20
    for name in ("commit_trial", "release_trial", "quarantine_trial", "put_upload"):
        assert name not in api.names()
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text()), 0)
    assert _no_trial_dirs(worker)
    assert any(c[:2] == ["docker", "ps"] for c in worker.reaper_calls)


def test_transient_commit_errors_retry_with_the_same_op_id(api, builders, make_worker):
    worker = make_worker()
    worker.start()
    api.fail_commits = 2
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
    assert worker.run_once().status == "committed"
    op_ids = [kw["op_id"] for n, kw in api.calls if n == "commit_trial"]
    assert len(op_ids) == 3 and len(set(op_ids)) == 1


def test_a_commit_answered_408_is_sent_again_with_the_same_op_id(api, builders, make_worker):
    """R7 G3 follow-up: nacrad answers a body that stalled (``limits.request_body_timeout_s``) or
    took too long (``limits.request_body_total_s``) with HTTP 408 ``RequestTimeout``. Nothing was
    done with it, so the worker sends the commit again under the same op_id within its patient
    window, like a transport error, instead of taking the 4xx as final and releasing the attempt
    as a worker error. Another 4xx still ends the retries (tests/worker/test_commit_refusals.py)."""
    worker = make_worker()
    worker.start()
    api.commit_errors = [
        RequestTimeout("the body stopped coming", limit="limits.request_body_timeout_s", received=4096),
        RequestTimeout("the request body took too long", limit="limits.request_body_total_s", received=8192),
    ]
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
    assert worker.run_once().status == "committed"
    op_ids = [kw["op_id"] for n, kw in api.calls if n == "commit_trial"]
    assert len(op_ids) == 3 and len(set(op_ids)) == 1
    assert "release_trial" not in api.names()


def test_shutdown_cancels_and_releases(tmp_path, api, builders, make_worker):
    worker = make_worker()
    worker.start()
    pid_file = tmp_path / "agent.pid"
    trial = builders["trial"](command=AGENT, env={"TOY_MODE": "sleep", "TOY_PID_FILE": str(pid_file)})
    api.queue.append(builders["assignment"](trial))

    def stop_when_running():
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not pid_file.exists():
            time.sleep(0.05)
        worker.stop(drain=False)

    threading.Thread(target=stop_when_running, daemon=True).start()
    report = worker.run_once()
    assert report.status == "released"
    cls = api.last("release_trial")["classification"]
    assert (cls.reason, cls.retryable) == ("worker-shutdown", True)


def test_run_loop_processes_until_idle(api, builders, make_worker):
    worker = make_worker(slots=2)
    for _ in range(3):
        api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
    reports = worker.run(stop_when_idle=True)
    assert sorted(r.status for r in reports) == ["committed"] * 3
    assert len([n for n in api.names() if n == "commit_trial"]) == 3


HOLDER_PY = """\
import json, os, pathlib, time
share = pathlib.Path(os.environ["SHARE"])
tmp = share / "holder.pid.tmp"
tmp.write_text(str(os.getpid()))
tmp.rename(share / "holder.pid")
deadline = time.monotonic() + 20
while not (share / "read").exists() and time.monotonic() < deadline:
    time.sleep(0.02)
out = pathlib.Path(os.environ["NACRA_OUTPUT_DIR"])
(out / "result.json").write_text(json.dumps({"status": "completed", "reward": 1.0, "passed": True}))
"""

READER_PY = """\
import json, os, pathlib, time
share = pathlib.Path(os.environ["SHARE"])
deadline = time.monotonic() + 20
while not (share / "holder.pid").exists() and time.monotonic() < deadline:
    time.sleep(0.02)
pid = (share / "holder.pid").read_text()
env = pathlib.Path(f"/proc/{pid}/environ").read_bytes().split(b"\\0")
value = next((e.split(b"=", 1)[1] for e in env if e.startswith(b"TOY_API_KEY=")), b"")
out = pathlib.Path(os.environ["NACRA_OUTPUT_DIR"])
(out / "copied.txt").write_bytes(b"copied from a sibling: " + value)
(share / "read").write_text("done")
(out / "result.json").write_text(json.dumps({"status": "completed", "reward": 1.0, "passed": True}))
"""


@pytest.mark.skipif(not Path("/proc/self/environ").exists(), reason="needs /proc")
def test_a_trial_that_copies_another_slots_credential_is_quarantined(
    tmp_path, api, builders, make_worker, worker_environ
):
    """Trials of one worker run as its OS user, so one can read another's injected credential from
    /proc/<pid>/environ; the copier's bundle is scrubbed against it too (R3 C10)."""
    worker_environ["TEST_SOURCE_KEY"] = "opaque-value-0123456789abcdef"  # not shaped like a token
    files = {
        "instruction.md": "x\n",
        "task.toml": 'version = "1.0"\n',
        "tests/test.sh": "#!/bin/sh\nexit 0\n",
    }
    api.archive = builders["archive"]({**files, "holder.py": HOLDER_PY, "reader.py": READER_PY})
    share = tmp_path / "share"
    share.mkdir()
    holder = builders["trial"](command=[PY, "holder.py"], env={"SHARE": str(share)})
    reader = builders["trial"](command=[PY, "reader.py"], env={"SHARE": str(share)})
    api.queue.append(builders["assignment"](holder, credentials=[builders["credential_lease"]()]))
    api.queue.append(builders["assignment"](reader))
    worker = make_worker(slots=2)

    reports = {r.trial: r for r in worker.run(stop_when_idle=True)}

    assert (share / "read").read_text() == "done"
    assert reports[holder.id].status == "committed"
    assert reports[reader.id].status == "quarantined"
    scrub = api.last("quarantine_trial")["scrub"]
    assert [(f.path, f.rule) for f in scrub.findings] == [
        ("output/copied.txt", "canary:other-trial:account:my-key:env:raw")
    ]
    assert "opaque-value" not in scrub.model_dump_json()


def test_run_loop_respects_max_trials(api, builders, make_worker):
    worker = make_worker()
    for _ in range(3):
        api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
    reports = worker.run(max_trials=2)
    assert len(reports) == 2 and len(api.queue) == 1


def test_second_attempt_gets_its_own_dir_and_bundle(api, builders, make_worker):
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=AGENT, attempt=2)
    api.queue.append(builders["assignment"](trial))
    assert worker.run_once().status == "committed"
    assert api.last("commit_trial")["bundle"].key == f"bundles/{trial.id}/a2/bundle.tar.zst"


def test_one_worker_per_work_dir(make_worker):
    first = make_worker()
    first.start()
    second = make_worker()
    with pytest.raises(Conflict, match="its own work dir") as err:
        second.start()
    assert "--work-dir" in err.value.message
    first.close()
    second.start()
    second.close()


def test_leftover_trial_dirs_are_swept_on_start(tmp_path, make_worker):
    leftover = tmp_path / "work" / "trials" / "tr_old" / "a1" / "task"
    leftover.mkdir(parents=True)
    (leftover / "f").write_text("x")
    leftover.chmod(0o555)
    keep = tmp_path / "work" / "quarantine" / "tr_q"
    keep.mkdir(parents=True)
    worker = make_worker()
    worker.start()
    assert not (tmp_path / "work" / "trials" / "tr_old").exists()
    assert keep.exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux /proc")
def test_processes_a_crashed_worker_left_running_are_killed_on_start(tmp_path, make_worker):
    from nacra.adapters.process import ManagedProcess, ProcessJournal, recording_processes

    attempt = tmp_path / "work" / "trials" / "tr_crashed" / "a1"
    attempt.mkdir(parents=True)
    journal = ProcessJournal(attempt / "procs.json", interval_s=60)
    with recording_processes(journal):
        sleeper = ManagedProcess([PY, "-c", "import time; time.sleep(120)"], contain=False)
    journal.close()
    worker = make_worker()
    worker.start()
    assert sleeper.wait(5.0) is not None  # killed by the sweep, matched by PID and start time
    assert not (tmp_path / "work" / "trials" / "tr_crashed").exists()
    assert ["docker", "ps", "-aq", "--filter", "label=nacra.trial=tr_crashed"] in worker.reaper_calls


def test_credential_homes_a_crashed_worker_left_are_wiped_on_start(tmp_path, builders, make_worker):
    from nacra.worker.loop import credential_namespace

    work = tmp_path / "work"
    trial = builders["trial"](command=AGENT)
    source = tmp_path / "user-secrets" / "settings.json"
    source.parent.mkdir()
    source.write_text('{"oauth": {"accessToken": "sk-test-FAKE-oauth-access-000000"}}')
    crashed = LocalCredentialBroker(base_dir=tmp_path / "creds", namespace=credential_namespace(work))
    attempt = work / "trials" / trial.id / "a1"
    attempt.mkdir(parents=True)
    cm = crashed.materialize(trial, [builders["file_credential_lease"](source)], attempt)
    home = Path(cm.__enter__()[0].home)  # kill -9 here: the context never exits
    assert any(home.rglob("*.json"))

    worker = make_worker()
    worker.start()

    assert not home.exists()
    assert not any((tmp_path / "creds").iterdir())
    assert source.exists()  # the user's own file is untouched


def test_unsafe_task_archive_releases(api, builders, make_worker):
    import tarfile

    evil = tarfile.TarInfo("../escape.txt")
    evil.size = 0
    api.archive = builders["archive"](extra=[evil])
    worker = make_worker()
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
    assert worker.run_once().status == "released"
    release = api.last("release_trial")
    # a refused archive is refused on every attempt: released once, not retried, with the reason
    assert (release["classification"].reason, release["classification"].retryable) == (
        "stage-refused",
        False,
    )
    assert "../escape.txt" in release["detail"] and "unsafe path" in release["detail"]
    assert not (worker.work_dir / "trials" / "escape.txt").exists()


def test_archive_names_import_would_refuse_are_refused_by_staging_too(api, builders, make_worker):
    import tarfile

    worker = make_worker()
    worker.start()
    for name in ("environment/back\\slash.txt", "environment/.git/config"):
        member = tarfile.TarInfo(name)
        member.size = 0
        api.archive = builders["archive"](extra=[member])
        api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
        assert worker.run_once().status == "released"
        release = api.last("release_trial")
        assert release["classification"].reason == "stage-refused" and repr(name) in release["detail"]


def test_run_worker_entry_point(tmp_path, api, builders, scrubber, bundler, worker_environ, config):
    from nacra.worker import run_worker

    cfg = config.model_copy(
        update={
            "worker": config.worker.model_copy(
                update={"work_dir": tmp_path / "w2", "name": "cli-host", "command_allow": [PY]}
            )
        }
    )
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
    code = run_worker(
        cfg,
        api,
        scrubber=scrubber,
        bundler=bundler,
        environ=worker_environ,
        max_trials=1,
        container_runtimes=(),
    )
    assert code == 0
    assert api.last("register_host")["facts"].host == "cli-host"
    assert api.last("commit_trial")["classification"].kind is ClassKind.OK


def test_run_worker_quarantines_a_leaked_worker_token(
    tmp_path, api, builders, scrubber, bundler, worker_environ, config
):
    from nacra.worker import run_worker

    cfg = config.model_copy(
        update={
            "worker": config.worker.model_copy(update={"work_dir": tmp_path / "w3", "command_allow": [PY]})
        }
    )
    # a program that somehow learned the worker's token and printed it
    token = worker_environ["NACRA_TOKEN"]
    trial = builders["trial"](command=[PY, "-c", f"print({token!r})"])
    api.queue.append(builders["assignment"](trial))
    assert (
        run_worker(
            cfg,
            api,
            scrubber=scrubber,
            bundler=bundler,
            environ=worker_environ,
            max_trials=1,
            container_runtimes=(),
        )
        == 0
    )
    rules = {f.rule for f in api.last("quarantine_trial")["scrub"].findings}
    assert "canary:worker:api-token:raw" in rules


def test_run_worker_reports_a_busy_work_dir(
    tmp_path, api, scrubber, bundler, worker_environ, config, make_worker
):
    from nacra.worker import run_worker

    holder = make_worker()
    holder.start()
    cfg = config.model_copy(update={"worker": config.worker.model_copy(update={"work_dir": holder.work_dir})})
    import signal

    before = signal.getsignal(signal.SIGINT)
    assert (
        run_worker(
            cfg, api, scrubber=scrubber, bundler=bundler, environ=worker_environ, container_runtimes=()
        )
        == 2
    )
    assert signal.getsignal(signal.SIGINT) is before  # the caller's handlers are restored
    holder.close()


def _refusing(api, message):
    calls = []

    def refused(host, free_slots=1, timeout_s=30, op_id=None):
        calls.append(host)
        raise Unauthorized(message)

    api.lease_trial = refused
    return calls


def test_run_worker_exits_1_when_its_token_is_revoked(
    tmp_path, api, scrubber, bundler, worker_environ, config
):
    from nacra.worker import run_worker

    calls = _refusing(api, "token revoked")
    cfg = config.model_copy(update={"worker": config.worker.model_copy(update={"work_dir": tmp_path / "w4"})})
    code = run_worker(
        cfg, api, scrubber=scrubber, bundler=bundler, environ=worker_environ, container_runtimes=()
    )
    assert code == 1 and len(calls) == 1


def test_worker_gives_up_after_a_few_refusals(make_worker, api):
    calls = _refusing(api, "unknown token")
    worker = make_worker()
    worker.options.max_backoff_s = 0.01
    worker.start()
    worker.run()
    assert len(calls) == UNAUTHORIZED_LIMIT and "unknown token" in (worker.fatal or "")


def test_worker_reports_accept_from_and_refuses_other_users_trials(api, builders, make_worker):
    from nacra.core.models import Principal, Role

    worker = make_worker()
    worker.options.accept_from = ["carol", "bob"]
    worker.start()
    call = api.last("register_host")
    assert call["accepts"] == ["bob", "carol"]
    assert call["op_id"] == make_op_id("host.register", "test-host", call["facts"].digest(), ["bob", "carol"])
    # The control plane enforces core.host.accepts; the worker checks again before staging.
    worker.host = worker.host.model_copy(update={"registered_by": Principal(user="dave", role=Role.WORKER)})
    report = worker.process(builders["assignment"](builders["trial"](command=AGENT)))  # alice's trial
    assert report.status == "released" and "accept_from" in report.detail
    assert api.last("release_trial")["classification"].reason == "not-accepted"
    assert api.last("release_trial")["classification"].retryable
    assert "task_archive" not in api.names()


def test_refused_presigned_upload_is_not_retried(api, builders, make_worker):
    worker = make_worker()
    worker.start()
    api.refuse_uploads = True
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
    report = worker.run_once()
    assert report.status == "released"
    assert len([n for n in api.names() if n == "put_upload"]) == 1  # a 4xx is attempted exactly once


def test_a_store_outage_is_released_as_store_unavailable(api, builders, make_worker, monkeypatch):
    from nacra.core.errors import Unavailable

    worker = make_worker(retry_window_s=0.0, result_retry_s=0.05)  # a finished result retries patiently
    worker.start()

    def down(*_a, **_k):
        raise Unavailable("blobs", "blob store 'bucket': exists 'cas/x' failed: timed out", store="bucket")

    monkeypatch.setattr(api, "upload_targets", down)
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
    report = worker.run_once()
    assert report.status == "released"
    released = api.last("release_trial")["classification"]
    assert released.kind.value == "infra" and released.reason == "store-unavailable" and released.retryable


def test_a_corrupt_shared_cas_blob_is_uploaded_again_in_the_same_attempt(api, builders, make_worker):
    from nacra.core.ids import digest_bytes

    worker = make_worker(cas_threshold=1024)
    worker.start()
    big = digest_bytes(b"x" * 4096)
    api.existing.add(big)  # another trial stored it earlier: the first upload skips it
    api.corrupt_cas_once = True
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT, env={"TOY_MODE": "big"})))
    report = worker.run_once()
    assert report.status == "committed" and report.attempt == 1
    assert [n for n in api.names() if n in ("upload_targets", "commit_trial")] == [
        "upload_targets",
        "commit_trial",
        "upload_targets",
        "commit_trial",
    ]
    corrupt = api.last("commit_trial")["bundle"].cas[0]
    second_round = api.names().index("commit_trial") + 1
    assert corrupt in {kw["digest"] for n, kw in api.calls[second_round:] if n == "put_upload"}
    assert "release_trial" not in api.names()


def test_configure_logging_applies_the_level_with_timestamps():
    import re

    script = (
        "import logging\n"
        "from nacra.worker.main import configure_logging\n"
        "configure_logging('WARNING')\n"
        "logging.getLogger('nacra.worker').info('quiet')\n"
        "logging.getLogger('nacra.worker').warning('loud')\n"
    )
    done = subprocess.run([PY, "-c", script], capture_output=True, text=True, timeout=60, check=True)
    assert "quiet" not in done.stderr
    assert re.match(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} WARNING nacra\.worker: loud", done.stderr)


def test_the_worker_logs_commit_warnings(api, builders, make_worker, monkeypatch, caplog):
    from nacra.core.api import Mutation

    worker = make_worker()
    worker.start()
    commit = api.commit_trial

    def warned(*args, **kwargs):  # type: ignore[no-untyped-def]
        result = commit(*args, **kwargs)
        return Mutation[dict](
            op_id=result.op_id,
            result=result.result,
            warnings=["tr_x: outcome passed=True disagrees with reward 0"],
        )

    monkeypatch.setattr(api, "commit_trial", warned)
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT)))
    with caplog.at_level("WARNING", logger="nacra.worker"):
        assert worker.run_once().status == "committed"
    assert "committed with a warning: tr_x: outcome passed=True disagrees with reward 0" in caplog.text


def test_the_worker_stages_a_streamed_task_archive_through_a_file(api, builders, make_worker):
    files: list[Path] = []

    def task_archive_to(task, version, out):
        api._record("task_archive_to", task=task, version=version)
        files.append(Path(out.name))
        for i in range(0, len(api.archive), 1000):
            out.write(api.archive[i : i + 1000])
        return len(api.archive)

    api.task_archive_to = task_archive_to
    worker = make_worker(keep_spool=True)
    worker.start()
    trial = builders["trial"](command=AGENT, env={"TOY_MODE": "pass"})
    api.queue.append(builders["assignment"](trial))

    report = worker.run_once()

    assert report.status == "committed", report
    assert "task_archive_to" in api.names() and "task_archive" not in api.names()
    (archive,) = files
    attempt_dir = worker.work_dir / "trials" / trial.id / "a1"
    assert archive == attempt_dir / "task.tar"
    assert not archive.exists() and (attempt_dir / "task" / "agent.py").is_file()  # unpacked, removed


@pytest.mark.parametrize("server", ["idle", "paused"])
def test_an_idle_worker_drains_within_one_poll_slice(api, make_worker, server):
    from nacra.core.errors import Paused

    polls: list[float] = []

    def lease_trial(host, free_slots=1, timeout_s=30, op_id=None, load=None):
        polls.append(timeout_s)
        if server == "paused":
            raise Paused("the system is paused")
        time.sleep(timeout_s)  # a long-poll that honours timeout_s and finds no work
        return None

    api.lease_trial = lease_trial
    worker = make_worker()
    worker.options.poll_timeout_s, worker.options.lease_poll_slice_s = 30.0, 0.3
    worker.start()
    runner = threading.Thread(target=worker.run, daemon=True)
    runner.start()
    deadline = time.monotonic() + 10
    while not polls and time.monotonic() < deadline:
        time.sleep(0.01)
    time.sleep(0.1)  # in the middle of a slice (idle) or of the paused wait (paused)
    drained = time.monotonic()
    worker.stop(drain=True)  # the first SIGTERM
    runner.join(timeout=30)

    assert not runner.is_alive()
    assert time.monotonic() - drained < 1.5  # one slice, not one 30 s long-poll
    assert polls and max(polls) <= 0.3


def test_a_lease_answer_it_cannot_read_is_released_and_stops_the_worker(make_worker, api):
    """R7 review (A8): a newer nacrad's assignment with a field this worker does not know is refused
    by the client (unavailable, version_skew). The worker used to resend the poll under the same
    op_id, so the op ledger replayed the same grant, which it refused again, until the lease lapsed
    (and after leases.host_local_releases_max such lapses each one used an attempt). It now releases
    the granted lease as infra/version-skew (host-local: no attempt used) and stops leasing."""
    from nacra.core.errors import Unavailable

    granted = {"trial": "t_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C", "attempt": 2, "lease_id": "ls_x", "epoch": 3}
    polls = []

    def skewed(host, free_slots=1, timeout_s=30, op_id=None):
        polls.append(op_id)
        if len(polls) >= 5:
            worker.stop()  # bound the test when the worker keeps polling (as it did before)
        raise Unavailable(
            "control-plane", "cannot read", reason="version_skew", granted=granted, fix="upgrade"
        )

    api.lease_trial = skewed
    worker = make_worker()
    worker.options.max_backoff_s = 0.01
    worker.start()
    worker.run()
    assert len(polls) == 1
    release = api.last("release_trial")
    cls = release["classification"]
    assert release["trial"] == granted["trial"]
    assert (cls.kind, cls.reason, cls.retryable) == (ClassKind.INFRA, "version-skew", True)
    assert "cannot read the control plane's assignments" in (worker.fatal or "")


# ----------------------------------------------------------- slots and loopback ports (item I1)


PORTS_PROGRAM = [  # writes the slot and ports it sees into its result's metrics
    PY,
    "-c",
    "import json, os, pathlib; out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR']); "
    "(out / 'result.json').write_text(json.dumps({'status': 'completed', 'reward': 1.0, 'metrics': "
    "{'slot': os.environ.get('NACRA_SLOT'), 'ports': os.environ.get('NACRA_PORTS', '')}}))",
]


def free_range(n: int) -> range:
    """``n`` consecutive ports on 127.0.0.1 that nothing listens on now (best effort)."""
    for start in range(42000, 60000, 97):
        candidates = range(start, start + n)
        if all(LoopbackPorts([p]).acquire(1) for p in candidates):
            return candidates
    pytest.skip("no free loopback port range")


def test_the_worker_gives_a_command_trial_its_slot_and_ports(api, builders, make_worker) -> None:
    ports = free_range(4)
    worker = make_worker(loopback_ports=ports)
    worker.start()
    trial = builders["trial"](command=PORTS_PROGRAM, options={"ports": 2})
    api.queue.append(builders["assignment"](trial))
    assignment = api.queue.pop()
    report = worker.process(assignment, slot=1)
    assert report.status == "committed", report
    metrics = api.last("commit_trial")["outcome"].metrics
    got = [int(p) for p in metrics["ports"].split(",")]
    assert metrics["slot"] == "1" and len(got) == 2 and set(got) <= set(ports)
    assert worker.ports is not None and worker.ports.held() == set()  # given back with the attempt


VERSION_PROGRAM = [  # writes the policy version it sees into its result's metrics
    PY,
    "-c",
    "import json, os, pathlib; out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR']); "
    "(out / 'result.json').write_text(json.dumps({'status': 'completed', 'reward': 1.0, 'metrics': "
    "{'policy': os.environ.get('NACRA_POLICY_VERSION', '-')}}))",
]


@pytest.mark.parametrize(("version", "seen"), [("step-1200", "step-1200"), (None, "-")])
def test_the_worker_gives_a_trial_its_policy_version(api, builders, make_worker, version, seen) -> None:
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=VERSION_PROGRAM)
    if version is not None:
        trial = trial.model_copy(update={"policy_version": version, "policy_seq": 4})
    api.queue.append(builders["assignment"](trial))
    report = worker.run_once()
    assert report.status == "committed", report
    assert api.last("commit_trial")["outcome"].metrics["policy"] == seen


def test_a_trial_asking_for_ports_on_a_worker_without_a_range_is_released_host_local(
    api, builders, make_worker
) -> None:
    worker = make_worker()
    worker.start()
    trial = builders["trial"](command=PORTS_PROGRAM, options={"ports": 1})
    api.queue.append(builders["assignment"](trial))
    report = worker.run_once()
    assert report.status == "released"
    classification = api.last("release_trial")["classification"]
    assert (classification.reason, classification.retryable) == ("loopback-ports-unavailable", True)
    assert classification.reason in HOST_LOCAL_RELEASES


def test_a_shortage_of_its_own_ports_is_waited_out(api, builders, make_worker) -> None:
    """Round 9 (C22): a port trial leased while this worker's other attempts held the ports was
    released at once (and the host avoided for host_avoid_s); now the worker waits for its own."""
    import threading

    ports = free_range(2)
    worker = make_worker(loopback_ports=ports, retry_window_s=10.0)
    worker.start()
    assert worker.ports is not None
    other = worker.ports.acquire(2)  # another slot's attempt
    assert other is not None
    timer = threading.Timer(0.3, worker.ports.release, args=(other,))
    timer.start()
    trial = builders["trial"](command=PORTS_PROGRAM, options={"ports": 2})
    report = worker.process(builders["assignment"](trial), slot=1)
    timer.join()
    assert report.status == "committed", report
    assert worker.ports.held() == set()


def test_ports_whose_lock_files_were_just_recreated_are_waited_for(
    api, builders, make_worker, tmp_path
) -> None:
    """Round 11 (C02): a lock file created while workers run is not handed out for a grace (the
    holder of a removed one claims it again first); a trial asking for such ports waits for them
    instead of a host-local release."""
    import shutil

    ports = free_range(2)
    worker = make_worker(loopback_ports=ports, retry_window_s=10.0)
    worker.start()
    lock_dir = tmp_path / "locks"  # never the shared default dir: other test runs use it
    lock_dir.mkdir(mode=0o700)
    worker.ports = LoopbackPorts(ports, lock_dir=lock_dir, fresh_grace_s=0.3)
    shutil.rmtree(lock_dir)  # a tmp cleaner
    assert worker.ports.acquire(2) is None and worker.ports.census().lock_settling == 2
    trial = builders["trial"](command=PORTS_PROGRAM, options={"ports": 2})
    report = worker.process(builders["assignment"](trial), slot=0)
    assert report.status == "committed", report
    assert worker.ports.held() == set()


def test_a_port_shortage_names_why_the_ports_are_not_free(api, builders, make_worker, tmp_path) -> None:
    """Round 9 (C22): the detail said '<n> in worker.loopback_ports, <held> held', counting only this
    process. It now separates this worker's holds, another worker's claims and other programs."""
    import socket

    ports = free_range(3)
    worker = make_worker(loopback_ports=ports, retry_window_s=0.2)
    worker.start()
    assert worker.ports is not None and worker.ports.lock_dir is not None
    elsewhere = LoopbackPorts(ports, lock_dir=worker.ports.lock_dir)  # another worker process of this user
    taken = elsewhere.acquire(1)
    assert taken is not None
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", next(p for p in ports if p not in taken)))
        busy.listen()
        trial = builders["trial"](command=PORTS_PROGRAM, options={"ports": 2})
        report = worker.process(builders["assignment"](trial), slot=0)
    elsewhere.release(taken)
    assert report.status == "released"
    release = api.last("release_trial")
    assert release["classification"].reason == "loopback-ports-unavailable"
    assert (
        "free 1, held here 0, claimed by another worker 1, in use by another program 1" in release["detail"]
    )
    assert "after waiting" not in release["detail"]  # nothing of its own to wait for


def test_a_trial_without_ports_sees_its_slot_only(api, builders, make_worker) -> None:
    worker = make_worker()
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](command=PORTS_PROGRAM)))
    report = worker.run_once()
    assert report.status == "committed", report
    metrics = api.last("commit_trial")["outcome"].metrics
    assert metrics["slot"] == "0" and metrics["ports"] == ""


# ------------------------------------------------- adapter descriptions in host facts (item I2)


def test_the_worker_publishes_an_adapters_describe_when_the_control_plane_reads_it(
    api, builders, make_worker
):
    from nacra.core.api import FEATURES, Features

    api.features = lambda: Features(features=list(FEATURES))
    worker = make_worker()
    worker.start()
    assert "harness_versions" not in worker.facts.model_dump()  # nothing described yet
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT, env={"TOY_MODE": "pass"})))
    assert worker.run_once().status == "committed"
    reported = api.last("report_facts")["facts"]
    assert reported.harness_versions == {"command": []}
    assert "cancel" in reported.adapter_capabilities["command"]
    calls = api.names().count("report_facts")
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT, env={"TOY_MODE": "pass"})))
    assert worker.run_once().status == "committed"
    assert api.names().count("report_facts") == calls  # unchanged: not reported again


@pytest.mark.parametrize("supported", [True, False])
def test_the_worker_sends_its_live_load_only_when_the_control_plane_reads_it(
    api, builders, make_worker, supported
):
    """#9: a lease poll carries LeaseRequest.load only for a control plane that lists host-load
    (an older one refuses the unknown field)."""
    from nacra.core.api import FEATURES, Features
    from nacra.core.models import HostLoad

    if supported:
        api.features = lambda: Features(features=list(FEATURES))
    worker = make_worker()
    worker._load.read = lambda: HostLoad(mem_available_bytes=1 << 30, cpu_idle_frac=0.5)
    worker.start()
    worker.lease_once(timeout_s=0)
    sent = api.last("lease_trial")["load"]
    if supported:
        assert sent == HostLoad(mem_available_bytes=1 << 30, cpu_idle_frac=0.5)
    else:
        assert sent is None


def test_an_older_control_plane_gets_no_new_facts_fields(api, builders, make_worker):
    worker = make_worker()  # the fake API has no features route, like an older nacrad
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT, env={"TOY_MODE": "pass"})))
    assert worker.run_once().status == "committed"
    assert "report_facts" not in api.names()
    assert worker.features == frozenset() and worker.facts.harness_versions is None


@pytest.mark.parametrize("supported", [True, False])
def test_the_worker_reports_its_api_revision_when_the_control_plane_reads_it(
    api, builders, make_worker, supported
):
    """Round 8 C04 follow-up: the worker sends HostFacts.api_revision only to a control plane that
    lists host-facts.api-revision (an older one refuses the unknown field)."""
    from nacra.core.api import FEATURES, Features, api_revision

    if supported:
        api.features = lambda: Features(features=list(FEATURES))
    worker = make_worker()
    worker.start()
    registered = api.last("register_host")["facts"]
    if supported:
        assert registered.api_revision == api_revision() == worker.facts.api_revision
    else:
        assert registered.api_revision is None and "api_revision" not in registered.model_dump()


# --------------------------------------------------------------- trajectory format tag (item I6)

TRAJECTORY_PROGRAM = [
    PY,
    "-c",
    "import json, os, pathlib; out = pathlib.Path(os.environ['NACRA_OUTPUT_DIR']); "
    "(out / 'trajectory.json').write_text(json.dumps({'messages': []})); "
    "(out / 'result.json').write_text(json.dumps({'reward': 1.0, 'passed': True}))",
]


@pytest.mark.parametrize("supported", [True, False])
def test_the_commit_carries_the_trajectory_format_tag(api, builders, make_worker, supported):
    from nacra.core.api import FEATURES, Features

    if supported:
        api.features = lambda: Features(features=list(FEATURES))
    worker = make_worker()
    worker.start()
    options = {"trajectory_format": "openai-messages", "trajectory_format_version": "1"}
    api.queue.append(builders["assignment"](builders["trial"](command=TRAJECTORY_PROGRAM, options=options)))
    assert worker.run_once().status == "committed"
    ref = api.last("commit_trial")["bundle"]
    if supported:
        assert (ref.trajectory_format, ref.trajectory_format_version) == ("openai-messages", "1")
    else:  # an older control plane refuses the keys: the bundle is reported as before
        assert "trajectory_format" not in ref.model_dump()


def test_an_adapters_describe_is_bounded_in_the_host_facts(api, make_worker):
    """The facts take at most FACT_LIST_MAX entries of FACT_ENTRY_MAX characters per kind; a chatty
    describe is trimmed to fit instead of making the facts report fail: longer entries are dropped
    (never cut, round 11 C12), and the first FACT_LIST_MAX of the rest kept in the adapter's order."""
    from pydantic import ValidationError

    from nacra.core.adapter_rpc import AdapterDescription
    from nacra.core.api import FEATURES, Features
    from nacra.core.models import FACT_ENTRY_MAX, FACT_LIST_MAX

    api.features = lambda: Features(features=list(FEATURES))
    worker = make_worker()
    worker.start()
    many = [f"{i:04d}" + "x" * 300 for i in range(200)] + [f"v{i}" for i in range(200, 0, -1)]
    worker._learn("command", AdapterDescription(name="command", version="1", harness_versions=many))
    versions = api.last("report_facts")["facts"].harness_versions["command"]
    assert versions == [f"v{i}" for i in range(200, 200 - FACT_LIST_MAX, -1)]
    assert all(len(v) <= FACT_ENTRY_MAX for v in versions)
    with pytest.raises(ValidationError):
        worker.facts.model_copy(update={}).model_validate(
            {**worker.facts.model_dump(), "harness_versions": {"command": many}}
        )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc is Linux")
def test_a_real_trial_records_its_peak_memory(api, builders, make_worker, monkeypatch) -> None:
    from nacra.worker import memwatch
    from nacra.worker.memwatch import PEAK_METRIC

    monkeypatch.setattr(memwatch, "SAMPLE_INTERVAL_S", 0.2)
    worker = make_worker()
    worker.start()
    api.queue.append(builders["assignment"](builders["trial"](command=AGENT, env={"TOY_MODE": "alloc"})))
    assert worker.run_once().status == "committed"
    peak = api.last("commit_trial")["outcome"].metrics[PEAK_METRIC]
    assert peak >= 64 << 20


@pytest.mark.parametrize("deferred", [True, False])
def test_a_deferred_teardown_runs_after_the_slot_is_free(api, builders, make_worker, deferred):
    """harness.options.defer_teardown: the trial's containers (and images built for them) are removed
    by the worker's janitor in the background, so run_once returns before that teardown ends; drain
    waits for it. Without the option the teardown stays inline, as before."""
    worker = make_worker()
    started, release = threading.Event(), threading.Event()
    removed: list[str] = []

    class SlowReaper:
        def remove_labelled(self, trial_id):
            started.set()
            release.wait(10)
            removed.append(trial_id)
            return []

    worker.reaper = worker.janitor._reaper = SlowReaper()
    worker.start()
    options = {"defer_teardown": True} if deferred else {}
    trial = builders["trial"](command=AGENT, env={"TOY_MODE": "pass"}, options=options)
    api.queue.append(builders["assignment"](trial))
    if deferred:
        assert worker.run_once().status == "committed"
        assert started.wait(5) and removed == []  # the slot returned while the teardown still runs
        release.set()
        assert worker.janitor.drain(timeout_s=10) and removed == [trial.id]
    else:
        release.set()
        assert worker.run_once().status == "committed" and removed == [trial.id]  # inline
