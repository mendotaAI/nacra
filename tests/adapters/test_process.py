from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from nacra.adapters.process import (
    ContainerReaper,
    ManagedProcess,
    ProcessJournal,
    descendants,
    kill_recorded,
    recording_processes,
    supervisor_available,
    trial_labels,
)

PY = sys.executable


def _gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def _wait_for(path: Path, timeout: float = 10.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.read_text().strip():
            return path.read_text()
        time.sleep(0.05)
    raise AssertionError(f"{path} never appeared")


def test_terminate_kills_group_and_escaped_descendants(tmp_path):
    pids = tmp_path / "pids"
    script = (
        "import os, subprocess, sys, time, pathlib\n"
        f"a = subprocess.Popen([{PY!r}, '-c', 'import time; time.sleep(60)'])\n"
        # this grandchild leaves the process group with setsid; we still own it
        f"b = subprocess.Popen([{PY!r}, '-c', 'import time; time.sleep(60)'], start_new_session=True)\n"
        f"pathlib.Path({str(pids)!r}).write_text(f'{{a.pid}} {{b.pid}}')\n"
        "time.sleep(60)\n"
    )
    proc = ManagedProcess([PY, "-c", script])
    assert proc.pgid == proc.pid  # its own group
    child_pids = [int(p) for p in _wait_for(pids).split()]
    if sys.platform.startswith("linux"):
        assert set(child_pids) <= descendants(proc.pid)
    proc.terminate(grace_s=2.0)
    assert not proc.alive()
    time.sleep(0.2)
    if sys.platform.startswith("linux"):
        assert all(_gone(pid) for pid in child_pids)


def test_process_that_ignores_sigterm_is_killed(tmp_path):
    ready = tmp_path / "ready"
    script = (
        "import signal, time, pathlib\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"pathlib.Path({str(ready)!r}).write_text('1')\n"
        "time.sleep(60)\n"
    )
    proc = ManagedProcess([PY, "-c", script])
    _wait_for(ready)
    t0 = time.monotonic()
    proc.terminate(grace_s=0.5)
    assert not proc.alive() and time.monotonic() - t0 < 5


def test_our_own_group_is_never_signalled():
    from nacra.adapters.process import _signal_group

    assert _signal_group(os.getpgrp(), 0) is False
    assert _signal_group(1, 0) is False


def test_trial_labels():
    assert trial_labels("tr_X", 2) == {"nacra.trial": "tr_X", "nacra.attempt": "2"}


def test_reaper_removes_only_labelled_containers():
    calls: list[list[str]] = []

    def runner(argv, **kw):
        calls.append(argv)
        if argv[1] == "ps":
            return subprocess.CompletedProcess(argv, 0, stdout="abc123\ndef456\n", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    reaper = ContainerReaper(["docker"], runner=runner)
    assert reaper.remove_labelled("tr_01ABC") == ["abc123", "def456"]
    assert calls[0] == ["docker", "ps", "-aq", "--filter", "label=nacra.trial=tr_01ABC"]
    assert ["docker", "rm", "-f", "abc123", "def456"] in calls
    assert not any(c[1] == "rmi" for c in calls)  # no compose project: no image is the trial's own


def _image_runner(projects: dict[str, str], tags: dict[str, list[str]], calls: list[list[str]]):
    """A fake runtime: containers c1.. use the images and compose projects given; image inspect
    answers ``tags``."""
    import json

    def runner(argv, **kw):
        calls.append(argv)
        if argv[1] == "ps":
            return subprocess.CompletedProcess(argv, 0, stdout="\n".join(projects) + "\n", stderr="")
        if argv[1] == "inspect":
            lines = [f"img-{cid} {projects[cid]}" for cid in argv[4:]]
            return subprocess.CompletedProcess(argv, 0, stdout="\n".join(lines) + "\n", stderr="")
        if argv[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(tags[argv[-1]]), stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    return runner


def test_reaper_removes_the_images_built_for_the_trials_compose_project():
    """defer_teardown (Harbor --no-delete) keeps the environment: the reaper removes the image
    compose built for the trial's project, never a shared base image or one tagged for something else."""
    calls: list[list[str]] = []
    projects = {"c1": "task__ab12cd__env", "c2": "task__ab12cd__env", "c3": "other"}
    tags = {
        "img-c1": ["task__ab12cd__env-main:latest"],  # built for this project: removed
        "img-c2": ["python:3.12-slim"],  # a base image a service runs directly: kept
        "img-c3": ["other-db:latest", "postgres:16"],  # one tag names something else: kept
    }
    reaper = ContainerReaper(["docker"], runner=_image_runner(projects, tags, calls))
    assert reaper.remove_labelled("tr_01ABC") == ["c1", "c2", "c3"]
    assert [c for c in calls if c[1] == "rmi"] == [["docker", "rmi", "img-c1"]]
    rm_at = calls.index(["docker", "rm", "-f", "c1", "c2", "c3"])
    assert calls.index(["docker", "rmi", "img-c1"]) > rm_at  # the containers go first


def test_reaper_with_nothing_to_remove_and_bad_ids():
    calls: list[list[str]] = []

    def runner(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    reaper = ContainerReaper(["podman"], runner=runner)
    assert reaper.remove_labelled("tr_none") == []
    assert len(calls) == 1
    with pytest.raises(ValueError):
        reaper.remove_labelled("tr_x name=*")
    assert ContainerReaper([], runner=runner).remove_labelled("tr_y") == []


# ------------------------------------------------------------------- containment and journal

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux /proc and prctl")


def _dead(pid: int) -> bool:
    """Gone, or a zombie waiting to be reaped (it runs nothing any more)."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return True
    return state == "Z"


def _wait_dead(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _dead(pid):
            return True
        time.sleep(0.02)
    return False


_DAEMONIZE = """\
import os, pathlib, signal, sys, time
out = pathlib.Path(sys.argv[1])
pid = os.fork()
if pid == 0:
    os.setsid()  # leave the group and the session ...
    if os.fork() == 0:  # ... and the tree: the intermediate parent exits at once
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        out.write_text(str(os.getpid()))
        time.sleep(120)
        os._exit(0)
    os._exit(0)
os.waitpid(pid, 0)
time.sleep(float(sys.argv[2]))
"""


@linux_only
def test_a_double_forked_setsid_grandchild_that_ignores_sigterm_is_killed(tmp_path):
    out = tmp_path / "grandchild.pid"
    proc = ManagedProcess([PY, "-c", _DAEMONIZE, str(out), "60"])
    grandchild = int(_wait_for(out))
    # the leader is a subreaper: the orphan was re-parented to it, not to init
    assert grandchild in descendants(proc.pid)
    proc.terminate(grace_s=0.5)
    assert _wait_dead(grandchild)


@linux_only
def test_a_child_dies_with_the_thread_that_started_it(tmp_path):
    ready = tmp_path / "ready"
    started: list[ManagedProcess] = []

    def start() -> None:
        started.append(
            ManagedProcess(
                [
                    PY,
                    "-c",
                    f"import pathlib,time; pathlib.Path({str(ready)!r}).write_text('1'); time.sleep(60)",
                ]
            )
        )
        _wait_for(ready)

    t = threading.Thread(target=start)
    t.start()
    t.join()
    (proc,) = started
    # the worker thread (here: the short-lived thread) is gone: the kernel sent SIGKILL
    assert proc.wait(5.0) == -signal.SIGKILL


@linux_only
def test_kill_recorded_kills_what_a_crashed_worker_left_running(tmp_path):
    out = tmp_path / "grandchild.pid"
    journal = ProcessJournal(tmp_path / "procs.json", interval_s=60)
    with recording_processes(journal):
        proc = ManagedProcess([PY, "-c", _DAEMONIZE, str(out), "120"])
    grandchild = int(_wait_for(out))
    journal.refresh()
    journal.close()
    recorded = {e["pid"] for e in json.loads((tmp_path / "procs.json").read_text())["processes"]}
    assert {proc.pid, grandchild} <= recorded
    # the one way a supervisor dies without killing the trial: SIGKILL; the grandchild lives on
    os.kill(proc.pid, signal.SIGKILL)
    assert proc.wait(5.0) == -signal.SIGKILL
    assert not _dead(grandchild)
    # the next worker on the work dir reads the file and kills what still runs
    assert grandchild in kill_recorded(tmp_path / "procs.json")
    assert _wait_dead(grandchild)
    assert kill_recorded(tmp_path / "procs.json") == []  # nothing left to match


@linux_only
def test_kill_recorded_never_touches_a_reused_pid(tmp_path):
    sleeper = subprocess.Popen([PY, "-c", "import time; time.sleep(60)"])
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        record = tmp_path / "procs.json"
        # same PID, another start time: the recorded process is gone and the PID was reused
        record.write_text(
            json.dumps(
                {"boot_id": boot, "processes": [{"pid": sleeper.pid, "start": 1, "pgid": sleeper.pid}]}
            )
        )
        assert kill_recorded(record) == []
        record.write_text(json.dumps({"boot_id": "another-boot", "processes": [{"pid": sleeper.pid}]}))
        assert kill_recorded(record) == []
        assert sleeper.poll() is None
    finally:
        sleeper.kill()
        sleeper.wait()


_ADOPT = """\
import json, os, pathlib, sys, time
from nacra.adapters.process import ManagedProcess, become_subreaper, reap_adopted
assert become_subreaper()
out = pathlib.Path(sys.argv[1])
# without the per-trial supervisor (which kills leftovers itself), the worker is the backstop
leader = ManagedProcess([sys.executable, "-c", sys.argv[2], str(out), "0"], supervise=False)
assert leader.wait(30) == 0  # the leader exited; its daemonized grandchild was adopted by us
grandchild = int(out.read_text())
ppid = int(pathlib.Path(f"/proc/{grandchild}/stat").read_text().rsplit(")", 1)[1].split()[1])
reaped = reap_adopted()
time.sleep(0.1)
print(json.dumps({"adopted": ppid == os.getpid(), "reaped": grandchild in reaped,
                  "gone": not pathlib.Path(f"/proc/{grandchild}").exists()}))
"""


@linux_only
def test_a_subreaper_worker_kills_and_reaps_what_outlived_a_trial_leader(tmp_path):
    out = tmp_path / "grandchild.pid"
    done = subprocess.run(
        [PY, "-c", _ADOPT, str(out), _DAEMONIZE], capture_output=True, text=True, timeout=60, check=True
    )
    assert json.loads(done.stdout) == {"adopted": True, "reaped": True, "gone": True}, done.stderr


# ------------------------------------------------------------------------ per-trial supervisor

supervised = pytest.mark.skipif(
    not sys.platform.startswith("linux") or not supervisor_available(), reason="needs the Linux supervisor"
)

_FAMILY = """\\
import os, pathlib, subprocess, sys, time
out = pathlib.Path(sys.argv[1])
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])  # same group
gc = out.with_name(out.name + ".gc")
pid = os.fork()
if pid == 0:
    os.setsid()  # leave the group and the session, and the tree (its parent exits at once)
    if os.fork() == 0:
        gc.write_text(str(os.getpid()))
        time.sleep(120)
        os._exit(0)
    os._exit(0)
os.waitpid(pid, 0)
while not (gc.exists() and gc.read_text()):
    time.sleep(0.01)
out.write_text(f"{child.pid} {gc.read_text()}")
time.sleep(float(sys.argv[2]))
"""

_HELPER = """\
import pathlib, sys, time
from nacra.adapters.process import ManagedProcess
proc = ManagedProcess([sys.executable, "-c", sys.argv[1], sys.argv[2], "120"])
pathlib.Path(sys.argv[3]).write_text(str(proc.pid))
time.sleep(120)
"""


@supervised
def test_descendants_die_when_the_worker_is_killed(tmp_path):
    out, sup = tmp_path / "family", tmp_path / "supervisor"
    helper = subprocess.Popen([PY, "-c", _HELPER, _FAMILY, str(out), str(sup)])
    try:
        child, grandchild = (int(p) for p in _wait_for(out, 30).split())
        supervisor = int(_wait_for(sup))
        assert {child, grandchild} <= descendants(supervisor)
        helper.kill()  # the worker dies without cleaning up
        helper.wait()
        assert _wait_dead(child, 2.0) and _wait_dead(grandchild, 2.0) and _wait_dead(supervisor, 2.0)
    finally:
        helper.kill()
        helper.wait()


@supervised
def test_what_a_program_leaves_running_dies_when_it_exits(tmp_path):
    out = tmp_path / "family"
    proc = ManagedProcess([PY, "-c", _FAMILY, str(out), "0"])
    child, grandchild = (int(p) for p in _wait_for(out, 30).split())
    assert proc.wait(30) == 0  # the program's own status
    assert _wait_dead(child, 2.0) and _wait_dead(grandchild, 2.0)


@supervised
def test_the_supervisor_reports_the_programs_status_and_start_errors(tmp_path):
    proc = ManagedProcess([PY, "-c", "import sys; sys.exit(3)"])
    assert proc.supervised and proc.program_pid != proc.pid
    assert proc.wait(30) == 3
    proc = ManagedProcess([PY, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"])
    assert proc.wait(30) == -signal.SIGTERM
    with pytest.raises(FileNotFoundError):
        ManagedProcess([str(tmp_path / "no-such-program")])
    with pytest.raises(PermissionError):
        ManagedProcess([str(tmp_path)])


@supervised
def test_a_killed_supervisor_is_reported_as_lost():
    """The supervisor reports the program's status before it exits; one that ends without that
    record was killed itself, and the status ``wait`` gives is not the program's."""
    proc = ManagedProcess([PY, "-c", "import sys; sys.exit(3)"])
    assert proc.wait(30) == 3 and proc.reported_status == 3 and not proc.supervisor_lost
    proc = ManagedProcess([PY, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"])
    assert proc.wait(30) == -signal.SIGKILL and proc.reported_status == -signal.SIGKILL
    assert not proc.supervisor_lost  # the program's own death
    fast = ManagedProcess([PY, "-I", "-S", "-c", "pass"])  # its report may come with the start line
    assert fast.wait(30) == 0 and fast.reported_status == 0 and not fast.supervisor_lost
    stopped = ManagedProcess([PY, "-c", "import time; time.sleep(60)"])
    stopped.kill()  # the worker ends the trial: the supervisor reports it killed the program
    assert stopped.reported_status == -signal.SIGKILL and not stopped.supervisor_lost
    lost = ManagedProcess([PY, "-c", "import time; time.sleep(60)"])
    assert not lost.supervisor_lost  # still running
    os.kill(lost.pid, signal.SIGKILL)  # the supervisor itself (the program dies of its death signal)
    assert lost.wait(30) == -signal.SIGKILL
    assert lost.reported_status is None and lost.supervisor_lost
    assert _wait_dead(lost.program_pid, 2.0)


_DUMP_ENV = (
    "import json, os, sys, time; open(sys.argv[1], 'w').write(json.dumps(dict(os.environ))); time.sleep(30)"
)


def _spy_popen(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Record the keyword arguments of every ``Popen`` that ``ManagedProcess`` starts."""
    from nacra.adapters import process as process_module

    seen: list[dict] = []
    real = subprocess.Popen

    def popen(*args, **kwargs):  # type: ignore[no-untyped-def]
        seen.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(process_module.subprocess, "Popen", popen)
    return seen


@supervised
@pytest.mark.parametrize("memfd", [True, False], ids=["memfd", "pipe"])
def test_the_supervisor_runs_with_a_fixed_environment_not_the_programs_nor_the_workers(
    tmp_path, monkeypatch, memfd
):
    """A trial's ``LD_PRELOAD`` / ``LD_LIBRARY_PATH`` (a CUDA lib dir, a shim) is the program's, and
    the worker's environment is the worker's: the supervisor's interpreter starts with constants
    only and hands the program its environment through a file descriptor."""
    from nacra.adapters.process import SUPERVISOR_ENV

    if not memfd:
        monkeypatch.delattr(os, "memfd_create", raising=False)
    monkeypatch.setenv("NACRA_WORKER_ONLY", "1")
    started = _spy_popen(monkeypatch)
    out = tmp_path / "env.json"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "NACRA_PROGRAM_ONLY": "1",
        "LD_LIBRARY_PATH": str(tmp_path / "shadow-libs"),
        "BIG": "x" * 100_000,  # more than a pipe holds
    }
    proc = ManagedProcess([PY, "-c", _DUMP_ENV, str(out)], env=env)
    try:
        assert proc.supervised
        seen = json.loads(_wait_for(out))
        assert {k: seen.get(k) for k in env} == env and "NACRA_WORKER_ONLY" not in seen
        assert [kw["env"] for kw in started] == [dict(SUPERVISOR_ENV)]  # constants, nothing else
        assert "NACRA_WORKER_ONLY" not in SUPERVISOR_ENV and "LD_LIBRARY_PATH" not in SUPERVISOR_ENV
    finally:
        proc.terminate(grace_s=1.0)
    with pytest.raises(ValueError):  # like Popen
        ManagedProcess([PY, "-c", "pass"], env={"A=B": "1"})


_PROBE_PARENT = """\
import json, os, sys, time
try:
    data = open(f"/proc/{os.getppid()}/environ", "rb").read()
    names = [e.split(b"=", 1)[0].decode() for e in data.split(b"\\0") if e]
    seen = {"readable": True, "names": names}
except PermissionError:
    seen = {"readable": False, "names": []}
try:
    open(f"/proc/{os.getppid()}/mem", "rb").close()
    seen["mem"] = True
except OSError:
    seen["mem"] = False
seen["own"] = sorted(os.environ)
open(sys.argv[1], "w").write(json.dumps(seen))
time.sleep(30)
"""


@supervised
def test_the_supervisor_environment_holds_nothing_of_the_worker(tmp_path, monkeypatch):
    """A trial reads its parent's ``/proc/<ppid>/environ``: the parent is the supervisor, which
    holds none of the worker's variables (an ``account add --env`` credential, the shell's) and is
    non-dumpable, so neither its environment nor its memory is readable by the trial."""
    name = "NACRA_TEST_FAKE_WORKER_SECRET"
    monkeypatch.setenv(name, "FAKE-not-a-real-key-0000")
    out = tmp_path / "probe.json"
    proc = ManagedProcess(
        [PY, "-c", _PROBE_PARENT, str(out)], env={"PATH": os.environ.get("PATH", "/usr/bin")}
    )
    try:
        seen = json.loads(_wait_for(out))
        with pytest.raises(PermissionError):  # nor by any other process of the same user
            Path(f"/proc/{proc.pid}/environ").read_bytes()
    finally:
        proc.kill()
    assert proc.supervised
    assert name not in seen["own"] and name not in seen["names"]
    assert seen["readable"] is False and seen["mem"] is False  # PR_SET_DUMPABLE 0


@supervised
def test_env_none_still_reaches_the_program(tmp_path, monkeypatch):
    """``env=None`` keeps its meaning (the program gets the worker's environment) although the
    supervisor's interpreter no longer has it: it is fed through the descriptor."""
    monkeypatch.setenv("NACRA_WORKER_ONLY", "1")
    started = _spy_popen(monkeypatch)
    out = tmp_path / "env.json"
    proc = ManagedProcess([PY, "-c", _DUMP_ENV, str(out)])
    try:
        seen = json.loads(_wait_for(out))
    finally:
        proc.terminate(grace_s=1.0)
    assert proc.supervised and seen.get("NACRA_WORKER_ONLY") == "1"
    assert seen.get("PATH") == os.environ.get("PATH")
    assert "NACRA_WORKER_ONLY" not in started[0]["env"]


def test_the_supervisor_refuses_an_environment_feed_cut_short():
    from nacra.adapters import _supervisor
    from nacra.adapters.process import _env_blob

    def feed(data: bytes) -> int:
        r, w = os.pipe()
        os.write(w, data)
        os.close(w)
        return r

    blob = _env_blob({"A": "1", "B": "x=y"})
    assert _supervisor._read_env(feed(blob)) == {"A": "1", "B": "x=y"}
    assert _supervisor._read_env(feed(_env_blob({}))) == {}
    for short in (blob[:-1], blob[: blob.index(b"\0") + 1], b""):
        with pytest.raises(ValueError):
            _supervisor._read_env(feed(short))


@supervised
def test_group_signals_reach_the_program_not_the_supervisor(tmp_path):
    ready, got = tmp_path / "ready", tmp_path / "got"
    script = (
        "import pathlib, signal, sys, time\n"
        f"done = lambda *a: (pathlib.Path({str(got)!r}).write_text('int'), sys.exit(0))\n"
        "signal.signal(signal.SIGINT, done)\n"
        f"pathlib.Path({str(ready)!r}).write_text('1')\n"
        "time.sleep(60)\n"
    )
    proc = ManagedProcess([PY, "-c", script])
    _wait_for(ready)
    proc.signal(signal.SIGINT)  # a Harbor cancel: the program stops on its own terms
    assert proc.wait(10) == 0 and got.read_text() == "int"
    assert proc.program_pid in proc.known_pids  # signalled once, through the group
    # a program that ignores SIGTERM: terminate() still ends it within the grace period
    proc = ManagedProcess(
        [PY, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"]
    )
    time.sleep(0.3)
    program = proc.program_pid
    proc.terminate(grace_s=0.3)
    assert proc.returncode == -signal.SIGKILL and _wait_dead(program, 2.0)


def test_the_docs_name_the_one_way_trial_processes_outlive_the_worker():
    """A supervisor SIGKILLed together with its worker kills nothing: the program's children run
    until a worker starts on that work dir. The opening sentence of the contract says so."""
    from nacra.adapters import _supervisor

    root = Path(__file__).resolve().parents[2]
    text = " ".join((root / "docs" / "INTERFACES.md").read_text(encoding="utf-8").split())
    at = text.index("Trial processes do not outlive their attempt, nor the worker")
    opening = text[at : text.index(". ", at)]
    assert "SIGKILLed together with its worker" in opening and "until a worker starts" in opening
    assert "when the worker was killed with it" in " ".join((_supervisor.__doc__ or "").split())


# ------------------------------------------------------------------------------ bounded capture


def test_a_capture_keeps_the_head_and_the_tail_around_a_marker(tmp_path):
    from nacra.adapters.process import OutputCapture

    data = bytes(range(256)) * 400  # 102400 bytes
    cap = OutputCapture(tmp_path / "out.log", 1000, name="stdout")
    for i in range(0, len(data), 333):  # writes that do not line up with the limit
        os.write(cap.fd, data[i : i + 333])
    omitted = cap.finish()
    assert cap.total == len(data)
    text = (tmp_path / "out.log").read_bytes()
    marker = f"\n[nacra: {omitted} bytes of stdout omitted here".encode()
    head, rest = text.split(marker, 1)
    _, tail = rest.split(b"]\n", 1)
    assert head == data[:500] and tail == data[len(data) - len(tail) :]
    assert omitted == len(data) - 500 - len(tail)  # the marker took its room from the tail
    small = OutputCapture(tmp_path / "small.log", 1000)
    os.write(small.fd, b"short\n")
    assert small.finish() == 0 and (tmp_path / "small.log").read_bytes() == b"short\n"


@pytest.mark.parametrize("cap_bytes", [2, 64, 1000, 4096, 65536])
def test_capture_file_is_at_most_the_cap(tmp_path, cap_bytes):
    """``worker.capture_max_bytes`` bounds the file on disk, marker line included."""
    from nacra.adapters.process import OutputCapture

    for size in (cap_bytes - 1, cap_bytes, cap_bytes + 1, 3 * cap_bytes, 10**6):
        cap = OutputCapture(tmp_path / f"out-{size}.log", cap_bytes, name="stdout")
        os.write(cap.fd, b"y" * min(size, 60_000))
        for _ in range(max(0, size - 60_000) // 60_000):
            os.write(cap.fd, b"y" * 60_000)
        omitted = cap.finish()
        on_disk = (tmp_path / f"out-{size}.log").stat().st_size
        assert on_disk <= cap_bytes, (size, on_disk)
        assert on_disk + omitted >= min(cap.total, cap_bytes) - 200  # only the marker's room is lost


def test_a_bounded_log_keeps_whole_lines_within_the_cap(tmp_path):
    from nacra.adapters.process import BoundedLog

    lines = [json.dumps({"n": i, "pad": "x" * (i % 50)}).encode() + b"\n" for i in range(5000)]
    marker = lambda omitted, limit, name: json.dumps({"omitted_bytes": omitted}).encode() + b"\n"  # noqa: E731
    out = BoundedLog(tmp_path / "rpc.jsonl", 4096, name="rpc", marker=marker)
    for line in lines:
        out.write(line)
    omitted = out.close()
    assert out.close() == omitted  # idempotent
    out.write(b"late\n")  # ignored once closed
    text = (tmp_path / "rpc.jsonl").read_bytes()
    assert len(text) <= 4096 and omitted == sum(map(len, lines)) - len(text) + len(marker(omitted, 0, ""))
    records = [json.loads(line) for line in text.splitlines()]  # every line whole: valid JSON lines
    assert records[0] == {"n": 0, "pad": ""} and records[-1]["n"] == 4999
    assert {"omitted_bytes": omitted} in records


def test_a_capture_that_something_still_holds_open_is_finished_after_the_timeout(tmp_path):
    from nacra.adapters.process import OutputCapture

    cap = OutputCapture(tmp_path / "out.log", 1000)
    holder = os.dup(cap.fd)  # a leftover process that never closes its end
    try:
        os.write(holder, b"x" * 5000)
        t0 = time.monotonic()
        omitted = cap.finish(timeout_s=0.3)
        assert time.monotonic() - t0 < 5
        assert 4000 <= omitted < 4200 and (tmp_path / "out.log").stat().st_size <= 1000
    finally:
        os.close(holder)


@supervised
def test_a_group_member_gets_one_signal_not_two(tmp_path, monkeypatch):
    """The program is in the supervisor's group: the group signal reaches it, and no direct copy
    follows (a second SIGINT can abort a graceful shutdown). A descendant outside the group still
    gets it directly."""
    from nacra.adapters import process as process_module

    out = tmp_path / "family"
    proc = ManagedProcess([PY, "-c", _FAMILY, str(out), "60"])
    try:
        child, grandchild = (int(p) for p in _wait_for(out, 30).split())
        direct: list[int] = []
        monkeypatch.setattr(process_module, "_signal_pid", lambda pid, sig: direct.append(pid))
        monkeypatch.setattr(process_module, "_signal_group", lambda pgid, sig: True)
        proc.signal(signal.SIGCONT)
        assert proc.program_pid not in direct and child not in direct  # same group: once
        assert grandchild in direct  # it left the group with setsid
    finally:
        monkeypatch.undo()
        proc.kill()


def test_reaper_finds_images_by_compose_project_when_no_container_is_left():
    """Harbor --no-delete runs compose down but keeps its images: they are found by the project the
    trial is named after, and only images every tag of which names that project are removed."""
    import json

    calls: list[list[str]] = []
    projects = {
        "sha256:a": "task__ab12cd__env",  # this trial's environment: removed
        "sha256:b": "task__ab12cd__env",  # tagged as a shared base image too: kept
        "sha256:c": "task__zz99yy__env",  # another trial's: kept
        "sha256:d": "someones-stack",  # another user's compose project: kept
    }
    tags = {
        "sha256:a": ["task__ab12cd__env-main:latest"],
        "sha256:b": ["task__ab12cd__env-db:latest", "postgres:16"],
        "sha256:c": ["task__zz99yy__env-main:latest"],
        "sha256:d": ["someones-stack-web:latest"],
    }

    def runner(argv, **kw):
        calls.append(argv)
        if argv[1] == "images":
            return subprocess.CompletedProcess(argv, 0, stdout="\n".join(projects) + "\n", stderr="")
        if argv[1:3] == ["image", "inspect"] and "{{json .RepoTags}}" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(tags[argv[-1]]), stderr="")
        if argv[1:3] == ["image", "inspect"]:
            lines = [f"{i} {projects[i]}" for i in argv[5:]]
            return subprocess.CompletedProcess(argv, 0, stdout="\n".join(lines) + "\n", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    ContainerReaper(["docker"], runner=runner).remove_project_images(["Task__AB12CD"], "tr_x")
    assert [c for c in calls if c[1] == "rmi"] == [["docker", "rmi", "sha256:a"]]
    ContainerReaper(["docker"], runner=runner).remove_project_images(
        ["../etc", ""], "tr_x"
    )  # not a project name
    assert sum(1 for c in calls if c[1] == "images") == 1


def test_harbor_trial_names_give_the_compose_project_prefixes(tmp_path):
    from nacra.adapters.harbor import compose_project_prefixes

    job = tmp_path / "harbor" / "tr_01-a1"
    (job / "task__AbC123").mkdir(parents=True)
    (job / "task__AbC123" / "config.json").write_text("{}")
    (job / "config.json").write_text("{}")  # the job's own config: not a trial
    (job / "notes").mkdir()  # no config.json: not a trial
    (tmp_path / "elsewhere").mkdir()
    (job / "linked").symlink_to(tmp_path / "elsewhere")
    assert compose_project_prefixes(tmp_path) == ["task__abc123"]
    assert compose_project_prefixes(tmp_path / "missing") == []
