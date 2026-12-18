"""A trial's peak memory (#12): summed over the adapter's process tree and over the trial's labelled
containers, recorded by the worker as ``resources.mem_peak_bytes``."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from nacra.core.models import Outcome, OutcomeStatus
from nacra.worker import memwatch
from nacra.worker.loop import _with_peak
from nacra.worker.memwatch import PEAK_METRIC, PeakMemory

PAGE = 4096


def _proc(root: Path, pid: int, ppid: int, pages: int, comm: str = "py") -> None:
    d = root / str(pid)
    d.mkdir(parents=True)
    (d / "stat").write_text(f"{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 4194560 ...\n")
    (d / "statm").write_text(f"{pages * 2} {pages} 0 0 0 0 0\n")


def test_sums_the_process_tree_under_the_roots(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    _proc(proc, 100, 1, 1000)  # the adapter (root)
    _proc(proc, 101, 100, 500, comm="a (weird) name")  # its child, comm with spaces and parentheses
    _proc(proc, 102, 101, 250)  # a grandchild
    _proc(proc, 200, 1, 9999)  # another trial's process: not counted
    watch = PeakMemory("tr_x", lambda: [100], proc=proc)
    watch._page = PAGE
    watch.sample_processes()
    assert watch.peak() == (1000 + 500 + 250) * PAGE
    (proc / "102" / "statm").write_text("0 10 0 0 0 0 0\n")  # usage falls: the peak stays
    watch.sample_processes()
    assert watch.peak() == (1000 + 500 + 250) * PAGE


def test_sums_the_trials_containers_by_their_cgroup_peak(tmp_path: Path) -> None:
    proc, cgroups = tmp_path / "proc", tmp_path / "cgroup"
    for cid, pid, peak in (("c1", 501, 300 << 20), ("c2", 502, 200 << 20)):
        (proc / str(pid)).mkdir(parents=True)
        (proc / str(pid) / "cgroup").write_text(f"0::/system.slice/docker-{cid}.scope\n")
        group = cgroups / "system.slice" / f"docker-{cid}.scope"
        group.mkdir(parents=True)
        (group / "memory.peak").write_text(f"{peak}\n")
    calls: list[list[str]] = []

    def runner(argv, **_kw):
        calls.append(argv)
        if argv[1] == "ps":
            assert "label=nacra.trial=tr_x" in argv
            return subprocess.CompletedProcess(argv, 0, "c1\nc2\n", "")
        pid = {"c1": "501", "c2": "502"}[argv[-1]]
        return subprocess.CompletedProcess(argv, 0, pid + "\n", "")

    watch = PeakMemory("tr_x", list, runtimes=["docker"], proc=proc, cgroup_root=cgroups, runner=runner)
    watch.sample_containers()
    assert watch.peak() == 500 << 20
    watch.sample_containers()  # cgroups are remembered: only `ps` is asked again
    assert sum(1 for c in calls if c[1] == "inspect") == 2


def test_a_cgroup_path_outside_the_cgroup_root_is_ignored(tmp_path: Path) -> None:
    proc, cgroups = tmp_path / "proc", tmp_path / "cgroup"
    (proc / "9").mkdir(parents=True)
    (proc / "9" / "cgroup").write_text("0::/../../etc\n")
    cgroups.mkdir()

    def runner(argv, **_kw):
        return subprocess.CompletedProcess(argv, 0, "c9\n" if argv[1] == "ps" else "9\n", "")

    watch = PeakMemory("tr_x", list, runtimes=["docker"], proc=proc, cgroup_root=cgroups, runner=runner)
    watch.sample_containers()
    assert watch.peak() is None


def test_nothing_is_measured_without_proc(tmp_path: Path) -> None:
    watch = PeakMemory("tr_x", lambda: [1], proc=tmp_path / "absent")
    watch.start()
    assert watch.stop() is None


def test_the_workers_measurement_replaces_a_programs_own_metric() -> None:
    claimed = Outcome(status=OutcomeStatus.COMPLETED, metrics={PEAK_METRIC: 1, "steps": 3})
    out = _with_peak(claimed, 123456)
    assert out.metrics == {PEAK_METRIC: 123456, f"adapter.{PEAK_METRIC}": 1, "steps": 3}
    plain = Outcome(status=OutcomeStatus.COMPLETED, metrics={"steps": 3})
    assert _with_peak(plain, None) is plain


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc is Linux")
def test_a_real_trial_records_its_peak(api, builders, make_worker, monkeypatch) -> None:
    monkeypatch.setattr(memwatch, "SAMPLE_INTERVAL_S", 0.2)
    worker = make_worker()
    worker.start()
    agent = [sys.executable, "agent.py"]  # the toy task's agent, run in the task dir
    api.queue.append(builders["assignment"](builders["trial"](command=agent, env={"TOY_MODE": "alloc"})))
    assert worker.run_once().status == "committed"
    peak = api.last("commit_trial")["outcome"].metrics[PEAK_METRIC]
    assert peak >= 64 << 20
