"""The worker's live load (#9): parsed from /proc, clamped, absent where the OS reports nothing."""

from __future__ import annotations

from pathlib import Path

import pytest

from nacra.worker.load import LoadReader

MEMINFO = "MemTotal:       16384000 kB\nMemFree:  1000 kB\nMemAvailable:    8192000 kB\n"
PSI = "some avg10=12.50 avg60=3.00 avg300=1.00 total=123\nfull avg10=4.25 avg60=1.00 avg300=0.50 total=45\n"


def _proc(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / "proc" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _stat(user: int, idle: int, iowait: int = 0) -> str:
    return f"cpu  {user} 0 0 {idle} {iowait} 0 0 0 0 0\ncpu0 1 2 3 4 5 6 7 8 9 10\n"


def test_reads_memory_pressure_and_cpu_idle(tmp_path: Path) -> None:
    root = _proc(tmp_path, {"meminfo": MEMINFO, "pressure/memory": PSI, "stat": _stat(100, 900)})
    reader = LoadReader(root)
    first = reader.read()
    assert first is not None
    assert first.mem_available_bytes == 8192000 * 1024
    assert (first.mem_pressure_some_avg10, first.mem_pressure_full_avg10) == (12.5, 4.25)
    assert first.cpu_idle_frac is None  # no previous read to measure from
    (root / "proc" / "stat").write_text(_stat(100 + 75, 900 + 20, 5))  # 100 ticks, 25 of them idle
    assert reader.read().cpu_idle_frac == pytest.approx(0.25)


def test_a_host_without_proc_reports_no_load(tmp_path: Path) -> None:
    assert LoadReader(tmp_path).read() is None


def test_a_kernel_without_psi_reports_the_rest(tmp_path: Path) -> None:
    load = LoadReader(_proc(tmp_path, {"meminfo": MEMINFO})).read()
    assert load is not None and load.mem_available_bytes is not None
    assert load.mem_pressure_some_avg10 is None and load.cpu_idle_frac is None


def test_garbage_and_out_of_range_values_never_fail_a_poll(tmp_path: Path) -> None:
    root = _proc(
        tmp_path,
        {
            "meminfo": "MemAvailable: lots kB\n",
            "pressure/memory": "some avg10=250.0 total=1\nfull avg10=nan total=1\n",
            "stat": "cpu  x y z\n",
        },
    )
    load = LoadReader(root).read()
    assert load is not None
    assert load.mem_available_bytes is None and load.cpu_idle_frac is None
    assert load.mem_pressure_some_avg10 == 100.0 and load.mem_pressure_full_avg10 is None
