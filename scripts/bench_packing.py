"""Packing density of the scheduler: slots only vs ``core.resources`` by request vs by observed peaks.

A simulation with the real control plane and scheduler (in-process, the control-plane test fakes for
everything else, a temporary home) and simulated time: ``--hosts`` hosts of 8 CPUs and 16 GiB poll for
work until the scheduler refuses them; each trial runs for a sampled duration and commits the peak
memory it "measured"; time jumps to the next trial end. Run from a source checkout::

    uv run python scripts/bench_packing.py
    uv run python scripts/bench_packing.py --hosts 8 --trials 600 --seed 7

The workload has two arms whose trials declare ``--big-mb`` and ``--small-mb`` of memory but peak far
lower (log-normal around ``--big-peak-mb`` / ``--small-peak-mb``), as agent trials that mostly wait on
a model do. Modes:

``slots``     no resources declared; each host has the slots that keep the worst case (every trial
              a big one) within its memory: what an operator sets without core.resources.
``request``   resources declared, ``scheduler.memory_basis: request``: packed by what trials declare.
``observed``  ``scheduler.memory_basis: observed``: packed by the p95 of measured peaks plus 25%
              (each task version starts from its request until ``observed_min_samples`` committed).

Reported per mode: simulated makespan, mean trials running per host, and the highest sum of real
(sampled) peaks on one host at any time against its 16 GiB: packing must never pass it.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "control"))
sys.path.insert(0, str(ROOT / "scripts"))

from bench_control_db import make_env  # noqa: E402
from control_fakes import WORKER, Env, host_facts, spec  # noqa: E402

from nacra.core.bundle import ScrubReport  # noqa: E402
from nacra.core.models import CampaignSpec, Classification, ClassKind, Outcome, OutcomeStatus  # noqa: E402

MIB = 1 << 20
HOST_MB = 16 * 1024
RESERVE_MB = 1024


def campaign(mode: str, trials: int, tasks: int, big_mb: int, small_mb: int) -> CampaignSpec:
    base = spec("camp", k=max(1, trials // (2 * tasks))).model_dump(mode="json")
    big = base["arms"][0]
    small = json.loads(json.dumps(big))
    big["name"], small["name"] = "big", "small"
    small["model"] = "model-b"
    if mode != "slots":
        big["harness"]["resources"] = {"memory_mb": big_mb, "cpus": 1}
        small["harness"]["resources"] = {"memory_mb": small_mb, "cpus": 1}
    base["arms"] = [big, small]
    return CampaignSpec.model_validate(base)


def commit(env: Env, assignment: Any, peak_bytes: int) -> None:
    ref = env.upload(assignment)
    env.api(WORKER).commit_trial(
        assignment.trial.id,
        assignment.lease.id,
        assignment.lease.epoch,
        outcome=Outcome(
            status=OutcomeStatus.COMPLETED,
            passed=True,
            reward=1.0,
            metrics={"resources.mem_peak_bytes": peak_bytes},
        ),
        classification=Classification(kind=ClassKind.OK),
        bundle=ref,
        scrub=ScrubReport(clean=True, scanned_files=2),
        facts_digest=host_facts().digest(),
        op_id=env.op("trial.commit"),
    )


def simulate(mode: str, args: argparse.Namespace) -> dict[str, Any]:
    rng = random.Random(args.seed)  # noqa: S311 (a reproducible simulation, not a secret)
    overrides: dict[str, Any] = {"scheduler": {"memory_reserve_mb": RESERVE_MB}}
    if mode == "observed":
        overrides["scheduler"].update(memory_basis="observed", observed_min_samples=5, observed_margin=0.25)
    with tempfile.TemporaryDirectory() as home:
        env = make_env(Path(home), parquet=False, overrides=overrides)
        now = [0.0]
        env.plane.scheduler._monotonic = lambda: now[0]  # observed values expire on simulated time
        for i in range(args.tasks):
            env.task(f"t{i:03d}")
        slots = (HOST_MB - RESERVE_MB) // args.big_mb if mode == "slots" else 64
        hosts = [env.host(f"host-{h}", slots=slots) for h in range(args.hosts)]
        env.apply(campaign(mode, args.trials, args.tasks, args.big_mb, args.small_mb))
        total = len(env.plane.repo.trials(campaign="camp"))

        def peak_of(arm: str) -> int:
            mean = args.big_peak_mb if arm == "big" else args.small_peak_mb
            return int(min(rng.lognormvariate(math.log(mean), 0.35), 3 * mean) * MIB)

        running: list[tuple[float, str, Any, int]] = []  # (end time, host, assignment, peak bytes)
        done, busy_area, worst_mb = 0, 0.0, 0.0
        while done < total:
            for host in hosts:
                while (assignment := env.lease(host)) is not None:
                    duration = rng.uniform(args.min_s, args.max_s)
                    running.append((now[0] + duration, host, assignment, peak_of(assignment.trial.spec.arm)))
            for host in hosts:
                worst_mb = max(worst_mb, sum(p for _, h, _, p in running if h == host) / MIB)
            if not running:
                raise SystemExit(f"{mode}: nothing runs and {total - done} trials are left: unplaceable")
            running.sort(key=lambda r: r[0])
            end, _host, assignment, peak = running.pop(0)
            busy_area += (len(running) + 1) * (end - now[0])
            now[0] = end
            commit(env, assignment, peak)
            done += 1
        env.plane.close()
    makespan = now[0]
    return {
        "mode": mode,
        "slots_per_host": slots,
        "makespan_h": round(makespan / 3600, 2),
        "mean_running_per_host": round(busy_area / makespan / args.hosts, 2),
        "worst_host_real_peak_mb": round(worst_mb),
        "host_memory_mb": HOST_MB,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--hosts", type=int, default=4)
    parser.add_argument("--trials", type=int, default=400)
    parser.add_argument("--tasks", type=int, default=10)
    parser.add_argument("--big-mb", type=int, default=4096, help="memory_mb the big arm declares")
    parser.add_argument("--small-mb", type=int, default=1024, help="memory_mb the small arm declares")
    parser.add_argument("--big-peak-mb", type=float, default=900.0, help="typical real peak of a big trial")
    parser.add_argument(
        "--small-peak-mb", type=float, default=300.0, help="typical real peak of a small trial"
    )
    parser.add_argument("--min-s", type=float, default=120.0, help="shortest trial (simulated seconds)")
    parser.add_argument("--max-s", type=float, default=900.0, help="longest trial (simulated seconds)")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--modes", default="slots,request,observed")
    args = parser.parse_args(argv)
    results = [simulate(mode, args) for mode in args.modes.split(",")]
    base = results[0]["makespan_h"]
    for r in results:
        r["speedup_vs_first"] = round(base / r["makespan_h"], 2)
    print(json.dumps({"params": vars(args), "results": results}, indent=1))  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())
