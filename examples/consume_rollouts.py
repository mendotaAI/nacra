"""A trainer-side consumer of `nacra rollout follow` (one JSON object per line on stdin).

    nacra rollout follow --campaign rl-data --after-seq "$(cat .cursor 2>/dev/null || echo 0)" \\
      | python3 consume_rollouts.py --cursor .cursor

It keeps the rollouts that count (trial -> change), drops retracted ones, and writes the seq of each
change it handled to --cursor after handling it, so a restart resumes where it stopped without
handling a change twice. Replace `handle` with your trainer's code: add the rollout to a replay
buffer (read its trajectory with `nacra rollout read TRIAL trajectory.json`), weight it by how many
policy versions behind it is (`policy_seq`), or remove a retracted one.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from typing import Any


def handle(change: dict[str, Any], counted: dict[str, dict[str, Any]]) -> str:
    """Apply one change; return a line describing it."""
    trial = change["trial"]
    if change["change"] == "rollout":
        counted[trial] = change
        version = f" policy={change['policy_version']}" if "policy_version" in change else ""
        return f"+ {trial} {change['task']} reward={change['reward']}{version}"
    counted.pop(trial, None)
    return f"- {trial} ({change['verdict']})"


def save_cursor(path: str, seq: int) -> None:
    """Write ``seq`` to ``path`` atomically (a crash leaves the old cursor or the new one)."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".cursor-")
    with os.fdopen(fd, "w") as f:
        f.write(f"{seq}\n")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cursor", help="File that keeps the seq of the last change handled.")
    args = parser.parse_args(argv)
    counted: dict[str, dict[str, Any]] = {}
    for line in sys.stdin:
        if not line.strip():
            continue
        change = json.loads(line)
        sys.stdout.write(handle(change, counted) + "\n")
        sys.stdout.flush()
        if args.cursor:
            save_cursor(args.cursor, change["seq"])
    sys.stderr.write(f"{len(counted)} rollout(s) count\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
