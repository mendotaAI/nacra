"""Fakes of the other modules' protocols and helpers for the control-plane tests.

The fakes implement just enough of ``TaskStore``, ``PolicyEngine``, ``VerdictMachine``, ``Catalog``,
``BlobStore`` and ``BundleReader`` (from :mod:`nacra.core.interfaces`) to exercise the control plane.
``FakePolicyEngine`` evaluates policy sources as *Python* expressions with attribute access over maps
(``host.facts.work_disk.kind == "ssd"``), which keeps the tests independent of the CEL module.
"""

from __future__ import annotations

import hashlib
import io
import itertools
import json
import shutil
import tarfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import nacra
from nacra.control.plane import Components, ControlPlane
from nacra.control.service import ControlService
from nacra.core.api import QueryResult, TrialAssignment, api_revision
from nacra.core.bundle import (
    BundleEntry,
    BundleIndex,
    BundleRef,
    ScrubReport,
    UploadKind,
    UploadObject,
    bundle_key,
)
from nacra.core.clock import FakeClock
from nacra.core.config import NacraConfig
from nacra.core.errors import Conflict, InvalidRequest, NotFound, PolicyDenied
from nacra.core.ids import IdPrefix, digest_bytes, new_id
from nacra.core.models import (
    REWARD_VERDICTS,
    VERDICT_TRANSITIONS,
    ApprovalClass,
    ArmStats,
    CampaignSpec,
    Classification,
    ClassKind,
    Decision,
    DecisionState,
    DiskFacts,
    DiskKind,
    HostFacts,
    Outcome,
    OutcomeStatus,
    Policy,
    PolicyHook,
    PolicyResult,
    Principal,
    Role,
    Task,
    TaskSubtree,
    TaskVersion,
    Trial,
    Verdict,
    VerdictRecord,
    Workspace,
    WorkspaceCommit,
    WorkspaceRebase,
    WorkspaceRebasePlan,
    WorkspaceSnapshot,
    WorkspaceStage,
)
from nacra.policy.verdicts import PolicyVerdictMachine
from nacra.tasks.layout import environment_resources

# ==================================================================================== task store

DEFAULT_FILES = {
    "instruction.md": "Write hello.txt\n",
    "task.toml": '[metadata]\nsuite = "toy"\n',
    "environment/Dockerfile": "FROM scratch\n",
    "tests/test.sh": "test -f hello.txt\n",
    "solution/solve.sh": "echo hi > hello.txt\n",
}


def _sha1(data: str) -> str:
    return hashlib.sha1(data.encode()).hexdigest()


def _read_dir(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): p.read_text() for p in sorted(root.rglob("*")) if p.is_file()}


class FakeTaskStore:
    """In-memory task store: versions are hashes of file maps, subtrees hashes of their files."""

    def __init__(self, clock: FakeClock) -> None:
        self._clock = clock
        self.tasks: dict[str, Task] = {}
        self.versions: dict[str, list[TaskVersion]] = {}
        self.files: dict[str, dict[str, str]] = {}  # version id -> files
        self.commits: dict[str, str] = {}  # commit -> version id
        self.head_commit: dict[str, str] = {}
        self.snapshots: dict[str, dict[str, str]] = {}  # snapshot id -> files (no ref names them)
        self.owed: dict[str, dict[str, str]] = {}  # workspace -> files a recorded rebase owes
        self._counter = itertools.count(1)

    def init(self) -> None:
        return None

    def _subtrees(self, files: Mapping[str, str]) -> dict[TaskSubtree, str | None]:
        out: dict[TaskSubtree, str | None] = {}
        for subtree, path in {
            TaskSubtree.INSTRUCTION: "instruction.md",
            TaskSubtree.CONFIG: "task.toml",
            TaskSubtree.ENVIRONMENT: "environment",
            TaskSubtree.TESTS: "tests",
            TaskSubtree.SOLUTION: "solution",
        }.items():
            members = {k: v for k, v in files.items() if k == path or k.startswith(path + "/")}
            out[subtree] = _sha1(json.dumps(members, sort_keys=True)) if members else None
        named = {"instruction.md", "task.toml", "environment", "tests", "solution"}
        other = {k: v for k, v in files.items() if k.split("/", 1)[0] not in named}
        out[TaskSubtree.OTHER] = _sha1(json.dumps(other, sort_keys=True)) if other else None
        return out

    def commit_files(
        self,
        task: str,
        files: Mapping[str, str],
        *,
        author: Principal | None = None,
        labels: Mapping[str, str] | None = None,
    ) -> TaskVersion:
        version_id = _sha1(json.dumps(dict(files), sort_keys=True))
        commit = _sha1(f"{version_id}:{next(self._counter)}")
        now = self._clock.now()
        merged = {"suite": "toy", **dict(labels or {})}
        existing = next((v for v in self.versions.get(task, []) if v.id == version_id), None)
        version = existing or TaskVersion(
            id=version_id,
            task=task,
            commit=commit,
            subtrees=self._subtrees(files),
            labels=merged,
            author=author,
            created_at=now,
            resources=environment_resources(files.get("task.toml", "").encode()),  # as the real store
        )
        if existing is None:
            self.versions.setdefault(task, []).append(version)
            self.files[version_id] = dict(files)
        self.commits[commit] = version_id
        self.head_commit[task] = commit
        prior = self.tasks.get(task)
        self.tasks[task] = Task(
            name=task,
            head=version_id,
            head_commit=commit,
            labels=merged,
            created_at=prior.created_at if prior else now,
            updated_at=now,
        )
        return version

    def import_dir(
        self,
        task: str,
        src: Path,
        *,
        message: str,
        author: Principal,
        labels: Mapping[str, str] | None = None,
        warnings: list[str] | None = None,
        if_base: str | None = None,
    ) -> TaskVersion:
        head = self.head_commit.get(task)
        if if_base is not None and if_base != head:
            raise Conflict("task moved", current=head, expected=if_base)
        return self.commit_files(task, _read_dir(src), author=author, labels=labels)

    def snapshot(self, src: Path, *, warnings: list[str] | None = None, task: str | None = None) -> str:
        files = _read_dir(src)
        tree = _sha1(json.dumps(files, sort_keys=True))
        self.snapshots[tree] = files
        return tree

    def advance(
        self,
        task: str,
        tree: str,
        *,
        message: str,
        author: Principal,
        labels: Mapping[str, str] | None = None,
        if_base: str | None = None,
    ) -> TaskVersion:
        head = self.head_commit.get(task)
        if if_base is not None and if_base != head:
            raise Conflict("task moved", current=head, expected=if_base)
        return self.commit_files(task, self.snapshots[tree], author=author, labels=labels)

    def snapshot_workspace(
        self, workspace: Workspace, *, warnings: list[str] | None = None
    ) -> WorkspaceSnapshot:
        tree = self.snapshot(Path(workspace.path), warnings=warnings)
        return WorkspaceSnapshot(tree=tree, base_commit=workspace.base_commit)

    def list(self, labels: Mapping[str, str] | None = None) -> list[Task]:
        return [
            t for t in self.tasks.values() if all(t.labels.get(k) == v for k, v in (labels or {}).items())
        ]

    def heads(self) -> dict[str, str]:
        return dict(self.head_commit)

    def get(self, task: str) -> Task:
        if task not in self.tasks:
            raise NotFound("task", task)
        return self.tasks[task]

    def version(self, task: str, version: str | None = None) -> TaskVersion:
        record = self.get(task)
        wanted = record.head if version is None else self.commits.get(version, version)
        for v in self.versions.get(task, []):
            if v.id == wanted:
                return v
        raise NotFound("task version", str(version))

    def history(self, task: str, limit: int = 50) -> list[TaskVersion]:
        return list(reversed(self.versions.get(task, [])))[:limit]

    def changed_subtrees(self, a: TaskVersion, b: TaskVersion) -> set[TaskSubtree]:
        return {s for s in TaskSubtree if a.subtrees.get(s) != b.subtrees.get(s)}

    def materialize(self, task: str, version: str, dest: Path) -> Path:
        for rel, text in self.files[self.version(task, version).id].items():
            path = dest / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return dest

    def archive(self, task: str, version: str) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for rel, text in sorted(self.files[self.version(task, version).id].items()):
                data = text.encode()
                info = tarfile.TarInfo(rel)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    def open_workspace(self, task: str, *, holder: Principal, lease_id: str, root: Path) -> Workspace:
        return self.adopt_workspace(self.prepare_workspace(task, root=root), holder=holder, lease_id=lease_id)

    def prepare_workspace(self, task: str, *, root: Path) -> WorkspaceStage:
        head = self.version(task)
        ws_id = new_id(IdPrefix.WORKSPACE)
        staging = root / ".staging" / ws_id
        self.materialize(task, head.id, staging)
        return WorkspaceStage(
            id=ws_id,
            task=task,
            base_commit=self.head_commit[task],
            base_version=head.id,
            path=str(root / ws_id),
            staging=str(staging),
        )

    def adopt_workspace(
        self, stage: WorkspaceStage, *, holder: Principal, lease_id: str, write_back: bool = True
    ) -> Workspace:
        head = self.version(stage.task)
        path = Path(stage.path)
        if head.id == stage.base_version:
            Path(stage.staging).rename(path)
        else:  # the head moved since the files were written
            self.materialize(stage.task, head.id, path)
        return Workspace(
            id=stage.id,
            task=stage.task,
            base_commit=self.head_commit[stage.task],
            base_version=head.id,
            path=str(path),
            holder=holder,
            lease_id=lease_id,
            opened_at=self._clock.now(),
        )

    def discard_workspace_stage(self, stage: WorkspaceStage) -> None:
        shutil.rmtree(stage.staging, ignore_errors=True)

    def commit_workspace(
        self,
        workspace: Workspace,
        *,
        message: str,
        if_base: str,
        author: Principal,
        warnings: list[str] | None = None,
        snapshot: WorkspaceSnapshot | None = None,
        write_back: bool = True,
    ) -> WorkspaceCommit:
        if if_base != self.head_commit[workspace.task]:
            raise Conflict(
                "task moved",
                current=self.head_commit[workspace.task],
                expected=if_base,
                preview="<<<<<<< fake",
            )
        previous = self.version(workspace.task)
        files = self.snapshots[snapshot.tree] if snapshot is not None else _read_dir(Path(workspace.path))
        if self.files.get(previous.id) == files:  # like git: a commit with no change writes nothing
            version = previous
        else:
            version = self.commit_files(workspace.task, files, author=author)
        return WorkspaceCommit(
            workspace=workspace.id,
            task=workspace.task,
            commit=self.head_commit[workspace.task],
            version=version.id,
            previous_version=previous.id,
            changed=sorted(self.changed_subtrees(previous, version)),
        )

    def workspace_tree(self, workspace: Workspace) -> str:
        return _sha1(json.dumps(_read_dir(Path(workspace.path)), sort_keys=True))

    def rebase_workspace(self, workspace: Workspace, *, author: Principal) -> WorkspaceRebase:
        result = self.apply_rebase(workspace, self.prepare_rebase(workspace, author=author), author=author)
        self.sync_workspace_files(workspace)
        return result

    def prepare_rebase(self, workspace: Workspace, *, author: Principal) -> WorkspaceRebasePlan:
        """Head files plus the workspace's own edits (no conflict detection in the fake)."""
        head = self.version(workspace.task)
        mine = _read_dir(Path(workspace.path))
        snapshot = _sha1(json.dumps(mine, sort_keys=True))
        self.snapshots[snapshot] = mine
        plan = WorkspaceRebasePlan(
            workspace=workspace.id,
            task=workspace.task,
            base_commit=workspace.base_commit,
            head_commit=self.head_commit[workspace.task],
            snapshot=snapshot,
            snapshot_commit=_sha1(f"draft:{snapshot}"),
        )
        if workspace.base_version == head.id:
            return plan
        base_files = self.files[workspace.base_version]
        merged = dict(self.files[head.id])
        for rel in set(base_files) | set(mine):
            if base_files.get(rel) != mine.get(rel):
                if rel in mine:
                    merged[rel] = mine[rel]
                else:
                    merged.pop(rel, None)
        tree = _sha1(json.dumps(merged, sort_keys=True))
        self.snapshots[tree] = merged
        return plan.model_copy(update={"merged": tree})

    def apply_rebase(
        self, workspace: Workspace, plan: WorkspaceRebasePlan, *, author: Principal
    ) -> WorkspaceRebase:
        head = self.version(workspace.task)
        moved = workspace.model_copy(
            update={"base_commit": self.head_commit[workspace.task], "base_version": head.id}
        )
        if plan.merged is not None:
            self.owed[workspace.id] = self.snapshots[plan.merged]
        return WorkspaceRebase(workspace=moved, clean=True)

    def sync_workspace_files(self, workspace: Workspace) -> list[str]:
        merged = self.owed.pop(workspace.id, None)
        if merged is not None:
            root = Path(workspace.path)
            shutil.rmtree(root)
            for rel, text in merged.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text)
        return []

    def close_workspace(self, workspace: Workspace) -> None:
        shutil.rmtree(workspace.path, ignore_errors=True)

    def set_labels(self, task: str, labels: Mapping[str, str]) -> Task:
        record = self.get(task).model_copy(update={"labels": dict(labels)})
        self.tasks[task] = record
        return record


# =================================================================================== policy engine


class NS(dict):
    """A map with attribute access, so Python policy sources read like CEL."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def wrap(value: Any) -> Any:
    if isinstance(value, Mapping):
        return NS({k: wrap(v) for k, v in value.items()})
    if isinstance(value, list):
        return [wrap(v) for v in value]
    return value


_STRICTNESS = {ApprovalClass.AUTO: 0, ApprovalClass.CONTROLLER: 1, ApprovalClass.OWNER: 2}


def _python_source(source: str) -> str:
    """``source`` without CEL ``//`` line comments outside string literals, so Python can compile
    a source that ends in a comment (whose text, such as a zero-width non-joiner, Python refuses)."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(source):
        ch = source[i]
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < len(source):
                out.append(source[i + 1])
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            out.append(ch)
        elif source.startswith("//", i):
            end = source.find("\n", i)
            i = len(source) if end < 0 else end
            continue
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class FakePolicyEngine:
    def __init__(self) -> None:
        self.evaluations = 0

    def load_dir(self, directory: Path) -> list[Policy]:
        return [self.load_file(path) for path in sorted(directory.glob("*.cel"))]

    def load_file(self, path: Path) -> Policy:
        meta: dict[str, str] = {}
        body = []
        for line in path.read_text().splitlines():
            if line.startswith("//") and ":" in line:
                key, _, value = line[2:].partition(":")
                meta[key.strip()] = value.strip()
            else:
                body.append(line)
        source = "\n".join(body).strip()
        if "hook" not in meta:
            raise InvalidRequest(f"policy {path.stem!r} needs a '// hook:' header line")
        policy = Policy(
            name=path.stem,
            hook=PolicyHook(meta["hook"]),
            source=source,
            hash=digest_bytes(source.encode()),
            description=meta.get("description", ""),
            fix=meta.get("fix", ""),
        )
        self.compile(policy)
        return policy

    def compile(self, policy: Policy) -> None:
        try:
            compile(_python_source(policy.source), policy.name, "eval")
        except SyntaxError as exc:
            raise InvalidRequest(f"cannot parse {policy.name}: {exc.msg}") from exc

    def evaluate(
        self, policy: Policy, context: Mapping[str, Any], arms: Mapping[str, ArmStats] | None = None
    ) -> PolicyResult:
        self.evaluations += 1
        env = {k: wrap(v) for k, v in context.items()}
        env["arm"] = lambda name: wrap((arms or {})[name].cel_value())
        try:
            value = eval(_python_source(policy.source), {"__builtins__": {}}, env)
        except Exception as exc:
            return PolicyResult(policy=policy.name, hook=policy.hook, hash=policy.hash, error=str(exc))
        return PolicyResult(policy=policy.name, hook=policy.hook, hash=policy.hash, value=value)

    def check(
        self,
        hook: PolicyHook,
        policies: Sequence[Policy],
        context: Mapping[str, Any],
        arms: Mapping[str, ArmStats] | None = None,
    ) -> list[PolicyResult]:
        return [self.evaluate(p, context, arms) for p in policies if p.hook is hook]

    def require(
        self,
        hook: PolicyHook,
        policies: Sequence[Policy],
        context: Mapping[str, Any],
        arms: Mapping[str, ArmStats] | None = None,
    ) -> list[PolicyResult]:
        results = self.check(hook, policies, context, arms)
        by_name = {p.name: p for p in policies}
        for r in results:
            if r.error is not None or r.value is not True:
                raise PolicyDenied(r.policy, by_name[r.policy].fix, policy_hash=r.hash)
        return results

    def approval_class(self, policies: Sequence[Policy], context: Mapping[str, Any]) -> ApprovalClass:
        classes = [
            ApprovalClass(r.value)
            for r in self.check(PolicyHook.APPROVAL, policies, context)
            if r.error is None and isinstance(r.value, str)
        ]
        return max(classes, key=_STRICTNESS.__getitem__) if classes else ApprovalClass.CONTROLLER

    def qualify(
        self, policies: Sequence[Policy], arms: Mapping[str, ArmStats], context: Mapping[str, Any]
    ) -> bool | None:
        results = self.check(PolicyHook.QUALIFY, policies, context, arms)
        if not results:
            return None
        return all(r.error is None and r.value is True for r in results)

    def decided(
        self, policies: Sequence[Policy], arms: Mapping[str, ArmStats], context: Mapping[str, Any]
    ) -> bool:
        names = list(arms)
        options = []
        for name in names:
            s = arms[name]
            options.append([(p, f) for p in range(s.remaining + 1) for f in range(s.remaining + 1 - p)])
        seen: set[bool | None] = set()
        for combo in itertools.product(*options):
            future = {
                name: arms[name].model_copy(
                    update={
                        "genuine_pass": arms[name].genuine_pass + p,
                        "genuine_fail": arms[name].genuine_fail + f,
                    }
                )
                for name, (p, f) in zip(names, combo, strict=True)
            }
            seen.add(self.qualify(policies, future, context))
            if len(seen) > 1:
                return False
        return True


# ================================================================================ verdict machine


class FakeVerdictMachine:
    def __init__(self, engine: FakePolicyEngine) -> None:
        self._engine = engine

    def propose(
        self,
        trial: Trial,
        verdict: Verdict,
        *,
        principal: Principal,
        reason: str | None,
        evidence: Sequence[str],
        decision: Decision | None,
        policies: Sequence[Policy],
        task_version: TaskVersion,
        now: datetime,
    ) -> VerdictRecord:
        edges = VERDICT_TRANSITIONS.get(trial.verdict, {})
        if verdict not in edges:
            raise PolicyDenied("core.verdict.transition", f"{trial.verdict} cannot become {verdict}")
        if edges[verdict] and (decision is None or decision.state is not DecisionState.RATIFIED):
            raise PolicyDenied("core.verdict.decision", "cite a ratified decision D-n")
        PolicyVerdictMachine._check_evidence(trial, verdict)  # the real built-in invariant
        context = {"transition": {"from": trial.verdict.value, "to": verdict.value, "reason": reason or ""}}
        for result in self._engine.check(PolicyHook.VERDICT, policies, context):
            if result.value is not True:
                fix = next(p.fix for p in policies if p.name == result.policy)
                raise PolicyDenied(result.policy, fix, policy_hash=result.hash)
        reward = trial.outcome.reward if verdict in REWARD_VERDICTS and trial.outcome else None
        return VerdictRecord(
            trial=trial.id,
            verdict=verdict,
            reason=reason,
            reward=reward,
            previous=trial.verdict,
            proposed_by=principal,
            decision=decision.id if decision else None,
            evidence=list(evidence),
            policy_hashes=[p.hash for p in policies],
            at=now,
        )

    def ratify(
        self,
        trial: Trial,
        record: VerdictRecord,
        *,
        principal: Principal,
        decision: Decision | None,
        task_version: TaskVersion,
        now: datetime,
        policies: Sequence[Policy] = (),
    ) -> VerdictRecord:
        if not principal.is_human or principal.role is not Role.OWNER:
            raise PolicyDenied("core.verdict.ratify_role", "ask a human owner to ratify")
        context = {
            "transition": {"stage": "ratify", "to": record.verdict.value},
            "principal": {"user": principal.user},
            "task": {"author": task_version.author.user if task_version.author else ""},
        }
        for result in self._engine.check(PolicyHook.VERDICT, policies, context):
            if result.value is not True:
                fix = next(p.fix for p in policies if p.name == result.policy)
                raise PolicyDenied(result.policy, fix, policy_hash=result.hash)
        return record.model_copy(update={"ratified_by": principal})

    def from_outcome(
        self,
        trial: Trial,
        outcome: Outcome,
        classification: Classification,
        *,
        confirm_policies: Sequence[Policy],
        now: datetime,
        verdict_policies: Sequence[Policy] = (),
        task_version: TaskVersion | None = None,
    ) -> VerdictRecord:
        if classification.kind is ClassKind.INFRA:
            verdict = Verdict.INFRA
        elif classification.kind is ClassKind.VOID:
            verdict = Verdict.VOID
        elif outcome.passed is True:
            verdict = Verdict.GENUINE_PASS
        elif outcome.passed is False:
            verdict = Verdict.GENUINE_FAIL
        else:
            verdict = Verdict.PENDING
        record = VerdictRecord(
            trial=trial.id,
            verdict=verdict,
            reason=classification.reason,
            reward=outcome.reward if verdict in REWARD_VERDICTS else None,
            previous=trial.verdict,
            proposed_by=Principal.system(),
            at=now,
            policy_hashes=[p.hash for p in confirm_policies],
        )
        context = {
            "outcome": {"status": outcome.status.value, "reward": outcome.reward, "passed": outcome.passed}
        }
        for p in confirm_policies:
            result = self._engine.evaluate(p, context)
            if result.error is None and result.value is True:
                guard = {
                    "transition": {"stage": "confirm", "from": trial.verdict.value, "to": verdict.value},
                    "principal": {"user": "system", "is_agent": False, "is_human": False},
                }
                checked = self._engine.check(PolicyHook.VERDICT, verdict_policies, guard)
                if any(r.value is not True for r in checked):
                    return record
                return record.model_copy(update={"ratified_by": Principal.system(), "confirm_policy": p.name})
        return record

    def retry(
        self,
        trial: Trial,
        *,
        principal: Principal,
        reason: str,
        policies: Sequence[Policy],
        task_version: TaskVersion,
        now: datetime,
    ) -> VerdictRecord:
        if trial.verdict is not Verdict.INFRA:
            raise PolicyDenied("core.verdict.transition", f"{trial.verdict} is not reset by a retry")
        ratifier = trial.verdict_by
        if (
            ratifier is not None
            and ratifier.is_human
            and not (principal.is_human and principal.role is Role.OWNER)
        ):
            raise PolicyDenied("core.verdict.ratify_role", "ask a human owner to retry it")
        context = {
            "transition": {"stage": "retry", "from": "INFRA", "to": "PENDING", "reason": reason},
            "principal": {
                "user": principal.user,
                "is_agent": principal.is_agent,
                "role": principal.role.value,
            },
        }
        for result in self._engine.check(PolicyHook.VERDICT, policies, context):
            if result.value is not True:
                fix = next(p.fix for p in policies if p.name == result.policy)
                raise PolicyDenied(result.policy, fix, policy_hash=result.hash)
        return VerdictRecord(
            trial=trial.id,
            verdict=Verdict.PENDING,
            reason=reason,
            previous=Verdict.INFRA,
            proposed_by=principal,
            ratified_by=Principal.system(),
            policy_hashes=[p.hash for p in policies],
            at=now,
        )

    def mark_stale(
        self, trials: Sequence[Trial], *, changed: set[TaskSubtree], now: datetime
    ) -> list[VerdictRecord]:
        return [
            VerdictRecord(
                trial=t.id,
                verdict=Verdict.STALE,
                reason="changed: " + ",".join(sorted(s.value for s in changed)),
                previous=t.verdict,
                proposed_by=Principal.system(),
                ratified_by=Principal.system(),
                at=now,
            )
            for t in trials
        ]


# ===================================================================================== store


class FakeBlobStore:
    name = "fake"

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def put(self, key: str, data: Any) -> None:
        self.objects[key] = data if isinstance(data, bytes) else data.read()

    def put_file(self, key: str, path: Path) -> None:
        self.objects[key] = path.read_bytes()

    def get(self, key: str) -> bytes:
        if key not in self.objects:
            raise NotFound("blob", key)
        return self.objects[key]

    def get_range(self, key: str, offset: int, length: int) -> bytes:
        return self.get(key)[offset : offset + length]

    def exists(self, key: str) -> bool:
        return key in self.objects

    def size(self, key: str) -> int:
        return len(self.get(key))

    def delete(self, key: str) -> None:
        self.objects.pop(key, None)

    def list(self, prefix: str) -> Any:
        return iter(sorted(k for k in self.objects if k.startswith(prefix)))

    def presign_put(
        self, key: str, ttl_s: float, *, if_not_exists: bool = False
    ) -> tuple[str, dict[str, str]] | None:
        return None


class FakeBundleReader:
    """Members are registered by tests (``members[trial]``, or ``attempts[(trial, attempt)]`` for one
    attempt's bundle); ``verify`` checks the uploaded bundle blob's digest."""

    def __init__(self, blobs: FakeBlobStore, clock: FakeClock) -> None:
        self._blobs = blobs
        self._clock = clock
        self.members: dict[str, dict[str, bytes]] = {}
        self.attempts: dict[tuple[str, int], dict[str, bytes]] = {}

    def _members(self, trial: str, attempt: int | None) -> dict[str, bytes]:
        if attempt is not None and (trial, attempt) in self.attempts:
            return self.attempts[(trial, attempt)]
        if trial not in self.members:
            raise NotFound("bundle", trial, attempt=attempt)
        return self.members[trial]

    def index(self, trial: str, attempt: int | None = None) -> BundleIndex:
        entries = []
        offset = 0
        for path, data in sorted(self._members(trial, attempt).items()):
            entries.append(BundleEntry(path=path, size=len(data), digest=digest_bytes(data), offset=offset))
            offset += len(data)
        return BundleIndex(trial=trial, attempt=attempt or 1, created_at=self._clock.now(), entries=entries)

    def read(
        self, trial: str, path: str, offset: int = 0, limit: int = 65536, attempt: int | None = None
    ) -> bytes:
        try:
            return self._members(trial, attempt)[path][offset : offset + limit]
        except KeyError as exc:
            raise NotFound("bundle member", path) from exc

    def verify(
        self, ref: BundleRef, *, deep: bool = False, rehash_cas: bool = False, stored: bool = False
    ) -> None:
        # the real reader's keywords (deep / rehash_cas re-read more; the fake always re-hashes)
        data = self._blobs.objects.get(ref.key)
        if data is None or digest_bytes(data) != ref.digest:
            raise Conflict(
                "bundle digest mismatch", current=digest_bytes(data) if data else None, expected=ref.digest
            )


class FakeCatalog:
    def __init__(self) -> None:
        self.ingested: list[Trial] = []
        self.verdicts: list[VerdictRecord] = []
        self.queries: list[tuple[str, int]] = []

    def ingest(self, trial: Trial, index: BundleIndex | None = None) -> None:
        self.ingested.append(trial)

    def record_verdict(self, record: VerdictRecord) -> None:
        self.verdicts.append(record)

    def query(self, sql: str, *, max_rows: int = 2000, timeout_s: float = 10) -> QueryResult:
        self.queries.append((sql, max_rows))
        return QueryResult(columns=["n"], rows=[[len(self.ingested)]], elapsed_ms=0.0)

    def compact(self) -> None:
        return None


# ===================================================================================== fixtures

ALICE = Principal(user="alice", role=Role.OWNER)
ALICE_AGENT = Principal(
    user="alice", role=Role.CONTROLLER, agent_session="ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C", harness="claude-code"
)
ALICE_AGENT_2 = Principal(
    user="alice", role=Role.CONTROLLER, agent_session="ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0E", harness="codex"
)
BOB = Principal(user="bob", role=Role.CONTROLLER)
BOB_AGENT = Principal(
    user="bob", role=Role.AUDITOR, agent_session="ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0F", harness="gemini-cli"
)
CAROL = Principal(user="carol", role=Role.OWNER)
WORKER = Principal(user="alice", role=Role.WORKER)


def host_facts(
    name: str = "host-a", disk: DiskKind = DiskKind.SSD, runtimes: Sequence[str] = ("docker",)
) -> HostFacts:
    return HostFacts(
        host=name,
        os="linux",
        arch="x86_64",
        cpu_count=8,
        mem_bytes=16 << 30,
        work_disk=DiskFacts(path="/work", kind=disk),
        container_runtimes=list(runtimes),
        nacra_version=nacra.__version__,  # the version nacrad runs (else every host warns)
        api_revision=api_revision(),  # and its build (a worker that reports none is an older build)
        probed_at=FakeClock().now(),
    )


def spec(
    name: str = "camp",
    *,
    k: int = 2,
    kinds: Sequence[str] = ("agent",),
    accounts: Sequence[str] = (),
    policies: Mapping[str, list[str]] | None = None,
    **extra: Any,
) -> CampaignSpec:
    return CampaignSpec.model_validate(
        {
            "name": name,
            "tasks": {"labels": {"suite": "toy"}},
            "arms": [
                {
                    "name": "model-a",
                    "harness": {"kind": "command", "command": ["python3", "agent.py"]},
                    "model": "model-a",
                    "k": k,
                    "kinds": list(kinds),
                    "accounts": list(accounts),
                }
            ],
            "policies": dict(policies or {}),
            **extra,
        }
    )


@dataclass
class Env:
    plane: ControlPlane
    clock: FakeClock
    tasks: FakeTaskStore
    engine: FakePolicyEngine
    blobs: FakeBlobStore
    bundles: FakeBundleReader
    catalog: FakeCatalog
    ops: itertools.count = field(default_factory=lambda: itertools.count(1))

    def api(self, principal: Principal) -> ControlService:
        return self.plane.api(principal)

    def op(self, intent: str = "test.op") -> str:
        return f"{intent}:{next(self.ops)}"

    # ---------------------------------------------------------------- setup helpers

    def task(self, name: str = "t1", **changes: str) -> TaskVersion:
        files = {**DEFAULT_FILES, **changes}
        return self.tasks.commit_files(name, files, author=Principal(user="dana", role=Role.BUILDER))

    def policy(self, name: str, hook: str, source: str, fix: str = "") -> Policy:
        return (
            self.api(ALICE).policy_put(name, PolicyHook(hook), source, self.op("policy.put"), fix=fix).result
        )

    def host(self, name: str = "host-a", **kw: Any) -> str:
        slots = kw.pop("slots", 1)
        return (
            self.api(WORKER)
            .register_host(host_facts(name, **kw), self.op("host.register"), slots=slots)
            .result.id
        )

    def control(self, campaign: str = "camp", principal: Principal = ALICE_AGENT) -> None:
        self.api(principal).controller_acquire(campaign, self.op("controller.acquire"))

    def apply(self, campaign_spec: CampaignSpec, principal: Principal = ALICE_AGENT) -> Any:
        self.control(campaign_spec.name, principal)
        return self.api(principal).campaign_apply(campaign_spec, self.op("campaign.apply"), dry_run=False)

    def apply_as_human(
        self, campaign_spec: CampaignSpec, principal: Principal = ALICE, agent: Principal = ALICE_AGENT
    ) -> Any:
        """:meth:`apply` by the human ``principal``, who then hands the controller lease to ``agent``
        (where :meth:`apply` leaves it): a spec that loosens a human-only hook, such as a confirm
        binding, is a human's to apply."""
        api = self.api(principal)
        lease = api.controller_acquire(campaign_spec.name, self.op("controller.acquire")).result
        applied = api.campaign_apply(campaign_spec, self.op("campaign.apply"), dry_run=False)
        api.controller_release(campaign_spec.name, lease.id, self.op("controller.release"))
        self.control(campaign_spec.name, agent)
        return applied

    def lease(self, host: str, worker: Principal = WORKER) -> TrialAssignment | None:
        return self.api(worker).lease_trial(host, timeout_s=0)

    def upload(
        self, assignment: TrialAssignment, payload: bytes | None = None, worker: Principal = WORKER
    ) -> BundleRef:
        trial = assignment.trial
        data = payload or f"bundle-of-{trial.id}-a{trial.attempt}".encode()
        digest = digest_bytes(data)
        svc = self.api(worker)
        targets = svc.upload_targets(
            trial.id,
            assignment.lease.id,
            assignment.lease.epoch,
            [UploadObject(kind=UploadKind.BUNDLE, digest=digest, size=len(data))],
        )
        svc.put_upload(targets[0], data)
        self.bundles.members[trial.id] = {
            "result.json": b'{"status": "completed"}',
            "output/log.txt": b"hello",
        }
        return BundleRef(
            trial=trial.id,
            attempt=trial.attempt,
            key=bundle_key(trial.id, trial.attempt),
            digest=digest,
            size=len(data),
            index_digest=digest_bytes(b"index"),
            entries=2,
        )

    def commit(
        self,
        assignment: TrialAssignment,
        *,
        passed: bool | None = True,
        reward: float | None = 1.0,
        classification: Classification | None = None,
        worker: Principal = WORKER,
    ) -> Trial:
        ref = self.upload(assignment, worker=worker)
        return (
            self.api(worker)
            .commit_trial(
                assignment.trial.id,
                assignment.lease.id,
                assignment.lease.epoch,
                outcome=Outcome(status=OutcomeStatus.COMPLETED, passed=passed, reward=reward),
                classification=classification or Classification(kind=ClassKind.OK),
                bundle=ref,
                scrub=ScrubReport(clean=True, scanned_files=2),
                facts_digest=host_facts().digest(),
                op_id=self.op("trial.commit"),
            )
            .result
        )

    def events(self, kinds: Sequence[str] = ()) -> list[str]:
        return [e.kind for e in self.plane.events.read(0, kinds, 100000)]


def make_env(config: NacraConfig, clock: FakeClock, *, real_cel: bool = False) -> Env:
    """A control plane over fakes; ``real_cel``: with the real CEL engine and verdict machine
    instead of :class:`FakePolicyEngine` (which evaluates policy sources as Python)."""
    from nacra.policy import CelPolicyEngine, PolicyVerdictMachine

    tasks = FakeTaskStore(clock)
    engine: Any = CelPolicyEngine() if real_cel else FakePolicyEngine()
    blobs = FakeBlobStore()
    bundles = FakeBundleReader(blobs, clock)
    catalog = FakeCatalog()
    components = Components(
        tasks=tasks,
        policy=engine,
        verdicts=PolicyVerdictMachine(engine) if real_cel else FakeVerdictMachine(engine),
        catalog=catalog,
        blobs=blobs,
        bundles=bundles,
    )
    plane = ControlPlane(config, components, clock=clock)
    plane.start()
    return Env(plane, clock, tasks, engine, blobs, bundles, catalog)
