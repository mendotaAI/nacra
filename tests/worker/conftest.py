"""Fakes of the other modules' protocols for the worker tests (control's ``WorkerAPI``, the store's
``Scrubber`` and ``BundleBuilder``) plus trial, lease and task-archive builders.

Credentials here are obviously fake (``sk-test-FAKE...``); no real Harbor or Docker is run.
"""

from __future__ import annotations

import io
import json
import re
import socket
import sys
import tarfile
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from nacra.core.api import Mutation, TrialAssignment
from nacra.core.bundle import (
    BundleEntry,
    BundleIndex,
    BundleRef,
    EntryStorage,
    ScrubFinding,
    ScrubReport,
    UploadKind,
    UploadObject,
    UploadTarget,
    bundle_key,
)
from nacra.core.errors import Conflict, LeaseLost
from nacra.core.ids import digest_bytes, digest_file, digest_json, new_id
from nacra.core.models import (
    CredentialLease,
    CredentialRef,
    CredentialSource,
    EvidenceKind,
    HarnessSpec,
    Host,
    Lease,
    LeaseKind,
    Principal,
    ProviderKind,
    Role,
    Trial,
    TrialSpec,
    TrialState,
)
from nacra.core.secrets import Canary

NOW = datetime(2026, 1, 1, tzinfo=UTC)
FAKE_KEY = "sk-test-FAKE-worker-0123456789"
PY = sys.executable

AGENT_PY = """\
import json, os, pathlib, sys, time
out = pathlib.Path(os.environ["NACRA_OUTPUT_DIR"])
mode = os.environ.get("TOY_MODE", "pass")
key = os.environ.get("TOY_API_KEY")
if os.environ.get("TOY_PID_FILE"):
    pathlib.Path(os.environ["TOY_PID_FILE"]).write_text(str(os.getpid()))
if mode == "sleep":
    time.sleep(60)
if mode == "leak":
    (out / "transcript.txt").write_text(f"debug: using key {key}\\n")
if mode == "big":
    (out / "blob.bin").write_bytes(b"x" * 4096)
if mode == "alloc":  # hold 64 MiB, touched, long enough for the worker to sample it
    held = bytearray(64 << 20)
    for i in range(0, len(held), 4096):
        held[i] = 1
    time.sleep(1.0)
if mode == "quota":
    print("Error: 429 Too Many Requests (rate_limit_error), retry-after: 60", file=sys.stderr)
home = os.environ.get("NACRA_CREDENTIAL_HOME")
cred_file = pathlib.Path(home, "conf", "settings.json") if home else None
print("agent stderr line", file=sys.stderr)
(out / "result.json").write_text(json.dumps({
    "status": "completed",
    "reward": 1.0 if mode == "pass" else 0.0,
    "passed": mode == "pass",
    "metrics": {
        "key_present": key is not None,
        "worker_token_present": "NACRA_TOKEN" in os.environ,
        "cred_file_readable": bool(cred_file and cred_file.read_text().startswith("{")),
        "cred_file_writable": bool(cred_file and os.access(cred_file, os.W_OK)),
    },
}))
"""


def task_archive_bytes(
    files: dict[str, str] | None = None, *, extra: Sequence[tarfile.TarInfo] = ()
) -> bytes:
    files = files or {
        "instruction.md": "Say hello.\n",
        "task.toml": 'version = "1.0"\n',
        "tests/test.sh": "#!/bin/sh\nexit 0\n",
        "agent.py": AGENT_PY,
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name in sorted(files):
            data = files[name].encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith(".sh") else 0o644
            tar.addfile(info, io.BytesIO(data))
        for info in extra:
            tar.addfile(info, io.BytesIO(b"") if info.isfile() else None)
    return buf.getvalue()


def make_lease(
    resource: str, kind: LeaseKind = LeaseKind.TRIAL, *, ttl_s: float = 75, now: datetime = NOW
) -> Lease:
    return Lease(
        id=new_id("ls"),
        kind=kind,
        resource=resource,
        holder=Principal(user="alice", role=Role.WORKER, host="h_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C"),
        epoch=1,
        ttl_s=ttl_s,
        acquired_at=now,
        renewed_at=now,
        expires_at=now + timedelta(seconds=ttl_s),
    )


def make_trial(
    *,
    command: list[str] | None = None,
    kind: str = "command",
    env: dict[str, str] | None = None,
    user: str = "alice",
    attempt: int = 1,
    timeout_s: int = 60,
    options: dict[str, Any] | None = None,
) -> Trial:
    harness = HarnessSpec(
        kind=kind,
        command=command if kind == "command" else None,
        version="0.27.0" if kind == "harbor" else None,
        options=options or {},
    )
    spec = TrialSpec(
        campaign="example",
        arm="arm-a",
        task="toy",
        task_version="b" * 40,
        dep_key=digest_json({"toy": 2}),
        kind=EvidenceKind.AGENT,
        harness=harness,
        model="model-a",
        env=env or {},
        timeout_s=timeout_s,
    )
    return Trial(
        id=new_id("tr"),
        spec=spec,
        key=spec.key(),
        launched_by=Principal(user=user, role=Role.CONTROLLER),
        state=TrialState.LEASED,
        attempt=attempt,
        created_at=NOW,
        updated_at=NOW,
    )


def credential_lease(
    *, owner: str = "alice", account: str = "my-key", locator: str = "TEST_SOURCE_KEY", slot: int = 0
) -> CredentialLease:
    return CredentialLease(
        lease=make_lease(f"account:{account}#{slot}", LeaseKind.ACCOUNT, now=datetime.now(UTC)),
        account=account,
        owner=owner,
        provider=ProviderKind.ANTHROPIC_API,
        credential=CredentialRef(source=CredentialSource.ENV, locator=locator, inject_env="TOY_API_KEY"),
    )


def file_credential_lease(
    source: Path, *, owner: str = "alice", account: str = "my-login"
) -> CredentialLease:
    return CredentialLease(
        lease=make_lease(f"account:{account}#0", LeaseKind.ACCOUNT, now=datetime.now(UTC)),
        account=account,
        owner=owner,
        provider=ProviderKind.CLAUDE_CODE,
        credential=CredentialRef(
            source=CredentialSource.FILE, locator=str(source), inject_file="conf/settings.json"
        ),
    )


def assignment(
    trial: Trial, *, credentials: Sequence[CredentialLease] = (), heartbeat_s: float = 0.05
) -> TrialAssignment:
    return TrialAssignment(
        trial=trial,
        lease=make_lease(f"trial:{trial.id}"),
        heartbeat_s=heartbeat_s,
        credentials=list(credentials),
        task_archive=f"/v1/tasks/{trial.spec.task}/archive?version={trial.spec.task_version}",
    )


# ============================================================================== store backend


class StallingBackend:
    """A store backend on a local socket for presigned PUTs. Its first ``stall`` connections are
    accepted and then never read from or answered (a hung backend); later ones read the request
    and answer ``200``."""

    def __init__(self, stall: int) -> None:
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}/cas/x?X-Amz-Signature=FAKE-sig"
        self.stall = stall
        self.connections = 0
        self.bodies: list[bytes] = []
        self._held: list[socket.socket] = []
        self._lock = threading.Lock()
        self._closed = threading.Event()
        self.sock.settimeout(0.1)  # so close() is seen: a blocked accept() is not woken by it
        self._thread = threading.Thread(target=self._serve, name="stalling-backend", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._closed.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                self.connections += 1
                if self.connections <= self.stall:
                    self._held.append(conn)
                    continue
            threading.Thread(target=self._answer, args=(conn,), daemon=True).start()

    def _answer(self, conn: socket.socket) -> None:
        conn.settimeout(10)
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(1 << 16)
                if not chunk:
                    return
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            length = next(int(x.split(b":", 1)[1]) for x in lines if x.lower().startswith(b"content-length:"))
            while len(body) < length:
                chunk = conn.recv(1 << 16)
                if not chunk:
                    return
                body += chunk
            with self._lock:
                self.bodies.append(body)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    def close(self) -> None:
        self._closed.set()
        self._thread.join(timeout=5)
        self.sock.close()
        with self._lock:
            held, self._held = self._held, []
        for conn in held:
            conn.close()


@pytest.fixture
def stalling_backend() -> Any:
    """``make(stall)`` -> a :class:`StallingBackend`, closed after the test."""
    made: list[StallingBackend] = []

    def make(stall: int = 1) -> StallingBackend:
        made.append(StallingBackend(stall))
        return made[-1]

    yield make
    for backend in made:
        backend.close()


# ============================================================================== WorkerAPI fake


class FakeWorkerAPI:
    """In-memory ``WorkerAPI``: hands out queued assignments and records every call."""

    def __init__(self, archive: bytes | None = None) -> None:
        self.archive = archive if archive is not None else task_archive_bytes()
        self.queue: list[TrialAssignment] = []
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.blobs: dict[str, bytes] = {}
        self.existing: set[str] = set()
        self.phases: list[Any] = []
        self.heartbeats = 0
        self.lose_lease_after: int | None = None  # raise LeaseLost from this heartbeat on
        self.fail_commits = 0  # transient failures before a commit succeeds
        self.commit_errors: list[Exception] = []  # raised in order by the next commits, before one succeeds
        self.refuse_uploads = False  # put_upload raises Conflict(upload_refused) like a presigned 403
        self.corrupt_cas_once = False  # the next commit finds its first CAS blob corrupt in the store
        self.lock = threading.Lock()
        self.host: Host | None = None

    def _record(self, name: str, **kw: Any) -> None:
        with self.lock:
            self.calls.append((name, kw))

    def names(self) -> list[str]:
        return [c[0] for c in self.calls]

    def last(self, name: str) -> dict[str, Any]:
        return next(kw for n, kw in reversed(self.calls) if n == name)

    def register_host(self, facts, op_id, slots=1, labels=None, accepts=()):
        self._record("register_host", facts=facts, op_id=op_id, slots=slots, labels=labels, accepts=accepts)
        self.host = Host(
            id="h_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C",
            name=facts.host,
            slots=slots,
            labels=labels or {},
            facts=facts,
            accepts=list(accepts),
        )
        return Mutation[Host](op_id=op_id, result=self.host)

    def report_facts(self, host, facts):
        self._record("report_facts", host=host, facts=facts)
        assert self.host is not None
        self.host = self.host.model_copy(update={"facts": facts})
        return self.host

    def lease_trial(self, host, free_slots=1, timeout_s=30, op_id=None, load=None):
        self._record(
            "lease_trial", host=host, free_slots=free_slots, timeout_s=timeout_s, op_id=op_id, load=load
        )
        with self.lock:
            return self.queue.pop(0) if self.queue else None

    def task_archive(self, task, version):
        self._record("task_archive", task=task, version=version)
        return self.archive

    def heartbeat(self, trial, lease_id, epoch, phase=None, message=""):
        with self.lock:
            self.heartbeats += 1
            n = self.heartbeats
            if phase is not None and (not self.phases or self.phases[-1] != phase):
                self.phases.append(phase)
        if self.lose_lease_after is not None and n >= self.lose_lease_after:
            raise LeaseLost(lease_id, resource=f"trial:{trial}", epoch=epoch, current_epoch=epoch + 1)
        return make_lease(f"trial:{trial}").model_copy(update={"id": lease_id, "epoch": epoch})

    def upload_targets(self, trial, lease_id, epoch, objects):
        self._record("upload_targets", trial=trial, objects=list(objects))
        return [
            UploadTarget(
                kind=o.kind,
                digest=o.digest,
                key=f"k/{o.kind}/{o.digest}",
                exists=o.digest in self.existing,
                url=f"/v1/uploads/up_{n}",
            )
            for n, o in enumerate(objects)
        ]

    def put_upload(self, target, data):
        if self.refuse_uploads:
            self._record("put_upload", kind=target.kind, digest=target.digest, refused=True)
            raise Conflict("presigned upload refused with HTTP 403", reason="upload_refused", status=403)
        raw = data if isinstance(data, bytes) else data.read()
        assert digest_bytes(raw) == target.digest, "uploaded bytes do not match the target digest"
        self._record("put_upload", kind=target.kind, digest=target.digest)
        with self.lock:
            self.blobs[target.digest] = raw

    def commit_trial(
        self,
        trial,
        lease_id,
        epoch,
        *,
        outcome,
        classification,
        bundle,
        scrub,
        facts_digest,
        op_id,
        adapter_lock=None,
        transforms=(),
    ):
        self._record(
            "commit_trial",
            trial=trial,
            outcome=outcome,
            classification=classification,
            bundle=bundle,
            scrub=scrub,
            facts_digest=facts_digest,
            op_id=op_id,
            adapter_lock=adapter_lock,
            transforms=list(transforms),
        )
        with self.lock:
            if self.fail_commits > 0:
                self.fail_commits -= 1
                raise ConnectionError("connection reset by peer")
            if self.commit_errors:
                raise self.commit_errors.pop(0)
            if self.corrupt_cas_once and bundle.cas:
                self.corrupt_cas_once = False
                self.blobs.pop(bundle.cas[0], None)
                self.existing.discard(bundle.cas[0])
                raise Conflict(
                    "CAS blob does not match its digest (moved to quarantine; upload it again)",
                    reason="cas_mismatch",
                    digest=bundle.cas[0],
                )
        assert scrub.clean
        for digest in [bundle.digest, bundle.index_digest, *bundle.cas]:
            assert digest in self.blobs or digest in self.existing, f"{digest} was never uploaded"
        return Mutation[dict](op_id=op_id, result={"trial": trial, "state": "committed"})

    def worker_offline(self, host, op_id):
        self._record("worker_offline", host=host, op_id=op_id)
        assert self.host is not None
        self.host = self.host.model_copy(update={"state": "offline"})
        return Mutation[Host](op_id=op_id, result=self.host)

    def quarantine_trial(self, trial, lease_id, epoch, scrub, op_id):
        self._record("quarantine_trial", trial=trial, scrub=scrub, op_id=op_id)
        return Mutation[dict](op_id=op_id, result={"trial": trial, "state": "quarantined"})

    def release_trial(self, trial, lease_id, epoch, classification, op_id, detail=None, **logs):
        # ``bundle`` only from a worker that read the feature (an older API has no such argument)
        self._record(
            "release_trial", trial=trial, classification=classification, op_id=op_id, detail=detail, **logs
        )
        return Mutation[dict](op_id=op_id, result={"trial": trial})


# ================================================================================ store fakes


_FAKE_TOKEN = re.compile(rb"sk-test-FAKE[A-Za-z0-9_-]*")


class FakeScrubber:
    """Raw canary search plus one token regex; findings never carry the value."""

    def scan(
        self,
        root: Path,
        canaries: Sequence[Canary],
        *,
        exclude: Sequence[str] = (),
        should_stop=None,
        sizes=None,
    ) -> ScrubReport:
        findings: list[ScrubFinding] = []
        files = size = 0
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            data = path.read_bytes()
            files += 1
            size += len(data)
            rel = path.relative_to(root).as_posix()
            for canary in canaries:
                idx = data.find(canary.value.get_secret_value().encode())
                if idx >= 0:
                    findings.append(ScrubFinding(path=rel, rule=f"canary:{canary.name}:raw", offset=idx))
            m = _FAKE_TOKEN.search(data)
            if m:
                findings.append(ScrubFinding(path=rel, rule="regex:fake-token", offset=m.start()))
        return ScrubReport(clean=not findings, findings=findings, scanned_files=files, scanned_bytes=size)

    def redact(self, text: str, canaries: Sequence[Canary]) -> str:
        for canary in canaries:
            text = text.replace(canary.value.get_secret_value(), "[REDACTED]")
        return text


@dataclass
class FakeBuilt:
    index: BundleIndex
    bundle_path: Path
    index_path: Path
    result_path: Path
    trajectory_path: Path | None
    cas_files: dict[str, Path]
    _ref: BundleRef = field(repr=False)

    def ref(self) -> BundleRef:
        return self._ref

    def upload_objects(self) -> list[UploadObject]:
        objs = [
            UploadObject(kind=UploadKind.BUNDLE, digest=self._ref.digest, size=self._ref.size),
            UploadObject(
                kind=UploadKind.INDEX, digest=self._ref.index_digest, size=self.index_path.stat().st_size
            ),
            UploadObject(
                kind=UploadKind.RESULT,
                digest=digest_file(self.result_path),
                size=self.result_path.stat().st_size,
            ),
        ]
        objs += [
            UploadObject(kind=UploadKind.CAS, digest=d, size=p.stat().st_size)
            for d, p in sorted(self.cas_files.items())
        ]
        return objs


class FakeBundleBuilder:
    """Packs the spool as a plain tar (the real builder makes seekable zstd); attempt as passed, else
    from trial.json."""

    def __init__(self) -> None:
        self.built: list[tuple[str, Path]] = []
        self.trajectories: list[str | None] = []

    def build(
        self,
        trial,
        src_dir,
        out_dir,
        *,
        created_at,
        cas_threshold=1 << 20,
        frame_size=1 << 20,
        exclude=(),
        attempt=None,
        trajectory=None,
        should_stop=None,
        sizes=None,
    ):
        if attempt is None:
            attempt = json.loads((src_dir / "trial.json").read_text())["attempt"]
        self.trajectories.append(trajectory)
        out_dir.mkdir(parents=True, exist_ok=True)
        entries, cas = [], {}
        bundle = out_dir / "bundle.tar.zst"
        offset = 0
        with tarfile.open(bundle, "w") as tar:
            for path in sorted(p for p in src_dir.rglob("*") if p.is_file()):
                rel = path.relative_to(src_dir).as_posix()
                size, digest = path.stat().st_size, digest_file(path)
                if size >= cas_threshold:
                    cas[digest] = path
                    entries.append(BundleEntry(path=rel, size=size, digest=digest, storage=EntryStorage.CAS))
                else:
                    tar.add(path, arcname=rel)
                    entries.append(BundleEntry(path=rel, size=size, digest=digest, offset=offset))
                    offset += size
        index = BundleIndex(
            trial=trial,
            attempt=attempt,
            created_at=created_at,
            entries=entries,
            cas_threshold=cas_threshold,
            frame_size=frame_size,
        )
        index_path = out_dir / "index.json"
        index_path.write_text(index.model_dump_json())
        result_path = out_dir / "result.json"
        result_path.write_bytes((src_dir / "result.json").read_bytes())
        ref = BundleRef(
            trial=trial,
            attempt=attempt,
            key=bundle_key(trial, attempt),
            digest=digest_file(bundle),
            size=bundle.stat().st_size,
            index_digest=digest_file(index_path),
            entries=len(entries),
            cas=sorted(cas),
        )
        self.built.append((trial, src_dir))
        return FakeBuilt(index, bundle, index_path, result_path, None, cas, ref)


# =================================================================================== fixtures


@pytest.fixture
def api() -> FakeWorkerAPI:
    return FakeWorkerAPI()


@pytest.fixture
def builders() -> dict[str, Callable[..., Any]]:
    return {
        "trial": make_trial,
        "assignment": assignment,
        "credential_lease": credential_lease,
        "file_credential_lease": file_credential_lease,
        "lease": make_lease,
        "archive": task_archive_bytes,
    }


@pytest.fixture
def scrubber() -> FakeScrubber:
    return FakeScrubber()


@pytest.fixture
def bundler() -> FakeBundleBuilder:
    return FakeBundleBuilder()


@pytest.fixture
def worker_environ(tmp_path: Path) -> dict[str, str]:
    """The worker process environment as the broker and factory see it."""
    import os

    return {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path / "home"),
        "NACRA_TOKEN": "sk-test-FAKE-worker-api-token",  # must never reach a trial
        "TEST_SOURCE_KEY": FAKE_KEY,  # the user's own key, exported on the worker host
    }
