"""Public surface of every module, as :class:`typing.Protocol` classes.

Each protocol is owned by one module (see ``docs/BUILD_PLAN.md`` and ``docs/INTERFACES.md``). Modules
depend on each other only through these protocols and the models in :mod:`nacra.core`, never on each
other's internals, so owners can build and test in parallel with fakes.

All protocols are synchronous. Async callers (the FastAPI app, the MCP server) run blocking calls with
``anyio.to_thread.run_sync`` so a long-poll never blocks the event loop.

Errors are the classes in :mod:`nacra.core.errors`; each method lists the ones callers must handle.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO, Protocol, runtime_checkable

from nacra.core.adapter_rpc import (
    AdapterDescription,
    ClassifyParams,
    CollectParams,
    CollectResult,
    MaterializedCredential,
    PrepareParams,
    PrepareResult,
    ProgressParams,
    RunParams,
    RunResult,
)
from nacra.core.api import (
    CatalogRebuild,
    EventPage,
    EventsVerify,
    Features,
    Health,
    Mutation,
    PlacementRequest,
    PolicySync,
    QueryResult,
    RolloutChunk,
    StoreVerifyReport,
    TaskDetail,
    TierStatus,
    TokenIssued,
    TrialAssignment,
    WorkspaceInfo,
)
from nacra.core.bundle import (
    BundleEntry,
    BundleIndex,
    BundleRef,
    ScrubReport,
    UploadObject,
    UploadTarget,
)
from nacra.core.models import (
    Account,
    ApprovalClass,
    ArmStats,
    Brief,
    CampaignSpec,
    CampaignStatus,
    Classification,
    CredentialLease,
    Decision,
    Event,
    Host,
    HostFacts,
    HostLoad,
    JournalNote,
    Lease,
    LeaseKind,
    Outcome,
    PlacementExplanation,
    Plan,
    Policy,
    PolicyHook,
    PolicyResult,
    Principal,
    ReleaseLogs,
    Role,
    Task,
    TaskSubtree,
    TaskVersion,
    TokenInfo,
    Trial,
    TrialPhase,
    User,
    Verdict,
    VerdictRecord,
    WorkItem,
    Workspace,
    WorkspaceCommit,
    WorkspaceRebase,
    WorkspaceRebasePlan,
    WorkspaceSnapshot,
    WorkspaceStage,
)
from nacra.core.secrets import Canary

__all__ = [
    "Adapter",
    "AdapterFactory",
    "BlobStore",
    "BuiltBundle",
    "BundleBuilder",
    "BundleReader",
    "Catalog",
    "ControlAPI",
    "CredentialBroker",
    "EventLog",
    "HostProbe",
    "LeaseManager",
    "OpLedger",
    "OutputChanged",
    "PolicyEngine",
    "Scrubber",
    "StopCheck",
    "Stopped",
    "TaskStore",
    "VerdictMachine",
    "WorkerAPI",
]


# ================================================================================ control (owner)


@runtime_checkable
class EventLog(Protocol):
    """Append-only, hash-chained log. Appends happen inside the caller's DB transaction."""

    def append(
        self,
        kind: str,
        *,
        principal: Principal,
        data: Mapping[str, Any] | None = None,
        op_id: str | None = None,
        subject: str | None = None,
        campaign: str | None = None,
    ) -> Event: ...

    def read(self, since_seq: int = 0, kinds: Sequence[str] = (), limit: int = 500) -> list[Event]:
        """Events with ``seq > since_seq`` in order; ``kinds`` as in :func:`events.kind_matches`."""
        ...

    def wait(
        self, since_seq: int, kinds: Sequence[str] = (), timeout_s: float = 30, limit: int = 500
    ) -> EventPage:
        """Block until a matching event exists or ``timeout_s`` passes (``timed_out=True``)."""
        ...

    def head_seq(self) -> int: ...

    def verify_chain(self, since_seq: int = 0) -> int:
        """Recompute hashes; returns the last verified seq or raises ``Conflict`` at the first break."""
        ...


@runtime_checkable
class OpLedger(Protocol):
    """op_id dedupe, scoped per human user: same (user, op_id) + same request digest replays; a
    different digest raises ``OpIdReused``. The same op_id of another user is unrelated."""

    def lookup(self, user: str, op_id: str, request_digest: str) -> dict[str, Any] | None: ...

    def record(
        self,
        user: str,
        op_id: str,
        request_digest: str,
        response: Mapping[str, Any],
        seq: int | None,
    ) -> None: ...

    def prune(self, older_than: datetime) -> int: ...


@runtime_checkable
class LeaseManager(Protocol):
    """Fenced leases for controllers, trials, accounts, work items and task edits."""

    def acquire(self, kind: LeaseKind, resource: str, holder: Principal, ttl_s: float) -> Lease:
        """Grant a new lease with ``epoch = previous epoch + 1``. Raises ``Conflict`` (or
        ``CampaignControlled`` for controller leases) while another unexpired lease holds the resource."""
        ...

    def renew(self, lease_id: str, epoch: int) -> Lease:
        """Extend by the lease TTL. Raises ``LeaseLost`` if expired, released or the epoch is stale."""
        ...

    def check(self, lease_id: str, epoch: int, holder: Principal | None = None) -> Lease:
        """Validate a fencing pair before a write. Raises ``LeaseLost``, also when ``holder`` is
        given and is not the lease's holder (another user or another token)."""
        ...

    def release(self, lease_id: str, epoch: int) -> None: ...

    def expire_due(self, now: datetime) -> list[Lease]:
        """Expire leases past ``expires_at`` (after the restart grace) and return them."""
        ...

    def held_by(self, user: str, agent_session: str | None = None) -> list[Lease]:
        """Active leases of a user (optionally of one agent session of that user)."""
        ...

    def active(self, kinds: Sequence[LeaseKind] = ()) -> list[Lease]:
        """All active leases with their holders, so agents can see each other's work."""
        ...


@runtime_checkable
class ControlAPI(Protocol):
    """What agents and humans can do. Implemented in-process by the control service (bound to a
    principal) and over HTTP by ``nacra.control.client.HttpControlClient``. MCP tools and CLI commands
    call only this protocol. Every mutation takes ``op_id`` and returns :class:`Mutation`.

    Errors: ``Unauthorized``, ``Forbidden``, ``InvalidRequest``, ``NotFound``, ``Conflict``,
    ``CampaignControlled``, ``OpIdReused``, ``LeaseLost``, ``PolicyDenied``, ``Paused``.
    """

    # --- reads
    def health(self) -> Health: ...
    def features(self) -> Features:
        """What this control plane supports beyond the wire form older workers know
        (:data:`nacra.core.api.FEATURES`)."""
        ...

    def whoami(self) -> Principal: ...
    def brief(self, scope: str = "all", budget_tokens: int = 2000) -> Brief: ...
    def events_wait(
        self,
        since_seq: int,
        kinds: Sequence[str] = (),
        timeout_s: float = 30,
        limit: int = 200,
        linger_s: float = 0,
    ) -> EventPage: ...
    def events_verify(self) -> EventsVerify: ...
    def task_list(self, labels: Mapping[str, str] | None = None) -> list[Task]: ...
    def task_get(self, task: str, version: str | None = None) -> TaskDetail: ...
    def campaign_list(self) -> list[CampaignStatus]: ...
    def campaign_get(self, campaign: str) -> CampaignStatus: ...
    def trial_get(self, trial: str) -> Trial: ...
    def trial_list(
        self,
        campaign: str | None = None,
        state: str | None = None,
        verdict: Verdict | None = None,
        limit: int = 200,
        after: str | None = None,
    ) -> list[Trial]: ...
    def explain_placement(
        self, trial: str | None = None, request: PlacementRequest | None = None
    ) -> PlacementExplanation: ...
    def results_query(self, sql: str, max_rows: int | None = None) -> QueryResult: ...
    def rollout_list(
        self,
        trial: str,
        prefix: str = "",
        offset: int = 0,
        limit: int | None = None,
        attempt: int | None = None,
    ) -> list[BundleEntry]:
        """Index entries under ``prefix``, ``limit`` at a time from ``offset`` (capped by
        ``limits.rollout_list_max``; page until a short page), of the bundle of ``attempt``
        (default: ``Trial.latest_bundle``, the committed one else the newest ended attempt's)."""
        ...

    def rollout_read(
        self, trial: str, path: str, offset: int = 0, limit: int = 65536, attempt: int | None = None
    ) -> RolloutChunk:
        """A range of one bundle member, of the bundle of ``attempt`` (default as ``rollout_list``)."""
        ...

    def decision_list(self, state: str | None = None, scope: str | None = None) -> list[Decision]: ...
    def policy_list(self) -> list[Policy]: ...
    def policy_sync(self, adopt: Sequence[str] = ()) -> PolicySync: ...
    def account_list(self) -> list[Account]: ...
    def host_list(self) -> list[Host]: ...

    # --- mutations
    def controller_acquire(self, campaign: str, op_id: str) -> Mutation[Lease]: ...
    def controller_release(self, campaign: str, lease_id: str, op_id: str) -> Mutation[None]: ...
    def task_import(
        self,
        task: str,
        path: str,
        op_id: str,
        message: str = "import",
        labels: Mapping[str, str] | None = None,
        if_base: str | None = None,
        force: bool = False,
    ) -> Mutation[TaskVersion]: ...
    def workspace_open(self, task: str, op_id: str) -> Mutation[Workspace]: ...
    def workspace_commit(
        self, workspace: str, message: str, if_base: str, op_id: str
    ) -> Mutation[WorkspaceCommit]: ...
    def workspace_close(self, workspace: str, op_id: str) -> Mutation[None]: ...
    def workspace_rebase(self, workspace: str, op_id: str) -> Mutation[WorkspaceRebase]:
        """Move the workspace onto the task head (3-way merge; conflicting files get markers)."""
        ...

    def workspace_list(self, task: str | None = None) -> list[WorkspaceInfo]:
        """Open workspaces (of ``task``, or all) with the state of their task-edit lease."""
        ...

    def campaign_apply(
        self,
        spec: CampaignSpec | None,
        op_id: str,
        dry_run: bool = True,
        plan_id: str | None = None,
        reuse: bool = False,
    ) -> Mutation[Plan]: ...
    def plan_approve(self, plan: str, op_id: str) -> Mutation[Plan]: ...
    def trial_cancel(self, ids: Sequence[str], reason: str, op_id: str) -> Mutation[list[str]]: ...
    def trial_retry(
        self, ids: Sequence[str], reason: str, op_id: str, quarantined: bool = False
    ) -> Mutation[list[str]]: ...
    def verdict_propose(
        self,
        trial: str,
        verdict: Verdict,
        op_id: str,
        reason: str | None = None,
        evidence: Sequence[str] = (),
        decision: str | None = None,
        supersedes: Verdict | None = None,
    ) -> Mutation[VerdictRecord]: ...
    def verdict_ratify(
        self,
        trial: str,
        expect: Verdict,
        op_id: str,
        decision: str | None = None,
        proposal: str | None = None,
    ) -> Mutation[VerdictRecord]: ...
    def decision_propose(
        self,
        text: str,
        op_id: str,
        scope: str = "global",
        links: Sequence[str] = (),
        supersedes: str | None = None,
    ) -> Mutation[Decision]: ...
    def decision_ratify(self, decision: str, op_id: str, accept: bool = True) -> Mutation[Decision]: ...
    def policy_put(
        self,
        name: str,
        hook: PolicyHook,
        source: str,
        op_id: str,
        description: str = "",
        fix: str = "",
        decisions: Sequence[str] = (),
        if_version: int | None = None,
    ) -> Mutation[Policy]: ...
    def journal_append(
        self, text: str, op_id: str, campaign: str | None = None, kind: str = "note"
    ) -> Mutation[JournalNote]: ...
    def work_create(
        self,
        kind: str,
        title: str,
        op_id: str,
        campaign: str | None = None,
        subject: str | None = None,
        payload: Mapping[str, Any] | None = None,
        priority: int = 0,
    ) -> Mutation[WorkItem]: ...
    def work_claim(
        self, op_id: str, kinds: Sequence[str] = (), campaign: str | None = None
    ) -> Mutation[WorkItem | None]: ...
    def work_complete(
        self,
        item: str,
        lease_id: str,
        epoch: int,
        op_id: str,
        ok: bool = True,
        result: Mapping[str, Any] | None = None,
    ) -> Mutation[WorkItem]: ...
    def account_put(
        self, account: Account, op_id: str, if_version: int | None = None
    ) -> Mutation[Account]: ...
    def host_drain(self, host: str, op_id: str) -> Mutation[Host]: ...
    def host_resume(self, host: str, op_id: str) -> Mutation[Host]: ...
    def host_forget(self, host: str, op_id: str) -> Mutation[Host]: ...
    def pause(self, op_id: str, reason: str = "") -> Mutation[None]: ...
    def resume(self, op_id: str) -> Mutation[None]: ...

    # --- users and tokens (team-ready data model; team features come later)
    def user_list(self) -> list[User]: ...
    def user_create(
        self,
        id: str,
        roles: Sequence[Role],
        op_id: str,
        display_name: str = "",
    ) -> Mutation[User]: ...
    def token_list(self, user: str | None = None) -> list[TokenInfo]: ...
    def token_create(
        self,
        role: Role,
        op_id: str,
        user: str | None = None,
        agent: str | None = None,
        harness: str | None = None,
        ttl_s: float | None = None,
        max_concurrent_trials: int | None = None,
        max_usd_per_day: float | None = None,
    ) -> Mutation[TokenIssued]: ...
    def token_revoke(self, token: str, op_id: str, force: bool = False) -> Mutation[TokenInfo]: ...

    # store and catalog maintenance (owners)
    def store_verify(
        self,
        campaign: str | None = None,
        trial: str | None = None,
        deep: bool = False,
        after: str | None = None,
        limit: int = 100,
    ) -> StoreVerifyReport:
        """Re-verify committed bundles; failures become ``store.corrupt`` events (brief attention)."""
        ...

    def store_tiers(self) -> list[TierStatus]:
        """Every configured tier, opened and probed."""
        ...

    def catalog_rebuild(self) -> CatalogRebuild:
        """Clear the catalog and rebuild it from the control plane's trials and verdict records."""
        ...


@runtime_checkable
class WorkerAPI(Protocol):
    """What a ``nacra worker`` calls (role ``worker``). Writes carry ``(lease_id, epoch)``; a stale
    pair raises ``LeaseLost`` and the worker must abandon the trial without retrying the write."""

    def register_host(
        self,
        facts: HostFacts,
        op_id: str,
        slots: int = 1,
        labels: Mapping[str, str] | None = None,
        accepts: Sequence[str] = (),
    ) -> Mutation[Host]: ...
    def report_facts(self, host: str, facts: HostFacts) -> Host: ...
    def features(self) -> Features:
        """As :meth:`ControlAPI.features`: a worker sends a newer field only when it is listed (an
        older control plane has no such route, which the worker reads as no features)."""
        ...

    def lease_trial(
        self,
        host: str,
        free_slots: int = 1,
        timeout_s: float = 30,
        op_id: str | None = None,
        load: HostLoad | None = None,
    ) -> TrialAssignment | None:
        """Long-poll for a trial. ``op_id`` identifies the poll: a retry of a poll whose answer was
        lost sends the same one and gets back the lease granted to it, while not yet renewed.
        ``load``: the worker's live load (sent only when the control plane lists ``host-load``)."""
        ...

    def task_archive(self, task: str, version: str) -> bytes:
        """The task directory at ``version`` as an uncompressed POSIX tar."""
        ...

    def worker_offline(self, host: str, op_id: str) -> Mutation[Host]:
        """The host's worker stops cleanly with no trial leased: mark the host offline now
        (``host.offline``) rather than after ``leases.host_offline_after_s``, so ``host_forget``
        works at once. ``conflict`` while a trial is leased, running or uploading on it. Sent only
        when the control plane lists the feature ``worker-offline``."""
        ...

    def heartbeat(
        self, trial: str, lease_id: str, epoch: int, phase: TrialPhase | None = None, message: str = ""
    ) -> Lease: ...
    def upload_targets(
        self, trial: str, lease_id: str, epoch: int, objects: Sequence[UploadObject]
    ) -> list[UploadTarget]: ...
    def put_upload(self, target: UploadTarget, data: bytes | BinaryIO) -> None: ...
    def commit_trial(
        self,
        trial: str,
        lease_id: str,
        epoch: int,
        *,
        outcome: Outcome,
        classification: Classification,
        bundle: BundleRef,
        scrub: ScrubReport,
        facts_digest: str,
        op_id: str,
        adapter_lock: str | None = None,
        transforms: Sequence[str] = (),
    ) -> Mutation[Trial]:
        """The server verifies every uploaded digest before recording ``trial.committed``.
        Only after this returns may the worker prune its spool."""
        ...

    def quarantine_trial(
        self, trial: str, lease_id: str, epoch: int, scrub: ScrubReport, op_id: str
    ) -> Mutation[Trial]: ...
    def release_trial(
        self,
        trial: str,
        lease_id: str,
        epoch: int,
        classification: Classification,
        op_id: str,
        detail: str | None = None,
        bundle: BundleRef | None = None,
        logs: ReleaseLogs | None = None,
    ) -> Mutation[Trial]:
        """``detail`` (scrubbed by the worker, at most 500 characters) says why, for the attempt
        record in ``Trial.history``. ``bundle``: the attempt's small log bundle (its adapter logs
        and output, scrubbed and uploaded as for a commit, verified the same way), kept in that
        record (``AttemptRecord.bundle``) and indexed, so the logs of a failed prepare survive.
        ``logs``: why there is no such bundle when the worker tried one (``"withheld"``: its scrub
        found something; ``"not_kept"``), kept in that record (``AttemptRecord.logs``): a rollout
        read of the attempt says so from this field only, never from the detail's text."""
        ...


# ================================================================================= tasks (owner)


@runtime_checkable
class TaskStore(Protocol):
    """Tasks in one bare git repository (``<home>/tasks.git``).

    Layout: each task lives at ``tasks/<name>/`` on its own ref ``refs/tasks/<name>/head`` (drafts at
    ``refs/tasks/<name>/drafts/<ws_id>``). A TaskVersion id is ``git rev-parse <commit>:tasks/<name>``
    and its subtree ids are the ids of the entries named in ``SUBTREE_PATHS``.
    Errors: ``NotFound``, ``Conflict`` (``if_base`` mismatch, with ``details["preview"]`` from
    ``git merge-tree``), ``InvalidRequest`` (not a task dir), ``LeaseLost`` (workspace lease gone).
    """

    def init(self) -> None:
        """Create the bare repository if missing. Idempotent."""
        ...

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
        """Commit ``src`` as the new head of ``task`` (creating the task if needed), byte-exact:
        ``if_base`` (when given) must equal the head commit, else ``Conflict(current=<head>)``;
        ``.gitignore`` files are content, not rules. ``.git`` entries are skipped and named in
        ``warnings`` (when given); what cannot be stored faithfully (empty directories, FIFOs,
        sockets, devices, names a worker could not stage) raises ``InvalidRequest`` listing it."""
        ...

    def snapshot(self, src: Path, *, warnings: list[str] | None = None, task: str | None = None) -> str:
        """The validated task tree of ``src`` under the rules of :meth:`import_dir`, without moving
        any ref: the slow part of an import (hashing every file), which the control plane runs
        before its write transaction. ``task`` (the task it will be imported as) narrows the
        warnings to what the import changes against that task's head."""
        ...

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
        """Move the head of ``task`` to a :meth:`snapshot` (``snapshot`` + ``advance`` =
        :meth:`import_dir`); ``if_base`` as there, checked under the store lock."""
        ...

    def list(self, labels: Mapping[str, str] | None = None) -> list[Task]: ...
    def heads(self) -> dict[str, str]:
        """Every task's head commit (``refs/tasks/<name>/head``), from one ref listing: what the
        control plane compares, inside its write transaction, to tell whether the tasks moved since
        it listed them before the transaction (it costs milliseconds where a listing costs seconds)."""
        ...

    def get(self, task: str) -> Task: ...
    def version(self, task: str, version: str | None = None) -> TaskVersion:
        """``version=None`` means head. Accepts a tree id or a commit id."""
        ...

    def history(self, task: str, limit: int = 50) -> list[TaskVersion]: ...
    def changed_subtrees(self, a: TaskVersion, b: TaskVersion) -> set[TaskSubtree]: ...
    def materialize(self, task: str, version: str, dest: Path) -> Path:
        """Write the task dir at ``version`` to ``dest`` (big files reflinked where the filesystem
        supports it, else copied; never hardlinked)."""
        ...

    def archive(self, task: str, version: str) -> bytes:
        """Deterministic POSIX tar of the task dir (sorted, uid/gid 0, mtime 0)."""
        ...

    def open_workspace(self, task: str, *, holder: Principal, lease_id: str, root: Path) -> Workspace:
        """``prepare_workspace`` + ``adopt_workspace`` in a row."""
        ...

    def prepare_workspace(self, task: str, *, root: Path) -> WorkspaceStage:
        """Write (and index) the head's files for a workspace, without moving any ref: the slow part
        of opening one, which the control plane runs before its write transaction."""
        ...

    def adopt_workspace(
        self, stage: WorkspaceStage, *, holder: Principal, lease_id: str, write_back: bool = True
    ) -> Workspace:
        """Open a prepared workspace (a rename, the draft ref and the record; when the head moved
        since, only the files that differ are rewritten, after the store lock, or with
        ``write_back=False`` by ``sync_workspace_files``). Runs inside the transaction."""
        ...

    def discard_workspace_stage(self, stage: WorkspaceStage) -> None:
        """Remove a stage that was not adopted (a no-op once it was)."""
        ...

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
        """Commit only if ``if_base`` equals the task head commit. ``invalidated`` is left empty;
        the control plane fills it from dep keys. The snapshot follows :meth:`import_dir`;
        ``snapshot`` is a :meth:`snapshot_workspace` taken before (else the files are snapshotted
        now), refused with ``Conflict`` when the workspace base moved since (a rebase). A merge onto
        a newer head writes the head's changes into the workspace after the store lock; with
        ``write_back=False`` that write-back is only recorded, and the caller runs
        ``sync_workspace_files`` after its transaction."""
        ...

    def snapshot_workspace(
        self, workspace: Workspace, *, warnings: list[str] | None = None
    ) -> WorkspaceSnapshot:
        """The validated task tree of the workspace files and the base they were taken on, without
        moving any ref: the slow part of a workspace commit, which the control plane runs before its
        write transaction."""
        ...

    def workspace_tree(self, workspace: Workspace) -> str:
        """The version (tree id) the workspace's files would commit as now: a snapshot through the
        workspace's index, by the rules of :meth:`import_dir`. Nothing is committed."""
        ...

    def rebase_workspace(self, workspace: Workspace, *, author: Principal) -> WorkspaceRebase:
        """Move the workspace onto the current head: its files become the 3-way merge of its changes
        onto the head (conflicting text files get conflict markers; the conflicting paths git cannot
        mark keep the workspace's entry and are listed in ``unmerged``) and its base becomes the head
        (``prepare_rebase`` + ``apply_rebase`` + ``sync_workspace_files``)."""
        ...

    def prepare_rebase(self, workspace: Workspace, *, author: Principal) -> WorkspaceRebasePlan:
        """Hash the workspace files and merge them onto the head, without moving any ref: the slow
        part of a rebase, which the control plane runs before its write transaction."""
        ...

    def apply_rebase(
        self, workspace: Workspace, plan: WorkspaceRebasePlan, *, author: Principal
    ) -> WorkspaceRebase:
        """Record a prepared rebase (refs and the workspace record only; ``Conflict`` with
        ``workspace_moved`` when the workspace base moved since the plan). Runs inside the
        transaction; the files follow with ``sync_workspace_files``."""
        ...

    def sync_workspace_files(self, workspace: Workspace) -> list[str]:
        """Write the files a recorded rebase (or merge commit, or open on a moved head) owes, after
        the transaction; returns the paths left as they are because they changed on disk meanwhile,
        also when another read of the workspace ran the write-back first (each path once). Every
        read of the workspace runs an owed write-back first, and one that takes warnings (a
        snapshot, a commit) reports the paths it left."""
        ...

    def close_workspace(self, workspace: Workspace) -> None: ...
    def set_labels(self, task: str, labels: Mapping[str, str]) -> Task: ...


# ================================================================================= store (owner)


@runtime_checkable
class BlobStore(Protocol):
    """One OpenDAL-backed tier. Keys come only from the helpers in :mod:`nacra.core.bundle`."""

    name: str

    def put(self, key: str, data: bytes | BinaryIO) -> None: ...
    def put_file(self, key: str, path: Path) -> None: ...
    def get(self, key: str) -> bytes: ...
    def get_range(self, key: str, offset: int, length: int) -> bytes: ...
    def exists(self, key: str) -> bool: ...
    def size(self, key: str) -> int: ...
    def delete(self, key: str) -> None: ...
    def list(self, prefix: str) -> Iterator[str]: ...
    def presign_put(
        self, key: str, ttl_s: float, *, if_not_exists: bool = False
    ) -> tuple[str, dict[str, str]] | None:
        """``(url, headers)`` for a direct upload, or ``None`` if the backend cannot presign
        (the worker then uploads through ``PUT /v1/uploads/{token}``). ``if_not_exists`` asks the
        backend to refuse overwriting an existing object (used for CAS keys) where it can."""
        ...


class BuiltBundle(Protocol):
    """Result of :meth:`BundleBuilder.build`: files ready to upload."""

    index: BundleIndex
    bundle_path: Path  # bundle.tar.zst
    index_path: Path  # index.json
    result_path: Path  # result.json
    trajectory_path: Path | None
    cas_files: Mapping[str, Path]  # digest -> local file for CAS entries

    def ref(self) -> BundleRef: ...
    def upload_objects(self) -> list[UploadObject]: ...


StopCheck = Callable[[], bool]
"""``should_stop()``: true once the caller no longer wants the result (the worker's lease was lost or
the trial cancelled, or the worker is stopping). :meth:`Scrubber.scan` and
:meth:`BundleBuilder.build` ask it between files and every chunk they read, and raise
:class:`Stopped`."""


class Stopped(Exception):
    """A scan or a bundle build ended early because its ``should_stop`` turned true; no result."""


class OutputChanged(Exception):
    """A scan or a bundle build met a file that is not what the walk (or the caller's ``sizes``)
    said: larger than its size (it is never read past it), a file not in ``sizes``, or one whose
    size differs from it. No result: what would be read is not what the output bound checked
    (round 11, C03). ``path`` is the member path (untrusted: written by the trial)."""

    def __init__(self, path: str, why: str = "grew") -> None:
        super().__init__(f"{path}: {why}")
        self.path = path
        self.why = why


@runtime_checkable
class BundleBuilder(Protocol):
    def build(
        self,
        trial: str,
        src_dir: Path,
        out_dir: Path,
        *,
        created_at: datetime,
        cas_threshold: int = 1 << 20,
        frame_size: int = 1 << 20,
        exclude: Sequence[str] = (),
        attempt: int | None = None,
        trajectory: str | None = None,
        should_stop: StopCheck | None = None,
        sizes: Mapping[str, int] | None = None,
    ) -> BuiltBundle:
        """Pack ``src_dir`` (the trial layout in :mod:`nacra.core.bundle`) into a seekable
        ``nacra-bundle/1``; ``exclude`` globs are skipped (credential paths).

        ``attempt`` is the trial attempt the bundle belongs to (default: read from ``src_dir/trial.json``,
        else 1). ``trajectory`` is the member path of the trajectory file, if the adapter reported one.
        Every zstd frame carries a content checksum; a trajectory at or above ``cas_threshold`` is
        stored only as its CAS blob. ``should_stop`` (asked between members and every chunk) ends
        the build with :class:`Stopped`. No member is read past its size: ``sizes`` (relative path
        to size, the worker's stamp taken when it checked ``worker.output_max_bytes``), else the
        size the build's own walk saw; a member larger than that, missing from ``sizes`` or of
        another size ends the build with :class:`OutputChanged`."""
        ...


@runtime_checkable
class BundleReader(Protocol):
    """Reads committed bundles. ``attempt=None`` means the committed attempt (the reader asks the
    control plane), else the highest attempt with an index in the store."""

    def index(self, trial: str, attempt: int | None = None) -> BundleIndex: ...
    def read(
        self, trial: str, path: str, offset: int = 0, limit: int = 65536, attempt: int | None = None
    ) -> bytes:
        """Range read of one member via the seek table (or its CAS blob). ``NotFound`` if absent."""
        ...

    def verify(
        self, ref: BundleRef, *, deep: bool = False, rehash_cas: bool = False, stored: bool = False
    ) -> None:
        """Re-hash the uploaded objects; raises ``Conflict`` on a digest mismatch. ``deep`` also
        re-hashes every member, ``rehash_cas`` every CAS blob, and ``stored`` says ``ref`` was
        recorded on its trial before (a store verify), not one being committed or released."""
        ...


@runtime_checkable
class Scrubber(Protocol):
    def scan(
        self,
        root: Path,
        canaries: Sequence[Canary],
        *,
        exclude: Sequence[str] = (),
        should_stop: StopCheck | None = None,
        sizes: Mapping[str, int] | None = None,
    ) -> ScrubReport:
        """Search every file under ``root`` for each canary (raw, base64, JSON-escaped) and for known
        token patterns. Findings never contain the matched value. ``should_stop`` (asked between
        files and every chunk read) ends the scan with :class:`Stopped`. No file is read past its
        size: ``sizes`` (relative path to size) when given, else the size the scan's own walk saw;
        a file larger than that, missing from ``sizes`` or of another size ends the scan with
        :class:`OutputChanged`."""
        ...

    def redact(self, text: str, canaries: Sequence[Canary]) -> str:
        """Replace canary values in log text (for stderr tails and error summaries)."""
        ...


@runtime_checkable
class Catalog(Protocol):
    """Parquet tables under ``<home>/catalog`` queried with DuckDB.

    Views: ``trials``, ``attempts``, ``grades`` (the adapter's raw grade per attempt, ``outcome_reward``),
    ``verdicts`` (history of verdict records; ``at`` is a DuckDB keyword, write it ``"at"``) and ``files``.
    """

    def ingest(self, trial: Trial, index: BundleIndex | None = None) -> None: ...
    def record_verdict(self, record: VerdictRecord) -> None: ...
    def query(self, sql: str, *, max_rows: int = 2000, timeout_s: float = 10) -> QueryResult:
        """Read-only: anything other than a single SELECT/WITH statement raises ``InvalidRequest``."""
        ...

    def compact(self) -> None: ...


# ================================================================================ policy (owner)


@runtime_checkable
class PolicyEngine(Protocol):
    """CEL (cel-python, ``import celpy``) evaluation at the hook points of :class:`PolicyHook`.

    Variables: ``task`` {name, version, labels}, ``host`` {id, name, labels, facts, state, free_slots},
    ``arm`` {name, model, harness, labels}, ``trial`` {id, kind, index, attempt, verdict, state},
    ``campaign`` {name, labels}, ``params`` (the campaign's ``params``), ``principal`` {user, role,
    agent_session, harness, is_agent}, ``transition`` {from, to, reason, decision}, ``outcome``
    {status, reward, passed}, ``plan`` {create, cancel, campaign}, and the function ``arm(name)`` ->
    ArmStats.cel_value(). Missing variables are absent, not null.
    """

    def load_dir(self, directory: Path) -> list[Policy]:
        """Parse ``*.cel`` with their header comments (``// hook:``, ``// fix:``, ...)."""
        ...

    def load_file(self, path: Path) -> Policy:
        """Parse and compile one ``<name>.cel`` (``InvalidRequest`` for a bad header or CEL)."""
        ...

    def compile(self, policy: Policy) -> None:
        """Raises ``InvalidRequest`` with the CEL parse error."""
        ...

    def evaluate(
        self, policy: Policy, context: Mapping[str, Any], arms: Mapping[str, ArmStats] | None = None
    ) -> PolicyResult: ...

    def check(
        self,
        hook: PolicyHook,
        policies: Sequence[Policy],
        context: Mapping[str, Any],
        arms: Mapping[str, ArmStats] | None = None,
    ) -> list[PolicyResult]:
        """Evaluate all ``policies`` bound to ``hook``."""
        ...

    def require(
        self,
        hook: PolicyHook,
        policies: Sequence[Policy],
        context: Mapping[str, Any],
        arms: Mapping[str, ArmStats] | None = None,
    ) -> list[PolicyResult]:
        """Like :meth:`check` but raises ``PolicyDenied(rule=<policy name>, fix=<policy fix>)`` on the
        first false or erroring policy."""
        ...

    def approval_class(self, policies: Sequence[Policy], context: Mapping[str, Any]) -> ApprovalClass:
        """Strictest class returned by the approval policies; ``controller`` when there are none."""
        ...

    def qualify(
        self, policies: Sequence[Policy], arms: Mapping[str, ArmStats], context: Mapping[str, Any]
    ) -> bool | None:
        """All qualify policies true -> True; any false -> False; no policies -> None."""
        ...

    def decided(
        self, policies: Sequence[Policy], arms: Mapping[str, ArmStats], context: Mapping[str, Any]
    ) -> bool:
        """True when :meth:`qualify` gives the same result for every way the remaining trials of
        each arm could turn out (``stop_when: decided``)."""
        ...


@runtime_checkable
class VerdictMachine(Protocol):
    """The verdict state machine: ``VERDICT_TRANSITIONS`` + built-in invariants + verdict policies.

    Built-in invariants (rule ids returned in ``PolicyDenied.rule``):
    ``core.verdict.transition`` (not in the table), ``core.verdict.decision`` (needs a ratified D-n),
    ``core.verdict.reward`` (VOID/INFRA/STALE/PENDING carry no reward), ``core.verdict.evidence``
    (GENUINE_* is proposed only for a committed trial with an outcome; a cancelled trial that never
    produced an outcome takes no proposal), ``core.verdict.ratify_role`` (only human owners or
    confirm policies ratify). Everything else, such as separation of duties, is
    the user's verdict policies, which run at proposal (``transition.stage == "propose"``), at
    ratification (``"ratify"``, ``principal`` = the ratifier) and when an explicit retry resets an
    INFRA verdict (``"retry"``, ``principal`` = the retrier), and before a confirm policy ratifies an
    outcome-derived verdict (``"confirm"``, ``principal`` = system; a refusal leaves a proposal).
    """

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
    ) -> VerdictRecord: ...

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
    ) -> VerdictRecord: ...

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
        """Outcome-derived record: infra -> INFRA, void -> VOID, ok+passed -> GENUINE_PASS,
        ok+not passed -> GENUINE_FAIL, ok+unknown -> PENDING. Ratified (``ratified_by=Principal.system()``
        and ``confirm_policy=<name>``) only when a bound confirm policy is true and every one of the
        campaign's ``verdict_policies`` is true at ``transition.stage == "confirm"`` (``principal`` =
        system); otherwise returned as a proposal. A PENDING record is never confirmed. A context the
        policies cannot read (an int outside the signed 64-bit range) leaves a proposal, never raises."""
        ...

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
        """The INFRA -> PENDING record of an explicit retry (``trial_retry``), ratified by the system:
        the transition table, ``core.verdict.ratify_role`` when a human ratified the INFRA verdict
        (``trial.verdict_by``) and ``principal`` is not a human owner, then the verdict policies with
        ``transition.stage == "retry"``."""
        ...

    def mark_stale(
        self, trials: Sequence[Trial], *, changed: set[TaskSubtree], now: datetime
    ) -> list[VerdictRecord]: ...


# ===================================================================== worker + adapters (owner)


@runtime_checkable
class HostProbe(Protocol):
    def probe(
        self, work_dir: Path, *, samples: int = 3, labels: Mapping[str, str] | None = None
    ) -> HostFacts:
        """Measure the host (disk kind via the rotational flag, fsync p99, cpu, memory, arch,
        container runtimes, emulation). Repeated samples smooth noisy disks."""
        ...


@runtime_checkable
class CredentialBroker(Protocol):
    """Puts the user's own credential in front of one trial, safely."""

    def materialize(
        self, trial: Trial, leases: Sequence[CredentialLease], trial_dir: Path
    ) -> AbstractContextManager[list[MaterializedCredential]]:
        """Resolve each ``CredentialRef`` on this host and expose it read-only in a tmpfs (or a 0700
        dir where tmpfs is unavailable) outside the spool, for the duration of the context. Values
        never touch the spool, logs or events. On exit: optional compare-and-swap write-back of a
        refreshed file, then wipe.

        Refuses with ``PolicyDenied(rule="core.account.owner")`` any lease whose ``owner`` is not
        ``trial.launched_by.user`` (the control plane checks this too; credentials are never used
        across users)."""
        ...

    def canaries(self) -> list[Canary]:
        """Canaries for every value materialized in the current context (for the scrubber)."""
        ...

    def environment(self) -> dict[str, str]:
        """Environment variables (name -> value) the current context injects into the trial's
        processes. The worker passes them to the adapter in-process; they never travel over RPC."""
        ...


@runtime_checkable
class Adapter(Protocol):
    """The five calls of ``nacra-adapter/1`` (see :mod:`nacra.core.adapter_rpc`)."""

    def describe(self) -> AdapterDescription: ...
    def prepare(self, params: PrepareParams) -> PrepareResult: ...
    def run(self, params: RunParams) -> RunResult: ...
    def collect(self, params: CollectParams) -> CollectResult: ...
    def classify(self, params: ClassifyParams) -> Classification: ...
    def cancel(self) -> None: ...
    def close(self) -> None: ...


@runtime_checkable
class AdapterFactory(Protocol):
    def kinds(self) -> list[str]: ...

    def create(
        self,
        trial: Trial,
        *,
        work_dir: Path,
        secret_env: Mapping[str, str] | None = None,
        log_dir: Path | None = None,
        on_progress: Callable[[ProgressParams], None] | None = None,
    ) -> Adapter:
        """``command`` -> in-process adapter; ``harbor`` -> JSON-RPC subprocess in the uv venv for
        the pinned version. Raises ``InvalidRequest`` for an unknown kind.

        ``secret_env`` is the credential environment from :meth:`CredentialBroker.environment` (put
        into the child's environment, never sent over RPC), ``log_dir`` receives ``stderr.log`` and
        ``rpc.jsonl``, and ``on_progress`` gets the adapter's progress notifications."""
        ...
