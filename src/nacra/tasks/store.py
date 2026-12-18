"""``GitTaskStore``: the :class:`~nacra.core.interfaces.TaskStore` on one bare git repository.

Repository layout (``<home>/tasks.git``)::

    refs/tasks/<task>/head            the task head (TaskVersion = tree id of tasks/<task>/)
    refs/tasks/<task>/drafts/<ws_id>  workspace drafts: parent = the workspace's base commit,
                                      tree = its latest snapshot
    refs/tasks/<task>/pre-rebase/<ws_id>
                                      the workspace files as they were before its latest rebase
                                      (until the workspace is closed)
    info/attributes                   "* -text -filter -ident ...": content is stored byte-exact
    nacra/meta/<task>.json           created/updated times and labels set through Nacra
    nacra/workspaces/<ws_id>/        record.json + the workspace's git index (stat cache); while a
                                      stage is prepared: stage.lock (locked) + stage.json, no record
    nacra/blob-cache/                content-addressed sources for reflinked big files
    nacra/tmp/                       scratch indexes for imports

Snapshots (imports and workspace commits) are byte-exact: every regular file and symlink is stored
as it is on disk, ``.gitignore`` files included but never applied. ``.git`` entries are skipped with a
warning; what git cannot store faithfully (empty directories, FIFOs, sockets, devices) and names a
worker could not stage are refused, listing every such path.

Each commit on a head holds only ``tasks/<task>/``. Head commits always have the previous head as
their only parent, so the first-parent history of a head is linear and append-only; a version's
``commit`` is the latest commit on it whose task tree is that version (for the head version the
head commit, also when a revert brought an older tree back), and ``first_commit`` (whose author
and time the version carries) the first. A tree-identical change (re-import of the same files, a
no-op workspace commit) writes nothing and keeps the version id.

Commits record the acting :class:`~nacra.core.models.Principal` in a trailer paragraph that the
store always writes last (so a commit message cannot forge it). Git author and committer lines use
the principal label with an empty email; no names or emails are invented.

All mutations are serialized by one lock; ref updates are compare-and-swap (``update-ref <new>
<old>``), so a concurrent writer outside this process surfaces as ``Conflict``.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import logging
import os
import posixpath
import re
import secrets
import socket
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, Literal, NamedTuple, Protocol

from pydantic import Field, TypeAdapter, ValidationError

from nacra.core.clock import Clock, SystemClock
from nacra.core.config import NacraConfig
from nacra.core.errors import Conflict, InvalidRequest, NacraError, NotFound
from nacra.core.ids import IdPrefix, canonical_json, is_git_oid, new_id, parse_id
from nacra.core.models import (
    SUBTREE_PATHS,
    Principal,
    Resources,
    Task,
    TaskSubtree,
    TaskVersion,
    UnmergedPath,
    Workspace,
    WorkspaceCommit,
    WorkspaceRebasePlan,
    WorkspaceSnapshot,
    WorkspaceStage,
)
from nacra.core.types import LabelMap, NacraModel
from nacra.tasks.deps import changed_subtrees
from nacra.tasks.files import (
    DEFAULT_REFLINK_THRESHOLD,
    Reflinker,
    ReflinkFn,
    TreeWriter,
    open_parent_dir,
    prune_empty_dirs,
    remove_at,
    remove_tree,
    scan_dir,
    system_reflink,
    write_tar,
)
from nacra.tasks.git import MIN_GIT_VERSION, CatFile, Git, GitCommandError, git_env
from nacra.tasks.layout import (
    MARKER_FILES,
    MODE_EXEC,
    MODE_FILE,
    MODE_SYMLINK,
    MODE_TREE,
    REFUSED_LIST_LIMIT,
    TreeEntry,
    check_entries,
    check_label_values,
    check_task_name,
    discover_task_dirs,
    environment_resources,
    is_task_dir,
    metadata_label_report,
    metadata_labels,
    parse_ls_tree,
    parse_task_toml,
    refused_paths,
    skipped_labels_warning,
)
from nacra.tasks.models import (
    PREVIEW_PATH_LIMIT,
    ImportedTask,
    ImportReport,
    MergePreview,
    WorkspaceRebase,
)

__all__ = ["GC_TIMEOUT_S", "STAGE_TMP_GRACE_S", "GitTaskStore", "clear_stopped_gc"]

log = logging.getLogger("nacra.tasks")

GC_TIMEOUT_S = 900.0
"""How long :meth:`GitTaskStore.maintain` lets ``git gc`` run before it stops it."""

STAGE_TMP_GRACE_S = 300.0
"""How old the ``.<ws_id>.tmp`` dir of a stage claim must be before a sweep removes it: a claim
renames it into place within milliseconds, but another process may be between creating it and
locking ``stage.lock`` in it."""

_REPO_CONFIG = (
    ("core.autocrlf", "false"),
    ("core.safecrlf", "false"),
    ("core.filemode", "true"),
    ("core.symlinks", "true"),
    ("core.fsmonitor", "false"),
    ("core.untrackedCache", "false"),
    ("core.logAllRefUpdates", "always"),  # reflog of every head and draft move
    ("gc.autoDetach", "false"),
    ("receive.denyNonFastForwards", "true"),  # pushed heads must stay append-only
)
_ATTRIBUTES = (
    "# Managed by Nacra: store task files byte-exact.\n* -text -filter -ident -working-tree-encoding\n"
)
_TRAILER_PRINCIPAL = "Nacra-Principal"
_TRAILER_TASK = "Nacra-Task"
_TRAILER_WORKSPACE = "Nacra-Workspace"
_TRAILER_SOURCE = "Nacra-Source-Commit"
_CONFLICT_MARKER = b"<<<<<<< "  # the line git's 3-way merge starts a conflict with
_STAGING = ".staging"  # <workspaces root>/.staging/<ws_id>: files of a workspace not opened yet
_STAGE_LOCK = "stage.lock"  # in a stage's state dir: locked by the process preparing the stage
_STAGE_RECORD = "stage.json"  # in a stage's state dir: where its files are (_StageRecord)
_LABELS = TypeAdapter(LabelMap)
_NAMED_ENTRIES = frozenset(path.encode() for path in SUBTREE_PATHS.values())


# ------------------------------------------------------------------------------ internal records


class _TaskMeta(NacraModel):
    created_at: datetime
    updated_at: datetime
    labels: LabelMap = Field(default_factory=dict)


class _Unmerged(NacraModel):
    """A path a rebase could not merge, kept at the workspace's version."""

    kind: str
    kept: str | None  # the object the rebase left there (None: no entry); changed since = resolved
    head: str  # the head commit whose version of the path the workspace's replaces


class _Landed(NacraModel):
    """The unmerged paths the workspace's latest commit replaced the head's version of, kept so a
    retry of that commit (``already_landed``, after the caller's transaction failed) warns again."""

    base: str  # the if_base that commit was made on
    tree: str  # the version it committed
    unmerged: dict[str, _Unmerged]


class _WorkspaceRecord(NacraModel):
    id: str
    task: str
    path: str
    lease_id: str
    opened_at: datetime
    # files a rebase left with conflict markers and that still held them at the last commit or rebase
    conflicted: list[str] = Field(default_factory=list)
    # paths a rebase could not merge (no markers), still as it left them; the next commit warns
    unmerged: dict[str, _Unmerged] = Field(default_factory=dict)
    # a write-back still owed: the files go from sync_from to sync_to (the draft already says sync_to)
    sync_from: str | None = None
    sync_to: str | None = None
    # files a write-back left as edited (they changed on disk after the merge hashed them) that
    # sync_workspace_files has not returned yet: kept even when another request's read ran the
    # write-back, so the request that owed it still reports them
    kept: list[str] = Field(default_factory=list)
    landed: _Landed | None = None  # what the latest commit's unmerged-path warning said


class _StageRecord(NacraModel):
    """Where a stage's files are until its workspace is adopted (or the stage is swept)."""

    staging: str
    path: str


def clear_stopped_gc(
    repo: Path, pid: int, started: float, *, settle_s: float = 0.2, host: str | None = None
) -> list[str]:
    """Remove the gc lock files that the ``git gc`` with process id ``pid``, started at ``started``
    (``time.time()``) on this host and stopped by its time bound with no process of its group left,
    may have left: git arms its lock cleanup only after it created a lock file (``gc.pid.lock``,
    left empty) and after it turned it into ``gc.pid``, so a signal in between leaves one behind. A
    leftover ``gc.pid.lock`` makes every later gc fail. Only a file whose whole content is git's
    ``<pid> <host>`` for ``pid`` and this host (``host``, default :func:`socket.gethostname`, the
    name git writes; round 11 review: a gc of a reused pid, or of another host sharing the repo,
    names the same pid), or a ``gc.pid.lock`` that is empty, was created since ``started`` and stays
    unchanged for ``settle_s`` (a live gc writes its pid right after creating it), is removed. The
    caller must keep any other gc it starts from running meanwhile (:meth:`GitTaskStore.maintain`
    holds its gc lock across the gc and this cleanup): git creates ``gc.pid.lock`` exclusively, so
    an empty one is the stopped gc's unless another gc started after it. Returns the names
    removed."""
    ours = f"{pid} {host if host is not None else socket.gethostname()}".encode()
    removed: list[str] = []
    for name in ("gc.pid.lock", "gc.pid"):
        path = repo / name
        try:
            before = path.stat()
            text = path.read_bytes()[:256]
        except OSError:
            continue
        if text.rstrip(b"\n") != ours:
            if name != "gc.pid.lock" or text or before.st_mtime < started - 1:
                continue
            time.sleep(settle_s)
            try:
                after = path.stat()
            except OSError:
                continue
            if (after.st_ino, after.st_size, after.st_mtime_ns) != (
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
            ):
                continue
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
            removed.append(name)
    if removed:
        log.warning("removed %s that the stopped git gc (pid %d) left in %s", ", ".join(removed), pid, repo)
    return removed


def _is_workspace_id(text: str) -> bool:
    try:
        prefix, _ = parse_id(text)
    except ValueError:
        return False
    return prefix == IdPrefix.WORKSPACE


class _Readable(Protocol):
    def read(self, n: int = -1, /) -> bytes: ...


def _has_marker_line(reader: _Readable, chunk: int = 1 << 20) -> bool:
    """Whether the stream has a line starting with a conflict marker (read in bounded chunks)."""
    tail = b"\n"  # the start of the content is the start of a line
    while data := reader.read(chunk):
        window = tail + data
        if b"\n" + _CONFLICT_MARKER in window:
            return True
        tail = window[-len(_CONFLICT_MARKER) :]
    return False


@dataclass(frozen=True, slots=True)
class _TreeInfo:
    subtrees: dict[TaskSubtree, str | None]
    toml_labels: dict[str, str]
    toml_skipped: tuple[tuple[str, str], ...] = ()  # [metadata] keys that are not labels, and why
    toml_resources: Resources | None = None  # [environment] memory_mb / cpus (from_task arms)


@dataclass(frozen=True, slots=True)
class _CommitInfo:
    parents: tuple[str, ...]
    committed_at: datetime
    principal: Principal | None
    trailers: dict[str, str]


@dataclass(frozen=True, slots=True)
class _History:
    """First-parent history of one head, oldest first."""

    head: str
    commits: tuple[str, ...]
    trees: tuple[str | None, ...]
    first: dict[str, str] = field(default_factory=dict)  # tree -> first commit with that tree
    last: dict[str, str] = field(default_factory=dict)  # tree -> latest commit with that tree
    index: dict[str, int] = field(default_factory=dict)  # commit -> position


@dataclass(frozen=True, slots=True)
class _Merge:
    clean: bool
    version: str | None  # task tree of the merge result (with conflict markers if not clean)
    conflicts: list[str]  # paths whose file holds conflict markers
    messages: list[str]
    unmerged: list[UnmergedPath] = field(default_factory=list)  # conflicting paths without markers


_NO_MODE = "000000"  # git's mode of a side of a diff that has no entry


@dataclass(frozen=True, slots=True)
class _Change:
    """One path of ``git diff-tree -r`` between two task trees: its entry on each side (``None``:
    no entry there)."""

    path: str
    was: tuple[str, str] | None  # (mode, oid) in the tree the files go from
    now: tuple[str, str] | None  # (mode, oid) in the tree they go to


_Sig = tuple[int, int, int, int, int, int]
"""What ``lstat`` says of a path: (mode, size, mtime_ns, ctime_ns, inode, device). Writing a file
changes it, unless the write lands within the file system's timestamp granularity of the change
before (see :data:`_RACY_NS`)."""

_RACY_NS = 2 * 10**9
"""A file whose ctime is this close to (or later than) the moment a write-back first read it may
have changed since without its ``lstat`` showing it (file timestamps are coarse: a jiffy on Linux,
2 s on FAT): the write-back reads it again before it replaces it."""

_WB_TMP = re.compile(r"\.nacra-wb-[0-9a-f]{16}")
"""The name of a write-back's temporary file (the head's new version before its rename into place,
or a removed file moved aside to be checked), always in the target's own directory. A write-back cut
short by a crash runs again: it first settles the removed files it left aside, as its aside journal
names them (:data:`_ASIDE_JOURNAL`), then removes the temporary files its write journal names
(:data:`_WRITE_JOURNAL`). A file of the workspace that only looks like one (task content of that
name) is never removed: only names a write-back journaled before it created them are."""

_ASIDE_JOURNAL = "wb-aside.json"
"""The file in a workspace's state directory (next to its index, outside its files) that lists, while
a write-back removes files, where each one is renamed aside to be checked: ``[{path, aside, was}]``.
A write-back cut short while a file is aside settles it from there on its next run instead of
removing it as a leftover (an edit made before the removal would be lost)."""

_WRITE_JOURNAL = "wb-tmp.json"
"""The file in a workspace's state directory (next to :data:`_ASIDE_JOURNAL`) that lists, while a
write-back writes the head's files, the temporary name each one is written to before its rename
into place: ``[{path, tmp}]``, written before the first of them is created. A write-back cut short
removes those it left on its next run, and only those (never a name that is a path of the trees it
goes between: task content)."""

_KEPT_ERRNOS = frozenset(
    {errno.EEXIST, errno.ENOTEMPTY, errno.EISDIR, errno.ENOTDIR, errno.ENOENT, errno.EXDEV, errno.ELOOP}
)
"""Errors of a write-back step that mean an editor changed the path (or a parent) meanwhile: the
path is kept as it is and named, and the write-back goes on with the others."""


class _SyncPlan(NamedTuple):
    """What :meth:`GitTaskStore._plan_sync` found on disk for a write-back."""

    done: set[str]  # paths that already hold the new entry
    unsafe: set[str]  # paths that hold neither side's entry: edited, left as they are
    seen: Mapping[str, _Sig | None]  # each path's lstat, taken just before it was hashed
    at_ns: int  # the wall clock just before the first of those lstat calls


def _lstat_sig(path: Path | str, dir_fd: int | None = None) -> _Sig | None:
    """The :data:`_Sig` of ``path`` (relative to the directory ``dir_fd`` when given), ``None``
    when nothing is there."""
    try:
        st = os.lstat(path, dir_fd=dir_fd)
    except (FileNotFoundError, NotADirectoryError):
        return None
    return (st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_dev)


def _lstat_sigs(root: Path, paths: Iterable[str]) -> dict[str, _Sig | None]:
    """The :func:`_lstat_sig` of each path (``/``-separated) under ``root``, read in its parent
    directory opened by :func:`~nacra.tasks.files.open_parent_dir` (once per directory): ``None``
    when nothing is there, or a parent is missing or no real directory (a file, or a symlink an
    editor swapped in, which is never looked through)."""
    by_parent: dict[str, list[str]] = {}
    for path in paths:
        by_parent.setdefault(posixpath.dirname(path), []).append(path)
    out: dict[str, _Sig | None] = {}
    for group in by_parent.values():
        try:
            with open_parent_dir(root, group[0]) as dir_fd:
                for path in group:
                    out[path] = None if dir_fd is None else _lstat_sig(posixpath.basename(path), dir_fd)
        except (FileNotFoundError, NotADirectoryError):
            out.update(dict.fromkeys(group))
    return out


def _present_or_beyond(root: Path, rel: str) -> bool:
    """Whether something is at ``rel`` under ``root``, or a parent of it is no real directory (a
    file, or a symlink, which is never looked through); ``False`` when a parent is missing."""
    try:
        with open_parent_dir(root, rel) as dir_fd:
            if dir_fd is None:
                return True
            os.lstat(posixpath.basename(rel), dir_fd=dir_fd)
            return True
    except (FileNotFoundError, NotADirectoryError):
        return False


def _only_removed_under(root: Path, rel: str, removed: set[str]) -> bool:
    """Whether every file and symlink in the directory ``rel`` under ``root``, at any depth, is one
    of ``removed``: listed through directory descriptors (:func:`os.fwalk` from its parent opened by
    :func:`~nacra.tasks.files.open_parent_dir`), never through a symlink. ``True`` when nothing is
    there any more; ``False`` when it is no real directory now (a file, or a symlink an editor put
    there)."""
    try:
        with open_parent_dir(root, rel) as dir_fd:
            if dir_fd is None:
                return False
            name = posixpath.basename(rel)
            if not stat.S_ISDIR(os.lstat(name, dir_fd=dir_fd).st_mode):
                return False
            parent = posixpath.dirname(rel)
            for top, dirs, files, fd in os.fwalk(name, dir_fd=dir_fd):
                links = [d for d in dirs if _is_symlink_at(d, fd)]
                if any(posixpath.join(parent, top, entry) not in removed for entry in files + links):
                    return False
            return True
    except (FileNotFoundError, NotADirectoryError):
        return True


def _is_symlink_at(name: str, dir_fd: int) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(name, dir_fd=dir_fd).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False


def _same_inode_content(a: _Sig, b: _Sig) -> bool:
    """``a`` and ``b`` agree on everything but ctime (a rename sets the ctime of what it moves)."""
    return a[:3] == b[:3] and a[4:] == b[4:]


def _wb_tmp_name() -> str:
    return f".nacra-wb-{secrets.token_hex(8)}"


def _remove_empty_dirs(dir_fd: int, name: str) -> bool:
    """Remove the directory ``name`` (in the directory ``dir_fd``) if it holds nothing but (empty)
    directories; ``False``, with every file left in place, when it holds anything else. ``rmdir``
    never removes a file, so a file an editor adds meanwhile stays, and nothing here follows a
    symlink (``rmdir`` of one fails)."""
    for _top, dirs, files, fd in os.fwalk(name, topdown=False, dir_fd=dir_fd):
        if files:
            return False
        for d in dirs:  # each one's own contents went first (bottom up)
            try:
                os.rmdir(d, dir_fd=fd)
            except FileNotFoundError:
                continue
            except OSError:  # a symlink to a directory, or one an editor filled meanwhile
                return False
    try:
        os.rmdir(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return True


def _parents_free(root: Path, rel: str, removed: set[str]) -> bool:
    """Whether the parents of ``rel`` (a path the head adds) can be made directories: each one, from
    the top, is a real directory or missing, and the first that is neither is a file or symlink the
    write-back removes first. Each is read in its own parent opened without following a symlink
    (:func:`~nacra.tasks.files.open_parent_dir`), and it stops at the first that is no directory,
    so it never looks through a symlink, not even one an editor swaps in for a parent meanwhile
    (then ``False``)."""
    prefix = ""
    for part in rel.split("/")[:-1]:
        prefix = f"{prefix}/{part}" if prefix else part
        try:
            with open_parent_dir(root, prefix) as dir_fd:
                if dir_fd is None:  # a parent above was a directory a moment ago
                    return False
                mode = os.lstat(part, dir_fd=dir_fd).st_mode
        except (FileNotFoundError, NotADirectoryError):
            return True
        if not stat.S_ISDIR(mode):
            return prefix in removed
    return True


def _clean_message(message: str) -> str:
    text = message.replace("\r\n", "\n").replace("\r", "\n").replace("\0", "").strip()
    return text or "update"


def _git_date(when: datetime) -> str:
    return f"@{int(when.timestamp())} +0000"


def _subtree_list(changed: set[TaskSubtree]) -> list[TaskSubtree]:
    return [s for s in TaskSubtree if s in changed]


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class GitTaskStore:
    """Task store on one bare git repository (see the module docstring for the layout).

    ``reflink`` is the copy-on-write primitive used for big files (``None`` disables reflinks);
    files of at least ``reflink_threshold`` bytes are cloned when the filesystem supports it.
    """

    def __init__(
        self,
        repo: Path,
        *,
        clock: Clock | None = None,
        git: str = "git",
        reflink: ReflinkFn | None = system_reflink,
        reflink_threshold: int = DEFAULT_REFLINK_THRESHOLD,
        workspaces: Path | None = None,
    ) -> None:
        self.repo = Path(repo).expanduser().absolute()
        # where workspaces are opened (``<home>/ws``): its ``.staging`` is swept too (see sweep_stages)
        self._workspaces = Path(workspaces).expanduser().absolute() if workspaces is not None else None
        self._git = Git(self.repo, executable=git)
        self._clock: Clock = clock or SystemClock()
        self._reflinker = Reflinker(reflink)
        self._threshold = reflink_threshold
        self._lock = threading.RLock()
        self._gc_lock = threading.Lock()  # held across a gc and its cleanup (_gc_held)
        # One lock per workspace for its git index: a snapshot taken before the control plane's
        # write transaction holds only this one, never the store lock (lock order: store, then ws).
        self._ws_locks: dict[str, threading.Lock] = {}
        self._ws_locks_guard = threading.Lock()
        self._ready = False
        self._oid_len = 20
        self._trees: dict[str, _TreeInfo] = {}
        self._commits: dict[str, _CommitInfo] = {}
        self._histories: dict[str, _History] = {}
        self._validated: set[str] = set()
        # stages this process is preparing: their stage.lock, held until adopted or discarded
        self._stages: dict[str, BinaryIO] = {}
        self._stages_guard = threading.Lock()

    @classmethod
    def from_config(
        cls, cfg: NacraConfig, *, clock: Clock | None = None, reflink: ReflinkFn | None = system_reflink
    ) -> GitTaskStore:
        """The store at ``<home>/tasks.git`` (workspaces under ``<home>/ws``)."""
        return cls(cfg.tasks_repo, clock=clock, reflink=reflink, workspaces=cfg.workspaces_dir)

    # ------------------------------------------------------------------------------ paths
    @property
    def _meta_dir(self) -> Path:
        return self.repo / "nacra" / "meta"

    @property
    def _ws_dir(self) -> Path:
        return self.repo / "nacra" / "workspaces"

    @property
    def blob_cache_dir(self) -> Path:
        return self.repo / "nacra" / "blob-cache"

    @property
    def _tmp_dir(self) -> Path:
        return self.repo / "nacra" / "tmp"

    @staticmethod
    def head_ref(task: str) -> str:
        return f"refs/tasks/{task}/head"

    @staticmethod
    def draft_ref(task: str, workspace_id: str) -> str:
        return f"refs/tasks/{task}/drafts/{workspace_id}"

    @staticmethod
    def pre_rebase_ref(task: str, workspace_id: str) -> str:
        """The workspace's snapshot from before its latest rebase (kept until it is closed)."""
        return f"refs/tasks/{task}/pre-rebase/{workspace_id}"

    # ================================================================================ setup
    def init(self) -> None:
        """Create the bare repository if missing (idempotent). Needs git >= 2.40."""
        with self._lock:
            version = self._git.version()
            if version < MIN_GIT_VERSION:
                raise NacraError(
                    "git {}.{}.{} is too old; Nacra's task store needs git >= {}.{}".format(
                        *version, *MIN_GIT_VERSION[:2]
                    )
                )
            if not (self.repo / "HEAD").is_file():
                self.repo.mkdir(parents=True, exist_ok=True)
                subprocess.run(
                    [self._git.executable, "init", "--bare", "--quiet", "--", str(self.repo)],
                    capture_output=True,
                    env=git_env(),
                    check=True,
                )
                for key, value in _REPO_CONFIG:
                    self._git.run("config", key, value)
            attributes = self.repo / "info" / "attributes"
            if not attributes.is_file() or attributes.read_text() != _ATTRIBUTES:
                _atomic_write(attributes, _ATTRIBUTES.encode())
            for d in (self._meta_dir, self._ws_dir, self.blob_cache_dir, self._tmp_dir):
                d.mkdir(parents=True, exist_ok=True)
            fmt = self._git.out("rev-parse", "--show-object-format")
            self._oid_len = 32 if fmt == "sha256" else 20
            self._ready = True
            self.sweep_stages()

    def _ensure(self) -> None:
        if not self._ready:
            self.init()

    # ================================================================================ reads
    def heads(self) -> dict[str, str]:
        """Every task's head commit, from one ``git for-each-ref`` (a few ms for hundreds of tasks)."""
        self._ensure()
        return self._heads()

    def get(self, task: str) -> Task:
        self._ensure()
        check_task_name(task)
        commit = self._require_head(task)
        tree = self._require_tree(commit, task)
        return self._task(task, commit, tree, self._tree_info(tree))

    def version(self, task: str, version: str | None = None) -> TaskVersion:
        """The head version (``version=None``) or the version named by a tree or commit id that is
        on the task's head history."""
        self._ensure()
        check_task_name(task)
        hist = self._history(task)
        if version is None:
            tree = hist.trees[-1] if hist.trees else None
            if tree is None:
                raise NotFound("task", task, "the task head has no task directory")
        elif not is_git_oid(version):
            raise InvalidRequest(
                f"bad version {version!r}: expected a full tree or commit id", version=version
            )
        elif version in hist.first:
            tree = version
        elif version in hist.index and hist.trees[hist.index[version]] is not None:
            tree = hist.trees[hist.index[version]]
        else:
            raise NotFound("task_version", version, task=task)
        assert tree is not None
        return self._make_version(task, tree, hist)

    def history(self, task: str, limit: int = 50) -> list[TaskVersion]:
        """Distinct versions of the head, most recent first (a reverted-to version appears once, at
        its latest position)."""
        self._ensure()
        check_task_name(task)
        hist = self._history(task)
        seen: set[str] = set()
        out: list[TaskVersion] = []
        if limit <= 0:
            return out
        for tree in reversed(hist.trees):
            if tree is None or tree in seen:
                continue
            seen.add(tree)
            out.append(self._make_version(task, tree, hist))
            if len(out) >= limit:
                break
        return out

    def changed_subtrees(self, a: TaskVersion, b: TaskVersion) -> set[TaskSubtree]:
        return changed_subtrees(a, b)

    def materialize(self, task: str, version: str, dest: Path) -> Path:
        """Write the task dir at ``version`` to ``dest`` (missing or empty). Big files are reflinked
        from the blob cache where the filesystem supports it, else copied."""
        self._ensure()
        tree = self._resolve_tree(task, version)
        dest = Path(dest).expanduser().absolute()
        created = not dest.exists()
        if not created and (not dest.is_dir() or dest.is_symlink() or any(dest.iterdir())):
            raise InvalidRequest(f"destination {dest} must be missing or an empty directory", path=str(dest))
        dest.mkdir(parents=True, exist_ok=True)
        try:
            self._write_tree(tree, dest)
        except BaseException:
            if created:
                remove_tree(dest)
            else:
                for child in dest.iterdir():
                    remove_tree(child)
            raise
        return dest

    def archive(self, task: str, version: str) -> bytes:
        """Deterministic POSIX tar of the task dir (sorted, uid/gid 0, mtime 0, fixed modes)."""
        buf = io.BytesIO()
        self.write_archive(task, version, buf)
        return buf.getvalue()

    def write_archive(self, task: str, version: str, out: BinaryIO) -> None:
        """Streaming form of :meth:`archive` for large tasks."""
        self._ensure()
        tree = self._resolve_tree(task, version)
        entries = self._ls_tree(tree)
        with self._git.cat_file() as batch:
            write_tar(out, entries, batch)

    # ============================================================================== imports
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
        """Commit the directory ``src`` as the new head of ``task`` (creating the task if needed).

        ``if_base`` (when given) must equal the task head commit, checked under the store lock;
        otherwise ``Conflict(current=<head or None>, expected=if_base)`` and nothing is written.

        The snapshot is byte-exact: every regular file and symlink is stored, whatever ``.gitignore``
        files say. ``.git`` entries (nested repositories' metadata) are skipped and named in
        ``warnings``; what cannot be stored faithfully (empty directories, FIFOs, sockets, devices,
        names a worker could not stage), symlinks leaving the task (or their subtree) and invalid
        ``task.toml`` are refused with ``InvalidRequest`` listing the paths. Importing the same files
        again writes nothing. ``labels`` are merged into the labels set through Nacra.
        """
        self._ensure()
        check_task_name(task)
        if if_base is not None and not is_git_oid(if_base):
            raise InvalidRequest(f"bad if_base {if_base!r}: expected a full commit id", if_base=if_base)
        return self._import_dir(
            task, Path(src), message=message, author=author, labels=labels, warnings=warnings, if_base=if_base
        )[0]

    def snapshot(self, src: Path, *, warnings: list[str] | None = None, task: str | None = None) -> str:
        """The validated task tree of the directory ``src`` (the rules of :meth:`import_dir`),
        without moving any ref or taking the store lock: the slow part of an import (reading and
        hashing every file), for callers that move the head later with :meth:`advance`. Objects are
        content-addressed, so a snapshot that no ref ever names is harmless. ``task`` (the task it
        will be imported as) only narrows the warnings to what the import changes against its head."""
        self._ensure()
        src = Path(src)
        if not src.is_dir():
            raise InvalidRequest(f"{src} is not a directory", path=str(src))
        tree = self._snapshot_dir(src.resolve(), warnings)
        self._validate_tree(tree)
        self._warn_skipped_labels(tree, None, warnings)
        if warnings is not None:
            self._warn_look_alike(tree, self._head_tree(task), warnings)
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
        """Move the head of ``task`` to the task tree ``tree`` (a :meth:`snapshot`), creating the
        task if needed; ``snapshot`` + ``advance`` is :meth:`import_dir`. ``if_base`` (when given)
        must equal the head commit, checked under the store lock (compare-and-swap); otherwise
        ``Conflict(current=<head or None>, expected=if_base)`` and nothing is written."""
        self._ensure()
        check_task_name(task)
        if if_base is not None and not is_git_oid(if_base):
            raise InvalidRequest(f"bad if_base {if_base!r}: expected a full commit id", if_base=if_base)
        if not is_git_oid(tree):
            raise InvalidRequest(f"bad tree {tree!r}: expected a full tree id", tree=tree)
        if labels:
            self._check_labels(labels)
        with self._lock:
            self._validate_tree(tree)  # cached for a snapshot this store took
            return self._advance_checked(
                task, tree, message=message, author=author, labels=labels, if_base=if_base
            )[0]

    def import_tree(
        self,
        root: Path,
        *,
        author: Principal,
        message: str = "import",
        labels: Mapping[str, str] | None = None,
        names: Sequence[str] | None = None,
    ) -> ImportReport:
        """Import every task directory of a directory layout (``root/tasks/<name>/`` or
        ``root/<name>/``; a task directory has a ``task.toml`` or ``instruction.md``)."""
        self._ensure()
        root = Path(root)
        if not root.is_dir():
            raise InvalidRequest(f"{root} is not a directory", path=str(root))
        if is_task_dir(root):
            raise InvalidRequest(
                f"{root} is itself a task directory; import it with import_dir(<name>, path)", path=str(root)
            )
        found, skipped = discover_task_dirs(root)
        if names is not None:
            wanted = set(names)
            skipped = {n: r for n, r in skipped.items() if n in wanted}
            for name in names:
                if name not in found and name not in skipped:
                    skipped[name] = "no task directory with this name"
            found = {n: p for n, p in found.items() if n in wanted}
        report = ImportReport(skipped=skipped)
        for name, path in found.items():
            notes: list[str] = []
            try:
                version, created = self._import_dir(
                    name, path, message=message, author=author, labels=labels, warnings=notes
                )
            except InvalidRequest as exc:
                report.skipped[name] = exc.message
                continue
            if notes:
                report.warnings[name] = notes
            report.imported.append(
                ImportedTask(task=name, version=version, created=created, versions=int(created))
            )
        return report

    def import_git(
        self,
        source: Path,
        *,
        author: Principal,
        rev: str = "HEAD",
        path: str = "tasks",
        tasks: Sequence[str] | None = None,
        history: bool = False,
        message: str = "import",
        labels: Mapping[str, str] | None = None,
    ) -> ImportReport:
        """Import task directories from an existing git repository by copying git objects.

        Task dirs are the subdirectories of ``<rev>:<path>`` (``path=""`` for the repository
        root) that hold a ``task.toml`` or ``instruction.md``. Objects are copied as they are, so
        every version id equals the tree id in the source repository. With ``history=True`` each
        first-parent change of a task dir up to ``rev`` becomes one head move (with the source
        commit's time and a ``Nacra-Source-Commit`` trailer), so evidence keyed to older trees
        can still be resolved with :meth:`version`.
        """
        self._ensure()
        src = self._source_git(Path(source))
        if rev.startswith("-"):
            raise InvalidRequest(f"bad revision {rev!r}", rev=rev)
        commit = src.rev_parse(f"{rev}^{{commit}}")
        if commit is None:
            raise InvalidRequest(f"revision {rev!r} not found in {source}", rev=rev)
        prefix = path.strip("/")
        base = src.rev_parse(f"{commit}:{prefix}" if prefix else f"{commit}^{{tree}}")
        if base is None:
            raise InvalidRequest(f"path {prefix!r} not found at {rev}", path=prefix)

        report = ImportReport()
        candidates = {
            e.path: e for e in parse_ls_tree(src.run("ls-tree", "-z", "-l", base).stdout) if e.is_tree
        }
        wanted = list(tasks) if tasks is not None else sorted(candidates)
        plan: dict[str, list[tuple[str, str, int | None]]] = {}
        with src.cat_file("--batch-check") as batch:
            for name in wanted:
                entry = candidates.get(name)
                if entry is None:
                    report.skipped[name] = f"no directory {name!r} under {prefix or '.'} at {rev}"
                    continue
                if not any(
                    (obj := batch.header(f"{entry.oid}:{m}")) is not None and obj.type == "blob"
                    for m in MARKER_FILES
                ):
                    if tasks is not None:
                        report.skipped[name] = "not a task directory (no task.toml or instruction.md)"
                    continue
                try:
                    check_task_name(name)
                except InvalidRequest as exc:
                    report.skipped[name] = exc.message
                    continue
                plan[name] = self._source_versions(
                    src, batch, commit, f"{prefix}/{name}" if prefix else name, history
                )

        if labels:
            self._check_labels(labels)
        self._copy_objects(src, sorted({tree for steps in plan.values() for _, tree, _ in steps}))
        with self._lock:
            for name, steps in plan.items():
                valid = []
                error = "no version to import"
                for step in steps:
                    try:
                        self._validate_tree(step[1])
                    except InvalidRequest as exc:
                        error = exc.message
                        continue
                    valid.append(step)
                if not valid or valid[-1] is not steps[-1]:  # the version at ``rev`` must be valid
                    report.skipped[name] = error
                    continue
                moved = 0
                for i, (src_commit, tree, ts) in enumerate(valid):
                    _, created = self._advance(
                        name,
                        tree,
                        author=author,
                        message=message,
                        trailers={_TRAILER_SOURCE: src_commit},
                        labels=labels if i == len(valid) - 1 else None,
                        when=datetime.fromtimestamp(ts, UTC) if ts is not None else None,
                    )
                    moved += int(created)
                report.imported.append(
                    ImportedTask(task=name, version=self.version(name), created=moved > 0, versions=moved)
                )
        return report

    # ================================================================================ labels
    def set_labels(
        self,
        task: str,
        labels: Mapping[str, str],
        *,
        replace: bool = False,
        remove: Sequence[str] = (),
    ) -> Task:
        """Merge ``labels`` into the labels set through Nacra (``replace=True`` replaces them all;
        ``remove`` deletes keys). ``task.toml`` ``[metadata]`` labels are part of each version and
        are overridden, never changed, by these."""
        self._ensure()
        check_task_name(task)
        new = self._check_labels(labels)
        with self._lock:
            self._require_head(task)
            meta = self._meta(task)
            merged = {} if replace else dict(meta.labels)
            merged.update(new)
            for key in remove:
                merged.pop(key, None)
            self._save_meta(task, meta.model_copy(update={"labels": merged, "updated_at": self._clock.now()}))
        return self.get(task)

    # ============================================================================ workspaces
    def open_workspace(self, task: str, *, holder: Principal, lease_id: str, root: Path) -> Workspace:
        """Materialize the head of ``task`` at ``<root>/<ws_id>`` (only that task directory).

        The caller holds the task-edit lease ``lease_id``. A draft ref records the base commit.
        This is :meth:`prepare_workspace` followed by :meth:`adopt_workspace`; a caller with a
        transaction of its own runs the first before it and the second inside it."""
        stage = self.prepare_workspace(task, root=root)
        try:
            return self.adopt_workspace(stage, holder=holder, lease_id=lease_id)
        finally:
            self.discard_workspace_stage(stage)  # nothing left once it was adopted

    def prepare_workspace(self, task: str, *, root: Path) -> WorkspaceStage:
        """Write and index the head of ``task`` for a workspace that :meth:`adopt_workspace` opens
        later: the slow part of opening one (writing every file, then hashing it into the
        workspace's git index), done without the store lock and without moving any ref. The files
        wait under ``<root>/.staging/<ws_id>``; :meth:`discard_workspace_stage` removes a stage that
        is not adopted."""
        self._ensure()
        check_task_name(task)
        root = Path(root).expanduser().absolute()
        head = self._require_head(task)
        tree = self._require_tree(head, task)
        ws_id = new_id(IdPrefix.WORKSPACE)
        staging = root / _STAGING / ws_id
        state = self._ws_dir / ws_id
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._claim_stage(ws_id, _StageRecord(staging=str(staging), path=str(root / ws_id)))
        try:
            for attempt in range(3):  # another stage's cleanup may remove the empty .staging meanwhile
                staging.parent.mkdir(exist_ok=True, mode=0o700)
                try:
                    staging.mkdir(mode=0o755)
                    break
                except FileNotFoundError:
                    if attempt == 2:
                        raise
            self._write_tree(tree, staging)
            self._index_workspace(ws_id, tree, staging)
        except BaseException:
            self._remove_stage(staging, state)
            self._release_stage(ws_id)
            raise
        return WorkspaceStage(
            id=ws_id,
            task=task,
            base_commit=head,
            base_version=tree,
            path=str(root / ws_id),
            staging=str(staging),
        )

    def adopt_workspace(
        self, stage: WorkspaceStage, *, holder: Principal, lease_id: str, write_back: bool = True
    ) -> Workspace:
        """Open the workspace a :meth:`prepare_workspace` wrote: one rename moves its files into
        place, then the draft ref and the record are written. When the head moved since the stage
        was written, only the files that differ are rewritten (the workspace always opens on the
        current head), after the store lock; with ``write_back=False`` that is only recorded as owed
        and the caller runs :meth:`sync_workspace_files` after its own transaction. The caller
        holds the task-edit lease ``lease_id``."""
        self._ensure()
        staging, path = self._check_stage(stage)
        task = stage.task
        with self._lock, self._ws_lock(stage.id):
            state = self._ws_dir / stage.id
            if (state / "record.json").exists():
                raise InvalidRequest(f"workspace {stage.id} is already open", workspace=stage.id)
            if not staging.is_dir() or not (state / "index").is_file():
                raise InvalidRequest(
                    f"the prepared files of workspace {stage.id} are gone; open the workspace again",
                    workspace=stage.id,
                )
            head = self._require_head(task)
            tree = self._require_tree(head, task)
            now = self._clock.now()
            if path.exists() or path.is_symlink():
                raise InvalidRequest(f"{path} already exists", path=str(path))
            os.rename(staging, path)  # same directory tree: the index's file stats stay valid
            with contextlib.suppress(OSError):
                staging.parent.rmdir()  # only when no other stage waits there
            record = _WorkspaceRecord(
                id=stage.id, task=task, path=str(path), lease_id=lease_id, opened_at=now
            )
            if tree != stage.base_version:  # the head moved since the files were written: they follow
                record = record.model_copy(update={"sync_from": stage.base_version, "sync_to": tree})
            try:
                draft = self._commit(
                    self._wrap(task, tree),
                    [head],
                    holder,
                    f"open workspace {stage.id}",
                    {_TRAILER_TASK: task, _TRAILER_WORKSPACE: stage.id},
                    now,
                )
                self._update_ref(self.draft_ref(task, stage.id), draft, None)
                _atomic_write(state / "record.json", record.model_dump_json().encode())
                self._release_stage(stage.id)  # an open workspace now: nothing left to sweep
            except BaseException:
                remove_tree(path)
                remove_tree(state)
                self._delete_ref(self.draft_ref(task, stage.id))
                raise
        workspace = Workspace(
            id=stage.id,
            task=task,
            base_commit=head,
            base_version=tree,
            path=str(path),
            holder=holder,
            lease_id=lease_id,
            opened_at=now,
        )
        if write_back and record.sync_to is not None:
            self.sync_workspace_files(workspace)
        return workspace

    def discard_workspace_stage(self, stage: WorkspaceStage) -> None:
        """Remove the files of a :meth:`prepare_workspace` that was not adopted (a no-op once it was:
        the workspace is then closed with :meth:`close_workspace`). Idempotent."""
        staging, _ = self._check_stage(stage)
        with self._ws_lock(stage.id):
            state = self._ws_dir / stage.id
            if not (state / "record.json").exists():
                self._remove_stage(staging, state)
            self._release_stage(stage.id)

    @staticmethod
    def _remove_stage(staging: Path, state: Path) -> None:
        remove_tree(staging)
        remove_tree(state)
        with contextlib.suppress(OSError):  # the last stage out removes .staging (only when empty)
            staging.parent.rmdir()

    def _claim_stage(self, ws_id: str, where: _StageRecord) -> None:
        """Create the state dir of a stage holding ``stage.lock`` (locked for as long as this process
        prepares the stage) and ``stage.json`` (where its files go), all at once: it is renamed into
        place, so a sweep never sees a stage dir without its lock. The ``.<ws_id>.tmp`` dir it is
        built in has no lock for a moment; this process's sweep waits on the workspace's lock, held
        here throughout, and another process's sweep leaves a tmp dir younger than
        :data:`STAGE_TMP_GRACE_S` alone."""
        import fcntl

        tmp = self._ws_dir / f".{ws_id}.tmp"
        with self._ws_lock(ws_id):
            tmp.mkdir(parents=True)
            lock: BinaryIO | None = None
            try:
                lock = open(tmp / _STAGE_LOCK, "wb")  # noqa: SIM115 (held until adopted or discarded)
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                _atomic_write(tmp / _STAGE_RECORD, where.model_dump_json().encode())
                os.rename(tmp, self._ws_dir / ws_id)
            except BaseException:
                if lock is not None:
                    lock.close()
                remove_tree(tmp)
                raise
            with self._stages_guard:
                self._stages[ws_id] = lock

    def _release_stage(self, ws_id: str) -> None:
        """Drop the stage lock of ``ws_id`` (and its stage files, when the workspace was adopted).
        Idempotent."""
        with self._stages_guard:
            lock = self._stages.pop(ws_id, None)
        if lock is None:
            return
        for name in (_STAGE_RECORD, _STAGE_LOCK):
            (self._ws_dir / ws_id / name).unlink(missing_ok=True)
        lock.close()

    @staticmethod
    def _stage_live(state: Path) -> bool:
        """Some process still prepares the stage whose state dir is ``state`` (it holds the lock)."""
        import fcntl

        try:
            fd = os.open(state / _STAGE_LOCK, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        except (FileNotFoundError, NotADirectoryError):
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        finally:
            os.close(fd)
        return False

    def sweep_stages(self) -> int:
        """Remove what a workspace open cut short (the process died between preparing a stage and
        adopting it) left behind: the stage's files (``<root>/.staging/<ws_id>``, or the workspace
        directory an adopt had already renamed them to), its state dir without ``record.json`` and
        the draft or pre-rebase refs of a workspace that has no record. A stage some process is still
        preparing (it holds ``stage.lock``) and open workspaces are never touched. Runs at
        :meth:`init` and from :meth:`maintain`; returns the number of stages removed: those an
        open left (a state dir with its ``stage.json``, or a stale ``.<ws_id>.tmp``), not a
        workspace closed (or being closed by another process) while the sweep ran, whose state dir
        may be gone or have lost its ``record.json`` by the time the sweep takes its lock."""
        if not self._ws_dir.is_dir():
            return 0
        removed = 0
        for state in sorted(self._ws_dir.iterdir()):
            name = state.name
            ws_id = name[1:].removesuffix(".tmp") if name.startswith(".") else name
            if not state.is_dir() or not _is_workspace_id(ws_id):
                continue
            if name.startswith(".") and not self._stale_tmp(state):
                continue  # maybe being claimed right now, by another process, before its lock exists
            with self._ws_lock(ws_id):
                if not state.is_dir():  # closed (or swept by another process) since the listing
                    continue
                if (state / "record.json").exists() or ws_id in self._stages or self._stage_live(state):
                    continue
                where = self._stage_record(state, ws_id)
                if where is not None:
                    remove_tree(Path(where.staging))
                    remove_tree(Path(where.path))
                    with contextlib.suppress(OSError):
                        Path(where.staging).parent.rmdir()
                # without stage.json (and not a claim's tmp dir) it is what a close left or is
                # removing right now: cleaned up, but no interrupted open to count
                if remove_tree(state) and (where is not None or name.startswith(".")):
                    removed += 1
        refs = self._git.out("for-each-ref", "--format=%(refname)", "refs/tasks/").splitlines()
        for ref in refs:
            parts = ref.split("/")
            if len(parts) != 5 or parts[3] not in ("drafts", "pre-rebase") or not _is_workspace_id(parts[4]):
                continue
            with self._ws_lock(parts[4]):
                if parts[4] not in self._stages and not (self._ws_dir / parts[4]).exists():
                    self._delete_ref(ref)  # an adopt that died before its record was written
        if self._workspaces is not None and (self._workspaces / _STAGING).is_dir():
            staging_root = self._workspaces / _STAGING
            try:
                leftovers = sorted(staging_root.iterdir())  # left before stage records existed
            except (FileNotFoundError, NotADirectoryError):  # the last stage out removed it meanwhile
                leftovers = []
            for staging in leftovers:
                if not _is_workspace_id(staging.name):
                    continue
                with self._ws_lock(staging.name):
                    if staging.name in self._stages or (self._ws_dir / staging.name).exists():
                        continue
                    if remove_tree(staging):  # not adopted or discarded since the listing
                        removed += 1
            with contextlib.suppress(OSError):
                staging_root.rmdir()
        if removed:
            log.warning("removed %d workspace stage(s) an interrupted workspace_open left behind", removed)
        return removed

    def _stale_tmp(self, tmp: Path) -> bool:
        """Whether the ``.<ws_id>.tmp`` dir of a claim is older than :data:`STAGE_TMP_GRACE_S` (a
        claim renames it within milliseconds; an older one was left by a process that died)."""
        try:
            age = time.time() - tmp.stat().st_mtime
        except OSError:
            return False
        return age > STAGE_TMP_GRACE_S

    @staticmethod
    def _stage_record(state: Path, ws_id: str) -> _StageRecord | None:
        """Where the stage ``ws_id`` put its files, if its state dir says so and the paths are where
        :meth:`prepare_workspace` puts them."""
        try:
            where = _StageRecord.model_validate_json((state / _STAGE_RECORD).read_bytes())
        except (FileNotFoundError, NotADirectoryError, ValidationError):
            return None
        path, staging = Path(where.path), Path(where.staging)
        if not path.is_absolute() or path.name != ws_id or staging != path.parent / _STAGING / ws_id:
            return None
        return where

    def _check_stage(self, stage: WorkspaceStage) -> tuple[Path, Path]:
        """(staging dir, workspace dir) of a stage, after checking they are where
        :meth:`prepare_workspace` puts them."""
        self._check_ids(stage.id, stage.task)
        path = Path(stage.path)
        staging = Path(stage.staging)
        if not path.is_absolute() or path.name != stage.id or staging != path.parent / _STAGING / stage.id:
            raise InvalidRequest(f"bad workspace stage {stage.id!r}", workspace=stage.id)
        return staging, path

    def _index_workspace(self, ws_id: str, tree: str, path: Path) -> None:
        """Build the workspace's git index for ``tree`` and check that the files at ``path`` are
        exactly that version (this hashes every file once; later snapshots reuse the stats)."""
        index = self._ws_dir / ws_id / "index"
        self._git.run("read-tree", tree, index_file=index)
        refresh = self._git.run(
            "update-index", "--refresh", index_file=index, work_tree=path, cwd=path, ok_codes=(0, 1)
        )
        if refresh.returncode != 0:  # the files on disk are not exactly the base version
            raise NacraError(
                f"workspace {ws_id} does not reproduce version {tree[:12]}: "
                + refresh.stdout.decode("utf-8", "replace").strip()[:500]
                + "; if the blob cache was modified, run prune_blob_cache()"
            )

    def workspace_tree(self, workspace: Workspace) -> str:
        """The tree id the workspace's files would commit as now (a snapshot through its index, which
        caches file stats, so unchanged files are not hashed again). Nothing is committed. Like
        :meth:`snapshot_workspace` it takes only the workspace's own lock (which guards its git
        index), so hashing never holds up the rest of the store."""
        self._ensure()
        with self._ws_lock(workspace.id):
            record, _, _ = self._ws_state(workspace)
            record, _ = self._finish_sync(record)
            return self._snapshot_workspace(record)

    def refresh_workspace(self, workspace: Workspace) -> Workspace:
        """``workspace`` with its current base (it moves on every commit and rebase)."""
        self._ensure()
        _, _, base = self._ws_state(workspace)
        return workspace.model_copy(
            update={"base_commit": base, "base_version": self._require_tree(base, workspace.task)}
        )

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
        """Commit the workspace as the new head, only if ``if_base`` equals the head commit.

        Otherwise raises ``Conflict(current=<head>, expected=<if_base>, preview=MergePreview)``.
        When the workspace's base is older than the head and the caller passes the current head as
        ``if_base`` (it has seen the preview), the workspace is merged 3-way onto the head; the
        merge result is committed and written back into the workspace, or ``Conflict`` is raised
        if the merge conflicts (``rebase_workspace`` then writes the conflict markers to resolve).
        The write-back touches only the paths the merge changed. It is refused (``Conflict`` with
        ``workspace_changed: {paths}``, nothing committed) when one of them changed on disk since
        the snapshot, which the workspace index's stat cache tells without reading unchanged files:
        an edit made while the commit hashed is never overwritten. The store lock covers only that
        check and the ref moves; the files are written after it, under the workspace's own lock
        (:meth:`sync_workspace_files`), where a file edited in the meantime is left as it is and
        named in ``warnings`` (each path is checked again right before the head's version is renamed
        over it, see :meth:`_sync_workspace`). With ``write_back=False`` the write-back is only
        recorded as owed: a caller with a transaction of its own runs :meth:`sync_workspace_files`
        after it (every later read of the workspace runs an owed write-back first).
        A commit with no change writes nothing (``tree_identical``). ``invalidated`` stays empty.
        When the head already is this workspace's commit of exactly these files on ``if_base`` (a
        retry after a crash, or a second request for what an earlier one landed), that commit is
        returned again with ``already_landed`` and nothing is written.
        The snapshot follows the rules of :meth:`import_dir` (``warnings`` names skipped ``.git``
        entries). ``snapshot`` is a :meth:`snapshot_workspace` taken earlier (outside the caller's
        transaction); it is committed instead of snapshotting the files now. When the workspace base
        moved since it was taken (a rebase, or another commit of the same workspace, rewrote the files
        meanwhile), it raises ``Conflict`` (``workspace_moved``, its message naming which) rather than
        commit files that predate the move as if they were the moved ones: that would drop the head's
        changes.
        """
        self._ensure()
        if not is_git_oid(if_base):
            raise InvalidRequest(f"bad if_base {if_base!r}: expected a full commit id", if_base=if_base)
        task = workspace.task
        self._check_workspace(workspace)
        with self._lock, self._ws_lock(workspace.id):
            record, draft, base = self._ws_state(workspace)
            record, kept = self._finish_sync(record)  # a rebase's write-back that has not run yet
            if kept and warnings is not None:  # this commit takes those files as they are
                warnings.append(_kept_warning(kept))
            head = self._require_head(task)
            head_tree = self._require_tree(head, task)
            if if_base != head:
                self._check_if_base_is_a_commit(workspace.id, task, if_base, head, head_tree, base)
            if (
                snapshot is not None
                and snapshot.base_commit != base
                and not (
                    if_base != head and self._landed(workspace.id, if_base, head, head_tree, snapshot.tree)
                )
            ):
                moved_by = self._commit_info(base)
                if moved_by.trailers.get(_TRAILER_WORKSPACE) == workspace.id:  # a commit of this workspace
                    by = f" by {moved_by.principal.label}" if moved_by.principal is not None else ""
                    what = f"a commit of this workspace{by}"
                else:
                    what = "a rebase"
                raise Conflict(
                    f"workspace {workspace.id} moved from {snapshot.base_commit[:12]} to {base[:12]} "
                    f"({what}) while this commit hashed its files, so that snapshot is out of date; check "
                    f"the workspace files, then commit again with if_base={head}",
                    current=head,
                    expected=if_base,
                    workspace=workspace.id,
                    task=task,
                    workspace_moved={"from": snapshot.base_commit, "to": base},
                    fix=f"check the workspace files, then send the commit again with if_base={head} and a "
                    f"new op_id (CLI: nacra ws commit {workspace.id} -m <message> --if-base {head})",
                )
            ws_tree = (
                snapshot.tree
                if snapshot is not None
                else self._snapshot_workspace(record, warnings, settled="commit")
            )
            self._validate_tree(ws_tree)
            if snapshot is None:  # a prepared snapshot warned when it was taken
                base_tree = self._require_tree(base, task)
                self._warn_skipped_labels(ws_tree, base_tree, warnings)
                self._warn_look_alike(ws_tree, base_tree, warnings)
            marked = self._marked(ws_tree, record.conflicted)
            # The default (round 4, C03): an unmerged path still as the rebase left it is committed
            # with a warning, never refused; raising a Conflict here while ``pending`` is not empty
            # would make it a refusal instead.
            pending = self._still_unmerged(ws_tree, record.unmerged)
            now = self._clock.now()
            draft = self._save_draft(task, workspace.id, base, ws_tree, draft, author, now)
            if if_base != head and self._landed(workspace.id, if_base, head, head_tree, ws_tree):
                # This workspace's commit of exactly these files on if_base is already the head: a
                # retry after a crash (the caller never saw the result) or a second request for what
                # an earlier one landed. Report that commit again, flagged; nothing is written.
                self._move_draft(task, workspace.id, draft, head, ws_tree, author, now)
                previous = self._require_tree(if_base, task)
                changed = changed_subtrees_of(self._tree_info(previous), self._tree_info(ws_tree))
                landed = record.landed  # that commit's warning, which its caller may never have had
                if (
                    warnings is not None
                    and landed is not None
                    and (landed.base, landed.tree) == (if_base, ws_tree)
                ):
                    warnings.append(self._unmerged_warning(landed.unmerged))
                return WorkspaceCommit(
                    workspace=workspace.id,
                    task=task,
                    commit=head,
                    version=ws_tree,
                    previous_version=previous,
                    changed=_subtree_list(changed),
                    already_landed=True,
                )
            if if_base != head:
                preview = self._preview(task, workspace.id, base, head, draft)
                raise Conflict(
                    f"task {task!r} moved: head is {head}, not {if_base[:12]}; read the preview, then "
                    "commit again with if_base=<head> to merge, or rebase the workspace "
                    "(workspace_rebase / nacra ws rebase)",
                    current=head,
                    expected=if_base,
                    preview=preview.model_dump(mode="json"),
                    workspace=workspace.id,
                    task=task,
                    fix=f"read the preview; when it merges cleanly commit again with if_base={head} (CLI: "
                    f"nacra ws commit {workspace.id} -m <message> --if-base {head}), else rebase first "
                    f"(workspace_rebase; CLI: nacra ws rebase {workspace.id})",
                )
            if base == head:
                new_tree = ws_tree
            else:
                merge = self._merge(task, base, head, draft)
                if not merge.clean or merge.version is None:
                    preview = self._preview(task, workspace.id, base, head, draft, merge=merge)
                    raise Conflict(
                        f"workspace {workspace.id} conflicts with the head of {task!r} in "
                        f"{len(merge.conflicts) + len(merge.unmerged)} path(s); rebase the workspace "
                        f"(workspace_rebase / nacra ws rebase {workspace.id}), resolve the conflicts it "
                        f"reports, then commit with if_base={head}",
                        current=head,
                        expected=if_base,
                        preview=preview.model_dump(mode="json"),
                        workspace=workspace.id,
                        task=task,
                        fix=f"rebase the workspace (workspace_rebase; CLI: nacra ws rebase "
                        f"{workspace.id}), resolve the conflict markers in the files it lists (and check the "
                        f"unmerged paths, which keep your version), then commit with if_base={head}",
                    )
                new_tree = merge.version
                self._validate_tree(new_tree)
            changes = self._tree_changes(ws_tree, new_tree) if new_tree != ws_tree else []
            # The merge result is written into the workspace after the store lock (and after the
            # caller's transaction): only a cheap check runs here. A file the merge would rewrite that
            # changed on disk since the snapshot (taken before the caller's transaction, and an editor
            # may still be writing) refuses the commit before the head moves.
            self._check_unchanged(record, changes, current=head, expected=if_base)
            owed = {"sync_from": ws_tree, "sync_to": new_tree} if changes else {}
            # unmerged paths are settled once committed: the head then has the workspace's version
            landed = _Landed(base=if_base, tree=new_tree, unmerged=pending) if pending else None
            updated = record.model_copy(
                update={"conflicted": marked, "unmerged": {}, "landed": landed, **owed}
            )
            if updated != record:  # before the head moves: a crash in between leaves the write-back
                self._save_ws_record(updated)  # owed (the next read runs it), never a head the files lack
            commit = head
            try:
                if new_tree != head_tree:
                    commit = self._commit(
                        self._wrap(task, new_tree),
                        [head],
                        author,
                        message,
                        {_TRAILER_TASK: task, _TRAILER_WORKSPACE: workspace.id},
                        now,
                    )
                    self._update_ref(self.head_ref(task), commit, head)
                    self._touch_meta(task, now)
                self._move_draft(task, workspace.id, draft, commit, new_tree, author, now)
            except BaseException:
                if self._head_commit(task) == head:  # the head did not move: nothing is owed
                    self._save_ws_record(record)
                raise
            changed = changed_subtrees_of(self._tree_info(head_tree), self._tree_info(new_tree))
        if changes and write_back:
            kept = self.sync_workspace_files(workspace)
            if kept and warnings is not None:  # edited since the check: kept as is
                warnings.append(_kept_warning(kept))
        if pending and warnings is not None:
            warnings.append(self._unmerged_warning(pending))
        if marked and warnings is not None:
            more = len(marked) - REFUSED_LIST_LIMIT
            warnings.append(
                f"{len(marked)} file(s) the rebase left with conflict markers still hold a '<<<<<<< ' "
                "line and were committed as they are: "
                + ", ".join(marked[:REFUSED_LIST_LIMIT])
                + (f" and {more} more" if more > 0 else "")
                + "; resolve them and commit again (if the markers are content, ignore this)"
            )
        return WorkspaceCommit(
            workspace=workspace.id,
            task=task,
            commit=commit,
            version=new_tree,
            previous_version=head_tree,
            changed=_subtree_list(changed),
        )

    def _check_if_base_is_a_commit(
        self, ws_id: str, task: str, if_base: str, head: str, head_tree: str, base: str
    ) -> None:
        """Refuse an ``if_base`` that is a version id (a tree id: the head's, the workspace base's or
        an older one) instead of a commit id, saying so, rather than answering "task moved" with a
        preview of a head that did not move (the same mistake ``task import --if-base`` names)."""
        if if_base == head_tree:
            whose = "the head's version id"
        elif if_base == self._task_tree(base, task):
            whose = "the version id the workspace is on"
        elif self._git.run("cat-file", "-t", if_base, ok_codes=(0, 128)).stdout.strip() == b"tree":
            whose = "a version id"
        else:
            return
        cli = f"nacra ws commit {ws_id} -m <message> --if-base"
        if base == head:
            fix = f"commit again with if_base={head} (CLI: {cli} {head})"
        else:  # the head moved since the workspace's base: either commit id is a deliberate choice
            fix = (
                f"pass a commit id: if_base={head} (the head) merges the workspace onto it, if_base={base} "
                f"(the commit the workspace is on) shows the merge preview first (CLI: {cli} <commit>)"
            )
        raise Conflict(
            f"if_base takes the head commit {head}, not the version id {if_base[:12]} ({whose}); "
            f"`nacra task get {task}` (task_get) shows both",
            current=head,
            expected=if_base,
            workspace=ws_id,
            task=task,
            fix=fix,
        )

    def snapshot_workspace(
        self, workspace: Workspace, *, warnings: list[str] | None = None
    ) -> WorkspaceSnapshot:
        """The validated task tree of the workspace files (the rules of :meth:`import_dir`) and the
        base they were taken on, without moving any ref or taking the store lock (only the
        workspace's own lock, for its git index): the slow part of a workspace commit, done before
        the control plane's write transaction; ``commit_workspace(snapshot=...)`` then commits it."""
        self._ensure()
        self._check_workspace(workspace)
        with self._ws_lock(workspace.id):
            record, _, base = self._ws_state(workspace)
            record, kept = self._finish_sync(record)  # the files first catch up with a rebase
            if kept and warnings is not None:  # this snapshot takes those files as they are
                warnings.append(_kept_warning(kept))
            tree = self._snapshot_workspace(record, warnings, settled="commit")
        self._validate_tree(tree)
        base_tree = self._require_tree(base, workspace.task)
        self._warn_skipped_labels(tree, base_tree, warnings)
        self._warn_look_alike(tree, base_tree, warnings)
        return WorkspaceSnapshot(tree=tree, base_commit=base)

    def _ws_lock(self, ws_id: str) -> threading.Lock:
        with self._ws_locks_guard:
            return self._ws_locks.setdefault(ws_id, threading.Lock())

    def _landed(self, ws_id: str, if_base: str, head: str, head_tree: str, ws_tree: str) -> bool:
        """``head`` is this workspace's commit of ``ws_tree`` on ``if_base`` (a workspace commit
        always has the head it checked as its only parent, so there is at most one such commit)."""
        info = self._commit_info(head)
        return (
            head_tree == ws_tree
            and info.parents[:1] == (if_base,)
            and info.trailers.get(_TRAILER_WORKSPACE) == ws_id
        )

    def rebase_workspace(self, workspace: Workspace, *, author: Principal) -> WorkspaceRebase:
        """Move the workspace onto the current head: its files become the 3-way merge of its changes
        onto the head (conflicting text files get conflict markers to resolve; a conflicting path git
        cannot mark keeps exactly the workspace's entry and is listed in ``unmerged``) and its base
        becomes the head, so the next commit passes ``if_base=<head>``. The files from before the
        rebase stay at :meth:`pre_rebase_ref` until the workspace closes. A commit warns about every
        unmerged path it lands unchanged (it replaces the head's version). This is :meth:`prepare_rebase`,
        :meth:`apply_rebase` and :meth:`sync_workspace_files` in a row; a caller with a transaction
        of its own runs only the middle one inside it."""
        plan = self.prepare_rebase(workspace, author=author)
        result = self.apply_rebase(workspace, plan, author=author)
        self.sync_workspace_files(workspace)
        return result

    def prepare_rebase(self, workspace: Workspace, *, author: Principal) -> WorkspaceRebasePlan:
        """Hash the workspace files and merge them onto the current head, without moving any ref or
        taking the store lock (only the workspace's own): the slow part of a rebase, which
        :meth:`apply_rebase` then records. ``Conflict`` when the merge would remove the task
        directory."""
        self._ensure()
        self._check_workspace(workspace)
        task = workspace.task
        with self._ws_lock(workspace.id):
            record, draft, base = self._ws_state(workspace)
            record, _ = self._finish_sync(record)
            head = self._require_head(task)
            ws_tree = self._snapshot_workspace(record, settled="rebase")
        snapshot = draft
        if self._task_tree(draft, task) != ws_tree:  # objects only: the draft ref moves in apply
            snapshot = self._commit(
                self._wrap(task, ws_tree),
                [base],
                author,
                f"workspace {workspace.id} snapshot",
                {_TRAILER_TASK: task, _TRAILER_WORKSPACE: workspace.id},
                self._clock.now(),
            )
        plan = WorkspaceRebasePlan(
            workspace=workspace.id,
            task=task,
            base_commit=base,
            head_commit=head,
            snapshot=ws_tree,
            snapshot_commit=snapshot,
        )
        if base == head:
            return plan
        merge = self._rebase_merge(workspace.id, task, base, head, snapshot)
        return plan.model_copy(
            update={
                "merged": merge.version,
                "clean": merge.clean,
                "conflicts": merge.conflicts,
                "unmerged": merge.unmerged,
                "messages": merge.messages,
            }
        )

    def apply_rebase(
        self, workspace: Workspace, plan: WorkspaceRebasePlan, *, author: Principal
    ) -> WorkspaceRebase:
        """Record a :meth:`prepare_rebase`: the draft ref moves onto the head with the merge result
        and the workspace record notes the write-back it owes; no workspace file is read or written
        (:meth:`sync_workspace_files` writes them, and every later read of the workspace finishes
        that first). ``Conflict`` (``workspace_moved``) when the workspace base moved since the plan
        was made (a commit or another rebase). A head that moved since is merged again (the
        snapshot is a commit already, so that needs no file)."""
        self._ensure()
        self._check_workspace(workspace)
        if plan.workspace != workspace.id or plan.task != workspace.task:
            raise InvalidRequest(
                f"that rebase plan is not for workspace {workspace.id}", workspace=workspace.id
            )
        task = workspace.task
        with self._lock, self._ws_lock(workspace.id):
            record, draft, base = self._ws_state(workspace)
            head = self._require_head(task)
            head_tree = self._require_tree(head, task)
            if base != plan.base_commit or record.sync_to is not None:
                raise Conflict(
                    f"workspace {workspace.id} moved from {plan.base_commit[:12]} to {base[:12]} while "
                    "this rebase hashed its files, so its merge is out of date; nothing changed: check "
                    "the files, then rebase again",
                    current=base,
                    expected=plan.base_commit,
                    workspace=workspace.id,
                    task=task,
                    workspace_moved={"from": plan.base_commit, "to": base},
                    fix="read the workspace files (another commit or rebase of this workspace landed "
                    "first), then send workspace_rebase again with a new op_id",
                )
            moved = workspace.model_copy(update={"base_commit": head, "base_version": head_tree})
            if base == head:
                return WorkspaceRebase(workspace=moved, clean=True)
            if head == plan.head_commit and plan.merged is not None:
                merge = _Merge(
                    clean=plan.clean,
                    version=plan.merged,
                    conflicts=plan.conflicts,
                    messages=plan.messages,
                    unmerged=plan.unmerged,
                )
            else:  # the head moved since the plan: merging commits reads no workspace file
                merge = self._rebase_merge(workspace.id, task, base, head, plan.snapshot_commit)
            assert merge.version is not None
            now = self._clock.now()
            # remembered so that a commit with unresolved markers or unmerged paths warns (a rebase
            # never refuses); an earlier rebase's unmerged path counts while it is still as it left it
            marked = self._marked(merge.version, [*record.conflicted, *merge.conflicts])
            unmerged = self._still_unmerged(merge.version, record.unmerged)
            kept = self._oids(merge.version, [u.path for u in merge.unmerged])
            unmerged.update(
                {u.path: _Unmerged(kind=u.kind, kept=kept[u.path], head=head) for u in merge.unmerged}
            )
            # The write-back is recorded before the draft moves: a crash in between leaves files to
            # write, never a draft on the head whose files predate it (a commit would revert the head).
            self._save_ws_record(
                record.model_copy(
                    update={
                        "conflicted": marked,
                        "unmerged": unmerged,
                        "sync_from": plan.snapshot,
                        "sync_to": merge.version,
                    }
                )
            )
            try:
                if draft != plan.snapshot_commit:  # the snapshot that was merged, as the draft's history
                    self._update_ref(self.draft_ref(task, workspace.id), plan.snapshot_commit, draft)
                # the files as they were before the rebase stay reachable until the workspace closes
                self._git.run(
                    "update-ref",
                    "-m",
                    "nacra",
                    self.pre_rebase_ref(task, workspace.id),
                    plan.snapshot_commit,
                )
                self._move_draft(task, workspace.id, plan.snapshot_commit, head, merge.version, author, now)
            except BaseException:
                if self._git.rev_parse(self.draft_ref(task, workspace.id)) in (draft, plan.snapshot_commit):
                    self._save_ws_record(record)  # the draft did not move: nothing is owed
                raise
        return WorkspaceRebase(
            workspace=moved,
            clean=merge.clean,
            conflicts=merge.conflicts,
            unmerged=merge.unmerged,
            messages=merge.messages,
        )

    def sync_workspace_files(self, workspace: Workspace) -> list[str]:
        """Write the workspace files a recorded :meth:`apply_rebase` owes (only the paths the merge
        changed), under the workspace's own lock; a no-op when nothing is owed or the workspace is
        closed. Returns the paths left as they are because they changed on disk after the rebase
        hashed them, or while the write-back ran (each path is checked right before its rename),
        including those of a write-back another read of the workspace ran first (which reports them
        too, when it has warnings); each is returned once. A write-back that fails stays owed: the
        next read of the workspace (a snapshot, a commit, a rebase) runs it again."""
        self._ensure()
        self._check_workspace(workspace)
        with self._ws_lock(workspace.id):
            record = self._ws_record(workspace.id)
            if record is None or record.task != workspace.task or record.path != workspace.path:
                return []
            record, _ = self._finish_sync(record)
            kept = record.kept  # also those another request's read left (it ran the write-back first)
            if kept:
                self._save_ws_record(record.model_copy(update={"kept": []}))
            return kept

    def _finish_sync(self, record: _WorkspaceRecord) -> tuple[_WorkspaceRecord, list[str]]:
        """Run the write-back ``record`` owes, if any (the caller holds the workspace lock). Returns
        the record and the files this run left as edited, which the record also keeps (``kept``)
        until :meth:`sync_workspace_files` returns them: a read that runs another request's
        write-back reports them in its own warnings, and the request that owed it still gets them."""
        if record.sync_to is None or record.sync_from is None:
            return record, []
        try:
            kept = self._sync_workspace(record, record.sync_from, record.sync_to)
        except OSError as exc:  # not an editor's change (those are kept and named): the workspace
            raise _write_back_failed(record, exc) from exc  # refuses writes (permissions, room)
        if kept:
            log.warning(
                "workspace %s: %d file(s) changed on disk before or while the head's changes were "
                "written were left as edited: %s",
                record.id,
                len(kept),
                ", ".join(kept[:REFUSED_LIST_LIMIT]),
            )
        unreported = list(dict.fromkeys([*record.kept, *kept]))
        record = record.model_copy(update={"sync_from": None, "sync_to": None, "kept": unreported})
        self._save_ws_record(record)
        return record, kept

    def _rebase_merge(self, ws_id: str, task: str, base: str, head: str, snapshot: str) -> _Merge:
        merge = self._merge(task, base, head, snapshot, rebase=True)
        if merge.version is None:
            raise Conflict(
                f"cannot rebase workspace {ws_id}: the merge removes the task directory",
                current=head,
                workspace=ws_id,
                task=task,
            )
        return merge

    def close_workspace(self, workspace: Workspace) -> None:
        """Delete the workspace directory, its index and its draft ref. Idempotent."""
        self._ensure()
        self._check_workspace(workspace)
        with self._lock, self._ws_lock(workspace.id):
            state = self._ws_dir / workspace.id
            record = self._ws_record(workspace.id)
            if record is not None:
                if record.task != workspace.task:
                    raise InvalidRequest(f"workspace {workspace.id} belongs to task {record.task!r}")
                remove_tree(Path(record.path))
            self._delete_ref(self.draft_ref(workspace.task, workspace.id))
            self._delete_ref(self.pre_rebase_ref(workspace.task, workspace.id))
            remove_tree(state)

    def object_counts(self) -> dict[str, int]:
        """``git count-objects -v`` as numbers (``count`` loose objects, ``packs``, sizes in KiB)."""
        self._ensure()
        out: dict[str, int] = {}
        for line in self._git.out("count-objects", "-v").splitlines():
            key, _, value = line.partition(":")
            if value.strip().isdigit():
                out[key.strip().replace("-", "_")] = int(value.strip())
        return out

    def maintain(self, timeout_s: float = GC_TIMEOUT_S) -> bool:
        """:meth:`sweep_stages`, then ``git gc --no-prune`` when git's own thresholds say so: more
        than ``gc.auto`` loose objects (default 6700; 0 disables) or more than ``gc.autoPackLimit``
        packs (default 50), counted
        exactly rather than sampled as ``gc --auto`` does. Set them with ``git config`` on
        ``tasks.git``. Every import and commit writes loose objects and nothing else packs them.
        Nothing is deleted: workspace indexes (stat caches) may name objects of snapshots that were
        never committed, and git does not see those indexes.

        It runs *without* the store lock, next to imports and commits, relying on git's own locking
        (``gc.pid`` keeps one gc at a time; repacking without pruning is safe next to writers). The
        steps that would lock refs writers update (packing refs, expiring reflogs) are left out, so
        a gc never makes an import or a commit wait. ``timeout_s`` bounds it: past it git is stopped
        (``GitCommandError`` with ``timed_out``) and leaves the repository as it was; the gc lock
        files a gc stopped too early to clean up after itself leaves are removed
        (:func:`clear_stopped_gc`). One maintenance at a time runs a gc: the store's gc lock
        (threads, and an ``flock`` on the repository directory for other processes) is held across
        the gc and that cleanup, and a maintenance that finds it held skips its gc. Returns whether
        it ran."""
        self._ensure()
        try:
            self.sweep_stages()  # stages a crash left (also at start)
        except Exception:
            log.exception("sweeping workspace stages failed; the next maintenance tries again")
        loose_limit = self._config_int("gc.auto", 6700)
        pack_limit = self._config_int("gc.autoPackLimit", 50)
        if loose_limit <= 0:
            return False
        counts = self.object_counts()
        too_many_packs = pack_limit > 0 and counts.get("packs", 0) > pack_limit
        if counts.get("count", 0) <= loose_limit and not too_many_packs:
            return False
        with self._gc_held() as held:
            if not held:
                log.info("another maintenance of %s runs its git gc; this one skips it", self.repo)
                return False
            self._gc(timeout_s)
        return True

    @contextlib.contextmanager
    def _gc_held(self) -> Iterator[bool]:
        """Hold the store's gc lock (this process's threads, and an ``flock`` on the repository
        directory for other processes) across a gc and the cleanup after it, so no other
        maintenance starts a gc whose fresh ``gc.pid.lock`` :func:`clear_stopped_gc` could take
        for the stopped one's (round 11 review). Yields whether it got it; never waits."""
        if not self._gc_lock.acquire(blocking=False):
            yield False
            return
        fd: int | None = None
        try:
            try:
                import fcntl
            except ImportError:  # pragma: no cover - no flock: this process's threads only
                fcntl = None  # type: ignore[assignment]
            if fcntl is not None:
                fd = os.open(self.repo, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    yield False
                    return
            yield True
        finally:
            if fd is not None:
                os.close(fd)
            self._gc_lock.release()

    def _gc(self, timeout_s: float) -> None:
        started = time.time()
        try:
            self._git.run(
                "-c",
                "gc.packRefs=false",
                "-c",
                "gc.reflogExpire=never",
                "-c",
                "gc.reflogExpireUnreachable=never",
                "gc",
                "--quiet",
                "--no-prune",
                timeout=timeout_s,
            )
        except GitCommandError as exc:
            if exc.details.get("timed_out") and exc.details.get("group_gone"):
                clear_stopped_gc(self.repo, int(exc.details["pid"]), started)
            raise

    def _config_int(self, key: str, default: int) -> int:
        proc = self._git.run("config", "--type=int", "--get", key, ok_codes=(0, 1))
        text = proc.stdout.decode().strip()
        return int(text) if text.lstrip("-").isdigit() else default

    def prune_blob_cache(self) -> int:
        """Remove the reflink source cache (clones stay valid). Returns the number of files removed."""
        self._ensure()
        with self._lock:
            count = sum(1 for p in self.blob_cache_dir.rglob("*") if p.is_file())
            remove_tree(self.blob_cache_dir)
            self.blob_cache_dir.mkdir(parents=True, exist_ok=True)
        return count

    # ======================================================================= internals: tasks
    def _heads(self) -> dict[str, str]:
        raw = self._git.run("for-each-ref", "--format=%(refname)%00%(objectname)", "refs/tasks/").stdout
        heads = {}
        for line in raw.decode("utf-8", "surrogateescape").splitlines():
            ref, _, oid = line.partition("\0")
            parts = ref.split("/")
            if len(parts) == 4 and parts[3] == "head":
                heads[parts[2]] = oid
        return heads

    def _head_commit(self, task: str) -> str | None:
        return self._git.rev_parse(f"{self.head_ref(task)}^{{commit}}")

    def _require_head(self, task: str) -> str:
        head = self._head_commit(task)
        if head is None:
            raise NotFound("task", task)
        return head

    def _task_tree(self, commit: str, task: str) -> str | None:
        return self._git.rev_parse(f"{commit}:tasks/{task}")

    def _require_tree(self, commit: str, task: str) -> str:
        tree = self._task_tree(commit, task)
        if tree is None:
            raise NotFound("task", task, f"commit {commit[:12]} has no tasks/{task}/")
        return tree

    def _resolve_tree(self, task: str, version: str) -> str:
        return self.version(task, version).id

    def _task(self, task: str, commit: str, tree: str, info: _TreeInfo) -> Task:
        meta = self._meta(task)
        head_info = self._commit_info(commit)
        return Task(
            name=task,
            head=tree,
            head_commit=commit,
            labels={**info.toml_labels, **meta.labels},
            created_at=meta.created_at,
            updated_at=max(meta.updated_at, head_info.committed_at),
        )

    def _make_version(self, task: str, tree: str, hist: _History) -> TaskVersion:
        first = hist.first[tree]
        info = self._commit_info(first)
        tinfo = self._tree_info(tree)
        meta = self._meta_or_none(task)
        registry = meta.labels if meta else {}
        return TaskVersion(
            id=tree,
            task=task,
            commit=hist.last[tree],  # the head commit for the head version, also after a revert
            first_commit=first,
            subtrees=dict(tinfo.subtrees),
            labels={**tinfo.toml_labels, **registry},
            author=info.principal,
            created_at=info.committed_at,
            resources=tinfo.toml_resources,
        )

    def _history(self, task: str) -> _History:
        head = self._require_head(task)
        cached = self._histories.get(task)
        if cached is not None and cached.head == head:
            return cached
        commits = self._git.out("rev-list", "--first-parent", "--reverse", head).split()
        trees: list[str | None] = []
        with self._git.cat_file("--batch-check") as batch:
            for c in commits:
                obj = batch.header(f"{c}:tasks/{task}")
                trees.append(obj.oid if obj is not None and obj.type == "tree" else None)
        first: dict[str, str] = {}
        last: dict[str, str] = {}
        for c, t in zip(commits, trees, strict=True):
            if t is not None:
                first.setdefault(t, c)
                last[t] = c
        hist = _History(
            head=head,
            commits=tuple(commits),
            trees=tuple(trees),
            first=first,
            last=last,
            index={c: i for i, c in enumerate(commits)},
        )
        self._histories[task] = hist
        return hist

    def _commit_info(self, oid: str) -> _CommitInfo:
        cached = self._commits.get(oid)
        if cached is not None:
            return cached
        raw = self._git.run("cat-file", "commit", oid).stdout.decode("utf-8", "surrogateescape")
        header, _, body = raw.partition("\n\n")
        parents: list[str] = []
        committed = datetime.fromtimestamp(0, UTC)
        for line in header.splitlines():
            if line.startswith("parent "):
                parents.append(line.split(" ", 1)[1].strip())
            elif line.startswith("committer "):
                committed = datetime.fromtimestamp(int(line.rsplit(" ", 2)[-2]), UTC)
        trailers: dict[str, str] = {}
        for line in body.rstrip("\n").rsplit("\n\n", 1)[-1].splitlines():
            key, sep, value = line.partition(": ")
            if sep and key.startswith("Nacra-"):
                trailers[key] = value.strip()
        principal = None
        if _TRAILER_PRINCIPAL in trailers:
            try:
                principal = Principal.model_validate_json(trailers[_TRAILER_PRINCIPAL])
            except ValidationError:
                principal = None
        info = _CommitInfo(tuple(parents), committed, principal, trailers)
        self._commits[oid] = info
        return info

    def _tree_info(self, tree: str) -> _TreeInfo:
        return self._tree_infos([tree])[tree]

    def _tree_infos(self, trees: Iterable[str]) -> dict[str, _TreeInfo]:
        trees = list(trees)
        missing = sorted({t for t in trees if t not in self._trees})
        if missing:
            with self._git.cat_file() as batch:
                for tree in missing:
                    found = batch.read(tree)
                    if found is None or found[0].type != "tree":
                        raise NotFound("tree", tree)
                    entries = self._parse_tree_object(found[1])
                    subtrees: dict[TaskSubtree, str | None] = {
                        s: entries.get(path, (None, None))[1] for s, path in SUBTREE_PATHS.items()
                    }
                    subtrees[TaskSubtree.OTHER] = self._other_tree_id(found[1])
                    toml = None
                    mode, cfg = entries.get(SUBTREE_PATHS[TaskSubtree.CONFIG], (None, None))
                    if cfg is not None and mode in (MODE_FILE, MODE_EXEC):
                        blob = batch.read(cfg)
                        toml = blob[1] if blob else None
                    labels, skipped = metadata_label_report(toml)
                    self._trees[tree] = _TreeInfo(
                        subtrees=subtrees,
                        toml_labels=labels,
                        toml_skipped=tuple(skipped),
                        toml_resources=environment_resources(toml),
                    )
        return {t: self._trees[t] for t in trees}

    def _parse_tree_object(self, data: bytes) -> dict[str, tuple[str, str]]:
        """Top-level entries of a raw tree object: name -> (mode as in ls-tree, oid)."""
        out: dict[str, tuple[str, str]] = {}
        i, n = 0, len(data)
        while i < n:
            sp = data.index(b" ", i)
            nul = data.index(b"\0", sp)
            mode = data[i:sp].decode().rjust(6, "0")
            name = data[sp + 1 : nul].decode("utf-8", "surrogateescape")
            oid = data[nul + 1 : nul + 1 + self._oid_len].hex()
            out[name] = (mode, oid)
            i = nul + 1 + self._oid_len
        return out

    def _other_tree_id(self, data: bytes) -> str | None:
        """Id of the ``other`` subtree: the git tree id of a tree holding only the top-level entries
        of the raw tree object ``data`` that are not named subtrees (``None`` when there are none).
        Git tree order is kept, so this is exactly what ``git mktree`` of those entries returns."""
        kept: list[bytes] = []
        i, n = 0, len(data)
        while i < n:
            sp = data.index(b" ", i)
            nul = data.index(b"\0", sp)
            end = nul + 1 + self._oid_len
            if data[sp + 1 : nul] not in _NAMED_ENTRIES:
                kept.append(data[i:end])
            i = end
        if not kept:
            return None
        body = b"".join(kept)
        algo = hashlib.sha256 if self._oid_len == 32 else hashlib.sha1
        return algo(b"tree %d\0" % len(body) + body).hexdigest()

    def _ls_tree(self, tree: str) -> list[TreeEntry]:
        return parse_ls_tree(self._git.run("ls-tree", "-r", "-t", "-z", "-l", tree).stdout)

    def _validate_tree(self, tree: str) -> None:
        if tree in self._validated:
            return
        entries = self._ls_tree(tree)
        targets: dict[str, str] = {}
        toml: bytes | None = None
        with self._git.cat_file() as batch:
            for e in entries:
                if e.mode == MODE_SYMLINK:
                    found = batch.read(e.oid)
                    targets[e.path] = os.fsdecode(found[1]) if found else ""
                elif e.path == SUBTREE_PATHS[TaskSubtree.CONFIG] and e.is_file:
                    found = batch.read(e.oid)
                    toml = found[1] if found else None
        check_entries(entries, targets)
        if toml is not None:
            parse_task_toml(toml)
            check_label_values(metadata_labels(toml), "task.toml [metadata]")
        self._validated.add(tree)

    def _warn_skipped_labels(self, tree: str, base: str | None, warnings: list[str] | None) -> None:
        """Add the warning naming the ``task.toml`` ``[metadata]`` keys of ``tree`` that are not
        labels (they are stored, but no label selector sees them): for an import always, for a
        workspace snapshot only when its ``task.toml`` differs from the one of ``base`` (the
        workspace's base tree), so an agent's commits that leave it alone do not repeat it."""
        if warnings is None:
            return
        info = self._tree_info(tree)
        if base is not None:
            config = TaskSubtree.CONFIG
            if info.subtrees.get(config) == self._tree_info(base).subtrees.get(config):
                return
        if (text := skipped_labels_warning(info.toml_skipped)) is not None:
            warnings.append(text)

    def _warn_look_alike(self, tree: str, base: str | None, warnings: list[str] | None) -> None:
        """Add the warning naming the files of ``tree`` named like a workspace write-back's
        temporary file that ``tree`` adds or changes against ``base`` (the workspace's base tree, or
        the head's tree for an import; every such file when there is none). They are stored, never
        refused, so older tasks keep importing; a file the task already held as it is does not
        repeat the warning on every commit (round 7, C39)."""
        if warnings is None or tree == base:
            return
        if base is None:
            paths = [e.path for e in self._ls_tree(tree) if e.mode != MODE_TREE]
        else:
            paths = [c.path for c in self._tree_changes(base, tree) if c.now is not None]
        look_alike = sorted(p for p in paths if _WB_TMP.fullmatch(posixpath.basename(p)))
        if not look_alike:
            return
        extra = len(look_alike) - REFUSED_LIST_LIMIT
        warnings.append(
            f"{len(look_alike)} file(s) are named like a workspace write-back's temporary file "
            "(.nacra-wb-<16 hex digits>) and are stored as task content: "
            + ", ".join(look_alike[:REFUSED_LIST_LIMIT])
            + (f" and {extra} more" if extra > 0 else "")
            + "; a write-back removes only the temporary files it journaled, never these. If one "
            "is left over from an interrupted write-back, remove it and commit (or import) again"
        )

    def _head_tree(self, task: str | None) -> str | None:
        """The tree of the head of ``task``; ``None`` for no task, or a task with no head yet."""
        head = self._head_commit(task) if task is not None else None
        return self._task_tree(head, task) if head is not None and task is not None else None

    def _write_tree(self, tree: str, dest: Path) -> None:
        entries = self._ls_tree(tree)
        with self._git.cat_file() as batch:
            writer = TreeWriter(
                batch, cache_dir=self.blob_cache_dir, reflinker=self._reflinker, threshold=self._threshold
            )
            writer.write_all(dest, entries)

    # ===================================================================== internals: writes
    def _import_dir(
        self,
        task: str,
        src: Path,
        *,
        message: str,
        author: Principal,
        labels: Mapping[str, str] | None,
        warnings: list[str] | None = None,
        if_base: str | None = None,
    ) -> tuple[TaskVersion, bool]:
        if not src.is_dir():
            raise InvalidRequest(f"{src} is not a directory", path=str(src))
        if labels:
            self._check_labels(labels)
        tree = self._snapshot_dir(src.resolve(), warnings)  # outside the store lock: the slow part
        self._validate_tree(tree)
        self._warn_skipped_labels(tree, None, warnings)
        if warnings is not None:
            self._warn_look_alike(tree, self._head_tree(task), warnings)
        with self._lock:
            return self._advance_checked(
                task, tree, message=message, author=author, labels=labels, if_base=if_base
            )

    def _advance_checked(
        self,
        task: str,
        tree: str,
        *,
        message: str,
        author: Principal,
        labels: Mapping[str, str] | None,
        if_base: str | None,
    ) -> tuple[TaskVersion, bool]:
        """:meth:`_advance` after the ``if_base`` check (the caller holds the store lock)."""
        if if_base is not None:
            head = self._head_commit(task)
            if head != if_base:
                raise Conflict(
                    f"task {task!r} head is {head[:12] if head else 'missing'}, not {if_base[:12]}",
                    current=head,
                    expected=if_base,
                    task=task,
                    fix=(
                        f"pass the current head commit: --if-base {head} (API if_base={head}); `nacra "
                        f"task get {task}` shows it, and --if-base takes the head commit, not the version id"
                        if head
                        else f"task {task!r} has no head yet: import it without --if-base"
                    ),
                )
        return self._advance(task, tree, author=author, message=message, trailers={}, labels=labels)

    def _snapshot_dir(self, src: Path, warnings: list[str] | None = None) -> str:
        """Tree id of a directory (a byte-exact snapshot into a scratch index)."""
        fd, name = tempfile.mkstemp(prefix="index-", dir=self._tmp_dir)
        os.close(fd)
        index = Path(name)
        index.unlink()  # git wants to create the index itself
        try:
            return self._snapshot(src, index, warnings)
        finally:
            index.unlink(missing_ok=True)

    def _snapshot(
        self,
        root: Path,
        index: Path,
        warnings: list[str] | None,
        *,
        raced: Callable[[list[str]], Exception] | None = None,
        stats: dict[str, _Sig | None] | None = None,
    ) -> str:
        """Tree id of the directory ``root``, staged byte-exact through ``index``.

        Every regular file and symlink is stored as it is on disk (``.gitignore`` files are content,
        not rules). ``.git`` entries are skipped with a warning; empty directories, FIFOs, sockets,
        devices and names a worker could not stage are refused with one error listing them. An
        existing ``index`` (a workspace's) is updated in place, so unchanged files are not re-read.
        When git cannot read a file whole because it changed while being read (a short read, the
        file is gone or a directory now, or git found its content changed between two reads:
        "confused by unstable object source data", which names no file, so the files whose
        ``lstat`` changed since the scan are named), ``raced(paths)`` is raised if given, else
        ``InvalidRequest`` with a fix to try again once the writes are done. ``stats`` (when given)
        is filled with the ``lstat`` of every scanned path, taken before git reads any of them."""
        scan = scan_dir(root, raced=raced)
        if scan.refused:
            raise refused_paths(
                scan.refused,
                "remove them (add a file such as .gitkeep to keep an empty directory) and try again",
            )
        if scan.skipped and warnings is not None:
            extra = len(scan.skipped) - REFUSED_LIST_LIMIT
            warnings.append(
                "skipped git metadata (.git entries are not task content): "
                + ", ".join(scan.skipped[:REFUSED_LIST_LIMIT])
                + (f" and {extra} more" if extra > 0 else "")
            )
        before = {} if stats is None else stats
        before.update(_lstat_sigs(root, scan.paths))
        try:
            if index.exists():
                listed = self._git.run("ls-files", "-z", index_file=index).stdout
                present = set(scan.paths)
                gone = [p for p in (os.fsdecode(x) for x in listed.split(b"\0") if x) if p not in present]
                if gone:
                    self._update_index(root, index, "--force-remove", gone)
            if scan.paths:
                self._update_index(root, index, "--add", scan.paths, "--replace")
            listed = self._git.run("ls-files", "-z", index_file=index).stdout
        except GitCommandError as exc:
            stderr = exc.details.get("stderr", "")
            paths = _raced_paths(stderr)
            unstable = _UNSTABLE.search(stderr) is not None
            if unstable and not paths:  # git names the object, not the file
                paths = _changed_since(root, before)
            if (paths or unstable) and raced is not None:
                raise raced(paths) from exc
            which = ", ".join(paths[:REFUSED_LIST_LIMIT]) if paths else "a file (git did not say which)"
            fix = f"{which} changed while it was read; try again when the writes to it are done"
            extra = {"fix": fix} if paths or unstable else {}
            raise InvalidRequest(f"cannot read {root}: {stderr.strip()}", path=str(root), **extra) from exc
        # `git update-index` skips the names git refuses ("Ignoring path ...") and still exits 0:
        # refuse every scanned path the index does not hold instead of dropping it silently.
        stored = {os.fsdecode(x) for x in listed.split(b"\0") if x}
        dropped = [p for p in scan.paths if p not in stored]
        if dropped:
            raise refused_paths([(p, "git will not store this name") for p in dropped], "rename them")
        return self._git.out("write-tree", index_file=index)

    def _update_index(self, root: Path, index: Path, flag: str, paths: Sequence[str], *more: str) -> None:
        self._git.run(
            "update-index",
            flag,
            *more,
            "-z",
            "--stdin",
            input=b"".join(os.fsencode(p) + b"\0" for p in paths),
            work_tree=root,
            index_file=index,
            cwd=root,
        )

    def _advance(
        self,
        task: str,
        tree: str,
        *,
        author: Principal,
        message: str,
        trailers: Mapping[str, str],
        labels: Mapping[str, str] | None,
        when: datetime | None = None,
    ) -> tuple[TaskVersion, bool]:
        """Move the head of ``task`` to ``tree`` (no commit when it already is that tree)."""
        head = self._head_commit(task)
        now = self._clock.now()
        created = False
        if head is None or self._task_tree(head, task) != tree:
            commit = self._commit(
                self._wrap(task, tree),
                [head] if head else [],
                author,
                message,
                {_TRAILER_TASK: task, **trailers},
                when or now,
            )
            self._update_ref(self.head_ref(task), commit, head)
            created = True
        self._touch_meta(task, now, labels=labels, changed=created)
        return self.version(task), created

    def _wrap(self, task: str, tree: str) -> str:
        """Root tree holding only ``tasks/<task>/`` = ``tree``."""
        inner = self._git.out("mktree", input=f"040000 tree {tree}\t{task}\n".encode())
        return self._git.out("mktree", input=f"040000 tree {inner}\ttasks\n".encode())

    def _commit(
        self,
        root_tree: str,
        parents: Sequence[str],
        principal: Principal,
        message: str,
        trailers: Mapping[str, str],
        when: datetime,
    ) -> str:
        lines = [f"{k}: {v}" for k, v in trailers.items()]
        lines.append(
            f"{_TRAILER_PRINCIPAL}: "
            + canonical_json(principal.model_dump(mode="json", exclude_none=True)).decode()
        )
        text = _clean_message(message) + "\n\n" + "\n".join(lines) + "\n"
        ident = principal.label.replace("<", "").replace(">", "").replace("\n", " ")
        env = {
            "GIT_AUTHOR_NAME": ident,
            "GIT_AUTHOR_EMAIL": "",
            "GIT_AUTHOR_DATE": _git_date(when),
            "GIT_COMMITTER_NAME": ident,
            "GIT_COMMITTER_EMAIL": "",
            "GIT_COMMITTER_DATE": _git_date(when),
        }
        args = ["commit-tree", root_tree]
        for p in parents:
            args += ["-p", p]
        return self._git.out(*args, "-F", "-", input=text.encode(), env=env)

    def _update_ref(self, ref: str, new: str, old: str | None) -> None:
        """Compare-and-swap ``ref`` from ``old`` (``None``: must not exist) to ``new``."""
        try:
            self._git.run("update-ref", "-m", "nacra", ref, new, old or "")
        except GitCommandError as exc:
            current = self._git.rev_parse(ref)
            if current == old:
                raise
            raise Conflict(f"{ref} moved concurrently", current=current, expected=old, ref=ref) from exc

    def _delete_ref(self, ref: str) -> None:
        if self._git.rev_parse(ref) is not None:
            self._git.run("update-ref", "-d", ref)

    # ------------------------------------------------------------------------------ meta
    def _meta_path(self, task: str) -> Path:
        return self._meta_dir / f"{task}.json"

    def _meta_or_none(self, task: str) -> _TaskMeta | None:
        try:
            return _TaskMeta.model_validate_json(self._meta_path(task).read_bytes())
        except FileNotFoundError:
            return None

    def _meta(self, task: str) -> _TaskMeta:
        """The task's metadata; for a head pushed from outside Nacra, times come from its history."""
        meta = self._meta_or_none(task)
        if meta is None:
            hist = self._history(task)
            meta = _TaskMeta(
                created_at=self._commit_info(hist.commits[0]).committed_at,
                updated_at=self._commit_info(hist.head).committed_at,
            )
        return meta

    def _save_meta(self, task: str, meta: _TaskMeta) -> None:
        _atomic_write(self._meta_path(task), meta.model_dump_json(indent=2).encode())

    def _touch_meta(
        self, task: str, now: datetime, *, labels: Mapping[str, str] | None = None, changed: bool = True
    ) -> None:
        meta = self._meta_or_none(task)
        if meta is None:
            meta = _TaskMeta(created_at=now, updated_at=now)
            changed = True
        update: dict[str, object] = {}
        if labels:
            merged = {**meta.labels, **labels}
            if merged != meta.labels:
                update["labels"] = merged
        if changed or update:
            update["updated_at"] = now
            self._save_meta(task, meta.model_copy(update=update))

    @staticmethod
    def _check_labels(labels: Mapping[str, str]) -> dict[str, str]:
        try:
            checked = _LABELS.validate_python(dict(labels))
        except ValidationError as exc:
            raise InvalidRequest(f"bad labels: {exc.errors()[0]['msg']}") from exc
        check_label_values(checked, "the")
        return checked

    # ------------------------------------------------------------------------ workspaces
    @classmethod
    def _check_workspace(cls, workspace: Workspace) -> None:
        """The id and task of a caller-supplied workspace name paths and refs: validate both."""
        cls._check_ids(workspace.id, workspace.task)

    @staticmethod
    def _check_ids(ws_id: str, task: str) -> None:
        try:
            prefix, _ = parse_id(ws_id)
        except ValueError:
            prefix = ""
        if prefix != IdPrefix.WORKSPACE:
            raise InvalidRequest(f"bad workspace id {ws_id!r}", workspace=ws_id)
        check_task_name(task)

    def _ws_record(self, ws_id: str) -> _WorkspaceRecord | None:
        try:
            return _WorkspaceRecord.model_validate_json((self._ws_dir / ws_id / "record.json").read_bytes())
        except (FileNotFoundError, NotADirectoryError):
            return None

    def _save_ws_record(self, record: _WorkspaceRecord) -> None:
        _atomic_write(self._ws_dir / record.id / "record.json", record.model_dump_json().encode())

    def _marked(self, tree: str, paths: Iterable[str]) -> list[str]:
        """The ``paths`` (relative to the task dir) whose file in ``tree`` holds a conflict-marker
        line (``<<<<<<< ``), sorted."""
        wanted = sorted(set(paths))
        if not wanted:
            return []
        found: list[str] = []
        with self._git.cat_file() as batch:
            for rel in wanted:
                obj = batch.header(f"{tree}:{rel}")
                if obj is None:  # resolved by deleting the file
                    continue
                reader = batch.reader(obj)
                if obj.type == "blob" and _has_marker_line(reader):
                    found.append(rel)
                reader.finish()
        return found

    def _oids(self, tree: str, paths: Iterable[str]) -> dict[str, str | None]:
        """The object id at each of ``paths`` in ``tree`` (``None``: no entry there)."""
        wanted = sorted(set(paths))
        if not wanted:
            return {}
        with self._git.cat_file("--batch-check") as batch:
            return {
                rel: (obj.oid if (obj := batch.header(f"{tree}:{rel}")) is not None else None)
                for rel in wanted
            }

    def _still_unmerged(self, tree: str, recorded: Mapping[str, _Unmerged]) -> dict[str, _Unmerged]:
        """The recorded unmerged paths that ``tree`` still has exactly as the rebase left them."""
        now = self._oids(tree, recorded)
        return {rel: u for rel, u in recorded.items() if now[rel] == u.kept}

    @staticmethod
    def _unmerged_warning(pending: Mapping[str, _Unmerged]) -> str:
        paths = sorted(pending)
        more = len(paths) - REFUSED_LIST_LIMIT
        heads = sorted({u.head[:12] for u in pending.values()})
        return (
            f"{len(paths)} path(s) a rebase could not merge (it kept the workspace's version, without "
            "conflict markers) were committed as they are, replacing the head's version: "
            + ", ".join(f"{p} ({pending[p].kind})" for p in paths[:REFUSED_LIST_LIMIT])
            + (f" and {more} more" if more > 0 else "")
            + f"; the head's version is in commit {', '.join(heads)} (no MCP tool reads a file at a "
            "version: a human can read it from the task store with git)"
        )

    def _ws_state(self, workspace: Workspace) -> tuple[_WorkspaceRecord, str, str]:
        """(record, draft commit, base commit) of an open workspace."""
        self._check_workspace(workspace)
        record = self._ws_record(workspace.id)
        if record is None:
            raise NotFound("workspace", workspace.id, "the workspace is closed or unknown")
        if record.task != workspace.task or record.path != workspace.path:
            raise InvalidRequest(f"workspace {workspace.id} does not match the store's record")
        draft = self._git.rev_parse(self.draft_ref(workspace.task, workspace.id))
        if draft is None:
            raise NotFound("workspace", workspace.id, "the workspace draft ref is gone")
        parents = self._commit_info(draft).parents
        if not parents:
            raise NacraError(f"workspace draft {draft[:12]} has no base commit")
        return record, draft, parents[0]

    def _snapshot_workspace(
        self,
        record: _WorkspaceRecord,
        warnings: list[str] | None = None,
        *,
        settled: Literal["commit", "rebase"] | None = None,
    ) -> str:
        """The tree of the workspace files, through the workspace index. With ``settled`` (a commit or
        a rebase takes the snapshot) it is refused with ``Conflict`` (``workspace_changed``) when a
        file changed while it was hashed: git could not read it whole (a short read, a file gone or
        turned into a directory, content that changed between git's reads), ``git diff-files``
        (git's stat and racy-clean check) finds a file that no longer matches what was staged, or
        the file's ``lstat`` (mode, size, nanosecond mtime and ctime, inode) after that check is not
        the one taken before git read it. So a file rewritten while the snapshot ran, such as one
        caught half rewritten (0 bytes), is refused even when git saw it in the same truncated state
        twice; only a file that held the same bytes from before the snapshot read it until after it
        checked (a rewrite paused for the whole snapshot) is committed as it was."""
        path = Path(record.path)
        if not path.is_dir() or path.is_symlink():
            raise InvalidRequest(f"workspace directory {path} is missing", path=str(path))
        index = self._ws_dir / record.id / "index"
        if settled is None:
            return self._snapshot(path, index, warnings)
        stats: dict[str, _Sig | None] = {}
        try:
            tree = self._snapshot(path, index, warnings, raced=_RaceError, stats=stats)
        except _RaceError as race:
            raise self._changed_while_hashing(record, race.paths, settled) from None
        changed: set[str] = set()
        try:
            listed = self._git.run(
                "diff-files", "--name-only", "-z", index_file=index, work_tree=path, cwd=path
            ).stdout
            changed.update(p.decode("utf-8", "surrogateescape") for p in listed.split(b"\0") if p)
        except GitCommandError as exc:  # no git stat check to go by: the lstat check still runs
            log.warning(
                "workspace %s: cannot check the snapshot against the files (%s)",
                record.id,
                exc.details.get("stderr", "").strip()[:300],
            )
        changed.update(_changed_since(path, stats))
        if changed:
            raise self._changed_while_hashing(record, sorted(changed), settled)
        return tree

    @staticmethod
    def _changed_while_hashing(
        record: _WorkspaceRecord, paths: Sequence[str], doing: Literal["commit", "rebase"]
    ) -> Conflict:
        more = len(paths) - REFUSED_LIST_LIMIT
        which = (
            f"{len(paths)} file(s) changed while this {doing} hashed them, so the snapshot does not hold "
            "what they hold now: "
            + ", ".join(paths[:REFUSED_LIST_LIMIT])
            + (f" and {more} more" if more > 0 else "")
            if paths
            else f"a file changed while this {doing} hashed it (git did not say which), so the snapshot "
            "does not hold what it holds now"
        )
        return Conflict(
            f"workspace {record.id}: {which}; nothing was {'committed' if doing == 'commit' else 'rebased'}",
            workspace=record.id,
            task=record.task,
            workspace_changed={"paths": list(paths[:REFUSED_LIST_LIMIT])},
            fix=f"a file changed while the {doing} hashed it (something is still writing it); your files "
            f"are kept as they are: {doing} again, with a new op_id, when your edits are done",
        )

    def _save_draft(
        self, task: str, ws_id: str, base: str, tree: str, draft: str, author: Principal, now: datetime
    ) -> str:
        """Record the workspace snapshot ``tree`` on the draft ref (parent = base)."""
        if self._task_tree(draft, task) == tree:
            return draft
        new = self._commit(
            self._wrap(task, tree),
            [base],
            author,
            f"workspace {ws_id} snapshot",
            {_TRAILER_TASK: task, _TRAILER_WORKSPACE: ws_id},
            now,
        )
        self._update_ref(self.draft_ref(task, ws_id), new, draft)
        return new

    def _move_draft(
        self, task: str, ws_id: str, draft: str, base: str, tree: str, author: Principal, now: datetime
    ) -> None:
        """Point the draft ref at a snapshot ``tree`` whose parent is the new ``base``."""
        info = self._commit_info(draft)
        if info.parents[:1] == (base,) and self._task_tree(draft, task) == tree:
            return
        new = self._commit(
            self._wrap(task, tree),
            [base],
            author,
            f"workspace {ws_id} at {base[:12]}",
            {_TRAILER_TASK: task, _TRAILER_WORKSPACE: ws_id},
            now,
        )
        self._update_ref(self.draft_ref(task, ws_id), new, draft)

    def _tree_changes(self, from_tree: str, to_tree: str) -> list[_Change]:
        """The paths that differ between two task trees, with their entry on each side."""
        raw = self._git.run("diff-tree", "-r", "-z", "--no-renames", from_tree, to_tree).stdout
        tokens = raw.split(b"\0")
        changes: list[_Change] = []
        for i in range(0, len(tokens) - 1, 2):
            meta = tokens[i].decode()
            if not meta.startswith(":"):
                break
            old_mode, mode, old_oid, oid, _status = meta[1:].split(" ")
            changes.append(
                _Change(
                    path=tokens[i + 1].decode("utf-8", "surrogateescape"),
                    was=None if old_mode == _NO_MODE else (old_mode, old_oid),
                    now=None if mode == _NO_MODE else (mode, oid),
                )
            )
        return changes

    def _blob_oid(self, data: Iterable[bytes], size: int) -> str:
        """The git blob id of ``size`` bytes of content (the repository's object format)."""
        digest = hashlib.sha256() if self._oid_len == 32 else hashlib.sha1()  # noqa: S324 (git's ids)
        digest.update(b"blob %d\0" % size)
        for chunk in data:
            digest.update(chunk)
        return digest.hexdigest()

    def _disk_entry(self, path: Path | str, dir_fd: int | None = None) -> tuple[str, str] | None:
        """What ``path`` (relative to the directory ``dir_fd`` when given) holds on disk, as a tree
        entry would name it: ``(mode, blob id)`` for a file or symlink, ``(MODE_TREE, "")`` for a
        directory, ``("other", "")`` for anything else (or a file that changed while it was read,
        or that an editor swapped for a FIFO, socket, device or directory after the ``lstat``: it
        is opened without blocking and never read unless ``fstat`` says it is a regular file);
        ``None`` when nothing is there."""
        try:
            st = os.lstat(path, dir_fd=dir_fd)
        except (FileNotFoundError, NotADirectoryError):
            return None
        if stat.S_ISDIR(st.st_mode):
            return (MODE_TREE, "")
        if stat.S_ISLNK(st.st_mode):
            try:
                target = os.readlink(os.fsencode(path), dir_fd=dir_fd)
            except OSError:  # replaced meanwhile
                return ("other", "")
            return (MODE_SYMLINK, self._blob_oid([target], len(target)))
        if not stat.S_ISREG(st.st_mode):
            return ("other", "")
        # An editor can swap the path between the lstat and the open (round 7, C08): O_NONBLOCK so
        # a FIFO swapped in cannot block the open (on the commit path that is under the store
        # lock), fstat so anything not a regular file (FIFO, socket, device, directory) is
        # "other", like a symlink is never followed (O_NOFOLLOW). The write-back then keeps such a
        # path and names it, instead of stopping (a directory's read raised IsADirectoryError).
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(path, flags | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
        except OSError:
            return ("other", "")
        try:
            now = os.fstat(fd)
        except OSError:
            now = None
        if now is None or not stat.S_ISREG(now.st_mode):
            os.close(fd)
            return ("other", "")
        size = now.st_size
        read = 0
        with os.fdopen(fd, "rb") as f:

            def chunks() -> Iterable[bytes]:
                nonlocal read
                while chunk := f.read(1 << 20):
                    read += len(chunk)
                    yield chunk

            try:
                oid = self._blob_oid(chunks(), size)
            except OSError:  # not the file we lstat'ed after all
                return ("other", "")
        if read != size:  # written while we read it: it is not the content we compare with
            return ("other", "")
        return (MODE_EXEC if now.st_mode & stat.S_IXUSR else MODE_FILE, oid)

    def _entry_under(self, root: Path, rel: str) -> tuple[_Sig | None, tuple[str, str] | None] | None:
        """The ``lstat`` and :meth:`_disk_entry` of the path ``rel`` under ``root``, read in its
        parent directory opened without following a symlink (``(None, None)``: nothing there);
        ``None`` when a parent of it is no real directory (a file, or a symlink an editor put there,
        which is never read through)."""
        try:
            with open_parent_dir(root, rel) as dir_fd:
                if dir_fd is None:
                    return None
                name = posixpath.basename(rel)
                return _lstat_sig(name, dir_fd), self._disk_entry(name, dir_fd)
        except (FileNotFoundError, NotADirectoryError):
            return None, None

    def _plan_sync(self, root: Path, changes: Sequence[_Change], only: set[str] | None = None) -> _SyncPlan:
        """For a write-back of ``changes`` into the files under ``root``: the paths that already hold
        the new entry (nothing to do) and the paths that hold neither side's entry (changed on disk
        since the tree the write-back starts from: writing them would destroy that edit), with the
        ``lstat`` each path was hashed after (the write-back compares it again right before it
        replaces the path). A path under a parent that is no real directory (an editor put a file or
        a symlink where the tree has a directory) is unsafe too, and is never read through, unless
        the head adds it and that parent is a file the write-back removes first. Reads only the
        changed paths (with ``only``, only those of them; the others count as unchanged)."""
        todo = [c for c in changes if only is None or c.path in only]
        at_ns = time.time_ns()
        seen: dict[str, _Sig | None] = {}
        disk: dict[str, tuple[str, str] | None] = {}
        beyond: set[str] = set()  # a parent is no real directory: nothing there is the workspace's
        for c in todo:
            found = self._entry_under(root, c.path)
            if found is None:
                beyond.add(c.path)
                seen[c.path], disk[c.path] = None, None
            else:
                seen[c.path], disk[c.path] = found
        done = {c.path for c in todo if c.path not in beyond and disk[c.path] == c.now}
        unsafe = {
            c.path
            for c in todo
            if c.was is not None and c.path not in done and (c.path in beyond or disk[c.path] != c.was)
        }
        removed = {c.path for c in changes if c.was is not None and c.path not in unsafe}
        for c in todo:
            if c.was is not None or c.path in done:
                continue
            here = disk[c.path]
            if here is None:  # a parent that is no directory on disk must be one the write-back removes
                ok = _parents_free(root, c.path, removed)
            elif here == (MODE_TREE, ""):  # only files the write-back removes may be in it
                ok = _only_removed_under(root, c.path, removed)
            else:
                ok = False
            if not ok:
                unsafe.add(c.path)
        return _SyncPlan(done=done, unsafe=unsafe, seen=seen, at_ns=at_ns)

    def _check_unchanged(
        self, record: _WorkspaceRecord, changes: Sequence[_Change], **details: object
    ) -> None:
        """Refuse with ``Conflict`` (``workspace_changed``) before any ref moves when a path the
        write-back would rewrite changed on disk since the snapshot it starts from. Cheap enough for
        the store lock: the workspace index's stat cache (written by that snapshot) names the files
        that may have changed, and only those are read and hashed."""
        if not changes:
            return
        root = Path(record.path)
        suspects = self._maybe_changed(record, changes)
        if not suspects:
            return
        unsafe = self._plan_sync(root, changes, only=suspects).unsafe
        if not unsafe:
            return
        paths = sorted(unsafe)
        more = len(paths) - REFUSED_LIST_LIMIT
        raise Conflict(
            f"workspace {record.id}: {len(paths)} file(s) changed on disk after this commit hashed the "
            "workspace, and the merge onto the head would overwrite them: "
            + ", ".join(paths[:REFUSED_LIST_LIMIT])
            + (f" and {more} more" if more > 0 else "")
            + "; nothing was committed",
            workspace=record.id,
            task=record.task,
            workspace_changed={"paths": paths[:REFUSED_LIST_LIMIT]},
            fix="your later edits are kept in the workspace: check them, then commit again with the "
            "same if_base and a new op_id",
            **details,
        )

    def _maybe_changed(self, record: _WorkspaceRecord, changes: Sequence[_Change]) -> set[str]:
        """The paths of ``changes`` that may differ on disk from the tree the changes start from,
        without reading a file: a file git's stat cache (the workspace index, as the last snapshot
        left it) says was touched or removed, and anything where that tree had nothing (or under a
        parent that is no directory now). A touched file may still hold the same content."""
        root = Path(record.path)
        try:
            listed = self._git.run(
                "diff-files",
                "--name-only",
                "-z",
                index_file=self._ws_dir / record.id / "index",
                work_tree=root,
                cwd=root,
            ).stdout
            dirty = {p.decode("utf-8", "surrogateescape") for p in listed.split(b"\0") if p}
        except GitCommandError:  # no stat cache to go by: every path may have changed
            dirty = {c.path for c in changes}
        out: set[str] = set()
        for c in changes:
            if c.was is not None:
                if c.path in dirty:
                    out.add(c.path)
            elif _present_or_beyond(root, c.path):
                out.add(c.path)
        return out

    def _sync_workspace(
        self, record: _WorkspaceRecord, from_tree: str, to_tree: str, changes: Sequence[_Change] | None = None
    ) -> list[str]:
        """Make the workspace files (and its index) go from ``from_tree`` to ``to_tree``, touching
        only the paths that differ. A path that holds neither side's entry on disk changed since
        ``from_tree`` was taken: it is left as it is and returned. Each path is checked again right
        before it is replaced: the head's version is written to a temporary file in the same
        directory first, and renamed over the path only if the path still holds ``from_tree``'s
        entry (a removed file is first renamed aside and checked there). So an edit made while the
        write-back runs is kept and returned too, unless it lands in the instant between a path's
        last check and its rename, or rewrites a file in place within the file system's timestamp
        granularity of the check without changing its size. A path re-created or turned into a
        directory meanwhile is kept the same way; the write-back never stops at one path. A path
        under a parent an editor made a file or a symlink is kept and returned too: every step names
        its file relative to the parent directory opened without following a symlink
        (:func:`~nacra.tasks.files.open_parent_dir`), so nothing outside the workspace is ever
        read, written, renamed or removed. A path that already holds the new entry is left too, so
        a write-back that was cut short can simply run again (it first settles the removed files it
        left aside, then removes the temporary files it journaled and left)."""
        root = Path(record.path)
        if changes is None:
            changes = self._tree_changes(from_tree, to_tree)
        state = self._ws_dir / record.id
        journal = state / _ASIDE_JOURNAL
        self._recover_asides(root, journal)
        self._remove_wb_leftovers(root, state / _WRITE_JOURNAL, (from_tree, to_tree))
        plan = self._plan_sync(root, changes)
        unsafe = set(plan.unsafe)
        todo = [c for c in changes if c.path not in plan.done and c.path not in unsafe]
        removals = [c for c in todo if c.now is None]
        if removals:  # removals first: a path the head adds may be where it removes a file
            asides = {c.path: _wb_tmp_name() for c in removals}
            # where each removed file goes aside, written before the first rename: a run cut short
            # while a file is aside finds it there next time (:meth:`_recover_asides`)
            entries = [{"path": c.path, "aside": asides[c.path], "was": list(c.was or ())} for c in removals]
            _atomic_write(journal, json.dumps(entries).encode())
            for c in removals:
                if not self._remove_checked(root, c, plan, asides[c.path]):
                    unsafe.add(c.path)
                self._prune_empty_dirs(root, posixpath.dirname(c.path))
            journal.unlink(missing_ok=True)
        writes = sorted((c for c in todo if c.now is not None), key=lambda c: c.path)
        if writes:
            tmps = {c.path: _wb_tmp_name() for c in writes}
            # the temporary name of each write, journaled before the first is created: a run cut
            # short removes the ones it left next time, and nothing else (:meth:`_remove_wb_leftovers`)
            written = state / _WRITE_JOURNAL
            _atomic_write(written, json.dumps([{"path": p, "tmp": t} for p, t in tmps.items()]).encode())
            with self._git.cat_file() as batch:
                writer = TreeWriter(batch, cache_dir=self.blob_cache_dir, reflinker=Reflinker(None))
                for c in writes:
                    if not self._write_checked(root, c, plan, writer, tmps[c.path]):
                        unsafe.add(c.path)
            written.unlink(missing_ok=True)
        self._index_synced(record, root, [c for c in changes if c.path not in unsafe])
        return sorted(unsafe)

    def _checked_entry(self, name: str, dir_fd: int) -> tuple[str, str] | None:
        """:meth:`_disk_entry`, or ``("other", "")`` when the path changed while it was read."""
        before = _lstat_sig(name, dir_fd)
        entry = self._disk_entry(name, dir_fd)
        return entry if _lstat_sig(name, dir_fd) == before else ("other", "")

    def _swap_check(
        self, dir_fd: int, name: str, c: _Change, plan: _SyncPlan
    ) -> Literal["go", "done", "keep"]:
        """Right before the head's entry is renamed over ``name`` (in the directory ``dir_fd``, the
        parent of ``c.path``): ``go`` when it still holds the entry the write-back starts from
        (nothing, for a path the head adds), ``done`` when it holds the head's entry already, else
        ``keep`` (edited meanwhile). A file whose lstat is the one the plan hashed it after is not
        read again, unless its ctime is too recent to tell."""
        sig = _lstat_sig(name, dir_fd)
        if c.was is None:
            if sig is None:
                return "go"
            if stat.S_ISDIR(sig[0]):  # only a directory the removals emptied (else the plan kept it)
                return "go" if _remove_empty_dirs(dir_fd, name) else "keep"
            return "done" if self._checked_entry(name, dir_fd) == c.now else "keep"
        if sig is not None and sig == plan.seen.get(c.path) and sig[3] < plan.at_ns - _RACY_NS:
            return "go"
        entry = self._checked_entry(name, dir_fd)
        if entry == c.was:
            return "go"
        return "done" if entry == c.now else "keep"

    def _write_checked(self, root: Path, c: _Change, plan: _SyncPlan, writer: TreeWriter, tmp: str) -> bool:
        """Write the head's entry of ``c`` into the temporary file ``tmp`` next to it, then rename it
        over the path if :meth:`_swap_check` allows, both in the parent directory opened without
        following a symlink (missing parents are created). ``False``: the path (or a parent) changed
        meanwhile and is kept."""
        assert c.now is not None
        name = posixpath.basename(c.path)
        try:
            with open_parent_dir(root, c.path, create=True) as dir_fd:
                if dir_fd is None:  # a parent is no directory now (an editor put a file or symlink there)
                    return False
                written = False
                try:
                    entry = TreeEntry(mode=c.now[0], type="blob", oid=c.now[1], size=None, path=c.path)
                    writer.write_entry_at(dir_fd, tmp, entry)
                    verdict = self._swap_check(dir_fd, name, c, plan)
                    if verdict == "go":
                        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                        written = True
                    return verdict != "keep"
                finally:
                    if not written:
                        with contextlib.suppress(FileNotFoundError, NotADirectoryError):
                            os.unlink(tmp, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in _KEPT_ERRNOS:
                return False
            raise _named(exc, root / posixpath.dirname(c.path)) from None
        finally:
            self._prune_empty_dirs(root, posixpath.dirname(c.path))

    def _remove_checked(self, root: Path, c: _Change, plan: _SyncPlan, aside_name: str) -> bool:
        """Remove the file of ``c`` (the head removes it) if it still holds the entry the write-back
        starts from: it is renamed aside (to ``aside_name``, next to it, as the aside journal says)
        first and checked there, so an edit cannot land between the check and the removal; one made
        before is renamed back. Every step names the file relative to its parent directory opened
        without following a symlink. ``False``: kept as edited, or under a parent an editor made a
        file or a symlink."""
        with contextlib.ExitStack() as stack:
            try:
                dir_fd = stack.enter_context(open_parent_dir(root, c.path))
            except FileNotFoundError:
                return True  # a parent is gone, and the file with it, as the head has it
            if dir_fd is None:
                return False  # never follow a symlink out of the workspace
            try:
                return self._remove_in(dir_fd, posixpath.basename(c.path), c, plan, aside_name, root / c.path)
            except OSError as exc:
                raise _named(exc, root / posixpath.dirname(c.path)) from None

    def _remove_in(
        self, dir_fd: int, name: str, c: _Change, plan: _SyncPlan, aside_name: str, shown: Path
    ) -> bool:
        """:meth:`_remove_checked` in the parent directory ``dir_fd`` (``shown``: the path, for logs)."""
        sig = _lstat_sig(name, dir_fd)
        if sig is None:
            return True  # gone already, as the head has it
        if stat.S_ISDIR(sig[0]):
            return False
        try:
            os.rename(name, aside_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except FileNotFoundError:
            return True
        except OSError as exc:
            if exc.errno in _KEPT_ERRNOS:
                return False
            raise
        moved = _lstat_sig(aside_name, dir_fd)
        unchanged = (
            moved is not None
            and _same_inode_content(moved, sig)
            and sig == plan.seen.get(c.path)
            and sig[3] < plan.at_ns - _RACY_NS
        )
        if unchanged or self._disk_entry(aside_name, dir_fd) == c.was:
            remove_at(dir_fd, aside_name)
            return True
        if _lstat_sig(name, dir_fd) is None:  # edited before the rename: put it back
            os.rename(aside_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        else:  # re-created meanwhile: the editor's newest version is at the path
            log.warning(
                "workspace file %s was edited and then re-created while the write-back removed it; "
                "the re-created file is kept",
                shown,
            )
            remove_at(dir_fd, aside_name)
        return False

    def _recover_asides(self, root: Path, journal: Path) -> None:
        """Settle the removed files an earlier run of this write-back left aside (it was cut short
        while one was being checked, by a crash or an error), as the aside journal names them: one
        that still holds the entry the removal started from is removed, as the head has it; an edited
        one is put back at its path, so this run's plan finds it edited and keeps and names it; when
        an editor re-created the path meanwhile, the re-created file is kept, as a run that is not cut
        short does. Then the journal is removed. Each step names the files relative to their parent
        directory opened without following a symlink."""
        try:
            entries = json.loads(journal.read_bytes())
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            entries = []
        for entry in entries if isinstance(entries, list) else []:
            try:
                path, aside, was = str(entry["path"]), str(entry["aside"]), tuple(entry["was"]) or None
            except (KeyError, TypeError):
                continue
            name = posixpath.basename(path)
            if not _WB_TMP.fullmatch(aside) or name in ("", ".", ".."):
                continue
            try:
                with open_parent_dir(root, path) as dir_fd:
                    if dir_fd is None:
                        continue  # never follow a symlink out of the workspace
                    if _lstat_sig(aside, dir_fd) is None:
                        continue  # settled before the run stopped
                    if self._disk_entry(aside, dir_fd) == was:
                        remove_at(dir_fd, aside)
                    elif _lstat_sig(name, dir_fd) is None:
                        log.warning(
                            "workspace file %s was edited while a write-back that stopped removed it; it "
                            "is put back and kept",
                            root / path,
                        )
                        os.rename(aside, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                    else:
                        log.warning(
                            "workspace file %s was edited and then re-created while a write-back that "
                            "stopped removed it; the re-created file is kept",
                            root / path,
                        )
                        remove_at(dir_fd, aside)
            except (FileNotFoundError, NotADirectoryError):
                continue  # its directory is gone, and the file with it
        journal.unlink(missing_ok=True)

    def _remove_wb_leftovers(self, root: Path, journal: Path, trees: Sequence[str]) -> None:
        """Remove the temporary files an earlier run of this write-back created and left (it was cut
        short by a crash), as its write journal names them (:data:`_WRITE_JOURNAL`), so no snapshot
        ever takes them; then remove the journal. Only journaled names are removed, never one that is
        a path of ``trees`` (the trees the write-back goes between: task content), never through a
        symlink."""
        try:
            entries = json.loads(journal.read_bytes())
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            entries = []
        left: dict[str, str] = {}  # the temporary file's path -> the path it was written for
        for entry in entries if isinstance(entries, list) else []:
            try:
                path, tmp = str(entry["path"]), str(entry["tmp"])
            except (KeyError, TypeError):
                continue
            if _WB_TMP.fullmatch(tmp):
                left[posixpath.join(posixpath.dirname(path), tmp)] = path
        content = {p for tree in trees for p, oid in self._oids(tree, left).items() if oid is not None}
        for rel in sorted(set(left) - content):
            try:
                with open_parent_dir(root, rel) as dir_fd:
                    if dir_fd is None:
                        continue  # never follow a symlink out of the workspace
                    sig = _lstat_sig(posixpath.basename(rel), dir_fd)
                    if sig is None or stat.S_ISDIR(sig[0]):
                        continue  # not left, or not the file it wrote
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(posixpath.basename(rel), dir_fd=dir_fd)
            except (FileNotFoundError, NotADirectoryError):
                continue
            self._prune_empty_dirs(root, posixpath.dirname(rel))
        journal.unlink(missing_ok=True)

    def _index_synced(self, record: _WorkspaceRecord, root: Path, synced: Sequence[_Change]) -> None:
        """Bring the workspace index (git's stat cache of its files) up to the paths written or
        removed. Only a cache: when an editor's change makes git fail here, the next snapshot hashes
        those files again."""
        index = self._ws_dir / record.id / "index"
        gone = [c.path for c in synced if c.now is None]
        present = [c.path for c in synced if c.now is not None]
        for flags, paths in ((("--force-remove",), gone), (("--add", "--remove"), present)):
            if not paths:
                continue
            try:
                self._git.run(
                    "update-index",
                    *flags,
                    "-z",
                    "--stdin",
                    input=b"".join(p.encode("utf-8", "surrogateescape") + b"\0" for p in paths),
                    work_tree=root,
                    index_file=index,
                    cwd=root,
                )
            except GitCommandError as exc:
                log.warning(
                    "workspace %s: the index could not record the write-back (%s); the next snapshot "
                    "hashes those files again",
                    record.id,
                    exc.details.get("stderr", "").strip()[:300],
                )

    @staticmethod
    def _prune_empty_dirs(root: Path, rel: str) -> None:
        prune_empty_dirs(root, rel)

    # --------------------------------------------------------------------------- merges
    def _merge(self, task: str, base: str, head: str, draft: str, *, rebase: bool = False) -> _Merge:
        """3-way merge (``git merge-tree``) of the workspace commit ``draft`` and ``head``, both on
        ``base``. ``conflicts`` are the paths whose merged file holds conflict markers; every other
        path git reports in conflict is in ``unmerged`` (git cannot mark binary files or symlinks,
        and keeps one side, or both under a ``<path>~<commit>`` name, for modify/delete and type
        conflicts). With ``rebase`` the workspace is git's "ours" (its side comes first between the
        markers) and every unmerged path holds exactly the workspace's entries in ``version``: no
        workspace edit is dropped, and the head's version stays in ``head``. Without it ``version``
        is git's result, which a commit uses only when the merge is clean."""
        ours, theirs = (draft, head) if rebase else (head, draft)
        proc = self._git.run(
            "merge-tree",
            "--write-tree",
            "-z",
            "--name-only",
            f"--merge-base={base}",
            ours,
            theirs,
            ok_codes=(0, 1),
        )
        tokens = proc.stdout.decode("utf-8", "surrogateescape").split("\0")
        root = tokens[0].strip()
        prefix = f"tasks/{task}/"
        conflicted: list[str] = []
        moved_aside: set[str] = set()  # both paths of a file/directory conflict (one is moved aside)
        messages: list[str] = []
        if proc.returncode == 1:
            i = 1
            while i < len(tokens) and tokens[i] != "":
                rel = tokens[i].removeprefix(prefix)
                if rel not in conflicted:
                    conflicted.append(rel)
                i += 1
            i += 1
            while i < len(tokens) and tokens[i].isdigit():  # <n> <path>... <type> <message>
                count = int(tokens[i])
                paths = [p.removeprefix(prefix) for p in tokens[i + 1 : i + 1 + count]]
                i += 1 + count
                if i + 1 >= len(tokens):
                    break
                if tokens[i] == "CONFLICT (file/directory)":
                    moved_aside.update(paths)
                messages.append(tokens[i + 1].strip().replace(prefix, ""))
                i += 2
        version = self._task_tree(root, task) if is_git_oid(root) else None
        if proc.returncode == 0 or version is None:
            return _Merge(
                clean=proc.returncode == 0, version=version, conflicts=conflicted, messages=messages
            )
        mine = self._entries(self._require_tree(draft, task))
        heads = self._entries(self._require_tree(head, task))
        merged = self._entries(version)
        # git wrote markers into a file only when its content is neither side's (a binary file or a
        # symlink keeps one side as it is); the marker line is checked too
        candidates = [
            rel
            for rel in conflicted
            if (entry := merged.get(rel)) is not None
            and entry.is_file
            and all(side.get(rel) is None or side[rel].oid != entry.oid for side in (mine, heads))
        ]
        marked = self._marked(version, candidates)
        rest = (set(conflicted) | moved_aside) - set(marked)
        unmerged = [
            UnmergedPath(path=rel, kind=kind)
            for rel in sorted(rest)
            if (kind := _unmerged_kind(mine.get(rel), heads.get(rel))) is not None
        ]
        if rebase and rest:
            version = self._keep_entries(version, merged, mine, rest)
        return _Merge(clean=False, version=version, conflicts=marked, messages=messages, unmerged=unmerged)

    def _entries(self, tree: str) -> dict[str, TreeEntry]:
        """Every entry of ``tree`` (subtrees included) by path."""
        return {e.path: e for e in self._ls_tree(tree)}

    def _keep_entries(
        self, tree: str, entries: Mapping[str, TreeEntry], source: Mapping[str, TreeEntry], paths: set[str]
    ) -> str:
        """``tree`` (with ``entries``) where everything at or under each of ``paths`` is exactly what
        ``source`` has there (nothing where it has nothing)."""
        zero = "0" * (2 * self._oid_len)
        records = [
            f"0 {zero}\t{e.path}" for e in entries.values() if e.type != "tree" and _under(e.path, paths)
        ]
        records += [
            f"{e.mode} {e.oid}\t{e.path}"
            for e in source.values()
            if e.type != "tree" and _under(e.path, paths)
        ]
        if not records:
            return tree
        fd, name = tempfile.mkstemp(prefix="index-", dir=self._tmp_dir)
        os.close(fd)
        index = Path(name)
        index.unlink()  # git wants to create the index itself
        try:
            self._git.run("read-tree", tree, index_file=index)
            self._git.run(
                "update-index",
                "-z",
                "--index-info",
                input=b"".join(r.encode("utf-8", "surrogateescape") + b"\0" for r in records),
                index_file=index,
            )
            return self._git.out("write-tree", index_file=index)
        finally:
            index.unlink(missing_ok=True)

    def _changed_paths(self, a: str, b: str) -> list[str]:
        raw = self._git.run("diff-tree", "-r", "-z", "--name-only", "--no-renames", a, b).stdout
        return [p.decode("utf-8", "surrogateescape") for p in raw.split(b"\0") if p]

    def _preview(
        self, task: str, ws_id: str, base: str, head: str, draft: str, *, merge: _Merge | None = None
    ) -> MergePreview:
        merge = merge or self._merge(task, base, head, draft)
        base_tree = self._require_tree(base, task)
        head_tree = self._require_tree(head, task)
        ws_tree = self._require_tree(draft, task)
        infos = self._tree_infos([base_tree, head_tree, ws_tree])
        head_paths = self._changed_paths(base_tree, head_tree)
        ws_paths = self._changed_paths(base_tree, ws_tree)
        lim = PREVIEW_PATH_LIMIT
        sizes = (
            len(head_paths),
            len(ws_paths),
            len(merge.conflicts),
            len(merge.unmerged),
            len(merge.messages),
        )
        truncated = max(sizes) > lim
        if merge.clean:
            hint = f"the workspace merges cleanly; commit again with if_base={head} to merge it onto the head"
        else:
            hint = (
                "the workspace conflicts with the head; rebase the workspace (workspace_rebase, or "
                f"nacra ws rebase {ws_id}: conflict markers are written into the files in conflicts, "
                "and the paths in unmerged keep the workspace's version), resolve them, then commit with "
                f"if_base={head}"
            )
        return MergePreview(
            task=task,
            workspace=ws_id,
            base_commit=base,
            head_commit=head,
            draft_commit=draft,
            base_version=base_tree,
            head_version=head_tree,
            workspace_version=ws_tree,
            clean=merge.clean,
            merged_version=merge.version if merge.clean else None,
            conflicts=merge.conflicts[:lim],
            unmerged=merge.unmerged[:lim],
            messages=merge.messages[:lim],
            changed_on_head=_subtree_list(changed_subtrees_of(infos[base_tree], infos[head_tree])),
            changed_in_workspace=_subtree_list(changed_subtrees_of(infos[base_tree], infos[ws_tree])),
            head_paths=head_paths[:lim],
            workspace_paths=ws_paths[:lim],
            truncated=truncated,
            hint=hint,
        )

    # -------------------------------------------------------------------- git imports
    def _source_git(self, source: Path) -> Git:
        proc = subprocess.run(
            [self._git.executable, "-C", str(source), "rev-parse", "--absolute-git-dir"],
            capture_output=True,
            env=git_env(),
            check=False,
        )
        if proc.returncode != 0:
            raise InvalidRequest(f"{source} is not a git repository", path=str(source))
        src = Git(Path(proc.stdout.decode().strip()), executable=self._git.executable)
        ours = self._git.out("rev-parse", "--show-object-format")
        theirs = src.out("rev-parse", "--show-object-format")
        if ours != theirs:
            raise InvalidRequest(
                f"{source} uses {theirs} object ids but the task store uses {ours}", path=str(source)
            )
        return src

    @staticmethod
    def _source_versions(
        src: Git, batch: CatFile, commit: str, path: str, history: bool
    ) -> list[tuple[str, str, int | None]]:
        """(source commit, task tree, commit time or None) per version to import, oldest first."""
        if not history:
            obj = batch.header(f"{commit}:{path}")
            return [(commit, obj.oid, None)] if obj is not None else []
        lines = src.out(
            "rev-list", "--first-parent", "--reverse", "--timestamp", commit, "--", path
        ).splitlines()
        steps: list[tuple[str, str, int | None]] = []
        for line in lines:
            ts, c = line.split()
            obj = batch.header(f"{c}:{path}")
            if obj is None or obj.type != "tree" or (steps and steps[-1][1] == obj.oid):
                continue
            steps.append((c, obj.oid, int(ts)))
        return steps

    def _copy_objects(self, src: Git, trees: Sequence[str]) -> None:
        """Copy ``trees`` and everything they contain from ``src`` into the store (one pack)."""
        if not trees:
            return
        env = git_env()
        rev_list = subprocess.Popen(
            src.argv(["rev-list", "--objects", "--stdin"]),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        pack = subprocess.Popen(
            src.argv(["pack-objects", "--stdout", "-q"]),
            stdin=rev_list.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        index = subprocess.Popen(
            self._git.argv(["index-pack", "--stdin", "--fix-thin"]),
            stdin=pack.stdout,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert rev_list.stdin is not None and rev_list.stdout is not None and pack.stdout is not None
        rev_list.stdout.close()  # owned by pack-objects now
        pack.stdout.close()  # owned by index-pack now
        rev_list.stdin.write("".join(f"{t}\n" for t in trees).encode())
        rev_list.stdin.close()
        _, err = index.communicate()
        codes = (rev_list.wait(), pack.wait(), index.returncode)
        if any(codes):
            raise GitCommandError(
                "copying task objects from the source repository failed",
                returncode=list(codes),
                stderr=err.decode("utf-8", "replace")[-2000:],
            )

    # Defined last: inside the class body the name ``list`` would shadow the builtin.
    def list(self, labels: Mapping[str, str] | None = None) -> list[Task]:
        """All tasks (sorted by name), optionally only those whose labels include ``labels``."""
        self._ensure()
        heads = self._heads()
        with self._git.cat_file("--batch-check") as batch:
            trees = {t: batch.oid(f"{c}:tasks/{t}") for t, c in heads.items()}
        infos = self._tree_infos([t for t in trees.values() if t])
        out = []
        for task, commit in sorted(heads.items()):
            tree = trees[task]
            if tree is None:
                continue
            item = self._task(task, commit, tree, infos[tree])
            if labels and any(item.labels.get(k) != v for k, v in labels.items()):
                continue
            out.append(item)
        return out


def changed_subtrees_of(a: _TreeInfo, b: _TreeInfo) -> set[TaskSubtree]:
    """Subtrees whose ids differ between two tree infos."""
    return {s for s in TaskSubtree if a.subtrees.get(s) != b.subtrees.get(s)}


def _write_back_failed(record: _WorkspaceRecord, exc: OSError) -> Conflict:
    """The refusal of a read of a workspace (a snapshot, a commit, a rebase) that first runs the
    write-back it owes, when the workspace refuses the write for a reason no editor's change
    explains: a directory made read-only, a full disk. The request stops before it commits or
    rebases anything, and what the write-back did not write yet stays owed; the message names the
    error in words and the directory inside the workspace (never a temporary file's name), the fix
    what to do about it."""
    problem = exc.strerror or (os.strerror(exc.errno) if exc.errno else "a file system error")
    where = ""
    if exc.filename:
        try:
            rel = Path(os.fsdecode(exc.filename)).relative_to(record.path)
        except (TypeError, ValueError):
            rel = None
        if rel is not None and _WB_TMP.fullmatch(rel.name):
            rel = rel.parent  # the head's version on its way in, or a removed file moved aside
        if rel is not None:
            where = f" in {rel.as_posix() if rel.parts else 'the workspace directory'}"
    return Conflict(
        f"workspace {record.id} cannot take the head's changes it owes since a rebase, a merge commit "
        f"or an open on a moved head: writing them failed ({problem}{where}); the request stopped "
        "there, and the changes not written yet stay owed until a read of the workspace can write them",
        workspace=record.id,
        task=record.task,
        errno=errno.errorcode.get(exc.errno) if exc.errno else None,
        write_back_error=f"{problem}{where}",
        fix="fix what the error names in the workspace (make that directory writable again, for "
        "example with chmod u+w, or free disk space), then send the request again; or close the "
        "workspace and open a new one",
    )


def _kept_warning(kept: Sequence[str]) -> str:
    return (
        f"{len(kept)} workspace file(s) changed on disk while the head's changes (of a merge commit, a "
        "rebase or an open on a moved head) were written into the workspace and were left as you "
        "edited them, without the head's version: "
        + ", ".join(kept[:REFUSED_LIST_LIMIT])
        + "; check them before the next commit"
    )


class _RaceError(Exception):
    """A file of a workspace snapshot changed while git read it (internal: becomes a Conflict)."""

    def __init__(self, paths: list[str]) -> None:
        super().__init__(", ".join(paths))
        self.paths = paths


_RACE_LINES = (
    re.compile(r"short read while indexing (.+)$", re.MULTILINE),
    re.compile(r"^error: (.+): does not exist and --remove not passed$", re.MULTILINE),
    re.compile(
        r"^error: (.+): is a directory - add (?:files inside|individual files) instead$", re.MULTILINE
    ),
    re.compile(r'^error: open\("(.+)"\): (?:No such file or directory|Not a directory)$', re.MULTILINE),
    re.compile(r'^error: readlink\("(.+)"\): (?:No such file or directory|Invalid argument)$', re.MULTILINE),
    re.compile(r"^error: (.+): unsupported file type$", re.MULTILINE),
)
"""What ``git update-index`` says (in the C locale nacra runs git in) of a file that changed while it
was read: it got shorter, it is gone or a directory now (or under a file now), a symlink is gone
or no longer one, or it is a FIFO, socket or device now ("unsupported file type": the scan, which
refuses those, saw a file there). Other errors (a permission) are not."""

_UNSTABLE = re.compile(r"confused by unstable object source data")
"""What git dies with when a file's content changed between its two reads of it (hashing, then
writing the object): a race too, but git names the object, not the file."""


def _raced_paths(stderr: str) -> list[str]:
    return sorted({m.group(1) for pattern in _RACE_LINES for m in pattern.finditer(stderr)})


def _changed_since(root: Path, stats: Mapping[str, _Sig | None]) -> list[str]:
    """The paths of ``stats`` (``lstat`` taken earlier, relative to ``root``, by :func:`_lstat_sigs`)
    whose ``lstat`` is not the same now: written, replaced, truncated or removed since, or under a
    parent swapped for a symlink or a file since (never looked through), at nanosecond precision
    (git's own stat check compares whole seconds and can find a file it saw twice in one truncated
    state clean)."""
    now = _lstat_sigs(root, stats)
    return sorted(p for p, sig in stats.items() if now[p] != sig)


def _named(exc: OSError, folder: Path) -> OSError:
    """``exc`` with the file it names under ``folder``: a step done relative to a directory
    descriptor names only the file, and :func:`_write_back_failed` says where in the workspace."""
    if isinstance(exc.filename, str | bytes) and not os.path.isabs(exc.filename):
        exc.filename = os.path.join(folder, os.fsdecode(exc.filename))
    return exc


def _under(rel: str, paths: set[str]) -> bool:
    """``rel`` is one of ``paths`` or inside one of them."""
    while True:
        if rel in paths:
            return True
        rel, sep, _ = rel.rpartition("/")
        if not sep:
            return False


def _entry_kind(entry: TreeEntry | None) -> str | None:
    if entry is None:
        return None
    if entry.type == "tree":
        return "dir"
    return "symlink" if entry.mode == MODE_SYMLINK else "file"


def _unmerged_kind(mine: TreeEntry | None, head: TreeEntry | None) -> str | None:
    """How a conflicting path without markers differs between the workspace and the head (``None``:
    on neither side, such as git's ``<path>~<commit>`` name for a side it moved aside)."""
    a, b = _entry_kind(mine), _entry_kind(head)
    if a is None and b is None:
        return None
    if a is None or b is None:
        return "modify/delete"
    if a != b:
        return "type"
    if a == "dir":
        return None  # a directory on both sides: its files are listed themselves
    return "symlink" if a == "symlink" else "binary"
