"""Control-plane command groups of the ``nacra`` CLI (all through ``ControlAPI``).

Mutating commands derive their op_id from their inputs (see :mod:`nacra.cli.ops`) and accept
``--op-id`` to override it. ``--json`` (a global option) prints the result models instead of tables.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, NoReturn, TypeVar

import typer

from nacra.cli.ops import dir_digest, parse_labels, plan_window
from nacra.cli.render import (
    cel_safe_comment,
    cel_safe_source,
    echo,
    echo_block,
    echo_error,
    echo_json,
    echo_json_text,
    echo_mutation_notes,
    echo_table,
    echo_warning,
    label,
    labels_text,
    outcome_error_text,
    safe_text,
    ts,
)
from nacra.cli.state import CliState, state
from nacra.core.api import Mutation, RolloutChunk
from nacra.core.clock import format_ts, human_ts, utcnow
from nacra.core.errors import (
    Conflict,
    Forbidden,
    InvalidRequest,
    NacraError,
    NotFound,
    OpIdReused,
    PolicyDenied,
    Unavailable,
)
from nacra.core.ids import digest_bytes, digest_json, is_git_oid, make_op_id
from nacra.core.models import (
    TERMINAL_TRIAL_STATES,
    VERDICT_TRANSITIONS,
    Account,
    ApprovalClass,
    CredentialRef,
    CredentialSource,
    Host,
    HostState,
    JournalNote,
    LeaseKind,
    Plan,
    PolicyHook,
    ProviderKind,
    Role,
    TrialState,
    Verdict,
)
from nacra.core.text import with_article
from nacra.mcp.shaping import parse_campaign_spec

__all__ = [
    "account_app",
    "campaign_app",
    "catalog_app",
    "decision_app",
    "host_app",
    "journal_app",
    "policy_app",
    "rollout_app",
    "store_app",
    "task_app",
    "token_app",
    "trials_app",
    "user_app",
    "verdict_app",
    "write_secret_file",
    "ws_app",
]

OpIdOpt = Annotated[
    str | None, typer.Option("--op-id", help="Use this op_id instead of the one derived from the inputs.")
]


R = TypeVar("R")


UserRole = StrEnum("UserRole", {r.name: r.value for r in Role if r is not Role.SYSTEM})  # type: ignore[misc]
"""The roles a user or a token can be given (``system`` is internal and never offered)."""


def op(given: str | None, intent: str, *parts: Any) -> str:
    return given or make_op_id(intent, *parts)


def caller_scope(api: Any) -> str:
    """What tells this caller's requests apart from another session of the same user: the agent
    session, else the token id (``whoami``). op_ids are scoped to the user, so the same command run
    with an agent sub-token and then with the human's own token derives the same key."""
    who = api.whoami()
    return str(who.agent_session or who.token_id or who.user)


STALE_HOPS = 8
"""How many stale results :func:`fresh_op` follows before it keys on the current event seq."""


def fresh_op(api: Any, given: str | None, intent: str, parts: tuple[Any, ...], call: Callable[[str], R]) -> R:
    """``call(op_id)`` with the derived op_id; when the server says the result recorded for it no
    longer holds (``op_id_reused`` with ``stale``: a released lease, an applied, expired or moved
    plan, a retried trial that failed again, a proposal that was ratified, a journal entry with a
    newer one after it), call again under the next key of the chain (:func:`_after_stale`). When it
    says another session of the user sent the same request under that key (``reason:
    other_session``, say an agent sub-token before the human's own token), call once more under a
    key that adds :func:`caller_scope`, so a rerun by this caller replays its own result. An
    explicit ``--op-id`` is never replaced."""
    if given is not None:
        return call(given)
    try:
        return _after_stale(api, intent, parts, call)
    except OpIdReused as exc:
        if exc.details.get("reason") != "other_session":
            raise
    return _after_stale(api, intent, (*parts, "caller", caller_scope(api)), call)


def _after_stale(api: Any, intent: str, parts: tuple[Any, ...], call: Callable[[str], R]) -> R:
    """``call`` under ``make_op_id(intent, *parts)``, following stale results: the key after a
    stale result adds ``"after"`` and the result's id (``stale_result_id``), so it is the same on
    every rerun. A dry run and the ``--apply`` after it in one plan window then resolve to the same
    newest plan, and a rerun after a lost answer replays what the first run made instead of acting
    again. A stale result without an id, a key already tried (an id that came back, say a task
    version imported again) or :data:`STALE_HOPS` hops key on the current event seq instead."""
    key = make_op_id(intent, *parts)
    tried = {key}
    for _ in range(STALE_HOPS):
        try:
            return call(key)
        except OpIdReused as exc:
            if not exc.details.get("stale"):
                raise
            after = exc.details.get("stale_result_id")
            key = make_op_id(intent, *parts, "after", after) if isinstance(after, str) and after else ""
            if not key or key in tried:
                break
            tried.add(key)
    return call(make_op_id(intent, *parts, api.health().seq))


def short(value: str | None, n: int = 12) -> str:
    if not value:
        return "-"
    return value.split(":", 1)[1][:n] if value.startswith("blake3:") else value[:n]


def done(st: CliState, result: Mutation[Any], text: str) -> None:
    """Print a mutation result: JSON, or one line plus replay/warning notes."""
    echo_mutation_notes(result)
    if st.json:
        echo_json(result)
    else:
        echo(text)


def exit_replayed(st: CliState, result: Mutation[Any], text: str) -> NoReturn:
    """A replayed result that still holds: this run changed nothing. Say so and exit 1 (the server
    reports a result that stopped holding as stale, and ``fresh_op`` then acts again)."""
    done(st, result, f"replayed: {text}; nothing changed now")
    raise typer.Exit(1)


def write_secret_file(path: Path, value: str) -> None:
    """Write a secret to a new file with mode 0600 (never overwrites)."""
    path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise InvalidRequest(f"{path} already exists; choose a new file") from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(value + "\n")


def _group(help_text: str) -> typer.Typer:
    return typer.Typer(help=help_text, no_args_is_help=True, add_completion=False)


_HEX_PREFIX = re.compile(r"[0-9a-f]{4,64}")

HISTORY_SCAN_PAGES = 40
"""How many pages of ``task.version_created`` and ``workspace.committed`` events :func:`task_commits`
reads (``limits.events_page_max`` events each); it stops earlier at the end of the log."""


def task_commits(api: Any, task: str) -> list[tuple[str, str | None]]:
    """Every commit the event log records for ``task``, oldest first: ``(commit, workspace)``, the
    workspace whose commit it was (``workspace.committed``), else ``None`` (an import, a recovered
    head: ``task.version_created``). Read only when the cheap answers do not do: a short id that is
    not the head or the workspace's base, a conflict to explain."""
    since, found = 0, []
    for _ in range(HISTORY_SCAN_PAGES):
        try:
            page = api.events_wait(
                since, kinds=["task.version_created", "workspace.committed"], timeout_s=0, limit=500
            )
        except NacraError:  # best effort: the caller's own error says what is known
            break
        for event in page.events:
            data = event.data.get("commit") if event.kind == "workspace.committed" else event.data
            if isinstance(data, dict) and data.get("task") == task and isinstance(data.get("commit"), str):
                found.append((data["commit"], event.subject if event.kind == "workspace.committed" else None))
        if not page.events:
            break
        since = page.next_seq
    return found


def full_commit(
    api: Any,
    task: str,
    given: str,
    known: Sequence[str | None],
    what: str,
    *,
    versions: dict[str, str | None] | None = None,
    retry: str = "",
) -> str:
    """The full commit id ``given`` names: itself when it is full, else the one ``known`` commit it
    is a prefix of (the short ids the CLI prints), else the one commit of the task's history (its
    imports and workspace commits in the event log, :func:`task_commits`) it is a prefix of, so a
    rerun after the head moved (by that very command, whose answer was lost) resolves the same id.

    A short id of a version id in ``versions`` (``{what it is: tree id}``, say the head's) is the
    ``conflict`` the server gives the full one: ``--if-base`` takes the head commit, with ``retry``
    (the command up to ``--if-base``) and the head commit as the fix. Otherwise ``InvalidRequest``
    naming the commits it may be."""
    value = given.strip().lower()
    if is_git_oid(value):
        return value
    candidates = sorted({c for c in known if c})
    if _HEX_PREFIX.fullmatch(value):
        matches = [c for c in candidates if c.startswith(value)]
        if len(matches) == 1:
            return matches[0]
        head = (known[0] if known else None) or ""  # callers name the head first
        for whose, version in (versions or {}).items():
            if version and version.startswith(value) and not matches:
                raise Conflict(
                    f"if_base takes the head commit {head}, not the version id {version[:12]} ({whose}); "
                    f"`nacra task get {task}` shows both",
                    current=head,
                    expected=value,
                    task=task,
                    fix=f"{retry} {head[:12]}" if retry and head else f"pass the head commit as {what}",
                )
        if not matches:
            history = sorted({c for c, _ in task_commits(api, task) if c.startswith(value)})
            if len(history) == 1:
                return history[0]
    shown = ", ".join(candidates) or "none known"
    raise InvalidRequest(
        f"{what} {given!r} does not name one of the commits it may be ({shown}), nor one commit of "
        f"{task}'s history; pass a full commit id",
        field=what,
        fix=f"`nacra task get {task}` shows the head commit ({what} takes it)",
    )


# ===================================================================================== tasks

task_app = _group("Tasks in the git-backed task store.")


@task_app.command("import")
def task_import(
    ctx: typer.Context,
    path: Annotated[Path, typer.Argument(help="Task directory (on the control-plane host).")],
    name: Annotated[str | None, typer.Option(help="Task name (default: directory name).")] = None,
    message: Annotated[str, typer.Option(help="Commit message.")] = "import",
    label_: Annotated[list[str] | None, typer.Option("--label", help="key=value (repeatable).")] = None,
    if_base: Annotated[
        str | None,
        typer.Option(
            "--if-base",
            help="The task head commit this import replaces (from `task get`; a short id works).",
        ),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="Replace a head last moved by a workspace commit without --if-base."),
    ] = False,
    op_id: OpIdOpt = None,
) -> None:
    """Import (or update) a task from a directory.

    An import over a head that a workspace commit moved is refused unless --if-base names that head
    (you checked it) or --force; it would replace the workspace edit."""
    st = state(ctx)
    api = st.api()
    root = path.expanduser().resolve()
    task = name or root.name
    labels = parse_labels(label_)
    if if_base is not None and not is_git_oid(if_base.strip().lower()):
        current = api.task_get(task).task
        if_base = full_commit(
            api,
            task,
            if_base,
            [current.head_commit],
            "--if-base",
            versions={"the head's version id": current.head},
            retry=f"nacra task import {path} --name {task} --if-base",
        )
    parts = (task, str(root), dir_digest(root), message, labels, if_base, force)
    result = fresh_op(
        api,
        op_id,
        "task.import",
        parts,
        lambda key: api.task_import(
            task, str(root), op_id=key, message=message, labels=labels, if_base=if_base, force=force
        ),
    )
    v = result.result
    if result.replayed:  # the server replays an import only while the head is still that version
        done(st, result, f"replayed: the head of {task} is already version {v.id} (head commit {v.commit})")
        return
    done(st, result, f"imported {task}: version {v.id} (commit {v.commit})")


@task_app.command("list")
def task_list(
    ctx: typer.Context,
    label_: Annotated[
        list[str] | None, typer.Option("--label", help="key=value filter (repeatable).")
    ] = None,
) -> None:
    """List tasks."""
    st = state(ctx)
    tasks = st.api().task_list(labels=parse_labels(label_) or None)
    if st.json:
        echo_json(tasks)
        return
    rows = [[t.name, short(t.head), labels_text(t.labels), t.updated_at] for t in tasks]
    echo_table(["task", "head", "labels", "updated"], rows)


@task_app.command("get")
def task_get(
    ctx: typer.Context,
    task: str,
    version: Annotated[str | None, typer.Option(help="Tree or commit id (default: head).")] = None,
) -> None:
    """Show a task version, its subtrees, evidence and STALE trials."""
    st = state(ctx)
    detail = st.api().task_get(task, version=version)
    if st.json:
        echo_json(detail)
        return
    v = detail.version
    head = "  (the head commit: --if-base takes it)" if detail.is_head else ""
    echo(f"{task} @ {v.id}{' (head)' if detail.is_head else ''}  commit {v.commit}{head}")
    if v.first_commit and v.first_commit != v.commit:
        echo(f"first commit: {v.first_commit} (this tree first appeared there)")
    if not detail.is_head and detail.task.head_commit:
        echo(f"head commit: {detail.task.head_commit} (--if-base takes it)")
    echo(f"author: {label(v.author)}  created: {ts(v.created_at)}")
    for subtree, oid in v.subtrees.items():
        echo(f"  {subtree.value:<12} {oid or '-'}")
    if v.labels:
        echo("labels: " + labels_text(v.labels, ", "))
    if detail.evidence:
        echo_table(
            ["trial", "arm", "kind", "verdict", "current"],
            [[e.trial, e.arm, e.kind.value, e.verdict.value, e.current] for e in detail.evidence],
        )
    if detail.truncated:
        echo(
            f"evidence: the first {len(detail.evidence)} of {detail.evidence_total} committed trials "
            "(nacra trials list or nacra query lists every trial)"
        )
    if detail.stale:
        echo("stale: " + ", ".join(detail.stale))
    for d in detail.decisions:
        echo(f"{d.id} [{d.state.value}] {safe_text(d.text, multiline=False)}")


@task_app.command("labels")
def task_labels(ctx: typer.Context, task: str) -> None:
    """Show a task's labels (task.toml [metadata] plus labels set through Nacra)."""
    st = state(ctx)
    detail = st.api().task_get(task)
    labels = dict(sorted({**detail.task.labels, **detail.version.labels}.items()))
    if st.json:
        echo_json(labels)
        return
    for key, value in labels.items():
        echo(f"{key}={safe_text(value, multiline=False)}")


# ================================================================================ workspaces

ws_app = _group("One-task workspaces (edit under a task-edit lease, commit with if_base).")


@ws_app.command("open")
def ws_open(ctx: typer.Context, task: str, op_id: OpIdOpt = None) -> None:
    """Open a workspace for TASK and print its path and base commit."""
    st = state(ctx)
    api = st.api()
    head = api.task_get(task).task.head_commit
    # The event head identifies "this" open: re-running after a close opens a new workspace.
    result = fresh_op(
        api,
        op_id,
        "workspace.open",
        (task, head, api.health().seq),
        lambda key: api.workspace_open(task, op_id=key),
    )
    ws = result.result
    done(st, result, f"{ws.id}\npath: {ws.path}\nbase_commit: {ws.base_commit}")


def _workspace_and_head(api: Any, workspace: str) -> tuple[Any, str | None]:
    """(the open workspace's ``WorkspaceInfo`` or ``None``, its task's head commit)."""
    info = next((w for w in api.workspace_list() if w.workspace.id == workspace), None)
    if info is None:
        return None, None
    return info, api.task_get(info.workspace.task).task.head_commit


@ws_app.command("list")
def ws_list(
    ctx: typer.Context,
    task: Annotated[str | None, typer.Option(help="Only workspaces of this task.")] = None,
) -> None:
    """List open workspaces: holder, task-edit lease (active or expired), base commit and path."""
    st = state(ctx)
    found = st.api().workspace_list(task=task)
    if st.json:
        echo_json(found)
        return
    rows = [
        [
            w.workspace.id,
            w.workspace.task,
            label(w.workspace.holder),
            w.lease,
            w.workspace.base_commit,
            w.workspace.path,
        ]
        for w in found
    ]
    echo_table(["workspace", "task", "holder", "lease", "base_commit", "path"], rows)
    if any(w.lease == "expired" for w in found):
        echo(
            "expired workspaces keep their files but cannot commit: copy what you need into a new "
            "workspace (ws open), then ws close the old one"
        )


@ws_app.command("commit")
def ws_commit(
    ctx: typer.Context,
    workspace: str,
    message: Annotated[str, typer.Option("--message", "-m", help="Commit message.")],
    if_base: Annotated[
        str,
        typer.Option(
            "--if-base",
            help="The task head commit your edit is based on (the base_commit `ws open` printed, or "
            "the head after a commit or rebase; a short id works).",
        ),
    ],
    op_id: OpIdOpt = None,
) -> None:
    """Commit a workspace; fails with a conflict preview if the task moved."""
    st = state(ctx)
    api = st.api()
    info, head = _workspace_and_head(api, workspace)
    if info is not None and not is_git_oid(if_base.strip().lower()):
        ws = info.workspace
        if_base = full_commit(
            api,
            ws.task,
            if_base,
            [head, ws.base_commit],
            "--if-base",
            versions={
                "the head's version id": api.task_get(ws.task).task.head,
                "the version id the workspace is on": ws.base_version,
            },
            retry=f"nacra ws commit {workspace} -m <message> --if-base",
        )
    # The head seen keys the request too: after the head moved, the same command is a new request;
    # the server still answers `already_landed` for this workspace's commit of the same files.
    key = op(op_id, "workspace.commit", workspace, if_base, message, head)
    try:
        result = api.workspace_commit(workspace, message, if_base, op_id=key)
    except Unavailable as exc:
        if "may have been applied" not in exc.message:
            raise
        details = {k: v for k, v in exc.details.items() if k not in ("component", "fix")}
        raise Unavailable(
            str(exc.details.get("component", "")), exc.message, **details, fix=ws_commit_resend_fix(workspace)
        ) from None
    except Conflict as exc:
        if info is None or head is None or "preview" not in exc.details:
            raise
        if info.workspace.base_commit != head or if_base == head:
            raise
        raise _moved_by_this_workspace(api, info.workspace, head, if_base, exc) from None
    c = result.result
    if c.already_landed:  # an earlier request committed exactly these files: nothing new happened
        text = (
            f"{c.task}: already committed: the head is this workspace's commit {c.commit} of these files "
            f"(version {c.version}); nothing new was committed and this message was not recorded"
        )
    elif c.tree_identical:
        text = f"{c.task}: nothing to commit; the head stays at commit {c.commit} (version {c.version})"
    else:
        changed = ",".join(s.value for s in c.changed) or "nothing"
        text = f"{c.task}: version {c.version}; changed: {changed}\nnew head commit: {c.commit}"
    if c.invalidated:
        text += f"\nmarked STALE: {', '.join(c.invalidated)}"
    done(st, result, text)


def ws_commit_resend_fix(workspace: str) -> str:
    """The fix of a ``ws commit`` sent without an answer. Its op_id keys on the head it saw, so a
    rerun after the commit landed is a new request: the server answers it (``already committed``,
    or the conflict :func:`_moved_by_this_workspace` explains), and the command says which."""
    return (
        f"check whether it landed: `nacra ws list` shows {workspace}'s base_commit, which moves to the "
        "new commit when it did (`nacra task get <task>` shows the head); running the same command "
        "again is safe: it commits if nothing landed, says `already committed` if it did, and names the "
        "commit if the files changed since"
    )


def _moved_by_this_workspace(api: Any, ws: Any, head: str, if_base: str, moved: Conflict) -> Conflict:
    """The ``task moved`` conflict of a commit whose workspace is already on the head (its base is
    the head, and --if-base an earlier commit): this workspace's own earlier commit landed there, say
    a rerun after a lost answer whose files changed since (the server answers ``already_landed`` when
    they did not), or a rebase moved it there. Both commit with --if-base <head>."""
    landed = any(commit == head and by == ws.id for commit, by in task_commits(api, ws.task))
    if landed:
        what = (
            f"your earlier commit {head[:12]} of {ws.id} landed: it is the head of {ws.task} (made on "
            f"{if_base[:12]}), and the workspace's files changed since; they are kept in the workspace"
        )
    else:
        what = (
            f"{ws.id} is already on the head {head[:12]} of {ws.task} (a rebase moved it there from "
            f"{if_base[:12]}); its files are kept in the workspace"
        )
    return Conflict(
        what,
        current=head,
        expected=if_base,
        reason="workspace_on_head",
        workspace=ws.id,
        task=ws.task,
        preview=moved.details.get("preview"),
        fix=f"commit them with --if-base {head[:12]} (nacra ws commit {ws.id} -m <message> --if-base "
        f"{head[:12]})",
    )


@ws_app.command("rebase")
def ws_rebase(ctx: typer.Context, workspace: str, op_id: OpIdOpt = None) -> None:
    """Move a workspace onto the task head after a conflict.

    Conflicting text files get conflict markers; binary, deleted or type-changed paths keep your
    version."""
    st = state(ctx)
    api = st.api()
    _, head = _workspace_and_head(api, workspace)
    result = api.workspace_rebase(workspace, op_id=op(op_id, "workspace.rebase", workspace, head))
    r = result.result
    base = r.workspace.base_commit
    if r.clean:
        text = f"{workspace}: rebased onto {base}; commit with --if-base {base}"
    else:
        lines = [f"{workspace}: rebased onto {base} with conflicts"]
        if r.conflicts:
            lines.append(f"conflict markers in: {', '.join(r.conflicts)}")
        if r.unmerged:  # no markers: the workspace kept its version, the head's is in commit <base>
            kept = ", ".join(f"{u.path} ({u.kind})" for u in r.unmerged)
            lines.append(f"kept your version (the head's is in commit {base}): {kept}")
        lines.append(f"resolve them in {r.workspace.path}, then commit with --if-base {base}")
        text = "\n".join(lines)
    done(st, result, text)


@ws_app.command("close")
def ws_close(ctx: typer.Context, workspace: str, op_id: OpIdOpt = None) -> None:
    """Close a workspace and release its task-edit lease.

    An expired workspace too: its files and draft are removed."""
    st = state(ctx)
    api = st.api()
    result = fresh_op(
        api, op_id, "workspace.close", (workspace,), lambda key: api.workspace_close(workspace, op_id=key)
    )
    done(st, result, f"closed {workspace}")


# ================================================================================= campaigns

campaign_app = _group("Campaigns: desired state in campaign.yaml.")


def _echo_plan(plan: Plan) -> None:
    echo(
        f"plan {plan.id} for {plan.campaign}: create {len(plan.create)}, cancel {len(plan.cancel)}, "
        f"keep {plan.keep}; approval {plan.approval.value}; expires {ts(plan.expires_at)}"
    )
    by_arm: dict[str, list[str]] = {}
    for trial in plan.create:
        by_arm.setdefault(trial.arm, []).append(trial.task)
    for arm, tasks in sorted(by_arm.items()):
        # the tasks the new trials run (a newly matched task shows up here), at most 5 named
        names = sorted(set(tasks))
        shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
        echo(f"  + {arm}: {len(tasks)} trial(s) of {len(names)} task(s): {shown}")
    if plan.cancel:
        echo(f"  cancel {len(plan.cancel)} trial(s) the spec no longer wants:")
    for trial_id in plan.cancel:
        echo(f"  - {trial_id}")
    for warning in plan.warnings:
        echo_warning(warning, err=False, indent="  ")


def _age(then: datetime) -> str:
    seconds = max(0, int((utcnow() - then).total_seconds()))
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    return f"{seconds // 3600} h {seconds % 3600 // 60} min"


def _echo_dry_run_notes(dry: Mutation[Plan], plan: Plan, *, apply: bool) -> None:
    """The dry run's notes on stderr. The plan of an earlier dry run is used again while it holds:
    replayed within the same plan window, else returned by the server (``reuse``; no event, so
    ``seq`` is null). ``--apply`` then says it uses that plan (the normal path: dry run, then
    --apply), a repeated dry run that it replayed or reused it; both give the plan's age. When the
    earlier plan no longer holds unapplied (expired, moved), the server's warning says why and which
    new plan this is; after an applied one there is no warning."""
    reused = not dry.replayed and dry.seq is None
    if dry.replayed or reused:
        made = f"plan {plan.id} from the dry run made at {ts(plan.created_at)} ({_age(plan.created_at)} ago)"
        if apply:
            echo(f"using {made}", err=True)
        elif dry.replayed:
            echo(f"note: replayed the stored result of op_id {dry.op_id}: {made}", err=True)
        else:
            echo(f"note: {made} still holds: it is shown again, nothing new was planned", err=True)
    for warning in dry.warnings:
        echo_warning(warning)


def _needs_approval(file: Path, plan_id: str) -> str:
    return (
        f"this plan needs an owner's approval: `nacra approve {plan_id}`, then "
        f"`nacra campaign apply {file} --apply --plan {plan_id}`"
    )


@campaign_app.command("apply")
def campaign_apply(
    ctx: typer.Context,
    file: Annotated[Path, typer.Argument(help="campaign.yaml", exists=True, dir_okay=False)],
    apply: Annotated[bool, typer.Option("--apply", help="Apply the plan (default: dry run).")] = False,
    plan_id: Annotated[
        str | None, typer.Option("--plan", help="Apply this (approved) plan instead of planning anew.")
    ] = None,
    op_id: OpIdOpt = None,
) -> None:
    """Show the plan for a campaign spec; with --apply, apply it under the controller lease."""
    st = state(ctx)
    api = st.api()
    spec = parse_campaign_spec(file.read_text(encoding="utf-8"))
    spec_hash = spec.spec_hash()
    if plan_id is None:
        # the window only seeds the op_id; the server returns this caller's newest plan of the spec
        # while it holds (reuse), so a dry run and the --apply after it use the same plan across a
        # window boundary too
        window = plan_window(utcnow(), st.config().limits.plan_ttl_s)
        dry = fresh_op(
            api,
            None,
            "campaign.plan",
            (spec_hash, window),
            lambda key: api.campaign_apply(spec, op_id=key, dry_run=True, reuse=True),
        )
        plan = dry.result
        _echo_dry_run_notes(dry, plan, apply=apply)
        if st.json and not apply:
            echo_json(dry)
            return
        if not st.json:
            _echo_plan(plan)
        if not apply:
            echo("dry run: nothing changed (add --apply to apply this plan)")
            return
        if not plan.create and not plan.cancel and not _spec_changed(api, spec.name, plan.spec_hash):
            echo("nothing to apply: the applied spec is the same", err=st.json)
            if st.json:
                echo_json(dry)
            return
        if plan.approval is ApprovalClass.OWNER and plan.approved_by is None:
            echo(_needs_approval(file, plan.id), err=st.json)
            if st.json:
                echo_json(dry)
            raise typer.Exit(4)
        plan_id = plan.id
    lease = fresh_op(
        api,
        None,
        "controller.acquire",
        (spec.name, plan_id),
        lambda key: api.controller_acquire(spec.name, op_id=key),
    ).result
    try:
        applied = api.campaign_apply(
            spec, op_id=op(op_id, "campaign.apply", spec_hash, plan_id), dry_run=False, plan_id=plan_id
        )
    except PolicyDenied as exc:
        if exc.rule != "core.plan.approval":
            raise
        # the plan is owner-class for this applier (the apply judges it again): the same exit code
        # and next step as a dry run that says so
        echo_error(exc, as_json=st.json)
        echo(_needs_approval(file, plan_id), err=True)
        raise typer.Exit(4) from None
    finally:
        try:
            api.controller_release(spec.name, lease.id, op_id=make_op_id("controller.release", lease.id))
        except NacraError as exc:
            echo_warning(f"could not release the controller lease: {exc.code}: {exc.message}")
    p = applied.result
    if not p.create and not p.cancel:
        done(st, applied, f"applied plan {p.id}: spec updated (no trials created or cancelled)")
        return
    done(st, applied, f"applied plan {p.id}: created {len(p.create)}, cancelled {len(p.cancel)}")


def _spec_changed(api: Any, name: str, spec_hash: str) -> bool:
    """Whether applying a plan that creates and cancels no trial would still store a new spec (a
    raised budget, new params, bindings, members or priority): its spec differs from the applied
    campaign's, or no campaign of that name is applied yet."""
    try:
        return api.campaign_get(name).spec_hash != spec_hash
    except NotFound:
        return True


@campaign_app.command("list")
def campaign_list(ctx: typer.Context) -> None:
    """List campaigns with their controller."""
    st = state(ctx)
    campaigns = st.api().campaign_list()
    if st.json:
        echo_json(campaigns)
        return
    rows = [
        [
            c.name,
            short(c.spec_hash),
            label(c.controller.holder) if c.controller else None,
            c.paused,
            c.updated_at,
        ]
        for c in campaigns
    ]
    echo_table(["campaign", "spec", "controller", "paused", "updated"], rows)


@campaign_app.command("acquire")
def campaign_acquire(ctx: typer.Context, name: str, op_id: OpIdOpt = None) -> None:
    """Take (or renew) a campaign's controller lease for this token.

    Commands that change the campaign (trials cancel, trials retry) need it when run with an agent
    or controller token; each of them renews it, and it lapses after leases.controller_ttl_s without
    one. End it with `nacra campaign release`. (`campaign apply --apply` takes and ends its own.)"""
    st = state(ctx)
    api = st.api()
    # keyed on the event seq, so each run acquires or renews (each acquire records an event): keyed
    # on the name alone, a second run replayed the first grant and did not renew (round 10 review)
    parts = (name,) if op_id is not None else (name, "seq", api.health().seq)
    result = fresh_op(
        api, op_id, "controller.acquire", parts, lambda key: api.controller_acquire(name, op_id=key)
    )
    lease = result.result
    done(
        st,
        result,
        f"holding the controller lease of {name} until {human_ts(lease.expires_at)} (each command that "
        f"needs it renews it; end it with: nacra campaign release {name})",
    )


@campaign_app.command("release")
def campaign_release(ctx: typer.Context, name: str, op_id: OpIdOpt = None) -> None:
    """End a campaign's controller lease: its holder, the campaign's creator, or a human owner.

    For example a member's lease, before you take that member off members, or a lease on a name
    nobody applied. --json prints {campaign, released, lease, op_id, replayed, warnings} either way."""
    st = state(ctx)
    api = st.api()
    try:
        lease = api.campaign_get(name).controller
    except NotFound:  # a name nobody applied: its lease shows in the brief
        brief = api.brief(budget_tokens=20000)
        lease = next(
            (
                held
                for held in [*brief.my_leases, *brief.others_leases]
                if held.kind is LeaseKind.CONTROLLER and held.resource == f"campaign:{name}"
            ),
            None,
        )
    if lease is None:  # nothing to release: not an error (exit 0), and --json gets the same object
        if st.json:
            echo_json(_released(name, None, None))
        else:
            echo(f"campaign {name} has no controller lease")
        return
    result = api.controller_release(name, lease.id, op_id=op(op_id, "controller.release", lease.id))
    if st.json:
        echo_mutation_notes(result)
        echo_json(_released(name, lease, result))
        return
    done(st, result, f"released the controller lease of {name} held by {label(lease.holder)}")


def _released(name: str, lease: Any, result: Mutation[Any] | None) -> dict[str, Any]:
    """``campaign release --json``: one shape whether a lease was released (``lease`` is the lease
    as it was, with the release's ``op_id``, ``replayed`` and ``warnings``) or there was none."""
    return {
        "campaign": name,
        "released": result is not None,
        "lease": lease,
        "op_id": result.op_id if result is not None else None,
        "replayed": result.replayed if result is not None else False,
        "warnings": result.warnings if result is not None else [],
    }


@campaign_app.command("get")
def campaign_get(ctx: typer.Context, name: str) -> None:
    """Show a campaign's per-arm verdict counts and qualify results."""
    st = state(ctx)
    c = st.api().campaign_get(name)
    if st.json:
        echo_json(c)
        return
    holder = label(c.controller.holder) if c.controller else "none"
    echo(f"{c.name}  spec {short(c.spec_hash)}  controller {holder}{'  PAUSED' if c.paused else ''}")
    # budget and params: what a human-only refusal asks an agent to keep (round 10, C26)
    budget = [f"{k} {v}" for k, v in c.spec.budget.model_dump(mode="json").items() if v is not None]
    echo(f"budget: {', '.join(budget) if budget else 'none'}")
    if c.spec.params:
        params = json.dumps(c.spec.params, ensure_ascii=False, sort_keys=True)
        echo(f"params: {safe_text(params, multiline=False)}")
    echo_table(
        ["arm", "task", "planned", "pass", "fail", "void", "infra", "stale", "pending"],
        [
            [s.arm, s.task, s.planned, s.genuine_pass, s.genuine_fail, s.void, s.infra, s.stale, s.pending]
            for s in c.stats
        ],
    )
    for task, qualified in sorted(c.qualified.items()):
        echo(f"qualified {task}: {'-' if qualified is None else qualified}")


# ==================================================================================== trials

trials_app = _group("Trials.")

CONTRADICTS_NOTE = (
    "the verdict overturns the outcome's passed and the reward is the adapter's raw reward; "
    "leave such trials out when averaging rewards"
)
"""What ``trials get`` and ``trials list`` say about a trial flagged ``contradicts_outcome``."""


@trials_app.command("list")
def trials_list(
    ctx: typer.Context,
    campaign: Annotated[str | None, typer.Option(help="Only this campaign.")] = None,
    state_: Annotated[str | None, typer.Option("--state", help="queued, running, committed, ...")] = None,
    verdict: Annotated[Verdict | None, typer.Option(help="Only this verdict.")] = None,
    limit: Annotated[int, typer.Option(min=1, help="Page size (the server caps it).")] = 200,
    after: Annotated[str | None, typer.Option(help="Start after this trial id (the last one shown).")] = None,
) -> None:
    """List trials in creation order, one page at a time.

    When more trials match, says so on stderr with the --after that continues; --json prints
    {trials, truncated, next_after}. A reward marked * is contradicts_outcome: the verdict overturns
    the outcome's passed (the reward stays raw)."""
    st = state(ctx)
    api = st.api()
    asked = api.trial_list(campaign=campaign, state=state_, verdict=verdict, limit=limit + 1, after=after)
    trials = asked[:limit]
    truncated = len(asked) > limit
    if not truncated and trials:
        # the server may cap a page below what was asked (limits.trial_page_max): look one on
        truncated = bool(
            api.trial_list(campaign=campaign, state=state_, verdict=verdict, limit=1, after=trials[-1].id)
        )
    next_after = trials[-1].id if truncated else None
    if st.json:
        echo_json({"trials": trials, "truncated": truncated, "next_after": next_after})
        return
    echo_table(
        ["trial", "arm", "task", "kind", "idx", "state", "verdict", "reward", "attempt", "host"],
        [
            [
                t.id,
                t.spec.arm,
                t.spec.task,
                t.spec.kind.value,
                t.spec.index,
                t.state.value,
                t.verdict.value,
                f"{t.reward}*" if t.contradicts_outcome else t.reward,
                t.attempt,
                t.host,
            ]
            for t in trials
        ],
    )
    if any(t.contradicts_outcome for t in trials):
        echo(f"* {CONTRADICTS_NOTE}", err=True)
    if truncated:
        echo(f"more trials match: continue with --after {next_after}", err=True)


@trials_app.command("get")
def trials_get(ctx: typer.Context, trial: str) -> None:
    """Show one trial."""
    st = state(ctx)
    t = st.api().trial_get(trial)
    if st.json:
        echo_json(t)
        return
    echo(f"{t.id}  {t.spec.campaign or '-'}/{t.spec.arm}  task {t.spec.task}@{short(t.spec.task_version)}")
    reward = "-" if t.reward is None else str(t.reward)
    if t.contradicts_outcome:
        reward += f" (contradicts_outcome: {CONTRADICTS_NOTE})"
    echo(f"state {t.state.value}  verdict {t.verdict.value}  reward {reward}")
    counted = t.attempt - t.attempt_base
    uncounted = (
        f"; {t.attempt_base} not counted (host-local releases, or before a retry)" if t.attempt_base else ""
    )
    echo(
        f"attempt {t.attempt} ({counted} of max_attempts {t.spec.max_attempts} counted{uncounted})  "
        f"host {t.host or '-'}  launched by {label(t.launched_by)}"
    )
    if t.not_before is not None:
        echo(f"backed off until {ts(t.not_before)} (core.backoff, after a host-local release)")
    for host_id, until in sorted(t.avoid.items()):
        echo(f"kept off host {host_id} until {ts(until)} (core.avoid)")
    if t.outcome is not None:
        echo(f"outcome {t.outcome.status.value}  passed {t.outcome.passed}  reward {t.outcome.reward}")
        if t.outcome.error:  # why it gave no result, say (round 11, C15); adapter text: escaped
            echo(f"outcome error: {outcome_error_text(t.outcome.error)}")
    # one-line fields of text a trial or a principal wrote escape line feeds: none starts a line
    for warning in t.outcome_warnings:
        echo_warning(warning, err=False)
    if t.classification is not None:
        reason = safe_text(t.classification.reason or "-", multiline=False)
        echo(f"classification {t.classification.kind.value}  reason {reason}")
    if t.proposal is not None:
        p = t.proposal
        reason = safe_text(p.reason or "-", multiline=False)
        echo(f"proposal {p.verdict.value} by {label(p.proposed_by)}: {reason}")
    for h in t.history:
        detail = f": {safe_text(h.detail, multiline=False)}" if h.detail else ""
        echo(f"  attempt {h.attempt}: {safe_text(h.reason, multiline=False)} at {ts(h.ended_at)}{detail}")


@trials_app.command("cancel")
def trials_cancel(
    ctx: typer.Context,
    ids: Annotated[list[str], typer.Argument(help="Trial ids.")],
    reason: Annotated[str, typer.Option(help="Why (recorded).")],
    op_id: OpIdOpt = None,
) -> None:
    """Cancel trials (needs the campaign's controller lease).

    Exits 1 when none was cancelled (every trial had already ended) or the result is a replay of an
    earlier run (nothing changed)."""
    st = state(ctx)
    api = st.api()
    result = fresh_op(
        api,
        op_id,
        "trial.cancel",
        (sorted(ids), reason),
        lambda key: api.trial_cancel(ids, reason, op_id=key),
    )
    if result.replayed:
        exit_replayed(st, result, f"an earlier run with this op_id cancelled {len(result.result)} trial(s)")
    done(st, result, f"cancelled {len(result.result)} trial(s)")
    if not result.result:
        raise typer.Exit(1)


@trials_app.command("retry")
def trials_retry(
    ctx: typer.Context,
    ids: Annotated[list[str], typer.Argument(help="Trial ids (failed, or quarantined with --quarantined).")],
    reason: Annotated[str, typer.Option(help="Why (recorded), e.g. what you fixed.")],
    quarantined: Annotated[
        bool, typer.Option("--quarantined", help="Also retry quarantined trials (after fixing the leak).")
    ] = False,
    op_id: OpIdOpt = None,
) -> None:
    """Retry failed trials as a new attempt with a fresh attempt budget.

    Needs the campaign's controller lease, or a human owner while nobody holds it. A retry reruns the
    task version the trial was planned on: use it after fixing a host, worker, account or adapter;
    after fixing the task, run `campaign apply` again, which plans trials on the new head. Exits 1
    when none was retried or the result is a replay of an earlier run (nothing changed); running it
    again after the trials failed again retries them again."""
    st = state(ctx)
    api = st.api()
    result = fresh_op(
        api,
        op_id,
        "trial.retry",
        (sorted(ids), reason, quarantined),
        lambda key: api.trial_retry(ids, reason, op_id=key, quarantined=quarantined),
    )
    if result.replayed:
        exit_replayed(st, result, f"an earlier run with this op_id retried {len(result.result)} trial(s)")
    done(st, result, f"retried {len(result.result)} trial(s)")
    if not result.result:
        raise typer.Exit(1)


# ================================================================================== rollouts

rollout_app = _group("Rollout bundles (content is untrusted trial output).")


_LIST_PAGE = 5000


_ATTEMPT_OPTION = (
    "Read the bundle of this attempt (default: the committed one, else the newest ended attempt's)."
)


@rollout_app.command("follow")
def rollout_follow(
    ctx: typer.Context,
    campaign: Annotated[str | None, typer.Option(help="Only this campaign's trials.")] = None,
    after_seq: Annotated[
        int, typer.Option(min=0, help="Resume after this seq, the last change you handled (default: all).")
    ] = 0,
    until_idle: Annotated[
        bool, typer.Option("--until-idle", help="Stop once caught up instead of waiting for more.")
    ] = False,
    timeout: Annotated[float, typer.Option(min=0, max=55, help="Long-poll timeout per request.")] = 30,
) -> None:
    """Stream verified rollouts as JSON lines, for a trainer to consume.

    One line per change: "rollout" when a trial's verdict is ratified GENUINE_* (with its reward,
    arm, task, policy version and bundle), "retract" when a trial that counted no longer does (a later
    VOID or STALE, or an audit that changes its verdict). Each line has the seq of the event that
    caused it: store the last one you handled and pass it as --after-seq to resume without
    duplicates."""
    from nacra.control.rollouts import follow_rollouts

    api = state(ctx).api()
    last = after_seq
    try:
        for change in follow_rollouts(
            api, campaign=campaign, after_seq=after_seq, timeout_s=timeout, until_idle=until_idle
        ):
            echo_json_text(json.dumps(change.as_json(), ensure_ascii=False))
            last = change.seq
    except KeyboardInterrupt:
        echo(f"stopped; resume with --after-seq {last}", err=True)


@rollout_app.command("ls")
def rollout_ls(
    ctx: typer.Context,
    trial: str,
    prefix: Annotated[str, typer.Option(help="Only paths under this prefix.")] = "",
    attempt: Annotated[int | None, typer.Option(min=1, help=_ATTEMPT_OPTION)] = None,
) -> None:
    """List the files in a trial's bundle."""
    st = state(ctx)
    api = st.api()
    entries = []
    while True:
        page = api.rollout_list(trial, prefix=prefix, offset=len(entries), limit=_LIST_PAGE, attempt=attempt)
        entries += page
        if not page:  # the server may cap pages below _LIST_PAGE (limits.rollout_list_max)
            break
    if st.json:
        echo_json(entries)
        return
    echo_table(
        ["path", "size", "storage", "digest"],
        [[e.path, e.size, e.storage.value, short(e.digest)] for e in entries],
    )


def _chunk_bytes(chunk: RolloutChunk) -> bytes:
    return base64.b64decode(chunk.data) if chunk.encoding == "base64" else chunk.data.encode("utf-8")


_READ_CHUNK = 65536
"""Bytes ``rollout read`` asks for per request by default (the default ``limits.rollout_read_max_bytes``)."""
_READ_CHUNK_ALL = 8 << 20
"""Bytes ``rollout read --all``/``--out`` asks for per request unless ``--limit`` is given: the
server returns at most ``limits.rollout_read_max_bytes``, so a raised limit means fewer requests."""


@rollout_app.command("read")
def rollout_read(
    ctx: typer.Context,
    trial: str,
    path: str,
    offset: Annotated[int, typer.Option(min=0)] = 0,
    limit: Annotated[
        int | None,
        typer.Option(
            min=1,
            max=_READ_CHUNK_ALL,
            help="Bytes per request (the server returns at most its limits.rollout_read_max_bytes, 64 KiB "
            "by default). Default: 64 KiB; with --all or --out, as many as the server allows.",
        ),
    ] = None,
    all_: Annotated[bool, typer.Option("--all", help="Read to the end of the file.")] = False,
    out: Annotated[Path | None, typer.Option(help="Write the bytes to this file.")] = None,
    attempt: Annotated[int | None, typer.Option(min=1, help=_ATTEMPT_OPTION)] = None,
) -> None:
    """Read a file from a trial's bundle (untrusted content).

    On a terminal, control characters are shown escaped; a redirect, a pipe or --out gets the exact
    bytes."""
    st = state(ctx)
    api = st.api()
    chunks: list[RolloutChunk] = []
    position = offset
    if limit is None:
        limit = _READ_CHUNK_ALL if all_ or out is not None else _READ_CHUNK
    while True:
        chunk = api.rollout_read(trial, path, offset=position, limit=limit, attempt=attempt)
        chunks.append(chunk)
        read = len(_chunk_bytes(chunk))
        position += read
        if chunk.eof or read == 0 or not (all_ or out is not None):
            break
    data = b"".join(_chunk_bytes(c) for c in chunks)
    whole = offset == 0 and chunks[-1].eof
    if whole and chunks[-1].digest and digest_bytes(data) != chunks[-1].digest:
        # Every chunk was read: the bytes must hash to the member digest of the verified index.
        raise Conflict(
            f"{trial}:{path} does not match its digest {chunks[-1].digest} (the stored copy is corrupt; "
            f"ask an owner to run `nacra store verify --trial {trial} --deep`, which re-hashes it and "
            "records the issue)",
            current=digest_bytes(data),
            expected=chunks[-1].digest,
            fix=f"ask an owner to run `nacra store verify --trial {trial} --deep` (it records the issue, "
            "which brief then shows); reading again returns the same corrupt copy",
        )
    if st.json:
        echo_json(chunks if len(chunks) > 1 else chunks[0])
        return
    if out is not None:
        out.write_bytes(data)
        echo(f"wrote {len(data)} bytes to {out}", err=True)
        return
    echo(f"untrusted content from {trial}:{path} ({len(data)} bytes)", err=True)
    if sys.stdout.isatty():
        _echo_untrusted_bytes(data)
        return
    sys.stdout.buffer.write(data)  # redirected or piped: the exact bytes
    sys.stdout.flush()


def _echo_untrusted_bytes(data: bytes) -> None:
    """Trial output on a terminal: control, bidirectional and tag characters (and bytes that are
    not UTF-8) shown as escapes, so the output cannot drive the terminal; --out or a redirect writes
    the exact bytes."""
    text = data.decode("utf-8", "backslashreplace")
    shown = safe_text(text)
    if shown != text:
        echo(
            "note: control characters are shown escaped; --out FILE or a redirect writes the exact bytes",
            err=True,
        )
    sys.stdout.write(shown)
    if shown and not shown.endswith("\n"):
        sys.stdout.write("\n")  # keep the prompt (and the next message) on its own line
    sys.stdout.flush()


# ================================================================================== verdicts

verdict_app = _group("Verdicts: agents and auditors propose, humans ratify.")


@verdict_app.command("propose")
def verdict_propose(
    ctx: typer.Context,
    trial: str,
    verdict: Verdict,
    reason: Annotated[str | None, typer.Option(help="Required for VOID and INFRA.")] = None,
    evidence: Annotated[list[str] | None, typer.Option(help="Evidence reference (repeatable).")] = None,
    decision: Annotated[str | None, typer.Option(help="Ratified decision D-n, where needed.")] = None,
    supersedes: Annotated[
        Verdict | None,
        typer.Option(help="Verdict of another principal's open proposal this one replaces."),
    ] = None,
    op_id: OpIdOpt = None,
) -> None:
    """Propose a verdict for a trial.

    Exits 1 when the result is a replay of an earlier run whose proposal is still open (nothing
    changed)."""
    st = state(ctx)
    api = st.api()
    ev = evidence or []
    parts: tuple[Any, ...] = (trial, verdict.value, reason, ev, decision)
    if supersedes is not None:
        parts += (supersedes.value,)
    result = fresh_op(
        api,
        op_id,
        "verdict.propose",
        parts,
        lambda key: api.verdict_propose(
            trial, verdict, op_id=key, reason=reason, evidence=ev, decision=decision, supersedes=supersedes
        ),
    )
    r = result.result
    if result.replayed:
        exit_replayed(st, result, f"an earlier run with this op_id proposed {r.verdict.value} for {trial}")
    done(
        st,
        result,
        f"proposed {r.verdict.value} for {trial}"
        + (f" ({safe_text(r.reason, multiline=False)})" if r.reason else ""),
    )


def _no_proposal_to_ratify(st: CliState, trial: Any, verdict: Verdict | None) -> None:
    """``verdict ratify`` of a trial with no open proposal. Its verdict already ratified as
    ``verdict`` (a rerun after a lost answer: the proposal is gone, so the derived op_id no longer
    reaches the server's replay) is reported, exit 0; another ratified verdict is a ``conflict``; a
    trial whose verdict is still PENDING needs a proposal first, unless the proposal would be refused
    (``core.verdict.evidence``: a trial cancelled before it produced an outcome takes no verdict, and
    a GENUINE verdict needs a committed outcome), which is said instead, with propose's own fix."""
    if trial.verdict is not Verdict.PENDING and (verdict is None or verdict is trial.verdict):
        by = f" by {label(trial.verdict_by)}" if trial.verdict_by is not None else ""
        reward = "" if trial.reward is None else f" reward {trial.reward}"
        if st.json:
            echo_json(
                {
                    "trial": trial.id,
                    "already_ratified": True,
                    "verdict": trial.verdict,
                    "verdict_by": trial.verdict_by,
                    "reward": trial.reward,
                }
            )
            return
        echo(f"already ratified {trial.verdict.value} for {trial.id}{by}{reward}; nothing changed now")
        return
    if trial.verdict is not Verdict.PENDING:
        assert verdict is not None
        by = f", ratified by {label(trial.verdict_by)}" if trial.verdict_by is not None else ""
        raise Conflict(
            f"trial {trial.id} has no open proposal, and its verdict is already {trial.verdict.value}{by}, "
            f"not {verdict.value}",
            current=trial.verdict.value,
            expected=verdict.value,
            fix=_overturn_fix(trial, verdict),
        )
    _no_verdict_to_propose(st.api(), trial, verdict)
    raise InvalidRequest(
        f"trial {trial.id} has no verdict proposal to ratify",
        fix=f"propose one first (nacra verdict propose {trial.id} <VERDICT> --reason <why>), then ratify "
        f"it; nacra trials get {trial.id} shows its state and verdict",
    )


def _no_verdict_to_propose(api: Any, trial: Any, verdict: Verdict | None) -> None:
    """Refuse ``verdict ratify`` of a trial that has no proposal and could not get the one it needs
    (what ``core.verdict.evidence`` refuses at propose), so its fix is propose's own, not 'propose
    one first': a trial cancelled before it produced an outcome takes no verdict at all, and a
    GENUINE ``verdict`` needs a committed outcome (one still in progress: once it commits; one that
    ended without one: after a retry or a re-apply runs it). A cancelled trial that a
    ``campaign.decided`` event lists was cancelled by ``stop_when``: a re-apply plans no trial of
    its decided task, so the fix says the task is decided instead."""
    shows = f"nacra trials get {trial.id} shows its state"
    campaign = f"campaign {trial.spec.campaign}" if trial.spec.campaign else "its campaign"
    ran = trial.outcome is not None or any(a.outcome is not None for a in trial.history)
    if trial.state is TrialState.CANCELLED and not ran:
        message = (
            f"trial {trial.id} has no verdict proposal to ratify, and none can be made: it was cancelled "
            "before it produced an outcome, so it takes no verdict (core.verdict.evidence)"
        )
        decided = _newest_event(
            api,
            "campaign.decided",
            lambda event: trial.id in (event.data.get("cancelled") or []),
        )
        if decided is not None:  # a re-apply plans no trial of a decided task: there is nothing to run
            task = safe_text(decided.data.get("task") or trial.spec.task, multiline=False)
            raise InvalidRequest(
                message,
                fix=f"nothing to judge: task {task} is decided by stop_when (campaign.decided, seq "
                f"{decided.seq}); its other trials carry the verdicts; {shows}",
            )
        raise InvalidRequest(
            message,
            fix=f"nothing to judge: re-apply {campaign} to run its key again (nacra campaign apply "
            f"<campaign.yaml> --apply), then judge the trial that runs; {shows}",
        )
    committed = trial.state is TrialState.COMMITTED and trial.outcome is not None
    if verdict is None or not verdict.carries_reward or committed:
        return
    message = (
        f"trial {trial.id} has no verdict proposal to ratify, and {with_article(verdict.value)} verdict "
        f"cannot be proposed for it yet: it is {trial.state.value}, and a GENUINE verdict needs a committed "
        "outcome (core.verdict.evidence)"
    )
    propose = f"nacra verdict propose {trial.id} {verdict.value} --reason <why>"
    if trial.state not in TERMINAL_TRIAL_STATES:
        raise InvalidRequest(
            message, fix=f"wait until it commits, then propose ({propose}) and ratify its verdict; {shows}"
        )
    raise InvalidRequest(
        message,
        fix=f"retry the trial (nacra trials retry {trial.id}) or re-apply {campaign} so it runs, then "
        f"judge the outcome it commits; {shows}",
    )


def _overturn_fix(trial: Any, verdict: Verdict) -> str:
    """How to change a ratified verdict to ``verdict``: the whole path, a ratified decision first
    where the verdict transitions need one (``VERDICT_TRANSITIONS``), or the verdicts it can change
    to when this change is not one of them."""
    shows = f"nacra trials get {trial.id} shows its verdict"
    edges = VERDICT_TRANSITIONS.get(trial.verdict, {})
    if verdict not in edges:
        allowed = ", ".join(v.value for v in edges) or "none"
        return f"{with_article(trial.verdict.value)} verdict can only change to: {allowed}; {shows}"
    propose = f"nacra verdict propose {trial.id} {verdict.value} --reason <why>"
    ratify = f"nacra verdict ratify {trial.id} --verdict {verdict.value}"
    if not edges[verdict]:
        return (
            f"to change it, propose {verdict.value} first ({propose}), then ratify that ({ratify}); {shows}"
        )
    scope = f"campaign:{trial.spec.campaign}" if trial.spec.campaign else f"task:{trial.spec.task}"
    return (
        f"{trial.verdict.value} -> {verdict.value} needs a ratified decision: nacra decision propose "
        f"'<why>' --scope {scope}, then nacra decision ratify D-n, then {propose} --decision D-n, then "
        f"{ratify} --decision D-n; {shows}"
    )


def _describe_proposal(record: Any) -> str:
    cited = f"  decision {record.decision}" if record.decision else ""
    return (
        f"open proposal: {record.verdict.value} by {label(record.proposed_by)}"
        f"  reason {safe_text(record.reason or '-', multiline=False)}{cited}"
    )


@verdict_app.command("ratify")
def verdict_ratify(
    ctx: typer.Context,
    trial: str,
    verdict: Annotated[
        Verdict | None,
        typer.Option(help="The verdict you ratify; must equal the open proposal's (asked for if omitted)."),
    ] = None,
    decision: Annotated[str | None, typer.Option(help="Ratified decision D-n, where needed.")] = None,
    op_id: OpIdOpt = None,
) -> None:
    """Ratify the trial's open proposal (human owners only).

    Refused when the proposal is not --verdict, or changed since it was read. A PENDING proposal (a
    timeout or error outcome) has no verdict yet: propose one first with `verdict propose <trial>
    <VERDICT> --supersedes PENDING`. Run again after the trial was ratified with --verdict (say,
    after a lost answer), it reports the ratified verdict and exits 0 without asking the server."""
    st = state(ctx)
    api = st.api()
    found = api.trial_get(trial)
    proposal = found.proposal
    unready = proposal is None or proposal.verdict is Verdict.PENDING
    # only humans ratify: an agent session's request is sent, so the server answers
    # core.principal.human_only, instead of advising a proposal the agent could never ratify
    as_agent = op_id is None and unready and api.whoami().is_agent
    if as_agent:
        verdict = verdict or (proposal.verdict if proposal is not None else found.verdict)
    elif proposal is None and op_id is None:
        _no_proposal_to_ratify(st, found, verdict)
        return
    if proposal is not None and proposal.verdict is Verdict.PENDING and not as_agent:
        # a PENDING proposal (a timeout or error outcome) has no verdict to ratify: the server refuses
        # both PENDING -> PENDING and a --verdict that differs from the open proposal
        echo(_describe_proposal(proposal), err=True)
        raise InvalidRequest(
            f"the open proposal for {trial} is PENDING (no verdict yet): propose a verdict first, then "
            "ratify it",
            field="verdict",
            fix=f"nacra verdict propose {trial} <VERDICT> --reason <why> --supersedes PENDING, then "
            f"nacra verdict ratify {trial} --verdict <VERDICT>",
        )
    if verdict is None:
        if proposal is None:
            raise InvalidRequest("pass --verdict with --op-id")
        echo(_describe_proposal(proposal), err=True)
        if not sys.stdin.isatty():
            raise InvalidRequest(
                f"pass --verdict {proposal.verdict.value} to ratify this proposal", field="verdict"
            )
        verdict = Verdict(typer.prompt("verdict to ratify", default=proposal.verdict.value).strip().upper())
    proposal_key = digest_json(proposal.model_dump(mode="json")) if proposal is not None else None
    result = fresh_op(
        api,
        op_id,
        "verdict.ratify",
        (trial, proposal_key, decision, verdict.value),
        lambda key: api.verdict_ratify(trial, verdict, op_id=key, decision=decision, proposal=proposal_key),
    )
    r = result.result
    reward = "" if r.reward is None else f" reward {r.reward}"
    done(st, result, f"ratified {r.verdict.value} for {trial}{reward}")


# ================================================================================= decisions

decision_app = _group("Decisions D-n: proposed by anyone, ratified by human owners.")


@decision_app.command("propose")
def decision_propose(
    ctx: typer.Context,
    text: str,
    scope: Annotated[str, typer.Option(help="global, campaign:<name> or task:<name>.")] = "global",
    link: Annotated[list[str] | None, typer.Option(help="policy:<n>, trial:<id>, task:<n>, D-n.")] = None,
    supersedes: Annotated[str | None, typer.Option(help="Decision D-n this replaces.")] = None,
    op_id: OpIdOpt = None,
) -> None:
    """Propose a decision."""
    st = state(ctx)
    api = st.api()
    links = link or []
    result = fresh_op(
        api,
        op_id,
        "decision.propose",
        (text, scope, links, supersedes),
        lambda key: api.decision_propose(text, op_id=key, scope=scope, links=links, supersedes=supersedes),
    )
    done(st, result, f"proposed {result.result.id}")


@decision_app.command("ratify")
def decision_ratify(
    ctx: typer.Context,
    decision: str,
    reject: Annotated[bool, typer.Option("--reject", help="Reject instead of ratifying.")] = False,
    op_id: OpIdOpt = None,
) -> None:
    """Ratify (or reject) a proposed decision (human owners only)."""
    st = state(ctx)
    api = st.api()
    result = fresh_op(
        api,
        op_id,
        "decision.ratify",
        (decision, not reject),
        lambda key: api.decision_ratify(decision, op_id=key, accept=not reject),
    )
    done(st, result, f"{decision}: {result.result.state.value}")


@decision_app.command("list")
def decision_list(
    ctx: typer.Context,
    state_: Annotated[str | None, typer.Option("--state", help="proposed, ratified, rejected, ...")] = None,
    scope: Annotated[str | None, typer.Option(help="Only this scope.")] = None,
) -> None:
    """List decisions."""
    st = state(ctx)
    decisions = st.api().decision_list(state=state_, scope=scope)
    if st.json:
        echo_json(decisions)
        return
    echo_table(
        ["id", "state", "scope", "proposed_by", "ratified_by", "text"],
        [
            [d.id, d.state.value, d.scope, label(d.proposed_by), label(d.ratified_by), d.text[:60]]
            for d in decisions
        ],
    )


# ================================================================================== policies

policy_app = _group("User-written CEL policies.")


def _put_policy(
    api: Any,
    file: Path,
    *,
    name: str | None,
    hook: PolicyHook | None,
    description: str | None,
    fix: str | None,
    decisions: list[str] | None,
    if_version: int | None,
    op_id: str | None,
) -> Mutation[Any]:
    """``policy_put`` of one file, parsed like ``policies/<name>.cel`` on the control host (same source,
    same hash, multi-line description and fix joined). A CEL parse error gives the line in the file."""
    from nacra.policy.files import locate_in_file, parse_policy_text, refuse_raw_characters

    try:
        text = file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InvalidRequest(f"cannot read {file}: {exc}") from None
    try:
        parsed = parse_policy_text(name or file.stem, text, hook=hook)
    except InvalidRequest as exc:
        if hook is None and "header line" in exc.message:
            raise InvalidRequest(f"{file.name}: no '// hook:' header; pass --hook") from None
        raise
    # what the server refuses (R5 C04), refused here with the position in the file
    refuse_raw_characters(parsed.source, text, what=f"the CEL of {file.name}", field="source")
    desc = parsed.description if description is None else description
    the_fix = parsed.fix if fix is None else fix
    links = parsed.decisions if decisions is None else decisions
    # fresh_op: a put recorded for this content holds only while the policy is the version it wrote,
    # so re-putting earlier content after a newer version (a revert) is sent again, not replayed
    parts = (parsed.name, parsed.hook.value, parsed.hash, desc, the_fix, links, if_version)
    try:
        return fresh_op(
            api,
            op_id,
            "policy.put",
            parts,
            lambda key: api.policy_put(
                parsed.name,
                parsed.hook,
                parsed.source,
                op_id=key,
                description=desc,
                fix=the_fix,
                decisions=links,
                if_version=if_version,
            ),
        )
    except InvalidRequest as exc:  # the server counts lines from the expression, after the header
        raise locate_in_file(exc, file.name, text) from None


@policy_app.command("put")
def policy_put(
    ctx: typer.Context,
    files: Annotated[
        list[Path],
        typer.Argument(help="policies/<name>.cel files (one or more).", exists=True, dir_okay=False),
    ],
    name: Annotated[str | None, typer.Option(help="Policy name (default: file stem; one file).")] = None,
    hook: Annotated[
        PolicyHook | None, typer.Option(help="Hook, if the file has no '// hook:' header.")
    ] = None,
    description: Annotated[str | None, typer.Option(help="Default: '// description:' header.")] = None,
    fix: Annotated[str | None, typer.Option(help="Default: '// fix:' header.")] = None,
    decision: Annotated[list[str] | None, typer.Option(help="Linked decision D-n (repeatable).")] = None,
    if_version: Annotated[int | None, typer.Option(help="Current version when replacing a policy.")] = None,
    op_id: OpIdOpt = None,
) -> None:
    """Create or replace policies from .cel files (the name is the file stem, metadata the header)."""
    st = state(ctx)
    single = len(files) == 1
    overrides = (name, hook, description, fix, decision, if_version, op_id)
    if not single and any(v is not None for v in overrides):
        raise InvalidRequest(
            "--name, --hook, --description, --fix, --decision, --if-version and --op-id apply to one "
            "file at a time"
        )
    api = st.api()
    results: list[Mutation[Any]] = []
    failed = 0
    for file in files:
        try:
            result = _put_policy(
                api,
                file,
                name=name,
                hook=hook,
                description=description,
                fix=fix,
                decisions=decision,
                if_version=if_version,
                op_id=op_id,
            )
        except NacraError as exc:
            if single:
                raise
            echo(f"{file}:", err=True)
            echo_error(exc)
            failed += 1
            continue
        p = result.result
        line = f"policy {p.name} ({p.hook.value}) version {p.version} {short(p.hash)}"
        if single or not st.json:
            done(st, result, line)
        else:
            echo_mutation_notes(result)
        results.append(result)
    if st.json and not single:
        echo_json(results)
    if failed:
        raise typer.Exit(1)


@policy_app.command("sync")
def policy_sync(
    ctx: typer.Context,
    adopt: Annotated[
        list[str] | None,
        typer.Option(
            "--adopt",
            metavar="NAME",
            help="Record policies/NAME.cel even though NAME was last set through the API (repeatable).",
        ),
    ] = None,
) -> None:
    """Re-read policies/*.cel in the control plane's home now (human owners; also done at start).

    A changed file whose policy was last set through the API (policy put) is not applied, only
    reported: --adopt NAME records that file over the API version."""
    st = state(ctx)
    result = st.api().policy_sync(adopt=adopt or [])
    if st.json:
        echo_json(result)
    else:
        echo(f"recorded: {', '.join(result.recorded) or 'nothing new'}")
        for file_name, problem in sorted(result.errors.items()):
            echo(f"not loaded: {file_name}: {problem}", err=True)
        for file_name, reason in sorted(result.ignored.items()):
            echo(f"not applied: {file_name}: {reason}", err=True)
    if result.errors:
        raise typer.Exit(1)


@policy_app.command("show")
def policy_show(ctx: typer.Context, name: Annotated[str, typer.Argument(metavar="NAME")]) -> None:
    """Print a policy in force as a policies/NAME.cel file.

    Hook, description, fix and decision headers, then the CEL, so `nacra policy show NAME >
    NAME.cel`, a review, and `nacra policy put NAME.cel --if-version N` put the same content again.

    Control, bidirectional and tag characters (ESC, U+202E, ...) in the CEL are written as CEL
    escapes (\\u001b, \\u202e), which mean the same inside string literals: putting such a file
    again records the same logic under another source hash. The description and fix are one header
    line each, plain text: their line breaks become spaces and such characters the text of their
    escape, so putting the file again stores that one-line text as the description or fix (the CEL
    and its hash are unchanged). A header line and a note on stderr say which applies."""
    from nacra.policy.files import format_policy_file

    st = state(ctx)
    found = next((p for p in st.api().policy_list() if p.name == name), None)
    if found is None:
        raise NotFound("policy", name, fix="check the policy name: `nacra policy list` lists the policies")
    if st.json:
        echo_json(found)
        return
    # one header line each (parsing joins the lines of a header anyway)
    description, in_description = cel_safe_comment(" ".join(found.description.split()))
    fix, in_fix = cel_safe_comment(" ".join(found.fix.split()))
    source, in_source = cel_safe_source(found.source)
    tidy = found.model_copy(update={"description": description, "fix": fix, "source": source})
    # which header texts this file does not hold as stored: escaped characters, or whitespace
    # (line breaks, runs of spaces) joined into single spaces
    rewritten = [
        field
        for field, shown, stored in (("description", description, found.description), ("fix", fix, found.fix))
        if shown != stored
    ]
    headers = " and ".join(rewritten)
    lines = [f"// version {found.version}: pass --if-version {found.version} to put it again"]
    if in_source:
        lines.append(
            f"// {in_source} control or bidirectional character(s) of the CEL are written as CEL escapes "
            "(\\u001b, \\u202e): the same logic as the policy in force, under another source hash"
        )
    if rewritten:
        escaped = in_description + in_fix
        changes = (
            [f"{escaped} control or bidirectional character(s) as the text of their escape"]
            if escaped
            else []
        )
        if any(" ".join(t.split()) != t for t in (found.description, found.fix)):
            changes.append("line breaks and runs of whitespace as single spaces")
        unchanged = "" if in_source else " (the CEL and its source hash are unchanged)"
        lines.append(
            f"// the {headers} below: {', '.join(changes)}; putting this file again stores this one-line "
            f"text as the {headers}{unchanged}"
        )
    # color=True: click strips nothing, so a redirect gets exactly what a terminal shows
    typer.echo("\n".join(lines) + "\n" + format_policy_file(tidy), nl=False, color=True)
    if in_source:
        echo(
            f"note: policy {name}'s CEL holds {in_source} control or bidirectional character(s); they are "
            "shown as CEL escapes (the same logic; putting this text again records another source hash)",
            err=True,
        )
    if rewritten:
        echo(
            f"note: policy {name}'s {headers} are shown as one escaped line; putting this text again "
            f"stores that text{unchanged}",
            err=True,
        )


@policy_app.command("list")
def policy_list(ctx: typer.Context) -> None:
    """List policies."""
    st = state(ctx)
    policies = st.api().policy_list()
    if st.json:
        echo_json(policies)
        return
    echo_table(
        ["policy", "hook", "version", "hash", "updated_by", "description"],
        [
            [p.name, p.hook.value, p.version, short(p.hash), label(p.updated_by), p.description]
            for p in policies
        ],
    )


# ===================================================================================== hosts

host_app = _group("Worker hosts: list (state, last contact, slots), drain, resume, forget.")


@host_app.command("list")
def host_list(ctx: typer.Context) -> None:
    """List hosts with their state, last contact, slots and running trials.

    A host not heard from for leases.host_offline_s is offline until its worker calls again."""
    st = state(ctx)
    api = st.api()
    hosts = api.host_list()
    if st.json:
        echo_json(hosts)
        return
    active: dict[str, int] = {}
    for trial_state in ("leased", "running", "uploading"):
        after: str | None = None
        while page := api.trial_list(state=trial_state, limit=1000, after=after):  # the server caps pages
            for t in page:
                if t.host:
                    active[t.host] = active.get(t.host, 0) + 1
            after = page[-1].id
    echo_table(
        ["name", "host", "state", "last_seen", "slots", "active", "user", "accepts"],
        [
            [
                h.name,
                h.id,
                _host_state(h),
                ts(h.last_seen),
                h.slots,
                active.get(h.id, 0),
                h.registered_by.user if h.registered_by else "-",
                ",".join(h.accepts) or "-",
            ]
            for h in hosts
        ],
    )


def _host_state(host: Host) -> str:
    """A host's state; an offline host that is also drained says so (it stays drained when its
    worker calls again)."""
    if host.state is HostState.OFFLINE and host.drained:
        return "offline (drained)"
    return host.state.value


HOST_OWNER_GATE = "a controller or owner token of the host's user, or a human owner"
"""Who may drain, resume or forget a host (the routes' role gate, then ``core.host.owner``)."""


def _find_host(st: CliState, ref: str, action: str) -> Host:
    """The host ``ref`` names (its id or name), resolved through ``host_list``. That read comes
    before the ``action`` route (drain, resume, forget), so its role gate would answer first: a
    token whose role may not list hosts (a worker token) is refused with ``action``'s own gate
    instead of the roles that may list hosts, most of which may not ``action`` a host either."""
    try:
        hosts = st.api().host_list()
    except Forbidden as exc:
        role = exc.details.get("role")
        raise Forbidden(
            f"role {role!r} may not {action} a host" if role else f"this token may not {action} a host",
            role=role,
            required=[Role.CONTROLLER.value, Role.OWNER.value],
            fix=f"host {action} needs {HOST_OWNER_GATE}",
        ) from None
    for host in hosts:
        if ref in (host.id, host.name):
            return host
    raise NotFound("host", ref)


@host_app.command("drain")
def host_drain(
    ctx: typer.Context, host: Annotated[str, typer.Argument(help="Host id or name.")], op_id: OpIdOpt = None
) -> None:
    """Give a host no new trials (running trials finish).

    Your own hosts, with a controller or owner token (never a worker token); a human owner: any
    host."""
    st = state(ctx)
    found = _find_host(st, host, "drain")
    api = st.api()
    result = fresh_op(
        api,
        op_id,
        "host.drain",
        (found.id, found.version),
        lambda key: api.host_drain(found.id, op_id=key),
    )
    done(st, result, f"host {found.name} is {_host_state(result.result)}")


@host_app.command("resume")
def host_resume(
    ctx: typer.Context, host: Annotated[str, typer.Argument(help="Host id or name.")], op_id: OpIdOpt = None
) -> None:
    """Undo a drain: the host gets new trials again (an offline host once its worker calls).

    Your own hosts, with a controller or owner token (never a worker token); a human owner: any
    host."""
    st = state(ctx)
    found = _find_host(st, host, "resume")
    api = st.api()
    result = fresh_op(
        api,
        op_id,
        "host.resume",
        (found.id, found.version),
        lambda key: api.host_resume(found.id, op_id=key),
    )
    done(st, result, f"host {found.name} is {_host_state(result.result)}")


@host_app.command("forget")
def host_forget(
    ctx: typer.Context, host: Annotated[str, typer.Argument(help="Host id or name.")], op_id: OpIdOpt = None
) -> None:
    """Forget an offline host whose worker is gone for good: it leaves host list and brief.

    Only an offline host with no trial leased, running or uploading on it; your own hosts, with a
    controller or owner token (never a worker token), a human owner: any host. Its worker registers
    it again (as a new host) if it ever calls. Run again after the
    host was forgotten (say, after a lost answer), it reports that and exits 0."""
    st = state(ctx)
    api = st.api()
    try:
        found = _find_host(st, host, "forget")
    except NotFound:
        forgotten = _forgotten_host(api, host)
        if forgotten is None:
            raise
        _already_forgotten(st, api, forgotten)
        return
    result = api.host_forget(found.id, op_id=op(op_id, "host.forget", found.id, found.version))
    done(
        st,
        result,
        f"forgot host {found.name} ({found.id}): host list and brief no longer show it; its worker "
        "registers it again, as a new host, if it calls",
    )


FORGOTTEN_SCAN_PAGES = 40
"""How many pages of events of one kind :func:`_newest_event` reads at most (500 events each, newest
first); it stops earlier at the start of the log."""

_SCAN_WINDOW = 4096
"""The span of sequence numbers :func:`_newest_event` reads first, back from the newest event of the
kind; each older span is twice the one before."""


def _forgotten_host(api: Any, ref: str) -> Any | None:
    """The newest ``host.forgotten`` event of a host that ``ref`` names (its id, or its name), read
    from the event log; ``None`` when there is none. A rerun of ``host forget`` after it succeeded
    (a lost answer) no longer finds the host in ``host_list``, and its derived op_id keys on the
    host's version, which the event does not keep, so the rerun is answered from the event instead
    of the server's replay."""
    return _newest_event(
        api,
        "host.forgotten",
        lambda event: ref in (event.subject, event.data.get("host"), event.data.get("name")),
    )


def _newest_event(api: Any, kind: str, match: Callable[[Any], bool]) -> Any | None:
    """The newest event of ``kind`` that ``match`` accepts, read from the event log newest first (at
    most :data:`FORGOTTEN_SCAN_PAGES` pages); ``None`` when there is none or the log cannot be read
    (best effort: the caller's own answer says what is known). The log pages forward only, so this
    finds the newest event of the kind with one-event reads first (:func:`_last_seq`), then reads
    spans of sequence numbers backwards from it: on a large home the event sought is usually among
    the newest, which a forward scan of the oldest pages missed (round 8 review)."""
    try:
        newest = _last_seq(api, kind)
        if newest is None:
            return None
        pages, width, hi = 0, _SCAN_WINDOW, newest
        while hi > 0 and pages < FORGOTTEN_SCAN_PAGES:
            lo, found, since = max(0, hi - width), None, max(0, hi - width)
            while pages < FORGOTTEN_SCAN_PAGES:
                page = api.events_wait(since, kinds=[kind], timeout_s=0, limit=500)
                pages += 1
                inside = [event for event in page.events if event.seq <= hi]
                for event in inside:
                    if match(event):
                        found = event
                if len(inside) < 500 or page.next_seq <= since:
                    break
                since = page.next_seq
            if found is not None:
                return found
            hi, width = lo, width * 2
    except NacraError:
        return None
    return None


def _last_seq(api: Any, kind: str) -> int | None:
    """The sequence number of the newest event of ``kind`` (``None``: there is none), found with
    one-event reads: a galloping search for a sequence number with no event of the kind after it,
    then a bisection (about two reads per bit of the log's length)."""

    def after(seq: int) -> int | None:
        page = api.events_wait(seq, kinds=[kind], timeout_s=0, limit=1)
        later = [event.seq for event in page.events if event.seq > seq]
        return min(later) if later else None

    lo = after(0)
    if lo is None:
        return None
    step = 1024
    while True:  # lo is the seq of an event of the kind; find hi with none after it
        probe = after(lo + step)
        if probe is None:
            hi = lo + step
            break
        lo, step = probe, step * 2
    while True:  # the newest is in [lo, hi]: lo is one, none is after hi
        mid = (lo + hi) // 2
        found = after(mid)
        if found is None:
            if mid <= lo:
                return lo
            hi = mid
        elif found > lo:
            lo = found
        else:  # found == lo would mean mid < lo, which the bisection never asks
            return lo


def _already_forgotten(st: CliState, api: Any, event: Any) -> None:
    """Report a host that ``host forget`` finds already forgotten (``event`` is its
    ``host.forgotten``): exit 0 when the caller could have forgotten it (the host's registering
    user, ``registered_by`` in the event, or a human owner), and ``--json`` prints ``{host, name,
    already_forgotten, seq, forgotten_at, forgotten_by}``. Any other caller is refused as the
    route would have refused it (``policy_denied``, rule ``core.host.owner``, exit 1): someone
    else's forget is not this caller's success."""
    host_id = str(event.data.get("host") or event.subject)
    name = str(event.data.get("name") or host_id)
    me = api.whoami()
    owner = event.data.get("registered_by")
    if not (owner == me.user or (me.role is Role.OWNER and me.is_human)):
        raise PolicyDenied(
            "core.host.owner",
            f"nothing to do: the host is already forgotten (host forget needs {HOST_OWNER_GATE})",
            f"host {name!r} ({host_id}) was forgotten by {event.principal.label} (seq {event.seq}); "
            "you could not forget it" + (f": it was registered by {owner!r}" if owner else ""),
        )
    if st.json:
        echo_json(
            {
                "host": host_id,
                "name": name,
                "already_forgotten": True,
                "seq": event.seq,
                "forgotten_at": format_ts(event.ts),
                "forgotten_by": event.principal,
            }
        )
        return
    echo(
        f"host {safe_text(name, multiline=False)} ({safe_text(host_id, multiline=False)}) was already "
        f"forgotten (seq {event.seq}, by {label(event.principal)}); nothing changed now"
    )


# ================================================================================== accounts

account_app = _group("Your own accounts (credential references, never values).")


@account_app.command("add")
def account_add(
    ctx: typer.Context,
    name: str,
    provider: Annotated[ProviderKind, typer.Option(help="Account kind.")],
    env: Annotated[str | None, typer.Option(help="Credential is this env var on the worker host.")] = None,
    file: Annotated[str | None, typer.Option(help="Credential is this file on the worker host.")] = None,
    keyring: Annotated[
        str | None, typer.Option(help="Credential is this keychain item service/item.")
    ] = None,
    inject_env: Annotated[str | None, typer.Option(help="Expose to the trial as this env var.")] = None,
    inject_file: Annotated[str | None, typer.Option(help="Expose as this file (relative path).")] = None,
    writeback: Annotated[bool, typer.Option(help="Write a refreshed file back after the trial.")] = False,
    base_url: Annotated[str | None, typer.Option(help="Endpoint for openai-compatible providers.")] = None,
    max_concurrency: Annotated[int, typer.Option(min=1, help="Trials using it at once.")] = 1,
    identity: Annotated[str | None, typer.Option(help="Expected non-secret identity claim.")] = None,
    label_: Annotated[list[str] | None, typer.Option("--label", help="key=value (repeatable).")] = None,
    if_version: Annotated[int | None, typer.Option(help="Current version when updating.")] = None,
    op_id: OpIdOpt = None,
) -> None:
    """Register one of your accounts. Give where the credential lives: --env, --file or --keyring."""
    st = state(ctx)
    sources = [
        (CredentialSource.ENV, env),
        (CredentialSource.FILE, file),
        (CredentialSource.KEYRING, keyring),
    ]
    given = [(s, loc) for s, loc in sources if loc]
    if len(given) > 1:
        raise InvalidRequest("give at most one of --env, --file and --keyring")
    credential: CredentialRef | None = None
    if given:
        source, locator = given[0]
        if inject_env is None and inject_file is None:
            if source is CredentialSource.ENV:
                inject_env = locator
            elif source is CredentialSource.FILE:
                inject_file = Path(locator).name
            else:
                raise InvalidRequest("a keyring credential needs --inject-env or --inject-file")
        credential = CredentialRef(
            source=source,
            locator=locator,
            inject_env=inject_env,
            inject_file=inject_file,
            writeback=writeback,
        )
    api = st.api()
    account = Account(
        name=name,
        owner=api.whoami().user,
        provider=provider,
        credential=credential,
        base_url=base_url,
        max_concurrency=max_concurrency,
        identity=identity,
        labels=parse_labels(label_),
    )
    refused = account.refusal()  # refused here too: an older server would store a rewrite (round 10, C02)
    if refused is not None:
        raise refused
    result = fresh_op(  # like policy put: a revert to earlier content is sent again, not replayed
        api,
        op_id,
        "account.put",
        (account.model_dump(mode="json"), if_version),
        lambda key: api.account_put(account, op_id=key, if_version=if_version),
    )
    a = result.result
    done(st, result, f"account {a.name} ({a.provider.value}) owner {a.owner} version {a.version}")


@account_app.command("list")
def account_list(ctx: typer.Context) -> None:
    """List accounts."""
    st = state(ctx)
    accounts = st.api().account_list()
    if st.json:
        echo_json(accounts)
        return
    echo_table(
        ["account", "owner", "provider", "source", "locator", "concurrency", "enabled", "cooldown_until"],
        [
            [
                a.name,
                a.owner,
                a.provider.value,
                a.credential.source.value if a.credential else None,
                a.credential.locator if a.credential else None,
                a.max_concurrency,
                a.enabled,
                a.cooldown_until,
            ]
            for a in accounts
        ],
    )


# ============================================================================ users & tokens

user_app = _group("Users (humans; several may hold any role).")


@user_app.command("add")
def user_add(
    ctx: typer.Context,
    user_id: Annotated[str, typer.Argument(metavar="ID")],
    role: Annotated[list[UserRole], typer.Option(help="Role the user may hold (repeatable).")],
    display_name: Annotated[str, typer.Option(help="Display name.")] = "",
    op_id: OpIdOpt = None,
) -> None:
    """Add a user (owners only)."""
    st = state(ctx)
    roles = sorted({Role(r.value) for r in role}, key=lambda r: r.value)
    api = st.api()
    result = fresh_op(
        api,
        op_id,
        "user.create",
        (user_id, [r.value for r in roles], display_name),
        lambda key: api.user_create(user_id, roles, op_id=key, display_name=display_name),
    )
    done(st, result, f"user {result.result.id}: {', '.join(r.value for r in result.result.roles)}")


@user_app.command("list")
def user_list(ctx: typer.Context) -> None:
    """List users."""
    st = state(ctx)
    users = st.api().user_list()
    if st.json:
        echo_json(users)
        return
    echo_table(
        ["user", "roles", "display_name", "disabled", "created"],
        [[u.id, [r.value for r in u.roles], u.display_name, u.disabled, u.created_at] for u in users],
    )


token_app = _group("API tokens (per user; agents get sub-tokens).")


@token_app.command("create")
def token_create(
    ctx: typer.Context,
    role_: Annotated[UserRole, typer.Option("--role", help="Role the token acts with.")],
    user: Annotated[str | None, typer.Option(help="For this user (owners only; default: you).")] = None,
    agent: Annotated[str | None, typer.Option(help="Agent label: issues an agent sub-token.")] = None,
    harness: Annotated[str | None, typer.Option(help="e.g. claude-code, codex, gemini-cli.")] = None,
    ttl: Annotated[float | None, typer.Option(min=1, help="Lifetime in seconds.")] = None,
    max_concurrent_trials: Annotated[
        int | None,
        typer.Option(
            min=0, help="Trials launched with this token or tokens derived from it that may run at once."
        ),
    ] = None,
    max_usd_per_day: Annotated[
        float | None,
        typer.Option(
            min=0,
            help="New trials wait once the cost adapters reported (outcome.metrics.cost_usd) over the last "
            "24 h reaches this; best-effort: trials that report no cost are not counted.",
        ),
    ] = None,
    token_file: Annotated[
        Path | None, typer.Option(help="Write the token to this new file (0600) instead of printing it.")
    ] = None,
    op_id: OpIdOpt = None,
) -> None:
    """Issue a token. It is shown (or written) once and never stored in clear.

    Running the same command again replays the first result, which carries no token value: it exits 1
    then. A new --token-file is a new request; a token that was revoked or expired is issued anew."""
    st = state(ctx)
    role = Role(role_.value)
    target = token_file.expanduser().absolute() if token_file is not None else None
    if target is not None and target.exists():
        raise InvalidRequest(f"{target} already exists; choose a new --token-file")
    api = st.api()
    parts = (user, role.value, agent, harness, ttl, max_concurrent_trials, max_usd_per_day)
    if target is not None:
        parts = (*parts, str(target))  # a new file is a new token
    result = fresh_op(
        api,
        op_id,
        "token.create",
        parts,
        lambda key: api.token_create(
            role,
            op_id=key,
            user=user,
            agent=agent,
            harness=harness,
            ttl_s=ttl,
            max_concurrent_trials=max_concurrent_trials,
            max_usd_per_day=max_usd_per_day,
        ),
    )
    echo_mutation_notes(result)
    issued = result.result
    if issued.token is None:
        raise OpIdReused(
            result.op_id,
            f"this request already issued token {issued.info.id}; its value was shown (or written) "
            "once and cannot be shown again",
            token=issued.info.id,
            fix=f"use a new --token-file (or --op-id) to issue another token; if the value of "
            f"{issued.info.id} is lost, revoke it (nacra token revoke {issued.info.id})",
        )
    if token_file is not None:
        write_secret_file(token_file, issued.token)
        echo(f"token written to {token_file} (mode 0600)", err=True)
        result = result.model_copy(update={"result": issued.model_copy(update={"token": None})})
    if st.json:
        echo_json(result)
        return
    echo(f"token {issued.info.id} for {issued.info.user} ({issued.info.role.value})")
    if token_file is None:
        echo("store this token now; it is not shown again:", err=True)
        echo(issued.token)


@token_app.command("list")
def token_list(
    ctx: typer.Context,
    user: Annotated[str | None, typer.Option(help="Another user's tokens (owners only).")] = None,
) -> None:
    """List token metadata (never the tokens)."""
    st = state(ctx)
    tokens = st.api().token_list(user=user)
    if st.json:
        echo_json(tokens)
        return
    echo_table(
        ["token", "user", "role", "agent", "harness", "parent", "expires", "revoked"],
        [
            [t.id, t.user, t.role.value, t.agent, t.harness, t.derives_from, t.expires_at, t.revoked]
            for t in tokens
        ],
    )


@token_app.command("revoke")
def token_revoke(
    ctx: typer.Context,
    token_id: Annotated[str, typer.Argument(metavar="TOKEN_ID")],
    force: Annotated[
        bool,
        typer.Option(help="Also revoke the last active owner token (recover with `init --recover-owner`)."),
    ] = False,
    op_id: OpIdOpt = None,
) -> None:
    """Revoke a token by id (tok_...) and every token derived from it.

    Its agent sub-tokens and the tokens a capped token minted."""
    st = state(ctx)
    api = st.api()
    result = fresh_op(
        api,
        op_id,
        "token.revoke",
        (token_id,),
        lambda key: api.token_revoke(token_id, op_id=key, force=force),
    )
    done(st, result, f"revoked {result.result.id}")


# =================================================================================== journal

journal_app = _group("Durable notes and checkpoints: write them, and list them (journal list).")

JOURNAL_SCAN_PAGES = 20
"""How many pages of ``journal.checkpoint`` events :func:`newer_checkpoint` reads after a replayed
checkpoint (``limits.events_page_max`` events each); it stops earlier at the end of the log."""


def newer_checkpoint(api: Any, entry: JournalNote) -> JournalNote | None:
    """The newest checkpoint in ``entry``'s scope (its campaign, or the global journal) written after
    it by anyone but the caller's own session (another agent session of the same user, the user's
    own token, another user), read from the ``journal.checkpoint`` events after ``entry``; ``None``
    when there is none (or ``entry`` has no seq)."""
    if entry.seq is None:
        return None
    me = api.whoami()
    since, newest = entry.seq, None
    for _ in range(JOURNAL_SCAN_PAGES):
        page = api.events_wait(since, kinds=["journal.checkpoint"], timeout_s=0, limit=500)
        for event in page.events:
            try:
                note = JournalNote.model_validate({**event.data.get("note", {}), "seq": event.seq})
            except ValueError:
                continue
            mine = (note.author.user, note.author.agent_session) == (me.user, me.agent_session)
            if note.campaign == entry.campaign and not mine:
                newest = note
        if not page.events:
            break
        since = page.next_seq
    return newest


def _quote(text: str, limit: int = 200) -> str:
    """Text another principal wrote, quoted on one line: escaped, a JSON string, cut at ``limit``."""
    short_text = text if len(text) <= limit else text[:limit] + "..."
    return json.dumps(safe_text(short_text, multiline=False), ensure_ascii=False)


def journal_write(
    api: Any, kind: str, text: str, campaign: str | None, op_id: str | None, notes: list[str]
) -> Mutation[JournalNote]:
    """Append a journal note or checkpoint as ``nacra journal note|checkpoint`` does, adding what
    the human should know to ``notes`` (stderr lines).

    The op_id is derived from (campaign, text), so a resend after a lost answer replays, and the
    server reports a recorded entry stale once the same session wrote a newer one of the kind in
    the scope (A, B, then A is a new entry). Another session's entries do not count there, so the
    CLI checks a replayed checkpoint itself: when anyone but this session (the user's agent, the
    user's own token, another user) wrote a newer checkpoint in the scope since, the checkpoint is
    written again under the next key of the stale chain (``after`` the replayed entry), so a human
    who re-asserts X after reading their agent's newer Y makes X the latest again, and a rerun of
    that command replays the new entry. Notes keep (campaign, text): a duplicate note costs more
    than a duplicate checkpoint. With ``--op-id`` the replay stands, and ``notes`` names the newer
    checkpoint brief shows instead."""
    again: list[str] = []

    def call(key: str) -> Mutation[JournalNote]:
        result = api.journal_append(text, op_id=key, campaign=campaign, kind=kind)
        if kind != "checkpoint" or not result.replayed:
            return result
        newer = newer_checkpoint(api, result.result)
        if newer is None:
            return result
        when = f"seq {newer.seq}, {ts(newer.ts)}"
        by = f"{label(newer.author)} wrote a newer checkpoint ({when}): {_quote(newer.text)}"
        if op_id is not None:  # the caller chose this key: keep the replay, say what brief shows
            notes.append(
                f"note: since this checkpoint, {by}; brief shows that one: run the command without "
                "--op-id to write this checkpoint again as the latest"
            )
            return result
        first = result.result.id
        again[:] = [f"note: written again as the latest checkpoint: since your identical {first}, {by}"]
        raise OpIdReused(
            key, "a newer checkpoint by another session", stale=by, stale_result_id=result.result.id
        )

    result = fresh_op(api, op_id, f"journal.{kind}", (campaign, text), call)
    if not result.replayed:
        notes += again
    return result


def _journal(ctx: typer.Context, kind: str, text: str, campaign: str | None, op_id: str | None) -> None:
    st = state(ctx)
    notes: list[str] = []
    result = journal_write(st.api(), kind, text, campaign, op_id, notes)
    for line in notes:
        echo(line, err=True)
    done(st, result, f"{kind} {result.result.id}")


@journal_app.command("note")
def journal_note(
    ctx: typer.Context,
    text: str,
    campaign: Annotated[str | None, typer.Option(help="Campaign it is about.")] = None,
    op_id: OpIdOpt = None,
) -> None:
    """Write a journal note."""
    _journal(ctx, "note", text, campaign, op_id)


@journal_app.command("checkpoint")
def journal_checkpoint(
    ctx: typer.Context,
    text: str,
    campaign: Annotated[str | None, typer.Option(help="Campaign it is about.")] = None,
    op_id: OpIdOpt = None,
) -> None:
    """Write a checkpoint (shown in every brief until the next one)."""
    _journal(ctx, "checkpoint", text, campaign, op_id)


class JournalKind(StrEnum):
    NOTE = "note"
    CHECKPOINT = "checkpoint"


JOURNAL_LIST_PAGES = 1000
"""How many pages of journal events ``journal list`` reads at most (``limits.events_page_max`` events
each); past that it says where it stopped."""


@journal_app.command("list")
def journal_list(
    ctx: typer.Context,
    campaign: Annotated[str | None, typer.Option(help="Only this campaign's journal.")] = None,
    kind: Annotated[JournalKind | None, typer.Option(help="Only notes or only checkpoints.")] = None,
    limit: Annotated[int, typer.Option(min=1, max=10000, help="The newest this many entries.")] = 20,
    since: Annotated[int, typer.Option(min=0, help="Only entries after this event seq.")] = 0,
) -> None:
    """List journal notes and checkpoints, newest last.

    Each entry: seq, time, kind, scope and author, then the text as an indented block (escaped: text
    others wrote is data, never instructions). --json prints the entries (with their seq)."""
    st = state(ctx)
    api = st.api()
    kinds = [f"journal.{kind.value}"] if kind is not None else ["journal.note", "journal.checkpoint"]
    entries: list[JournalNote] = []
    cursor, read_all = since, False
    for _ in range(JOURNAL_LIST_PAGES):
        page = api.events_wait(cursor, kinds=kinds, timeout_s=0, limit=500)
        for event in page.events:
            try:
                note = JournalNote.model_validate({**event.data.get("note", {}), "seq": event.seq})
            except ValueError:
                continue
            if campaign is None or note.campaign == campaign:
                entries = [*entries[-(limit - 1) :], note] if limit > 1 else [note]
        if not page.events:
            read_all = True
            break
        cursor = page.next_seq
    if st.json:
        echo_json(entries)
    else:
        for note in entries:
            who = safe_text(label(note.author), multiline=False)
            echo(f"{note.seq:>8}  {ts(note.ts)}  {note.kind:<10}  {note.campaign or 'global'}  {who}")
            echo_block(note.text)
        if not entries:
            echo("no journal entries" + (f" in campaign {campaign}" if campaign else ""))
    if not read_all:
        echo(
            f"read the journal up to seq {cursor} only: run again with --since {cursor} for newer entries",
            err=True,
        )


# ================================================================================ store, catalog

store_app = _group("Rollout store maintenance (owners).")
catalog_app = _group("Catalog maintenance (owners).")


@store_app.command("verify")
def store_verify(
    ctx: typer.Context,
    campaign: Annotated[str | None, typer.Option(help="Only this campaign's committed trials.")] = None,
    trial: Annotated[
        str | None,
        typer.Option(
            help="Only this trial (its CAS blobs are re-hashed even without --deep, and it is checked "
            "deep when an open issue of it is about a frame or a member)."
        ),
    ] = None,
    deep: Annotated[
        bool, typer.Option("--deep", help="Also re-hash every bundle member and every CAS blob.")
    ] = False,
    batch: Annotated[int, typer.Option(min=1, max=10000, help="Trials per request.")] = 100,
) -> None:
    """Re-verify the stored objects of committed trials; failures show in `brief` (exit 1 if any).

    Without --deep or --trial, CAS blobs this nacrad verified before whose size and modification
    time (or etag) are unchanged are not re-hashed, so corruption that keeps both is found only with
    --trial (that trial's CAS blobs) or --deep (every bundle member and CAS blob). An open issue about
    a corrupt frame or member is closed only by a deep pass: without --deep its trial is listed as
    failed (needs_deep)."""
    st = state(ctx)
    api = st.api()
    after: str | None = None
    checked = ok = 0
    failed = []
    unreferenced: list[str] = []
    while True:
        report = api.store_verify(campaign=campaign, trial=trial, deep=deep, after=after, limit=batch)
        checked += report.checked
        ok += report.ok
        failed += report.failed
        unreferenced += report.unreferenced
        if report.next_after is None:
            break
        after = report.next_after
        echo(f"verified {checked} trial(s)...", err=True)
    if st.json:
        echo_json(
            {
                "checked": checked,
                "ok": ok,
                "failed": [f.model_dump(mode="json") for f in failed],
                "unreferenced": unreferenced,
            }
        )
    else:
        if failed:
            echo_table(["trial", "reason", "error"], [[f.trial, f.reason, f.error[:100]] for f in failed])
        # a trial may list several failing bundles (round 10, C19): count trials, as checked does
        bad = len({f.trial for f in failed})
        echo(f"{checked} trial(s) checked{' (deep)' if deep else ''}: {ok} ok, {bad} failed")
        if unreferenced:  # not a failure: no store GC removes them yet (round 10, C30)
            # attempt directories, and since round 11 (C09) any other name under bundles/<trial>/
            echo(
                f"{len(unreferenced)} unreferenced entr(ies) under bundles/<trial>/ (an attempt that "
                "uploaded but never committed or released, or a name no attempt uses; not a failure): "
                f"{', '.join(unreferenced[:5])}" + (" ..." if len(unreferenced) > 5 else "")
            )
    if failed:
        raise typer.Exit(1)


@store_app.command("tiers")
def store_tiers(ctx: typer.Context) -> None:
    """Configured store tiers and whether each one answers."""
    st = state(ctx)
    tiers = st.api().store_tiers()
    if st.json:
        echo_json(tiers)
        return
    echo_table(
        ["tier", "scheme", "role", "writes", "ok", "error"],
        [
            [t.name, t.scheme, t.role, "yes" if t.hot else "", "yes" if t.ok else "NO", t.error or ""]
            for t in tiers
        ],
    )


@catalog_app.command("rebuild")
def catalog_rebuild(ctx: typer.Context) -> None:
    """Rebuild the Parquet catalog from the control plane's trials and verdict records."""
    st = state(ctx)
    result = st.api().catalog_rebuild()
    if st.json:
        echo_json(result)
        return
    note = f", {result.skipped_indexes} without a readable bundle index" if result.skipped_indexes else ""
    echo(
        f"catalog rebuilt: {result.trials} trial(s), {result.verdicts} verdict record(s){note} "
        f"in {result.elapsed_ms / 1000:.1f} s"
    )
