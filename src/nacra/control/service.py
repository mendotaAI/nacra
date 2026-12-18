"""The control service: ``ControlAPI`` and ``WorkerAPI`` bound to one principal.

Every mutation takes the same path, in one SQLite transaction (see ``docs/INTERFACES.md`` section 4)::

    role gate -> human-only gate -> op ledger lookup (user, op_id, digest) -> validate ->
    policy hooks -> append the event (the projector updates projections) -> record the ledger entry
    -> commit -> wake waiters -> after-commit hooks (catalog ingest)

A repeat of a recorded ``(user, op_id)`` with the same request digest returns the stored response with
``replayed=True`` and writes nothing; a different digest raises ``OpIdReused``. The digest covers the
operation, its arguments and the caller's agent session, so another session of the same user that
happens to derive the same op_id is refused instead of being handed someone else's result. Results
that stop holding (a lease grant whose lease ended, a dry-run plan that expired, was applied or whose
tasks moved, a claim that was completed, a retry whose trial failed again, a cancel whose trial runs
again, a proposal that was ratified or replaced, a commit whose workspace files changed) are never
replayed: the caller gets ``OpIdReused`` with ``stale`` set and must send a new op_id. A mutation
that fails records nothing, so its retry runs again. Consequences the system draws from a mutation
(a ``stop_when`` decision, lease expiry) are separate events by the system principal.
"""

from __future__ import annotations

import errno
import functools
import json
import logging
import math
import re
import tempfile
import time
from collections import Counter
from collections.abc import Callable, Hashable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, TypeVar, get_args

from pydantic import ValidationError

from nacra import __version__
from nacra.control import kinds as ck
from nacra.control.auth import check_gate, generate_token, hash_token, public_token
from nacra.control.db import COST_USD_MAX, cost_text, recorded_cost
from nacra.control.leases import Outage, resource_for, same_holder, same_token
from nacra.control.reconciler import (
    DesiredTrial,
    build_trial_spec,
    desired_trials,
    diff,
    entry_task_resources,
    satisfies_key,
    task_resources_entry,
    trial_entry,
)
from nacra.control.repo import (
    ACTIVE_TRIAL_STATES,
    CampaignRecord,
    QueuedTrial,
    RequiredProblem,
    basis_moved,
    campaign_wrote,
)
from nacra.control.scheduler import POLICY_TIME_RULE, PolicyTime, command_may_run, uses_trial
from nacra.core.adapter_rpc import HOST_LOCAL_PREFIX, HOST_LOCAL_RELEASE_REASONS
from nacra.core.api import (
    API_PREFIX,
    CAMPAIGN_SPEC_MAX_CHARS,
    CAMPAIGN_SPEC_SIZE_FIX,
    EVENTS_LINGER_MAX_S,
    FEATURES,
    TASK_EVIDENCE_MAX,
    CatalogRebuild,
    EventPage,
    EventsVerify,
    EvidenceSummary,
    Features,
    Health,
    Mutation,
    PlacementRequest,
    PolicySync,
    QueryResult,
    RolloutChunk,
    StoreVerifyFailure,
    StoreVerifyReport,
    TaskDetail,
    TierStatus,
    TokenIssued,
    TrialAssignment,
    WorkspaceInfo,
    api_revision,
)
from nacra.core.bundle import (
    RELEASE_NOTE_MARKERS,
    SCRUB_WITHHELD_NOTE,
    BundleEntry,
    BundleRef,
    ScrubReport,
    UploadKind,
    UploadObject,
    UploadTarget,
    bundle_key,
    bundle_prefix,
    cas_key,
    index_key,
    result_key,
    trajectory_key,
)
from nacra.core.clock import format_ts, parse_ts
from nacra.core.errors import (
    CampaignControlled,
    Conflict,
    Forbidden,
    InvalidRequest,
    LeaseLost,
    NacraError,
    NotFound,
    OpIdReused,
    Paused,
    PolicyDenied,
    Unavailable,
)
from nacra.core.events import EventKind as K
from nacra.core.events import kind_matches
from nacra.core.ids import IdPrefix, check_op_id, digest_json, new_hasher, new_id
from nacra.core.models import (
    REWARD_VERDICTS,
    Account,
    ApprovalClass,
    ArmStats,
    AttemptRecord,
    Brief,
    CampaignSpec,
    CampaignStatus,
    Classification,
    ClassKind,
    CredentialLease,
    Decision,
    DecisionState,
    Host,
    HostFacts,
    HostLoad,
    HostState,
    JournalNote,
    Lease,
    LeaseKind,
    Outcome,
    OutcomeStatus,
    PlacementExplanation,
    Plan,
    Policy,
    PolicyBindings,
    PolicyHook,
    Principal,
    ReleaseLogs,
    Role,
    Task,
    TaskSubtree,
    TaskVersion,
    TokenInfo,
    Trial,
    TrialPhase,
    TrialState,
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
    WorkState,
    host_text_problem,
)
from nacra.core.secrets import SECRETISH_RE, redact_url
from nacra.core.text import escape_bounded_note, quote_untrusted, with_article
from nacra.core.types import HARNESS_PATTERN, INT64_MAX, LABEL_VALUE_MAX_CHARS, int64_problem

if TYPE_CHECKING:
    from nacra.control.plane import ControlPlane
    from nacra.core.events import EventKind
    from nacra.core.models import Event

__all__ = ["ControlService"]

log = logging.getLogger("nacra.control")
R = TypeVar("R")

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SCOPE_RE = re.compile(r"^(global|(campaign|task):[A-Za-z0-9][A-Za-z0-9._-]{0,127})$")
# The documented forms of a decision's links: policy:<name>, task:<name>, trial:<id> and D-n.
_LINK_RE = re.compile(
    r"^((policy|task):[A-Za-z0-9][A-Za-z0-9._-]{0,127}|trial:tr_[0-9A-Za-z]{1,64}|D-[1-9][0-9]*)$"
)
_SECRETISH_RE = SECRETISH_RE
RELEASE_DETAIL_MAX = 500  # AttemptRecord.detail's bound
CANARY_DETAIL_WITHHELD = "[withheld: the attempt's logs held a credential]"


def release_note(detail: str | None) -> str | None:
    """The release detail a worker sent, as stored in the attempt record and its events: ``None``
    when empty, a fixed note when it looks like a credential (the worker scrubs it; what slipped
    through is never stored), else the text with every control, bidi, tag and line-separator
    character in its escaped form (``\\x1b``, ``\\u202e``, ``\\n``; :func:`escape_bounded` with nothing
    allowed), so ``history[].detail`` and events never hold raw terminal controls, cut to
    :data:`RELEASE_DETAIL_MAX` characters without splitting an escape and keeping the worker's
    trailing note (``logs withheld: ...``, ``logs not kept: ...``) whole (round 10, C13; round 10
    review).

    When the worker's note says its scan of the attempt's logs found a credential (a ``canary:``
    rule after :data:`SCRUB_WITHHELD_NOTE`), the adapter's text before the note is replaced by
    :data:`CANARY_DETAIL_WITHHELD`: the same text may echo the credential in a form the worker's
    redaction missed (defence in depth; round 10, C01 follow-up)."""
    if not detail:
        return None
    raw = detail[:RELEASE_DETAIL_MAX]
    if _SECRETISH_RE.search(raw):
        return "[withheld: the detail looked like a credential]"
    at = raw.rfind(SCRUB_WITHHELD_NOTE)
    if at >= 0 and "canary:" in raw[at + len(SCRUB_WITHHELD_NOTE) :]:
        raw = f"{CANARY_DETAIL_WITHHELD}; {raw[at:]}"
    return escape_bounded_note(raw, RELEASE_DETAIL_MAX, RELEASE_NOTE_MARKERS)


_PHASE_STATE: dict[TrialPhase, TrialState] = {
    TrialPhase.STAGING: TrialState.LEASED,
    TrialPhase.PREPARING: TrialState.RUNNING,
    TrialPhase.RUNNING: TrialState.RUNNING,
    TrialPhase.COLLECTING: TrialState.RUNNING,
    TrialPhase.SCRUBBING: TrialState.RUNNING,
    TrialPhase.BUNDLING: TrialState.RUNNING,
    TrialPhase.UPLOADING: TrialState.UPLOADING,
}
_STATE_ORDER = {TrialState.LEASED: 0, TrialState.RUNNING: 1, TrialState.UPLOADING: 2}
UPLOAD_TTL_S = 3600.0
# Releases that say something about the host, not the trial (missing credential or busy account on
# that worker, a worker shutting down, a program that worker does not allow, a worker whose work dir
# is full or whose file-size limit a write hit, nacra.worker.loop.WORK_DIR_FULL, or whose attempt
# directory was moved away while the trial ran, nacra.worker.loop.WORK_DIR_GONE, or that has no free
# loopback ports for an adapter that asks for some, nacra.worker.loop.LOOPBACK_PORTS_UNAVAILABLE, or
# whose exact-versions adapter does not list a pinned harness.version,
# nacra.worker.loop.HARNESS_VERSION_UNAVAILABLE): the
# trial is requeued without using up an attempt, backed off and kept away from that host for a while
# (leases.host_* in config.yaml). ("unsupported" is not among them: harness kinds are checked before
# leasing (core.adapter), and an adapter that refuses a spec refuses it on every host, unless it
# declares its refusal host-local, a pinned version this host lacks: HOST_LOCAL_PREFIX.)
HOST_LOCAL_RELEASES = HOST_LOCAL_RELEASE_REASONS


def _host_local_reason(reason: str) -> bool:
    """A host-local release: one of :data:`HOST_LOCAL_RELEASES`, or an adapter program's own reason
    it declared host-local (``host-local:<reason>``; the worker rewrites an adapter's reason that
    names a core one, :func:`nacra.core.adapter_rpc.adapter_reason`)."""
    return reason in HOST_LOCAL_RELEASES or reason.startswith(HOST_LOCAL_PREFIX)


WORKER_FENCED = "worker-fenced"
"""The reason of a release by a worker that got no lease renewal for a whole TTL (it stopped the work).
It counts as an attempt unless the control plane recorded its own outage after the lease's last
renewal (``release_trial``)."""
QUEUE_SCAN_MAX = 2000  # queued trials a poll examines, shared out between the campaigns with queued trials
QUEUE_SCAN_MIN = 64  # ... but at least this many per campaign (so many campaigns still all get looked at)
LEASE_RESCAN_S = 5.0  # a waiting lease poll scans again at least this often when nothing changed
LEASE_RACES = 3  # a poll re-scans this often when the trial it chose was taken (or changed) meanwhile
_APPROVAL_RANK = {ApprovalClass.AUTO: 0, ApprovalClass.CONTROLLER: 1, ApprovalClass.OWNER: 2}
# Why trial_retry skips a trial in a state it does not retry, and what to do instead.
_AGAIN = "to run its task again, raise the arm's k or change the arm and re-apply the campaign"
_RERUN = (
    "; only failed, quarantined (quarantined=true; CLI: --quarantined) and committed INFRA trials are "
    f"retried: {_AGAIN}"
)
_PLAN_APPLIED_FIX = "nothing to do: the plan is applied; run a new dry run for further changes"
_DRY_RUN_FORMS = "campaign_apply with dry_run=true; CLI: nacra campaign apply <file>"


def _version_mismatch(kind: str, name: str, current: int | None, expected: int) -> str:
    """The message of an ``if_version`` that does not match (no Python ``None`` in it)."""
    if current is None:
        return f"{kind} {name!r} does not exist (expected version {expected})"
    return f"{kind} {name!r} is at version {current} (expected version {expected})"


def _exists_fix(current: int) -> str:
    """The fix of a put without ``if_version`` of a name that exists."""
    return f"pass if_version={current} (CLI: --if-version {current}) to replace it, or choose another name"


def _if_version_fix(kind: str, name: str, current: int | None) -> str:
    """The fix of an ``if_version`` that does not match: send the version there is, or none."""
    if current is None:
        return f"{kind} {name!r} does not exist: send it without if_version (CLI: without --if-version)"
    return (
        f"pass if_version={current} (CLI: --if-version {current}) once you checked what version "
        f"{current} holds"
    )


_RETRY_VERDICT_HINT = f"; only trials whose verdict is PENDING or INFRA are retried: {_AGAIN}"
_RETRY_HINTS: dict[TrialState, str] = {
    TrialState.QUARANTINED: " (quarantined=true; CLI: --quarantined)",
    TrialState.COMMITTED: _RERUN,
    TrialState.CANCELLED: "; a cancelled trial is not retried: re-applying the campaign plans it again",
    TrialState.QUEUED: "; it has not ended, so there is nothing to retry",
    TrialState.LEASED: "; it has not ended, so there is nothing to retry",
    TrialState.RUNNING: "; it has not ended, so there is nothing to retry",
    TrialState.UPLOADING: "; it has not ended, so there is nothing to retry",
}
# Roles whose verdict proposals are open on every user's campaigns (separation of duties: an auditor
# reviews other people's trials). A proposal under any other role (controller, or an owner-role agent
# session) needs the campaign's creator, a member or a human owner, as other campaign writes do.
_PROPOSE_ANY_CAMPAIGN = frozenset({Role.AUDITOR})
# Which change of a spec's bindings loosens what a hook guards, as (adding loosens, removing loosens):
# a confirm policy ratifies verdicts without a human, so adding one loosens; approval, verdict and
# placement policies refuse things, so removing one loosens; a qualify policy decides when trials
# stop, so either change does. For the hooks in control.human_only_policy_hooks an agent session's
# apply may only tighten (see ControlService._loosened_bindings).
_BINDING_LOOSENS: dict[PolicyHook, tuple[bool, bool]] = {
    PolicyHook.CONFIRM: (True, False),
    PolicyHook.APPROVAL: (False, True),
    PolicyHook.VERDICT: (False, True),
    PolicyHook.PLACEMENT: (False, True),
    PolicyHook.QUALIFY: (True, True),
}
# The spec fields an agent session may not change on an applied campaign that binds a policy under a
# hook in control.human_only_policy_hooks (its applied or new spec, or the home's policies.required):
# approval, confirm and verdict policies read their thresholds from `params` and `campaign.budget`, so
# raising one loosens a guard as surely as dropping its binding. Safe default (C02): any change of
# these fields by an agent session is human-only, tightening included; approval policies see
# plan.params_before / params_changed / budget_before / budget_changed to judge finer themselves.
# Dropping a field from this tuple lifts the rule for it (see ControlService._guarded_spec_changes).
_GUARDED_SPEC_FIELDS: tuple[str, ...] = ("params", "budget")


def _committed_infra(trial: Trial) -> bool:
    """A committed trial whose outcome the adapter classified ``infra``: it says nothing about the
    agent, so an explicit ``trial_retry`` may run it again."""
    return (
        trial.state is TrialState.COMMITTED
        and trial.classification is not None
        and trial.classification.kind is ClassKind.INFRA
    )


def _public_event(event: Event) -> Event:
    """An event as API outputs show it: ``token.created`` without the token's digest
    (``data.token.secret_hash`` is ``null``). The log keeps the digest so the tokens table can be
    rebuilt from it; the event's ``hash`` covers the stored data, so ``events_verify`` (server side)
    checks the chain. ``account.set`` shows its account's ``base_url`` without a credential that an
    account stored before ``account_put`` checked it put there (:func:`redact_url`, round 9, C02)."""
    if event.kind == K.ACCOUNT_SET:
        account = event.data.get("account")
        url = account.get("base_url") if isinstance(account, Mapping) else None
        if not isinstance(url, str) or redact_url(url) == url:
            return event
        assert isinstance(account, Mapping)
        return event.model_copy(
            update={"data": {**event.data, "account": {**account, "base_url": redact_url(url)}}}
        )
    if event.kind != K.TOKEN_CREATED:
        return event
    token = event.data.get("token")
    if not isinstance(token, Mapping) or token.get("secret_hash") is None:
        return event
    return event.model_copy(update={"data": {**event.data, "token": {**token, "secret_hash": None}}})


def _seekable(stream: Any) -> bool:
    try:
        return bool(stream.seekable())
    except (AttributeError, OSError, ValueError):
        return False


@dataclass(frozen=True)
class CheckedUpload:
    """A proxied upload token that :meth:`ControlService.check_upload` accepted: its target and the
    size its uploader announced, which is all the ``PUT /v1/uploads/{token}`` route reads."""

    target: UploadTarget
    size: int


_SPOOL_FULL = {errno.ENOSPC: "disk_full", errno.EDQUOT: "disk_full", errno.EFBIG: "file_too_large"}


UPLOAD_SIZE_FIX = (
    "send exactly the bytes upload_targets announced for this target (its size and digest), in one PUT "
    "with that Content-Length or chunked; if the file changed since it was announced, call "
    "upload_targets again with its current size and digest and upload to the new target"
)
"""The fix of a proxied upload refused because its bytes are not the announced ones."""


def upload_mismatch(message: str, expected_size: int, size: int) -> InvalidRequest:
    """The refusal of a proxied upload whose body is not the announced size (or digest)."""
    return InvalidRequest(message, expected_size=expected_size, size=size, fix=UPLOAD_SIZE_FIX)


def upload_spool_error(exc: OSError, where: str | None = None) -> Unavailable:
    """The ``Unavailable`` (``component: control-plane``, retried by the worker) for a proxied upload
    whose spool in nacrad's ``TMPDIR`` (``where``, default :func:`tempfile.gettempdir`) cannot be
    written: ``reason: disk_full`` (``ENOSPC``, ``EDQUOT``), ``file_too_large`` (``EFBIG``, a
    file-size limit) or ``spool_failed``."""
    where = where or tempfile.gettempdir()
    cause = exc.strerror or type(exc).__name__
    name = errno.errorcode.get(exc.errno or 0)
    reason = _SPOOL_FULL.get(exc.errno or 0, "spool_failed")
    if reason == "disk_full":
        fix = (
            f"free space (or raise the quota) in {where}, nacrad's TMPDIR, which needs room for the "
            "largest proxied object; uploads are retried"
        )
    elif reason == "file_too_large":
        fix = (
            f"raise nacrad's file-size limit (ulimit -f), or set its TMPDIR (now {where}) to a file "
            "system that takes files as large as the largest proxied object; uploads are retried"
        )
    else:
        fix = f"make {where} (nacrad's TMPDIR) writable by nacrad's user; uploads are retried"
    details: dict[str, Any] = {"reason": reason, "fix": fix}
    if name:
        details["errno"] = name
    return Unavailable("control-plane", f"cannot spool the upload in {where}: {cause}", **details)


def _trial_bundles(trial: Trial) -> list[BundleRef]:
    """Every stored bundle of ``trial``: its committed one and those of earlier attempts (a release
    bundle, the bundle of an attempt that was requeued), each once, the committed one first."""
    refs = [trial.bundle] if trial.bundle is not None else []
    refs += [h.bundle for h in trial.history if h.bundle is not None]
    return list({ref.key: ref for ref in refs}.values())


def _attempt_prefix(trial: Trial, ref: BundleRef, exc: NacraError | None = None) -> str:
    """Names the attempt of a bundle that is not the trial's committed one (in a verify failure), with
    the object that failed: the error's ``key`` (``.../index.json``, ``.../result.json``, a CAS blob)
    when it names one, else the bundle's (round 10, C19)."""
    if trial.bundle is not None and ref.key == trial.bundle.key:
        return ""
    key = exc.details.get("key") if exc is not None else None
    return f"the bundle of attempt {ref.attempt} ({key if isinstance(key, str) and key else ref.key}): "


STORE_VERIFY_FAILURES_PER_TRIAL = 20  # failing bundles one trial lists in a store verify report
STORE_VERIFY_UNREFERENCED_MAX = 1000  # unreferenced attempt directories one report lists


def _unreferenced_attempts(blobs: Any, trial: Trial) -> list[str]:
    """The entries under ``bundles/<trial>/`` that no bundle of ``trial`` references
    (:func:`_trial_bundles`): an attempt that uploaded objects but whose commit or release never
    arrived, and any other name there (``a01/``, ``a0/``, a stray directory or a loose object), which
    no attempt of Nacra writes (round 11, C09). A directory is listed as ``bundles/<trial>/<name>/``,
    a loose object by its key. While the trial is not terminal the canonical directories of its
    current and later attempts (``a<n>/``, ``n >= trial.attempt``) are left out: they may still
    commit (round 10, C30)."""
    referenced = {bundle_prefix(trial.id, ref.attempt) for ref in _trial_bundles(trial)}
    prefix = f"bundles/{trial.id}/"
    found: set[str] = set()
    for key in blobs.list(prefix):
        head, sep, _ = key[len(prefix) :].partition("/")
        if head:
            found.add(prefix + head + sep)
    live = re.compile(rf"{re.escape(prefix)}a([1-9][0-9]*)/")

    def may_commit(name: str) -> bool:
        m = live.fullmatch(name)
        return m is not None and not trial.terminal and int(m.group(1)) >= trial.attempt

    return sorted(n for n in found - referenced if not may_commit(n))


def _page_size(value: Any, cap: int, what: str = "limit") -> int:
    """A page or read size the caller asked for, at most ``cap``; below 1 is a bad request (never
    silently one entry)."""
    try:
        size = int(value)
    except (TypeError, ValueError):
        raise InvalidRequest(f"{what} must be a whole number", field=what) from None
    if size < 1:
        raise InvalidRequest(f"{what} must be at least 1 (got {size})", field=what, expected=">= 1")
    return min(size, cap)


_EVENT_KINDS = tuple(sorted(k.value for k in K))
_EVENT_PREFIXES = tuple(sorted({k.split(".", 1)[0] + "." for k in _EVENT_KINDS}))


def _check_kinds(kinds: Sequence[str]) -> None:
    """``events_wait`` filters: each a kind of :class:`nacra.core.events.EventKind` or a prefix
    ending in ``.`` that one starts with; anything else would wait silently for nothing."""
    unknown = [k for k in kinds if not any(kind_matches(known, [k]) for known in _EVENT_KINDS)]
    if unknown:
        raise InvalidRequest(
            f"unknown event kind(s) {unknown}: give event kinds or prefixes ending in '.' "
            f"(prefixes: {', '.join(_EVENT_PREFIXES)})",
            field="kinds",
            unknown=unknown,
            prefixes=list(_EVENT_PREFIXES),
            fix="use the kinds listed in docs/INTERFACES.md section 2 (nacra.core.events.EventKind), e.g. "
            "'trial.' or 'trial.committed'",
        )


def _check_name(value: str, what: str) -> str:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        raise InvalidRequest(f"bad {what} name {value!r}", field=what)
    return value


def _no_secrets(what: str, *texts: Any) -> None:
    """Refuse free text that contains something shaped like a credential."""
    for text in texts:
        blob = text if isinstance(text, str) else _as_text(text)
        if _SECRETISH_RE.search(blob):
            raise InvalidRequest(
                f"{what} contains a value that looks like a credential; reference accounts instead",
                field=what,
                fix="remove the value: never paste a credential; reference an account by name (an account "
                "records where the credential lives on the worker host, never its value)",
            )


def _check_host_facts(facts: HostFacts) -> None:
    """Refuse host facts a worker reported that are not bounded one-line text
    (:meth:`HostFacts.reported_problem`): ``brief`` and ``register_host``'s warning name some of
    them (round 8, C07)."""
    found = facts.reported_problem()
    if found is not None:
        name, problem = found
        raise InvalidRequest(
            f"host fact {name} {problem}",
            field=name,
            fix="report the fact as the worker measures it (a version such as 0.1.0 or 0.1.0.dev0+local; "
            "other facts one line of plain text); a modified worker or a hand-written registration "
            "must not put other text there",
        )


def _outcome_warnings(
    trial: str, outcome: Outcome, classification: Classification | None = None
) -> list[str]:
    """Contradictions in an adapter's outcome: returned to the committing worker (which logs them),
    recorded in ``trial.committed`` (``outcome_warnings``) and on the trial
    (``Trial.outcome_warnings``). The core decides nothing from them; verdict and confirm policies
    see the outcome. With the adapter's ``classification``, an ``ok`` completed outcome that sets
    ``passed`` without a reward (it proposes a GENUINE_* verdict that carries no reward, so reward
    averages leave it out) is one too."""
    warnings: list[str] = []
    if (
        classification is not None
        and classification.kind is ClassKind.OK
        and outcome.status is OutcomeStatus.COMPLETED
        and outcome.passed is not None
        and outcome.reward is None
    ):
        warnings.append(
            f"{trial}: outcome passed={outcome.passed} without a reward: its GENUINE_* verdict carries "
            "no reward, so reward averages and sums leave it out (a verdict policy such as examples/"
            "policies/genuine_needs_ok_outcome.cel refuses such a verdict, and also keeps a confirm "
            "policy from ratifying it: it stays a proposal for a human)"
        )
    if (
        outcome.passed is not None
        and outcome.reward in (0.0, 1.0)
        and outcome.passed != (outcome.reward == 1.0)
    ):
        warnings.append(f"{trial}: outcome passed={outcome.passed} disagrees with reward {outcome.reward:g}")
    if outcome.passed is not None and outcome.status is not OutcomeStatus.COMPLETED:
        warnings.append(
            f"{trial}: outcome status {outcome.status.value} with passed={outcome.passed}; only a completed "
            "outcome proposes a GENUINE_* verdict"
        )
    if outcome.status is OutcomeStatus.COMPLETED and outcome.exit_code is not None and outcome.exit_code < 0:
        warnings.append(
            f"{trial}: outcome status completed although the program was ended by signal "
            f"{-outcome.exit_code}; a result it wrote before that may not be its final one"
        )
    elif outcome.status is OutcomeStatus.COMPLETED and outcome.passed is True and outcome.exit_code:
        # A failure with a non-zero exit is a test runner's convention (pytest exits 1 when a test
        # fails); a pass with one is a program that went wrong after it wrote its result.
        warnings.append(
            f"{trial}: outcome status completed with passed=true although the program exited "
            f"{outcome.exit_code}; a result it wrote before that may not be its final one (examples/"
            "policies/confirm_completed.cel and genuine_needs_ok_outcome.cel need a clean exit for a pass)"
        )
    # reported.status is the record of a run that was stopped: the built-in adapters write it from
    # their result after they stop a run, and move a program's own metric of that name to
    # adapter.reported.status (round 6, C25); the worker does the same for an RPC adapter, on a run
    # nobody stopped and when its collect disagrees with its run answer. An RPC adapter that stops
    # its own run (and collects it as timeout) may write it
    # itself, as the protocol lets it.
    stopped = outcome.status in (OutcomeStatus.TIMEOUT, OutcomeStatus.CANCELLED)
    if stopped and outcome.metrics.get("reported.status") == OutcomeStatus.COMPLETED.value:
        warnings.append(
            f"{trial}: the run was stopped ({outcome.status.value}) but the adapter's result said completed "
            "(kept as metrics reported.*); a stopped run proposes no GENUINE_* verdict"
        )
    cost = outcome.metrics.get("cost_usd")
    if isinstance(cost, int | float) and not isinstance(cost, bool) and cost > COST_USD_MAX:
        warnings.append(
            f"{trial}: outcome metrics cost_usd {cost_text(cost)} is above the largest cost one attempt "
            f"records ({COST_USD_MAX:g} USD); budget.max_usd and max_usd_per_day count {COST_USD_MAX:g} USD "
            "for it"
        )
    elif cost is not None and recorded_cost(cost) is None and (isinstance(cost, bool) or cost != 0):
        # a string, a bool or a negative number counts nothing toward a budget: say so (round 9, C18)
        # the value is the adapter's: quoted last, after the system's words (round 10, C20)
        shown = quote_untrusted(cost, 40) if isinstance(cost, str) else json.dumps(cost)
        warnings.append(
            f"{trial}: outcome metrics cost_usd is not a positive finite number; budget.max_usd and "
            f"max_usd_per_day count nothing for it (value, untrusted adapter text): {shown}"
        )
    # Only the parts policies see (``outcome`` in a policy's context: status, reward, passed,
    # exit_code, duration_s and metrics) can keep a verdict a proposal; an adapter's extra key
    # (and ``error``) is stored as committed but no policy reads it (round 11, C13).
    visible = {
        "status": outcome.status.value,
        "reward": outcome.reward,
        "passed": outcome.passed,
        "exit_code": outcome.exit_code,
        "duration_s": outcome.duration_s,
        "metrics": outcome.metrics,
    }
    found = int64_problem(visible, "outcome")
    if found is not None:
        # kept as committed (owner decision pending on refusing such values at ingress); policies
        # cannot read it, so no confirm policy ratifies the verdict (round 10, C04)
        field, _ = found
        warnings.append(
            f"{trial}: an outcome value is an integer outside the signed 64-bit range that policies read; "
            "it is stored as committed, but confirm and verdict policies cannot judge this outcome, so "
            "its verdict stays a proposal for a human (field, untrusted adapter text): "
            + quote_untrusted(field, 120)
        )
    elif (found := int64_problem(outcome.model_extra or {}, "outcome")) is not None:
        field, _ = found
        warnings.append(
            f"{trial}: an outcome value is an integer outside the signed 64-bit range; it is stored as "
            "committed, and policies do not read this key, so the verdict is not affected (field, "
            "untrusted adapter text): " + quote_untrusted(field, 120)
        )
    return warnings


def _policy_body(source: str) -> str:
    """The CEL of a policy: the text after any leading ``//`` comment and blank lines (the header of a
    ``policies/<name>.cel`` file), without surrounding whitespace. Both ``policy_put`` and policy files
    store and hash this form, so the same file gets the same hash either way."""
    lines = source.splitlines()
    start = next(
        (i for i, line in enumerate(lines) if line.strip() and not line.strip().startswith("//")), len(lines)
    )
    body = "\n".join(lines[start:]).strip()
    if not body:
        raise InvalidRequest("the policy has no CEL expression (only comments)", field="source")
    return body


@functools.cache
def _mutation_type(result_type: Any) -> Any:
    """``Mutation[result_type]``, built once: pydantic caches parametrized models only weakly, so
    building it per call re-created the model class on most mutations."""
    return Mutation[result_type]


def _result_id(result: Any) -> str | None:
    """The id of a recorded mutation result (a plan, lease, journal entry, workspace, task version,
    or the token a ``token_create`` issued), as ``OpIdReused.stale_result_id``: a client that keys
    its next op_id on it (``after`` that result) gets the same key on every rerun, so a resend after
    a lost answer replays the new result instead of acting again."""
    if not isinstance(result, Mapping):
        return None
    found = result.get("id")
    if found is None and isinstance(result.get("info"), Mapping):
        found = result["info"].get("id")
    return found if isinstance(found, str) and found else None


def _as_text(value: Any) -> str:
    """Searchable text of a JSON-like value (for the credential-shape check)."""
    try:
        return json.dumps(value, default=str)
    except (TypeError, ValueError):
        return str(value)


class TokenCaps:
    """The caps of the tokens queued trials were launched with, checked while one host looks for
    work: ``TokenInfo.max_concurrent_trials`` (active trials) and ``max_usd_per_day`` (the cost
    adapters reported, ``outcome.metrics.cost_usd``, for attempts that ended in the last 24 hours;
    an attempt whose adapter reports no cost counts as nothing, so that cap is best-effort). A
    token's cap covers the trials launched with it and with every token derived from it (agent
    sub-tokens and tokens it minted, and theirs in turn: ``TokenInfo.derives_from``), so children
    share their ancestor's cap instead of adding their own. The numbers are the user's; the core has
    none of its own.

    One instance answers for one moment (a scan, a lease's write transaction, a ``brief``): active
    trials are counted per launcher token in SQL, spend comes from the plane's
    :class:`~nacra.control.repo.SpendWindow` (the ``token_spend`` index, never the event log), and
    each token's hold is worked out once."""

    def __init__(self, service: ControlService) -> None:
        self._repo = service._repo
        self._spend = service._plane.spend
        self._now = service._now()
        self._chains: dict[str, list[TokenInfo]] = {}
        self._holds: dict[str | None, str | None] = {}
        self._active: dict[str, int] | None = None
        self._spent: dict[str, float] | None = None

    def chain(self, token_id: str | None) -> list[TokenInfo]:
        """The token and the tokens it derives from (its parent or minting token, theirs, ...)."""
        if token_id is None:
            return []
        if token_id not in self._chains:
            chain: list[TokenInfo] = []
            seen: set[str] = set()
            current: str | None = token_id
            while current is not None and current not in seen:
                seen.add(current)
                info = self._repo.token(current)
                if info is None:
                    break
                chain.append(info)
                current = info.derives_from
            self._chains[token_id] = chain
        return self._chains[token_id]

    def allows(self, trial: Trial) -> bool:
        return self.hold(trial.launched_by.token_id) is None

    def hold(self, token_id: str | None) -> str | None:
        """Why a trial launched with ``token_id`` is held back now (``core.token.cap``), or ``None``."""
        if token_id not in self._holds:
            self._holds[token_id] = self._hold(token_id)
        return self._holds[token_id]

    def _hold(self, token_id: str | None) -> str | None:
        for info in self.chain(token_id):
            limit = info.max_concurrent_trials
            if limit is not None and (active := self._count("active", info.id)) >= limit:
                return (
                    f"token {info.id} (with the tokens derived from it) has {int(active)} active trial(s); "
                    f"its max_concurrent_trials is {limit}"
                )
            budget = info.max_usd_per_day
            if budget is not None and (spent := self._count("spent", info.id)) >= budget:
                return (
                    f"token {info.id} (with the tokens derived from it) reported {spent:g} USD in the last "
                    f"24 hours; its max_usd_per_day is {budget:g}"
                )
        return None

    def _count(self, what: str, token_id: str) -> float:
        if what == "active":
            if self._active is None:
                self._active = {}
                for launcher, n in self._repo.active_by_token().items():
                    for info in self.chain(launcher):
                        self._active[info.id] = self._active.get(info.id, 0) + n
            return self._active.get(token_id, 0)
        if self._spent is None:
            self._spent = {}
            for launcher, usd in self._spend.totals(self._now).items():
                for info in self.chain(launcher):
                    self._spent[info.id] = self._spent.get(info.id, 0.0) + usd
        return self._spent.get(token_id, 0.0)


@dataclass
class _Selection:
    """One request's task selection (``ControlService._select_tasks``): its policy time for
    ``tasks.expr``; per spec hash and selected tasks, the task names it kept and its warnings; and
    per spec hash, the refusal of a ``tasks.expr`` that could not be evaluated (its policy time ran
    out, or it does not compile), which the request raises again without listing or evaluating."""

    clock: PolicyTime
    kept: dict[tuple[Any, ...], tuple[frozenset[str], list[str]]] = field(default_factory=dict)
    refused: dict[str, InvalidRequest] = field(default_factory=dict)
    # per spec hash: the task stamp read before listing (ControlService._task_stamp), the versions
    # selected and the selection's warnings
    selected: dict[str, tuple[Any, list[TaskVersion], list[str]]] = field(default_factory=dict)


@dataclass
class _Ctx:
    """State of one mutation: where its event goes and what runs after commit."""

    service: ControlService
    op_id: str | None
    seq: int | None = None
    warnings: list[str] = field(default_factory=list)
    after: list[Callable[[], None]] = field(default_factory=list)
    catalog_trials: dict[str, bool] = field(default_factory=dict)  # trial id -> with its bundle index
    catalog_verdicts: list[VerdictRecord] = field(default_factory=list)

    def ingest(self, trial_id: str, *, index: bool = False) -> None:
        """Have the catalog re-read this trial once the mutation commits (durably queued)."""
        self.catalog_trials[trial_id] = self.catalog_trials.get(trial_id, False) or index

    def verdict(self, record: VerdictRecord) -> None:
        self.catalog_verdicts.append(record)

    def emit(
        self,
        kind: EventKind | str,
        data: Mapping[str, Any],
        *,
        subject: str | None = None,
        campaign: str | None = None,
        principal: Principal | None = None,
    ) -> Event:
        system = principal is not None and principal.role is Role.SYSTEM
        event = self.service._plane.events.append(
            str(kind),
            principal=principal or self.service.principal,
            data=data,
            op_id=None if system else self.op_id,
            subject=subject,
            campaign=campaign,
        )
        if not system and self.seq is None:
            self.seq = event.seq
        return event


class ControlService:
    """``ControlAPI`` + ``WorkerAPI`` for one principal (cheap to create, one per request)."""

    def __init__(self, plane: ControlPlane, principal: Principal) -> None:
        self._plane = plane
        self.principal = principal
        self._db = plane.db
        self._repo = plane.repo
        self._leases = plane.leases
        self._cfg = plane.config
        self._clock = plane.clock
        self._scan_partial = False  # the last queue scan stopped before the end of a queue

    # ================================================================================ plumbing

    def _gate(self, handler: str) -> None:
        check_gate(self.principal, handler)

    def _now(self) -> datetime:
        return self._clock.now()

    def _mutate(
        self,
        handler: str,
        op_id: str,
        args: Mapping[str, Any],
        result_type: Any,
        body: Callable[[_Ctx], Any],
        *,
        redact: Callable[[Mutation[Any]], Mutation[Any]] | None = None,
        record_if: Callable[[Any], bool] | None = None,
        stale: Callable[[Mapping[str, Any]], str | None] | None = None,
        prepare: Callable[[], None] | None = None,
        prepare_replay: Callable[[Mapping[str, Any]], None] | None = None,
        lease: tuple[str, str, int] | None = None,
    ) -> Mutation[Any]:
        """``stale(stored_result)`` names why a recorded result no longer holds (``None``: replay it).

        ``lease``: ``(trial, lease_id, epoch)`` of a call made under a trial lease, judged when the
        sweep fails while writes fail (:meth:`_sweep`), unless the op_id has a recorded result.

        ``prepare()`` runs before the transaction, unless the op_id already has a recorded result:
        slow work that needs no database lock (re-hashing uploaded blobs) goes there, and ``body``
        re-checks whatever ``prepare`` relied on. ``prepare_replay(stored_result)`` runs there
        instead when it has one: slow work that ``stale`` needs (hashing a workspace) goes there, so
        ``stale``, which runs inside the transaction, never does it."""
        self._gate(handler)
        info = check_op_id(op_id)
        request: dict[str, Any] = {"op": handler, "args": dict(args)}
        args_digest = digest_json(request)  # the request without the session (op_id_reused says which)
        session = self.principal.agent_session
        if session is not None:
            request["session"] = session
        digest = digest_json(request)
        mtype = _mutation_type(result_type)
        user = self.principal.user
        ctx = _Ctx(self, op_id, warnings=[info.warning] if info.warning else [])
        sender = {"args_digest": args_digest, "session": session}
        self._sweep(lease, recorded=lambda: self._plane.ops.lookup(user, op_id, digest, **sender) is not None)
        if prepare is not None or prepare_replay is not None:
            recorded = self._plane.ops.lookup(user, op_id, digest, **sender)
            if recorded is None and prepare is not None:
                prepare()
            elif recorded is not None and prepare_replay is not None:
                prepare_replay(recorded.get("result") or {})
        with self._db.tx():
            stored = self._plane.ops.lookup(user, op_id, digest, **sender)
            if stored is not None:
                why = stale(stored.get("result") or {}) if stale is not None else None
                if why is not None:
                    raise OpIdReused(
                        op_id,
                        f"op_id {op_id!r} already produced a result that no longer holds ({why}); "
                        "send a new op_id",
                        stale=why,
                        stale_result_id=_result_id(stored.get("result")),
                        fix="derive a new op_id that includes what changed since (for example "
                        "stale_result_id, or the cursor or lease epoch you saw in brief) and call again",
                    )
                return mtype.model_validate({**stored, "replayed": True})
            result = body(ctx)
            self._stage_catalog(ctx)
            mutation = mtype(op_id=op_id, replayed=False, seq=ctx.seq, warnings=ctx.warnings, result=result)
            if record_if is None or record_if(result):
                kept = redact(mutation) if redact is not None else mutation
                self._plane.ops.record(user, op_id, digest, kept.model_dump(mode="json"), ctx.seq, **sender)
        self._run_after(ctx)
        return mutation

    def _sweep(
        self, lease: tuple[str, str, int] | None = None, *, recorded: Callable[[], bool] | None = None
    ) -> None:
        """Expire due leases first (:meth:`ControlPlane.sweep`). While writes fail, a due lease makes
        the sweep's own expiry fail with the database's ``Unavailable``; a call made under a trial
        lease (``lease``: ``(trial, lease_id, epoch)``) then has that lease judged read-only instead
        (:meth:`_check_trial_lease`), so a lease already due when writes began failing (or ended,
        or not the caller's) is ``LeaseLost`` as INTERFACES section 4 says, and one live then still
        gets ``Unavailable``. ``recorded()``: whether the call's op_id has a recorded result, which
        is never judged (its replay, once writes work, returns that result)."""
        try:
            self._plane.sweep()
        except Unavailable:
            if lease is not None and self._db.write_failure is not None and not (recorded and recorded()):
                trial_id, lease_id, epoch = lease
                found = self._repo.trial(trial_id)
                if found is not None:
                    self._check_trial_lease(found, lease_id, epoch)  # LeaseLost, or Unavailable
            raise

    def _act(self, handler: str, body: Callable[[_Ctx], R]) -> R:
        """A write without an op_id (worker heartbeats, facts, leases)."""
        self._gate(handler)
        ctx = _Ctx(self, None)
        with self._db.tx():
            result = body(ctx)
            self._stage_catalog(ctx)
        self._run_after(ctx)
        return result

    def _stage_catalog(self, ctx: _Ctx) -> None:
        """Queue the catalog writes this mutation owes in its own transaction (``catalog_pending``),
        and flush them after commit. A failed or interrupted flush stays queued; the control plane
        catches up on start and from its sweeper (:meth:`ControlPlane.flush_catalog`)."""
        if self._plane.components.catalog is None or not (ctx.catalog_trials or ctx.catalog_verdicts):
            return
        ids = self._plane.queue_catalog(trials=ctx.catalog_trials, verdicts=ctx.catalog_verdicts)
        ctx.catalog_trials, ctx.catalog_verdicts = {}, []
        ctx.after.append(lambda: self._plane.flush_catalog(ids))

    @staticmethod
    def _run_after(ctx: _Ctx) -> None:
        for hook in ctx.after:
            try:
                hook()
            except Exception:  # the event log is the source of truth; queued catalog writes catch up
                log.exception("after-commit hook failed")

    def _component(self, name: str) -> Any:
        return self._plane.need(name)

    def _lease_ended(self, lease_id: Any) -> bool:
        if not isinstance(lease_id, str):
            return False
        lease = self._leases.get(lease_id)
        return lease is None or self._leases.state(lease_id) != "active" or lease.expired(self._now())

    def _stale_lease(self, result: Mapping[str, Any]) -> str | None:
        """A recorded lease grant whose lease has ended since."""
        return "the lease it granted has ended" if self._lease_ended(result.get("id")) else None

    def _revalidate(self) -> None:
        """Re-check the caller's token during a long request: ``Unauthorized`` once it was revoked
        or expired after the request was authenticated. In-process principals without a token pass."""
        if self.principal.token_id is not None and self.principal.role is not Role.SYSTEM:
            self._plane.check_token(self.principal.token_id)

    def _is_owner_human(self) -> bool:
        return self.principal.role is Role.OWNER and self.principal.is_human

    def _touch_host(self, host_id: str) -> None:
        """Record that the host called; a host marked offline comes back (``host.online``)."""
        with self._db.tx() as conn:
            conn.execute(
                "INSERT INTO host_seen(host, last_seen) VALUES (?, ?)"
                " ON CONFLICT(host) DO UPDATE SET last_seen = excluded.last_seen",
                (host_id, format_ts(self._now())),
            )
            row = conn.execute(
                "SELECT json_extract(data, '$.state') AS state FROM hosts WHERE id = ?", (host_id,)
            ).fetchone()
            if row is not None and row["state"] == HostState.OFFLINE.value:
                host = self._repo.host(host_id)
                if host is not None and host.state is HostState.OFFLINE:
                    self._plane.events.append(
                        K.HOST_ONLINE,
                        principal=self._worker_principal(host_id),
                        data={"host": host.id, "name": host.name, "drained": host.drained},
                        subject=host.id,
                    )

    def _paused(self) -> tuple[bool, str]:
        return self._repo.paused()

    def _check_not_paused(self) -> None:
        paused, reason = self._paused()
        if paused:
            raise Paused(f"the control plane is paused{': ' + reason if reason else ''}", reason=reason)

    # ================================================================================ reads

    def health(self) -> Health:
        self._gate("health")
        return Health(
            version=__version__,
            api_revision=api_revision(),
            seq=self._plane.events.head_seq(),
            paused=self._paused()[0],
            now=self._now(),
        )

    def features(self) -> Features:
        self._gate("features")
        return Features(features=list(FEATURES))

    def whoami(self) -> Principal:
        self._gate("whoami")
        return self.principal

    def brief(self, scope: str = "all", budget_tokens: int = 2000) -> Brief:
        self._gate("brief")
        from nacra.control.brief import build_brief

        return build_brief(self._plane, self.principal, scope=scope, budget_tokens=budget_tokens)

    def events_wait(
        self,
        since_seq: int,
        kinds: Sequence[str] = (),
        timeout_s: float = 30,
        limit: int = 200,
        linger_s: float = 0,
    ) -> EventPage:
        """Long-poll for events after ``since_seq``. Without ``linger_s`` the call answers as soon
        as one matching event exists. With ``linger_s`` (clamped to 0..:data:`EVENTS_LINGER_MAX_S`)
        the call keeps collecting until ``linger_s`` after its first event was appended, or until
        the page is full, so a caught-up follower under a steady stream of events gets about one page
        per window instead of one call per event: a call that had to wait for its first event
        lingers for ``linger_s``, and one that finds a few fresh events in the log (appended during
        its previous answer's round trip) for what is left of their window. Only a real backlog
        answers at once: a full page, or one whose oldest event is older than ``linger_s`` (a
        follower catching up). ``timeout_s`` still bounds the whole call. The linger sleeps through
        the commits of its window and reads the log once at its end (earlier only once enough
        commits came that the page could be full), re-checking the caller's token once a second, so
        a lingering follower costs about one read per call, not one per event."""
        self._gate("events_wait")
        _check_kinds(kinds)
        limits = self._cfg.limits
        timeout = max(0.0, min(float(timeout_s), limits.events_wait_max_s))
        linger = max(0.0, min(float(linger_s), EVENTS_LINGER_MAX_S))
        page_limit = _page_size(limit, limits.events_page_max)
        deadline = time.monotonic() + timeout
        events = self._plane.events
        since = max(0, int(since_seq))
        page = events.wait(since, list(kinds), 0.0, page_limit)  # what the log holds already
        self._revalidate()
        while not page.events and not self._db.closing:  # a shutdown answers at once
            # wait in slices of at most 1 s so a revoked token ends the poll
            remaining = max(0.0, deadline - time.monotonic())
            if remaining <= 0:
                break
            page = events.wait(since, list(kinds), min(remaining, 1.0), page_limit)
            self._revalidate()
            if remaining <= 1.0:
                break
        found = list(page.events)
        # The window ends linger_s after the first event was appended (now, for a call that waited
        # for it): a page of fresh events lingers for what is left of it, a backlog (a full page, or
        # events older than the window) answers at once.
        age = max(0.0, (self._now() - found[0].ts).total_seconds()) if found else 0.0
        if found and linger and age < linger and len(found) < page_limit:
            until = min(deadline, time.monotonic() + linger - age)
            generation = self._db.generation
            while len(found) < page_limit and not self._db.closing:
                remaining = until - time.monotonic()
                if remaining <= 0:
                    break
                # sleep until the window ends, or until enough commits came that the page could be
                # full, in slices of at most 1 s so a revoked token ends the poll
                room = page_limit - len(found)
                now_generation = self._db.wait_commits(generation, room, min(remaining, 1.0))
                self._revalidate()
                if now_generation - generation >= room:
                    found += events.read(found[-1].seq, list(kinds), room)
                    generation = now_generation
            if len(found) < page_limit and not self._db.closing:
                found += events.read(found[-1].seq, list(kinds), page_limit - len(found))  # once a window
            page = EventPage(events=found, next_seq=found[-1].seq, timed_out=False)
        return page.model_copy(update={"events": [_public_event(e) for e in found]})

    def events_verify(self) -> EventsVerify:
        self._gate("events_verify")
        events = self._plane.events
        head = events.head_seq()
        try:
            verified = events.verify_chain()
        except Conflict as exc:
            bad = exc.details.get("seq")
            if not isinstance(bad, int):
                bad = None
            return EventsVerify(
                ok=False,
                head_seq=head,
                verified_seq=max(0, bad - 1) if bad is not None else 0,
                bad_seq=bad,
                problem=exc.message,
            )
        return EventsVerify(ok=True, head_seq=max(head, verified), verified_seq=verified)

    def task_list(self, labels: Mapping[str, str] | None = None) -> list[Task]:
        self._gate("task_list")
        return list(self._component("tasks").list(dict(labels) if labels else None))

    def task_get(self, task: str, version: str | None = None) -> TaskDetail:
        self._gate("task_get")
        store = self._component("tasks")
        record: Task = store.get(task)
        tv: TaskVersion = store.version(task, version)
        head: TaskVersion | None = store.version(task) if record.head else None
        evidence: list[EvidenceSummary] = []
        stale: list[str] = []
        total, after = 0, None
        while True:  # every committed trial, a page at a time: evidence is capped, stale is complete
            page = self._repo.trials(
                task=task, state=TrialState.COMMITTED.value, limit=TASK_EVIDENCE_MAX, after=after
            )
            for trial in page:
                total += 1
                kind = trial.spec.kind
                if len(evidence) < TASK_EVIDENCE_MAX:
                    current = head is not None and trial.spec.dep_key == head.dep_key(kind)
                    evidence.append(
                        EvidenceSummary(
                            trial=trial.id,
                            arm=trial.spec.arm,
                            kind=kind,
                            verdict=trial.verdict,
                            dep_key=trial.spec.dep_key,
                            current=current,
                        )
                    )
                applies = trial.spec.dep_key == tv.dep_key(kind)
                if trial.verdict is Verdict.STALE or (trial.verdict in REWARD_VERDICTS and not applies):
                    stale.append(trial.id)
            if len(page) < TASK_EVIDENCE_MAX:
                break
            after = page[-1].id
        wanted = set(record.decisions)
        decisions = [
            d
            for d in self._repo.decisions()
            if d.id in wanted or d.scope == f"task:{task}" or f"task:{task}" in d.links
        ]
        return TaskDetail(
            task=record,
            version=tv,
            is_head=record.head == tv.id,
            evidence=evidence,
            evidence_total=total,
            truncated=total > len(evidence),
            stale=stale,
            decisions=decisions,
        )

    def campaign_list(self) -> list[CampaignStatus]:
        self._gate("campaign_list")
        clock = PolicyTime(self._cfg.limits.policy_request_timeout_s)  # one for every campaign's tasks
        out = []
        for name in self._repo.campaign_names():
            record = self._repo.campaign(name)
            if record is not None:
                out.append(self._status(record, clock))
        return out

    def campaign_get(self, campaign: str) -> CampaignStatus:
        self._gate("campaign_get")
        clock = PolicyTime(self._cfg.limits.policy_request_timeout_s)
        return self._status(self._repo.require_campaign(campaign), clock)

    def trial_get(self, trial: str) -> Trial:
        self._gate("trial_get")
        return self._shown_trials([self._repo.require_trial(trial)])[0]

    def _shown_trials(self, trials: list[Trial]) -> list[Trial]:
        """Trials as this caller may see them: the fencing pair of a trial lease (``lease_id``,
        ``lease_epoch``) only for owners and for the user whose worker holds it."""
        if self.principal.role in (Role.OWNER, Role.SYSTEM):
            return trials
        owners: dict[str, str | None] = {}
        shown: list[Trial] = []
        for t in trials:
            if t.lease_id is None and t.lease_epoch is None:
                shown.append(t)
                continue
            if t.host is not None and t.host not in owners:
                host = self._repo.host(t.host)
                owners[t.host] = host.registered_by.user if host and host.registered_by else None
            if t.host is not None and owners.get(t.host) == self.principal.user:
                shown.append(t)
            else:
                shown.append(t.model_copy(update={"lease_id": None, "lease_epoch": None}))
        return shown

    def trial_list(
        self,
        campaign: str | None = None,
        state: str | None = None,
        verdict: Verdict | None = None,
        limit: int = 200,
        after: str | None = None,
    ) -> list[Trial]:
        """Trials in creation order; ``after`` (a trial id from the last page) continues after it."""
        self._gate("trial_list")
        if state is not None:
            try:
                TrialState(state)
            except ValueError as exc:
                raise InvalidRequest(
                    f"unknown trial state {state!r}",
                    field="state",
                    fix=f"use one of {', '.join(s.value for s in TrialState)}",
                ) from exc
        if after is not None and not self._repo.trial_exists(after):
            raise InvalidRequest(
                f"unknown trial {after!r} for after",
                field="after",
                fix="pass the id of the last trial of the previous page to continue after it, or leave "
                "after out to start at the first trial",
            )
        page = _page_size(limit, self._cfg.limits.trial_page_max)
        return self._shown_trials(
            self._repo.trials(campaign=campaign, state=state, verdict=verdict, limit=page, after=after)
        )

    def explain_placement(
        self, trial: str | None = None, request: PlacementRequest | None = None
    ) -> PlacementExplanation:
        self._gate("explain_placement")
        hosts = self._repo.hosts()
        clock = PolicyTime(self._cfg.limits.policy_request_timeout_s)  # one for all its hosts
        if trial is not None:
            t = self._repo.require_trial(trial)
            record = self._repo.campaign(t.spec.campaign) if t.spec.campaign else None
            labels, _ = self._repo.trial_extra(t.id)
            arm = self._arm(record, t.spec.arm)
            explanation = self._plane.scheduler.explain(
                hosts,
                task=t.spec.task,
                version=t.spec.task_version,
                labels=labels,
                arm=arm,
                arm_name=t.spec.arm,
                campaign=record,
                trial=t,
                now=self._now(),
                clock=clock,
            )
            queued = t.state is TrialState.QUEUED
            held = TokenCaps(self).hold(t.launched_by.token_id) if queued else None
            budget = self._budget_hold(record) if queued else None
            explanation = self._capped_explanation(explanation, budget, rule="core.budget.usd")
            return self._capped_explanation(explanation, held)
        if request is None:
            raise InvalidRequest("explain_placement needs a trial id or a request {task, arm, campaign}")
        store = self._component("tasks")
        tv: TaskVersion = store.version(request.task, request.version)
        record = self._repo.require_campaign(request.campaign) if request.campaign else None
        if record is None and request.arm:
            record = self._campaign_of_arm(request.arm)
        arm = self._arm(record, request.arm) if request.arm else None
        if record is not None and request.arm and arm is None:
            raise NotFound("arm", request.arm, campaign=record.name)
        explanation = self._plane.scheduler.explain(
            hosts,
            task=request.task,
            version=tv.id,
            labels=tv.labels,
            arm=arm,
            arm_name=request.arm,
            campaign=record,
            trial=None,
            launcher=self.principal.user,  # a hypothetical trial would be the caller's
            clock=clock,
        )
        explanation = self._capped_explanation(explanation, self._budget_hold(record), rule="core.budget.usd")
        return self._capped_explanation(explanation, TokenCaps(self).hold(self.principal.token_id))

    @staticmethod
    def _capped_explanation(
        explanation: PlacementExplanation, held: str | None, *, rule: str = "core.token.cap"
    ) -> PlacementExplanation:
        """``rule`` on every host while it holds the trial back: ``core.token.cap`` (the launching
        token's caps) or ``core.budget.usd`` (the campaign's ``budget.max_usd``); ``lease_trial``
        applies them too, so no host would get it now."""
        if held is None:
            return explanation
        hosts = [
            h.model_copy(
                update={
                    "eligible": False,
                    "violated": [*h.violated, rule],
                    "reasons": [*h.reasons, held],
                }
            )
            for h in explanation.hosts
        ]
        return explanation.model_copy(update={"hosts": hosts, "would_choose": None})

    def _campaign_of_arm(self, arm: str) -> CampaignRecord:
        """The one campaign that defines ``arm`` (an arm name means nothing without its campaign)."""
        found = [
            record
            for record in (self._repo.campaign(name) for name in self._repo.campaign_names())
            if record is not None and any(a.name == arm for a in record.spec.arms)
        ]
        if len(found) == 1:
            return found[0]
        if not found:
            raise NotFound(
                "arm",
                arm,
                f"no campaign defines arm {arm!r}; apply a campaign with that arm first, or pass the "
                "campaign whose spec defines it (campaign=<name>; CLI: --campaign <name>)",
            )
        names = sorted(r.name for r in found)
        raise InvalidRequest(
            f"arm {arm!r} is defined by campaigns {', '.join(names)}; pass campaign=<one of them>",
            field="campaign",
            candidates=names,
        )

    def results_query(self, sql: str, max_rows: int | None = None) -> QueryResult:
        self._gate("results_query")
        limits = self._cfg.limits
        cap = (
            limits.query_max_rows
            if max_rows is None
            else _page_size(max_rows, limits.query_max_rows, "max_rows")
        )
        return self._component("catalog").query(sql, max_rows=cap, timeout_s=limits.query_timeout_s)

    def rollout_list(
        self,
        trial: str,
        prefix: str = "",
        offset: int = 0,
        limit: int | None = None,
        attempt: int | None = None,
    ) -> list[BundleEntry]:
        self._gate("rollout_list")
        found = self._repo.require_trial(trial)
        if offset < 0:
            raise InvalidRequest("offset must be >= 0")
        cap = self._cfg.limits.rollout_list_max
        size = cap if limit is None else _page_size(limit, cap)
        chosen = self._bundle_attempt(found, attempt)
        with self._no_bundle_reason(found, chosen), self._integrity(trial):
            index = self._component("bundles").index(trial, chosen)
        return [e for e in index.entries if e.path.startswith(prefix)][offset : offset + size]

    @staticmethod
    @contextmanager
    def _no_bundle_reason(trial: Trial, attempt: int | None) -> Iterator[None]:
        """A rollout read of an attempt that has no stored bundle because its worker released it
        with the logs withheld (a scrub finding) or not kept says so, instead of the generic "has not
        uploaded one" (round 11, C23). Only the worker's structured record decides that
        (``AttemptRecord.logs``, sent as ``release_trial``'s ``logs``): the release detail is free
        text that starts with what the adapter or trial wrote, so a marker in it proves nothing
        (round 11 review). The worker's note from the detail is quoted as untrusted text when
        there is one. ``attempt``: the one asked for; ``None`` (no attempt asked and no bundle to
        default to): the newest ended attempt. Only a ``bundle`` NotFound of an attempt without a
        bundle in its record is rewritten."""
        try:
            yield
        except NotFound as exc:
            if exc.details.get("kind") != "bundle":
                raise
            asked = exc.details.get("attempt") if attempt is None else attempt
            ended = [h for h in trial.history if asked is None or h.attempt == asked]
            record = ended[-1] if ended else None
            if record is None or record.bundle is not None or record.logs is None:
                raise
            detail = record.detail or ""
            at = max(detail.rfind(m) for m in RELEASE_NOTE_MARKERS)
            note = detail[at:] if at >= 0 else ""
            withheld = record.logs == "withheld"
            why = "withheld (a scrub finding)" if withheld else "not kept"
            kept = (
                f"the logs stay in the worker's quarantine directory on host {record.host}; "
                if withheld and record.host
                else ""
            )
            quoted = (
                f"; the worker's note (untrusted trial text): {quote_untrusted(note, 300)}" if note else ""
            )
            raise NotFound(
                "bundle",
                trial.id,
                f"attempt {record.attempt} of trial {trial.id} has no stored bundle: its worker "
                f"released it with the attempt's logs {why}{quoted}",
                attempt=record.attempt,
                reason="logs_withheld" if withheld else "logs_not_kept",
                fix=(
                    f"the attempt's release detail says why (trial_list; CLI: nacra trials get "
                    f"{trial.id}); {kept}another attempt may have a bundle (rollout ls --attempt <n>)"
                ),
            ) from None

    @staticmethod
    def _bundle_attempt(trial: Trial, attempt: int | None) -> int | None:
        """The attempt whose bundle a rollout read serves: ``attempt``, else that of
        ``Trial.latest_bundle`` (the committed bundle, else the newest ended attempt's), else
        ``None`` (the bundle reader's own default)."""
        if attempt is not None:
            if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
                raise InvalidRequest("attempt must be a whole number of at least 1", field="attempt")
            return attempt
        latest = trial.latest_bundle
        return latest.attempt if latest is not None else None

    @contextmanager
    def _integrity(self, trial: str) -> Iterator[None]:
        """Record a read that proves a stored object corrupt, or a committed one lost, as
        ``store.corrupt`` (once per open issue), and point the caller at the verify that re-checks it."""
        try:
            yield
        except Conflict as exc:
            reason = exc.details.get("reason")
            if reason in ("index_mismatch", "member_mismatch", "cas_mismatch", "frame_corrupt"):
                self._record_read_corruption(trial, exc)
                # replaces Conflict's generic fix: re-reading would hit the same damaged bytes; a frame
                # or a member is re-checked only by a deep verify (a plain one re-hashes the bundle
                # against the digest its worker committed, which a bundle built corrupt matches)
                exc.details["fix"] = (
                    f"ask an owner to run `nacra store verify --trial {trial} --deep` (it records the "
                    "issue; only --deep re-checks a frame or a member)"
                    if reason in ("member_mismatch", "frame_corrupt")
                    else f"ask an owner to run `nacra store verify --trial {trial}` (it records the issue)"
                )
            raise
        except NotFound as exc:
            lost = self._lost_committed_object(trial, exc)
            if lost is None:
                raise
            blob = self._lost_cas_blob(trial, exc)
            if blob is not None:
                raise self._read_lost_blob(trial, *blob) from None
            message = (
                f"{lost} of committed trial {trial} is missing from the store (it was verified at commit)"
            )
            self._open_store_issue(
                trial,
                {
                    "what": "bundle",
                    "digest": None,
                    "quarantined": None,
                    "trials": [trial],
                    "trials_total": 1,
                    "error": f"missing: {message}"[:300],
                    "found_by": f"read:{trial}",
                },
            )
            raise NotFound(
                str(exc.details.get("kind") or "blob"),
                str(exc.details.get("id") or trial),
                message,
                reason="missing",
                trial=trial,
                fix=(
                    f"ask an owner to run `nacra store verify --trial {trial}` (it re-checks every "
                    "object of the trial); a store restored from an older backup or a recreated bucket "
                    "loses objects committed since"
                ),
            ) from None

    def _lost_committed_object(self, trial: str, exc: NotFound) -> str | None:
        """What a ``NotFound`` from the store names when it is an object of ``trial``'s committed
        bundle (index, bundle, result or one of its CAS blobs), else ``None`` (not committed, another
        attempt, or a member path the index does not list)."""
        t = self._repo.trial(trial)
        if t is None or t.bundle is None:
            return None
        kind, ident = exc.details.get("kind"), str(exc.details.get("id") or "")
        if kind == "bundle" and ident == trial and exc.details.get("attempt") in (None, t.bundle.attempt):
            return "the bundle index"
        committed = ident.startswith(f"bundles/{trial}/a{t.bundle.attempt}/")
        if kind == "blob" and (committed or ident in {cas_key(d) for d in t.bundle.cas}):
            return f"object {ident!r}"
        return None

    def _lost_cas_blob(self, trial: str, exc: NotFound) -> tuple[str, str] | None:
        """``(key, digest)`` when a ``NotFound`` names a CAS blob of ``trial``'s committed bundle."""
        t = self._repo.trial(trial)
        if t is None or t.bundle is None or exc.details.get("kind") != "blob":
            return None
        key = str(exc.details.get("id") or "")
        return next(((key, d) for d in t.bundle.cas if cas_key(d) == key), None)

    def _read_lost_blob(self, trial: str, key: str, digest: str) -> NotFound:
        """A read found a CAS blob of ``trial``'s committed bundle gone from the store. Its issue is
        the blob's own (subject: the blob, as ``store verify`` records a missing blob: one issue
        whichever trial or check finds it, which the commit that uploads the blob again closes), and
        the error says what the reader says of it: since when it is in quarantine (no backup advice:
        a worker that produces it uploads it again), else that it was lost after its commit."""
        from nacra.control.brief import open_store_issues

        describe = getattr(self._component("bundles"), "missing_cas", None)
        found = describe(digest) if callable(describe) else None
        quarantined = found.details.get("quarantined") if isinstance(found, Conflict) else None
        if quarantined and found is not None:
            message = f"{found.message}; committed trial {trial} references it"
            fix = (
                "a commit of a trial that produces the same file uploads the blob again and closes its "
                f"store issue (`nacra brief` shows it); the copy that failed verification is kept at "
                f"{quarantined}"
            )
        else:
            message = (
                f"object {key!r} of committed trial {trial} is missing from the store (it was verified "
                "at commit)"
            )
            fix = (
                f"ask an owner to run `nacra store verify --trial {trial}` (it re-checks every object of "
                "the trial); a store restored from an older backup or a recreated bucket loses objects "
                "committed since"
            )
        if key not in open_store_issues(self._plane):  # else this trial counts in the blob's issue
            trials = self._trials_referencing(digest)
            self._open_store_issue(
                key,
                {
                    "what": "CAS blob",
                    "digest": digest,
                    "quarantined": quarantined,
                    "trials": trials[:50],
                    "trials_total": len(trials),
                    "error": message[:300],
                    "reason": "cas_missing",
                    "found_by": f"read:{trial}",
                },
            )
        details: dict[str, Any] = {"reason": "missing", "trial": trial, "digest": digest, "fix": fix}
        if quarantined:
            details["quarantined"] = quarantined
        return NotFound("blob", key, message, **details)

    def rollout_read(
        self, trial: str, path: str, offset: int = 0, limit: int = 65536, attempt: int | None = None
    ) -> RolloutChunk:
        self._gate("rollout_read")
        found = self._repo.require_trial(trial)
        if offset < 0:
            raise InvalidRequest("offset must be >= 0")
        cap = _page_size(limit, self._cfg.limits.rollout_read_max_bytes)
        reader = self._component("bundles")
        chosen = self._bundle_attempt(found, attempt)
        with self._no_bundle_reason(found, chosen), self._integrity(trial):
            index = reader.index(trial, chosen)
            entry = index.find(path)
            if entry is None:
                raise NotFound("bundle member", path, trial=trial, attempt=index.attempt)
            data: bytes = (
                reader.read(trial, path, offset, cap, attempt=index.attempt) if offset < entry.size else b""
            )
        from nacra.store.reader import chunk_text

        # A character cut by the byte cap stays for the next chunk, a chunk starting inside one
        # returns just its tail (round 9, C33); other bytes are binary (base64).
        data, encoding, text = chunk_text(data)
        return RolloutChunk(
            trial=trial,
            path=path,
            attempt=index.attempt,
            offset=offset,
            size=entry.size,
            encoding=encoding,
            data=text,
            eof=offset + len(data) >= entry.size,
            next_offset=offset + len(data),
            digest=entry.digest,
        )

    def decision_list(self, state: str | None = None, scope: str | None = None) -> list[Decision]:
        self._gate("decision_list")
        if state is not None:
            try:
                DecisionState(state)
            except ValueError as exc:
                raise InvalidRequest(f"unknown decision state {state!r}") from exc
        return self._repo.decisions(state=state, scope=scope)

    def policy_list(self) -> list[Policy]:
        self._gate("policy_list")
        return self._repo.policies()

    def policy_sync(self, adopt: Sequence[str] = ()) -> PolicySync:
        """Re-read ``policies/*.cel`` now (as at start): new and changed files are recorded as
        ``policy.set`` by this human owner; files that do not load are reported, the others load. A
        changed file whose policy was last set through the API is reported in ``ignored`` and not
        applied, unless ``adopt`` names that policy: this human owner then records the file over the
        API version (it is never done implicitly)."""
        self._gate("policy_sync")
        names = [_check_name(name, "policy") for name in adopt]
        for name in names:
            if not (self._cfg.policies_dir / f"{name}.cel").is_file():
                raise InvalidRequest(
                    f"nothing to adopt: there is no policies/{name}.cel in the control plane's home",
                    field="adopt",
                    fix=f"write policies/{name}.cel on the control host first (`nacra policy show {name}` "
                    "prints the content in force), or put the policy with `nacra policy put`",
                )
        recorded = self._plane.sync_policy_files(self.principal, adopt=names)
        return PolicySync(
            recorded=recorded,
            errors=dict(self._plane.policy_file_errors),
            ignored=dict(self._plane.policy_ignored_files),
        )

    def account_list(self) -> list[Account]:
        self._gate("account_list")
        return self._repo.accounts()

    def host_list(self) -> list[Host]:
        self._gate("host_list")
        return self._repo.hosts()

    def user_list(self) -> list[User]:
        self._gate("user_list")
        return self._repo.users()

    def token_list(self, user: str | None = None) -> list[TokenInfo]:
        """The caller's tokens (owners: any user's); an agent session sees only its own token. Token
        digests are never part of the output."""
        self._gate("token_list")
        target = user or self.principal.user
        if target != self.principal.user and self.principal.role is not Role.OWNER:
            raise Forbidden(
                "only owners list other users' tokens",
                role=self.principal.role.value,
                required=["owner"],
                fix="list your own tokens (token_list without user; CLI: nacra token list without "
                f"--user), or ask an owner to list {target}'s",
            )
        tokens = self._repo.tokens(target)
        if self.principal.is_agent:
            if target != self.principal.user:
                raise PolicyDenied(
                    "core.principal.human_only",
                    "ask your user to run `nacra token list --user ...`",
                    "listing another user's tokens is reserved for a human owner",
                )
            tokens = [t for t in tokens if t.id == self.principal.token_id]
        return [public_token(t) for t in tokens]

    # ---------------------------------------------------------------------------- read helpers

    @staticmethod
    def _arm(record: CampaignRecord | None, name: str | None) -> Any:
        if record is None or name is None:
            return None
        try:
            return record.spec.arm(name)
        except KeyError:
            return None

    def _arm_stats(self, record: CampaignRecord, task: str | None = None) -> dict[str, ArmStats]:
        by_arm, ended_by_arm, tasks = self._repo.arm_counts(record.name, task)
        return self._stats_of(record, by_arm, ended_by_arm, 1 if task is not None else max(1, tasks), task)

    @staticmethod
    def _stats_of(
        record: CampaignRecord,
        by_arm: Mapping[str, Mapping[Verdict, int]],
        ended_by_arm: Mapping[str, Mapping[TrialState, int]],
        task_count: int,
        task: str | None,
    ) -> dict[str, ArmStats]:
        """The :class:`ArmStats` of each arm of ``record`` from its counts (:meth:`Repo.arm_counts`)."""
        stats: dict[str, ArmStats] = {}
        for arm in record.spec.arms:
            planned = arm.k * len(set(arm.kinds)) * task_count
            counts = by_arm.get(arm.name) or dict.fromkeys(Verdict, 0)
            ended = ended_by_arm.get(arm.name) or {TrialState.FAILED: 0, TrialState.QUARANTINED: 0}
            stats[arm.name] = ArmStats(
                arm=arm.name,
                task=task,
                planned=planned,
                genuine_pass=counts[Verdict.GENUINE_PASS],
                genuine_fail=counts[Verdict.GENUINE_FAIL],
                void=counts[Verdict.VOID],
                infra=counts[Verdict.INFRA],
                stale=counts[Verdict.STALE],
                pending=counts[Verdict.PENDING],
                failed=ended[TrialState.FAILED],
                quarantined=ended[TrialState.QUARANTINED],
            )
        return stats

    @staticmethod
    def _qualify_context(
        record: CampaignRecord, task: str, first: tuple[str, dict[str, str]] | None
    ) -> dict[str, Any]:
        """A qualify policy's input for ``task``: ``first`` is the task version and labels its first
        trial recorded (:meth:`Repo.first_trial_facts`)."""
        version, labels = first if first is not None else ("", {})
        return {
            "task": {"name": task, "version": version, "labels": dict(labels)},
            "campaign": {"name": record.name, "labels": dict(record.spec.labels)},
            "params": dict(record.spec.params),
        }

    def _status(self, record: CampaignRecord, clock: PolicyTime) -> CampaignStatus:
        """``qualified`` of a task not decided yet is its qualify policies' result now; once the
        request's policy time (``clock``) is spent the remaining tasks show ``None`` (unknown).

        The policy time charges only the evaluations, so the reads around them are made in bulk, a
        fixed number per campaign (the tasks, every task's arm counts, every task's first trial),
        never one per task: however many tasks a campaign has, what is not charged stays a few
        grouped reads."""
        resource = resource_for(LeaseKind.CONTROLLER, record.name)
        controller = self._leases.current(resource)
        if controller is not None and controller.expired(self._now()):
            controller = None
        qualified: dict[str, bool | None] = dict(record.decided)
        engine = self._plane.components.policy
        names = self._bound_names(record.spec, PolicyHook.QUALIFY)
        qualify = self._bound_policies(names, PolicyHook.QUALIFY)
        if len(qualify) < len(names):
            qualify = []  # a bound qualify policy does not count (not defined): report counts only
        if engine is not None and qualify:
            pending = [t for t in self._repo.campaign_tasks(record.name) if t not in qualified]
            counts = self._repo.arm_counts_by_task(record.name) if pending else {}
            firsts = self._repo.first_trial_facts(record.name) if pending else {}
            for task in pending:
                if clock.spent:
                    qualified[task] = None
                    continue
                try:
                    by_arm, ended = counts.get(task, ({}, {}))
                    arms = self._stats_of(record, by_arm, ended, 1, task)
                    context = self._qualify_context(record, task, firsts.get(task))
                    with clock.measure():  # building its input is not policy time
                        qualified[task] = engine.qualify(qualify, arms, context)
                except Exception:  # a broken user policy must not break status reads
                    log.exception("qualify evaluation failed for %s/%s", record.name, task)
                    qualified[task] = None
        return CampaignStatus(
            name=record.name,
            spec=record.spec,
            spec_hash=record.spec_hash,
            created_by=record.created_by,
            controller=controller,
            paused=self._paused()[0],
            stats=list(self._arm_stats(record).values()),
            qualified=qualified,
            created_at=record.created_at,
            updated_at=record.updated_at,
            version=record.version,
        )

    # ================================================================================ controller

    def controller_acquire(self, campaign: str, op_id: str) -> Mutation[Lease]:
        _check_name(campaign, "campaign")

        def body(ctx: _Ctx) -> Lease:
            self._check_campaign_member(campaign)
            resource = resource_for(LeaseKind.CONTROLLER, campaign)
            current = self._leases.current(resource)
            renewed = False
            if (
                current is not None
                and not current.expired(self._now())
                and same_holder(current.holder, self.principal)
            ):
                lease = self._leases.renew(current.id, current.epoch)
                renewed = True
            else:
                try:
                    lease = self._leases.acquire(
                        LeaseKind.CONTROLLER, resource, self.principal, self._cfg.leases.controller_ttl_s
                    )
                except CampaignControlled:
                    held = self._leases.current(resource)
                    if held is None:
                        raise
                    raise self._controlled(campaign, held) from None
            ctx.emit(
                K.CONTROLLER_ACQUIRED,
                {
                    "lease_id": lease.id,
                    "epoch": lease.epoch,
                    "holder": lease.holder.label,
                    "renewed": renewed,
                    "expires_at": format_ts(lease.expires_at),
                },
                subject=campaign,
                campaign=campaign,
            )
            return lease

        return self._mutate(
            "controller_acquire", op_id, {"campaign": campaign}, Lease, body, stale=self._stale_lease
        )

    def controller_release(self, campaign: str, lease_id: str, op_id: str) -> Mutation[None]:
        """End a controller lease: its holder, the campaign's creator acting as a human (a member's
        or anyone's lease on their own applied campaign, for example to take a member off
        ``members``), or a human owner (a lease squatting a name nobody applied, too). The event
        names whose lease another principal ended (``override_of``). A lease that already ended is
        ``LeaseLost`` ("already ended": nothing to release) for every caller, before the holder
        check, so nobody is told to ask a holder that no longer holds anything."""

        def body(ctx: _Ctx) -> None:
            lease = self._leases.get(lease_id)
            if lease is None or lease.resource != resource_for(LeaseKind.CONTROLLER, campaign):
                raise NotFound("controller lease", lease_id, campaign=campaign)
            mine = same_holder(lease.holder, self.principal)
            ended = self._leases.state(lease.id)
            allowed = mine or self._is_owner_human() or self._is_creator_human(campaign)
            if ended in (None, "active") and not allowed:
                raise self._controlled(campaign, lease)
            if ended not in (None, "active"):
                raise LeaseLost(
                    lease.id,
                    f"controller lease {lease.id!r} of {campaign!r} already ended ({ended})",
                    resource=lease.resource,
                    epoch=lease.epoch,
                    current_epoch=self._leases.current_epoch(lease.resource),
                    state=ended,
                    fix="nothing to release; acquire it again if you need the campaign (controller_acquire "
                    "with a new op_id; CLI commands acquire it for you)",
                )
            self._leases.release(lease.id, lease.epoch)
            data: dict[str, Any] = {"lease_id": lease.id}
            if not mine:
                data["override_of"] = lease.holder.label
            ctx.emit(K.CONTROLLER_RELEASED, data, subject=campaign, campaign=campaign)

        return self._mutate(
            "controller_release", op_id, {"campaign": campaign, "lease_id": lease_id}, None, body
        )

    def _is_creator_human(self, campaign: str) -> bool:
        """Whether the caller is the applied campaign's creator acting as a human (no agent session)."""
        record = self._repo.campaign(campaign)
        if record is None or not self.principal.is_human:
            return False
        return record.created_by.user == self.principal.user

    def _controlled(self, campaign: str, lease: Lease) -> CampaignControlled:
        """``CampaignControlled`` for ``lease``, with a fix that names who can end it for the caller.
        A human who may end it (``controller_release``: a human owner, or the campaign's creator) is
        told to do so now with ``nacra campaign release`` first, whoever holds it (their own agent
        session included, which may renew it for as long as it runs); human callers get CLI steps,
        agent sessions MCP ones."""
        until = format_ts(lease.expires_at)
        record = self._repo.campaign(campaign)
        human = self.principal.is_human
        release = f"`nacra campaign release {campaign}`"
        again = "then run your command again" if human else "then call controller_acquire again"
        own = human and lease.holder.user == self.principal.user
        holder = f"your own agent session {lease.holder.label}" if own else lease.holder.label
        wait = f"wait until it lapses (at {until}, unless renewed)"
        creator = record is not None and record.created_by.user == self.principal.user
        if human and (creator or self._is_owner_human()):
            role = f"you created {campaign!r} and, as a human," if creator else "as a human owner you"
            fix = (
                f"{role} can end that lease now: {release}; or ask {holder} to release it, or {wait}; {again}"
            )
            return CampaignControlled(
                campaign, lease.holder.label, expires_at=until, lease_id=lease.id, fix=fix
            )
        fix = (
            f"stay read-only for campaign {campaign!r}: ask {holder} to release the controller lease, or "
            f"{wait}, {again}"
        )
        if own:
            fix += (
                "; or end your agent session's leases by revoking its sub-token (`nacra token list`, then "
                "`nacra token revoke <token>`)"
            )
        if record is None:
            fix += (
                f"; nobody has applied {campaign!r} yet: use another campaign name, or ask a human owner to "
                f"end the lease ({release})"
            )
        elif creator:  # an agent session of the creator's user
            fix += f"; your user created {campaign!r} and, as a human, can end that lease ({release})"
        elif lease.holder.user != record.created_by.user:
            fix += f"; its creator {record.created_by.user} or a human owner can end the lease ({release})"
        return CampaignControlled(campaign, lease.holder.label, expires_at=until, lease_id=lease.id, fix=fix)

    def _check_campaign_member(self, campaign: str, spec: CampaignSpec | None = None) -> None:
        """``core.campaign.owner``: an existing campaign is controlled only by its creator, the users
        its spec lists in ``members``, or a human owner. A campaign nobody applied yet is anyone's.

        ``spec`` (about to be applied): changing ``members`` grants or takes away control, so only
        the creator or a human owner does it (``core.campaign.owner`` for a member), and only as a
        human (``core.principal.human_only`` for an agent session, the creator's own included); a
        new campaign's ``members`` count as a change from none. Likewise an agent session's spec may
        not loosen the bindings of a hook in ``control.human_only_policy_hooks``
        (:meth:`_loosened_bindings`; a new campaign's bindings count as added), nor change ``params``
        or ``budget`` of an applied campaign that binds a policy under such a hook
        (:meth:`_guarded_spec_changes`). :meth:`_spec_refusals` lists the refusals of ``spec``."""
        record = self._repo.campaign(campaign)
        if (refusal := self._non_member_refusal(record)) is not None:
            raise refusal
        if spec is not None:
            refusals = self._spec_refusals(record, spec)
            if refusals:
                raise refusals[0]

    def _non_member_refusal(self, record: CampaignRecord | None) -> PolicyDenied | None:
        """``core.campaign.owner`` when the caller is neither the creator of the applied campaign
        ``record``, one of its members nor a human owner; ``None`` otherwise (and for a campaign
        nobody applied yet)."""
        if record is None or self._is_owner_human():
            return None
        user, creator, campaign = self.principal.user, record.created_by.user, record.name
        if user == creator or user in record.spec.members:
            return None
        return PolicyDenied(
            "core.campaign.owner",
            f"campaign {campaign!r} belongs to {creator}: ask {creator} or a human owner to act or "
            "to add you to its members, or use another campaign name",
            f"campaign {campaign!r} was created by {creator!r} and {user!r} is not one of its members",
        )

    def _spec_refusals(self, record: CampaignRecord | None, spec: CampaignSpec) -> list[PolicyDenied]:
        """The refusals the caller's apply of ``spec`` meets for what it changes of the applied
        campaign ``record`` (``None``: a new one), in the order :meth:`_check_campaign_member` raises
        them: ``core.campaign.owner`` for a caller who is not a member of the applied campaign (the
        controller lease and the apply refuse them; round 10, C21) or a members change by anyone but
        the creator or a human owner, then ``core.principal.human_only`` for an agent session's
        members change, loosened bindings and guarded ``params``/``budget`` changes. A dry run lists
        them as warnings."""
        campaign = spec.name
        out: list[PolicyDenied] = []
        changes = sorted(spec.members) != sorted(record.spec.members if record else [])
        if (outsider := self._non_member_refusal(record)) is not None:
            out.append(outsider)
        elif record is not None and not self._is_owner_human():
            creator = record.created_by.user
            if self.principal.user != creator and changes:
                out.append(
                    PolicyDenied(
                        "core.campaign.owner",
                        f"keep members as they are; only {creator} or a human owner changes who controls "
                        f"{campaign!r}",
                        f"{self.principal.user!r} may not change the members of campaign {campaign!r}",
                    )
                )
        if self.principal.is_human:
            return out
        if changes:
            out.append(
                PolicyDenied(
                    "core.principal.human_only",
                    "keep members as they are (leave them out of a new campaign) and ask your user to apply "
                    "the spec that changes them with their own token (CLI)",
                    f"changing who controls campaign {campaign!r} (members) is reserved for a human",
                )
            )
        loosened = self._loosened_bindings(record.spec.policies if record else None, spec.policies)
        if loosened:
            out.append(
                PolicyDenied(
                    "core.principal.human_only",
                    "keep those bindings as they are (you may add approval, verdict and placement policies, "
                    "or drop confirm ones) and ask your user to apply the spec that loosens them with their "
                    "own token (CLI)",
                    f"the spec loosens guarded policy bindings of campaign {campaign!r} "
                    f"({', '.join(loosened)}); loosening the hooks in control.human_only_policy_hooks is "
                    "reserved for a human",
                    bindings=loosened,
                )
            )
        guarded = self._guarded_spec_changes(record, spec)
        if guarded and record is not None:
            # The applied values of the changed keys go with the refusal (MCP has no campaign_get;
            # owner decision pending, safe default: the refusal carries them, no new tool): in the
            # message (a dry run lists it as a warning) and exactly as <field>_applied.
            applied_spec = record.spec.model_dump(mode="json")
            applied = {
                name: {k: v for k, v in (applied_spec[name] or {}).items() if k in keys and v is not None}
                for name, keys in guarded.items()
            }

            def was(name: str, key: str) -> str:
                if key not in applied[name]:
                    return f"{key} (not in the applied spec)"
                value = json.dumps(applied[name][key], ensure_ascii=False)
                return f"{key} (applied: {value if len(value) <= 40 else value[:38] + '…' + value[-1]})"

            shown = "; ".join(
                f"{name} {', '.join(was(name, k) for k in keys)}" for name, keys in guarded.items()
            )
            hooks = ", ".join(h.value for h in self._cfg.control.human_only_policy_hooks)
            guards = self._guarding_bindings(record, spec)
            what = " and ".join(guarded)
            it_is, them = ("it is", "it") if what == "budget" else ("they are", "them")
            out.append(
                PolicyDenied(
                    "core.principal.human_only",
                    f"keep {what} as {it_is} in the applied spec (the message names the applied value of "
                    f"each key you changed; CLI: nacra --json campaign get {campaign}) and ask your user to "
                    f"apply the spec that changes {them} with their own token (CLI)",
                    f"the spec changes {shown} of campaign {campaign!r}, which binds policies under "
                    f"control.human_only_policy_hooks ({hooks}): {'; '.join(guards)}; such policies may "
                    "take their thresholds from params and campaign.budget, so an agent session may not "
                    "change them",
                    guarded_by=guards,
                    **{f"{name}_changed": keys for name, keys in guarded.items()},
                    **{f"{name}_applied": applied[name] for name in guarded},
                )
            )
        return out

    def _guarded_spec_changes(
        self, record: CampaignRecord | None, spec: CampaignSpec
    ) -> dict[str, list[str]]:
        """``{field: [keys]}`` for each field of :data:`_GUARDED_SPEC_FIELDS` (``params``, ``budget``)
        whose keys ``spec`` adds, removes or sets to another value (with its type: ``2`` and ``2.0``
        differ; an unset budget limit is absent) relative to the applied campaign ``record``, while
        the campaign binds a policy under a hook in ``control.human_only_policy_hooks``: in its
        applied spec, in ``spec``, or through the home's ``policies.required``. The same keys as
        ``plan.params_changed`` / ``plan.budget_changed`` give approval policies. Empty for a new
        campaign (no guard to loosen yet) and for a campaign without such a binding."""
        if record is None or not _GUARDED_SPEC_FIELDS:
            return {}
        hooks = set(self._cfg.control.human_only_policy_hooks)
        if not any(self._bound_names(record.spec, h) or spec.policies.for_hook(h) for h in hooks):
            return {}
        from nacra.policy.context import changed_keys

        def values(of: CampaignSpec, name: str) -> dict[str, Any]:
            value = of.model_dump(mode="python")[name] or {}
            return {k: v for k, v in value.items() if v is not None}

        out: dict[str, list[str]] = {}
        for name in _GUARDED_SPEC_FIELDS:
            keys = changed_keys(values(record.spec, name), values(spec, name))
            if keys:
                out[name] = keys
        return out

    def _guarding_bindings(self, record: CampaignRecord, spec: CampaignSpec) -> list[str]:
        """The bindings that make :meth:`_guarded_spec_changes` guard ``params`` and ``budget``, as
        ``"<hook> <name> (<source>)"``: the source is ``policies.required`` (the home's config.yaml,
        which no spec can drop), ``applied spec`` and/or ``new spec``, so the refusal says which
        policy guards the campaign and where its binding comes from (round 9, C20)."""
        out: list[str] = []
        for hook in self._cfg.control.human_only_policy_hooks:
            sources: dict[str, list[str]] = {}
            for name in self._cfg.policies.required.for_hook(hook):
                sources.setdefault(name, []).append("policies.required")
            for name in record.spec.policies.for_hook(hook):
                sources.setdefault(name, []).append("applied spec")
            for name in spec.policies.for_hook(hook):
                sources.setdefault(name, []).append("new spec")
            out += [f"{hook.value} {name} ({', '.join(where)})" for name, where in sources.items()]
        return out

    def _loosened_bindings(self, before: PolicyBindings | None, after: PolicyBindings) -> list[str]:
        """The binding changes from ``before`` (the applied spec's; ``None`` for a new campaign) to
        ``after`` that loosen a hook listed in ``control.human_only_policy_hooks``
        (:data:`_BINDING_LOOSENS`), as ``"<hook> +<name>"`` (added) and ``"<hook> -<name>"`` (removed)."""
        guarded = set(self._cfg.control.human_only_policy_hooks)
        out: list[str] = []
        for hook in PolicyHook:
            if hook not in guarded:
                continue
            old = set(before.for_hook(hook)) if before is not None else set()
            new = set(after.for_hook(hook))
            adding, removing = _BINDING_LOOSENS[hook]
            out += [f"{hook.value} +{name}" for name in sorted(new - old)] if adding else []
            out += [f"{hook.value} -{name}" for name in sorted(old - new)] if removing else []
        return out

    def _require_controller(self, campaign: str, *, owner_override: bool = False) -> Lease | None:
        """The caller's controller lease of ``campaign`` (renewed), else ``CampaignControlled`` or
        ``PolicyDenied``. ``owner_override``: a human owner may act while nobody holds the lease.
        Membership is checked first (``core.campaign.owner``), so a user removed from ``members``
        cannot keep a lease alive by acting under it."""
        self._check_campaign_member(campaign)
        resource = resource_for(LeaseKind.CONTROLLER, campaign)
        current = self._leases.current(resource)
        if current is not None and not current.expired(self._now()):
            if same_holder(current.holder, self.principal):
                return self._leases.renew(current.id, current.epoch)
            raise self._controlled(campaign, current)
        if owner_override and self._is_owner_human():
            return None
        raise PolicyDenied(
            "core.campaign.controller",
            f"acquire the controller lease first: controller_acquire(campaign={campaign!r}) (CLI: nacra "
            f"campaign acquire {campaign}), then run your command again",
            f"changing campaign {campaign!r} needs its controller lease",
        )

    # ================================================================================ tasks

    def _stale_records(self, task: str, new_version: TaskVersion) -> list[VerdictRecord]:
        """Mark committed GENUINE_* trials whose dep key no longer matches ``new_version`` STALE.

        It looks only at dep keys, so it is idempotent and also catches evidence an earlier head
        move left unmarked (a crash between the git ref update and the SQLite commit). Each reason
        names the subtrees that differ between the version the trial ran against and
        ``new_version`` (every subtree when that version is gone from the head history)."""
        stale = [
            t
            for t in self._repo.trials(task=task, state=TrialState.COMMITTED.value)
            if t.verdict in REWARD_VERDICTS and t.spec.dep_key != new_version.dep_key(t.spec.kind)
        ]
        if not stale:
            return []
        machine = self._component("verdicts")
        groups: dict[str, list[Trial]] = {}
        for t in stale:
            groups.setdefault(t.spec.task_version, []).append(t)
        records: list[VerdictRecord] = []
        for ran_on, trials in groups.items():
            changed = self._changed_since(task, ran_on, new_version)
            records += machine.mark_stale(trials, changed=changed, now=self._now())
        return records

    def _changed_since(self, task: str, ran_on: str, version: TaskVersion) -> set[TaskSubtree]:
        """The subtrees that differ between the version a trial ran on and ``version`` (every subtree
        when that version is gone from the store)."""
        store = self._component("tasks")
        try:
            return set(store.changed_subtrees(store.version(task, ran_on), version))
        except (NotFound, InvalidRequest):
            return set(TaskSubtree)

    def _moved_on(self, ctx: _Ctx, trial: Trial, record: VerdictRecord) -> list[VerdictRecord]:
        """The STALE record owed by ``record`` when it ratifies GENUINE_* evidence of a task that moved
        since the trial was planned (its dep key is not the projected head's): a trial that commits
        after the import or workspace commit that changed what it depends on, or a proposal ratified
        after it. Such evidence is never current, so it is marked STALE in the same event, like the
        evidence of a head move (:meth:`_stale_records`, which sees only committed GENUINE_* trials)."""
        if not record.ratified or record.verdict not in REWARD_VERDICTS:
            return []
        head = self._projected_head(trial.spec.task)
        if head is None or trial.spec.dep_key == head.dep_key(trial.spec.kind):
            return []
        changed = self._changed_since(trial.spec.task, trial.spec.task_version, head)
        genuine = trial.model_copy(update={"verdict": record.verdict})
        records: list[VerdictRecord] = self._component("verdicts").mark_stale(
            [genuine], changed=changed, now=self._now()
        )
        if records:
            ctx.warnings.append(
                f"{trial.id} ran on {trial.spec.task}@{trial.spec.task_version[:12]}, but the task head is "
                f"now {head.id[:12]} ({records[0].reason}): its {record.verdict.value} is STALE, not "
                "current evidence; re-apply the campaign to run the head"
            )
        return records

    def _projected_head(self, task: str) -> TaskVersion | None:
        """The task head the event log has seen (not git's: a crash can move git's head first)."""
        seen = self._repo.task_head(task)
        if seen is None:
            return None
        try:
            return self._component("tasks").version(task, seen["version"])
        except (NotFound, InvalidRequest):
            return None

    def reconcile_task_heads(self) -> list[str]:
        """Record every task head that moved without an event (a crash between the git ref update
        and the SQLite commit, or a push to ``tasks.git``): one system ``task.version_created`` with
        ``origin: recovered`` and the STALE records its dep keys call for. Runs at start; returns the
        tasks recorded."""
        store = self._plane.components.tasks
        if store is None:
            return []
        system = Principal.system()
        ctx = _Ctx(self, None)
        recorded: list[str] = []
        with self._db.tx():
            seen = self._repo.task_heads()
            for task in store.list():
                if not task.head or seen.get(task.name, {}).get("version") == task.head:
                    continue
                version: TaskVersion = store.version(task.name)
                previous = self._projected_head(task.name)
                changed = set(store.changed_subtrees(previous, version)) if previous else set()
                records = self._stale_records(task.name, version)
                for record in records:
                    ctx.verdict(record)
                    ctx.ingest(record.trial)
                ctx.emit(
                    K.TASK_VERSION_CREATED,
                    {
                        **self._version_data(version, previous, changed, records),
                        "origin": "recovered",
                    },
                    subject=task.name,
                    principal=system,
                )
                recorded.append(task.name)
            self._stage_catalog(ctx)
        self._run_after(ctx)
        return recorded

    @staticmethod
    def _version_data(
        version: TaskVersion,
        previous: TaskVersion | None,
        changed: set[TaskSubtree],
        records: Sequence[VerdictRecord],
    ) -> dict[str, Any]:
        return {
            "task": version.task,
            "version": version.id,
            "commit": version.commit,
            "subtrees": {k.value: v for k, v in version.subtrees.items()},
            "previous": previous.id if previous else None,
            "changed": sorted(s.value for s in changed),
            "invalidated": [r.trial for r in records],
            "stale": [r.model_dump(mode="json") for r in records],
        }

    def _genuine_trials_exist(self, task: str) -> bool:
        return any(
            t.verdict in REWARD_VERDICTS
            for t in self._repo.trials(task=task, state=TrialState.COMMITTED.value)
        )

    def task_import(
        self,
        task: str,
        path: str,
        op_id: str,
        message: str = "import",
        labels: Mapping[str, str] | None = None,
        if_base: str | None = None,
        force: bool = False,
    ) -> Mutation[TaskVersion]:
        _check_name(task, "task")
        label_map = dict(labels or {})
        src = Path(path).expanduser()
        snap: dict[str, str] = {}  # the snapshot's tree, taken before the write transaction
        notes: list[str] = []
        held: dict[str, str] = {}  # the head commit a replay that still holds names

        def snapshot() -> str:
            if not src.is_dir():
                raise InvalidRequest(f"{path!r} is not a directory on the control host", field="path")
            return str(self._component("tasks").snapshot(src, warnings=notes, task=task))

        def prepare() -> None:
            # Reading and hashing the files is the slow part of an import: it holds no database
            # lock (objects are content-addressed, so an abandoned snapshot is harmless).
            snap["tree"] = snapshot()

        def body(ctx: _Ctx) -> TaskVersion:
            store = self._component("tasks")
            tree = snap.get("tree") or snapshot()  # prepare is skipped for a recorded op_id
            self._check_import_allowed(ctx, task, if_base, force)
            ctx.warnings.extend(notes)
            if self._genuine_trials_exist(task):
                self._component("verdicts")
            previous = self._projected_head(task)
            version: TaskVersion = store.advance(  # the ref move: compare-and-swap on if_base
                task,
                tree,
                message=message,
                author=self.principal,
                labels=label_map or None,
                if_base=if_base,
            )
            changed: set[TaskSubtree] = set()
            if previous is not None and previous.id != version.id:
                changed = set(store.changed_subtrees(previous, version))
            records = self._stale_records(task, version)  # always: it is idempotent
            for record in records:
                ctx.verdict(record)
                ctx.ingest(record.trial)
            ctx.emit(
                K.TASK_VERSION_CREATED,
                {**self._version_data(version, previous, changed, records), "origin": "import"},
                subject=task,
            )
            return version

        def stale(result: Mapping[str, Any]) -> str | None:
            # A recorded import holds while the task's head is the version it made: re-importing
            # earlier content after the head moved (A, B, then A again) is a new request. When
            # someone else moved it, the same request again is most likely a resend after a lost
            # answer: importing it again would silently replace their version, so it is refused.
            seen = self._repo.task_head(task)
            head = seen["version"] if seen is not None else None
            if head == result.get("id"):
                if seen is not None and seen["commit"]:  # A, B, A again: a newer commit of that tree
                    held["commit"] = str(seen["commit"])
                return None
            moved = self._plane.events.get(int(seen["seq"])) if seen is not None else None
            if seen is not None and moved is not None and not same_holder(moved.principal, self.principal):
                commit = str(seen["commit"] or "")
                raise Conflict(
                    f"this import of {task!r} was applied (version {str(result.get('id'))[:12]}) and "
                    f"{moved.principal.label} has moved its head since (now {str(head)[:12]}); importing "
                    "it again would replace their version",
                    current=commit or head,
                    expected=result.get("commit"),
                    moved_by=moved.principal.label,
                    reason="task_moved",
                    fix=f"read `nacra task get {task}` first; to replace that version anyway, import "
                    f"again with if_base=<head commit> (CLI --if-base {commit[:12] or '<head commit>'})",
                )
            return f"the head of task {task!r} moved since this import (now {head[:12] if head else 'gone'})"

        args = {
            "task": task,
            "path": path,
            "message": message,
            "labels": label_map,
            "if_base": if_base,
            "force": bool(force),
        }
        mutation = self._mutate("task_import", op_id, args, TaskVersion, body, stale=stale, prepare=prepare)
        current = held.get("commit")
        if mutation.replayed and current and current != mutation.result.commit:
            # The version is the head still, but a later commit may have brought its tree back: the
            # result names the head commit, which if_base takes, not the first import's.
            mutation = mutation.model_copy(
                update={"result": mutation.result.model_copy(update={"commit": current})}
            )
        return mutation

    def _check_import_allowed(self, ctx: _Ctx, task: str, if_base: str | None, force: bool) -> None:
        """An import respects the task-edit lease and does not silently revert workspace commits.

        Another principal's open workspace refuses it (``Conflict``; ``force`` does not override a
        lease). Without ``if_base``, a head last moved by a workspace commit refuses it unless
        ``force`` (then the mutation warns): the import would replace that edit."""
        lease = self._leases.current(resource_for(LeaseKind.TASK_EDIT, task))
        if lease is not None and not lease.expired(self._now()):
            ws = next((w.id for w in self._repo.open_workspaces(task) if w.lease_id == lease.id), None)
            if not same_holder(lease.holder, self.principal):
                close = f"nacra ws close {ws or '<workspace>'}"
                # A human owner may close another user's workspace (_own_workspace): say so, and what
                # it costs; anyone else can only ask the holder or wait (round 6, C35).
                owner = (
                    f"; as an owner you can close it yourself: {close} (its uncommitted edits are lost)"
                    if self._is_owner_human()
                    else ""
                )
                raise Conflict(
                    f"task {task!r} is being edited by {lease.holder.label}"
                    + (f" in workspace {ws}" if ws else "")
                    + "; import it once that workspace is closed (a commit keeps it open, under its "
                    "task-edit lease)",
                    current=lease.holder.label,
                    resource=lease.resource,
                    lease_id=lease.id,
                    workspace=ws,
                    rule="core.task.edit_lease",
                    fix=f"ask {lease.holder.label} to close the workspace once its edits are committed "
                    f"(workspace_close; CLI: {close}), or wait until its task-edit lease expires at "
                    f"{format_ts(lease.expires_at)}, then import again{owner}",
                )
            if ws:
                ctx.warnings.append(
                    f"your workspace {ws} is now based on an older head of {task!r}; its next commit "
                    "merges onto the imported version"
                )
        seen = self._repo.task_head(task)
        if if_base is not None or seen is None or seen["origin"] != "workspace":
            return
        head = (seen["commit"] or "")[:12]
        moved = f"the head of {task!r} ({head}) was last moved by workspace {seen['workspace']}"
        if not force:
            raise Conflict(
                f"{moved}; an import replaces that edit. Pass if_base=<head commit> (nacra task import "
                "--if-base) once you have checked it, or force to replace it anyway",
                current=seen["commit"],
                expected=None,
                workspace=seen["workspace"],
                fix="read `nacra task get` first, then import with --if-base <head commit> or --force",
            )
        ctx.warnings.append(f"{moved}; this forced import replaces that edit")

    def workspace_open(self, task: str, op_id: str) -> Mutation[Workspace]:
        _check_name(task, "task")
        resource = resource_for(LeaseKind.TASK_EDIT, task)
        # Writing the files (and hashing them into the workspace index) is the slow part of an
        # open: prepare does it before the write transaction, and the body only adopts them.
        staged: dict[str, WorkspaceStage] = {}

        def reusable() -> Workspace | None:
            for ws in self._repo.open_workspaces(task):
                if same_holder(ws.holder, self.principal) and self._leases.state(ws.lease_id) == "active":
                    lease = self._leases.get(ws.lease_id)
                    if lease is not None and not lease.expired(self._now()):
                        return ws
            return None

        def prepare() -> None:
            held = self._leases.current(resource)
            if reusable() is not None or (held is not None and not held.expired(self._now())):
                return  # the body returns that workspace, or refuses: nothing to write
            staged["stage"] = self._component("tasks").prepare_workspace(task, root=self._cfg.workspaces_dir)

        def body(ctx: _Ctx) -> Workspace:
            store = self._component("tasks")
            found = reusable()
            if found is not None:
                return found
            lease = self._leases.acquire(
                LeaseKind.TASK_EDIT, resource, self.principal, self._cfg.leases.task_edit_ttl_s
            )
            for old in self._repo.open_workspaces(task):
                if old.holder.user != self.principal.user or not self._lease_ended(old.lease_id):
                    continue
                if same_holder(old.holder, self.principal):
                    ctx.warnings.append(
                        f"your earlier workspace {old.id} on {task!r} expired (its task-edit lease "
                        f"lapsed) and cannot commit; its files are still at {old.path}: copy any "
                        f"edits you need into the new workspace, then close it (workspace_close; CLI: "
                        f"nacra ws close {old.id})"
                    )
                else:  # another session of the same user: its edits are that session's to recover
                    ctx.warnings.append(
                        f"workspace {old.id} on {task!r} of {old.holder.label} (another session of user "
                        f"{old.holder.user}) expired with its files still at {old.path}; it is that "
                        "session's, so leave it to it (or to its user)"
                    )
            stage = staged.pop("stage", None)
            if stage is None:  # prepare staged nothing (the state changed since): write them now
                stage = store.prepare_workspace(task, root=self._cfg.workspaces_dir)
            try:  # files of a head that moved since the stage are written after the transaction
                ws = store.adopt_workspace(stage, holder=self.principal, lease_id=lease.id, write_back=False)
            finally:
                store.discard_workspace_stage(stage)  # a no-op once adopted
            ctx.emit(
                K.WORKSPACE_OPENED,
                {"workspace": ws.model_dump(mode="json"), "lease_id": lease.id, "epoch": lease.epoch},
                subject=ws.id,
            )
            return ws

        def stale(result: Mapping[str, Any]) -> str | None:
            found = self._repo.workspace(str(result.get("id")))
            if found is None or found[1] or self._lease_ended(result.get("lease_id")):
                return "the workspace it opened is closed or its task-edit lease ended"
            return None

        try:
            mutation = self._mutate(
                "workspace_open", op_id, {"task": task}, Workspace, body, stale=stale, prepare=prepare
            )
        finally:
            stage = staged.pop("stage", None)
            if stage is not None:  # staged for a request that replayed, reused or failed
                try:
                    self._component("tasks").discard_workspace_stage(stage)
                except Exception:
                    log.exception("cannot remove the prepared files of workspace %s", stage.id)
        written = self._write_back(mutation.result.id)  # the head moved while the files were staged
        return (
            mutation.model_copy(update={"warnings": [*mutation.warnings, *written]}) if written else mutation
        )

    def _own_workspace(self, workspace: str) -> Workspace:
        found = self._repo.workspace(workspace)
        if found is None:
            raise NotFound("workspace", workspace)
        ws, closed = found
        if closed:
            raise Conflict(f"workspace {workspace} is closed", current="closed", expected="open")
        if ws.holder.user != self.principal.user and not self._is_owner_human():
            raise PolicyDenied(
                "core.workspace.holder",
                "open your own workspace with workspace_open(task)",
                f"workspace {workspace} belongs to {ws.holder.label}",
            )
        return ws

    def _workspace_lease(self, ws: Workspace) -> Lease:
        """The live task-edit lease of ``ws``, else ``LeaseLost`` that says the workspace expired
        and how to go on (a new workspace, the files of this one, then closing it)."""
        lease = self._leases.get(ws.lease_id)
        try:
            if lease is None:
                raise LeaseLost(ws.lease_id, resource=resource_for(LeaseKind.TASK_EDIT, ws.task))
            return self._leases.check(lease.id, lease.epoch)
        except LeaseLost as exc:
            raise LeaseLost(
                ws.lease_id,
                f"workspace {ws.id} expired: its task-edit lease of {ws.task!r} lapsed or ended "
                "(leases.task_edit_ttl_s), so it can no longer commit or rebase",
                resource=exc.details.get("resource"),
                epoch=exc.details.get("epoch"),
                current_epoch=exc.details.get("current_epoch"),
                workspace=ws.id,
                path=ws.path,
                fix=f"open a new workspace on {ws.task!r} (workspace_open; CLI: nacra ws open {ws.task}), "
                f"copy the edits you need from {ws.path} into it and commit there, then close this one "
                f"(workspace_close; CLI: nacra ws close {ws.id})",
            ) from None

    def workspace_commit(
        self, workspace: str, message: str, if_base: str, op_id: str
    ) -> Mutation[WorkspaceCommit]:
        # Every hash of the workspace files runs before the write transaction: the snapshot this
        # request commits (prepare), or, for a recorded op_id, the tree its stale check compares
        # (prepare_replay). Neither holds a database lock.
        snap: dict[str, WorkspaceSnapshot] = {}
        current: dict[str, str | None] = {}
        notes: list[str] = []
        moved: dict[str, bool] = {}

        def prepare() -> None:
            # The body re-checks the holder and the lease, and commits this snapshot only if if_base
            # is still the head and the workspace was not rebased meanwhile.
            ws = self._own_workspace(workspace)
            snap["snapshot"] = self._component("tasks").snapshot_workspace(ws, warnings=notes)
            current["tree"] = snap["snapshot"].tree

        def prepare_replay(result: Mapping[str, Any]) -> None:
            found = self._repo.workspace(workspace)
            if found is None or found[1] or not isinstance(result.get("version"), str):
                return  # a closed workspace: the commit it made stays the answer
            try:
                current["tree"] = self._component("tasks").workspace_tree(found[0])
            except (NotFound, InvalidRequest):
                current["tree"] = None

        def body(ctx: _Ctx) -> WorkspaceCommit:
            store = self._component("tasks")
            ws = self._own_workspace(workspace)
            lease = self._workspace_lease(ws)
            if self._genuine_trials_exist(ws.task):
                self._component("verdicts")
            ctx.warnings.extend(notes)
            commit: WorkspaceCommit = store.commit_workspace(
                ws,
                message=message,
                if_base=if_base,
                author=self.principal,
                warnings=ctx.warnings,
                snapshot=snap.get("snapshot"),  # None when prepare was skipped: the store snapshots now
                write_back=False,  # a merge's files are written after the transaction (_write_back)
            )
            moved["head"] = True  # the store owes the merged files now, whatever happens next
            self._leases.renew(lease.id, lease.epoch)
            if commit.already_landed:
                earlier = self._landed_commit(ws.task, commit)
                if earlier is not None:  # the log has that commit: report it, record nothing
                    ctx.warnings.append(
                        f"nothing new was committed: the head of {ws.task!r} is already this workspace's "
                        f"commit {commit.commit[:12]} of exactly these files on {if_base[:12]}, which an "
                        "earlier request landed (the head keeps that commit and its message); this "
                        "request is not recorded and emits no event"
                    )
                    return earlier
                # the head moved without an event (a failure between the ref move and the end of the
                # transaction): this is that commit's first report, recorded as usual
                commit = commit.model_copy(update={"already_landed": False})
            records = self._stale_records(ws.task, store.version(ws.task, commit.version))  # idempotent
            for record in records:
                ctx.verdict(record)
                ctx.ingest(record.trial)
            commit = commit.model_copy(update={"invalidated": [r.trial for r in records]})
            ctx.emit(
                K.WORKSPACE_COMMITTED,
                {
                    "commit": commit.model_dump(mode="json"),
                    "stale": [r.model_dump(mode="json") for r in records],
                },
                subject=workspace,
            )
            return commit

        def stale(result: Mapping[str, Any]) -> str | None:
            # the recorded commit no longer holds once the workspace's files changed since
            found = self._repo.workspace(workspace)
            version = result.get("version")
            if found is None or found[1] or not isinstance(version, str):
                return None  # a closed workspace: the commit it made stays the answer
            tree = current.get("tree")  # hashed before the transaction, never inside it
            if tree is None or tree == version:
                return None
            return f"the workspace's files changed since that commit ({version[:12]} -> {tree[:12]})"

        args = {"workspace": workspace, "message": message, "if_base": if_base}
        # A commit that changes nothing is not recorded (like an empty work claim): the same op_id
        # commits for real once the workspace content changed, instead of replaying the no-op. A
        # recorded commit is stale once the files changed again, so a second edit is never replayed.
        try:
            mutation = self._mutate(
                "workspace_commit",
                op_id,
                args,
                WorkspaceCommit,
                body,
                record_if=lambda result: not result.tree_identical and not result.already_landed,
                stale=stale,
                prepare=prepare,
                prepare_replay=prepare_replay,
            )
        except BaseException:
            if moved:  # the store moved its refs before the transaction failed
                self._write_back(workspace)
            raise
        # A merge commit writes the head's changes into the workspace here, outside the transaction
        # (under the workspace's own lock), so other writers never wait for a big file.
        written = self._write_back(workspace)
        return (
            mutation.model_copy(update={"warnings": [*mutation.warnings, *written]}) if written else mutation
        )

    def _landed_commit(self, task: str, commit: WorkspaceCommit) -> WorkspaceCommit | None:
        """``commit`` (``already_landed``) as the event log reported it when it landed, with the
        trials it marked STALE then; ``None`` when the log has not seen that head commit."""
        seen = self._repo.task_head(task)
        if seen is None or seen["commit"] != commit.commit:
            return None
        event = self._plane.events.get(int(seen["seq"]))
        data = event.data if event is not None else {}
        invalidated = (data.get("commit") or {}).get("invalidated", data.get("invalidated", []))
        return commit.model_copy(update={"invalidated": [str(t) for t in invalidated or []]})

    def workspace_close(self, workspace: str, op_id: str) -> Mutation[None]:
        def body(ctx: _Ctx) -> None:
            ws = self._own_workspace(workspace)
            self._component("tasks").close_workspace(ws)
            self._leases.end(ws.lease_id)
            ctx.emit(K.WORKSPACE_CLOSED, {"workspace": ws.id, "task": ws.task}, subject=ws.id)

        return self._mutate("workspace_close", op_id, {"workspace": workspace}, None, body)

    def workspace_rebase(self, workspace: str, op_id: str) -> Mutation[WorkspaceRebase]:
        """Move the workspace onto the task head under its task-edit lease: its files become the
        3-way merge of its changes onto the head, conflicting text files get conflict markers, the
        conflicting paths git cannot mark keep the workspace's version (``unmerged``; the head's is in
        the head commit, which no MCP tool reads: the warning says who can), and the next commit
        passes ``if_base=<head>``.

        The per-file work runs outside the write transaction: hashing the files and merging them
        (prepare), and writing the merge result back (after the transaction, under the workspace's
        own lock). The transaction checks the lease and that the workspace base did not move since
        the merge was made (``workspace_moved``), moves the refs and records the event."""
        plan: dict[str, WorkspaceRebasePlan] = {}

        def prepare() -> None:
            ws = self._own_workspace(workspace)  # the body checks again, with the lease
            if self._lease_ended(ws.lease_id):
                return  # the body refuses: nothing to hash
            plan["plan"] = self._component("tasks").prepare_rebase(ws, author=self.principal)

        def body(ctx: _Ctx) -> WorkspaceRebase:
            store = self._component("tasks")
            ws = self._own_workspace(workspace)
            lease = self._workspace_lease(ws)
            prepared = plan.get("plan") or store.prepare_rebase(ws, author=self.principal)
            result: WorkspaceRebase = store.apply_rebase(ws, prepared, author=self.principal)
            plan["applied"] = prepared  # the store owes the files now, whatever happens next
            self._leases.renew(lease.id, lease.epoch)
            head = result.workspace.base_commit
            if result.conflicts:
                ctx.warnings.append(
                    f"{len(result.conflicts)} file(s) have conflict markers to resolve before you commit "
                    f"with if_base={head}: " + ", ".join(result.conflicts[:20])
                )
            if result.unmerged:  # git cannot mark these: the workspace keeps its version
                # No MCP tool reads a file at a version (task_get returns metadata only): say who
                # can, rather than point at a tool (round 7, C29; a read tool is an owner decision).
                ctx.warnings.append(
                    f"{len(result.unmerged)} path(s) could not be merged and keep your version, without "
                    f"conflict markers (the head's version of each is in commit {head}): "
                    + ", ".join(f"{u.path} ({u.kind})" for u in result.unmerged[:20])
                    + f"; bring the head's change into them, or keep yours, before you commit with "
                    f"if_base={head} (a commit that has them unchanged warns that it replaces the head's). "
                    "No MCP tool reads a file at a version: ask a human, who can read the head's "
                    f"version from the task store with git (git --git-dir <home>/tasks.git show "
                    f"{head}:tasks/{ws.task}/<path>)"
                )
            if not result.clean:
                ctx.warnings.append(
                    f"the workspace files from before this rebase stay in commit {prepared.snapshot_commit} "
                    "until the workspace is closed"
                )
            ctx.emit(K.WORKSPACE_REBASED, {"rebase": result.model_dump(mode="json")}, subject=ws.id)
            return result

        def stale(result: Mapping[str, Any]) -> str | None:
            found = self._repo.workspace(workspace)
            base = (result.get("workspace") or {}).get("base_commit")
            if found is None or found[1]:
                return "the workspace is closed"
            head = self._repo.task_head(found[0].task)
            if found[0].base_commit != base or (head is not None and head["commit"] != base):
                return "the workspace or the task head moved since"
            return None

        try:
            mutation = self._mutate(
                "workspace_rebase",
                op_id,
                {"workspace": workspace},
                WorkspaceRebase,
                body,
                stale=stale,
                prepare=prepare,
            )
        except BaseException:
            if "applied" in plan:  # the store moved its refs before the transaction failed
                self._write_back(workspace)
            raise
        notes = self._write_back(workspace)
        return mutation.model_copy(update={"warnings": [*mutation.warnings, *notes]}) if notes else mutation

    def _write_back(self, workspace: str) -> list[str]:
        """Write the files a recorded rebase, merge commit or open owes into the workspace (outside
        any transaction, under the workspace's own lock); returns warnings for the caller. A
        write-back that fails stays owed, and the store runs it before its next read of that
        workspace."""
        found = self._repo.workspace(workspace)
        if found is None or found[1]:
            return []
        try:
            kept: list[str] = self._component("tasks").sync_workspace_files(found[0])
        except Exception as exc:
            log.exception("writing the owed files of workspace %s failed", workspace)
            # what failed in words (an errno's text and the path inside the workspace), never an
            # exception class: a file an editor changed meanwhile is kept and named below instead
            if isinstance(exc, OSError):
                problem = exc.strerror or "a file system error"
                try:
                    rel = Path(str(exc.filename)).relative_to(found[0].path).as_posix()
                except ValueError:
                    rel = ""
                problem += f" at {rel}" if exc.filename and rel not in ("", ".") else ""
            elif isinstance(exc, NacraError):  # the store's refusal names the error in words
                problem = str(exc.details.get("write_back_error") or exc.message)
            else:
                problem = "an internal error (nacrad's log has the details)"
            return [
                f"the files of workspace {workspace} are not on its new base yet: writing the head's "
                f"changes into it failed ({problem}); they stay owed, and the next workspace_commit or "
                "workspace_rebase writes them first, so no commit takes the old files (fix the cause, "
                "such as room or permissions in the workspace directory, if it says one)"
            ]
        if not kept:
            return []
        return [
            f"{len(kept)} file(s) of workspace {workspace} changed while the head's changes were written "
            "into it and were left as you edited them, without the head's changes: "
            + ", ".join(kept[:20])
            + (f" and {len(kept) - 20} more" if len(kept) > 20 else "")
            + "; bring the head's changes into them before you commit, or the commit replaces the head's "
            "version of each with yours. No MCP tool reads a file at a version (task_get returns "
            "metadata only): to start from the head's version, keep a copy of your edits outside the "
            "workspace, then workspace_close and workspace_open again (an open writes the head's "
            "files); or ask a human, who can read it from the task store with git (git --git-dir "
            f"<home>/tasks.git show {found[0].base_commit}:tasks/{found[0].task}/<path>)"
        ]

    def workspace_list(self, task: str | None = None) -> list[WorkspaceInfo]:
        """Open workspaces with the state of their task-edit lease (``expired``: files kept, no
        commits; copy what you need into a new workspace and close it)."""
        self._gate("workspace_list")
        if task is not None:
            _check_name(task, "task")
        out: list[WorkspaceInfo] = []
        for ws in self._repo.open_workspaces(task):
            lease = self._leases.get(ws.lease_id)
            out.append(
                WorkspaceInfo(
                    workspace=ws,
                    lease="expired" if self._lease_ended(ws.lease_id) else "active",
                    expires_at=lease.expires_at if lease is not None else None,
                )
            )
        return out

    # ================================================================================ campaigns

    def _select_tasks(
        self, spec: CampaignSpec, warnings: list[str], selection: _Selection | None = None
    ) -> list[TaskVersion]:
        """The task versions ``spec.tasks`` selects (names, labels, then ``tasks.expr`` per task).

        ``selection`` carries the request's policy time (``limits.policy_request_timeout_s``) for
        ``tasks.expr`` over all its tasks: once it is spent the request is refused (``invalid``),
        never planned on part of the tasks. It also remembers what ``tasks.expr`` kept for the
        same spec and the same tasks (names, versions, labels: everything it sees besides the
        spec), so a selection made before the write transaction is not evaluated again inside it,
        and a refusal: the transaction raises the refusal of the pass before it (with that pass's
        ``evaluated`` count) without listing the tasks again, since the request's policy time is
        spent either way.

        Listing the tasks (``store.list`` plus ``store.version`` per task, from git) takes about a
        second per few hundred tasks, so the pass before the write transaction keeps its result with
        the task stamp it read before listing (:meth:`_task_stamp`: every head commit and the last
        task version event). The transaction reads the stamp again (a few milliseconds) and reuses
        that result while it is unchanged; only when a task moved meanwhile does it list again.
        """
        selection = selection if selection is not None else self._selection()
        key = spec.spec_hash()
        refused = selection.refused.get(key)
        if refused is not None:
            raise refused
        stamp = self._task_stamp()
        found = selection.selected.get(key)
        if found is not None and found[0] == stamp:
            warnings += found[2]
            return list(found[1])
        own: list[str] = []
        versions = self._list_selected(spec, own, selection)
        selection.selected[key] = (stamp, versions, own)
        warnings += own
        return list(versions)

    def _task_stamp(self) -> tuple[Any, ...]:
        """What a selection depends on besides its spec, cheap to read: every task's head commit
        (one ref listing) and the seq of the last ``task.version_created`` (an import that only
        relabels a task moves no head)."""
        heads = self._component("tasks").heads()
        return tuple(sorted(heads.items())), self._repo.last_task_version_seq()

    def _list_selected(
        self, spec: CampaignSpec, warnings: list[str], selection: _Selection
    ) -> list[TaskVersion]:
        """:meth:`_select_tasks` from the task store: list, filter, read each version, ``tasks.expr``."""
        store = self._component("tasks")
        selector = spec.tasks
        tasks: list[Task] = list(store.list(dict(selector.labels) if selector.labels else None))
        tasks = [t for t in tasks if all(t.labels.get(k) == v for k, v in selector.labels.items())]
        if selector.labels and not tasks:
            shown = ", ".join(f"{k}={v}" for k, v in sorted(selector.labels.items()))
            warnings.append(
                f"no task has labels {{{shown}}}: the selector selects nothing (labels come from "
                "task.toml [metadata] and `nacra task import --label`; `nacra task list` shows them)"
            )
        if selector.names:
            wanted = set(selector.names)
            for missing in sorted(wanted - {t.name for t in tasks}):
                warnings.append(
                    f"task {missing!r} not found (or its labels do not match): `nacra task list` "
                    f"(MCP: task_list) shows the tasks and their labels; `nacra task import DIR "
                    f"--name {missing}` adds one"
                )
            tasks = [t for t in tasks if t.name in wanted]
        versions: list[TaskVersion] = []
        for task in sorted(tasks, key=lambda t: t.name):
            if not task.head:
                warnings.append(f"task {task.name!r} has no head version yet")
                continue
            versions.append(store.version(task.name))
        if selector.expr:
            key = (spec.spec_hash(), tuple((v.task, v.id, tuple(sorted(v.labels.items()))) for v in versions))
            found = selection.kept.get(key)
            if found is None:
                try:
                    found = self._run_tasks_expr(spec, versions, selection.clock)
                except InvalidRequest as exc:
                    selection.refused[spec.spec_hash()] = exc
                    raise
                selection.kept[key] = found
            names, expr_warnings = found
            warnings += expr_warnings
            versions = [v for v in versions if v.task in names]
        return versions

    def _selection(self) -> _Selection:
        return _Selection(PolicyTime(self._cfg.limits.policy_request_timeout_s))

    def _run_tasks_expr(
        self, spec: CampaignSpec, versions: list[TaskVersion], clock: PolicyTime
    ) -> tuple[frozenset[str], list[str]]:
        """The names of the ``versions`` that ``spec.tasks.expr`` keeps, and its warnings."""
        assert spec.tasks.expr is not None
        engine = self._component("policy")
        policy = self._plane.policy_from_source("tasks.expr", spec.tasks.expr, PolicyHook.QUALIFY)
        engine.compile(policy)
        kept: list[str] = []
        warnings: list[str] = []
        for done, v in enumerate(versions):
            if clock.spent:
                raise InvalidRequest(
                    f"tasks.expr took longer than {clock.timeout_s:g} s over the first {done} of "
                    f"{len(versions)} selected tasks (limits.policy_request_timeout_s, the policy time "
                    "of one request: the time spent inside its evaluations, summed); the campaign is "
                    "not planned on part of its tasks",
                    limit="limits.policy_request_timeout_s",
                    max=clock.timeout_s,
                    evaluated=done,
                    tasks=len(versions),
                    fix="select fewer tasks with tasks.names or tasks.labels before tasks.expr, or make "
                    "tasks.expr cheaper; an owner can raise limits.policy_request_timeout_s",
                )
            ctx = {
                "task": {"name": v.task, "version": v.id, "labels": dict(v.labels)},
                "params": dict(spec.params),
                "campaign": {"name": spec.name, "labels": dict(spec.labels)},
            }
            with clock.measure():  # only the evaluation counts, not the listing before it
                result = engine.evaluate(policy, ctx)
            if result.error is not None:
                warnings.append(f"tasks.expr failed for {v.task!r}: {result.error}")
            elif result.value is True:
                kept.append(v.task)
        if versions and not kept:
            warnings.append(f"tasks.expr kept no task (of {len(versions)} selected before it)")
        return frozenset(kept), warnings

    def _check_accounts(self, spec: CampaignSpec, user: str, warnings: list[str]) -> None:
        for arm in spec.arms:
            for name in arm.accounts:
                account = self._repo.account(name)
                if account is None:
                    raise InvalidRequest(
                        f"arm {arm.name!r}: account {name!r} is not registered (nacra account add)",
                        field="accounts",
                    )
                if account.owner != user:
                    raise PolicyDenied(
                        "core.account.owner",
                        f"use accounts you registered yourself; {name!r} belongs to another user",
                        f"arm {arm.name!r} uses account {name!r} of user {account.owner!r}",
                    )
                if not account.enabled:
                    warnings.append(
                        f"account {name!r} is disabled; arm {arm.name!r} cannot run until enabled"
                    )

    def _check_policies(self, spec: CampaignSpec) -> None:
        for hook in PolicyHook:
            names = spec.policies.for_hook(hook)
            found = {p.name: p for p in self._repo.policies(names)}
            for name in names:
                policy = found.get(name)
                if policy is None:
                    raise InvalidRequest(
                        f"{hook.value} policy {name!r} is not defined",
                        field="policies",
                        fix=f"a human defines it: `nacra policy put {name}.cel`, or put policies/{name}.cel "
                        "in the control plane's home and run `nacra policy sync` (or restart nacrad); "
                        "policy_list shows the defined policies",
                    )
                if policy.hook is not hook:
                    raise InvalidRequest(
                        f"policy {name!r} is {with_article(policy.hook.value)} policy, bound as {hook.value}",
                        field="policies",
                    )
        if spec.stop_when.mode == "expr" and spec.stop_when.expr:
            engine = self._component("policy")
            engine.compile(
                self._plane.policy_from_source("stop_when", spec.stop_when.expr, PolicyHook.QUALIFY)
            )
        if spec.stop_when.mode == "decided" and not self._bound_names(spec, PolicyHook.QUALIFY):
            raise InvalidRequest("stop_when: decided needs at least one qualify policy", field="stop_when")

    def _bound_names(self, spec: CampaignSpec | None, hook: PolicyHook) -> list[str]:
        """Policy names bound to ``hook``: the home's ``policies.required`` (config.yaml), which whoever
        applies a spec cannot drop, then the spec's own bindings."""
        names = list(self._cfg.policies.required.for_hook(hook))
        if spec is not None:
            names += spec.policies.for_hook(hook)
        return list(dict.fromkeys(names))

    def _missing_required(self) -> list[RequiredProblem]:
        """Required policies (config ``policies.required``) that fail closed: not defined for their
        hook, or last set by someone other than a human owner (:meth:`Repo.required_problems`)."""
        return self._repo.required_problems(self._cfg.policies.required)

    def _bound_policies(self, names: Sequence[str], hook: PolicyHook) -> list[Policy]:
        """The defined ``hook`` policies of ``names`` that count. A name the home's
        ``policies.required`` lists counts only while its content is a human owner's: one an agent
        session or a non-owner wrote counts as not defined, so every caller fails closed on it."""
        policies = self._repo.policies(names, hook=hook)
        if not policies or not self._cfg.policies.required.for_hook(hook):
            return policies
        failing = {p.name for p in self._missing_required() if p.hook is hook}
        return [p for p in policies if p.name not in failing]

    def _approval(
        self, spec: CampaignSpec, plan: Plan, principal: Principal | None = None
    ) -> tuple[ApprovalClass, list[str], dict[str, str], list[str]]:
        """The plan's approval class, the policies that set it, the errors of failing policies and
        warnings about required policies that are not defined.

        The bound approval policies are the required ones (config ``policies.required.approval``) plus
        the spec's. The policies see exactly the documented variables (``plan``, ``campaign``,
        ``params``, ``principal``; see :func:`nacra.policy.context.approval_context`). A policy that
        errors or returns something other than ``auto``/``controller``/``owner`` makes the plan
        owner-class (fail closed) and is listed with its error, so the caller can see what to fix. So
        does a required policy (of any hook) that is not defined, or whose content is not a human
        owner's (an agent session or a non-owner set it last, :func:`nacra.control.repo.policy_writer`):
        it does not count until a human owner puts it again, and the warning names that command.
        ``principal``: whom the class is for (default: the caller)."""
        names = self._bound_names(spec, PolicyHook.APPROVAL)
        missing = self._missing_required()
        if not names and not missing:
            return ApprovalClass.CONTROLLER, [], {}, []
        from nacra.policy.context import approval_context

        classes: dict[str, ApprovalClass] = {}
        errors: dict[str, str] = {}
        notes: list[str] = []
        for problem in missing:
            classes[problem.name] = ApprovalClass.OWNER
            until = "it is" if problem.writer is None else "a human owner puts it again"
            notes.append(
                f"{problem.problem} (config.yaml policies.required); plans are owner-class until {until}: "
                f"{problem.remedy}"
            )
        failing = {p.name for p in missing}
        policies = [p for p in self._repo.policies(names, hook=PolicyHook.APPROVAL) if p.name not in failing]
        results = []
        if policies:
            engine = self._component("policy")
            record = self._repo.campaign(spec.name)
            context = approval_context(
                plan=plan,
                campaign=spec,
                principal=principal or self.principal,
                members_before=record.spec.members if record is not None else (),
                policies_before=record.spec.policies if record is not None else None,
                params_before=record.spec.params if record is not None else None,
                budget_before=record.spec.budget if record is not None else None,
            )
            results = engine.check(PolicyHook.APPROVAL, policies, context)
        for result in results:
            if result.error is not None:
                classes[result.policy], errors[result.policy] = ApprovalClass.OWNER, result.error[:500]
                continue
            try:
                classes[result.policy] = ApprovalClass(result.value)
            except ValueError:
                classes[result.policy] = ApprovalClass.OWNER
                errors[result.policy] = f"returned {result.value!r}, not 'auto', 'controller' or 'owner'"
        if not classes:
            return ApprovalClass.CONTROLLER, [], {}, notes
        strictest = max(classes.values(), key=_APPROVAL_RANK.__getitem__)
        return strictest, [name for name, c in classes.items() if c is strictest], errors, notes

    def _approval_basis(self, spec: CampaignSpec) -> dict[str, str]:
        """``Plan.approval_basis`` of a plan of ``spec`` now (:meth:`Repo.approval_basis`, with the
        home's ``policies.required``); a stored plan whose basis differs is stale (:meth:`_plan_moved`)."""
        return self._repo.approval_basis(spec, self._cfg.policies.required)

    _basis_moved = staticmethod(basis_moved)

    def _capability_warnings(self, spec: CampaignSpec) -> list[str]:
        """Arms that no registered host reports it can run (unknown harness kinds are accepted, so
        third-party adapters keep working; hosts that report nothing are not judged)."""
        facts = [h.facts for h in self._repo.hosts()]
        if not facts or any(f is None or f.adapters is None for f in facts):
            return []
        warnings: list[str] = []
        for arm in spec.arms:
            harness = arm.harness
            able = [f for f in facts if f is not None and harness.kind in (f.adapters or [])]
            if not able:
                kinds = sorted({k for f in facts if f is not None for k in (f.adapters or [])})
                warnings.append(
                    f"arm {arm.name!r}: no registered host has an adapter for harness kind {harness.kind!r} "
                    f"(they run: {', '.join(kinds) or 'none'})"
                )
                continue
            if harness.kind == "command" and harness.command:
                allows = [f.command_allow for f in able if f is not None]
                if all(a is not None and not command_may_run(a, harness.command[0]) for a in allows):
                    warnings.append(
                        f"arm {arm.name!r}: no registered host lists program {harness.command[0]!r} in "
                        "worker.command_allow; its trials cannot run until a worker's owner allows it"
                    )
        return warnings

    @staticmethod
    def _check_command_options(spec: CampaignSpec, warnings: list[str]) -> None:
        """Refuse a ``command`` arm whose ``harness.options`` the built-in command adapter refuses
        (``ports``, ``trajectory_format``, ``cwd``, ``quota_patterns``...): every one of its trials
        would fail at prepare otherwise, after the plan was approved and applied (round 9, C26).
        Warn about an option key nothing reads (``port`` for ``ports``: round 10, C34). Other
        harness kinds are their adapters' to check (third-party kinds keep working)."""
        from nacra.adapters.command import command_option_problems, command_option_warnings

        for i, arm in enumerate(spec.arms):
            if arm.harness.kind != "command":
                continue
            problems = command_option_problems(arm.harness.options)
            if problems:
                option, message = problems[0]
                raise InvalidRequest(
                    f"arm {arm.name!r}: {message}",
                    field=f"arms[{i}].harness.options.{option}",
                    arm=arm.name,
                    option=option,
                )
            for option, message in command_option_warnings(arm.harness.options):
                warnings.append(f"arm {arm.name!r} (arms[{i}].harness.options.{option}): {message}")

    def _concurrency_warnings(self, spec: CampaignSpec, created: Mapping[str, int]) -> list[str]:
        """Arms whose accounts run fewer trials at once (the sum of their ``max_concurrency``,
        default 1 each) than ``budget.max_concurrent`` asks for (item I5) or, with no
        ``budget.max_concurrent``, than the plan creates for the arm (``created``: trials to create
        per arm; round 9, C31): their trials queue for an account slot, so the campaign runs slower
        than its budget or size suggests. A warning, never a refusal."""
        cap = spec.budget.max_concurrent
        if cap == 0:
            return []  # the campaign is held; it runs nothing at once anyway
        warnings: list[str] = []
        for arm in spec.arms:
            accounts = [a for a in (self._repo.account(n) for n in arm.accounts) if a is not None]
            if not accounts or len(accounts) != len(arm.accounts):
                continue  # no account needed, or an unknown one (refused or warned about elsewhere)
            slots = sum(a.max_concurrency for a in accounts)
            each = ", ".join(f"{a.name}: {a.max_concurrency}" for a in accounts)
            if cap is not None and slots < cap:
                warnings.append(
                    f"arm {arm.name!r}: its accounts run at most {slots} trial(s) at once "
                    f"(max_concurrency {each}), below budget.max_concurrent {cap}; its trials wait for "
                    "an account slot (raise an account's max_concurrency if its provider allows that)"
                )
            elif cap is None and slots < created.get(arm.name, 0):
                warnings.append(
                    f"arm {arm.name!r}: its accounts run at most {slots} trial(s) at once "
                    f"(max_concurrency {each}), fewer than the {created[arm.name]} trials this plan "
                    "creates for it; the rest wait for an account slot (raise an account's "
                    "max_concurrency if its provider allows that)"
                )
        return warnings

    def _plan(
        self, spec: CampaignSpec, selection: _Selection | None = None
    ) -> tuple[Plan, list[DesiredTrial]]:
        warnings: list[str] = []
        self._check_policies(spec)
        self._check_command_options(spec, warnings)
        self._check_accounts(spec, self.principal.user, warnings)
        warnings += self._capability_warnings(spec)
        if spec.budget.max_usd is not None:  # what core.budget.usd can and cannot bound
            warnings.append(
                "budget.max_usd counts only the cost adapters report (outcome.metrics.cost_usd) for the "
                "campaign's attempts that ended; an attempt whose adapter reports no cost counts as "
                "nothing, and trials already running finish after it is reached, so this budget is "
                "best-effort"
            )
        for member in spec.members:
            if self._repo.user(member) is None:
                warnings.append(
                    f"member {member!r} is not a user (members name users exactly, letter case "
                    "included); it lets nobody control the campaign"
                )
        versions = self._select_tasks(spec, warnings, selection)
        record = self._repo.campaign(spec.name)
        decided = frozenset(record.decided) if record else frozenset()
        for task in sorted(decided & {v.task for v in versions}):
            warnings.append(f"task {task!r} was stopped by stop_when; no new trials")
        desired = desired_trials(spec, versions, skip_tasks=decided)
        result = diff(
            desired,
            self._repo.trials(campaign=spec.name),
            max_trials=spec.budget.max_trials,
            protected_tasks=decided,
        )
        warnings += result.warnings
        warnings += self._concurrency_warnings(spec, Counter(d.spec.arm for d in result.create))
        now = self._now()
        plan = Plan(
            id=new_id(IdPrefix.PLAN),
            campaign=spec.name,
            spec_hash=spec.spec_hash(),
            create=[d.planned for d in result.create],
            cancel=result.cancel,
            keep=result.keep,
            task_versions={v.task: v.id for v in versions},
            warnings=warnings,
            created_at=now,
            expires_at=now + timedelta(seconds=self._cfg.limits.plan_ttl_s),
            created_by=self.principal,
        )
        approval, raised, errors, notes = self._approval(spec, plan)
        warnings += [f"approval policy {name!r} failed: {error}" for name, error in errors.items()]
        warnings += notes
        # what the caller's own apply of this spec would be refused for (a dry run is open to every
        # controller, so it warns instead): an agent session's plan of human-only changes says so
        refusals = self._spec_refusals(record, spec)
        human_only = [r.message for r in refusals if r.rule == "core.principal.human_only"]
        for refusal in refusals:
            human = refusal.rule == "core.principal.human_only"
            who = "only a human can apply this spec" if human else "your apply of this spec would be refused"
            warnings.append(f"{who} ({refusal.rule}): {refusal.message}; {refusal.fix}")
        plan = plan.model_copy(
            update={
                "approval": approval,
                "approval_policies": raised,
                "approval_basis": self._approval_basis(spec),
                "human_only": human_only,
                "warnings": warnings,
            }
        )
        return plan, result.create

    def _check_plan_applier(self, spec: CampaignSpec, plan: Plan) -> ApprovalClass:
        """Applying a stored plan re-checks who applies it. Only its creator's user (any of their
        sessions) or a human owner applies it (``core.plan.owner``): a plan id is no secret, and
        applying makes the applier the launcher (and, for a new name, the campaign's creator). The
        approval class is evaluated again for the applying principal and the stricter of it and the
        stored class counts, so an agent never applies under a class its own dry run would not get;
        an owner-class plan needs an owner's ``plan_approve`` (``core.plan.approval``). Returns the
        class that counts for the applier (recorded as ``approval_for_applier``)."""
        creator = plan.created_by
        if creator.user != self.principal.user and not self._is_owner_human():
            raise PolicyDenied(
                "core.plan.owner",
                f"apply your own dry run of the spec (campaign_apply with dry_run=true), or ask "
                f"{creator.user!r} or a human owner to apply plan {plan.id}",
                f"plan {plan.id} was made by user {creator.user!r}, not {self.principal.user!r}",
                plan=plan.id,
                created_by=creator.user,
            )
        approval, raised, errors, notes = self._approval(spec, plan)
        if _APPROVAL_RANK[plan.approval] > _APPROVAL_RANK[approval]:
            approval, raised = plan.approval, list(plan.approval_policies)
        if approval is ApprovalClass.OWNER and plan.approved_by is None:
            failed = [f"approval policy {name!r} failed: {error}" for name, error in errors.items()]
            failed += notes
            who = "" if plan.approval is ApprovalClass.OWNER else f" for {self.principal.label}"
            raise PolicyDenied(
                "core.plan.approval",
                f"an owner must approve this plan first (nacra approve {plan.id})"
                + ("; or fix the failing approval policies" if failed else ""),
                f"plan {plan.id} is owner-class{who} (policies: {raised})"
                + (f"; {'; '.join(failed)}" if failed else ""),
                policies=raised,
                policy_errors=failed,
            )
        return approval

    def _plan_moved(self, plan: Plan, spec: CampaignSpec, selection: _Selection | None = None) -> str | None:
        """Why a stored plan no longer describes the tasks it was made for: its spec (``spec``, the
        plan's own) now selects other tasks than the plan recorded (``Plan.task_versions``: a newly
        imported or relabelled task matches, or one stopped matching), or the first task whose head
        is no longer the version the plan selected (for a plan recorded before ``task_versions``,
        the versions its trials were planned on), or what its approval class was judged on changed
        (``Plan.approval_basis``: a bound approval policy, the standing of a required policy, or the
        applied campaign). ``None`` while all of them still hold."""
        versions = self._select_tasks(spec, [], selection)
        current = {v.task for v in versions}
        selected = set(plan.task_versions)
        if current != selected and (plan.task_versions or not plan.create):
            changes = [f"new: {', '.join(sorted(current - selected))}"] if current - selected else []
            changes += [f"gone: {', '.join(sorted(selected - current))}"] if selected - current else []
            return f"the tasks the spec selects changed since the plan was made ({'; '.join(changes)})"
        recorded = dict(plan.task_versions)
        for planned in plan.create:
            recorded.setdefault(planned.task, planned.task_version)
        if recorded:
            # the selection read each selected task's head version (before the transaction, while
            # the task stamp holds); a recorded task it did not select is read on its own
            heads: dict[str, str | None] = {v.task: v.id for v in versions}
            for task in sorted(set(recorded) - set(heads)):
                try:
                    heads[task] = self._component("tasks").get(task).head or None
                except NotFound:
                    heads[task] = None
            for task, version in sorted(recorded.items()):
                head = heads.get(task)
                if head != version:
                    now = head[:12] if head else "gone"
                    return f"task {task!r} moved since the plan was made ({version[:12]} -> {now})"
        if not plan.approval_basis:  # recorded before the basis was: nothing to compare
            return None
        return self._basis_moved(plan.approval_basis, self._approval_basis(spec), plan.campaign)

    def _applied_by(self, plan: Plan) -> str | None:
        """The plan that applied ``plan``'s campaign after ``plan`` was made (its approval basis
        records an older apply, or none), for a ``plan_stale`` fix; ``None`` otherwise."""
        recorded = plan.approval_basis.get("campaign")
        if recorded is None:
            return None
        record = self._repo.campaign(plan.campaign)
        if record is None or recorded == f"v{record.version}":
            return None
        return self._repo.last_applied_plan(plan.campaign)

    def _plan_cutoff(self) -> str:
        """Stored plans that expired before this are pruned by the next plan event."""
        return format_ts(self._now() - timedelta(days=self._cfg.limits.op_id_retention_days))

    @staticmethod
    def _entries(created: Sequence[DesiredTrial]) -> list[dict[str, Any]]:
        return [
            {"dep_key": d.spec.dep_key, "labels": dict(d.labels), **task_resources_entry(d.task_resources)}
            for d in created
        ]

    def _apply(
        self,
        ctx: _Ctx,
        spec: CampaignSpec,
        plan: Plan,
        entries: Sequence[Mapping[str, Any]],
        *,
        stored: bool,
        approval: ApprovalClass | None = None,
    ) -> Plan:
        """Create and cancel the plan's trials (``campaign.applied``). ``approval``: the class that
        counted for the applier (stricter than the plan's own when the plan was made by its human
        and applied by an agent session), recorded as ``approval_for_applier``."""
        warnings: list[str] = []
        counted = approval or plan.approval
        if counted is not plan.approval:
            ctx.warnings.append(
                f"plan {plan.id} is {plan.approval.value}-class for {plan.created_by.label} and "
                f"{counted.value}-class for {self.principal.label}"
                + (f" (approved by {plan.approved_by.label})" if plan.approved_by is not None else "")
            )
        self._check_policies(spec)
        self._check_accounts(spec, self.principal.user, warnings)
        existing = self._repo.trials(campaign=spec.name)
        live = {t.key for t in existing if satisfies_key(t)}
        trials: list[dict[str, Any]] = []
        for planned, extra in zip(plan.create, entries, strict=True):
            if planned.key in live:
                continue
            trial_spec = build_trial_spec(
                spec,
                spec.arm(planned.arm),
                task=planned.task,
                task_version=planned.task_version,
                dep_key=extra["dep_key"],
                kind=planned.kind,
                index=planned.index,
                task_resources=entry_task_resources(extra),
            )
            desired = DesiredTrial(
                spec=trial_spec,
                key=trial_spec.key(),
                labels=dict(extra.get("labels") or {}),
                task_resources=entry_task_resources(extra),
            )
            if desired.key != planned.key:
                raise Conflict(
                    "plan does not match its spec; run a new dry run",
                    current=desired.key,
                    expected=planned.key,
                )
            trials.append(trial_entry(new_id(IdPrefix.TRIAL), desired))
            live.add(planned.key)
        by_id = {t.id: t for t in existing}
        cancelled = [tid for tid in plan.cancel if tid in by_id and not by_id[tid].terminal]
        applied = plan.model_copy(update={"applied": True, "warnings": [*plan.warnings, *warnings]})
        data: dict[str, Any] = {
            "plan_id": plan.id if stored else None,
            "spec_hash": spec.spec_hash(),
            "created": len(trials),
            "cancelled": cancelled,
            "spec": spec.model_dump(mode="json"),
            "trials": trials,
            "launched_by": self.principal.model_dump(mode="json"),
            "approval_for_applier": counted.value,
            "prune_plans_before": self._plan_cutoff(),
        }
        if not stored:
            data["plan"] = applied.model_dump(mode="json")
            data["entries"] = list(entries)
        for tid in cancelled:
            self._end_trial_leases(by_id[tid])
            ctx.ingest(tid)
        for entry in trials:  # the catalog's trials table holds queued trials too
            ctx.ingest(entry["id"])
        ctx.emit(K.CAMPAIGN_APPLIED, data, subject=spec.name, campaign=spec.name)
        return applied

    def campaign_apply(
        self,
        spec: CampaignSpec | None,
        op_id: str,
        dry_run: bool = True,
        plan_id: str | None = None,
        reuse: bool = False,
    ) -> Mutation[Plan]:
        """Plan (``dry_run``) or apply a campaign spec. A dry run with ``reuse`` returns the caller's
        newest plan of the same spec (same spec hash, made by the same user and agent session) while
        it still holds (unapplied, unexpired, its tasks and approval basis unmoved), without writing
        an event (``seq`` is null); when that plan no longer holds, it plans anew and warns why the
        earlier one was not used. A dry run and the apply after it then use the plan that was
        reviewed whenever it still can be (the CLI's dry runs pass it)."""
        if spec is not None:  # the plan and its campaign.planned event store the spec in full
            size = len(spec.model_dump_json(exclude_defaults=True))
            if size > CAMPAIGN_SPEC_MAX_CHARS:
                raise InvalidRequest(
                    f"campaign spec is {size} characters of JSON, more than {CAMPAIGN_SPEC_MAX_CHARS}",
                    size=size,
                    max_chars=CAMPAIGN_SPEC_MAX_CHARS,
                    fix=CAMPAIGN_SPEC_SIZE_FIX,
                )
            # ints a policy or the store cannot hold (round 9, C01), unsafe text (round 10, C14)
            refused = spec.refusal()
            if refused is not None:
                raise refused
        if spec is None:  # the spec stored with the plan (a plan names exactly one spec)
            self._gate("campaign_apply")
            if plan_id is None:
                raise InvalidRequest("give the campaign spec, or plan_id of a plan from a dry run")
            stored_plan = self._repo.plan(plan_id)
            if stored_plan is None:
                raise NotFound("plan", plan_id)
            spec = stored_plan[1]
        selection = self._selection()  # tasks.expr is evaluated before the transaction (prepare)

        def body(ctx: _Ctx) -> Plan:
            if not dry_run:
                self._check_not_paused()
                self._check_campaign_member(spec.name, spec)
                self._require_controller(spec.name)
            if plan_id is not None:
                found = self._repo.plan(plan_id)
                if found is None:
                    raise NotFound("plan", plan_id)
                plan, _, entries = found
                if plan.campaign != spec.name or plan.spec_hash != spec.spec_hash():
                    raise Conflict(
                        f"plan {plan_id} was made for another spec",
                        current=plan.spec_hash,
                        expected=spec.spec_hash(),
                    )
                if dry_run:
                    return plan
                if plan.applied:
                    raise Conflict(
                        f"plan {plan_id} was already applied",
                        current="applied",
                        expected="unapplied",
                        fix=_PLAN_APPLIED_FIX,
                    )
                if plan.expires_at <= self._now():
                    raise Conflict(
                        f"plan {plan_id} expired at {format_ts(plan.expires_at)}; run a new dry run",
                        current="expired",
                        expected="unexpired",
                    )
                moved = self._plan_moved(plan, spec, selection)
                if moved is not None:
                    by = self._applied_by(plan)
                    raise Conflict(
                        f"plan {plan_id} is stale: {moved}; run a new dry run",
                        current="stale",
                        expected="unmoved",
                        reason="plan_stale",
                        applied_by_plan=by,
                        fix=(
                            f"campaign {spec.name!r} was applied by plan {by} since: a new dry run "
                            f"({_DRY_RUN_FORMS}) shows what is left to change; apply that plan"
                            if by
                            else f"run a new dry run ({_DRY_RUN_FORMS}) and apply that plan"
                        ),
                    )
                counted = self._check_plan_applier(spec, plan)
                return self._apply(ctx, spec, plan, entries, stored=True, approval=counted)
            earlier = self._reusable_plan(spec, selection) if dry_run and reuse else None
            if isinstance(earlier, Plan):
                return earlier
            plan, created = self._plan(spec, selection)
            entries = self._entries(created)
            if dry_run:
                if earlier is not None:  # why the caller's newest plan of this spec was not used
                    ctx.warnings.append(f"{earlier}; a new plan, {plan.id}, was made instead")
                ctx.emit(
                    K.CAMPAIGN_PLANNED,
                    {
                        "plan_id": plan.id,
                        "spec_hash": plan.spec_hash,
                        "create": len(plan.create),
                        "cancel": len(plan.cancel),
                        "keep": plan.keep,
                        "approval": plan.approval.value,
                        "plan": plan.model_dump(mode="json"),
                        "spec": spec.model_dump(mode="json"),
                        "entries": entries,
                        "prune_plans_before": self._plan_cutoff(),
                    },
                    subject=spec.name,
                    campaign=spec.name,
                )
                return plan
            if plan.approval is ApprovalClass.OWNER:
                failed = [w for w in plan.warnings if w.startswith(("approval policy ", "required "))]
                raise PolicyDenied(
                    "core.plan.approval",
                    "run campaign_apply with dry_run=true, have an owner approve the plan"
                    " (nacra approve <plan>), then apply it with plan_id"
                    + ("; or fix the failing approval policies" if failed else ""),
                    f"the plan for {spec.name!r} is owner-class (policies: {plan.approval_policies})"
                    + (f"; {'; '.join(failed)}" if failed else ""),
                    policies=plan.approval_policies,
                    policy_errors=failed,
                )
            return self._apply(ctx, spec, plan, entries, stored=False)

        def stale(result: Mapping[str, Any]) -> str | None:
            if not dry_run or plan_id is not None:
                return None  # applying is idempotent: its replay is the applied plan
            found = self._repo.plan(str(result.get("id")))
            if found is None:
                return "the plan it made is gone"
            if found[0].applied:
                return "the plan it made was applied"
            if found[0].expires_at <= self._now():
                return "the plan it made expired"
            return self._plan_moved(found[0], found[1], selection)

        def select() -> None:
            self._warm_selection(spec, selection)

        spec_json = spec.model_dump(mode="json")
        _no_secrets("campaign spec", spec_json)
        args = {"spec": spec_json, "dry_run": bool(dry_run), "plan_id": plan_id}
        if reuse and dry_run and plan_id is None:  # keeps the request digest of a dry run without it
            args["reuse"] = True
        return self._mutate(
            "campaign_apply",
            op_id,
            args,
            Plan,
            body,
            stale=stale,
            prepare=select if not (dry_run and plan_id is not None) else None,
            prepare_replay=(lambda _: select()) if dry_run and plan_id is None else None,
        )

    def _reusable_plan(self, spec: CampaignSpec, selection: _Selection) -> Plan | str | None:
        """For a dry run with ``reuse``: the caller's newest stored plan of ``spec`` (its spec hash,
        made by the same user and agent session) when it still holds (unexpired, its tasks and
        approval basis unmoved: :meth:`_plan_moved`), else why it does not, else ``None``: no such
        plan, or the newest one was applied. An applied plan is consumed, so nobody expects it to be
        used again and a new plan is no news; a warning is only for a reviewed plan that was passed
        over unapplied. Only the newest counts: an older one cannot hold once a newer one was made
        from the same spec and was applied, expired or moved."""
        me = self.principal
        mine = [
            p
            for p in self._repo.plans(spec.name)
            if p.spec_hash == spec.spec_hash()
            and (p.created_by.user, p.created_by.agent_session) == (me.user, me.agent_session)
        ]
        if not mine:
            return None
        newest = max(mine, key=lambda p: (p.created_at, p.id))
        if newest.applied:  # consumed: planning anew is what a dry run after an apply is for
            return None
        if newest.expires_at <= self._now():
            why = f"it expired at {format_ts(newest.expires_at)}"
        else:
            why = self._plan_moved(newest, spec, selection) or ""
        if not why:
            return newest
        made = format_ts(newest.created_at)
        return f"the plan {newest.id} of your dry run of this spec at {made} was not reused ({why})"

    def _warm_selection(self, spec: CampaignSpec, selection: _Selection) -> None:
        """Select ``spec``'s tasks (listing them, evaluating ``tasks.expr``) into ``selection``
        before the write transaction, so the transaction finds them there unless the tasks changed
        meanwhile. Best effort: any refusal is left to the transaction, which raises it in its usual
        order (authorization first); a ``tasks.expr`` refusal is kept in ``selection``, so the
        transaction raises it again without listing the tasks."""
        with suppress(NacraError):
            self._select_tasks(spec, [], selection)

    def plan_approve(self, plan: str, op_id: str) -> Mutation[Plan]:
        selection = self._selection()

        def body(ctx: _Ctx) -> Plan:
            found = self._repo.plan(plan)
            if found is None:
                raise NotFound("plan", plan)
            record = found[0]
            if record.applied:
                raise Conflict(
                    f"plan {plan} was already applied",
                    current="applied",
                    expected="unapplied",
                    fix=_PLAN_APPLIED_FIX,
                )
            if record.expires_at <= self._now():
                raise Conflict(
                    f"plan {plan} expired; run a new dry run", current="expired", expected="unexpired"
                )
            moved = self._plan_moved(record, found[1], selection)
            if moved is not None:
                by = self._applied_by(record)
                if by is not None:  # a new dry run may well have nothing left to approve
                    fix = (
                        f"campaign {record.campaign!r} was applied by plan {by} since this plan was "
                        f"made: a new dry run ({_DRY_RUN_FORMS}) shows what is left to change; approve "
                        "it only if that plan is owner-class"
                    )
                else:
                    fix = f"ask the controller for a new dry run ({_DRY_RUN_FORMS}) and approve that plan"
                raise Conflict(
                    f"plan {plan} is stale: {moved}; approve a new dry run instead",
                    current="stale",
                    expected="unmoved",
                    reason="plan_stale",
                    applied_by_plan=by,
                    fix=fix,
                )
            if record.approval is not ApprovalClass.OWNER:
                # Whoever applies a stored plan is judged again (_check_plan_applier), and an
                # approval policy may make it owner-class for that applier alone (an agent session,
                # another harness or role): approving is refused only when no approval policy binds
                # the campaign, so the plan is controller-class for every applier.
                bound = self._bound_names(found[1], PolicyHook.APPROVAL)
                if not bound and not self._missing_required():
                    raise InvalidRequest(
                        f"plan {plan} is {record.approval.value}-class and no approval policy binds "
                        f"campaign {record.campaign!r}: nothing to approve",
                        field="plan",
                        approval=record.approval.value,
                        fix="nothing to approve; it applies without approval (campaign_apply with "
                        "dry_run=false and plan_id; CLI: nacra campaign apply <spec> --apply --plan "
                        f"{plan})",
                    )
                ctx.warnings.append(
                    f"plan {plan} is {record.approval.value}-class for its creator "
                    f"{record.created_by.label}; this approval counts for an applier its approval "
                    f"policies ({', '.join(bound) or 'policies.required'}) make it owner-class for, "
                    f"such as another session of {record.created_by.user}"
                )
            if record.human_only:
                ctx.warnings.append(
                    f"plan {plan} was made by {record.created_by.label} of changes only a human applies "
                    f"({'; '.join(record.human_only)}): this approval does not let an agent session apply "
                    f"it; {record.created_by.user} applies it with their own token (CLI: nacra campaign "
                    f"apply <file> --apply --plan {plan})"
                )
            data: dict[str, Any] = {
                "plan_id": plan,
                "approved_by": self.principal.label,
                "approval": record.approval.value,
            }
            ctx.emit(K.PLAN_APPROVED, data, subject=plan, campaign=record.campaign)
            approved = self._repo.plan(plan)
            assert approved is not None
            return approved[0]

        def select() -> None:
            stored = self._repo.plan(plan)
            if stored is not None:
                self._warm_selection(stored[1], selection)

        return self._mutate("plan_approve", op_id, {"plan": plan}, Plan, body, prepare=select)

    # ================================================================================ trials

    def _end_trial_leases(self, trial: Trial) -> None:
        """End the trial lease and its account lease. Call before the event that ends the attempt:
        its projection clears the trial's account-lease reference."""
        if trial.lease_id:
            self._leases.end(trial.lease_id)
        _, account_lease = self._repo.trial_extra(trial.id)
        if account_lease:
            self._leases.end(account_lease)

    def trial_cancel(self, ids: Sequence[str], reason: str, op_id: str) -> Mutation[list[str]]:
        id_list = list(dict.fromkeys(ids))
        if not id_list:
            raise InvalidRequest("trial_cancel needs at least one trial id")
        _no_secrets("reason", reason)

        def body(ctx: _Ctx) -> list[str]:
            trials = [self._repo.require_trial(i) for i in id_list]
            for campaign in sorted({t.spec.campaign for t in trials if t.spec.campaign}):
                self._check_campaign_member(campaign)
                self._require_controller(campaign, owner_override=True)
            todo = [t for t in trials if not t.terminal]
            skipped = [t for t in trials if t.terminal]
            if skipped:
                listed = ", ".join(f"{t.id} ({t.state.value})" for t in skipped[:20])
                more = f" and {len(skipped) - 20} more" if len(skipped) > 20 else ""
                ctx.warnings.append(
                    f"skipped {len(skipped)} trial(s) that already ended, nothing to cancel: {listed}{more}"
                )
            if todo:
                for t in todo:
                    self._end_trial_leases(t)
                    ctx.ingest(t.id)
                campaigns = {t.spec.campaign for t in todo}
                ctx.emit(
                    K.TRIAL_CANCELLED,
                    {"ids": [t.id for t in todo], "reason": reason},
                    subject=todo[0].id if len(todo) == 1 else None,
                    campaign=next(iter(campaigns)) if len(campaigns) == 1 else None,
                )
            return [t.id for t in todo]

        def stale(_result: Any) -> str | None:
            # the recorded cancel no longer holds once a requested trial runs again (a retry)
            live = [t for i in id_list if (t := self._repo.trial(i)) is not None and not t.terminal]
            if not live:
                return None
            listed = ", ".join(f"{t.id} ({t.state.value})" for t in live[:5])
            return f"trial(s) {listed} are not ended now"

        args = {"ids": id_list, "reason": reason}
        return self._mutate("trial_cancel", op_id, args, list[str], body, stale=stale)

    def trial_retry(
        self, ids: Sequence[str], reason: str, op_id: str, quarantined: bool = False
    ) -> Mutation[list[str]]:
        """Requeue failed trials (and, with ``quarantined``, quarantined ones) as a new attempt with a
        fresh attempt budget. A committed trial whose outcome was classified ``infra`` (and whose
        verdict is still PENDING or INFRA) is retried too: older versions committed a retryable INFRA
        outcome on the last attempt instead of failing the trial, and a non-retryable INFRA outcome
        still commits; its committed attempt moves to the history. The ended attempts stay in the
        trial's history; an open proposal is dropped and an INFRA verdict returns to PENDING through
        the verdict machine
        (``VerdictMachine.retry``: the campaign's verdict policies with ``transition.stage ==
        "retry"``, and only a human owner resets an INFRA verdict a human ratified). Needs campaign
        membership and the campaign's controller lease (a human owner may act while nobody holds
        it). Returns the ids requeued.

        A retry reruns each trial's planned task version (its ``task_version`` and ``dep_key``): it
        suits causes outside the task (a host, worker, account or adapter). When the task head has
        since changed what a requeued trial depends on, the result warns that the retry does not run
        the head (``campaign_apply`` plans trials on it)."""
        id_list = list(dict.fromkeys(ids))
        if not id_list:
            raise InvalidRequest("trial_retry needs at least one trial id")
        _no_secrets("reason", reason)
        allowed = {TrialState.FAILED, TrialState.QUARANTINED} if quarantined else {TrialState.FAILED}

        def not_retried(trials: Sequence[Trial]) -> tuple[list[Trial], list[str]]:
            """The trials a retry requeues now, and why each of the others is skipped."""
            todo: list[Trial] = []
            skipped: list[str] = []
            records = {name: self._repo.campaign(name) for name in {t.spec.campaign for t in trials} if name}
            for t in trials:
                record = records.get(t.spec.campaign) if t.spec.campaign else None
                if t.state not in allowed and not _committed_infra(t):
                    skipped.append(f"{t.id} is {t.state.value}{_RETRY_HINTS.get(t.state, '')}")
                elif t.verdict not in (Verdict.PENDING, Verdict.INFRA):
                    skipped.append(f"{t.id} has verdict {t.verdict.value}{_RETRY_VERDICT_HINT}")
                elif record is not None and t.spec.task in record.decided:
                    skipped.append(f"{t.id}: task {t.spec.task} was stopped by stop_when")
                else:
                    todo.append(t)
            return todo, skipped

        def body(ctx: _Ctx) -> list[str]:
            trials = [self._repo.require_trial(i) for i in id_list]
            for campaign in sorted({t.spec.campaign for t in trials if t.spec.campaign}):
                self._require_controller(campaign, owner_override=True)  # checks membership first
            todo, skipped = not_retried(trials)
            if skipped:
                listed = "; ".join(skipped[:20]) + (
                    f"; and {len(skipped) - 20} more" if len(skipped) > 20 else ""
                )
                ctx.warnings.append(f"not retried: {listed}")
            if not todo:
                return []
            entries: list[dict[str, Any]] = []
            now = self._now()
            for t in todo:
                entry: dict[str, Any] = {"id": t.id, "attempt": t.attempt + 1, "attempt_base": t.attempt}
                if _committed_infra(t):  # its committed attempt joins the history
                    assert t.classification is not None
                    entry["record"] = self._attempt_record(
                        t,
                        f"infra:{t.classification.reason}",
                        outcome=t.outcome,
                        classification=t.classification,
                        bundle=t.bundle,
                    ).model_dump(mode="json")
                if t.verdict is Verdict.INFRA:
                    try:
                        record: VerdictRecord = self._component("verdicts").retry(
                            t,
                            principal=self.principal,
                            reason="retry",
                            policies=self._campaign_policies(t, PolicyHook.VERDICT, strict=True),
                            task_version=self._task_version(t),
                            now=now,
                        )
                    except PolicyDenied as exc:
                        exc.details.setdefault("trial", t.id)
                        raise
                    entry["verdict"] = record.model_dump(mode="json")
                    ctx.verdict(record)
                entries.append(entry)
                ctx.ingest(t.id)
            ctx.warnings.extend(self._retry_version_warnings(todo))
            ctx.warnings.extend(self._retry_budget_warnings(todo))
            campaigns = {t.spec.campaign for t in todo}
            ctx.emit(
                K.TRIAL_REQUEUED,
                {"reason": "retry", "note": reason, "retry": entries},
                subject=todo[0].id if len(todo) == 1 else None,
                campaign=next(iter(campaigns)) if len(campaigns) == 1 else None,
            )
            return [t.id for t in todo]

        def stale(_result: Any) -> str | None:
            # the recorded retry no longer holds once a requested trial can be retried again (it
            # failed again, or was skipped then and failed since)
            again, _ = not_retried([t for i in id_list if (t := self._repo.trial(i)) is not None])
            if not again:
                return None
            listed = ", ".join(f"{t.id} ({t.state.value})" for t in again[:5])
            return f"trial(s) {listed} can be retried again"

        args = {"ids": id_list, "reason": reason, "quarantined": bool(quarantined)}
        return self._mutate("trial_retry", op_id, args, list[str], body, stale=stale)

    def _retry_budget_warnings(self, trials: Sequence[Trial]) -> list[str]:
        """One warning per campaign whose ``budget.max_usd`` holds the requeued ``trials`` back
        (``core.budget.usd``, :meth:`_budget_hold`, the test brief's held item uses): they stay
        queued until the budget is raised. On a campaign whose budget only a human may change, an
        agent session is told to ask its user (round 11, C21)."""
        from nacra.control.brief import _budget_guarded

        by_campaign: dict[str, list[str]] = {}
        for t in trials:
            if t.spec.campaign:
                by_campaign.setdefault(t.spec.campaign, []).append(t.id)
        if not by_campaign:
            return []
        spent = self._plane.campaign_spend.totals()
        warnings = []
        for name, ids in sorted(by_campaign.items()):
            record = self._repo.campaign(name)
            hold = self._budget_hold(record, spent)
            if record is None or hold is None:
                continue
            listed = ", ".join(ids[:5]) + (f" and {len(ids) - 5} more" if len(ids) > 5 else "")
            if self.principal.is_agent and _budget_guarded(self._plane, record.spec):
                go_on = (
                    "they run once budget.max_usd is raised or removed, which only a human may apply on "
                    "this campaign: ask your user to apply it with their own token (CLI: nacra campaign "
                    "apply <file> --apply)"
                )
            else:
                go_on = (
                    "they run once the campaign spec raises or removes budget.max_usd and is applied "
                    "(CLI: nacra campaign apply <file> --apply)"
                )
            warnings.append(f"{listed} stay queued: the budget holds them (core.budget.usd): {hold}; {go_on}")
        return warnings

    def _retry_version_warnings(self, trials: Sequence[Trial]) -> list[str]:
        """One warning per task whose head changed what retried ``trials`` depend on since they were
        planned: a retry reruns the planned version, not the head."""
        if self._plane.components.tasks is None:  # no task store: nothing to compare with
            return []
        moved: dict[tuple[str, str, str], list[str]] = {}
        heads: dict[str, TaskVersion | None] = {}
        for t in trials:
            task = t.spec.task
            if task not in heads:
                heads[task] = self._projected_head(task)
            head = heads[task]
            if head is None or t.spec.dep_key == head.dep_key(t.spec.kind):
                continue
            moved.setdefault((task, t.spec.task_version, head.id), []).append(t.id)
        warnings = []
        for (task, version, head_id), ids in moved.items():
            listed = ", ".join(ids[:5]) + (f" and {len(ids) - 5} more" if len(ids) > 5 else "")
            warnings.append(
                f"{listed} rerun task {task!r} at {version[:12]}, the version they were planned on; its "
                f"head is now {head_id[:12]} and changed what they depend on: a retry does not run a "
                "task fix (campaign_apply plans trials on the head: dry run, then apply; CLI: nacra "
                "campaign apply <spec> --apply)"
            )
        return warnings

    # ================================================================================ verdicts

    def _task_version(self, trial: Trial) -> TaskVersion:
        return self._component("tasks").version(trial.spec.task, trial.spec.task_version)

    def _decision(self, decision: str | None) -> Decision | None:
        if decision is None:
            return None
        found = self._repo.decision(decision)
        if found is None:
            raise NotFound("decision", decision)
        return found

    def _campaign_policies(self, trial: Trial, hook: PolicyHook, *, strict: bool = False) -> list[Policy]:
        """The policies bound to ``hook`` for this trial (required ones, then its campaign's).
        ``strict``: a bound policy that is not defined is a denial (``core.policy``), not a skip.
        A required policy whose content is not a human owner's counts as not defined
        (:meth:`_bound_policies`): a confirm policy is then skipped, a verdict policy denies."""
        record = self._repo.campaign(trial.spec.campaign) if trial.spec.campaign else None
        names = self._bound_names(record.spec if record else None, hook)
        policies = self._bound_policies(names, hook)
        if strict and len(policies) < len(names):
            missing = sorted(set(names) - {p.name for p in policies})
            unvetted = [p for p in self._missing_required() if p.hook is hook and p.writer is not None]
            if unvetted:
                raise PolicyDenied(
                    "core.policy",
                    "; ".join(p.remedy for p in unvetted),
                    f"{hook.value} policies {missing} are bound but do not count: "
                    + "; ".join(p.problem for p in unvetted),
                )
            raise PolicyDenied(
                "core.policy",
                f"define the {hook.value} policies {missing} (policies/<name>.cel or policy put), or have "
                "the control host's owner drop them from config.yaml policies.required",
                f"{hook.value} policies {missing} are bound but not defined",
            )
        return policies

    def _after_verdict(self, ctx: _Ctx, record: VerdictRecord, stale: Sequence[VerdictRecord] = ()) -> None:
        """Catalog writes of a verdict record and of the STALE records its event carries (the
        records, and the trial's new verdict and reward when it is ratified) and the ``stop_when``
        check of a ratified verdict."""
        ctx.verdict(record)
        for marked in stale:
            ctx.verdict(marked)
        if not record.ratified:
            return
        ctx.ingest(record.trial)
        self._check_stop(ctx, record.trial)

    def _check_stop(self, ctx: _Ctx, trial_id: str) -> None:
        trial = self._repo.trial(trial_id)
        if trial is None or not trial.spec.campaign:
            return
        record = self._repo.campaign(trial.spec.campaign)
        engine = self._plane.components.policy
        task = trial.spec.task
        if record is None or engine is None or task in record.decided:
            return
        stop_when = record.spec.stop_when
        if stop_when.mode == "complete":
            return
        arms = self._arm_stats(record, task)
        context = self._qualify_context(
            record, task, self._repo.first_trial_facts(record.name, task).get(task)
        )
        names = self._bound_names(record.spec, PolicyHook.QUALIFY)
        qualify = self._bound_policies(names, PolicyHook.QUALIFY)
        if len(qualify) < len(names):
            return  # a bound qualify policy does not count (not defined): never stop on a partial set
        if stop_when.mode == "decided":
            if not qualify:
                return
            stop = bool(engine.decided(qualify, arms, context))
        else:
            assert stop_when.expr is not None
            result = engine.evaluate(
                self._plane.policy_from_source("stop_when", stop_when.expr, PolicyHook.QUALIFY), context, arms
            )
            stop = result.error is None and result.value is True
        if not stop:
            return
        qualified = engine.qualify(qualify, arms, context) if qualify else None
        queued = self._repo.trials(campaign=record.name, task=task, state=TrialState.QUEUED.value)
        for t in queued:
            ctx.ingest(t.id)
        head = self._projected_head(task)
        ctx.emit(
            K.CAMPAIGN_DECIDED,
            {
                "campaign": record.name,
                "task": task,
                # the head the decision was made on; STALE evidence of the task reopens it
                "task_version": head.id if head is not None else trial.spec.task_version,
                "qualified": qualified,
                "mode": stop_when.mode,
                "cancelled": [t.id for t in queued],
                "arms": {name: s.cel_value() for name, s in arms.items()},
            },
            subject=task,
            campaign=record.name,
            principal=Principal.system(),
        )

    @staticmethod
    def _verdict_data(record: VerdictRecord, stale: Sequence[VerdictRecord]) -> dict[str, Any]:
        """Data of a verdict event: the record, and the STALE records it owes (:meth:`_moved_on`)."""
        data: dict[str, Any] = {"record": record.model_dump(mode="json")}
        if stale:
            data["stale"] = [r.model_dump(mode="json") for r in stale]
        return data

    @staticmethod
    def _proposal_text(record: VerdictRecord) -> str:
        """The system's words for an open proposal: its verdict, who proposed it and the decision it
        cites (``VOID by bob/codex:ses_..., citing D-1``). Its reason, which that principal (or, in
        the system's record, the trial) wrote, is never part of them: :meth:`_proposal_reason` quotes
        it at the end of the message, after all of the system's words."""
        cited = f", citing {record.decision}" if record.decision else ""
        return f"{record.verdict.value} by {record.proposed_by.label}{cited}"

    @staticmethod
    def _proposal_reason(record: VerdictRecord, limit: int = 160) -> str:
        """The end of a message that names ``record`` (:meth:`_proposal_text`): its reason quoted as a
        JSON string (escaped, cut to ``limit`` characters) and marked untrusted, with who wrote it,
        ``; its reason (untrusted, by bob/codex:ses_...): "..."`` (``untrusted trial text`` for the
        system's record, whose reason is the adapter's classification reason); empty without one.
        The conflicts also carry the whole reason as data (``proposal_reason``)."""
        if not record.reason:
            return ""
        from nacra.control.brief import quoted

        by = (
            "untrusted trial text"
            if record.proposed_by.role is Role.SYSTEM
            else f"untrusted, by {record.proposed_by.label}"
        )
        return f"; its reason ({by}): {quoted(record.reason, limit)}"

    def _check_supersedes(self, t: Trial, verdict: Verdict, supersedes: Verdict | None) -> None:
        """A proposal never silently replaces another principal's open proposal of a different
        verdict: the caller names the verdict it replaces (``supersedes``). The system's open
        PENDING record (the outcome-derived record of an outcome that did not complete, or has no
        ``passed``) proposes no verdict, so it counts as no proposal: any proposal replaces it
        without ``supersedes`` (``supersedes=PENDING``, which names it, is accepted too)."""
        open_ = t.proposal
        if open_ is not None and open_.verdict is Verdict.PENDING and open_.proposed_by.role is Role.SYSTEM:
            if supersedes is None or supersedes is Verdict.PENDING:
                return
            open_ = None  # naming another verdict to supersede: there is no such proposal
        if supersedes is not None and (open_ is None or open_.verdict is not supersedes):
            raise Conflict(
                f"{t.id} has no open {supersedes.value} proposal to supersede"
                + (f" (the open proposal is {self._proposal_text(open_)})" if open_ else "")
                + (self._proposal_reason(open_) if open_ else ""),
                current=open_.verdict.value if open_ else None,
                expected=supersedes.value,
                **(
                    {"proposed_by": open_.proposed_by.label, "proposal_reason": open_.reason} if open_ else {}
                ),
                fix=(
                    "supersedes names the verdict of the open proposal yours replaces: propose again with "
                    f"supersedes={open_.verdict.value} (CLI: --supersedes {open_.verdict.value}), the "
                    "open proposal this error names"
                    if open_
                    else "supersedes names the verdict of the open proposal yours replaces, and this trial "
                    "has none: propose again without supersedes"
                ),
            )
        if (
            open_ is None
            or supersedes is not None
            or open_.verdict is verdict
            or same_holder(open_.proposed_by, self.principal)
        ):
            return
        raise Conflict(
            f"{t.id} has an open proposal {self._proposal_text(open_)}; pass "
            f"supersedes={open_.verdict.value} (CLI: --supersedes {open_.verdict.value}) to replace it "
            f"with {verdict.value}{self._proposal_reason(open_)}",
            current=open_.verdict.value,
            expected=None,
            proposed_by=open_.proposed_by.label,
            proposal_reason=open_.reason,
            # text for the caller to send (a trial id: no quotes), never run here
            fix=f"this error names the open proposal (current, proposed_by; with its reason it is the "  # noqa: S608
            f"trial's newest proposal row, results_query: SELECT verdict, proposed_by_user, reason FROM "
            f"verdicts WHERE trial_id = '{t.id}' AND kind = 'proposal' ORDER BY \"at\" DESC LIMIT 1; "
            f"CLI: nacra trials get {t.id}); to replace it, propose again with "
            f"supersedes={open_.verdict.value} (CLI: --supersedes {open_.verdict.value}) and say why in "
            "reason",
        )

    def verdict_propose(
        self,
        trial: str,
        verdict: Verdict,
        op_id: str,
        reason: str | None = None,
        evidence: Sequence[str] = (),
        decision: str | None = None,
        supersedes: Verdict | None = None,
    ) -> Mutation[VerdictRecord]:
        verdict = Verdict(verdict)
        replaces = Verdict(supersedes) if supersedes is not None else None
        evidence_list = list(evidence)
        _no_secrets("verdict", reason or "", evidence_list)

        def body(ctx: _Ctx) -> VerdictRecord:
            t = self._repo.require_trial(trial)
            if t.spec.campaign and self.principal.role not in _PROPOSE_ANY_CAMPAIGN:
                self._check_proposer(t.spec.campaign)
            self._check_supersedes(t, verdict, replaces)
            machine = self._component("verdicts")
            record: VerdictRecord = machine.propose(
                t,
                verdict,
                principal=self.principal,
                reason=reason,
                evidence=evidence_list,
                decision=self._decision(decision),
                policies=self._campaign_policies(t, PolicyHook.VERDICT, strict=True),
                task_version=self._task_version(t),
                now=self._now(),
            )
            record = self._flag_contradiction(record, t)
            if replaces is not None:
                record = record.model_copy(update={"supersedes": replaces})
            if record.verdict.carries_reward and (problems := self._genuine_doubts(t)):
                ctx.warnings.append(
                    f"proposed {record.verdict.value} for {trial} although {' and '.join(problems)}; "
                    "a human ratifies it or not (the core has no rule against it; a verdict policy such "
                    "as examples/policies/genuine_needs_ok_outcome.cel refuses it)"
                    + self._classification_reason(t)
                )
            if record.contradicts_outcome:
                ctx.warnings.append(self._contradiction_note("proposed", record, t))
            kind = K.VERDICT_RATIFIED if record.ratified else K.VERDICT_PROPOSED
            stale = self._moved_on(ctx, t, record)
            ctx.emit(kind, self._verdict_data(record, stale), subject=t.id, campaign=t.spec.campaign)
            self._after_verdict(ctx, record, stale)
            return record

        def stale(result: Mapping[str, Any]) -> str | None:
            # the recorded proposal no longer holds once it was ratified or replaced
            t = self._repo.trial(trial)
            if t is None or not result:
                return None
            made = VerdictRecord.model_validate(result)
            if made.ratified:
                return None if t.verdict is made.verdict else f"the trial's verdict is {t.verdict.value} now"
            if t.proposal is None:
                return f"the proposal it made is no longer open (the trial's verdict is {t.verdict.value})"
            if digest_json(t.proposal.model_dump(mode="json")) != digest_json(made.model_dump(mode="json")):
                return (
                    f"the trial's open proposal is now {self._proposal_text(t.proposal)}"
                    + self._proposal_reason(t.proposal)
                )
            return None

        args = {
            "trial": trial,
            "verdict": verdict.value,
            "reason": reason,
            "evidence": evidence_list,
            "decision": decision,
        }
        if replaces is not None:
            args["supersedes"] = replaces.value
        return self._mutate("verdict_propose", op_id, args, VerdictRecord, body, stale=stale)

    @staticmethod
    def _flag_contradiction(record: VerdictRecord, t: Trial) -> VerdictRecord:
        """``record`` with ``contradicts_outcome`` set as :func:`~nacra.policy.verdicts.contradicts_outcome`
        judges it, whichever verdict machine made the record."""
        from nacra.policy.verdicts import contradicts_outcome

        flag = contradicts_outcome(t, record.verdict)
        return (
            record
            if record.contradicts_outcome is flag
            else record.model_copy(update={"contradicts_outcome": flag})
        )

    @staticmethod
    def _contradiction_note(done: str, record: VerdictRecord, t: Trial) -> str:
        """The warning for a GENUINE_* record that overturns the adapter's grade (safe default: the
        raw reward is kept and flagged, never replaced by a built-in mapping)."""
        passed = "true" if t.outcome is not None and t.outcome.passed else "false"
        return (
            f"{done} {record.verdict.value} for {t.id} although the outcome says passed={passed}: the "
            f"record keeps the adapter's reward {record.reward} (GENUINE_* verdicts carry the raw reward, "
            "also after an overturn) and is flagged contradicts_outcome, so leave it out when you "
            "aggregate rewards (results_query: ... FROM trials WHERE NOT contradicts_outcome)"
        )

    @staticmethod
    def _genuine_doubts(t: Trial) -> list[str]:
        """What speaks against a GENUINE_* verdict of ``t``: no outcome (a proposal recorded before
        ``core.verdict.evidence``), an outcome that did not complete or has no reward, an adapter
        classification other than ok. Proposing and ratifying warn about them; the core refuses none
        (policy-neutral: a verdict policy such as ``examples/policies/genuine_needs_ok_outcome.cel``
        does)."""
        problems: list[str] = []
        if t.outcome is None:
            problems.append(f"it is {t.state.value} and has no outcome")
        else:
            parts = (
                [f"is {t.outcome.status.value}"] if t.outcome.status is not OutcomeStatus.COMPLETED else []
            )
            parts += ["has no reward"] if t.outcome.reward is None else []
            if parts:
                problems.append(f"the outcome {' and '.join(parts)}")
        if t.classification is not None and t.classification.kind is not ClassKind.OK:
            problems.append(f"the adapter classified it {t.classification.kind.value}")
        return problems

    @staticmethod
    def _classification_reason(t: Trial, limit: int = 160) -> str:
        """The end of a :meth:`_genuine_doubts` warning: the reason of the adapter's classification
        other than ok, which the trial wrote, quoted as a JSON string (escaped, cut to ``limit``) and
        marked untrusted, ``; the adapter's reason (untrusted trial text): "..."``, after all of the
        system's words; empty without one."""
        cls = t.classification
        if cls is None or cls.kind is ClassKind.OK or not cls.reason:
            return ""
        from nacra.control.brief import quoted

        return f"; the adapter's reason (untrusted trial text): {quoted(cls.reason, limit)}"

    def _check_proposer(self, campaign: str) -> None:
        """``core.campaign.owner`` for a proposal on another user's campaign by a principal that is
        neither its creator, a member nor a human owner (roles in :data:`_PROPOSE_ANY_CAMPAIGN`, the
        auditors, are not checked)."""
        try:
            self._check_campaign_member(campaign)
        except PolicyDenied as exc:
            raise PolicyDenied(
                "core.campaign.owner",
                f"{exc.fix}; an auditor token of any user may propose verdicts for review",
                exc.message,
            ) from None

    def verdict_ratify(
        self,
        trial: str,
        expect: Verdict,
        op_id: str,
        decision: str | None = None,
        proposal: str | None = None,
    ) -> Mutation[VerdictRecord]:
        """Ratify the trial's open proposal, which must be for ``expect`` (and, with ``proposal``, be
        exactly the record whose digest the caller saw), so a later proposal is never ratified by
        mistake. Without ``decision`` the proposal's own cited decision is used (and checked like a
        passed one: ratified where the transition needs one, in scope, not rejected or superseded)."""
        expected = Verdict(expect)

        def body(ctx: _Ctx) -> VerdictRecord:
            t = self._repo.require_trial(trial)
            if t.proposal is None:
                raise NotFound("verdict proposal", trial)
            if t.proposal.verdict is Verdict.PENDING:  # a timeout or error outcome: nothing to ratify yet
                raise Conflict(
                    f"the open proposal for {trial} is {self._proposal_text(t.proposal)}: it has no verdict "
                    f"to ratify yet{self._proposal_reason(t.proposal)}",
                    current=t.proposal.verdict.value,
                    expected=expected.value,
                    proposed_by=t.proposal.proposed_by.label,
                    proposal_reason=t.proposal.reason,
                    fix=f"propose a verdict first (verdict_propose with supersedes=PENDING; CLI: nacra "
                    f"verdict propose {trial} <VERDICT> --reason <why> --supersedes PENDING), then ratify "
                    "that verdict",
                )
            if t.proposal.verdict is not expected:
                agree = (
                    f"ratify the open proposal's verdict if you agree with it (CLI: nacra verdict ratify "
                    f"{trial} --verdict {t.proposal.verdict.value})"
                )
                if expected.carries_reward and (t.state is not TrialState.COMMITTED or t.outcome is None):
                    # core.verdict.evidence would deny a GENUINE proposal here (round 11, C22)
                    fix = (
                        f"{expected.value} needs a committed outcome, and {trial} is {t.state.value} "
                        f"without one (core.verdict.evidence): {agree}, or retry the trial so it runs "
                        f"again (trial_retry; CLI: nacra trials retry {trial} --reason <why>) and judge "
                        "the outcome it commits"
                    )
                else:
                    fix = (
                        f"{agree}; otherwise propose yours first (CLI: nacra verdict propose {trial} "
                        f"{expected.value} --reason <why> --supersedes {t.proposal.verdict.value}) and "
                        "ratify that"
                    )
                raise Conflict(
                    f"the open proposal for {trial} is {self._proposal_text(t.proposal)}, not "
                    f"{expected.value}; read it (nacra trials get {trial}) and ratify the verdict you mean"
                    + self._proposal_reason(t.proposal),
                    current=t.proposal.verdict.value,
                    expected=expected.value,
                    proposed_by=t.proposal.proposed_by.label,
                    proposal_reason=t.proposal.reason,
                    fix=fix,
                )
            seen = digest_json(t.proposal.model_dump(mode="json"))
            if proposal is not None and proposal != seen:
                raise Conflict(
                    f"the open proposal for {trial} changed since you read it; it is now "
                    f"{self._proposal_text(t.proposal)}{self._proposal_reason(t.proposal)}",
                    current=seen,
                    expected=proposal,
                    proposed_by=t.proposal.proposed_by.label,
                    proposal_reason=t.proposal.reason,
                )
            machine = self._component("verdicts")
            # without a decision of its own the ratifier cites the proposal's, which is checked again
            # like one passed (ratified where the edge needs one, in scope, current; round 10, C22)
            cited = decision if decision is not None else t.proposal.decision
            record: VerdictRecord = machine.ratify(
                t,
                t.proposal,
                principal=self.principal,
                decision=self._decision(cited),
                task_version=self._task_version(t),
                now=self._now(),
                policies=self._campaign_policies(t, PolicyHook.VERDICT, strict=True),
            )
            if not record.ratified:
                raise Conflict("the verdict machine did not ratify the proposal", current="proposed")
            record = self._flag_contradiction(record, t)
            if record.verdict.carries_reward and (problems := self._genuine_doubts(t)):
                ctx.warnings.append(
                    f"ratified {record.verdict.value} for {trial} although {' and '.join(problems)}"
                    + self._classification_reason(t)
                )
            if record.contradicts_outcome:
                ctx.warnings.append(self._contradiction_note("ratified", record, t))
            stale = self._moved_on(ctx, t, record)
            ctx.emit(
                K.VERDICT_RATIFIED,
                self._verdict_data(record, stale),
                subject=t.id,
                campaign=t.spec.campaign,
            )
            self._after_verdict(ctx, record, stale)
            return record

        args = {"trial": trial, "expect": expected.value, "decision": decision, "proposal": proposal}
        return self._mutate("verdict_ratify", op_id, args, VerdictRecord, body)

    # ================================================================================ decisions

    def decision_propose(
        self,
        text: str,
        op_id: str,
        scope: str = "global",
        links: Sequence[str] = (),
        supersedes: str | None = None,
    ) -> Mutation[Decision]:
        link_list = list(links)
        if not _SCOPE_RE.match(scope):
            raise InvalidRequest("scope must be 'global', 'campaign:<name>' or 'task:<name>'", field="scope")
        bad = [link for link in link_list if not isinstance(link, str) or not _LINK_RE.match(link)]
        if bad:
            raise InvalidRequest(
                f"links {bad} are not of the forms 'policy:<name>', 'task:<name>', 'trial:<id>' or 'D-n'",
                field="links",
                fix="link only policies, tasks, trials and decisions in those forms; put other references "
                "in the decision's text",
            )
        _no_secrets("decision", text, link_list)

        def body(ctx: _Ctx) -> Decision:
            if supersedes is not None and self._repo.decision(supersedes) is None:
                raise NotFound("decision", supersedes)
            self._check_decision_refs(scope, link_list)
            n = self._repo.next_decision_number()
            decision = Decision(
                id=f"D-{n}",
                text=text,
                scope=scope,
                links=link_list,
                proposed_by=self.principal,
                supersedes=supersedes,
                created_at=self._now(),
            )
            ctx.emit(K.DECISION_PROPOSED, {"decision": decision.model_dump(mode="json")}, subject=decision.id)
            return decision

        args = {"text": text, "scope": scope, "links": link_list, "supersedes": supersedes}
        return self._mutate("decision_propose", op_id, args, Decision, body)

    def _check_decision_refs(self, scope: str, links: Sequence[str]) -> None:
        """A decision's scope names an applied campaign or an existing task, and its ``trial:`` and
        ``D-n`` links exist (``invalid`` with a fix otherwise): the scope decides which trials it may
        be cited for, so a typo would only show once a human ratified it. Policy and task links may
        name what the decision is about to create. Membership is not checked: a decision is a
        proposal a human ratifies, so any principal whose role may propose one may scope it to any
        campaign (a safe default kept here)."""
        kind, _, name = scope.partition(":")
        if kind == "campaign" and self._repo.campaign(name) is None:
            raise InvalidRequest(
                f"scope {scope!r}: no campaign {name!r} was applied",
                field="scope",
                fix="check the name (brief lists the campaigns; CLI: nacra campaign list), or scope the "
                "decision 'global' or 'task:<name>' until the campaign is applied",
            )
        if kind == "task" and not any(t.name == name for t in self._component("tasks").list()):
            raise InvalidRequest(
                f"scope {scope!r}: there is no task {name!r}",
                field="scope",
                fix="check the task name (task_list lists the tasks; CLI: nacra task list)",
            )
        for link in links:
            if link.startswith("trial:") and self._repo.trial(link.partition(":")[2]) is None:
                raise InvalidRequest(
                    f"link {link!r}: there is no trial {link.partition(':')[2]!r}",
                    field="links",
                    fix="check the trial id (trial_list lists the trials; CLI: nacra trials list)",
                )
            if link.startswith("D-") and self._repo.decision(link) is None:
                raise InvalidRequest(
                    f"link {link!r}: there is no decision {link}",
                    field="links",
                    fix="check the decision id (decision_list lists them; CLI: nacra decision list)",
                )

    def decision_ratify(self, decision: str, op_id: str, accept: bool = True) -> Mutation[Decision]:
        def body(ctx: _Ctx) -> Decision:
            current = self._repo.decision(decision)
            if current is None:
                raise NotFound("decision", decision)
            if current.state is not DecisionState.PROPOSED:
                raise Conflict(
                    f"{decision} is {current.state.value}", current=current.state.value, expected="proposed"
                )
            updated = current.model_copy(
                update={
                    "state": DecisionState.RATIFIED if accept else DecisionState.REJECTED,
                    "ratified_by": self.principal,
                    "ratified_at": self._now(),
                    "version": current.version + 1,
                }
            )
            kind = K.DECISION_RATIFIED if accept else K.DECISION_REJECTED
            ctx.emit(kind, {"decision": updated.model_dump(mode="json")}, subject=decision)
            return updated

        return self._mutate(
            "decision_ratify", op_id, {"decision": decision, "accept": bool(accept)}, Decision, body
        )

    # ================================================================================ policies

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
    ) -> Mutation[Policy]:
        _check_name(name, "policy")
        hook = PolicyHook(hook)
        decision_list = list(decisions)
        sent = source
        source = _policy_body(source)  # the same canonical source (and hash) as policies/<name>.cel
        _no_secrets("policy", source, description, fix)
        from nacra.policy.files import refuse_raw_characters  # owner default (R5 C04)

        # counted in the text as sent: with its header lines, the line in the file it came from
        refuse_raw_characters(source, sent, what=f"policy {name!r}", field="source")

        def body(ctx: _Ctx) -> Policy:
            engine = self._component("policy")
            existing = self._repo.policy(name)
            current = existing[0] if existing else None
            self._check_policy_write(name, hook, existing)
            if if_version is None and current is not None:
                raise Conflict(
                    f"policy {name!r} exists; pass if_version={current.version} (CLI: --if-version "
                    f"{current.version}) to replace it",
                    current=current.version,
                    expected=None,
                    fix=_exists_fix(current.version),
                )
            if if_version is not None and (current is None or current.version != if_version):
                raise Conflict(
                    _version_mismatch("policy", name, current.version if current else None, if_version),
                    current=current.version if current else None,
                    expected=if_version,
                    fix=_if_version_fix("policy", name, current.version if current else None),
                )
            for d in decision_list:
                if self._repo.decision(d) is None:
                    raise NotFound("decision", d)
            policy = self._plane.policy_from_source(name, source, hook).model_copy(
                update={
                    "description": description,
                    "fix": fix,
                    "decisions": decision_list,
                    "updated_by": self.principal,
                    "updated_at": self._now(),
                    "version": current.version + 1 if current else 1,
                }
            )
            try:
                engine.compile(policy)
            except InvalidRequest as exc:
                if sent == source:
                    raise
                from nacra.policy.files import locate_in_file  # lines of the text sent, with its header

                raise locate_in_file(exc, "the source", sent) from None
            ctx.emit(
                K.POLICY_SET,
                {
                    "name": name,
                    "hook": hook.value,
                    "hash": policy.hash,
                    "previous_hash": current.hash if current else None,
                    "policy": policy.model_dump(mode="json"),
                    "origin": "api",
                },
                subject=name,
            )
            return policy

        def stale(result: Mapping[str, Any]) -> str | None:
            """A recorded put holds only while the policy is still the version it wrote: re-putting
            earlier content after a newer version (a revert) must not replay the first put."""
            found = self._repo.policy(name)
            if found is None:
                return f"policy {name!r} it wrote is gone"
            current = found[0]
            if current.version != result.get("version") or current.hash != result.get("hash"):
                return f"policy {name!r} changed since this put (now version {current.version})"
            return None

        args = {
            "name": name,
            "hook": hook.value,
            "source": source,
            "description": description,
            "fix": fix,
            "decisions": decision_list,
            "if_version": if_version,
        }
        return self._mutate("policy_put", op_id, args, Policy, body, stale=stale)

    def _check_policy_write(self, name: str, hook: PolicyHook, existing: tuple[Policy, str] | None) -> None:
        """Who may write a policy: ``core.principal.human_only`` for the hooks listed in
        ``control.human_only_policy_hooks`` (the policies that guard agents' own actions) and for
        every name the home's ``policies.required`` binds (under any hook: a required binding guards
        nothing if an agent may define or rewrite what it names); ``core.policy.required`` for a
        required name written by a human who is not an owner (the binding is the control host's
        guard over every user's campaigns, so its content is a human owner's); and
        ``core.policy.owner`` for replacing a policy another user (or a policy file) set last."""
        required = self._cfg.policies.required
        bound_by = sorted(h.value for h in PolicyHook if name in required.for_hook(h))
        bound = (
            f"policy {name!r} is bound to every campaign by config.yaml policies.required "
            f"({', '.join(bound_by)})"
        )
        if bound_by and not self.principal.is_human:
            raise PolicyDenied(
                "core.principal.human_only",
                f"ask your user to put it ({self._owner_put_steps(name, existing)}), or propose the "
                "change with decision_propose",
                f"{bound}; creating or replacing it is reserved for a human",
            )
        if bound_by and not self._is_owner_human():
            raise PolicyDenied(
                "core.policy.required",
                f"ask a human owner to put it: {self._owner_put_steps(name, existing)}",
                f"{bound}; creating or replacing it needs a human owner",
            )
        guarded = set(self._cfg.control.human_only_policy_hooks)
        current = existing[0] if existing else None
        hooks = {hook} | ({current.hook} if current is not None else set())
        if hooks & guarded and not self.principal.is_human:
            listed = ", ".join(sorted(h.value for h in hooks & guarded))
            raise PolicyDenied(
                "core.principal.human_only",
                "ask your user to run `nacra policy put`, or propose the change with decision_propose",
                f"writing {listed} policies is reserved for a human (control.human_only_policy_hooks); "
                f"policy {name!r} cannot be written by an agent session",
            )
        if existing is None or self._is_owner_human():
            return
        policy, origin = existing
        author = policy.updated_by
        if origin == "file" or author is None or author.role is Role.SYSTEM:
            who, ask = f"policies/{name}.cel on the control host", "edit that file or ask a human owner"
        elif author.user != self.principal.user:
            who, ask = f"user {author.user!r}", f"ask {author.user} or a human owner"
        else:
            return
        raise PolicyDenied(
            "core.policy.owner",
            f"{ask} to change it, or put your policy under another name",
            f"policy {name!r} was last set by {who}; replacing it needs that user or a human owner",
        )

    @staticmethod
    def _owner_put_steps(name: str, existing: tuple[Policy, str] | None) -> str:
        """How a human owner writes policy ``name``: a new one from a file (``policy put`` or
        ``policies/<name>.cel`` and ``policy sync``); one loaded from a file by editing that file;
        one set through the API by putting it again (``policy sync`` does not apply a file over an
        API version unless ``--adopt`` names it)."""
        if existing is None:
            return (
                f"`nacra policy put {name}.cel`, or policies/{name}.cel on the control host and "
                "`nacra policy sync`"
            )
        current, origin = existing
        if origin == "file":
            return f"edit policies/{name}.cel on the control host, then `nacra policy sync`"
        return (
            f"`nacra policy show {name} > {name}.cel`, edit it, then `nacra policy put {name}.cel "
            f"--if-version {current.version}`"
        )

    # ================================================================================ journal, work

    def journal_append(
        self, text: str, op_id: str, campaign: str | None = None, kind: str = "note"
    ) -> Mutation[JournalNote]:
        if kind not in ("note", "checkpoint"):
            raise InvalidRequest("journal kind must be 'note' or 'checkpoint'", field="kind")
        if campaign is not None:
            _check_name(campaign, "campaign")
        _no_secrets("journal", text)

        def body(ctx: _Ctx) -> JournalNote:
            if campaign is not None:  # notes and checkpoints of a campaign are its controllers' to write
                self._check_campaign_member(campaign)
            note = JournalNote(
                id=new_id(IdPrefix.JOURNAL),
                campaign=campaign,
                kind=kind,  # type: ignore[arg-type]
                author=self.principal,
                text=text,
                ts=self._now(),
            )
            event = ctx.emit(
                K.JOURNAL_CHECKPOINT if kind == "checkpoint" else K.JOURNAL_NOTE,
                {"note": note.model_dump(mode="json", exclude={"seq"})},
                subject=note.id,
                campaign=campaign,
            )
            return note.model_copy(update={"seq": event.seq})

        def stale(result: Mapping[str, Any]) -> str | None:
            """A recorded entry holds while its author (the same user and agent session, the one
            resending it) wrote no newer entry of the same kind in the same scope: the same text
            again after its own newer checkpoint (A, B, then A again) is a new entry, while a resend
            after a lost answer replays it, also when another session wrote in between (the sender
            had not seen that entry: one that read it since keys a new op_id on the newer cursor)."""
            seq = result.get("seq")
            if not isinstance(seq, int):
                return None
            me = self.principal
            newer = self._repo.newer_journal_entry(me.user, me.agent_session, kind, campaign, seq)
            if newer is None:
                return None
            where = f"campaign {campaign!r}" if campaign is not None else "the global journal"
            return f"{me.label} wrote a newer {kind} (seq {newer}) in {where} since"

        args = {"text": text, "campaign": campaign, "kind": kind}
        return self._mutate("journal_append", op_id, args, JournalNote, body, stale=stale)

    def work_create(
        self,
        kind: str,
        title: str,
        op_id: str,
        campaign: str | None = None,
        subject: str | None = None,
        payload: Mapping[str, Any] | None = None,
        priority: int = 0,
    ) -> Mutation[WorkItem]:
        payload_dict = dict(payload or {})
        _no_secrets("work item", title, payload_dict)

        def body(ctx: _Ctx) -> WorkItem:
            if campaign is not None:  # a campaign's work items are its controllers' to write
                self._check_campaign_member(campaign)
            now = self._now()
            try:
                item = WorkItem(
                    id=new_id(IdPrefix.WORK_ITEM),
                    kind=kind,
                    title=title,
                    campaign=campaign,
                    subject=subject,
                    payload=payload_dict,
                    priority=priority,
                    created_by=self.principal,
                    created_at=now,
                    updated_at=now,
                )
            except ValueError as exc:
                raise InvalidRequest(f"bad work item: {exc}") from exc
            ctx.emit(
                K.WORK_CREATED, {"item": item.model_dump(mode="json")}, subject=item.id, campaign=campaign
            )
            return item

        args = {
            "kind": kind,
            "title": title,
            "campaign": campaign,
            "subject": subject,
            "payload": payload_dict,
            "priority": int(priority),
        }
        return self._mutate("work_create", op_id, args, WorkItem, body)

    def work_claim(
        self, op_id: str, kinds: Sequence[str] = (), campaign: str | None = None
    ) -> Mutation[WorkItem | None]:
        kind_list = list(kinds)

        def matches(item: WorkItem) -> bool:
            if campaign is not None and item.campaign != campaign:
                return False
            if not kind_list:
                return True
            return any(item.kind == k or (k.endswith(".") and item.kind.startswith(k)) for k in kind_list)

        def body(ctx: _Ctx) -> WorkItem | None:
            if campaign is not None:  # a campaign's work is its controllers' to take
                self._check_campaign_member(campaign)
            records: dict[str, CampaignRecord | None] = {}
            for item in self._repo.open_work():
                if not matches(item):
                    continue
                if item.campaign is not None:
                    if item.campaign not in records:
                        records[item.campaign] = self._repo.campaign(item.campaign)
                    if not campaign_wrote(records[item.campaign], item.created_by):
                        continue  # written before the campaign was applied by someone who does not control it
                    if not campaign_wrote(records[item.campaign], self.principal):
                        continue  # a campaign the caller does not control: not theirs to take
                try:
                    lease = self._leases.acquire(
                        LeaseKind.WORK_ITEM,
                        resource_for(LeaseKind.WORK_ITEM, item.id),
                        self.principal,
                        self._cfg.leases.work_ttl_s,
                    )
                except Conflict:
                    continue
                ctx.emit(
                    K.WORK_CLAIMED,
                    {
                        "lease_id": lease.id,
                        "epoch": lease.epoch,
                        "kind": item.kind,
                        "claimed_by": self.principal.label,
                    },
                    subject=item.id,
                    campaign=item.campaign,
                )
                return self._repo.work(item.id)
            return None

        def stale(result: Mapping[str, Any]) -> str | None:
            item = self._repo.work(str(result.get("id")))
            if (
                item is None
                or item.state is not WorkState.CLAIMED
                or item.lease_id != result.get("lease_id")
                or self._lease_ended(item.lease_id)
            ):
                return "the item it claimed is no longer claimed by that lease"
            return None

        # An empty claim is not recorded, so the same op_id can claim once work appears.
        return self._mutate(
            "work_claim",
            op_id,
            {"kinds": kind_list, "campaign": campaign},
            WorkItem | None,
            body,
            record_if=lambda result: result is not None,
            stale=stale,
        )

    def work_complete(
        self,
        item: str,
        lease_id: str,
        epoch: int,
        op_id: str,
        ok: bool = True,
        result: Mapping[str, Any] | None = None,
    ) -> Mutation[WorkItem]:
        result_dict = dict(result or {})
        _no_secrets("work result", result_dict)

        def body(ctx: _Ctx) -> WorkItem:
            current = self._repo.work(item)
            if current is None:
                raise NotFound("work item", item)
            resource = resource_for(LeaseKind.WORK_ITEM, item)
            if current.state is not WorkState.CLAIMED or current.lease_id != lease_id:
                raise LeaseLost(
                    lease_id,
                    resource=resource,
                    epoch=epoch,
                    current_epoch=self._leases.current_epoch(resource),
                )
            lease = self._leases.check(lease_id, epoch)
            data: dict[str, Any] = {"ok": bool(ok), "result": result_dict}
            if not same_holder(lease.holder, self.principal):
                # Only the claiming session completes its claim; a human owner may step in (recorded).
                if not self._is_owner_human():
                    raise LeaseLost(lease_id, "unknown lease", epoch=epoch)
                data["override_of"] = lease.holder.label
            if current.campaign is not None:  # a claimer taken off members since cannot finish it
                self._check_campaign_member(current.campaign)
            self._leases.end(lease_id)
            ctx.emit(K.WORK_COMPLETED, data, subject=item, campaign=current.campaign)
            done = self._repo.work(item)
            assert done is not None
            return done

        args = {
            "item": item,
            "lease_id": lease_id,
            "epoch": int(epoch),
            "ok": bool(ok),
            "result": result_dict,
        }
        return self._mutate("work_complete", op_id, args, WorkItem, body)

    # ================================================================================ accounts, hosts

    def account_put(self, account: Account, op_id: str, if_version: int | None = None) -> Mutation[Account]:
        refused = account.refusal()  # base_url names the endpoint only (round 9, C02)
        if refused is not None:
            raise refused

        def body(ctx: _Ctx) -> Account:
            user = self.principal.user
            if account.owner != user:
                raise PolicyDenied(
                    "core.account.owner",
                    f"register accounts under your own user (owner={user!r}); credentials are never shared",
                    f"account owner {account.owner!r} is not the caller",
                )
            current = self._repo.account(account.name)
            if current is not None and current.owner != user:
                raise PolicyDenied(
                    "core.account.owner",
                    "choose another account name; this one belongs to another user",
                    f"account {account.name!r} belongs to {current.owner!r}",
                )
            if if_version is None and current is not None:
                raise Conflict(
                    f"account {account.name!r} exists; pass if_version={current.version} (CLI: --if-version "
                    f"{current.version}) to replace it",
                    current=current.version,
                    expected=None,
                    fix=_exists_fix(current.version),
                )
            if if_version is not None and (current is None or current.version != if_version):
                at = current.version if current else None
                raise Conflict(
                    _version_mismatch("account", account.name, at, if_version),
                    current=at,
                    expected=if_version,
                    fix=_if_version_fix("account", account.name, at),
                )
            stored = account.model_copy(
                update={
                    "registered_by": current.registered_by if current else self.principal,
                    "version": current.version + 1 if current else 1,
                }
            )
            ctx.emit(
                K.ACCOUNT_SET,
                {
                    "name": stored.name,
                    "provider": stored.provider.value,
                    "max_concurrency": stored.max_concurrency,
                    "account": stored.model_dump(mode="json"),
                },
                subject=stored.name,
            )
            return stored

        def stale(result: Mapping[str, Any]) -> str | None:
            """A recorded put holds only while the account is still the version it wrote."""
            current = self._repo.account(account.name)
            if current is None:
                return f"account {account.name!r} it wrote is gone"
            if current.version != result.get("version"):
                return f"account {account.name!r} changed since this put (now version {current.version})"
            return None

        args = {"account": account.model_dump(mode="json"), "if_version": if_version}
        return self._mutate("account_put", op_id, args, Account, body, stale=stale)

    def _check_host_owner(self, host: Host, action: str) -> None:
        """``core.host.owner``: a host is drained, resumed or forgotten by its registering user (any
        of their sessions) or a human owner. The routes' role gate comes first: those calls take a
        controller or owner token, never a worker token (the credential on the host)."""
        owner = host.registered_by.user if host.registered_by is not None else None
        if owner == self.principal.user or self._is_owner_human():
            return
        raise PolicyDenied(
            "core.host.owner",
            f"ask {owner or 'the user who registered it'} or a human owner to {action} host {host.name!r}",
            f"host {host.name!r} was registered by {owner!r}",
        )

    @staticmethod
    def _drained(host: Host) -> bool:
        return host.drained or host.state is HostState.DRAINING  # (a projection older than the flag)

    def _host_live(self, host: Host) -> bool:
        """Whether ``host`` called within ``leases.host_offline_after_s`` (a control-plane restart
        counts as a call, as for :meth:`mark_hosts_offline`)."""
        started = self._plane.started_event.ts if self._plane.started_event is not None else None
        contact = [t for t in (host.last_seen, started) if t is not None]
        after = self._cfg.leases.host_offline_after_s
        return bool(contact) and (self._now() - max(contact)).total_seconds() <= after

    def host_drain(self, host: str, op_id: str) -> Mutation[Host]:
        """No new trials for the host until ``host_resume`` (``host.draining``). Its liveness stays
        as it is: an offline host stays offline (and drained)."""

        def body(ctx: _Ctx) -> Host:
            current = self._repo.require_host(host)
            self._check_host_owner(current, "drain")
            if not self._drained(current):
                ctx.emit(
                    K.HOST_DRAINING,
                    {"host": current.id, "name": current.name, "state": current.state.value},
                    subject=current.id,
                )
            return self._repo.require_host(host)

        return self._mutate("host_drain", op_id, {"host": host}, Host, body)

    def host_resume(self, host: str, op_id: str) -> Mutation[Host]:
        """Undo a drain (``host.resumed``): the host gets new trials again once it is live. A host
        that is offline, or has not called within ``leases.host_offline_after_s``, stays offline
        until its worker calls. Resuming also ends the host's avoid window (``core.avoid``: queued
        trials a host-local release kept away from it), drained or not: a host that is not drained
        gets a ``host.resumed`` with its current state when trials avoid it, and the result warns
        how many trials it freed."""

        def body(ctx: _Ctx) -> Host:
            current = self._repo.require_host(host)
            self._check_host_owner(current, "resume")
            avoiding = self._repo.avoiding(current.id)
            drained = self._drained(current)
            if drained or avoiding:
                live = current.state is not HostState.OFFLINE and self._host_live(current)
                state = (HostState.ACTIVE if live else HostState.OFFLINE) if drained else current.state
                ctx.emit(
                    K.HOST_RESUMED,
                    {
                        "host": current.id,
                        "name": current.name,
                        "state": state.value,
                        "last_seen": format_ts(current.last_seen) if current.last_seen else None,
                        "avoid_cleared": avoiding,
                    },
                    subject=current.id,
                )
            if avoiding:
                ctx.warnings.append(
                    f"cleared the avoid window of {avoiding} queued trial(s) on host {current.name} "
                    "(core.avoid): they may be placed there again"
                )
            return self._repo.require_host(host)

        return self._mutate("host_resume", op_id, {"host": host}, Host, body)

    def host_forget(self, host: str, op_id: str) -> Mutation[Host]:
        """Drop an offline host that holds no trial (``host.forgotten``) from ``host_list``, ``brief``
        and placement: its registering user (any of their sessions, with a controller or owner
        token) or a human owner, for a worker that is gone for good. Refused (``conflict``) while the
        host is not offline, or while a trial is leased, running or uploading on it. Its worker's
        next registration creates the host again, under a new id; the name stays with that user
        (:meth:`register_host`). The result is the host as it was."""

        def body(ctx: _Ctx) -> Host:
            current = self._repo.require_host(host)
            self._check_host_owner(current, "forget")
            if current.state is not HostState.OFFLINE:
                raise Conflict(
                    f"host {current.name!r} is {current.state.value}, not offline: only an offline host "
                    "can be forgotten",
                    current=current.state.value,
                    expected=HostState.OFFLINE.value,
                    fix=f"stop its worker and wait until it is offline (leases.host_offline_s), or drain it "
                    f"instead (nacra host drain {current.name})",
                )
            row = self._db.query_one(
                "SELECT COUNT(*) AS n FROM trials WHERE host = ?"
                " AND state IN ('leased', 'running', 'uploading')",
                [current.id],
            )
            held = int(row["n"]) if row is not None else 0
            if held:
                raise Conflict(
                    f"host {current.name!r} still holds {held} trial(s) (leased, running or uploading)",
                    current=held,
                    expected=0,
                    fix="wait until their leases expire and the trials are requeued (leases.trial_ttl_s; "
                    f"nacra trials list --state running shows them), then forget host {current.name}",
                )
            ctx.emit(
                K.HOST_FORGOTTEN,
                {
                    "host": current.id,
                    "name": current.name,
                    "last_seen": format_ts(current.last_seen) if current.last_seen else None,
                    "registered_by": current.registered_by.user if current.registered_by else None,
                },
                subject=current.id,
            )
            return current

        return self._mutate("host_forget", op_id, {"host": host}, Host, body)

    def pause(self, op_id: str, reason: str = "") -> Mutation[None]:
        _no_secrets("reason", reason)

        def body(ctx: _Ctx) -> None:
            ctx.emit(K.SYSTEM_PAUSED, {"reason": reason})

        return self._mutate("pause", op_id, {"reason": reason}, None, body)

    def resume(self, op_id: str) -> Mutation[None]:
        def body(ctx: _Ctx) -> None:
            ctx.emit(K.SYSTEM_RESUMED, {})

        return self._mutate("resume", op_id, {}, None, body)

    # ================================================================================ users, tokens

    def user_create(
        self, id: str, roles: Sequence[Role], op_id: str, display_name: str = ""
    ) -> Mutation[User]:
        role_list = [Role(r) for r in roles]

        def body(ctx: _Ctx) -> User:
            existing = self._repo.user(id)
            if existing is not None:
                held = sorted(r.value for r in existing.roles)
                raise Conflict(
                    f"user {id!r} exists with roles {held}",
                    current=held,
                    user=id,
                    fix=f"roles are set when a user is added and are not changed afterwards: mint tokens "
                    f"of a role {id} holds (nacra token create --user {id} --role "
                    f"{held[0] if held else '<role>'}), or add a new user id for another role (nacra "
                    "user list shows the users and their roles)",
                )
            try:
                user = User(
                    id=id,
                    display_name=display_name,
                    roles=role_list,
                    created_by=self.principal,
                    created_at=self._now(),
                )
            except ValidationError as exc:  # never echo the input (or pydantic's help links)
                errors = [
                    {"loc": ".".join(str(p) for p in e["loc"]), "msg": e["msg"]}
                    for e in exc.errors(include_url=False, include_input=False, include_context=False)
                ]
                raise InvalidRequest(f"bad user {id!r}", errors=errors) from None
            ctx.emit(ck.USER_CREATED, {"user": user.model_dump(mode="json")}, subject=id)
            return user

        args = {"id": id, "roles": [r.value for r in role_list], "display_name": display_name}
        return self._mutate("user_create", op_id, args, User, body)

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
    ) -> Mutation[TokenIssued]:
        role = Role(role)
        # TokenCreate refuses these over HTTP; an in-process caller gets the same refusal, not a
        # ValidationError from TokenInfo (round 8, C23 follow-up)
        if max_usd_per_day is not None and not (math.isfinite(max_usd_per_day) and max_usd_per_day >= 0):
            raise InvalidRequest(
                f"max_usd_per_day must be a finite number of at least 0, got {max_usd_per_day!r}",
                field="max_usd_per_day",
                fix="give a finite cost in USD (e.g. --max-usd-per-day 50), or leave it unset for no cap",
            )

        def a_token(r: Role) -> str:  # "an auditor token", "an owner token", "a controller token"
            return f"{with_article(r.value)} token"

        def body(ctx: _Ctx) -> TokenIssued:
            caller = self.principal
            # The agent and harness go into the label of every session of the token (who proposed a
            # verdict, who holds a lease), which other users read: short names, as the
            # X-Nacra-Harness header is checked, never text with a line feed, quotes or spaces.
            if agent is not None and not _NAME_RE.fullmatch(agent):
                raise InvalidRequest(
                    "agent must be a name such as 'planner': letters, digits, '.', '_' and '-', starting "
                    "with a letter or digit, at most 128 characters",
                    field="agent",
                    fix="choose an agent name of that form (nacra token create --agent planner ...)",
                )
            if harness is not None and not re.fullmatch(HARNESS_PATTERN, harness):
                raise InvalidRequest(
                    "harness must be a short name such as 'claude-code': letters, digits, '.', '_' and "
                    "'-', starting with a letter or digit, at most 64 characters (what the "
                    "X-Nacra-Harness header allows)",
                    field="harness",
                    fix="choose a harness name of that form (nacra token create --harness claude-code ...)",
                )
            target = user or caller.user
            record = self._repo.user(target)
            if record is None:
                raise NotFound("user", target)
            if target != caller.user and caller.role is not Role.OWNER:
                raise Forbidden(
                    "only owners issue tokens for other users",
                    role=caller.role.value,
                    required=["owner"],
                    fix=f"mint a token for yourself (without user; CLI: without --user), or ask an owner "
                    f"to mint {target}'s (nacra token create --user {target} --role <role>)",
                )
            if agent is not None and target != caller.user:
                raise Forbidden(
                    "agent sub-tokens are issued by their own user",
                    role=caller.role.value,
                    fix=f"{target} mints their agents' sub-tokens with their own token (nacra token create "
                    "--role <role> --agent <name>); as an owner, mint "
                    f"{target} a human token with --user {target} and no --agent",
                )
            if role is Role.SYSTEM:
                raise InvalidRequest("the system role is never issued as a token")
            if role not in record.roles:
                held = sorted(r.value for r in record.roles)
                who = "" if target == caller.user else f" --user {target}"
                raise Forbidden(
                    f"user {target!r} does not hold role {role.value!r} (it holds {', '.join(held)})",
                    role=role.value,
                    held=held,
                    fix=f"mint a token with a role {target} holds (nacra token create --role "
                    f"{held[0] if held else '<role>'}{who}"
                    " ...); an owner gives a user its roles when adding it (nacra user add ID --role "
                    f"{role.value}) and they are not changed afterwards, so for {a_token(role)} "
                    + (
                        "ask an owner for a user that holds it"
                        if target == caller.user
                        else "add a user that holds it"
                    ),
                )
            if agent is not None and role is Role.WORKER:
                raise InvalidRequest("worker tokens are not agent sub-tokens")
            if caller.role is not Role.OWNER and role not in (caller.role, Role.VIEWER):
                mintable = "viewer" if caller.role is Role.VIEWER else f"{caller.role.value} or viewer"
                raise Forbidden(
                    f"{a_token(caller.role)} mints only {mintable} tokens; ask an owner for {a_token(role)}",
                    role=caller.role.value,
                    required=["owner"],
                    fix=f"mint it with one of your own {role.value} tokens (nacra token list shows them), "
                    f"or ask an owner for {a_token(role)}",
                )
            now = self._now()
            expires_at = now + timedelta(seconds=ttl_s) if ttl_s else None
            concurrent, usd = max_concurrent_trials, max_usd_per_day
            parent_info = self._repo.token(caller.token_id) if caller.token_id else None
            if parent_info is not None:
                # A token never mints one that outlives it or has looser caps; the result says what
                # it lowered.
                if parent_info.expires_at is not None:
                    if expires_at is not None and expires_at > parent_info.expires_at:
                        ctx.warnings.append(
                            f"expires at {format_ts(parent_info.expires_at)} (the minting token's expiry), "
                            f"before the requested ttl_s {ttl_s:g}"
                        )
                    expires_at = min(expires_at or parent_info.expires_at, parent_info.expires_at)
                if parent_info.max_concurrent_trials is not None:
                    cap = parent_info.max_concurrent_trials
                    if concurrent is not None and concurrent > cap:
                        ctx.warnings.append(
                            f"max_concurrent_trials lowered from {concurrent} to {cap} "
                            "(the minting token's cap)"
                        )
                    concurrent = min(concurrent, cap) if concurrent is not None else cap
                if parent_info.max_usd_per_day is not None:
                    limit = parent_info.max_usd_per_day
                    if usd is not None and usd > limit:
                        ctx.warnings.append(
                            f"max_usd_per_day lowered from {usd:g} to {limit:g} (the minting token's cap)"
                        )
                    usd = min(usd, limit) if usd is not None else limit
            # A token minted by a capped token is its child (an agent sub-token always is): the
            # minting token's caps then count the child's trials, and revoking it revokes the child.
            minted_by = None
            if agent is None and parent_info is not None and parent_info.capped:
                minted_by = parent_info.id
            secret = generate_token()
            try:
                info = TokenInfo(
                    id=new_id(IdPrefix.TOKEN),
                    user=target,
                    role=role,
                    parent=caller.token_id if agent is not None else None,
                    minted_by=minted_by,
                    agent=agent,
                    harness=harness,
                    secret_hash=hash_token(secret),
                    created_at=now,
                    expires_at=expires_at,
                    max_concurrent_trials=concurrent,
                    max_usd_per_day=usd,
                )
            except ValueError as exc:
                raise InvalidRequest(f"bad token request: {exc}") from exc
            ctx.emit(ck.TOKEN_CREATED, {"token": info.model_dump(mode="json")}, subject=info.id)
            if info.max_usd_per_day is not None:
                ctx.warnings.append(
                    "max_usd_per_day counts only the cost adapters report (outcome.metrics.cost_usd) for "
                    "attempts that ended in the last 24 hours; trials whose adapter reports no cost are not "
                    "counted, so this cap is best-effort"
                )
            return TokenIssued(info=public_token(info), token=secret.get_secret_value())

        def redact(m: Mutation[Any]) -> Mutation[Any]:
            return m.model_copy(update={"result": m.result.model_copy(update={"token": None})})

        def stale(result: Mapping[str, Any]) -> str | None:
            token_id = (result.get("info") or {}).get("id")
            info = self._repo.token(str(token_id)) if token_id else None
            if info is None:
                return "the token it issued is gone"
            if info.revoked:
                return "the token it issued was revoked"
            if info.expires_at is not None and info.expires_at <= self._now():
                return "the token it issued expired"
            return None

        args = {
            "role": role.value,
            "user": user,
            "agent": agent,
            "harness": harness,
            "ttl_s": ttl_s,
            "max_concurrent_trials": max_concurrent_trials,
            "max_usd_per_day": max_usd_per_day,
        }
        return self._mutate("token_create", op_id, args, TokenIssued, body, redact=redact, stale=stale)

    def token_revoke(self, token: str, op_id: str, force: bool = False) -> Mutation[TokenInfo]:
        def body(ctx: _Ctx) -> TokenInfo:
            info = self._repo.token(token)
            if info is None:
                raise NotFound("token", token)
            if self.principal.is_agent and (info.id != self.principal.token_id or force):
                raise PolicyDenied(
                    "core.principal.human_only",
                    "an agent session revokes only its own token; ask your user to run `nacra token revoke`",
                    "revoking another token is reserved for a human",
                )
            if info.user != self.principal.user and not self._is_owner_human():
                raise Forbidden(
                    "you may revoke only your own tokens",
                    role=self.principal.role.value,
                    required=["owner"],
                    fix=f"revoke one of your own tokens (nacra token list shows them), or ask a human owner "
                    f"to revoke {info.user}'s",
                )
            if not info.revoked:
                if not force and self._last_owner_token(info):
                    expiring = self._expiring_owner_tokens(info)
                    last = f" (the last at {format_ts(expiring[-1])})" if expiring else ""
                    remains = f"; only owner tokens that expire would remain{last}" if expiring else ""
                    raise PolicyDenied(
                        "core.token.last_owner",
                        "mint a permanent owner token first (nacra token create --role owner, without "
                        "--ttl), or pass --force; `nacra init --recover-owner <user>` on the control host "
                        "mints a new one later",
                        f"{info.id} is the last active owner token without an expiry of every human owner"
                        + remains,
                    )
                subtree = self._token_subtree(info.id)
                children = sorted(t for t in subtree if t != info.id)
                ctx.emit(
                    ck.TOKEN_REVOKED,
                    {"token": info.id, "user": info.user, "subtree": children},
                    subject=info.id,
                )
                self._end_revoked_leases(ctx, subtree)
            revoked = self._repo.token(token)
            assert revoked is not None
            return public_token(revoked)

        return self._mutate("token_revoke", op_id, {"token": token, "force": bool(force)}, TokenInfo, body)

    def _token_subtree(self, token_id: str) -> set[str]:
        """The token and every token derived from it (``TokenInfo.derives_from``), of any user."""
        tokens = self._repo.tokens()
        dead = {token_id}
        while grown := {t.id for t in tokens if t.derives_from in dead} - dead:
            dead |= grown
        return dead

    def _token_alive(self, info: TokenInfo) -> bool:
        """Not revoked or expired, nor any token it derives from."""
        now = self._now()
        seen: set[str] = set()
        current: TokenInfo | None = info
        while current is not None and current.id not in seen:
            if current.revoked or (current.expires_at is not None and current.expires_at <= now):
                return False
            seen.add(current.id)
            current = self._repo.token(current.derives_from) if current.derives_from else None
        return True

    def _end_revoked_leases(self, ctx: _Ctx, dead: set[str]) -> None:
        """End what the sessions of revoked tokens (a token and every token derived from it) hold, so
        nobody waits out a dead holder's TTL: controller and work-item leases are released, a task-edit
        lease ends (its workspace can no longer commit), and trials leased by the token's workers are
        requeued as host-local releases (no attempt used; backed off and kept off that host). Each
        is a system event with reason ``token_revoked``."""
        system = Principal.system()
        for lease in self._leases.active():
            if lease.holder.token_id not in dead:
                continue
            why = {"lease_id": lease.id, "reason": "token_revoked", "holder": lease.holder.label}
            if lease.kind is LeaseKind.TRIAL:
                t = self._repo.trial(lease.resource.removeprefix("trial:"))
                if t is not None and t.lease_id == lease.id and t.state in ACTIVE_TRIAL_STATES:
                    # about the worker, not the trial: a host-local release (the attempt budget stays)
                    self._requeue_or_fail(
                        ctx,
                        t,
                        "token_revoked",
                        retry=True,
                        principal=system,
                        host_local=self._host_local_count(t),
                        local=True,
                    )
                    continue
            if not self._leases.end(lease.id):
                continue
            if lease.kind is LeaseKind.CONTROLLER:
                campaign = lease.resource.removeprefix("campaign:")
                ctx.emit(K.CONTROLLER_RELEASED, why, subject=campaign, campaign=campaign, principal=system)
            elif lease.kind is LeaseKind.WORK_ITEM:
                item = self._repo.work(lease.resource.removeprefix("work:"))
                if item is not None and item.state is WorkState.CLAIMED and item.lease_id == lease.id:
                    ctx.emit(K.WORK_RELEASED, why, subject=item.id, campaign=item.campaign, principal=system)

    def _token_expires(self, info: TokenInfo) -> datetime | None:
        """When ``info`` stops working by itself: the earliest ``expires_at`` of it and the tokens it
        derives from (``None``: never)."""
        seen: set[str] = set()
        current: TokenInfo | None = info
        ends: list[datetime] = []
        while current is not None and current.id not in seen:
            if current.expires_at is not None:
                ends.append(current.expires_at)
            seen.add(current.id)
            current = self._repo.token(current.derives_from) if current.derives_from else None
        return min(ends) if ends else None

    def _other_owner_tokens(self, info: TokenInfo) -> list[TokenInfo]:
        """The active human owner tokens of enabled owner users that would remain once ``info`` and
        the tokens derived from it are revoked."""
        dead = self._token_subtree(info.id)
        remaining: list[TokenInfo] = []
        for other in self._repo.tokens():
            if other.id in dead or other.role is not Role.OWNER:
                continue
            if other.parent is not None or other.agent is not None:
                continue
            if not self._token_alive(other):
                continue
            user = self._repo.user(other.user)
            if user is not None and not user.disabled and Role.OWNER in user.roles:
                remaining.append(other)
        return remaining

    def _last_owner_token(self, info: TokenInfo) -> bool:
        """``info`` is a human owner token and no other active owner token without an expiry would
        remain (any owner user; the tokens derived from ``info`` are revoked with it, so they do not
        count, and a token that expires, or derives from one that does, locks the home out when it
        does, so it does not count either)."""
        if info.role is not Role.OWNER or info.parent is not None or info.agent is not None:
            return False
        return all(self._token_expires(other) is not None for other in self._other_owner_tokens(info))

    def _expiring_owner_tokens(self, info: TokenInfo) -> list[datetime]:
        """When the owner tokens that would remain besides ``info`` expire (sorted)."""
        ends = [self._token_expires(other) for other in self._other_owner_tokens(info)]
        return sorted(end for end in ends if end is not None)

    # ================================================================================ worker API

    def _worker_principal(self, host: str) -> Principal:
        return self.principal.model_copy(update={"host": host})

    def register_host(
        self,
        facts: HostFacts,
        op_id: str,
        slots: int = 1,
        labels: Mapping[str, str] | None = None,
        accepts: Sequence[str] = (),
    ) -> Mutation[Host]:
        _check_host_facts(facts)
        if not 0 <= slots <= INT64_MAX:  # policies read host.free_slots (round 9, C01)
            raise InvalidRequest(f"slots must be between 0 and {INT64_MAX}", field="slots")
        label_map = dict(labels or {})
        accept_list = sorted(set(accepts))
        for user in accept_list:
            if user != "*":
                _check_name(user, "accepts")

        def forgotten_by(name: str) -> str | None:
            """The user a forgotten host's name stays with: who registered the host of the newest
            ``host.forgotten`` of that name (none: the name is free). Read only when no live host has
            the name (a registration that creates a host), over the ``host.forgotten`` events alone
            (the ``events_kind`` index). (Owner decision pending: the safe default keeps the name with
            that user, so placement policies and habits that use ``host.name`` keep meaning that
            user's host; freeing it for anyone is dropping this check.)"""
            row = self._db.query_one(
                "SELECT json_extract(data, '$.registered_by') AS user FROM events"
                " WHERE kind = ? AND json_extract(data, '$.name') = ? ORDER BY seq DESC LIMIT 1",
                [K.HOST_FORGOTTEN.value, name],
            )
            return str(row["user"]) if row is not None and row["user"] else None

        def body(ctx: _Ctx) -> Host:
            existing = self._repo.host_by_name(facts.host)
            if existing is not None:
                holder = existing.registered_by.user if existing.registered_by else None
            else:
                holder = forgotten_by(facts.host)
            if holder is not None and holder != self.principal.user:
                raise Conflict(
                    f"host name {facts.host!r} is registered by another user"
                    + (
                        ""
                        if existing is not None
                        else " (its host was forgotten; a forgotten host's name stays with the user who "
                        "registered it)"
                    ),
                    current=holder,
                    fix="give this worker another name (nacra worker --name <name>, or worker.name in "
                    f"config.yaml), or run that host's worker with a worker token of {holder} (an owner "
                    f"mints one, also after {holder}'s tokens were revoked: nacra token create --user "
                    f"{holder} --role worker)",
                )
            drained = existing is not None and self._drained(existing)
            state = HostState.DRAINING if drained else HostState.ACTIVE
            host_id = existing.id if existing else new_id(IdPrefix.HOST)
            worker = self._worker_principal(host_id)
            try:
                host = Host(
                    id=host_id,
                    name=facts.host,
                    state=state,
                    drained=drained,
                    slots=slots,
                    labels=label_map,
                    facts=facts,
                    registered_by=worker,
                    accepts=accept_list,
                    version=existing.version + 1 if existing else 1,
                )
            except ValueError as exc:
                raise InvalidRequest(f"bad host registration: {exc}") from exc
            for key, value in sorted(host.labels.items()):
                # Host.labels: host_list serves them and policies match host.labels (round 9 review, C21)
                problem = host_text_problem(value, LABEL_VALUE_MAX_CHARS)
                if problem is not None:
                    raise InvalidRequest(
                        f"host label labels.{key} {problem}",
                        field=f"labels.{key}",
                        fix="give each label value as one line of plain text (worker.labels in config.yaml); "
                        "a modified worker or a hand-written registration must not put other text there",
                    )
            ctx.emit(
                K.HOST_REGISTERED, {"host": host.model_dump(mode="json")}, subject=host.id, principal=worker
            )
            from nacra.control.brief import build_skewed, version_skew_note

            if build_skewed(facts, __version__):  # brief names such a host too
                ctx.warnings.append(
                    version_skew_note(facts.host, facts.nacra_version, __version__, facts.api_revision)
                )
            self._touch_host(host.id)
            return self._repo.require_host(host.id)

        args: dict[str, Any] = {
            "facts": facts.model_dump(mode="json"),
            "slots": int(slots),
            "labels": label_map,
        }
        if accept_list:  # keeps the request digest of workers that accept only their own user
            args["accepts"] = accept_list

        def stale(result: Mapping[str, Any]) -> str | None:
            """A recorded registration of a host that was forgotten since (``host_forget``) no
            longer holds: the worker registers it again under a new op_id (``after`` that host)."""
            found = result.get("id")
            if isinstance(found, str) and self._repo.host(found) is None:
                return f"the host it registered ({found}) was forgotten since"
            return None

        return self._mutate("register_host", op_id, args, Host, body, stale=stale)

    def _own_host(self, host_id: str) -> Host:
        """A host registered by the calling worker's user (workers never act for another user's host)."""
        host = self._repo.require_host(host_id)
        if host.registered_by is not None and host.registered_by.user != self.principal.user:
            owner = host.registered_by.user
            raise Forbidden(
                f"host {host.name!r} was registered by another user",
                role=self.principal.role.value,
                fix=f"a worker acts only for hosts its own user registered: run host {host.name!r}'s worker "
                f"with a worker token of {owner}, or give this worker another name (worker.name in "
                "config.yaml) so it registers its own host",
            )
        return host

    def worker_offline(self, host: str, op_id: str) -> Mutation[Host]:
        """The calling worker stops cleanly (its user's own host, no trial leased, running or
        uploading on it): ``host.offline`` now, as :meth:`mark_hosts_offline` would after
        ``leases.host_offline_after_s``, so ``host_forget`` works at once (round 9, C32). The host
        comes back online on its worker's next call, as after a timeout. ``conflict`` while it holds
        trials: their leases end first (released, or lapsed and requeued), and the host then goes
        offline by the timeout."""

        def body(ctx: _Ctx) -> Host:
            current = self._own_host(host)
            row = self._db.query_one(
                "SELECT COUNT(*) AS n FROM trials WHERE host = ?"
                " AND state IN ('leased', 'running', 'uploading')",
                [current.id],
            )
            held = int(row["n"]) if row is not None else 0
            if held:
                raise Conflict(
                    f"host {current.name!r} still holds {held} trial(s) (leased, running or uploading)",
                    current=held,
                    expected=0,
                    fix="it goes offline after leases.host_offline_s once its worker stops calling; its "
                    "trials are requeued when their leases expire",
                )
            if current.state is not HostState.OFFLINE:
                ctx.emit(
                    K.HOST_OFFLINE,
                    {
                        "host": current.id,
                        "name": current.name,
                        "last_seen": format_ts(self._now()),
                        "offline_after_s": 0,
                        "drained": self._drained(current),
                        "reported": True,  # its worker said so (not the timeout)
                    },
                    subject=current.id,
                )
            return self._repo.require_host(host)

        return self._mutate("worker_offline", op_id, {"host": host}, Host, body)

    def report_facts(self, host: str, facts: HostFacts) -> Host:
        _check_host_facts(facts)

        def body(ctx: _Ctx) -> Host:
            current = self._own_host(host)
            if current.facts is None or current.facts.digest() != facts.digest():
                before = current.facts.model_dump(mode="json") if current.facts else {}
                after = facts.model_dump(mode="json")
                changed = sorted(k for k in after if before.get(k) != after[k])
                ctx.emit(
                    K.HOST_FACTS,
                    {"digest": facts.digest(), "changed": changed, "facts": after},
                    subject=current.id,
                    principal=self._worker_principal(current.id),
                )
            self._touch_host(current.id)
            return self._repo.require_host(host)

        return self._act("report_facts", body)

    def _account_for(self, trial: Trial, host: Host) -> tuple[Account, int] | None:
        """A free slot of one of the trial's accounts. The worker resolves the credential on its own
        host, so only a host registered by the account's owner (the trial's launcher) may get it."""
        now = self._now()
        user = trial.launched_by.user
        if host.registered_by is None or host.registered_by.user != user:
            return None
        for name in trial.spec.accounts:
            account = self._repo.account(name)
            if account is None or not account.usable_by(user):
                continue
            if account.cooldown_until is not None and account.cooldown_until > now:
                continue
            for slot in range(account.max_concurrency):
                current = self._leases.current(resource_for(LeaseKind.ACCOUNT, name, slot))
                if current is None or current.expired(now):
                    return account, slot
        return None

    @staticmethod
    def _canary_names(account: Account) -> list[str]:
        """Names (never values) the scrubber reports for this account's injected credential."""
        ref = account.credential
        if ref is None:
            return []
        names = []
        if ref.inject_env:
            names.append(f"account:{account.name}:env:{ref.inject_env}")
        if ref.inject_file:
            names.append(f"account:{account.name}:file:{ref.inject_file}")
        return names  # CredentialRef guarantees at least one of the two

    @staticmethod
    def _capped(record: CampaignRecord | None, active: int) -> bool:
        limit = record.spec.budget.max_concurrent if record is not None else None
        return limit is not None and active >= limit

    def _budget_hold(
        self, record: CampaignRecord | None, spent: Mapping[str, float] | None = None
    ) -> str | None:
        """Why the campaign's ``budget.max_usd`` holds its queued trials back now
        (``core.budget.usd``): the cost its trials' adapters reported (``outcome.metrics.cost_usd``
        of every attempt that ended, :class:`~nacra.control.repo.CampaignSpend`) reached it. Its
        trials stay queued and get no new lease until the budget is raised (a re-apply); running
        ones finish. ``spent``: the totals read once for a whole scan. ``None`` when nothing holds."""
        limit = record.spec.budget.max_usd if record is not None else None
        if record is None or limit is None:
            return None
        totals = spent if spent is not None else self._plane.campaign_spend.totals()
        used = totals.get(record.name, 0.0)
        if used < limit:
            return None
        return (
            f"campaign {record.name}'s trials reported {used:g} USD (outcome.metrics.cost_usd of the "
            f"attempts that ended); its budget.max_usd is {limit:g}"
        )

    def _find_candidate(self, host_id: str, free_slots: int) -> QueuedTrial | None:
        """The trial this host should run next, read on one snapshot of the read pool, so the scan
        never holds the write lock (``_lease_candidate`` re-checks it in a short transaction).

        Campaigns are visited in scheduling order (the priority, then the age, of their queued
        trials). Each gets its own share of :data:`QUEUE_SCAN_MAX` (at least
        :data:`QUEUE_SCAN_MIN`) and its scan goes on where this host's previous one stopped
        (``Scheduler.queue``), so trials of one campaign that this host cannot run never hide
        another campaign's, nor the rest of their own campaign. Campaigns at their
        ``budget.max_concurrent`` are skipped without reading their trials. A queued trial's
        placement group and launcher token are read from its row, and it is parsed only when
        neither rules it out: once a trial failed a placement check its whole placement group
        shares (``Scheduler.fails_group``), the rest of that group is skipped, and once its token
        is held by a cap (``core.token.cap``, worked out once per token and scan), the rest of
        that token's trials are. Refused groups (while nothing they were refused on changes) and
        held tokens are left out in SQL by later scans too, so they cost nothing per poll and
        never keep a scan "partial". A trial refused by a placement policy that names ``trial``
        (``Scheduler.fails_trial``) is remembered for this host with its stored row
        (``Scheduler.refuse_trial``); later scans read that row only and skip the trial while
        neither it nor the refusal stamp changed (no parse, no evaluation).
        Campaigns whose ``budget.max_usd`` the reported cost reached (``core.budget.usd``,
        :meth:`_budget_hold`) are skipped the same way.
        ``self._scan_partial`` tells the caller whether a campaign's scan stopped before the end of
        its queue (the next scan sees other trials).

        The placement policies of one scan share ``limits.policy_request_timeout_s``
        (:class:`~nacra.control.scheduler.PolicyTime`): once it is spent, a campaign whose next
        trial needs an evaluation ends its scan there (partial, no refusal recorded) and the scan
        goes on to the next campaign, whose trials still run where no evaluation is needed."""
        self._scan_partial = False
        if self._paused()[0]:
            return None
        scheduler = self._plane.scheduler
        host = self._repo.require_host(host_id)
        if host.state is not HostState.ACTIVE:
            return None
        free = min(free_slots, scheduler.free_slots(host))
        if free <= 0:
            return None
        groups = self._repo.queued_campaigns()
        scheduler.keep_cursors(host.id, [name for name, _, _ in groups])
        active = self._repo.active_by_campaign()
        records = {name: self._repo.campaign(name) if name is not None else None for name, _, _ in groups}
        spent = self._plane.campaign_spend.totals()
        open_groups = [
            name
            for name, _, _ in groups
            if not self._capped(records[name], active.get(name or "", 0))
            and self._budget_hold(records[name], spent) is None
        ]
        if not open_groups:
            return None
        budget = max(QUEUE_SCAN_MIN, QUEUE_SCAN_MAX // len(open_groups), 2)
        caps = TokenCaps(self)
        now = self._now()
        clock = PolicyTime(self._cfg.limits.policy_request_timeout_s)
        timed_out = False
        reserved = scheduler.reserved(host.id)  # what the host's active trials declared (core.resources)
        for name in open_groups:
            record = records[name]
            policies = scheduler.bound_policies(record)
            load = scheduler.policy_load(host, policies)  # only when a bound policy names `load`
            resources = scheduler.resource_stamp(host, record)  # only when an arm declares resources
            stamp = scheduler.refusal_stamp(host, free, record, policies, load, resources)
            # placement groups that failed a check they all share (remembered across scans), those
            # of trials whose arm the campaign no longer has (keyed by the trial's own harness), and
            # the launcher tokens a cap holds back now
            refused = scheduler.refusals(host.id, name, stamp)
            refused_own: set[Hashable] = set()
            per_trial = any(uses_trial(p) for p in policies[1])  # trials refused one by one
            held = {token for token in scheduler.launch_tokens(name) if caps.hold(token) is not None}
            for row in scheduler.queue(host.id, name, budget, exclude_groups=refused, exclude_tokens=held):
                if row.group in refused or (row.token is not None and row.token in held):
                    continue  # past the groups and tokens a read leaves out in SQL
                arm = self._arm(record, row.arm)
                item: QueuedTrial | None = None
                own: Hashable = None
                if arm is None:  # the trial's own harness and accounts count: load it first
                    item = self._repo.load_queued(row)
                    if item is None:
                        continue
                    own = scheduler.group_key(item.trial, item.labels, arm)
                    if own in refused_own:
                        continue
                scheduler.note_token(name, row.token)
                if caps.hold(row.token) is not None:
                    held.add(row.token)  # type: ignore[arg-type]  # a None token is never held
                    continue
                known = scheduler.refused_trial(host.id, name, stamp, row.id) if per_trial else None
                if known is not None:
                    raw = item.raw if item is not None else self._repo.queued_data(row.id)
                    if raw is None or scheduler.row_digest(raw) == known:
                        continue  # refused here by a policy that names `trial`, unchanged since
                if item is None:
                    item = self._repo.load_queued(row)
                    if item is None:
                        continue  # leased or cancelled since the read
                trial = item.trial
                placement, _ = scheduler.place(
                    host,
                    task=trial.spec.task,
                    version=trial.spec.task_version,
                    labels=item.labels,
                    arm=arm,
                    arm_name=trial.spec.arm,
                    campaign=record,
                    trial=trial,
                    free_slots=free,
                    policies=policies,
                    now=now,
                    clock=clock,
                    reserved=reserved,
                )
                if POLICY_TIME_RULE in placement.violated:
                    timed_out = True  # not decided: the next poll scans this campaign again
                    break
                if not placement.eligible:
                    if scheduler.fails_group(placement, policies):
                        if arm is None:
                            refused_own.add(own)
                        else:
                            refused.add(row.group)
                            scheduler.refuse(host.id, name, stamp, row.group)
                    elif per_trial and scheduler.fails_trial(placement, policies):
                        scheduler.refuse_trial(host.id, name, stamp, trial.id, item.raw)
                    continue
                if trial.spec.accounts and self._account_for(trial, host) is None:
                    continue
                return item
        self._scan_partial = timed_out or scheduler.scanning(host.id, open_groups)
        return None

    def _lease_candidate(
        self, ctx: _Ctx, host_id: str, free_slots: int, item: QueuedTrial, *, op_id: str | None = None
    ) -> TrialAssignment | bool:
        """Lease the candidate inside the write transaction after checking again everything the
        read-snapshot scan relied on (the trial row unchanged, host, slots, campaign cap and budget,
        placement, token caps, a free account slot). ``False``: something changed, scan again; ``True``: this
        host can take nothing now. With ``op_id`` the grant is recorded under it in the op ledger
        (trial, lease and epoch only: a replay builds the assignment again, credentials included,
        so none is stored)."""
        if self._paused()[0]:
            return True
        host = self._repo.require_host(host_id)
        if host.state is not HostState.ACTIVE:
            return True
        free = min(free_slots, self._plane.scheduler.free_slots(host))
        if free <= 0:
            return True
        trial = item.trial
        if not self._repo.queued_unchanged(trial.id, item.raw):
            return False
        name = trial.spec.campaign
        record = self._repo.campaign(name) if name is not None else None
        if record is not None and self._capped(record, self._repo.active_count(campaign=name)):
            return False
        if self._budget_hold(record) is not None:
            return False
        placement, _ = self._plane.scheduler.place(
            host,
            task=trial.spec.task,
            version=trial.spec.task_version,
            labels=item.labels,
            arm=self._arm(record, trial.spec.arm),
            arm_name=trial.spec.arm,
            campaign=record,
            trial=trial,
            free_slots=free,
            now=self._now(),
        )
        if not placement.eligible or not TokenCaps(self).allows(trial):
            return False
        account, slot = None, 0
        if trial.spec.accounts:
            choice = self._account_for(trial, host)
            if choice is None:
                return False
            account, slot = choice
        holder = self._worker_principal(host.id)
        ttl = self._cfg.leases.trial_ttl_s
        lease = self._leases.acquire(LeaseKind.TRIAL, resource_for(LeaseKind.TRIAL, trial.id), holder, ttl)
        account_lease = None
        if account is not None:
            account_lease = self._leases.acquire(
                LeaseKind.ACCOUNT, resource_for(LeaseKind.ACCOUNT, account.name, slot), holder, ttl
            )
        ctx.emit(
            K.TRIAL_LEASED,
            {
                "host": host.id,
                "lease_id": lease.id,
                "epoch": lease.epoch,
                "attempt": trial.attempt,
                "account": account.name if account else None,
                "account_lease_id": account_lease.id if account_lease else None,
                # the arm's policy version now, not when the trial was planned (asynchronous RL)
                **(record.policy_stamp(trial.spec.arm) if record is not None else {}),
            },
            subject=trial.id,
            campaign=name,
            principal=holder,
        )
        assignment = self._assignment(self._repo.require_trial(trial.id), lease, account, account_lease)
        if op_id is not None:  # a retry of this poll gets this lease back (_replayed_lease)
            digest, sender = self._lease_op(host_id)
            granted = {"trial": trial.id, "lease_id": lease.id, "epoch": lease.epoch}
            self._plane.ops.record(
                self.principal.user, op_id, digest, {"result": granted}, ctx.seq, replace=True, **sender
            )
        return assignment

    def _assignment(
        self, trial: Trial, lease: Lease, account: Account | None, account_lease: Lease | None
    ) -> TrialAssignment:
        """What a worker gets for a trial lease: the trial, the lease, its account's credential
        lease (with the canary names its scrubber reports) and the limits it works under."""
        credentials = []
        canaries: list[str] = []
        if account is not None and account_lease is not None:
            credentials.append(
                CredentialLease(
                    lease=account_lease,
                    account=account.name,
                    owner=account.owner,
                    provider=account.provider,
                    credential=account.credential,
                    base_url=account.base_url,
                    identity=account.identity,
                    max_concurrency=account.max_concurrency,
                )
            )
            canaries = self._canary_names(account)
        return TrialAssignment(
            trial=trial,
            lease=lease,
            heartbeat_s=self._cfg.leases.heartbeat_s,
            credentials=credentials,
            task_archive=f"{API_PREFIX}/tasks/{trial.spec.task}/archive?version={trial.spec.task_version}",
            canary_names=canaries,
            outcome_max_bytes=self._cfg.limits.outcome_max_bytes,
        )

    def _lease_op(self, host: str) -> tuple[str, dict[str, Any]]:
        """The op ledger digest of a lease poll with an op_id, and its sender (as ``_mutate``'s):
        the poll is identified by its host alone, since its free slots and timeout may differ
        between the retries of one poll."""
        request: dict[str, Any] = {"op": "lease_trial", "args": {"host": host}}
        args_digest = digest_json(request)
        session = self.principal.agent_session
        if session is not None:
            request["session"] = session
        return digest_json(request), {"args_digest": args_digest, "session": session}

    def _replayed_lease(self, host: str, op_id: str) -> TrialAssignment | None:
        """The assignment the lease poll ``op_id`` was granted, while that grant holds: its lease
        is still active and the trial's, the caller's (same token, same host), and was never
        renewed, so the worker never heard of it (a poll it gave up on, such as a read timeout
        during a stall, whose retry sends the same op_id). ``None`` when the op_id has no grant or
        it no longer holds: the poll then leases anew and records that grant under the op_id
        instead. ``OpIdReused`` when the op_id was used for another host."""
        digest, sender = self._lease_op(host)
        stored = self._plane.ops.lookup(self.principal.user, op_id, digest, **sender)
        granted = (stored or {}).get("result")
        if not isinstance(granted, Mapping):
            return None
        lease = self._leases.get(str(granted.get("lease_id") or ""))
        now = self._now()
        if (
            lease is None
            or lease.kind is not LeaseKind.TRIAL
            or lease.epoch != granted.get("epoch")
            or self._leases.state(lease.id) != "active"
            or lease.expired(now)
            or lease.renewed_at != lease.acquired_at
            or lease.holder.host != host
            or not same_token(lease.holder, self.principal)
        ):
            return None
        trial = self._repo.trial(lease.resource.removeprefix("trial:"))
        if (
            trial is None
            or trial.lease_id != lease.id
            or trial.lease_epoch != lease.epoch
            or trial.state not in ACTIVE_TRIAL_STATES
        ):
            return None
        account, account_lease = None, None
        _, account_lease_id = self._repo.trial_extra(trial.id)
        if account_lease_id:
            account_lease = self._leases.get(account_lease_id)
            account = self._repo.account(trial.account) if trial.account else None
            if (
                account is None
                or account_lease is None
                or self._leases.state(account_lease.id) != "active"
                or account_lease.expired(now)
            ):
                return None
        return self._assignment(trial, lease, account, account_lease)

    def _poll(
        self, host_id: str, free_slots: int, *, touch: bool, op_id: str | None = None
    ) -> TrialAssignment | None:
        """One poll: scan on a read snapshot, then lease in a short write transaction (which also
        records the call when ``touch``: one commit per poll). With ``op_id``, a grant another
        request of the same poll recorded meanwhile is handed back instead of a second lease."""
        for _ in range(LEASE_RACES):
            with self._db.read():
                candidate = self._find_candidate(host_id, free_slots)
            if candidate is None and not touch:
                return None

            def body(ctx: _Ctx, found: QueuedTrial | None = candidate, record: bool = touch) -> Any:
                if record:
                    self._touch_host(host_id)
                if found is None:
                    return True
                if op_id is not None:
                    replayed = self._replayed_lease(host_id, op_id)
                    if replayed is not None:
                        return replayed
                return self._lease_candidate(ctx, host_id, free_slots, found, op_id=op_id)

            result = self._act("lease_trial", body)
            if isinstance(result, TrialAssignment):
                return result
            if result is True:
                return None
            touch = False  # recorded already; scan again
        return None

    def lease_trial(
        self,
        host: str,
        free_slots: int = 1,
        timeout_s: float = 30,
        op_id: str | None = None,
        load: HostLoad | None = None,
    ) -> TrialAssignment | None:
        """Long-poll for a trial. ``op_id`` identifies the poll (the worker sends one per poll and
        the same one when it retries a poll whose answer it did not get): the lease granted to it
        is handed back while its worker has not renewed it (:meth:`_replayed_lease`), so a lease
        granted to a poll the worker gave up on is not left to lapse."""
        self._gate("lease_trial")
        self._own_host(host)
        if op_id is not None:
            check_op_id(op_id)
        self._plane.scheduler.note_load(host, load)  # volatile: kept in memory for placement
        timeout = max(0.0, min(float(timeout_s), self._cfg.limits.events_wait_max_s))
        deadline = time.monotonic() + timeout

        polls = 0
        scanned: tuple[int, float] | None = None  # (db generation, monotonic time) of the last scan
        while True:
            generation = self._db.generation
            if not polls:  # before the first sweep, so a polling host is never marked offline
                self._touch_host(host)
            self._plane.sweep()
            self._revalidate()  # every wake: a revoked worker token gets no new trial
            if op_id is not None:  # every wake: an earlier request of this poll may have leased
                replayed = self._replayed_lease(host, op_id)
                if replayed is not None:
                    return replayed
            # Scan again only when it can find something new: the database changed, the last scan
            # stopped before the end of a queue, or LEASE_RESCAN_S passed (backoffs and cooldowns end).
            if (
                scanned is None
                or generation != scanned[0]
                or self._scan_partial
                or time.monotonic() - scanned[1] >= LEASE_RESCAN_S
            ):
                # a later wake records the call with its lease (one commit per poll)
                assignment = self._poll(host, max(1, free_slots), touch=polls > 0, op_id=op_id)
                scanned = (generation, time.monotonic())
                if assignment is not None:
                    return assignment
            else:
                self._touch_host(host)  # the wake still counts as contact
            polls += 1
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self._db.closing:  # shutting down: answer the long-poll now
                return None
            self._db.wait_changed(generation, min(remaining, 1.0))

    def task_archive(self, task: str, version: str) -> bytes:
        self._gate("task_archive")
        return bytes(self._component("tasks").archive(task, version))

    def _check_trial_lease(self, trial: Trial, lease_id: str, epoch: int) -> Lease:
        """The trial's live lease, held by the calling worker (same user and token), else
        ``LeaseLost``. Its ``holder`` (with the host) is the principal of the events the write makes.

        The holder of a cancelled trial's lease is told so (``trial <id> was cancelled``, detail
        ``trial_state: cancelled``), so its worker logs why it stopped; any other caller gets the
        usual ``LeaseLost``, which says nothing about the lease."""
        resource = resource_for(LeaseKind.TRIAL, trial.id)
        self._raise_if_cancelled_for_holder(trial, lease_id, epoch)
        lease = self._leases.check(lease_id, epoch, holder=self.principal)
        if trial.lease_id != lease_id or trial.lease_epoch != epoch or trial.state not in ACTIVE_TRIAL_STATES:
            raise LeaseLost(
                lease_id, resource=resource, epoch=epoch, current_epoch=self._leases.current_epoch(resource)
            )
        return lease

    def _raise_if_cancelled_for_holder(self, trial: Trial | None, lease_id: str, epoch: int) -> None:
        """``LeaseLost`` naming the cancel (``trial <id> was cancelled``, detail ``trial_state:
        cancelled``) when ``trial`` was cancelled under this very lease and the caller holds it (same
        user and token); otherwise nothing, and the caller's usual lease check decides. Shared by the
        trial-lease writes and the proxied upload path, so a worker logs the same reason whichever
        call noticed the cancel first."""
        if trial is None or trial.state is not TrialState.CANCELLED:
            return
        if trial.lease_id != lease_id or trial.lease_epoch != epoch:
            return
        held = self._leases.get(lease_id)
        if held is not None and same_token(held.holder, self.principal):
            raise LeaseLost(
                lease_id,
                f"lease {lease_id!r} lost: trial {trial.id} was cancelled",
                resource=resource_for(LeaseKind.TRIAL, trial.id),
                epoch=epoch,
                trial_state=TrialState.CANCELLED.value,
            )

    def _renew_trial_lease(self, trial: Trial, lease_id: str, epoch: int) -> Lease:
        """Check and renew the trial's live lease in one SQL read/update inside the active tx."""
        resource = resource_for(LeaseKind.TRIAL, trial.id)
        self._raise_if_cancelled_for_holder(trial, lease_id, epoch)
        lease = self._leases.renew(lease_id, epoch, holder=self.principal)
        if trial.lease_id != lease_id or trial.lease_epoch != epoch or trial.state not in ACTIVE_TRIAL_STATES:
            raise LeaseLost(
                lease_id, resource=resource, epoch=epoch, current_epoch=self._leases.current_epoch(resource)
            )
        return lease

    def heartbeat(
        self, trial: str, lease_id: str, epoch: int, phase: TrialPhase | None = None, message: str = ""
    ) -> Lease:
        self._gate("heartbeat")
        self._sweep((trial, lease_id, epoch))

        def body(ctx: _Ctx) -> Lease:
            t = self._repo.require_trial(trial)
            lease = self._renew_trial_lease(t, lease_id, epoch)
            holder = lease.holder
            account_lease = self._repo.trial_account_lease(t.id) if t.account is not None else None
            if account_lease:
                current = self._leases.get(account_lease)
                if current is not None and self._leases.state(account_lease) == "active":
                    try:
                        self._leases.renew(current.id, current.epoch)
                    except LeaseLost:
                        log.warning("account lease %s of %s lapsed", account_lease, t.id)
            if t.host:
                self._touch_host(t.host)
            new_phase = TrialPhase(phase) if phase is not None else None
            if new_phase is not None and new_phase is not t.phase:
                target = _PHASE_STATE[new_phase]
                state = target if _STATE_ORDER[target] > _STATE_ORDER[t.state] else t.state
                ctx.emit(
                    K.TRIAL_PHASE,
                    {
                        "phase": new_phase.value,
                        "state": state.value,
                        "message": "[redacted]" if _SECRETISH_RE.search(message) else message[:500],
                    },
                    subject=t.id,
                    campaign=t.spec.campaign,
                    principal=holder,
                )
            return lease

        return self._act("heartbeat", body)

    def upload_targets(
        self, trial: str, lease_id: str, epoch: int, objects: Sequence[UploadObject]
    ) -> list[UploadTarget]:
        """Where to upload each object. The lease is checked (and renewed) in one short
        transaction, the blob store is asked outside any transaction (a slow or stalled backend never
        holds the database lock), and proxied upload tokens are written in a second short
        transaction that checks the lease again."""

        def check(ctx: _Ctx) -> Trial:
            t = self._repo.require_trial(trial)
            self._renew_trial_lease(t, lease_id, epoch)
            return t

        t = self._act("upload_targets", check)
        blobs = self._component("blobs")
        expires = self._now() + timedelta(seconds=UPLOAD_TTL_S)
        keys = {
            UploadKind.BUNDLE: bundle_key(t.id, t.attempt),
            UploadKind.INDEX: index_key(t.id, t.attempt),
            UploadKind.RESULT: result_key(t.id, t.attempt),
            UploadKind.TRAJECTORY: trajectory_key(t.id, t.attempt),
        }
        targets: list[UploadTarget] = []
        proxied: list[tuple[str, UploadObject, str]] = []
        for obj in objects:
            key = cas_key(obj.digest) if obj.kind is UploadKind.CAS else keys[obj.kind]
            if obj.kind is UploadKind.CAS and blobs.exists(key):
                targets.append(UploadTarget(kind=obj.kind, digest=obj.digest, key=key, exists=True))
                continue
            # A CAS key must never be overwritten through a presigned URL.
            presigned = blobs.presign_put(key, UPLOAD_TTL_S, if_not_exists=obj.kind is UploadKind.CAS)
            if presigned is not None:
                url, headers = presigned
                targets.append(
                    UploadTarget(
                        kind=obj.kind,
                        digest=obj.digest,
                        key=key,
                        url=url,
                        headers=dict(headers),
                        expires_at=expires,
                    )
                )
                continue
            token = new_id(IdPrefix.UPLOAD)
            proxied.append((token, obj, key))
            targets.append(
                UploadTarget(
                    kind=obj.kind,
                    digest=obj.digest,
                    key=key,
                    url=f"{API_PREFIX}/uploads/{token}",
                    expires_at=expires,
                )
            )

        def record(ctx: _Ctx) -> None:
            current = self._repo.require_trial(trial)
            self._check_trial_lease(current, lease_id, epoch)
            with self._db.tx() as conn:
                conn.executemany(
                    "INSERT INTO uploads(token, trial, attempt, lease_id, epoch, kind, digest, size, key,"
                    " expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    [
                        (
                            token,
                            t.id,
                            t.attempt,
                            lease_id,
                            epoch,
                            obj.kind.value,
                            obj.digest,
                            obj.size,
                            key,
                            format_ts(expires),
                        )
                        for token, obj, key in proxied
                    ],
                )

        if proxied:
            self._act("upload_targets", record)
        return targets

    def _upload_row(self, token: str) -> Any:
        """The upload row of a proxied token whose target is live and whose trial lease the caller
        holds: ``not_found`` for an unknown token, ``conflict`` for an expired one and ``LeaseLost``
        for a lease that is not active or not the caller's (naming the cancel to the holder of a
        cancelled trial's lease)."""
        row = self._db.query_one("SELECT * FROM uploads WHERE token = ?", [token])
        if row is None:
            raise NotFound("upload", token)
        if parse_ts(row["expires_at"]) <= self._now():
            raise Conflict("upload target expired; request new targets", current="expired")
        # The holder of a cancelled trial's lease is told the trial was cancelled, as on the
        # heartbeat path (_check_trial_lease); anyone else gets the usual LeaseLost.
        lease_id, epoch = row["lease_id"], int(row["epoch"])
        self._raise_if_cancelled_for_holder(self._repo.trial(row["trial"]), lease_id, epoch)
        self._leases.check(lease_id, epoch, holder=self.principal)
        return row

    def check_upload(self, token: str) -> CheckedUpload:
        """Check a proxied upload token before the ``PUT /v1/uploads/{token}`` route reads any byte of
        its body: the token must be known and live, and the caller must hold the trial's lease (see
        :meth:`_upload_row`). Returns the target and the announced size; the route refuses a body
        longer than that size as soon as it sees one, and :meth:`put_upload` checks everything
        again."""
        self._gate("put_upload")
        row = self._upload_row(token)
        target = UploadTarget(
            kind=UploadKind(row["kind"]),
            digest=row["digest"],
            key=row["key"],
            url=f"{API_PREFIX}/uploads/{token}",
            expires_at=parse_ts(row["expires_at"]),
        )
        return CheckedUpload(target=target, size=int(row["size"]))

    def put_upload(self, target: UploadTarget, data: bytes | BinaryIO) -> None:
        self._gate("put_upload")
        prefix = f"{API_PREFIX}/uploads/"
        if not target.url or not target.url.startswith(prefix):
            raise InvalidRequest(
                "only proxied targets (/v1/uploads/<token>) are uploaded through the control plane"
            )
        token = target.url[len(prefix) :]
        row = self._upload_row(token)
        size = int(row["size"])
        hasher = new_hasher()
        owned = False
        if isinstance(data, bytes | bytearray | memoryview):
            payload: bytes | BinaryIO = bytes(data)
            hasher.update(bytes(data))
        elif _seekable(data):
            # Already spooled (the HTTP route spools the body once): hash it in place, no second copy.
            start = data.tell()
            while chunk := data.read(1 << 20):
                hasher.update(chunk)
            data.seek(start)
            payload = data
        else:
            spool = tempfile.SpooledTemporaryFile(max_size=8 << 20)  # noqa: SIM115 (closed below)
            try:
                while chunk := data.read(1 << 20):
                    hasher.update(chunk)
                    if hasher.size > size:  # never spool past the announced size
                        raise upload_mismatch("more bytes than the announced size", size, hasher.size)
                    spool.write(chunk)
                spool.seek(0)
            except OSError as exc:
                spool.close()
                raise upload_spool_error(exc) from None
            except BaseException:
                spool.close()
                raise
            payload, owned = spool, True  # type: ignore[assignment]
        try:
            if hasher.digest() != row["digest"] or hasher.size != size:
                raise upload_mismatch(
                    "uploaded bytes do not match the announced digest and size", size, hasher.size
                )
            self._component("blobs").put(row["key"], payload)
        finally:
            if owned and not isinstance(payload, bytes):
                payload.close()
        # No database write: nothing reads uploads.done (the column is kept for older databases),
        # and commit_trial checks the stored object itself, so a missing one is still refused.

    def _cooldown(self, trial: Trial, classification: Classification) -> dict[str, Any] | None:
        """The account cooldown a quota classification asks for, capped at
        ``limits.account_cooldown_max_s`` from now (a parsed reset time never locks an account longer)."""
        if classification.account_cooldown_until is None or not trial.account:
            return None
        cap = self._now() + timedelta(seconds=self._cfg.limits.account_cooldown_max_s)
        until = min(classification.account_cooldown_until, cap)
        return {
            "account": trial.account,
            "until": format_ts(until),
            "reason": classification.reason,
            "capped": until < classification.account_cooldown_until,
        }

    def _attempt_record(
        self,
        trial: Trial,
        reason: str,
        *,
        outcome: Outcome | None = None,
        classification: Classification | None = None,
        bundle: BundleRef | None = None,
        detail: str | None = None,
        logs: ReleaseLogs | None = None,
        counted: bool = True,
    ) -> AttemptRecord:
        return AttemptRecord(
            attempt=trial.attempt,
            host=trial.host,
            lease_epoch=trial.lease_epoch,
            account=trial.account,
            outcome=outcome,
            classification=classification,
            bundle=bundle,
            reason=reason,
            detail=detail,
            logs=logs,
            ended_at=self._now(),
            counted=counted,
        )

    def _host_local_count(self, trial: Trial) -> int:
        """The number of consecutive uncounted releases (host-local ones, worker-fenced ones after
        a control-plane outage, and lapsed leases their host never renewed) a new one of ``trial``
        now makes, or 0 once ``leases.host_local_releases_max`` of them in a row were free (it
        counts then)."""
        earlier = 0
        for h in reversed(trial.history):
            reason = h.reason.removeprefix("released:")
            if h.counted and not _host_local_reason(reason) and reason != "token_revoked":
                break
            earlier += 1
        return earlier + 1 if earlier < self._cfg.leases.host_local_releases_max else 0

    @staticmethod
    def _unclaimed_note(lease: Lease) -> str:
        """The attempt record's detail of a trial lease that lapsed without a single renewal."""
        return (
            "not counted against max_attempts: its host never renewed this lease after it was "
            f"granted at {format_ts(lease.acquired_at)} (no heartbeat, phase or upload), so its worker "
            "most likely never received the assignment (the lease poll's answer was lost, or the "
            "worker restarted right after it)"
        )

    @staticmethod
    def _outage_note(outage: Outage, renewed_at: datetime, note: str | None, *, gap: bool = False) -> str:
        """The attempt record's detail of a worker-fenced release that does not count. ``gap``: the
        lease was renewed again after the outage (``renewed_at`` is its renewal before it)."""
        start, end = outage.start, outage.end
        if outage.kind == "freeze" and start is not None:
            what = f"nacrad did not run from about {format_ts(start)} to {format_ts(end)} (a freeze)"
        elif outage.kind == "writes" and start is not None:
            what = f"nacrad could not write its database from {format_ts(start)} to {format_ts(end)}"
        elif start is not None:
            what = f"nacrad restarted at {format_ts(end)} (last activity recorded at {format_ts(start)})"
        else:
            what = f"nacrad restarted at {format_ts(end)}"
        last = "last renewal before it went a whole lease TTL without one" if gap else "last renewal"
        text = (
            f"not counted against max_attempts: {what} after this lease's {last} at "
            f"{format_ts(renewed_at)}, so the worker could not renew it"
        )
        return (f"{text}; the worker said: {note}" if note else text)[:500]

    def _requeue_or_fail(
        self,
        ctx: _Ctx,
        trial: Trial,
        reason: str,
        *,
        retry: bool,
        classification: Classification | None = None,
        outcome: Outcome | None = None,
        bundle: BundleRef | None = None,
        principal: Principal | None = None,
        host_local: int = 0,
        away: bool = True,
        local: bool = False,
        detail: str | None = None,
        logs: ReleaseLogs | None = None,
    ) -> None:
        """``host_local`` = the number of consecutive uncounted releases this one makes (0: it
        counts): such a requeue keeps the attempt budget and, with ``away`` (a host-local release),
        backs the trial off and avoids the host. ``local``: a host-local release that counts (past
        ``leases.host_local_releases_max``); while attempts are left it is requeued using one, still
        backed off by ``leases.host_local_backoff_max_s`` and kept off the releasing host, so the
        same host cannot re-lease it at once and burn the remaining attempts."""
        record = self._attempt_record(
            trial,
            reason,
            outcome=outcome,
            classification=classification,
            bundle=bundle,
            detail=detail,
            logs=logs,
            counted=not host_local,
        )
        cooldown = self._cooldown(trial, classification) if classification else None
        data: dict[str, Any] = {
            "reason": reason,
            "record": record.model_dump(mode="json"),
            "cooldown": cooldown,
        }
        self._end_trial_leases(trial)
        ctx.ingest(trial.id, index=bundle is not None)  # the ended attempt's files, when it has a bundle
        if host_local:
            leases = self._cfg.leases
            first, cap = leases.host_local_backoff_s, leases.host_local_backoff_max_s
            now = self._now()
            data["attempt"] = trial.attempt + 1
            data["attempt_base"] = trial.attempt_base + 1  # this attempt does not count
            backoff = min(cap, first * 2 ** (host_local - 1)) if away else 0
            data["not_before"] = format_ts(now + timedelta(seconds=backoff)) if backoff > 0 else None
            if away and trial.host and leases.host_avoid_s > 0:
                data["avoid"] = {trial.host: format_ts(now + timedelta(seconds=leases.host_avoid_s))}
            ctx.emit(
                K.TRIAL_REQUEUED, data, subject=trial.id, campaign=trial.spec.campaign, principal=principal
            )
        elif retry and trial.attempts_left > 0:
            data["attempt"] = trial.attempt + 1
            if local and away:
                # a counted host-local release: the attempt counts (attempt_base unchanged), the
                # backoff and the avoid entry stay (the projector applies them with attempt_base)
                leases = self._cfg.leases
                now = self._now()
                data["attempt_base"] = trial.attempt_base
                backoff = leases.host_local_backoff_max_s
                data["not_before"] = format_ts(now + timedelta(seconds=backoff)) if backoff > 0 else None
                if trial.host and leases.host_avoid_s > 0:
                    data["avoid"] = {trial.host: format_ts(now + timedelta(seconds=leases.host_avoid_s))}
            ctx.emit(
                K.TRIAL_REQUEUED, data, subject=trial.id, campaign=trial.spec.campaign, principal=principal
            )
        else:
            if classification is not None:
                data["classification"] = classification.model_dump(mode="json")
            final = classification or Classification(kind=ClassKind.INFRA, reason=reason[:200])
            verdict = self._ended_verdict(trial, TrialState.FAILED, final, reason)
            if verdict is not None:
                data["verdict"] = verdict.model_dump(mode="json")
            ctx.emit(
                K.TRIAL_FAILED, data, subject=trial.id, campaign=trial.spec.campaign, principal=principal
            )
            self._after_ended(ctx, trial.id, verdict)

    def _ended_verdict(
        self, trial: Trial, state: TrialState, classification: Classification, error: str
    ) -> VerdictRecord | None:
        """The outcome-derived verdict of a trial that ended without a result (failed or quarantined):
        the verdict machine's ``from_outcome`` for an ``error`` outcome with the final classification,
        so it is an INFRA(reason) proposal unless a bound confirm policy ratifies it. ``None`` when
        the trial already has a verdict or no verdict machine is configured."""
        machine = self._plane.components.verdicts
        if machine is None or trial.verdict is not Verdict.PENDING:
            return None
        if classification.kind is ClassKind.OK:  # released "ok" without a result: still not counted
            classification = Classification(kind=ClassKind.INFRA, reason=error[:200])
        outcome = Outcome(status=OutcomeStatus.ERROR, error=error[:4096])
        snapshot = trial.model_copy(update={"state": state, "phase": None, "classification": classification})
        try:
            record: VerdictRecord = self._outcome_record(machine, trial, snapshot, outcome, classification)
        except Exception:  # a sweep must never fail on a user's policy; the trial stays PENDING
            log.exception("verdict of ended trial %s could not be derived", trial.id)
            return None
        return record

    def _outcome_record(
        self,
        machine: Any,
        trial: Trial,
        snapshot: Trial,
        outcome: Outcome,
        classification: Classification,
    ) -> VerdictRecord:
        """The verdict machine's outcome-derived record of ``snapshot`` with the campaign's confirm
        policies and, as the guard of a confirm policy's ratification (``transition.stage ==
        "confirm"``), its verdict policies (round 10, C03). The task version (for ``task.author``)
        is read only when both kinds are bound; one the task store cannot give is left out."""
        confirm = self._campaign_policies(trial, PolicyHook.CONFIRM)
        verdict_policies = self._campaign_policies(trial, PolicyHook.VERDICT) if confirm else []
        task_version: TaskVersion | None = None
        if verdict_policies:
            try:
                task_version = self._task_version(trial)
            except NacraError:
                task_version = None
        record: VerdictRecord = machine.from_outcome(
            snapshot,
            outcome,
            classification,
            confirm_policies=confirm,
            now=self._now(),
            verdict_policies=verdict_policies,
            task_version=task_version,
        )
        return record

    def _confirm_refused(self, trial: Trial, record: VerdictRecord) -> str | None:
        """The commit warning for an outcome-derived verdict a confirm policy would have ratified but
        that stays a proposal because one of the campaign's verdict policies refused it at
        ``transition.stage == "confirm"`` (or could not read the outcome); ``None`` otherwise. The
        policy names come from the record's ``policy_hashes``: those of bound verdict policies."""
        if record.ratified or record.verdict is Verdict.PENDING:
            return None
        hashes = set(record.policy_hashes)
        names = [p.name for p in self._campaign_policies(trial, PolicyHook.VERDICT) if p.hash in hashes]
        if not names:
            return None
        return (
            f"{trial.id}: the outcome-derived {record.verdict.value} stays a proposal for a human: a confirm "
            f"policy was true, but the campaign's verdict policies {names} (evaluated at transition.stage "
            '"confirm") did not all allow it; review it (nacra trials get '
            f"{trial.id}) and ratify or re-propose the verdict"
        )

    def _after_ended(self, ctx: _Ctx, trial_id: str, record: VerdictRecord | None) -> None:
        """Catalog write of an ended trial's verdict record, and ``stop_when``: a failed or
        quarantined trial no longer counts as remaining."""
        if record is not None:
            ctx.verdict(record)
        self._check_stop(ctx, trial_id)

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
        transform_list = list(transforms)
        outcome_limit = self._cfg.limits.outcome_max_bytes
        if len(outcome.model_dump_json().encode("utf-8")) > outcome_limit:
            # The trial row, the trial.committed event and listings all carry the outcome.
            raise InvalidRequest(
                f"the outcome is larger than limits.outcome_max_bytes ({outcome_limit} bytes); "
                "put large data in the bundle (the worker moves extra fields there)",
                field="outcome",
                expected=outcome_limit,
            )

        def check(t: Trial) -> Lease:
            lease = self._check_trial_lease(t, lease_id, epoch)
            if not scrub.clean:
                raise InvalidRequest(
                    "the scrub report has findings: call quarantine_trial instead", field="scrub"
                )
            expected_key = bundle_key(t.id, t.attempt)
            if bundle.trial != t.id or bundle.attempt != t.attempt or bundle.key != expected_key:
                raise InvalidRequest(
                    f"bundle must be {expected_key} (attempt {t.attempt})",
                    field="bundle",
                    expected=expected_key,
                )
            return lease

        def verify() -> None:
            # Re-hashing the uploaded objects is blob I/O: it runs before the transaction, and the
            # body checks the lease again (the bundle key is fenced by the attempt it names).
            check(self._repo.require_trial(trial))
            try:
                if self._cfg.store.rehash_existing_cas:  # blobs this nacrad verified before too
                    self._component("bundles").verify(bundle, rehash_cas=True)
                else:
                    self._component("bundles").verify(bundle)
            except Conflict as exc:
                if exc.details.get("reason") == "cas_mismatch":
                    self._record_corrupt_cas(exc, found_by=f"commit:{trial}")
                raise
            self._record_repaired([cas_key(d) for d in bundle.cas], found_by=f"commit:{trial}")

        def body(ctx: _Ctx) -> Trial:
            t = self._repo.require_trial(trial)
            holder = check(t).holder
            contradictions = _outcome_warnings(t.id, outcome, classification)
            ctx.warnings += contradictions
            if classification.kind is ClassKind.INFRA and classification.retryable:
                # a new attempt while attempts are left; out of attempts it ends failed, like a lost
                # lease, with this attempt (outcome, bundle) in its history, so trial_retry covers it
                self._requeue_or_fail(
                    ctx,
                    t,
                    f"infra:{classification.reason}",
                    retry=True,
                    classification=classification,
                    outcome=outcome,
                    bundle=bundle,
                    principal=holder,
                )
            else:
                machine = self._component("verdicts")
                snapshot = t.model_copy(
                    update={"outcome": outcome, "classification": classification, "bundle": bundle}
                )
                record: VerdictRecord = self._outcome_record(machine, t, snapshot, outcome, classification)
                if (refused := self._confirm_refused(t, record)) is not None:
                    # on the trial and in trial.committed too, so trials get, the catalog and
                    # brief say why it stays a proposal (round 11, C07)
                    contradictions.append(refused)
                    ctx.warnings.append(refused)
                stale = self._moved_on(ctx, snapshot, record)
                self._end_trial_leases(t)
                ctx.emit(
                    K.TRIAL_COMMITTED,
                    {
                        "bundle_digest": bundle.digest,
                        "size": bundle.size,
                        "outcome_status": outcome.status.value,
                        "class_kind": classification.kind.value,
                        "outcome": outcome.model_dump(mode="json"),
                        "outcome_warnings": contradictions,
                        "classification": classification.model_dump(mode="json"),
                        "bundle": bundle.model_dump(mode="json"),
                        "facts_digest": facts_digest,
                        "adapter_lock": adapter_lock,
                        "transforms": transform_list,
                        "record": record.model_dump(mode="json"),
                        "stale": [r.model_dump(mode="json") for r in stale],
                        "cooldown": self._cooldown(t, classification),
                    },
                    subject=t.id,
                    campaign=t.spec.campaign,
                    principal=holder,
                )
                self._after_verdict(ctx, record, stale)
            ctx.ingest(t.id, index=True)
            return self._repo.require_trial(trial)

        args = {
            "trial": trial,
            "lease_id": lease_id,
            "epoch": int(epoch),
            "outcome": outcome.model_dump(mode="json"),
            "classification": classification.model_dump(mode="json"),
            "bundle": bundle.model_dump(mode="json"),
            "scrub": scrub.model_dump(mode="json"),
            "facts_digest": facts_digest,
            "adapter_lock": adapter_lock,
            "transforms": transform_list,
        }
        return self._mutate(
            "commit_trial", op_id, args, Trial, body, prepare=verify, lease=(trial, lease_id, epoch)
        )

    # ---------------------------------------------------------------------------- store health

    def _trials_referencing(self, digest: str, limit: int = 1000) -> list[str]:
        """Trials with a stored bundle that references the CAS blob ``digest``: the committed bundle
        or one of an earlier attempt (a release bundle of a failed or requeued trial)."""
        rows = self._db.query(
            "SELECT id FROM trials WHERE instr(data, ?) > 0 ORDER BY id LIMIT ?", [digest, limit]
        )
        return [str(r["id"]) for r in rows]

    def _store_event(self, kind: EventKind | str, subject: str, data: Mapping[str, Any]) -> None:
        """A ``store.*`` system event in its own short transaction (shown in ``brief``)."""
        with self._db.tx():
            self._plane.events.append(
                str(kind), principal=Principal.system(), data=dict(data), subject=subject
            )

    def _open_store_issue(self, subject: str, data: Mapping[str, Any]) -> bool:
        """``store.corrupt`` for ``subject`` unless an issue of it is open, checked in the same
        transaction as the append (two concurrent finders open one issue). Whether it opened one.
        An open issue a plain pass re-checks is replaced by a new one only a deep pass re-checks
        (:func:`~nacra.control.brief.issue_needs_deep`), so a plain pass cannot close what a deep
        pass or a read found since (round 10 review, C19)."""
        from nacra.control.brief import issue_needs_deep, needs_deep, open_store_issues

        with self._db.tx():
            current = open_store_issues(self._plane).get(subject)
            if current is not None and (not issue_needs_deep(data) or needs_deep(current)):
                return False
            self._plane.events.append(
                K.STORE_CORRUPT, principal=Principal.system(), data=dict(data), subject=subject
            )
        return True

    def _record_corrupt_cas(self, exc: Conflict, *, found_by: str) -> None:
        digest = str(exc.details.get("digest") or "")
        key = str(exc.details.get("key") or cas_key(digest))
        trials = self._trials_referencing(digest)
        log.error(
            "CAS blob %s failed verification (%s); moved to %s", key, found_by, exc.details.get("quarantined")
        )
        self._store_event(
            K.STORE_CORRUPT,
            key,
            {
                "what": "CAS blob",
                "digest": digest,
                "quarantined": exc.details.get("quarantined"),
                "trials": trials[:50],
                "trials_total": len(trials),
                "error": "digest mismatch",
                "found_by": found_by,
            },
        )

    def _record_missing_cas(self, exc: Conflict, blob: str) -> None:
        digest = str(exc.details.get("digest") or "")
        trials = self._trials_referencing(digest)
        self._open_store_issue(
            blob,
            {
                "what": "CAS blob",
                "digest": digest,
                "quarantined": exc.details.get("quarantined"),
                "trials": trials[:50],
                "trials_total": len(trials),
                "error": exc.message[:300],
                "found_by": "store-verify",
            },
        )

    def _record_repaired(self, subjects: Sequence[str], *, found_by: str) -> None:
        """``store.repaired`` for each open ``store.corrupt`` subject among ``subjects`` (a later
        verification of it passed), and for each open trial issue whose only failure was one of
        those CAS blobs (``data.blob``). The open issues are read and the events appended in one
        transaction, so two commits that repair the same blob record it once. Cheap when nothing
        was ever corrupt."""
        if not subjects or not self._plane.events.read(0, [K.STORE_CORRUPT], limit=1):
            return
        from nacra.control.brief import open_store_issues

        passed = set(subjects)
        with self._db.tx():
            issues = open_store_issues(self._plane)
            closing = [s for s in dict.fromkeys(subjects) if s in issues]
            closing += [
                subject
                for subject, event in issues.items()
                if subject not in passed and event.data.get("blob") in passed
            ]
            for subject in closing:
                data: dict[str, Any] = {"found_by": found_by}
                if subject not in passed:
                    data["blob"] = issues[subject].data.get("blob")
                self._plane.events.append(
                    K.STORE_REPAIRED, principal=Principal.system(), data=data, subject=subject
                )

    def _record_read_corruption(self, trial: str, exc: Conflict) -> None:
        reason = exc.details.get("reason")
        if reason == "cas_mismatch":
            digest = str(exc.details.get("digest") or "")
            subject, what = cas_key(digest), "CAS blob"
            trials = self._trials_referencing(digest)
        else:
            what = {"index_mismatch": "index", "frame_corrupt": "bundle frame"}.get(
                str(reason), "bundle member"
            )
            subject = trial
            digest, trials = str(exc.details.get("current") or exc.details.get("digest") or ""), [trial]
        opened = self._open_store_issue(
            subject,
            {
                "what": what,
                "digest": digest,
                "quarantined": None,
                "trials": trials[:50],
                "trials_total": len(trials),
                "error": exc.message[:300],
                "reason": reason,
                "found_by": f"read:{trial}",
            },
        )
        if opened:
            log.error("%s of %s failed verification on read (%s)", what, trial, reason)

    # ============================================================================ maintenance

    def store_verify(
        self,
        campaign: str | None = None,
        trial: str | None = None,
        deep: bool = False,
        after: str | None = None,
        limit: int = 100,
    ) -> StoreVerifyReport:
        """Re-verify stored bundles: a committed trial's bundle and every bundle of an earlier attempt
        (``Trial.history``: release bundles, bundles of requeued attempts), so a full pass also visits
        failed and requeued trials that have one; a trial passes when all of its bundles pass (every
        object re-hashed; ``deep``: every member too), and each failing bundle of a trial is listed
        (up to :data:`STORE_VERIFY_FAILURES_PER_TRIAL`, an earlier attempt's naming the object that
        failed), so ``checked`` counts trials and ``failed`` may hold several entries of one. CAS blobs
        this nacrad verified before and the store reports unchanged are re-hashed only with ``deep``
        or for one ``trial`` (the check a corrupt read points to). A failure is recorded as
        ``store.corrupt`` (subject: the trial, or the CAS blob), a pass closes the trial's open issue
        (``store.repaired``). An open trial issue that only a deep pass re-checks (a corrupt frame or
        member: :func:`~nacra.control.brief.needs_deep`) is closed only by a deep pass: one
        ``trial`` with such an issue is verified deep, and a plain pass over many trials keeps the
        issue open and lists the trial as failed (``reason: needs_deep``). Pages through trials by id:
        call again with ``after=next_after``."""
        from nacra.control.brief import DEEP_ONLY_REASONS, needs_deep, open_store_issues
        from nacra.core.models import TERMINAL_TRIAL_STATES

        self._gate("store_verify")
        reader = self._component("bundles")
        started = time.monotonic()
        limit = _page_size(limit, 10000)
        if trial is not None:
            trials = [self._repo.require_trial(trial)]
            more = False
        else:
            if campaign is not None and self._repo.campaign(campaign) is None:
                raise NotFound("campaign", campaign)
            # committed trials, and any other trial with a bundle of an earlier attempt (a release
            # bundle, or the bundle of an attempt that was requeued): every bundle a read can serve.
            # A deep pass also visits every terminal trial and every trial past its first attempt,
            # bundle or not, for attempt directories nothing references (round 11, C08).
            match = (
                "state = ? OR EXISTS (SELECT 1 FROM json_each(data, '$.history') h"
                " WHERE json_type(h.value, '$.bundle') = 'object')"
            )
            params: list[Any] = [TrialState.COMMITTED.value]
            if deep:
                terminal = sorted(s.value for s in TERMINAL_TRIAL_STATES)
                match += f" OR state IN ({', '.join('?' * len(terminal))})"
                match += " OR json_extract(data, '$.attempt') > 1"
                params += terminal
            clauses = [f"({match})"]
            if campaign is not None:
                clauses.append("campaign = ?")
                params.append(campaign)
            if after is not None:
                clauses.append("id > ?")
                params.append(after)
            rows = self._db.query(
                f"SELECT data FROM trials WHERE {' AND '.join(clauses)} ORDER BY id LIMIT ?",  # noqa: S608
                [*params, limit + 1],
            )
            trials = [Trial.model_validate_json(r["data"]) for r in rows]
            more = len(trials) > limit
            trials = trials[:limit]
        failed: list[StoreVerifyFailure] = []
        ok = 0
        blob_issues: set[str] | None = None  # open CAS blob issues (read at the first missing blob)
        # open trial issues only a deep pass re-checks (none to read when nothing was ever corrupt)
        deep_only = (
            {s: e for s, e in open_store_issues(self._plane).items() if needs_deep(e)}
            if not deep and self._plane.events.read(0, [K.STORE_CORRUPT], limit=1)
            else {}
        )
        went_deep = deep
        checked = 0
        unreferenced: list[str] = []
        for t in trials:
            bundles = _trial_bundles(t)
            issue = deep_only.get(t.id)
            this_deep = deep or (issue is not None and trial is not None)
            # before the no-bundle skip: an attempt whose commit or release never arrived leaves
            # objects of a trial that has no bundle at all (round 11, C08)
            if this_deep and len(unreferenced) < STORE_VERIFY_UNREFERENCED_MAX:
                with suppress(NacraError, OSError):  # only a report line: never fails a pass
                    unreferenced += _unreferenced_attempts(self._component("blobs"), t)
            if not bundles:
                continue  # nothing to verify: not counted as checked
            checked += 1
            if this_deep:
                went_deep, issue = True, None  # one trial: the check its open issue needs
            # Every bundle is verified and each failing one listed (at most
            # STORE_VERIFY_FAILURES_PER_TRIAL), so corrupt objects of several attempts show up in one
            # pass, not one repair at a time (round 10, C19); the trial's issue closes only when every
            # bundle passes. One bundle's check still stops at its first failing object.
            trial_failures: list[StoreVerifyFailure] = []
            corruptions: list[tuple[str, str, str | None]] = []  # the trial's own: (reason, error, blob)
            for ref in bundles:
                try:
                    # stored: a history bundle's mismatch is a stored object that changed since
                    if this_deep:
                        reader.verify(ref, deep=True, stored=True)
                    elif trial is not None:
                        reader.verify(ref, rehash_cas=True, stored=True)
                    else:
                        reader.verify(ref, stored=True)
                except Conflict as exc:
                    reason = str(exc.details.get("reason") or "mismatch")
                    error = _attempt_prefix(t, ref, exc) + exc.message
                    trial_failures.append(StoreVerifyFailure(trial=t.id, reason=reason, error=error[:500]))
                    blob = cas_key(str(exc.details["digest"])) if exc.details.get("digest") else None
                    if reason == "cas_mismatch":
                        self._record_corrupt_cas(exc, found_by="store-verify")
                        if blob_issues is not None and blob is not None:
                            blob_issues.add(blob)
                    elif reason == "cas_missing" and blob is not None:
                        # One issue per blob, whichever trial finds it (it lists the trials that
                        # reference it): a blob this run or an earlier one quarantined, or one missing.
                        if blob_issues is None:
                            blob_issues = set(open_store_issues(self._plane))
                        if blob not in blob_issues:
                            self._record_missing_cas(exc, blob)
                            blob_issues.add(blob)
                    else:
                        corruptions.append((reason, error, blob))
                except NotFound as exc:
                    error = _attempt_prefix(t, ref, exc) + exc.message
                    trial_failures.append(StoreVerifyFailure(trial=t.id, reason="missing", error=error[:500]))
                    corruptions.append(("missing", error, None))
                except Unavailable as exc:
                    error = _attempt_prefix(t, ref, exc) + exc.message
                    trial_failures.append(
                        StoreVerifyFailure(trial=t.id, reason="unavailable", error=error[:500])
                    )
                    break  # the store is not answering: its other bundles would wait the same
                if len(trial_failures) >= STORE_VERIFY_FAILURES_PER_TRIAL:
                    break
            if corruptions:
                # one issue per trial: a failure only a deep pass re-checks wins, so a later plain
                # pass that sees the other failures fixed cannot close it (round 10 review, C19)
                reason, error, blob = next(
                    (c for c in corruptions if c[0] in DEEP_ONLY_REASONS), corruptions[0]
                )
                self._record_trial_corruption(t.id, reason, error, blob=blob, failures=len(trial_failures))
            if trial_failures:
                failed.extend(trial_failures)
                continue
            blobs = list(dict.fromkeys(cas_key(d) for b in bundles for d in b.cas))
            if issue is not None:  # this pass cannot see what that issue found: it stays open
                failed.append(
                    StoreVerifyFailure(
                        trial=t.id,
                        reason="needs_deep",
                        error=(
                            f"an open store issue of this trial ({issue.data.get('what') or 'bundle'}, "
                            f"found by {issue.data.get('found_by') or 'a check'}) is re-checked only by a "
                            f"deep verify: run `nacra store verify --trial {t.id} --deep`"
                        ),
                    )
                )
                self._record_repaired(blobs, found_by="store-verify")  # its CAS blobs did pass
                continue
            ok += 1
            self._record_repaired([t.id, *blobs], found_by="store-verify")
        return StoreVerifyReport(
            checked=checked,
            ok=ok,
            failed=failed,
            deep=went_deep,
            next_after=trials[-1].id if more and trials else None,
            elapsed_ms=(time.monotonic() - started) * 1000,
            unreferenced=unreferenced[:STORE_VERIFY_UNREFERENCED_MAX],
        )

    def _record_trial_corruption(
        self, trial: str, reason: str, message: str, *, blob: str | None = None, failures: int = 1
    ) -> None:
        """A trial's own issue; ``blob``: the CAS blob it failed on (a passing verification of that
        blob closes the issue too); ``failures``: how many of the trial's bundles failed this pass
        (``failures_total``; the issue names one, brief counts the others, round 11 C20)."""
        data: dict[str, Any] = {
            "what": "bundle",
            "digest": None,
            "quarantined": None,
            "trials": [trial],
            "trials_total": 1,
            "failures_total": max(1, failures),
            "error": f"{reason}: {message}"[:300],
            "reason": reason,
            "found_by": "store-verify",
        }
        if blob is not None:
            data["blob"] = blob
        self._open_store_issue(trial, data)

    def store_tiers(self) -> list[TierStatus]:
        """Every configured store tier, opened and probed (no options are returned)."""
        self._gate("store_tiers")
        blobs = self._component("blobs")
        tiers = getattr(blobs, "tiers", None)
        if callable(tiers):
            return [TierStatus.model_validate(t) for t in tiers()]
        return [
            TierStatus(
                name=str(getattr(blobs, "name", "store")),
                scheme=str(getattr(blobs, "scheme", "unknown")),
                role="hot",
                hot=True,
                ok=True,
            )
        ]

    def catalog_rebuild(self) -> CatalogRebuild:
        """Rebuild the catalog from the control plane's trials and the verdict records in the event
        log (``catalog.rebuilt``)."""
        self._gate("catalog_rebuild")
        started = time.monotonic()
        counts = self._plane.rebuild_catalog(principal=self.principal)
        return CatalogRebuild(**counts, elapsed_ms=(time.monotonic() - started) * 1000)

    def quarantine_trial(
        self, trial: str, lease_id: str, epoch: int, scrub: ScrubReport, op_id: str
    ) -> Mutation[Trial]:
        def body(ctx: _Ctx) -> Trial:
            t = self._repo.require_trial(trial)
            holder = self._check_trial_lease(t, lease_id, epoch).holder
            if scrub.clean:
                raise InvalidRequest("a clean scrub report is committed, not quarantined", field="scrub")
            self._end_trial_leases(t)
            classification = Classification(kind=ClassKind.INFRA, reason="quarantined")
            verdict = self._ended_verdict(t, TrialState.QUARANTINED, classification, "scrubber findings")
            data: dict[str, Any] = {
                "findings": len(scrub.findings),
                "rules": sorted({f.rule for f in scrub.findings}),
                "paths": sorted({f.path for f in scrub.findings})[:50],
                "attempt": t.attempt,
                "record": self._attempt_record(t, "quarantined").model_dump(mode="json"),
            }
            if verdict is not None:
                data["verdict"] = verdict.model_dump(mode="json")
            ctx.emit(K.TRIAL_QUARANTINED, data, subject=t.id, campaign=t.spec.campaign, principal=holder)
            self._after_ended(ctx, t.id, verdict)
            ctx.ingest(t.id, index=True)
            return self._repo.require_trial(trial)

        args = {
            "trial": trial,
            "lease_id": lease_id,
            "epoch": int(epoch),
            "scrub": scrub.model_dump(mode="json"),
        }
        return self._mutate("quarantine_trial", op_id, args, Trial, body, lease=(trial, lease_id, epoch))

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
        note = release_note(detail)  # escaped, never a credential-like text
        if logs is not None and logs not in get_args(ReleaseLogs):
            raise InvalidRequest(f"logs must be one of {', '.join(get_args(ReleaseLogs))}", field="logs")

        def check(t: Trial) -> Lease:
            lease = self._check_trial_lease(t, lease_id, epoch)
            if bundle is not None:
                expected_key = bundle_key(t.id, t.attempt)
                if bundle.trial != t.id or bundle.attempt != t.attempt or bundle.key != expected_key:
                    raise InvalidRequest(
                        f"bundle must be {expected_key} (attempt {t.attempt})",
                        field="bundle",
                        expected=expected_key,
                    )
            return lease

        def verify() -> None:
            # The released attempt's log bundle is verified like a commit's (blob I/O, before the
            # transaction; the body checks the lease again).
            assert bundle is not None
            check(self._repo.require_trial(trial))
            try:
                self._component("bundles").verify(bundle)
            except Conflict as exc:
                if exc.details.get("reason") == "cas_mismatch":
                    self._record_corrupt_cas(exc, found_by=f"release:{trial}")
                raise
            # as at commit: a CAS blob this bundle uploaded again closes the blob's open issue
            self._record_repaired([cas_key(d) for d in bundle.cas], found_by=f"release:{trial}")

        def body(ctx: _Ctx) -> Trial:
            t = self._repo.require_trial(trial)
            lease = check(t)
            retry = classification.kind is ClassKind.INFRA and classification.retryable
            reason = classification.reason or classification.kind.value
            host_local, away, detail, local = 0, True, note, False
            if classification.kind is ClassKind.INFRA and _host_local_reason(reason):
                host_local, local = self._host_local_count(t), True
            elif retry and reason == WORKER_FENCED:
                # The worker stopped after a whole TTL without a renewal. When the control plane
                # itself recorded that it did not run (a freeze or a restart) or could not write
                # after the lease's last renewal, and that outage began within two heartbeat
                # intervals of the renewal (the worker was renewing until then), the outage was not
                # the trial's: requeue it without using an attempt (no backoff, no host avoided),
                # bounded by leases.host_local_releases_max like host-local releases. The renewal
                # judged is the last one before the lease's latest gap of a whole TTL without one,
                # while this release follows the renewal that ended the gap within the same slack:
                # the fenced worker's heartbeat keeps trying and may renew the lease (kept alive by
                # the grace) after the outage, just before its release arrives. Every other fenced
                # release counts, among them a lease left unrenewed while the control plane ran,
                # also long after an outage the lease survived.
                slack = 2 * self._cfg.leases.heartbeat_s
                basis = self._leases.renewal_before_gap(lease, self._now(), slack)
                outage = self._leases.outage_after(basis, slack)
                if outage is not None:
                    host_local, away = self._host_local_count(t), False
                    if host_local:
                        detail = self._outage_note(outage, basis, note, gap=basis != lease.renewed_at)
            self._requeue_or_fail(
                ctx,
                t,
                f"released:{reason}",
                retry=retry,
                classification=classification,
                bundle=bundle,
                principal=lease.holder,
                host_local=host_local,
                away=away,
                local=local,
                detail=detail,
                logs=logs,
            )
            return self._repo.require_trial(trial)

        args: dict[str, Any] = {
            "trial": trial,
            "lease_id": lease_id,
            "epoch": int(epoch),
            "classification": classification.model_dump(mode="json"),
            "detail": note,
        }
        if bundle is not None:  # a release without one keeps its op digest of before
            args["bundle"] = bundle.model_dump(mode="json")
        if logs is not None:  # likewise
            args["logs"] = logs
        return self._mutate(
            "release_trial",
            op_id,
            args,
            Trial,
            body,
            prepare=verify if bundle is not None else None,
            lease=(trial, lease_id, epoch),
        )

    # ================================================================================ system sweeps

    def mark_hosts_offline(self, now: datetime) -> int:
        """Mark hosts offline that have not called (registration, facts, lease polls, heartbeats)
        for ``leases.host_offline_after_s`` of the control plane's running time: a control-plane
        restart counts as a call, and the time a freeze of the control plane took after a host's
        last contact, or the database refused writes (so a call could not record the contact), is
        not silence (:meth:`ControlPlane.unheard_since`), so none of them takes every host offline,
        while a host that stopped calling still goes offline however often they recur.
        Liveness and the drain are kept apart: a draining host that goes silent is marked offline
        too and stays drained (``offline (drained)``, as when an offline host is drained), so
        liveness never depends on the order of drain and death. Runs as the system principal;
        returns the number of hosts marked."""
        after = self._cfg.leases.host_offline_after_s
        started = self._plane.started_event.ts if self._plane.started_event is not None else None
        judged: list[datetime] = []  # the last contact of every host still judged

        def silent() -> list[tuple[Host, datetime | None]]:
            out = []
            judged.clear()
            for row in self._db.query(
                "SELECT h.data AS data, s.last_seen AS last_seen FROM hosts h"
                " LEFT JOIN host_seen s ON s.host = h.id"
            ):
                host = Host.model_validate_json(row["data"])
                seen = parse_ts(row["last_seen"]) if row["last_seen"] else None
                contact = [t for t in (seen, started) if t is not None]
                if host.state not in (HostState.ACTIVE, HostState.DRAINING) or not contact:
                    continue
                last = max(contact)
                quiet = (now - last).total_seconds() - self._plane.unheard_since(last, now)
                if quiet > after:
                    out.append((host, seen))
                else:
                    judged.append(last)
            return out

        if not silent():  # the common case: no write transaction at all
            self._plane.forget_freezes(min(judged, default=now))
            return 0
        marked = 0
        with self._db.tx():
            for host, seen in silent():  # again inside the transaction: a host may have called since
                self._plane.events.append(
                    K.HOST_OFFLINE,
                    principal=Principal.system(),
                    data={
                        "host": host.id,
                        "name": host.name,
                        "last_seen": format_ts(seen) if seen else None,
                        "offline_after_s": after,
                        "drained": self._drained(host),
                    },
                    subject=host.id,
                )
                marked += 1
        self._plane.forget_freezes(min(judged, default=now))
        return marked

    def expire_leases(self, now: datetime) -> int:
        """Expire due leases and record what follows: a trial whose lease lapsed is requeued (or
        failed when out of attempts), a lapsed work-item claim returns the item to the queue, a lapsed
        controller lease is announced, and so is a lapsed task-edit lease (``workspace.expired``; the
        workspace keeps its files until its holder closes it). Runs as the system principal.

        A trial lease its host never renewed (no heartbeat, phase or upload after the grant: its
        worker most likely never received the assignment, because the poll's answer was lost or
        the worker restarted right after it) lapses without using an attempt, with no backoff and
        no host avoided, in the same ``leases.host_local_releases_max`` run as host-local releases,
        so a host that keeps losing such leases still uses the trial's attempts up eventually."""
        system = Principal.system()
        ctx = _Ctx(self, None)
        with self._db.tx():
            expired = self._leases.expire_due(now)
            for lease in expired:
                if lease.kind is LeaseKind.TRIAL:
                    t = self._repo.trial(lease.resource.removeprefix("trial:"))
                    if t is not None and t.lease_id == lease.id and t.state in ACTIVE_TRIAL_STATES:
                        unclaimed = lease.renewed_at == lease.acquired_at
                        free = self._host_local_count(t) if unclaimed else 0
                        self._requeue_or_fail(
                            ctx,
                            t,
                            "lease_lost",
                            retry=True,
                            principal=system,
                            host_local=free,
                            away=False,
                            detail=self._unclaimed_note(lease) if free else None,
                        )
                elif lease.kind is LeaseKind.WORK_ITEM:
                    item = self._repo.work(lease.resource.removeprefix("work:"))
                    if item is not None and item.state is WorkState.CLAIMED and item.lease_id == lease.id:
                        ctx.emit(
                            K.WORK_RELEASED,
                            {"lease_id": lease.id, "reason": "lease_expired", "holder": lease.holder.label},
                            subject=item.id,
                            campaign=item.campaign,
                            principal=system,
                        )
                elif lease.kind is LeaseKind.TASK_EDIT:
                    task = lease.resource.removeprefix("task:")
                    for ws in self._repo.open_workspaces(task):
                        if ws.lease_id == lease.id:  # its files and draft stay for recovery
                            ctx.emit(
                                K.WORKSPACE_EXPIRED,
                                {
                                    "workspace": ws.id,
                                    "task": task,
                                    "lease_id": lease.id,
                                    "holder": lease.holder.label,
                                    "path": ws.path,
                                },
                                subject=ws.id,
                                principal=system,
                            )
                elif lease.kind is LeaseKind.CONTROLLER:
                    campaign = lease.resource.removeprefix("campaign:")
                    ctx.emit(
                        K.CONTROLLER_EXPIRED,
                        {"lease_id": lease.id, "epoch": lease.epoch, "holder": lease.holder.label},
                        subject=campaign,
                        campaign=campaign,
                        principal=system,
                    )
            self._stage_catalog(ctx)
        if expired:
            self._db.notify()
        self._run_after(ctx)
        return len(expired)
