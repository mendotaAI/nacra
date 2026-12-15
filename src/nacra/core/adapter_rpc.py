"""Adapter protocol ``nacra-adapter/1``: JSON-RPC 2.0 over stdio.

An adapter is the only code that knows how to run a particular harness (``command``, ``harbor``, ...).
The worker starts one adapter process per trial and talks to it with newline-delimited JSON-RPC 2.0
messages on the adapter's stdin/stdout (one JSON object per line, UTF-8). The adapter's stderr is
captured into the bundle under ``adapter/stderr.log`` after scrubbing.

Calls are made in this order, each at most once per process::

    describe -> prepare -> run -> collect -> classify -> shutdown

The adapter may send ``progress`` notifications at any time. The worker may send a ``cancel``
notification; if the adapter has not exited within the grace period, the worker kills the adapter's
process group (and only that group and the containers labelled with the trial id).

In-process adapters (such as the built-in ``command`` adapter) implement the same five methods as the
:class:`~nacra.core.interfaces.Adapter` protocol with these models as arguments and results, so the
worker treats both kinds the same way.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, ClassVar, Literal

from pydantic import Field, ModelWrapValidatorHandler, PrivateAttr, model_validator

from nacra.core.bundle import TRAJECTORY_FORMAT_PATTERN, TrajectoryFormat
from nacra.core.models import Outcome, TrialPhase, TrialSpec
from nacra.core.types import EnvName, NacraModel, Name, OmitWhenUnset, OpenModel

__all__ = [
    "ADAPTER_PROTOCOL",
    "ADAPTER_REASON_MAX",
    "EXACT_VERSIONS",
    "HOST_LOCAL_PREFIX",
    "HOST_LOCAL_RELEASE_REASONS",
    "METHODS",
    "NOTIFICATIONS",
    "PORTS_MAX",
    "RESERVED_REASON_PREFIXES",
    "AdapterDescription",
    "ClassifyParams",
    "CollectParams",
    "CollectResult",
    "CommandResultFile",
    "JsonRpcError",
    "MaterializedCredential",
    "PrepareParams",
    "PrepareResult",
    "ProgressParams",
    "RpcErrorCode",
    "RunParams",
    "RunResult",
    "adapter_reason",
    "classify_reason",
]

ADAPTER_PROTOCOL = "nacra-adapter/1"
METHODS = ("describe", "prepare", "run", "collect", "classify", "shutdown")
NOTIFICATIONS = ("progress", "cancel")


class RpcErrorCode:
    PARSE_ERROR = -32700
    INVALID_REQUEST = -32600
    METHOD_NOT_FOUND = -32601
    INVALID_PARAMS = -32602
    INTERNAL_ERROR = -32603
    # adapter-defined
    PREPARE_FAILED = -32010  # the task could not be staged (classified as infra by the worker)
    UNSUPPORTED = -32011  # harness kind/version/agent not supported by this adapter
    CANCELLED = -32012
    # raised by the worker side: the adapter's answer breaks the protocol (a result that does not
    # validate, or a message over the size limit). Deterministic, so never retried.
    INVALID_RESULT = -32013


# ------------------------------------------------------------------------------ release reasons

HOST_LOCAL_RELEASE_REASONS: frozenset[str] = frozenset(
    {
        "credential-unavailable",
        "account-busy",
        "account-lease-expired",
        "worker-shutdown",
        "command-not-allowed",
        "work-dir-full",
        "work-dir-gone",
        "version-skew",
        "loopback-ports-unavailable",
        "harness-version-unavailable",
    }
)
"""Release reasons the worker (or a built-in, in-process adapter) gives for something about the
host, not the trial: the control plane requeues such a release without using an attempt, backs
the trial off and keeps it away from the host (``leases.host_*``), at most
``leases.host_local_releases_max`` times in a row."""

HOST_LOCAL_PREFIX = "host-local:"
"""The prefix of a release reason an adapter program declared host-local (``data.host_local: true``
on its ``prepare`` or ``describe`` error): ``host-local:<its reason>``. Bounded like the reasons of
:data:`HOST_LOCAL_RELEASE_REASONS`."""

RESERVED_REASON_PREFIXES: tuple[str, ...] = (HOST_LOCAL_PREFIX, "service-", "batch-")
"""Reason prefixes only the worker sets (an adapter program's own reason starting with one is
rewritten, see :func:`adapter_reason`)."""

EXACT_VERSIONS = "exact-versions"
"""An adapter capability: the adapter runs only the harness versions its ``describe`` lists in
``harness_versions`` (it cannot install another). A worker publishes both in its host facts, and
placement keeps a trial pinned to another ``harness.version`` off that host (``core.harness.version``);
a worker that leases one anyway (its facts did not list the versions yet) releases it host-local as
``harness-version-unavailable`` before ``prepare``. Without it ``harness_versions`` is
informational (an adapter that installs pinned versions on demand lists those it has)."""


def _unprintable(ch: str) -> bool:
    """A control, format (bidi overrides, zero-width characters), surrogate, private-use or
    unassigned character, or a line or paragraph separator."""
    category = unicodedata.category(ch)
    return category[0] == "C" or category in ("Zl", "Zp")


def adapter_reason(reason: str) -> str:
    """An adapter program's own error reason as the worker records it. Surrounding whitespace is
    stripped; a reason holding a control, format (bidi, zero-width) or separator character becomes
    ``""``, so the worker records the error code's default reason instead (as for an over-long one);
    a reason that means something to the control plane (:data:`HOST_LOCAL_RELEASE_REASONS`,
    ``worker-fenced``, the :data:`RESERVED_REASON_PREFIXES`) becomes ``adapter:<reason>``, so an
    adapter cannot claim an uncounted release by naming one; every other reason is kept as it is."""
    reason = reason.strip()
    if any(_unprintable(ch) for ch in reason):
        return ""
    if (
        reason in HOST_LOCAL_RELEASE_REASONS
        or reason == "worker-fenced"
        or reason.startswith(RESERVED_REASON_PREFIXES)
    ):
        return f"adapter:{reason}"
    return reason


ADAPTER_REASON_MAX = 64
"""The longest reason an adapter program may give (an error's ``data.reason``, a ``classify``
``infra`` or ``void`` reason, a command program's ``result.json`` ``infra`` or ``void``); a longer
one is replaced by the default reason."""


def classify_reason(reason: str, kind: str) -> str:
    """An adapter program's own ``infra`` or ``void`` classification reason (an RPC adapter's
    ``classify`` answer, a command program's ``result.json`` key) as the worker records it, under the
    rule of an error's ``data.reason`` (:func:`adapter_reason`): one holding a control, format (bidi
    override, zero-width) or line/paragraph separator character anywhere, or longer than
    :data:`ADAPTER_REASON_MAX`, becomes the default ``adapter-<kind>`` (``adapter-infra``,
    ``adapter-void``), so a reason never reorders or hides text where it is shown. ``reason`` is
    already stripped of its invisible edges and not blank (the callers refuse a blank one). Unlike
    :func:`adapter_reason` a reserved name is not rewritten: a classification is committed, never a
    release, so it cannot claim an uncounted one (round 10, C12)."""
    if len(reason) > ADAPTER_REASON_MAX or any(_unprintable(ch) for ch in reason):
        return f"adapter-{kind}"
    return reason


class JsonRpcError(NacraModel):
    code: int
    message: str
    data: dict[str, Any] | None = None


# ------------------------------------------------------------------------------------- describe


PORTS_MAX = 64
"""The most loopback ports one adapter may ask the worker for (``AdapterDescription.ports``)."""


class AdapterDescription(OmitWhenUnset, NacraModel):
    """Result of ``describe`` (no params). ``name`` and ``version`` are required; unknown keys are
    errors (every model here except :class:`~nacra.core.models.Outcome` is strict).

    ``ports``: how many loopback ports the adapter needs for this trial (its environment server,
    say). The worker allocates them from its ``worker.loopback_ports`` range for the attempt and
    sends them with the slot index in ``PrepareParams`` (also as ``NACRA_PORTS`` and
    ``NACRA_SLOT``). Left out of the answer while 0, so an adapter that asks for none answers as
    before (an older worker refuses the key)."""

    OMIT_WHEN_UNSET: ClassVar[frozenset[str]] = frozenset({"ports"})

    protocol: Literal["nacra-adapter/1"] = ADAPTER_PROTOCOL
    name: Name  # "command", "harbor"
    version: str  # adapter version
    harness_versions: list[str] = Field(default_factory=list)  # e.g. pinned harbor versions available
    agents: list[str] = Field(default_factory=list)
    credential_paths: list[str] = Field(default_factory=list)  # globs excluded from bundles & scrubbing
    lock_hash: str | None = None  # hash of the adapter environment's lockfile
    capabilities: list[str] = Field(default_factory=list)  # e.g. "cancel", "trajectory", "oracle", "nop"
    ports: int = Field(default=0, ge=0, le=PORTS_MAX)  # loopback ports to allocate (worker.loopback_ports)


# -------------------------------------------------------------------------------------- prepare


class MaterializedCredential(NacraModel):
    """Where the worker placed one leased credential for this trial. Paths only, never values."""

    account: Name
    provider: str
    env: list[EnvName] = Field(default_factory=list)  # env var names set for the run (values injected)
    files: list[str] = Field(default_factory=list)  # absolute paths of read-only files in a tmpfs
    home: str | None = None  # credential home dir (tmpfs) the adapter should mount or point to
    base_url: str | None = None


class PrepareParams(OmitWhenUnset, NacraModel):
    """``slot`` and ``ports`` are sent only to an adapter that asked for ports (``describe``'s
    ``ports``): left out while unset, so a strict adapter built on an older library still reads the
    params (``NACRA_SLOT`` is in ``env`` for every adapter)."""

    OMIT_WHEN_UNSET: ClassVar[frozenset[str]] = frozenset({"slot", "ports"})

    trial_id: str
    attempt: int = Field(ge=1)
    spec: TrialSpec
    task_dir: str  # absolute path of the staged task directory (read-only for the adapter)
    work_dir: str  # absolute scratch dir owned by this trial
    output_dir: str  # absolute dir; everything here ends up in the bundle under output/
    credentials: list[MaterializedCredential] = Field(default_factory=list)
    env: dict[EnvName, str] = Field(default_factory=dict)  # non-secret env (spec.env + NACRA_*)
    labels: dict[str, str] = Field(default_factory=dict)  # container labels the adapter must apply
    slot: int | None = Field(default=None, ge=0)  # the worker slot (0..slots-1) running this trial
    ports: list[int] = Field(default_factory=list)  # loopback ports allocated to this attempt


class PrepareResult(NacraModel):
    ready: bool = True
    transforms: list[str] = Field(default_factory=list)  # staging transforms applied (recorded)
    lock_hash: str | None = None
    notes: list[str] = Field(default_factory=list)


# ------------------------------------------------------------------------------------------ run


class RunParams(NacraModel):
    timeout_s: float = Field(gt=0)


class RunResult(NacraModel):
    exit_code: int | None = None
    duration_s: float = Field(ge=0)
    timed_out: bool = False
    cancelled: bool = False


class ProgressParams(NacraModel):
    """``progress`` notification from the adapter (forwarded as heartbeat phase)."""

    phase: TrialPhase = TrialPhase.RUNNING
    message: str = Field(default="", max_length=500)


# -------------------------------------------------------------------------------------- collect


class CollectParams(NacraModel):
    output_dir: str


class CollectResult(OmitWhenUnset, NacraModel):
    """``trajectory_format`` and ``trajectory_format_version`` tag the trajectory file (a tag, such
    as the reference ``openai-messages`` / ``1``, not a schema the core checks); the worker records
    them on the bundle (``BundleRef``) and the catalog's ``trials`` view. Left out while unset."""

    OMIT_WHEN_UNSET: ClassVar[frozenset[str]] = frozenset({"trajectory_format", "trajectory_format_version"})

    outcome: Outcome
    trajectory: str | None = None  # path relative to output_dir of an ATIF/JSON trajectory, if any
    files: list[str] = Field(default_factory=list)  # informational: what was written to output_dir
    trajectory_format: TrajectoryFormat | None = None
    trajectory_format_version: TrajectoryFormat | None = None
    _dropped_tags: dict[str, Any] = PrivateAttr(default_factory=dict)

    @model_validator(mode="wrap")
    @classmethod
    def _drop_malformed_tags(
        cls, data: Any, handler: ModelWrapValidatorHandler[CollectResult]
    ) -> CollectResult:
        """A ``trajectory_format`` or ``trajectory_format_version`` that is not a short tag (a
        control character, 5000 characters, not a string) is dropped, not a reason to refuse the
        whole result and lose its outcome: :attr:`dropped_tags` keeps what was dropped (untrusted
        adapter data) for the worker's WARNING, as for a tag of an unusable trajectory path
        (round 10 C31, round 11 C18)."""
        dropped: dict[str, Any] = {}
        if isinstance(data, dict):
            for key in _TAG_FIELDS:
                value = data.get(key)
                if value is not None and not (isinstance(value, str) and _TAG.fullmatch(value)):
                    dropped[key] = value
            if dropped:
                data = {k: v for k, v in data.items() if k not in _TAG_FIELDS}
        result = handler(data)
        if dropped:
            result._dropped_tags = dropped
        return result

    @property
    def dropped_tags(self) -> dict[str, Any]:
        """The malformed tags :meth:`_drop_malformed_tags` dropped, by field name (as sent)."""
        return dict(self._dropped_tags)


_TAG_FIELDS = ("trajectory_format", "trajectory_format_version")
_TAG = re.compile(TRAJECTORY_FORMAT_PATTERN)


# ------------------------------------------------------------------------------------- classify


class ClassifyParams(NacraModel):
    outcome: Outcome
    exit_code: int | None = None
    stderr_tail: str = Field(default="", max_length=16384)  # last lines of stderr, already scrubbed


# The result of ``classify`` is :class:`nacra.core.models.Classification`.


# ----------------------------------------------------------------------------- command adapter


class CommandResultFile(OpenModel):
    """``$NACRA_OUTPUT_DIR/result.json`` written by a program run through the ``command`` adapter.

    The command adapter runs ``harness.command`` with these environment variables set:
    ``NACRA_TRIAL_ID``, ``NACRA_ATTEMPT``, ``NACRA_TASK``, ``NACRA_TASK_VERSION``,
    ``NACRA_TASK_DIR``, ``NACRA_WORK_DIR``, ``NACRA_OUTPUT_DIR``, ``NACRA_KIND`` (agent|oracle|nop),
    ``NACRA_MODEL`` (if set), ``NACRA_SLOT`` (and ``NACRA_PORTS`` when ``harness.options.ports``
    asked for some), ``NACRA_MODEL_BASE_URL`` and ``NACRA_MODEL_API_KEY_ENV`` (a leased account's
    endpoint and the name of its key's variable), plus ``spec.env`` and the leased credentials' env
    vars.

    If the file is missing or invalid the outcome is ``status=error``. Exit code 0 with a valid file
    and no ``status`` means ``completed``. A ``status`` in the file is the program's own declaration
    and wins over its exit code, which the outcome records next to it: a failure may come with a
    non-zero exit (a test runner exits 1 when a test fails), but a pass with one gets a commit warning,
    and the example confirm and verdict policies hold it for a human. Write ``result.json`` last and
    exit 0 after a pass.
    """

    status: Literal["completed", "error", "timeout"] | None = None
    reward: float | None = None
    passed: bool | None = None
    error: str | None = None
    metrics: dict[str, float | int | str | bool | None] = Field(default_factory=dict)
    infra: str | None = None  # the program's own infra reason (e.g. "quota"), classified as INFRA
    void: str | None = None  # the program's own void reason, classified as VOID
