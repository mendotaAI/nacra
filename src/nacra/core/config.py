"""Configuration and the Nacra home directory.

The home directory (``$NACRA_HOME``, default ``~/.nacra``) holds everything a single-node install
needs::

    ~/.nacra/
      config.yaml       optional; every key has a default (see NacraConfig)
      nacra.db         control-plane SQLite database (WAL)
      tasks.git/        bare git repository of tasks
      ws/<ws_id>/       one-task workspaces
      store/            default blob store (filesystem "hot" tier)
      catalog/          Parquet catalog tables
      policies/         user policies (*.cel)
      campaigns/        campaign specs applied from files (informational copy)
      work/             default worker work dir (spool)
      adapters/         uv environments of pinned harness versions, keyed by lock hash
      run/              pid files and sockets
      logs/

Relative paths in ``config.yaml`` are resolved against the home directory. A handful of environment
variables override the file (``NACRA_HOME``, ``NACRA_URL``, ``NACRA_HOST``, ``NACRA_PORT``,
``NACRA_WORK_DIR``, ``NACRA_LOG_LEVEL``). The API token is read only from ``NACRA_TOKEN`` or from
the file named by ``client.token_file``, and only when :meth:`ClientConfig.read_token` is called
(``prefer_file=True``, used by ``nacra worker``, reads the file first). A ``NACRA_TOKEN`` that is set
but empty (a failed ``$(cat file)``) is :class:`EmptyTokenVariable`, never a silent fallback to the
token file, which usually holds the human owner's token. Surrounding whitespace of either is
stripped; whitespace or a control character inside, or an empty token file, is
:class:`TokenSourceError` (a usage error, like the empty variable), never a request that fails
(both classes live in :mod:`nacra.core.errors`, with every error class; this module re-exports them).
Config files never contain credentials for model providers or storage backends; those stay in the
user's own environment, files or keychain and are referenced by :class:`~nacra.core.models.CredentialRef`.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import AfterValidator, Field, SecretStr, ValidationError, field_validator, model_validator

from nacra.core.errors import EmptyTokenVariable, InvalidConfig, TokenSourceError
from nacra.core.models import PolicyBindings, PolicyHook
from nacra.core.text import escape_unsafe
from nacra.core.types import LabelMap, NacraModel, Name
from nacra.core.yaml_load import load_yaml

__all__ = [
    "DEFAULT_HOME",
    "DEFAULT_PORT",
    "REQUEST_BODY_TIMEOUT_S",
    "REQUEST_BODY_TOTAL_S",
    "REQUEST_MAX_BYTES",
    "ClientConfig",
    "ControlConfig",
    "EmptyTokenVariable",
    "InvalidConfig",
    "LeaseConfig",
    "LimitConfig",
    "NacraConfig",
    "PolicyConfig",
    "ScrubConfig",
    "ScrubPattern",
    "ServerConfig",
    "StoreConfig",
    "StoreTier",
    "TokenSourceError",
    "WorkerConfig",
    "ensure_home",
    "env_token",
    "file_token",
    "load_config",
    "loopback_range",
    "nacra_home",
]


_CONFIG_ERRORS_MAX = 20


def _config_errors(exc: ValidationError) -> list[dict[str, str]]:
    errors = []
    for err in exc.errors(include_url=False, include_input=False, include_context=False):
        loc = ".".join(str(p) for p in err["loc"]) or "config"
        msg = str(err["msg"]).removeprefix("Value error, ")
        errors.append({"loc": escape_unsafe(loc[:200], allow=""), "msg": escape_unsafe(msg[:500], allow="")})
    return errors


DEFAULT_HOME = Path("~/.nacra")
DEFAULT_PORT = 7733
REQUEST_MAX_BYTES = 4 * 1024 * 1024
"""Default of ``limits.request_max_bytes``: the largest request body nacrad reads on ``/v1`` and
``/mcp`` (4 MiB, the MCP SDK's own default cap)."""
REQUEST_BODY_TIMEOUT_S = 30.0
"""Default of ``limits.request_body_timeout_s``: how long nacrad waits for the next bytes of a
request body it reads (``/v1``, ``/mcp`` and proxied upload ``PUT``s) before it answers 408. An owner
default of round 7 (C06), a resource bound, not a rule: change it in ``config.yaml``."""
REQUEST_BODY_TOTAL_S = 120.0
"""Default of ``limits.request_body_total_s``: the longest nacrad spends reading one JSON request
body (``/v1`` and ``/mcp``; not upload ``PUT``s, which only must keep sending) before it answers 408.
An owner default of round 7 (C06), like :data:`REQUEST_BODY_TIMEOUT_S`."""
HOME_SUBDIRS = ("ws", "store", "catalog", "policies", "campaigns", "work", "adapters", "run", "logs")


def nacra_home(env: Mapping[str, str] | None = None) -> Path:
    """``$NACRA_HOME`` or ``~/.nacra``, expanded and absolute (not created)."""
    env = os.environ if env is None else env
    raw = env.get("NACRA_HOME") or str(DEFAULT_HOME)
    return Path(raw).expanduser().absolute()


class ServerConfig(NacraModel):
    host: str = "127.0.0.1"  # bind address of nacrad; keep loopback unless behind TLS
    port: int = Field(default=DEFAULT_PORT, ge=1, le=65535)
    public_url: str | None = None  # URL workers and agents use when it differs from host:port
    # On SIGINT/SIGTERM long-polls return at once; connections still open after this long are closed.
    shutdown_timeout_s: float = Field(default=5.0, ge=0)
    # nacrad's SQLite: reads use this many pooled read-only connections next to the single write
    # connection, so they never wait for writes (0: reads share the write connection and its lock).
    db_read_connections: int = Field(default=4, ge=0, le=64)
    # PRAGMA synchronous of the write connection. FULL syncs the WAL on every commit. NORMAL syncs
    # only at checkpoints: commits are cheaper and survive a crash of nacrad, but the last ones can
    # be lost on a power loss or an operating-system crash.
    db_synchronous: Literal["FULL", "NORMAL"] = "FULL"
    # Caps glibc malloc's arenas (mallopt M_ARENA_MAX) when nacrad starts, as MALLOC_ARENA_MAX=<n>
    # in its environment does (which wins when it is a positive number). Unset (the default, while
    # the owner decision on a default cap is open): glibc's own limit, eight arenas per CPU. A
    # resource setting for the owner to choose: 2 cut nacrad's memory growth to a third in round
    # 7's soak at 14 points more CPU, and the README recommends it for a home that runs for long
    # (README: Memory). glibc only; ignored elsewhere.
    malloc_arena_max: int | None = Field(default=None, ge=1)
    # Passed to uvicorn as limit_concurrency: with more connections and requests open than this,
    # uvicorn answers new requests with 503. Unset (the default, an owner default of round 7): no
    # cap, since every long-poll (events_wait, a worker's lease poll, an MCP event stream) holds a
    # connection. A resource bound for the owner to set, above the workers, followers and agent
    # sessions the home serves at once; a public deployment bounds slow clients in its proxy too.
    limit_concurrency: int | None = Field(default=None, ge=1)


_TOKEN = re.compile(r"[\x21-\x7e]+")
"""A token as an ``Authorization: Bearer`` header carries it: one word of visible ASCII."""


def token_value(text: str, where: str, *, field: str, fix: str) -> SecretStr:
    """``text`` without surrounding whitespace (a line feed after it, a space a copy added) as the
    token; :class:`TokenSourceError` naming ``where`` (never the value) when what is left is not
    one word of visible ASCII (a space, line feed, control or non-ASCII character inside)."""
    value = text.strip()
    if not _TOKEN.fullmatch(value):
        raise TokenSourceError(
            f"{where} holds a space, line feed, control or non-ASCII character inside the token, which "
            "an HTTP header cannot carry (a token is one word of visible ASCII)",
            field=field,
            fix=fix,
        )
    return SecretStr(value)


def env_token(env: Mapping[str, str], variable: str = "NACRA_TOKEN") -> SecretStr | None:
    """The token in ``env[variable]`` without surrounding whitespace: ``None`` when unset,
    :class:`EmptyTokenVariable` when set but empty or blank, :class:`TokenSourceError` when it holds
    whitespace or a control character inside."""
    if variable not in env:
        return None
    if not env[variable].strip():
        raise EmptyTokenVariable(variable)
    return token_value(
        env[variable],
        variable,
        field=variable,
        fix=f"set {variable} to the token alone, or unset it to use client.token_file",
    )


_log = logging.getLogger(__name__)
_LOOSE_TOKEN_FILES: set[tuple[str, int]] = set()  # (path, mode) already warned about in this process


def _warn_if_readable_by_others(path: Path) -> None:
    """One WARNING per file and mode per process when a token file can be read or written by its
    group or others (POSIX ``mode & 0o077``): the token is a credential. Never refuses the file:
    the warning is advice only (round 11, C24)."""
    if os.name != "posix":
        return
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return  # the read that follows names the problem
    if not mode & 0o077 or (str(path), mode) in _LOOSE_TOKEN_FILES:
        return
    _LOOSE_TOKEN_FILES.add((str(path), mode))
    _log.warning(
        "token file %s is readable or writable by other users (mode %04o); run `chmod 600 %s`",
        path,
        mode,
        path,
    )


def file_token(path: Path, field: str = "client.token_file") -> SecretStr:
    """The token in the file ``path`` without surrounding whitespace; :class:`TokenSourceError`
    naming the file when it is empty or blank, not UTF-8 text, or holds more than one word. A file
    that its group or others may read is still used, with one WARNING to chmod it 600."""
    fix = (
        f"write the token alone into {path}, or name the file that holds it (client.token_file in "
        "config.yaml; `nacra worker` and `nacra mcp`: --token-file); `nacra token create --token-file "
        "<new file>` mints a token into a new file"
    )
    _warn_if_readable_by_others(path)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise TokenSourceError(f"token file {path} is not UTF-8 text", field=field, fix=fix) from None
    if not text.strip():
        raise TokenSourceError(f"token file {path} is empty", field=field, fix=fix)
    return token_value(text, f"token file {path}", field=field, fix=fix)


class ClientConfig(NacraModel):
    url: str | None = None  # control plane URL for CLI/MCP/worker; default http://host:port
    token_file: Path | None = None  # file holding the API token (read lazily)

    def read_token(
        self, env: Mapping[str, str] | None = None, *, prefer_file: bool = False
    ) -> SecretStr | None:
        """The API token from ``NACRA_TOKEN`` or ``token_file`` (the file first with
        ``prefer_file``), without surrounding whitespace. A ``NACRA_TOKEN`` that is set but empty is
        :class:`EmptyTokenVariable` (when it would be read), not a reason to read the file; one with
        whitespace or a control character inside, and an empty token file, are
        :class:`TokenSourceError`. Never log the result."""
        env = os.environ if env is None else env

        def from_file() -> SecretStr | None:
            if self.token_file is not None and self.token_file.is_file():
                return file_token(self.token_file)
            return None

        if prefer_file and (token := from_file()) is not None:
            return token
        if (token := env_token(env)) is not None:
            return token
        return from_file()


class StoreTier(NacraModel):
    """One blob-store backend (an OpenDAL scheme plus its non-secret options).

    Backend credentials are never written here; OpenDAL reads them from the standard environment
    variables or files of the backend (for example the usual S3 credential chain).
    """

    name: Name
    scheme: str = "fs"  # OpenDAL scheme: fs, s3, gcs, azblob, ...
    role: Literal["hot", "warm", "cold"] = "hot"
    options: dict[str, str] = Field(default_factory=dict)  # e.g. root, bucket, endpoint, region
    # bound on each backend call and each I/O chunk; a stalled backend fails (HTTP 503) instead of
    # hanging. null: no bound.
    timeout_s: float | None = Field(default=60, gt=0)


class StoreConfig(NacraModel):
    tiers: list[StoreTier] = Field(default_factory=list)  # empty -> one fs tier at <home>/store
    cas_threshold: int = Field(default=1 << 20, gt=0)  # files >= this go to CAS
    # seekable zstd frame size, from nacra.store.seekable.MIN_FRAME_SIZE (64 KiB) to MAX_FRAME_SIZE
    # (16 MiB): resource bounds, the control plane refuses smaller and larger frames at commit, so a
    # worker config outside them fails at load. Memory per uncached inline read: up to about two
    # frames' worth of decompressed bytes (bounded across reads by the frame cache budget).
    frame_size: int = Field(default=1 << 20, ge=64 << 10, le=16 << 20)
    zstd_level: int = Field(default=10, ge=1, le=22)
    # A commit re-hashes a CAS blob it did not upload (upload_targets said exists=true) only when this
    # nacrad has not verified it before or the store reports it changed since. Bit rot keeps size and
    # modification time, so it goes unnoticed until `store verify --deep` (or `--trial`). true: also
    # re-hash those blobs at every commit, while the worker still holds its copy and can upload it
    # again; it costs a full read of each shared blob per commit.
    rehash_existing_cas: bool = False


def _regex(value: str) -> str:
    try:
        re.compile(value)
        re.compile(value.encode("utf-8"))  # the scrubber searches bytes
    except re.error as exc:
        raise ValueError(f"not a valid regular expression: {exc}") from None
    return value


Regex = Annotated[str, Field(min_length=1, max_length=4096), AfterValidator(_regex)]


class ScrubPattern(NacraModel):
    """A user token pattern for the scrubber; a match is reported as ``regex:<name>``."""

    name: Name
    regex: Regex
    max_len: int = Field(default=512, gt=0, le=65536)  # longest match (sets the chunk overlap)


class ScrubConfig(NacraModel):
    """What the worker's scrubber treats as a secret besides the injected credentials (canaries,
    which are always searched). ``patterns``: the built-in token patterns, ``default`` or
    ``extended`` (also PEM private keys and JWTs). ``extra``: your own patterns. ``allow``: regular
    expressions; a token-pattern match that one of them matches is not a finding (canary hits are
    never allowed). Each is searched in the whole match and in its value (the token after
    ``Authorization: Bearer `` or ``refresh_token=``, a key's body), so ``^sk-test-`` covers a test
    key in a bearer header too."""

    patterns: Literal["default", "extended"] = "default"
    extra: list[ScrubPattern] = Field(default_factory=list)
    allow: list[Regex] = Field(default_factory=list)


OUTPUT_MAX_BYTES = 16 << 30
"""Default ``worker.output_max_bytes`` (16 GiB): well above real trajectories and logs, below sizes
that tie up a host's disk and a slot for hours. Change it per worker in ``config.yaml``."""


def loopback_range(text: str) -> range:
    """``"FIRST-LAST"`` (``worker.loopback_ports``) as a range; ports 1024-65535 only."""
    first, sep, last = text.strip().partition("-")
    try:
        lo, hi = int(first), int(last if sep else first)
    except ValueError:
        raise ValueError(f"loopback_ports must be 'FIRST-LAST' (e.g. '7800-7999'), got {text!r}") from None
    if not 1024 <= lo <= hi <= 65535:
        raise ValueError(f"loopback_ports must lie within 1024-65535 with FIRST <= LAST, got {text!r}")
    return range(lo, hi + 1)


class WorkerConfig(NacraModel):
    name: Name | None = None  # host name reported to the control plane (default: hostname)
    work_dir: Path = Path("work")
    slots: int = Field(default=1, ge=1)
    labels: LabelMap = Field(default_factory=dict)
    poll_timeout_s: float = Field(default=30, gt=0, le=55)
    # An idle worker's lease long-poll (poll_timeout_s) is sent as polls of at most this long, and a
    # drain (the first SIGTERM) is seen between them: an idle worker stops within one slice.
    lease_poll_slice_s: float = Field(default=5, gt=0, le=55)
    probe_interval_s: float = Field(default=3600, gt=0)
    keep_spool: bool = False  # keep local trial dirs after a verified commit
    # how long a finished result's upload and commit are retried through store or control-plane
    # outages before the worker gives up (store-unavailable release, or discarding the spool)
    result_retry_s: float = Field(default=3600, gt=0)
    # An upload PUT (presigned or through nacrad) that makes no progress, no byte sent and no
    # answer, for this long fails and is retried within result_retry_s, so a stalled store backend
    # cannot hold a slot forever. The limit is per socket operation, not per object, so it does
    # not depend on the object's size.
    upload_stall_s: float = Field(default=120, gt=0)
    # The ``command`` harness runs a campaign's argv (and the task's own code) on this host as the
    # worker's OS user. ``command_allow`` lists the programs it may start: a bare name matches
    # ``harness.command[0]`` written as that name, a path matches the resolved executable, and
    # ``"*"`` allows any program. Empty (the default): no command trial runs on this worker.
    command_allow: list[str] = Field(default_factory=list)
    # argv prefix every command trial runs under (a dedicated OS user, a user-namespace sandbox or a
    # container runtime of your choice), e.g. ["sudo", "-n", "-u", "trials", "--"]. Placeholders:
    # {task_dir} {work_dir} {output_dir} {credential_home} {trial_id}. Empty: no wrapper.
    command_sandbox: list[str] = Field(default_factory=list)
    # Users whose trials this worker runs besides the user who registers it (its token's user), or
    # "*" for anyone. A trial runs its program and the task's code as this worker's OS user, so other
    # users (and their agents) get code execution here: sandbox them with command_sandbox. Empty (the
    # default): only your own trials.
    accept_from: list[str] = Field(default_factory=list)
    # Third-party adapters: harness kind -> argv of a program that speaks nacra-adapter/1 on stdio,
    # e.g. {"my-eval": ["python3", "-m", "my_eval.adapter"]}. The worker advertises these kinds (and
    # the built-in command and harbor) so the scheduler leases it only trials it can run.
    adapters: dict[Name, list[str]] = Field(default_factory=dict)
    scrub: ScrubConfig = Field(default_factory=ScrubConfig)  # secret patterns of the scrubber
    # Bytes kept of each captured output stream (a command program's stdout and stderr, an adapter
    # program's stderr, Harbor's own logs): the first and the last half, around a marker line.
    capture_max_bytes: int = Field(default=16 * 1024 * 1024, ge=64 * 1024)
    # Largest total apparent size (st_size, so a sparse file counts at its full length) of the
    # regular files an attempt leaves in its spool (the output dir and the logs), checked by a stat
    # walk before the scrubber reads them. Over it the attempt is released as infra/output-too-large
    # (not retryable: the same run would write the same), naming the largest files, without being
    # scrubbed, bundled or uploaded. A resource bound of this host, not a policy; 0: no bound.
    output_max_bytes: int = Field(default=OUTPUT_MAX_BYTES, ge=0)

    # Loopback ports the worker hands out to adapters that ask for some (AdapterDescription.ports;
    # for the command harness, harness.options.ports), as "FIRST-LAST" on 127.0.0.1, e.g.
    # "7800-7999". Each attempt gets its own ports for its lifetime (NACRA_PORTS), so trials in
    # different slots never share one; a port another process already listens on is skipped. Unset
    # (the default): a trial that asks for ports is released (infra/loopback-ports-unavailable,
    # host-local) to run on a host that has a range.
    loopback_ports: str | None = None
    # Directory the worker processes of this OS user claim loopback ports in (one exclusive flock'd
    # file per port), so workers whose ranges overlap never hand out one port twice. Every worker
    # sharing a range must use the same directory. Unset (the default):
    # /tmp/nacra-loopback-ports-<uid> (the OS /tmp, not $TMPDIR, so workers started with different
    # TMPDIR values still share it). An absolute path ("~" expanded). A worker with loopback_ports
    # whose lock dir cannot be created or is not owner-only does not start. Owner decision pending
    # (round 9, C04): set it on hosts whose workers do not share /tmp (separate mount namespaces, say).
    loopback_lock_dir: Path | None = None

    @field_validator("loopback_lock_dir")
    @classmethod
    def _absolute_lock_dir(cls, v: Path | None) -> Path | None:
        """Workers started in different directories must claim ports in one dir: no relative path."""
        if v is None:
            return None
        v = v.expanduser()
        if not v.is_absolute():
            raise ValueError(f"loopback_lock_dir must be an absolute path (got {str(v)!r})")
        return v

    @field_validator("loopback_ports")
    @classmethod
    def _port_range(cls, v: str | None) -> str | None:
        if v is not None:
            loopback_range(v)
        return v

    def loopback_port_range(self) -> range | None:
        """``loopback_ports`` as a range of port numbers (``None`` when unset)."""
        return loopback_range(self.loopback_ports) if self.loopback_ports is not None else None

    @field_validator("adapters")
    @classmethod
    def _adapter_programs(cls, v: dict[str, list[str]]) -> dict[str, list[str]]:
        for kind, argv in v.items():
            if kind in ("command", "harbor"):
                raise ValueError(f"{kind!r} is a built-in adapter kind")
            if not argv:
                raise ValueError(
                    f"adapter {kind!r} needs a non-empty argv list (the program and its arguments)"
                )
            for i, arg in enumerate(argv):
                if not isinstance(arg, str) or not arg:
                    raise ValueError(f"adapter {kind!r}: argv[{i}] is empty")
        return v


class ControlConfig(NacraModel):
    """Authorization mechanisms of the control plane (the defaults are safe; the choice is yours)."""

    # Writing a policy on one of these hooks (creating it, or replacing a policy whose current or new
    # hook is listed) is human-only: these policies guard what agents may do themselves. Policies on
    # other hooks (placement and qualify by default) stay writable by agent sessions, except those
    # that policies.required names, which only a human owner writes, whatever their hook.
    human_only_policy_hooks: list[PolicyHook] = Field(
        default_factory=lambda: [PolicyHook.APPROVAL, PolicyHook.CONFIRM, PolicyHook.VERDICT]
    )
    # A human's own token (not an agent sub-token) over /mcp: false (the default) accepts it as that
    # token's agent session and adds a warning to every mutation it makes (brief shows one too); true
    # refuses it (policy_denied, rule core.mcp.sub_token), as the `nacra mcp` shim does by default.
    mcp_require_sub_token: bool = False


class SchedulerConfig(NacraModel):
    """Placement of trials that declare ``harness.resources`` (``core.resources``). A trial without
    resources counts only against its host's slots."""

    # Memory kept free on every host for its OS and worker: trials are packed into the rest of the
    # host's memory (facts mem_bytes), and a host whose live MemAvailable (a lease poll's load) does
    # not cover a trial's memory_mb plus this is not given it.
    memory_reserve_mb: int = Field(default=1024, ge=0)
    # How many declared CPUs a host may hold per CPU it has: agent trials mostly wait on a model, so
    # CPU is oversubscribed; memory never is.
    cpu_overcommit: float = Field(default=4.0, ge=1.0, le=64.0, allow_inf_nan=False)
    # What a trial's memory counts as: "request" (its arm's resources.memory_mb) or "observed": the
    # p95 of the peaks the worker measured (resources.mem_peak_bytes) on the latest committed trials of
    # the same campaign, arm and task version, plus observed_margin; with fewer than
    # observed_min_samples such trials, the request. A new task version starts from the request.
    memory_basis: Literal["request", "observed"] = "request"
    observed_margin: float = Field(default=0.25, ge=0.0, le=4.0, allow_inf_nan=False)
    observed_min_samples: int = Field(default=5, ge=1, le=200)


class PolicyConfig(NacraModel):
    """Home-level policy bindings. ``required`` names policies (by hook) that every campaign uses in
    addition to its spec's own ``policies``; whoever applies a spec cannot drop them, and only a
    human owner may create or replace a policy of a name listed here (under any hook). Empty by default;
    the names refer to policies you define (``policies/*.cel`` or ``policy put``)."""

    required: PolicyBindings = Field(default_factory=PolicyBindings)


class LeaseConfig(NacraModel):
    trial_ttl_s: float = Field(default=75, gt=0)
    heartbeat_s: float = Field(default=15, gt=0)
    controller_ttl_s: float = Field(default=300, gt=0)
    work_ttl_s: float = Field(default=900, gt=0)
    task_edit_ttl_s: float = Field(default=3600, gt=0)
    # after a restart leases up to trial_ttl_s get one TTL and longer ones a lower bound of the
    # outage (at most one TTL); after a freeze, its length
    restart_grace: bool = True
    # An active host not heard from (registration, facts, lease polls, heartbeats) for this long is
    # marked offline (not schedulable, listed in brief) until it calls again. None: 2 x trial_ttl_s.
    host_offline_s: float | None = Field(default=None, gt=0)
    # Host-local releases (a missing credential or busy account on that worker, a worker shutting
    # down, a program it does not allow, a revoked worker token) requeue the trial without using up
    # an attempt, back it off (host_local_backoff_s, doubling up to host_local_backoff_max_s; 0: no
    # backoff) and keep it off the releasing host for host_avoid_s (core.avoid: an exclusion, even
    # when no other host can run it; 0: none). A host's avoid entries end when its worker registers
    # again or the host is resumed. After host_local_releases_max consecutive host-local releases
    # they count as ordinary attempts, so a trial cannot cycle forever (still backed off by
    # host_local_backoff_max_s and kept off the releasing host for host_avoid_s).
    host_avoid_s: float = Field(default=600, ge=0)
    host_local_backoff_s: float = Field(default=15, ge=0)
    host_local_backoff_max_s: float = Field(default=300, ge=0)
    host_local_releases_max: int = Field(default=8, ge=0)

    @property
    def host_offline_after_s(self) -> float:
        return self.host_offline_s if self.host_offline_s is not None else 2 * self.trial_ttl_s


# ASCII only: DuckDB reads neither other digits (U+FF11) nor other spaces, and Unicode case folding
# would take the Kelvin sign for a K
_MEMORY_LIMIT_RE = re.compile(
    r"\s*([0-9]+(?:\.[0-9]+)?)\s*(KB|MB|GB|TB|KiB|MiB|GiB|TiB|%)\s*", re.IGNORECASE | re.ASCII
)


def _check_memory_limit(value: str) -> str:
    """A DuckDB ``memory_limit``: a positive size with a unit, or a percentage up to 100."""
    m = _MEMORY_LIMIT_RE.fullmatch(value)
    amount = float(m.group(1)) if m else 0.0
    if m is None or amount <= 0 or (m.group(2) == "%" and amount > 100):
        raise ValueError(f"expected a size with a unit (1GB, 512MiB) or a percentage (50%), got {value!r}")
    return value.strip()


class LimitConfig(NacraModel):
    events_wait_max_s: float = Field(default=55, gt=0)
    events_page_max: int = Field(default=500, gt=0)
    trial_page_max: int = Field(default=1000, gt=0)  # trials per trial_list page (page on with after)
    query_max_rows: int = Field(default=2000, gt=0)
    query_timeout_s: float = Field(default=10, gt=0)
    # DuckDB memory_limit of the catalog's query database, which concurrent queries share: a size
    # with a unit (DuckDB's: 1GB = 1000^3 bytes, 1GiB = 1024^3) or a percentage of the host's memory.
    # A resource bound, not a rule; lower it on a small control host (README: Memory).
    query_memory_limit: Annotated[str, AfterValidator(_check_memory_limit)] = "1GB"
    rollout_read_max_bytes: int = Field(default=64 * 1024, gt=0)
    rollout_list_max: int = Field(default=10000, gt=0)  # bundle entries per rollout_list page
    op_id_retention_days: int = Field(default=14, gt=0)
    plan_ttl_s: float = Field(default=600, gt=0)
    brief_default_tokens: int = Field(default=2000, gt=0)
    account_cooldown_max_s: float = Field(default=8 * 86400, gt=0)  # cap of a quota cooldown
    # serialized size of the outcome a trial commits; the worker moves larger extra fields into the
    # bundle (adapter/outcome-extra.json) and the control plane refuses bigger ones
    outcome_max_bytes: int = Field(default=64 * 1024, ge=16 * 1024)
    # one adapter RPC message (a JSON line) or a command program's result.json, read by the worker
    adapter_message_max_bytes: int = Field(default=16 * 1024 * 1024, ge=64 * 1024)
    # Largest request body nacrad reads, on /v1 (JSON bodies; proxied upload PUTs have their
    # announced size instead) and on /mcp: a larger Content-Length is refused with 413 before a byte
    # is read, and a chunked body at the first chunk past it. A resource bound, not a rule (default
    # 4 MiB); campaign specs and policy sources are the largest bodies that clients send. Parsing a
    # JSON body of small values takes about 30-45 times its size in memory at its peak and holds
    # nacrad's interpreter for 0.1-0.3 s per 4 MiB: lower it on a small control host (README:
    # Sizing notes).
    request_max_bytes: int = Field(default=REQUEST_MAX_BYTES, gt=0)  # >= outcome_max_bytes + 1 MiB
    # Time bounds of reading a request body (owner defaults of round 7, resource bounds, not rules):
    # nacrad answers 408 (code timeout) when no bytes of a body came for request_body_timeout_s
    # (/v1, /mcp and proxied upload PUTs, which may be slow but must keep sending), or when a JSON
    # body (/v1, /mcp) is not complete after request_body_total_s.
    request_body_timeout_s: float = Field(default=REQUEST_BODY_TIMEOUT_S, gt=0)
    request_body_total_s: float = Field(default=REQUEST_BODY_TOTAL_S, gt=0)
    # Byte caps of MCP tool results (compact JSON). An MCP response carries the result twice (text and
    # structured content), so keep mcp_result_max_bytes well under half of a client's message limit.
    mcp_result_max_bytes: int = Field(default=256 * 1024, ge=16 * 1024)
    mcp_event_max_bytes: int = Field(default=16 * 1024, ge=1024)  # larger events are shortened
    # Bounds of the MCP sessions /mcp keeps in memory (each about 120-180 KB; resource bounds, not
    # rules; safe defaults of round 8, docs/INTERFACES.md section 9). One token keeps at most
    # mcp_sessions_per_token: its least recently used session is ended when it opens one more (other
    # tokens are untouched, and the ended id gets the reconnect hint). At most mcp_sessions_max
    # sessions are open in all; past it a caller whose user holds the most ends that user's own least
    # recently used session, else the least recently used one of the user holding the most is ended;
    # a new one is refused with 503 (unavailable) only when no room can be made.
    # A session with no request for mcp_session_idle_s ends (the SDK's idle timeout), one with no
    # request after its initialize within mcp_session_unused_s is ended when a session is opened.
    mcp_sessions_per_token: int = Field(default=16, gt=0)
    mcp_sessions_max: int = Field(default=1000, gt=0)
    mcp_session_idle_s: float = Field(default=30 * 60, gt=0)
    mcp_session_unused_s: float = Field(default=120, gt=0)
    # Resource bounds of CEL policies and expressions (nacra.policy.cel.CelLimits), not policy rules:
    # syntax nodes and nesting of comprehension macros (map, filter, all, exists, exists_one) are
    # checked when an expression is compiled (policy_put, policy files, campaign_apply); steps (syntax
    # tree visits, plus the size of what an operator copies or walks) and wall time bound each
    # evaluation, which fails closed past either.
    policy_max_nodes: int = Field(default=10_000, ge=100)
    policy_macro_depth: int = Field(default=3, ge=1)
    policy_eval_steps: int = Field(default=20_000, ge=1000)
    policy_eval_timeout_s: float = Field(default=1.0, gt=0)
    # Wall time spent inside the evaluations of one request, summed (not its listing or waits),
    # where it makes one per task, host or queued trial (a campaign's tasks.expr selection,
    # explain_placement, a lease poll's queue scan, brief's placement check, the qualified column of
    # campaign status); past it the request stops evaluating and fails closed (see
    # docs/INTERFACES.md section 6).
    policy_request_timeout_s: float = Field(default=5.0, gt=0)

    @model_validator(mode="after")
    def _request_fits_an_outcome(self) -> LimitConfig:
        # a commit's body carries its outcome: a request limit below it would refuse every large one
        if self.request_max_bytes < self.outcome_max_bytes + 1024 * 1024:
            raise ValueError(
                f"limits.request_max_bytes ({self.request_max_bytes}) must be at least "
                f"limits.outcome_max_bytes ({self.outcome_max_bytes}) plus 1 MiB, the room a trial "
                "commit's outcome and the rest of its request need"
            )
        return self


class NacraConfig(NacraModel):
    home: Path
    server: ServerConfig = Field(default_factory=ServerConfig)
    client: ClientConfig = Field(default_factory=ClientConfig)
    store: StoreConfig = Field(default_factory=StoreConfig)
    worker: WorkerConfig = Field(default_factory=WorkerConfig)
    leases: LeaseConfig = Field(default_factory=LeaseConfig)
    limits: LimitConfig = Field(default_factory=LimitConfig)
    control: ControlConfig = Field(default_factory=ControlConfig)
    policies: PolicyConfig = Field(default_factory=PolicyConfig)
    scheduler: SchedulerConfig = Field(default_factory=SchedulerConfig)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # -------------------------------------------------------------------------- derived paths
    @property
    def db_path(self) -> Path:
        return self.home / "nacra.db"

    @property
    def tasks_repo(self) -> Path:
        return self.home / "tasks.git"

    @property
    def workspaces_dir(self) -> Path:
        return self.home / "ws"

    @property
    def catalog_dir(self) -> Path:
        return self.home / "catalog"

    @property
    def policies_dir(self) -> Path:
        return self.home / "policies"

    @property
    def campaigns_dir(self) -> Path:
        return self.home / "campaigns"

    @property
    def adapters_dir(self) -> Path:
        return self.home / "adapters"

    @property
    def run_dir(self) -> Path:
        return self.home / "run"

    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"

    @property
    def url(self) -> str:
        """Where clients reach the control plane."""
        if self.client.url:
            return self.client.url.rstrip("/")
        if self.server.public_url:
            return self.server.public_url.rstrip("/")
        host = "127.0.0.1" if self.server.host in ("0.0.0.0", "::") else self.server.host  # noqa: S104
        return f"http://{host}:{self.server.port}"

    def store_tiers(self) -> list[StoreTier]:
        """Configured tiers, or the default filesystem hot tier at ``<home>/store``."""
        if self.store.tiers:
            return list(self.store.tiers)
        return [StoreTier(name="local", scheme="fs", role="hot", options={"root": str(self.home / "store")})]


def _resolve(home: Path, value: Path | None) -> Path | None:
    if value is None:
        return None
    value = value.expanduser()
    return value if value.is_absolute() else home / value


def load_config(home: str | Path | None = None, *, env: Mapping[str, str] | None = None) -> NacraConfig:
    """Load ``<home>/config.yaml`` (if present), apply environment overrides, resolve paths.

    ``home`` defaults to :func:`nacra_home`. Raises :class:`InvalidConfig` (an
    :class:`InvalidRequest`) for a file that cannot be read or does not validate.
    """
    env = os.environ if env is None else env
    home_path = Path(home).expanduser().absolute() if home is not None else nacra_home(env)
    data: dict[str, Any] = {}
    cfg_file = home_path / "config.yaml"
    if cfg_file.is_file():
        try:
            # nesting bounded (YamlTooDeep is a YAMLError): PyYAML recurses once per level
            loaded = load_yaml(cfg_file.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise InvalidConfig(f"cannot parse {cfg_file}: {exc}") from exc
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise InvalidConfig(f"{cfg_file} must contain a mapping")
        data = loaded
    data = {**data, "home": home_path}

    def section(name: str) -> dict[str, Any]:
        sec = data.get(name)
        if sec is None:
            sec = {}
        if not isinstance(sec, dict):
            raise InvalidConfig(f"config section {name!r} must be a mapping")
        data[name] = sec
        return sec

    if env.get("NACRA_URL"):
        section("client")["url"] = env["NACRA_URL"]
    if env.get("NACRA_HOST"):
        section("server")["host"] = env["NACRA_HOST"]
    if env.get("NACRA_PORT"):
        section("server")["port"] = env["NACRA_PORT"]
    if env.get("NACRA_WORK_DIR"):
        section("worker")["work_dir"] = env["NACRA_WORK_DIR"]
    if env.get("NACRA_LOG_LEVEL"):
        data["log_level"] = env["NACRA_LOG_LEVEL"].upper()

    try:
        cfg = NacraConfig.model_validate(data)
    except ValidationError as exc:
        errors = _config_errors(exc)
        lines = [f"{e['loc']}: {e['msg']}" for e in errors[:_CONFIG_ERRORS_MAX]]
        if len(errors) > _CONFIG_ERRORS_MAX:
            lines.append(f"and {len(errors) - _CONFIG_ERRORS_MAX} more")
        where = f"{cfg_file} and the NACRA_* variables" if cfg_file.is_file() else "the NACRA_* variables"
        message = "\n".join([f"invalid configuration ({where}):", *lines])
        raise InvalidConfig(message) from None
    except ValueError as exc:
        raise InvalidConfig(f"invalid configuration: {exc}") from exc

    work_dir = _resolve(home_path, cfg.worker.work_dir)
    token_file = _resolve(home_path, cfg.client.token_file)
    return cfg.model_copy(
        update={
            "worker": cfg.worker.model_copy(update={"work_dir": work_dir}),
            "client": cfg.client.model_copy(update={"token_file": token_file}),
        }
    )


def ensure_home(cfg: NacraConfig) -> Path:
    """Create the home directory and its standard subdirectories (mode 0700). Idempotent."""
    cfg.home.mkdir(mode=0o700, parents=True, exist_ok=True)
    for sub in HOME_SUBDIRS:
        (cfg.home / sub).mkdir(mode=0o700, exist_ok=True)
    return cfg.home
