"""``HttpControlClient``: ``ControlAPI`` and ``WorkerAPI`` over HTTP (httpx).

It speaks to the routes generated from :data:`nacra.core.api.ROUTES` and raises the same error classes
as the in-process service (rebuilt with :func:`nacra.core.errors.error_from_dict`), so the CLI, the MCP
shim and the worker handle ``PolicyDenied`` or ``LeaseLost`` identically in both modes.

Mixed versions: a body carries only the fields the caller gave, and a later body field an older
``nacrad`` refuses is left out until a request gets no answer (:data:`_LATER_FIELDS`). The client
reads ``nacrad``'s version (``GET /healthz``) when something says the two differ (a later field
refused, a route this client knows answered ``no such route``, an answer this client cannot read),
when a worker registers its host and on the first answer after a request got none, and names both
versions and which side to upgrade (:meth:`HttpControlClient.version_note`). An answer with fields
this client does not know is read without them, with a note, except a lease poll's assignment
(:data:`_STRICT_ANSWERS`), which is refused as ``unavailable`` (``reason: version_skew``, with the
``granted`` lease, which the worker releases before it stops leasing).

The bearer token is held as a :class:`~pydantic.SecretStr` and never logged or put in error messages.
httpx itself logs every request at INFO with its URL, query string included, which for a presigned
upload is a write capability (its signature); processes that log at INFO (the worker) call
:func:`quiet_http_logging`.
"""

from __future__ import annotations

import logging
import re
import ssl
from collections.abc import Iterator, Mapping, Sequence
from enum import Enum
from typing import Any, BinaryIO
from urllib.parse import quote, urlsplit

import httpx
from pydantic import SecretStr, TypeAdapter, ValidationError

from nacra import __version__
from nacra.control.app import HARNESS_HEADER, SESSION_HEADER, RouteSignature, route_signature
from nacra.core.api import (
    API_PREFIX,
    ROUTES,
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
    api_revision,
)
from nacra.core.bundle import BundleEntry, BundleRef, ScrubReport, UploadKind, UploadObject, UploadTarget
from nacra.core.errors import (
    Conflict,
    InvalidRequest,
    NacraError,
    NotFound,
    TokenSourceError,
    Unauthorized,
    Unavailable,
    error_from_dict,
)
from nacra.core.models import (
    RAW_BASE_URL,
    Account,
    Brief,
    CampaignSpec,
    CampaignStatus,
    Classification,
    Decision,
    Host,
    HostFacts,
    HostLoad,
    JournalNote,
    Lease,
    Outcome,
    PlacementExplanation,
    Plan,
    Policy,
    PolicyHook,
    Principal,
    ReleaseLogs,
    Role,
    Task,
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
)

__all__ = [
    "AGENT_RESEND_FIX",
    "CLI_RESEND_FIX",
    "CONNECT_FIX",
    "HTTP_LOGGERS",
    "TLS_FIX",
    "TLS_TRUST_FIX",
    "TRANSPORT_COMPONENT",
    "HttpControlClient",
    "quiet_http_logging",
]

HTTP_LOGGERS = ("httpx", "httpcore")
"""The loggers of the HTTP stack (httpx logs one INFO line per request; httpcore logs at DEBUG)."""


def _without_query(value: Any) -> Any:
    if isinstance(value, httpx.URL) and value.query:
        return f"{value.copy_with(query=None)}?<query redacted>"
    return value


class _RedactQueries(logging.Filter):
    """Drops the query string from the URLs httpx logs: a presigned URL carries its signature there."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and any(isinstance(a, httpx.URL) for a in record.args):
            record.args = tuple(_without_query(a) for a in record.args)
        return True


def quiet_http_logging(level: str | int) -> None:
    """Keep the HTTP stack out of a log at ``level``: httpx and httpcore log at WARNING and above
    unless ``level`` is DEBUG, and the URLs httpx logs (at DEBUG too) lose their query strings, so
    no presigned URL (its signature is a write capability) reaches a log. Idempotent."""
    numeric = level if isinstance(level, int) else logging.getLevelName(str(level).upper())
    debug = isinstance(numeric, int) and numeric <= logging.DEBUG
    for name in HTTP_LOGGERS:
        logging.getLogger(name).setLevel(logging.DEBUG if debug else logging.WARNING)
    httpx_log = logging.getLogger("httpx")
    if not any(isinstance(f, _RedactQueries) for f in httpx_log.filters):
        httpx_log.addFilter(_RedactQueries())


log = logging.getLogger("nacra.control.client")

DEFAULT_UPLOAD_STALL_S = 120.0
"""How long an upload ``PUT`` may make no progress (``worker.upload_stall_s``)."""
_CONNECT_TIMEOUT_S = 30.0
_LONG_POLL_SLACK_S = 15.0
_ARCHIVE_CHUNK = 1 << 20
_MAINTENANCE_TIMEOUT_S = 600.0  # store verify and catalog rebuild re-read many objects

TRANSPORT_COMPONENT = "control-plane"
"""``Unavailable.component`` of a request that got no answer (the worker releases with
``infra/control-plane-unavailable`` when one outlasts its retries)."""
CONNECT_FIX = (
    "start the control plane (`nacra serve`, or `nacra up` for a new home), or point NACRA_URL "
    "(--url, client.url in config.yaml) at the one you use; without them clients use server.public_url, "
    "else server.host and server.port of config.yaml"
)
"""The fix of a request that never reached the control plane."""
TLS_TRUST_FIX = (
    "trust the certificate's CA: set SSL_CERT_FILE to a PEM bundle that includes it (or SSL_CERT_DIR "
    "to a directory of CA certificates hashed with `openssl rehash`) for the CLI, the worker and the "
    "MCP shim (a private CA such as a proxy's internal one or a self-signed certificate), or check "
    "that the URL names the host the certificate was issued for"
)
"""The fix of a TLS handshake that failed because the server's certificate did not verify."""
TLS_FIX = (
    "check that the URL's scheme matches the server: nacrad itself serves plain HTTP (http://), "
    "https:// is for a TLS reverse proxy in front of it; if the proxy's TLS setup is the cause, fix it "
    "there"
)
"""The fix of a TLS handshake that failed for another reason than the certificate (a plain-HTTP
server behind an ``https://`` URL, a protocol or cipher mismatch)."""
SCHEME_HINT = (
    "if the server at this address speaks TLS (a TLS reverse proxy in front of nacrad), use an "
    "https:// URL (NACRA_URL, --url, client.url)"
)
"""Added to the error of a request to an ``http://`` URL whose connection closed before anything that
reads as HTTP came back (``RemoteProtocolError``): what a TLS server does with a plain-HTTP request
(round 9, C27)."""
_NO_HTTP_ANSWER = ("without sending a response", "illegal status line")
"""What ``RemoteProtocolError`` says when no HTTP status line came back at all (h11's wording)."""
CLI_RESEND_FIX = (
    "check `nacra brief` to see whether it took effect, or run the same command again (its op_id "
    "replays the result while it still holds, and says what changed when someone else acted since)"
)
"""The fix the CLI gives for a mutation sent without an answer."""
AGENT_RESEND_FIX = (
    "read brief to see whether it took effect, or send the same call again with the same op_id (it "
    "replays the result while it still holds, and says what changed when someone else acted since)"
)
"""The fix for agents (the MCP shim) for a mutation sent without an answer."""
_RESEND_FIX = "send it again with the same op_id: it replays the result if the request was applied"
_LATER_FIELDS: dict[str, frozenset[str]] = {
    "lease_trial": frozenset({"op_id", "load"}),
    "campaign_apply": frozenset({"reuse"}),
    "release_trial": frozenset({"bundle", "logs"}),
}
"""Optional body fields added after the first ``/v1`` servers, by handler. A field is sent only when
the caller gives it (a default is never sent), and a ``nacrad`` that predates one refuses a request
that carries it as an unknown field (``extra_forbidden``, HTTP 422, before it acts): the client then
sends that request once more without the field, and leaves the field out of later requests until a
request gets no answer (``nacrad`` restarted, or the connection broke): the next server may be
newer, so the first request after that tries the field again. Each is safe to leave out: the server
then does what it always did (a lease poll without ``op_id`` is not replayed after a lost answer; a
dry run without ``reuse`` plans anew; a release without ``bundle`` keeps only its detail, one
without ``logs`` records no logs outcome)."""
_STRICT_ANSWERS = frozenset({"lease_trial"})
"""Calls whose answer says what a worker must do: a lease poll's ``TrialAssignment`` (what to run,
how and with which limits). An answer with a field this client does not know is refused there
(``unavailable``, ``reason: version_skew``, with ``granted``: the trial, attempt, lease id and
epoch read from the raw answer) instead of read without it, since the field may change how the
trial must run; the worker releases that lease as ``infra``/``version-skew`` (a host-local release:
no attempt used, the trial avoids this host) and stops leasing. Every other answer (a host, a lease
renewal, upload targets, a commit's result, what the CLI and agents read) is read without such
fields, with a note: a refused heartbeat would stop a running trial, and a refused commit answer
would hide a commit that was made."""
_HEALTHZ_TIMEOUT_S = 5.0
_HEADER_VALUE = re.compile(r"[\x21-\x7e]+(?:[ \t]+[\x21-\x7e]+)*")
"""A header value h11 sends: visible ASCII words, spaces or tabs only between them."""
_RETRY_FIX = "retry later: the control plane may be overloaded or paused by its host"


def _tls_failure(exc: BaseException) -> ssl.SSLError | None:
    """The ``ssl`` error behind a connect error (httpx wraps httpcore's, which wraps the ``ssl``
    module's), found through ``__cause__`` and ``__context__``, or ``None``."""
    seen: set[int] = set()
    todo: list[BaseException | None] = [exc]
    while todo:
        current = todo.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, ssl.SSLError):
            return current
        todo.extend((current.__cause__, current.__context__))
    return None


def _query_value(value: Any) -> str:
    if isinstance(value, Enum):
        return str(value.value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _origin(url: str) -> str:
    """``scheme://host[:port]`` of ``url``: what an error may say of a presigned URL, whose path,
    query (its signature) and any user info are a write capability."""
    parts = urlsplit(url)
    host = parts.hostname or "?"
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def _drop_unknown(payload: Any, errors: Sequence[Mapping[str, Any]]) -> list[str] | None:
    """Remove from ``payload`` (in place) the keys its validation refused as unknown
    (``extra_forbidden``), and return their paths (list positions as ``*``); ``None`` when any error
    is another one or its location does not lead to such a key (then nothing is to be read)."""
    paths: list[str] = []
    for error in errors:
        loc = list(error.get("loc") or ())
        if error.get("type") != "extra_forbidden" or not loc:
            return None
        node = payload
        for part in loc[:-1]:
            in_dict = isinstance(node, dict) and part in node
            in_list = isinstance(node, list) and isinstance(part, int) and 0 <= part < len(node)
            if not (in_dict or in_list):
                return None
            node = node[part]
        if not isinstance(node, dict) or loc[-1] not in node:
            return None
        del node[loc[-1]]
        path = ".".join("*" if isinstance(p, int) else str(p) for p in loc)
        if path not in paths:
            paths.append(path)
    return paths or None


def _granted_lease(payload: Any) -> dict[str, Any] | None:
    """The trial lease a lease poll's answer grants (``trial``, ``attempt``, ``lease_id``, ``epoch``),
    read from the raw answer when the whole assignment cannot be (a newer ``nacrad``), so the worker
    can release it; ``None`` when the answer does not carry them in the shape this client knows."""
    if not isinstance(payload, dict):
        return None
    trial, lease = payload.get("trial"), payload.get("lease")
    if not isinstance(trial, dict) or not isinstance(lease, dict):
        return None
    granted = {
        "trial": trial.get("id"),
        "attempt": trial.get("attempt"),
        "lease_id": lease.get("id"),
        "epoch": lease.get("epoch"),
    }
    ints = (granted["attempt"], granted["epoch"])
    if not all(isinstance(granted[k], str) and granted[k] for k in ("trial", "lease_id")):
        return None
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in ints):
        return None
    return granted


def _describe(errors: Sequence[Mapping[str, Any]], most: int = 3) -> str:
    """The first ``most`` validation errors as ``path: message`` (a newer server's answer)."""
    shown = [
        f"{'.'.join(str(p) for p in e.get('loc') or ()) or '(answer)'}: {e.get('msg', e.get('type'))}"
        for e in errors[:most]
    ]
    more = f" (and {len(errors) - most} more)" if len(errors) > most else ""
    return "; ".join(shown) + more


def _chunks(stream: BinaryIO, size: int = 1 << 20) -> Iterator[bytes]:
    while chunk := stream.read(size):
        yield chunk


class HttpControlClient:
    """Client of one ``nacrad``. ``session``/``harness`` mark calls as made by an agent session."""

    def __init__(
        self,
        url: str,
        token: str | SecretStr,
        session: str | None = None,
        harness: str | None = None,
        *,
        http: httpx.Client | None = None,
        timeout_s: float = 30.0,
        upload_stall_s: float = DEFAULT_UPLOAD_STALL_S,
        resend_fix: str | None = None,
        log_mutation_notes: bool = True,
        home_id: str | None = None,
    ) -> None:
        """``resend_fix`` (also an attribute) is the ``fix`` of a mutation sent without an answer:
        the CLI passes :data:`CLI_RESEND_FIX` and the MCP shim sets :data:`AGENT_RESEND_FIX`; the
        worker, which retries with the same op_id itself, keeps the API wording.

        A mixed-version note (a later field left out, an answer read without unknown fields, the
        two versions) is added to a mutation's ``warnings`` and logged at WARNING. With
        ``log_mutation_notes=False`` (the CLI and the MCP shim, which show a mutation's warnings)
        a note that went into ``warnings`` is logged at INFO only, so it is shown once; a note on
        any other answer is logged at WARNING either way.

        ``home_id`` is the id of the home the caller's configuration belongs to, when it has one on
        this host (the CLI reads it from the home's database): an ``unknown token`` answer from a
        ``nacrad`` whose ``GET /healthz`` reports another home id then says so (:meth:`_other_home`)."""
        if upload_stall_s <= 0:
            raise ValueError("upload_stall_s must be positive")
        self.resend_fix = resend_fix or _RESEND_FIX
        self.url = url.rstrip("/")
        self._token = token if isinstance(token, SecretStr) else SecretStr(token)
        self._session = session
        self._harness = harness
        self._owns_http = http is None
        self._http = http or httpx.Client(base_url=self.url, timeout=timeout_s)
        self._timeout = timeout_s
        self._upload_stall_s = upload_stall_s
        # Upload PUTs have no total deadline (an object may be large), but every socket write and
        # read must make progress within upload_stall_s: httpx applies these per socket operation.
        self._upload_timeout = httpx.Timeout(_CONNECT_TIMEOUT_S, read=upload_stall_s, write=upload_stall_s)
        self._sigs: dict[str, RouteSignature] = {r.handler: route_signature(r) for r in ROUTES}
        self._adapters: dict[str, TypeAdapter[Any]] = {}
        self._unknown_fields: dict[str, frozenset[str]] = {}  # handler -> later fields the server refused
        self.log_mutation_notes = log_mutation_notes
        self._server_version: str | None = None  # GET /healthz's, read when needed; reset by a lost answer
        self._server_revision: str | None = None  # read with it; None from a nacrad that predates it
        self._server_home_id: str | None = None  # read with it too
        self._home_id = home_id
        self._check_version = False  # the first answer after a lost one compares the versions
        # this client's first mutation compares them too (a CLI process makes one or a few calls, and
        # a mutation against another build may be applied differently: round 9, C10)
        self._mutation_checked = False
        # (handler, "version revision") whose unknown answer fields were logged already
        self._noted_answers: set[tuple[str, str]] = set()

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> HttpControlClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"HttpControlClient({self.url!r}, session={self._session!r})"

    # ------------------------------------------------------------------------------ transport

    def _headers(self) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {self._token.get_secret_value()}"}
        if self._session:
            headers[SESSION_HEADER] = self._session
        if self._harness:
            headers[HARNESS_HEADER] = self._harness
        return headers

    def _adapter(self, handler: str) -> TypeAdapter[Any]:
        if handler not in self._adapters:
            self._adapters[handler] = TypeAdapter(self._sigs[handler].returns)
        return self._adapters[handler]

    @staticmethod
    def _raise_for(response: httpx.Response) -> None:
        if response.status_code < 400:
            return
        try:
            payload = response.json()
            error = payload["error"]
        except (ValueError, KeyError, TypeError):
            raise NacraError(f"HTTP {response.status_code} from the control plane") from None
        raise error_from_dict(error)

    def _unsendable_header(self) -> str | None:
        """The name of a header of this client's requests whose value HTTP cannot carry (a space at
        either end, a line feed, a control or non-ASCII character), or ``None``."""
        for name, value in self._headers().items():
            if not _HEADER_VALUE.fullmatch(value):
                return name
        return None

    def _transport_error(self, exc: httpx.HTTPError, *, mutation: bool, timeout_s: float) -> NacraError:
        """The error for a request that got no answer: ``Unavailable`` (component
        ``control-plane``) with ``transport`` (the worker retries it). Only a request that never
        reached the control plane "cannot reach" it (its fix: start it, or point the client at it);
        one sent without an answer may have been applied, and a mutation's op_id replays its result
        when it is sent again (its fix is the caller's ``resend_fix``). A request the HTTP library
        refused to send because a header of this client cannot be sent (``LocalProtocolError``: a
        token with a space or line feed in it) was never sent: a :class:`TokenSourceError` for the
        token (a usage error, the CLI exits 2), ``invalid`` for another header, never something to
        retry."""
        name = type(exc).__name__
        bad = self._unsendable_header() if isinstance(exc, httpx.LocalProtocolError) else None
        if bad == "Authorization":
            return TokenSourceError(
                f"the request was not sent: the API token holds a space, line feed, control or non-ASCII "
                f"character, which an HTTP header cannot carry ({name})",
                field="token",
                fix="give the token alone, one word of visible ASCII (NACRA_TOKEN, or the token file)",
            )
        if bad is not None:
            return InvalidRequest(
                f"the request was not sent: the {bad} header holds a character HTTP cannot carry ({name})",
                field=bad,
                fix="pass the agent session and harness as plain ASCII words (--session ses_..., --harness)",
            )
        self._lost_answer()
        tls = _tls_failure(exc) if isinstance(exc, httpx.ConnectError) else None
        if tls is not None or (
            isinstance(exc, httpx.ConnectError) and "CERTIFICATE_VERIFY_FAILED" in str(exc)
        ):
            return self._tls_error(exc, tls)
        if isinstance(
            exc, httpx.ConnectError | httpx.ConnectTimeout | httpx.PoolTimeout | httpx.UnsupportedProtocol
        ):
            return Unavailable(
                TRANSPORT_COMPONENT,
                f"cannot reach the control plane at {self.url}: {name}",
                transport=True,
                fix=CONNECT_FIX,
            )
        if isinstance(exc, httpx.ReadTimeout | httpx.WriteTimeout):
            message = f"the control plane at {self.url} did not answer within {timeout_s:g} s ({name})"
        else:
            message = f"the connection to the control plane at {self.url} broke before it answered ({name})"
        fix = self.resend_fix if mutation else _RETRY_FIX
        # a TLS server closes a plain-HTTP request's connection without an HTTP answer: name the
        # scheme (a nacrad that restarted mid-request looks the same, so the usual fix stays)
        no_http = isinstance(exc, httpx.RemoteProtocolError) and any(s in str(exc) for s in _NO_HTTP_ANSWER)
        if no_http and self.url.lower().startswith("http://"):
            message += "; nothing that reads as HTTP came back (a TLS server answers a plain-HTTP request so)"
            fix = f"{SCHEME_HINT}; otherwise {fix}"
        if mutation:
            message += "; the request may have been applied"
        return Unavailable(TRANSPORT_COMPONENT, message, transport=True, fix=fix)

    def _tls_error(self, exc: httpx.ConnectError, tls: ssl.SSLError | None) -> Unavailable:
        """A connect error whose TLS handshake failed: ``unavailable`` with ``reason: tls`` (still
        ``transport``: the worker retries it, since a proxy's certificate can be fixed while it
        waits), naming why and how to trust a private CA, not "cannot reach" with the fix to start
        the control plane, which is running."""
        verify = (
            tls is None
            or isinstance(tls, ssl.SSLCertVerificationError)
            or "CERTIFICATE_VERIFY_FAILED" in str(tls)
        )
        if verify:
            detail = getattr(tls, "verify_message", None) or "certificate verify failed"
            what = (
                f"certificate verify failed ({detail})" if detail != "certificate verify failed" else detail
            )
        else:
            what = getattr(tls, "reason", None) or str(tls) or type(tls).__name__
        return Unavailable(
            TRANSPORT_COMPONENT,
            f"the TLS handshake with the control plane at {self.url} failed: {what} ({type(exc).__name__})",
            transport=True,
            reason="tls",
            fix=TLS_TRUST_FIX if verify else TLS_FIX,
        )

    def _lost_answer(self) -> None:
        """A request got no answer: ``nacrad`` may have restarted, perhaps as another version. The
        later fields it refused are tried again on the next request, and the first answer after
        this one compares the versions again (no timer: only a request that follows does)."""
        self._unknown_fields.clear()
        self._server_version = None
        self._check_version = True

    def server_version(self) -> str | None:
        """The version ``nacrad`` reports (``GET /healthz``, which needs no token), read once and
        kept until a request gets no answer; ``None`` when it does not say. Its API revision
        (:meth:`server_revision`) is read with it."""
        if self._server_version is None:
            try:
                response = self._http.get("/healthz", timeout=_HEALTHZ_TIMEOUT_S)
                health = response.json()
                version, revision = health.get("version"), health.get("api_revision")
                home = health.get("home_id")
            except Exception:  # best effort: a probe that fails never fails the call it explains
                return None
            self._server_version = version if isinstance(version, str) and version else None
            self._server_revision = revision if isinstance(revision, str) and revision else None
            self._server_home_id = home if isinstance(home, str) and home else None
        return self._server_version

    def server_revision(self) -> str | None:
        """The API revision ``nacrad`` reports next to its version
        (:func:`nacra.core.api.api_revision`); ``None`` when it does not say (a nacrad that
        predates it, or one that did not answer)."""
        return self._server_revision if self.server_version() is not None else None

    def server_home_id(self) -> str | None:
        """The id of the home ``nacrad`` serves (``GET /healthz``, read with its version), or
        ``None`` when it does not say."""
        return self._server_home_id if self.server_version() is not None else None

    def _other_home(self, response: httpx.Response) -> None:
        """A ``401 unknown token``: the token may be valid, for another home than the one the
        ``nacrad`` at this URL serves (two homes on one host, a URL or port left over). When the
        caller's home id is known and ``GET /healthz`` reports another, the error says so;
        otherwise, when the server reports its home id, the fix names the possibility."""
        try:
            error = response.json()["error"]
        except (ValueError, KeyError, TypeError):
            return
        if not isinstance(error, dict) or error.get("message") != "unknown token":
            return
        self._server_version = None  # read /healthz now: the nacrad at the URL may have changed
        theirs = self.server_home_id()
        if theirs is None or theirs == self._home_id:
            return
        if self._home_id is not None:
            raise Unauthorized(
                f"unknown token: the nacrad at {self.url} serves another Nacra home (home id {theirs}; "
                f"this client's home is {self._home_id})",
                reason="other_home",
                server_home_id=theirs,
                client_home_id=self._home_id,
                fix="start this home's nacrad (`nacra serve`, on another server.port if that one is "
                "taken) and point NACRA_URL (--url, client.url) at it, or set NACRA_HOME to the home "
                "that nacrad serves",
            )
        raise Unauthorized(
            "unknown token",
            server_home_id=theirs,
            fix="send an active token of the home this nacrad serves (a human mints one with `nacra "
            f"token create`); if the token is right, the nacrad at {self.url} serves another Nacra home "
            f"than the one the token is from (it reports home id {theirs} on GET /healthz): point "
            "NACRA_URL (--url, client.url) at that home's nacrad",
        )

    def _same_build(self) -> bool | None:
        """Whether ``nacrad`` serves this client's wire contract: ``True`` for the same version
        and API revision, ``False`` when either differs or when the same version reports no
        revision (every build since API revisions reports one on ``GET /healthz``: a nacrad that
        does not predates them, an older build; round 9, C10), ``None`` when it cannot tell (no
        version reported)."""
        theirs = self.server_version()
        if theirs is None:
            return None
        if theirs != __version__:
            return False
        return self.server_revision() == api_revision()

    def version_note(self) -> str | None:
        """What to say when ``nacrad`` runs another version, or another build of the same version
        (another API revision, or none: a build that predates revisions), than this client, else
        ``None`` (the same build, or one that does not report its version)."""
        theirs = self.server_version()
        if theirs is None or self._same_build() is not False:
            return None
        if theirs != __version__:
            return (
                f"nacrad at {self.url} runs nacra {theirs}, this client {__version__}: run one version "
                "on nacrad, its workers and its clients (upgrade the older side)"
            )
        if self.server_revision() is None:
            return (
                f"nacrad at {self.url} runs an older build of nacra {theirs}: it reports no API revision "
                f"(it predates them; this client API revision {api_revision()}), so it may refuse or "
                "ignore what this client sends: run one build on nacrad, its workers and its clients "
                "(upgrade the older side)"
            )
        return (
            f"nacrad at {self.url} runs another build of nacra {theirs} ({self._versions()}): run one "
            "build on nacrad, its workers and its clients (upgrade the older side)"
        )

    def _server_named_versions(self, result: Any) -> bool:
        """Whether ``nacrad`` already warned in ``result`` that the versions differ (its
        ``register_host`` compares the host's reported version with its own), so the client's own
        note would only repeat it). A ``nacrad`` from round 8 on quotes the host's version as a JSON
        string (``nacra "0.1.0"``), an older one does not: both are recognised."""
        theirs = self.server_version()
        mine = (f"nacra {__version__}", f'nacra "{__version__}"')
        return (
            isinstance(result, Mutation)
            and theirs is not None
            and any(
                any(m in w for m in mine) and theirs in w and "upgrade the older side" in w
                for w in result.warnings
            )
        )

    def _versions(self) -> str:
        """Both versions; both API revisions too when the versions are the same string (every
        development build reports one version, so only the revision tells two builds apart)."""
        theirs = self.server_version()
        if theirs is None or theirs != __version__:
            return f"nacrad {theirs or '(version not reported)'}, this client {__version__}"
        revision = self.server_revision() or "not reported"
        ours = api_revision()
        return f"nacrad {theirs} API revision {revision}, this client {__version__} API revision {ours}"

    def _deliver(self, note: str, result: Any = None) -> None:
        """Add ``note`` to a mutation's warnings and log it (see ``log_mutation_notes``)."""
        if isinstance(result, Mutation):
            result.warnings.append(note)
            if not self.log_mutation_notes:
                log.info("%s", note)
                return
        log.warning("%s", note)

    def _unknown_route(self, handler: str, response: httpx.Response) -> None:
        """A ``404`` ``no such route`` for a route of :data:`ROUTES` (the client only calls those):
        a ``nacrad`` older than this client, which has no such route yet."""
        try:
            error = response.json()["error"]
        except (ValueError, KeyError, TypeError):
            return
        if not isinstance(error, dict) or error.get("kind") != "route":
            return
        route = self._sigs[handler].route
        where = f"{route.method} {API_PREFIX}{route.path}"
        theirs = self.server_version()
        same = self._same_build()
        if same:
            raise NotFound(
                "route",
                where,
                f"nacrad at {self.url} answered 'no such route' for {where} ({handler}), a route of its "
                f"own build ({self._versions()})",
                fix="check that a proxy in front of nacrad passes every path under /v1 on unchanged",
            )
        if theirs is not None and theirs == __version__:  # the same version string, another build
            raise NotFound(
                "route",
                where,
                f"nacrad at {self.url} has no route {where} ({handler}): it runs another build of "
                f"nacra {theirs} ({self._versions()})",
                fix="run one build on nacrad, its workers and its clients: upgrade nacrad to this "
                "client's build (reinstall it from the same source), or use a client of nacrad's build",
            )
        raise NotFound(
            "route",
            where,
            f"nacrad at {self.url} has no route {where} ({handler}): it is older than this client "
            f"({self._versions()})",
            fix=f"upgrade nacrad to this client's version, {__version__}, or use a client of nacrad's "
            "version (`nacra version` against the version GET /healthz reports)",
        )

    def _read_answer(self, handler: str, payload: Any, method: str) -> tuple[Any, str | None]:
        """Validate an answer; one with fields this client does not know (a newer ``nacrad``) is
        read without them, with a note, unless it says what a worker must do
        (:data:`_STRICT_ANSWERS`): that, and any other answer this client cannot read, is
        ``unavailable`` (component ``control-plane``, ``reason: version_skew``, HTTP status 503, so
        a worker retries it as it does a control plane that did not answer) naming both versions. A
        lease poll's also carries ``granted`` (:func:`_granted_lease`): the worker releases that
        lease and stops leasing instead of retrying."""
        adapter = self._adapter(handler)
        try:
            return adapter.validate_python(payload), None
        except ValidationError as exc:
            errors = exc.errors(include_url=False, include_context=False, include_input=False)
        dropped = _drop_unknown(payload, errors) if handler not in _STRICT_ANSWERS else None
        if dropped:
            try:
                result = adapter.validate_python(payload)
            except ValidationError:
                pass
            else:
                note = (
                    f"nacrad at {self.url} answered {handler} with fields this client does not know "
                    f"({', '.join(dropped)}): it read the answer without them; upgrade this client to "
                    f"nacrad's version ({self._versions()})"
                )
                return result, note
        applied = "; the request may have been applied" if method != "GET" else ""
        extra: dict[str, Any] = {}
        if handler == "lease_trial" and (granted := _granted_lease(payload)) is not None:
            extra["granted"] = granted  # the worker hands this lease back instead of letting it lapse
        raise Unavailable(
            TRANSPORT_COMPONENT,
            f"this client cannot read nacrad's answer to {handler} ({self._versions()}): "
            f"{_describe(errors)}{applied}",
            reason="version_skew",
            handler=handler,
            server_version=self.server_version(),
            client_version=__version__,
            server_api_revision=self.server_revision(),
            client_api_revision=api_revision(),
            fix="run one version on nacrad, its workers and its clients: upgrade the older side, then "
            "run the same command again (a mutation's op_id replays its result)",
            **extra,
        )

    def _call(self, handler: str, *, timeout: float | None = None, **kwargs: Any) -> Any:
        sig = self._sigs[handler]
        path = sig.route.path
        for name in sig.path_params:
            path = path.replace("{" + name + "}", quote(str(kwargs.pop(name)), safe=""))
        body: Any = None
        if sig.body is not None:
            if handler == "report_facts":
                body = kwargs.pop("facts").model_dump(mode="json")
            elif handler == "explain_placement":
                request = kwargs.pop("request", None)
                body = request.model_dump(mode="json") if request is not None else None
            else:
                fields = {k: kwargs.pop(k) for k in list(kwargs) if k in sig.body.model_fields}
                fields = {k: v for k, v in fields.items() if v is not None}
                fields = {k: v for k, v in fields.items() if k not in self._unknown_fields.get(handler, ())}
                try:
                    # only the fields given, not every default: a server that predates a field
                    # refuses a body that names it (_LATER_FIELDS)
                    # an account's base_url as given, not redacted: the server must see (and
                    # refuse) a credential in it, not store its rewrite (round 10, C02)
                    body = sig.body.model_validate(fields).model_dump(
                        mode="json", include=set(fields), context={RAW_BASE_URL: True}
                    )
                except ValidationError as exc:
                    errors = exc.errors(include_url=False, include_context=False, include_input=False)
                    raise InvalidRequest(
                        "request does not match the schema", errors=[dict(e) for e in errors]
                    ) from exc
        params: list[tuple[str, str]] = []
        for name, value in kwargs.items():
            if value is None:
                continue
            if name == "labels" and isinstance(value, Mapping):
                params += [("label", f"{k}={v}") for k, v in value.items()]
            elif isinstance(value, list | tuple):
                if value:
                    params.append((name, ",".join(_query_value(v) for v in value)))
            else:
                params.append((name, _query_value(value)))
        extra: dict[str, Any] = {"timeout": timeout} if timeout is not None else {}

        def send(body: Any) -> httpx.Response:
            try:
                return self._http.request(
                    sig.route.method,
                    API_PREFIX + path,
                    params=params,
                    json=body,
                    headers=self._headers(),
                    **extra,
                )
            except httpx.HTTPError as exc:
                raise self._transport_error(
                    exc,
                    mutation=sig.route.method != "GET",
                    timeout_s=timeout if timeout is not None else self._timeout,
                ) from exc

        response = send(body)
        dropped = self._refused_later_fields(handler, body, response)
        notes: list[str] = []
        if dropped:
            self._unknown_fields[handler] = self._unknown_fields.get(handler, frozenset()) | dropped
            names = ", ".join(sorted(dropped))
            notes.append(
                f"the control plane at {self.url} does not know the field {names} of {handler}, a nacrad "
                f"older than this client ({self._versions()}): the request was sent again without it, "
                "as later ones are until a request gets no answer (then it is tried again); upgrade "
                "nacrad to the version of its workers and clients"
            )
            response = send({k: v for k, v in body.items() if k not in dropped})
        result: Any = None
        try:
            if response.status_code == 404:
                self._unknown_route(handler, response)
            if response.status_code == 401:
                self._other_home(response)
            self._raise_for(response)
            if handler == "task_archive":
                result = response.content
            elif response.status_code != 204:
                result, unknown = self._read_answer(handler, response.json(), sig.route.method)
                if unknown is not None:
                    key = (handler, f"{self.server_version() or ''} {self.server_revision() or ''}")
                    if isinstance(result, Mutation) or key not in self._noted_answers:
                        self._noted_answers.add(key)
                        notes.append(unknown)
        except NacraError:
            for note in notes:  # nobody gets a result to carry it
                log.warning("%s", note)
            raise
        first_mutation = isinstance(result, Mutation) and not self._mutation_checked
        if handler == "register_host" or self._check_version or first_mutation:
            # a worker joining, the first answer after one got lost (the versions may differ now), or
            # this client's first mutation (a CLI's apply against another build gets the note too)
            self._check_version = False
            self._mutation_checked = self._mutation_checked or isinstance(result, Mutation)
            skew = self.version_note()
            if skew is not None and not self._server_named_versions(result):
                notes.append(skew)
        for note in notes:
            self._deliver(note, result)
        return result

    def _refused_later_fields(self, handler: str, body: Any, response: httpx.Response) -> frozenset[str]:
        """The :data:`_LATER_FIELDS` of ``handler`` in ``body`` that ``response`` refused as unknown
        fields, when that is all it refused (an older server's 422 before it acted); else none."""
        later = _LATER_FIELDS.get(handler, frozenset()) & set(body if isinstance(body, dict) else ())
        if response.status_code != 422 or not later:
            return frozenset()
        try:
            errors = response.json()["error"]["errors"]
        except (ValueError, KeyError, TypeError):
            return frozenset()
        refused: set[str] = set()
        for e in errors if isinstance(errors, list) else ():
            loc = e.get("loc") if isinstance(e, dict) else None
            if not isinstance(loc, list) or len(loc) != 1 or loc[0] not in later:
                return frozenset()
            if e.get("type") != "extra_forbidden":
                return frozenset()
            refused.add(loc[0])
        return frozenset(refused)

    # ================================================================================ ControlAPI reads

    def health(self) -> Health:
        return self._call("health")

    def features(self) -> Features:
        return self._call("features")

    def whoami(self) -> Principal:
        return self._call("whoami")

    def brief(self, scope: str = "all", budget_tokens: int = 2000) -> Brief:
        return self._call("brief", scope=scope, budget_tokens=budget_tokens)

    def events_wait(
        self,
        since_seq: int,
        kinds: Sequence[str] = (),
        timeout_s: float = 30,
        limit: int = 200,
        linger_s: float = 0,
    ) -> EventPage:
        extra = {"linger_s": linger_s} if linger_s else {}  # a server without the parameter still answers
        return self._call(
            "events_wait",
            since_seq=since_seq,
            kinds=list(kinds),
            timeout_s=timeout_s,
            limit=limit,
            timeout=timeout_s + _LONG_POLL_SLACK_S,
            **extra,
        )

    def events_verify(self) -> EventsVerify:
        return self._call("events_verify", timeout=max(self._timeout, 300.0))

    def task_list(self, labels: Mapping[str, str] | None = None) -> list[Task]:
        return self._call("task_list", labels=dict(labels) if labels else None)

    def task_get(self, task: str, version: str | None = None) -> TaskDetail:
        return self._call("task_get", task=task, version=version)

    def campaign_list(self) -> list[CampaignStatus]:
        return self._call("campaign_list")

    def campaign_get(self, campaign: str) -> CampaignStatus:
        return self._call("campaign_get", campaign=campaign)

    def trial_get(self, trial: str) -> Trial:
        return self._call("trial_get", trial=trial)

    def trial_list(
        self,
        campaign: str | None = None,
        state: str | None = None,
        verdict: Verdict | None = None,
        limit: int = 200,
        after: str | None = None,
    ) -> list[Trial]:
        return self._call(
            "trial_list", campaign=campaign, state=state, verdict=verdict, limit=limit, after=after
        )

    def explain_placement(
        self, trial: str | None = None, request: PlacementRequest | None = None
    ) -> PlacementExplanation:
        return self._call("explain_placement", trial=trial, request=request)

    def results_query(self, sql: str, max_rows: int | None = None) -> QueryResult:
        return self._call("results_query", sql=sql, max_rows=max_rows)

    def rollout_list(
        self,
        trial: str,
        prefix: str = "",
        offset: int = 0,
        limit: int | None = None,
        attempt: int | None = None,
    ) -> list[BundleEntry]:
        return self._call(
            "rollout_list",
            trial=trial,
            prefix=prefix or None,
            offset=offset or None,
            limit=limit,
            attempt=attempt,
        )

    def rollout_read(
        self, trial: str, path: str, offset: int = 0, limit: int = 65536, attempt: int | None = None
    ) -> RolloutChunk:
        return self._call("rollout_read", trial=trial, path=path, offset=offset, limit=limit, attempt=attempt)

    def decision_list(self, state: str | None = None, scope: str | None = None) -> list[Decision]:
        return self._call("decision_list", state=state, scope=scope)

    def policy_sync(self, adopt: Sequence[str] = ()) -> PolicySync:
        return self._call("policy_sync", adopt=list(adopt))

    def policy_list(self) -> list[Policy]:
        return self._call("policy_list")

    def account_list(self) -> list[Account]:
        return self._call("account_list")

    def host_list(self) -> list[Host]:
        return self._call("host_list")

    # ================================================================================ ControlAPI mutations

    def controller_acquire(self, campaign: str, op_id: str) -> Mutation[Lease]:
        return self._call("controller_acquire", campaign=campaign, op_id=op_id)

    def controller_release(self, campaign: str, lease_id: str, op_id: str) -> Mutation[None]:
        return self._call("controller_release", campaign=campaign, lease_id=lease_id, op_id=op_id)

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
        return self._call(
            "task_import",
            task=task,
            path=path,
            op_id=op_id,
            message=message,
            labels=dict(labels or {}),
            if_base=if_base,
            force=force,
        )

    def workspace_open(self, task: str, op_id: str) -> Mutation[Workspace]:
        return self._call("workspace_open", task=task, op_id=op_id)

    def workspace_commit(
        self, workspace: str, message: str, if_base: str, op_id: str
    ) -> Mutation[WorkspaceCommit]:
        return self._call(
            "workspace_commit", workspace=workspace, message=message, if_base=if_base, op_id=op_id
        )

    def workspace_close(self, workspace: str, op_id: str) -> Mutation[None]:
        return self._call("workspace_close", workspace=workspace, op_id=op_id)

    def workspace_rebase(self, workspace: str, op_id: str) -> Mutation[WorkspaceRebase]:
        return self._call("workspace_rebase", workspace=workspace, op_id=op_id)

    def workspace_list(self, task: str | None = None) -> list[WorkspaceInfo]:
        return self._call("workspace_list", task=task)

    def campaign_apply(
        self,
        spec: CampaignSpec | None,
        op_id: str,
        dry_run: bool = True,
        plan_id: str | None = None,
        reuse: bool = False,
    ) -> Mutation[Plan]:
        extra = {"reuse": True} if reuse else {}  # a default is not sent (_LATER_FIELDS)
        return self._call("campaign_apply", spec=spec, op_id=op_id, dry_run=dry_run, plan_id=plan_id, **extra)

    def plan_approve(self, plan: str, op_id: str) -> Mutation[Plan]:
        return self._call("plan_approve", plan=plan, op_id=op_id)

    def trial_cancel(self, ids: Sequence[str], reason: str, op_id: str) -> Mutation[list[str]]:
        return self._call("trial_cancel", ids=list(ids), reason=reason, op_id=op_id)

    def trial_retry(
        self, ids: Sequence[str], reason: str, op_id: str, quarantined: bool = False
    ) -> Mutation[list[str]]:
        return self._call("trial_retry", ids=list(ids), reason=reason, op_id=op_id, quarantined=quarantined)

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
        return self._call(
            "verdict_propose",
            trial=trial,
            verdict=verdict,
            op_id=op_id,
            reason=reason,
            evidence=list(evidence),
            decision=decision,
            supersedes=supersedes,
        )

    def verdict_ratify(
        self,
        trial: str,
        expect: Verdict,
        op_id: str,
        decision: str | None = None,
        proposal: str | None = None,
    ) -> Mutation[VerdictRecord]:
        return self._call(
            "verdict_ratify", trial=trial, expect=expect, op_id=op_id, decision=decision, proposal=proposal
        )

    def decision_propose(
        self,
        text: str,
        op_id: str,
        scope: str = "global",
        links: Sequence[str] = (),
        supersedes: str | None = None,
    ) -> Mutation[Decision]:
        return self._call(
            "decision_propose", text=text, op_id=op_id, scope=scope, links=list(links), supersedes=supersedes
        )

    def decision_ratify(self, decision: str, op_id: str, accept: bool = True) -> Mutation[Decision]:
        return self._call("decision_ratify", decision=decision, op_id=op_id, accept=accept)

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
        return self._call(
            "policy_put",
            name=name,
            hook=hook,
            source=source,
            op_id=op_id,
            description=description,
            fix=fix,
            decisions=list(decisions),
            if_version=if_version,
        )

    def journal_append(
        self, text: str, op_id: str, campaign: str | None = None, kind: str = "note"
    ) -> Mutation[JournalNote]:
        return self._call("journal_append", text=text, op_id=op_id, campaign=campaign, kind=kind)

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
        return self._call(
            "work_create",
            kind=kind,
            title=title,
            op_id=op_id,
            campaign=campaign,
            subject=subject,
            payload=dict(payload or {}),
            priority=priority,
        )

    def work_claim(
        self, op_id: str, kinds: Sequence[str] = (), campaign: str | None = None
    ) -> Mutation[WorkItem | None]:
        return self._call("work_claim", op_id=op_id, kinds=list(kinds), campaign=campaign)

    def work_complete(
        self,
        item: str,
        lease_id: str,
        epoch: int,
        op_id: str,
        ok: bool = True,
        result: Mapping[str, Any] | None = None,
    ) -> Mutation[WorkItem]:
        return self._call(
            "work_complete",
            item=item,
            lease_id=lease_id,
            epoch=epoch,
            op_id=op_id,
            ok=ok,
            result=dict(result or {}),
        )

    def account_put(self, account: Account, op_id: str, if_version: int | None = None) -> Mutation[Account]:
        # refused before sending, as the CLI does: the body carries base_url as given (C02), and a
        # server that predates the base_url check would store a credential in it and show it to
        # every user (round 10 review)
        refused = account.refusal()
        if refused is not None:
            raise refused
        return self._call("account_put", account=account, op_id=op_id, if_version=if_version)

    def host_drain(self, host: str, op_id: str) -> Mutation[Host]:
        return self._call("host_drain", host=host, op_id=op_id)

    def host_resume(self, host: str, op_id: str) -> Mutation[Host]:
        return self._call("host_resume", host=host, op_id=op_id)

    def host_forget(self, host: str, op_id: str) -> Mutation[Host]:
        return self._call("host_forget", host=host, op_id=op_id)

    def pause(self, op_id: str, reason: str = "") -> Mutation[None]:
        return self._call("pause", op_id=op_id, reason=reason or None)

    def resume(self, op_id: str) -> Mutation[None]:
        return self._call("resume", op_id=op_id)

    def user_list(self) -> list[User]:
        return self._call("user_list")

    def user_create(
        self, id: str, roles: Sequence[Role], op_id: str, display_name: str = ""
    ) -> Mutation[User]:
        return self._call("user_create", id=id, roles=list(roles), op_id=op_id, display_name=display_name)

    def token_list(self, user: str | None = None) -> list[TokenInfo]:
        return self._call("token_list", user=user)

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
        return self._call(
            "token_create",
            role=role,
            op_id=op_id,
            user=user,
            agent=agent,
            harness=harness,
            ttl_s=ttl_s,
            max_concurrent_trials=max_concurrent_trials,
            max_usd_per_day=max_usd_per_day,
        )

    def token_revoke(self, token: str, op_id: str, force: bool = False) -> Mutation[TokenInfo]:
        return self._call("token_revoke", token=token, op_id=op_id, force=force)

    # ================================================================================ maintenance

    def store_verify(
        self,
        campaign: str | None = None,
        trial: str | None = None,
        deep: bool = False,
        after: str | None = None,
        limit: int = 100,
    ) -> StoreVerifyReport:
        return self._call(
            "store_verify",
            campaign=campaign,
            trial=trial,
            deep=deep,
            after=after,
            limit=limit,
            timeout=_MAINTENANCE_TIMEOUT_S,
        )

    def store_tiers(self) -> list[TierStatus]:
        return self._call("store_tiers", timeout=_MAINTENANCE_TIMEOUT_S)

    def catalog_rebuild(self) -> CatalogRebuild:
        return self._call("catalog_rebuild", timeout=_MAINTENANCE_TIMEOUT_S)

    # ================================================================================ WorkerAPI

    def register_host(
        self,
        facts: HostFacts,
        op_id: str,
        slots: int = 1,
        labels: Mapping[str, str] | None = None,
        accepts: Sequence[str] = (),
    ) -> Mutation[Host]:
        return self._call(
            "register_host",
            facts=facts,
            op_id=op_id,
            slots=slots,
            labels=dict(labels or {}),
            accepts=list(accepts),
        )

    def report_facts(self, host: str, facts: HostFacts) -> Host:
        return self._call("report_facts", host=host, facts=facts)

    def lease_trial(
        self,
        host: str,
        free_slots: int = 1,
        timeout_s: float = 30,
        op_id: str | None = None,
        load: HostLoad | None = None,
    ) -> TrialAssignment | None:
        return self._call(
            "lease_trial",
            host=host,
            free_slots=free_slots,
            timeout_s=timeout_s,
            op_id=op_id,
            load=load,
            timeout=timeout_s + _LONG_POLL_SLACK_S,
        )

    def task_archive(self, task: str, version: str) -> bytes:
        return self._call("task_archive", task=task, version=version)

    def worker_offline(self, host: str, op_id: str) -> Mutation[Host]:
        return self._call("worker_offline", host=host, op_id=op_id)

    def task_archive_to(self, task: str, version: str, out: BinaryIO) -> int:
        """Write the task archive (:meth:`task_archive`) into the binary file ``out`` as it
        arrives, without holding it in memory; returns the number of bytes written. The worker
        stages tasks through this (``nacra.worker.staging.fetch_task_archive``)."""
        path = API_PREFIX + self._sigs["task_archive"].route.path.replace("{task}", quote(task, safe=""))
        written = 0
        try:
            with self._http.stream(
                "GET", path, params=[("version", version)], headers=self._headers()
            ) as response:
                if response.status_code >= 400:
                    response.read()
                    self._raise_for(response)
                for chunk in response.iter_bytes(_ARCHIVE_CHUNK):
                    out.write(chunk)
                    written += len(chunk)
        except httpx.HTTPError as exc:
            raise self._transport_error(exc, mutation=False, timeout_s=self._timeout) from exc
        return written

    def heartbeat(
        self, trial: str, lease_id: str, epoch: int, phase: TrialPhase | None = None, message: str = ""
    ) -> Lease:
        return self._call(
            "heartbeat", trial=trial, lease_id=lease_id, epoch=epoch, phase=phase, message=message
        )

    def upload_targets(
        self, trial: str, lease_id: str, epoch: int, objects: Sequence[UploadObject]
    ) -> list[UploadTarget]:
        return self._call(
            "upload_targets", trial=trial, lease_id=lease_id, epoch=epoch, objects=list(objects)
        )

    def put_upload(self, target: UploadTarget, data: bytes | BinaryIO) -> None:
        """Upload one object. A presigned CAS ``PUT`` answered ``412`` (or ``409``) means another
        uploader already stored that object (CAS keys are written only if absent): that is success,
        and the commit's digest verification decides. Other ``4xx`` answers raise :class:`Conflict`
        (``reason="upload_refused"``, not worth retrying with the same URL); ``5xx`` answers raise a
        plain :class:`NacraError` (transient). A transport failure (no answer, or a ``PUT`` that makes
        no progress for ``upload_stall_s``: logged) raises :class:`Unavailable` with ``transport``,
        like every other call: component ``control-plane`` (see :meth:`_transport_error`) for an
        upload through the control plane, ``blobs`` for a presigned URL, naming the backend's host
        (never the signed path or query). An upload is idempotent, so it is simply sent again."""
        if target.exists:
            return
        if not target.url:
            raise InvalidRequest("upload target has no url")
        content: Any = data if isinstance(data, bytes | bytearray) else _chunks(data)
        # a stream that knows its length (the worker's reader of a checked spool member) is sent
        # with a fixed Content-Length, not chunked: a backend never takes a body of another size
        length = getattr(data, "content_length", None)
        sized = {"Content-Length": str(length)} if isinstance(length, int) else {}
        presigned = target.url.startswith(("http://", "https://"))
        try:
            if presigned:
                # A presigned backend URL: never send the Nacra token there.
                with httpx.Client(timeout=self._upload_timeout) as plain:
                    response = plain.put(target.url, content=content, headers={**target.headers, **sized})
                status = response.status_code
                if status < 300:
                    return
                if target.kind is UploadKind.CAS and status in (409, 412):
                    return  # the object already exists (or is being written by another uploader)
                if 400 <= status < 500:
                    raise Conflict(
                        f"presigned upload of {target.kind} refused with HTTP {status}",
                        reason="upload_refused",
                        status=status,
                        key=target.key,
                    )
                raise NacraError(f"presigned upload failed with HTTP {status}", status=status)
            response = self._http.put(
                target.url,
                content=content,
                headers={**self._headers(), **sized},
                timeout=self._upload_timeout,
            )
        except httpx.HTTPError as exc:
            raise self._upload_transport_error(exc, target, presigned=presigned) from exc
        self._raise_for(response)

    def _upload_transport_error(
        self, exc: httpx.HTTPError, target: UploadTarget, *, presigned: bool
    ) -> NacraError:
        """The ``Unavailable`` (``transport``) for an upload ``PUT`` that got no answer."""
        name = type(exc).__name__
        stalled = isinstance(exc, httpx.ReadTimeout | httpx.WriteTimeout)
        if not presigned and not stalled:
            return self._transport_error(exc, mutation=False, timeout_s=self._upload_stall_s)
        if presigned:
            where = f"the store backend at {_origin(target.url)} (presigned URL)"
        else:
            where = f"the control plane at {self.url}"
        if stalled:
            message = (
                f"upload of {target.kind} stalled: {where} made no progress for "
                f"{self._upload_stall_s:g}s ({name})"
            )
            log.warning("%s", message)
        else:
            message = f"upload of {target.kind} to {where} got no answer ({name})"
        if not presigned:
            return Unavailable(TRANSPORT_COMPONENT, message, transport=True, fix=_RETRY_FIX)
        return Unavailable(
            "blobs",
            message,
            transport=True,
            fix="the worker sends it again; if it keeps failing, check that this host reaches that store "
            "backend (`nacra store tiers` shows whether the control host does) and, for a slow link, "
            "raise worker.upload_stall_s",
        )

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
        return self._call(
            "commit_trial",
            trial=trial,
            lease_id=lease_id,
            epoch=epoch,
            outcome=outcome,
            classification=classification,
            bundle=bundle,
            scrub=scrub,
            facts_digest=facts_digest,
            op_id=op_id,
            adapter_lock=adapter_lock,
            transforms=list(transforms),
        )

    def quarantine_trial(
        self, trial: str, lease_id: str, epoch: int, scrub: ScrubReport, op_id: str
    ) -> Mutation[Trial]:
        return self._call(
            "quarantine_trial", trial=trial, lease_id=lease_id, epoch=epoch, scrub=scrub, op_id=op_id
        )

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
        return self._call(
            "release_trial",
            trial=trial,
            lease_id=lease_id,
            epoch=epoch,
            classification=classification,
            op_id=op_id,
            detail=detail,
            bundle=bundle,
            logs=logs,
        )
