"""Secret scrubber: exact-value canaries plus token-pattern regexes; any hit quarantines.

Before a trial directory is bundled, :class:`CanaryScrubber` searches every file the bundle builder
would pack (same walk, same exclude globs) for

* every injected credential value (a :class:`~nacra.core.secrets.Canary`) in its **raw** form, its
  **base64** forms (standard and URL-safe alphabets, at each of the three byte alignments, so a value
  embedded in a longer base64 string is found too), its **JSON-escaped** forms (``\\uXXXX`` and
  literal non-ASCII, ``\\/`` for ``/``, and doubly escaped), its **hex** form (the UTF-8 bytes as
  hex digits, any letter case), its **case**-changed form (for example upper-cased), its **UTF-16**
  and **UTF-32** forms (little- and big-endian, so a file with or without a byte order mark: a
  Windows tool's log, a UTF-16 JSON file) and its **percent**-encoded form (any of its bytes written
  as ``%XX`` in either letter case, as in a URL query or a form body: the buffer is searched again
  with its ``%XX`` escapes decoded), reported as
  ``canary:<canary>:raw|json|base64|hex|case|utf16|utf32|pct`` where ``<canary>`` names the injected
  value (for example ``account:my-key:env``, or ``worker:api-token``). Reversed, split or otherwise
  re-encoded echoes are not found;
* generic token patterns (:data:`DEFAULT_PATTERNS`: provider API keys, OAuth access and refresh
  tokens, cloud access key ids, ...), reported as ``regex:<name>``. Prefixed keys must start a word
  (``task-...`` or ``risk-ant-...`` are not keys); a JSON escape (``\\n``, ``\\uXXXX``, ...) or a
  percent-encoded byte (``%3D``) right before a key starts one too, and the distinctive prefixes
  (``sk-ant-``, ``sk-or-v1-``, ``sk-proj-``, ``ghp_``, ``AIza``, ``xoxb-``, ...) may follow ``_``
  or ``-``. A key embedded in base64 data (random-looking base64 characters of one alphabet, the
  key's own included, on both sides, see :func:`inside_base64`) is data: random base64 such as
  screenshots holds these prefixes by chance; a key between URL or file path segments, or between
  words or CamelCase pieces joined by ``+``, ``-`` or ``_``, is not embedded. Key bodies must look
  like keys (``sk-ant-<kind>NN-``, or an ``sk-`` / ``sk-ant-`` body with a random-looking run of 16+
  letters and digits; lower-case hex counts, since some providers issue ``sk-<hex>`` keys). Slack
  tokens need their ``xox?-<digits>-`` structure, and ``refresh_token=`` / ``Authorization: Bearer``
  values must look random (letters and digits, or mixed-case letters). Documented placeholders are
  skipped: runs of eight or more ``x``/``X``, ``ALL_CAPS_WITH_UNDERSCORES`` or dotted/snake-case
  identifier values, and AWS key ids ending in ``EXAMPLE`` (the AWS documentation convention).
  Values containing ``FAKE`` are still found, so tests can plant obviously fake credentials.

Member **paths** are searched too (every file, every invalid name and every excluded path), and a
path is never base64 data: a credential used as a file or directory name would otherwise reach the
bundle index, the catalog and the event log. Such a hit is reported as
``canary:<canary>:<form>:path`` or ``regex:<name>:path`` with a placeholder path (``<path #n>``),
never the path itself, and the excluded list of the report gets the same placeholder.

Compressed files (gzip, bzip2, xz, zstd, zip members) are also scanned decompressed, up to
``max_expand_bytes`` per file; a file that expands beyond that cannot be cleared and is reported as
``scan:expand-limit``, and a file that cannot be read as ``scan:unreadable`` (quarantine is the safe
default). Findings carry the path, rule and byte offset
(in the decompressed stream for ``<path>!<member>`` paths), never the matched value.

:data:`EXTENDED_PATTERNS` adds PEM private keys (a header followed by a base64 body line of 24+
characters, after a raw, JSON-escaped or doubly escaped line break or an HTML ``<br>``, with up to
128 characters of indentation, string-literal quotes and concatenation (``"...\\n" +``) or comment
and quote markers (``#``, ``//``, ``*``, ``>``) around each break, as in a YAML block scalar, a
Markdown code block, a heredoc, a test fixture or a commented-out key; or after a space when the key
was joined onto one line; the body line holds a digit, ``+`` or ``/``, is no CamelCase identifier
and, with such fill around its break, is 40+ characters: see :func:`_pem_body`) and JWTs.
They are opt-in because tasks that generate
keys or tokens as their work product would otherwise always be quarantined; ``worker.scrub`` in
``config.yaml`` selects the set, adds the user's own patterns and lists ``allow`` expressions for
known false positives (see :func:`nacra.store.factories.create_scrubber`).
"""

from __future__ import annotations

import base64
import bz2
import gzip
import json
import lzma
import os
import re
import urllib.parse
import zipfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AnyStr, BinaryIO

import pyzstd

try:
    import re2 as _re2
except ImportError:  # pragma: no cover - google-re2 ships alongside cel-python
    _re2 = None  # type: ignore[assignment]

from nacra.core.bundle import ScrubFinding, ScrubReport
from nacra.core.secrets import ESCAPED_START, KEY_START, KEY_START_US, Canary
from nacra.store._tree import (
    BoundedFile,
    OutputChanged,
    StopCheck,
    Stopped,
    TreeFile,
    check_stop,
    member_bound,
    open_nofollow,
    scan_tree,
)

__all__ = [
    "DEFAULT_PATTERNS",
    "EXTENDED_PATTERNS",
    "CanaryScrubber",
    "OutputChanged",
    "Stopped",
    "TokenPattern",
    "canary_forms",
    "inside_base64",
]


@dataclass(frozen=True, slots=True)
class TokenPattern:
    """A generic secret pattern.

    ``max_len`` bounds a match (it sets the chunk overlap). ``anchors`` are literal strings that
    every match starts with, after at most ``lead`` other bytes: when set, the regex is only tried at
    their occurrences, which a fast substring search finds (``anchors_ignore_case`` finds them in
    any letter case). With no anchors the regex scans the whole buffer. The match's **value** is its
    regex group ``v`` (the token after a field name, or a key's body after its prefix), or, for a
    regex with alternatives, whichever of the groups ``v`` and ``v_<name>`` matched; the whole match
    when it has none. ``check``, when set, gets the value and returns ``False`` for a match that is
    not a finding (a placeholder). ``not_in_base64``: a match embedded in a longer
    run of base64 data (an encoded image or archive, see :func:`inside_base64`) is not a finding.
    """

    name: str
    regex: str
    max_len: int = 512
    anchors: tuple[str, ...] = ()
    anchors_ignore_case: bool = False
    lead: int = 0
    check: Callable[[bytes], bool] | None = None
    not_in_base64: bool = False


# The left boundary of prefixed tokens ("task-...", "risk-ant-...", "flask-..." are words, not keys;
# an escape or a percent-encoded byte right before a key starts a word too), shared with the
# credential-shape check on free text (nacra.core.secrets). The distinctive prefixes (sk-ant-,
# sk-or-v1-, sk-proj-, ghp_, AIza, 1//0, xoxb-, ...) may also follow "_" or "-"
# (ANTHROPIC_KEY_sk-ant-..., a branch name or slug Hotfix-ghp_...): no word ends in them.
_ESCAPED = ESCAPED_START
_LEFT = KEY_START
_LEFT_US = KEY_START_US
_X_RUN = re.compile(rb"[xX]{8}")
_CAPS_PLACEHOLDER = re.compile(rb"[A-Z0-9_]*_[A-Z0-9_]*")
_LOWER_IDENTIFIER = re.compile(rb"[a-z0-9_.]*[_.][a-z0-9_.]*")
_DIGIT = re.compile(rb"[0-9]")
_UPPER = re.compile(rb"[A-Z]")
_LOWER = re.compile(rb"[a-z]")


def is_placeholder(token: bytes) -> bool:
    """Documented placeholders that are never findings: a run of eight or more ``x``/``X``
    (``sk-XXXXXXXX...``, ``AKIAXXXXXXXXXXXXXXXX``)."""
    return _X_RUN.search(token) is not None


def _not_placeholder(token: bytes) -> bool:
    return not is_placeholder(token)


def _aws_key_id(token: bytes) -> bool:
    """AWS access key ids, except the AWS documentation convention of ids ending in ``EXAMPLE``
    (``AKIAIOSFODNN7EXAMPLE``)."""
    return not token.endswith(b"EXAMPLE") and not is_placeholder(token)


_ALNUM_RUN = re.compile(rb"[A-Za-z0-9]{16,}")
_SHORT_RUN = re.compile(rb"[A-Za-z0-9]{8,}")
_CAMEL_WORDS = re.compile(rb"(?:[A-Z][a-z]++|[0-9]++)++")  # possessive: no backtracking over digit runs
_CAMEL_WORD = re.compile(rb"[A-Z][a-z]+")
_CAMEL_WORD_LETTERS = 4
"""Letters per word, on average, that make a CamelCase run an identifier (see :func:`_camel_identifier`)."""
_ANTHROPIC_KIND = re.compile(rb"[a-z]{2,12}[0-9]{2}-[A-Za-z0-9_-]{20}")
_MIXED_RUNS_TOTAL = 20
"""Letters and digits in mixed-case runs of 8+ that make a body key-shaped (see :func:`_key_body`)."""


# ------------------------------------------------------------------------- base64 data

_B64_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_")
_B64_EMBEDDED = 32
"""Base64 characters a match needs on each side to count as embedded in base64 data."""
_B64_WRAP_MIN = 40
"""The shortest line of wrapped base64 data (PEM wraps at 64, MIME at 76)."""
_B64_WRAP_WIDTHS = (64, 76)
"""The line widths of wrapped base64 (PEM and OpenPGP armor wrap at 64; MIME, coreutils ``base64``
and Python's ``encodebytes`` at 76): a key that fills a line of its own counts as base64 data only
on a line of one of these widths (see :func:`inside_base64`)."""
_B64_LINE = 1024
"""How far a run is followed to find its line's ends (wrapped base64 lines are far shorter), so a
match costs a bounded amount of work however long the run is."""
_BREAKS = (b"\\r\\n", b"\\n", b"\r\n", b"\n")  # line breaks, JSON-escaped and raw (longest first)
_BACKSLASH, _N = ord("\\"), ord("n")


def _run_left(buf: bytes, i: int, limit: int) -> int:
    """Where the run of base64 characters that ends at ``i`` starts, looking back at most
    ``limit`` characters (it never takes the ``n`` of a JSON-escaped line break)."""
    j, stop = i, max(0, i - limit)
    while (
        j > stop
        and buf[j - 1] in _B64_CHARS
        and not (buf[j - 1] == _N and j > 1 and buf[j - 2] == _BACKSLASH)
    ):
        j -= 1
    return j


def _run_right(buf: bytes, i: int, limit: int) -> int:
    """Where the run of base64 characters that starts at ``i`` ends, looking at most ``limit`` ahead."""
    j, stop = i, min(len(buf), i + limit)
    while j < stop and buf[j] in _B64_CHARS:
        j += 1
    return j


def _break_before(buf: bytes, i: int) -> int:
    """Length of the line break that ends at ``i`` (0: none)."""
    return next((len(b) for b in _BREAKS if i >= len(b) and buf[i - len(b) : i] == b), 0)


def _break_after(buf: bytes, i: int) -> int:
    """Length of the line break that starts at ``i`` (0: none)."""
    return next((len(b) for b in _BREAKS if buf[i : i + len(b)] == b), 0)


_WORD_SEGMENT = re.compile(rb"([/+_-])[A-Z]?[a-z]{3,}(?=\1)")
"""A word between two of the same base64 separator (``/keys/``, ``/Library/``, ``+the+`` in a form
body, ``-Hotfix-`` in a branch name or slug, ``_backup_``): a path or URL segment, or text joined
into one run. Random base64 seldom holds one (about 0.2% of 32-character runs)."""
_SEPARATOR = re.compile(rb"[/+_-]")
# a word of a CamelCase piece: a capitalised word, or a run of up to three capitals (an acronym:
# AWS, the Q of Q4, the V of V2, the K of K8s) before a capitalised word, a digit or the end
_CAMEL_TOKEN = rb"[A-Z][a-z]++|[A-Z]{1,3}(?=[A-Z][a-z]|[0-9]|\Z)"
_CAMEL_SEGMENT = re.compile(rb"(?:[a-z]++)?(?:" + _CAMEL_TOKEN + rb"|[0-9]++[a-z]{0,3}+)++")
"""CamelCase words and digit runs, optionally after a lower-case first word of any length (``is``
of ``isEnabled``, ``i`` of ``iOS``, ``g`` of ``gRPC``, ``nightly`` of ``nightlyBackup``); a digit
run may carry up to three lower-case letters (``8s`` of ``K8s``, ``256sum`` of ``Sha256sum``,
``8mb`` of ``Utf8mb4``). A piece has one parse, so the possessive loop costs one pass however the
piece fails."""
_CAMEL_SEGMENT_WORD = re.compile(rb"\A[a-z]+|(?<=[0-9])[a-z]{1,3}|" + _CAMEL_TOKEN)
"""The words of a CamelCase piece, counted by :func:`_camel_segment`: its lower-case first word, the
letters after a digit run (``s`` of ``K8s``: a short word, so random base64, where a digit before
lower-case letters is common, seldom passes the average) and its capitalised words and acronyms."""
_CAMEL_SEGMENT_MIN = 10
"""The shortest piece of a :func:`_camel_segment` (``HotfixQ4Release2026``)."""
_CAMEL_SEGMENT_LONG_WORDS = 2
"""Words of three or more letters a :func:`_camel_segment` holds (its words average
:data:`_CAMEL_WORD_LETTERS` letters, as an identifier's do)."""
_PATH_SEPARATORS = 3
"""Separators of one kind (``/``, ``+``, ``-`` or ``_``) in the 32 characters on *each* side of a
match that make it a path of short segments (``/v0/aB3dE5fG7/hJ9kL1mN3/<key>/...``), not base64
data: random base64 holds three of one separator within 32 characters on both sides of a chance
match about once in 200 times, while two on each side (a path of ids of up to about 15 characters)
would be ten times in 100 (see :func:`_short_segments`)."""


def _camel_segment(text: bytes) -> bool:
    """Whether a piece of ``text`` between separators (``/``, ``+``, ``-``, ``_``, or the ends of
    ``text``) of :data:`_CAMEL_SEGMENT_MIN`+ characters is CamelCase words and digits
    (:data:`_CAMEL_SEGMENT`: capitalised words, acronyms of up to three capitals and digit runs
    with up to three lower-case letters, optionally after a lower-case word) with two or more words
    of three or more letters and :data:`_CAMEL_WORD_LETTERS`+ letters per word on average
    (:data:`_CAMEL_SEGMENT_WORD`): ``HotfixQ4Release2026`` or ``RotateAwsKeysForTeam42`` in a
    branch name, ``InvalidAccessKeyId2026`` in a query, ``backupSnapshotV2`` in a file name,
    ``isEnabledFeatureFlag42``, ``gRPCStreamingTimeoutFix42`` or ``UpgradeK8sClusterIngress42``.
    Random base64 holds one in about 0.22% of 32-character runs (about as many as hold a
    :data:`_WORD_SEGMENT`); pieces of mostly short words (``AddTheNewApiKey``) do not count."""
    for piece in _SEPARATOR.split(text):
        if len(piece) < _CAMEL_SEGMENT_MIN or not _CAMEL_SEGMENT.fullmatch(piece):
            continue
        words = _CAMEL_SEGMENT_WORD.findall(piece)
        long_words, letters = sum(len(w) >= 3 for w in words), sum(map(len, words))
        if long_words >= _CAMEL_SEGMENT_LONG_WORDS and letters >= _CAMEL_WORD_LETTERS * len(words):
            return True
    return False


def _random_data(text: bytes) -> bool:
    """Whether base64 characters next to a match look like random data rather than a path, a URL,
    text or an identifier: they mix upper- and lower-case letters with digits (hex digests, commit
    ids, lower-case paths and identifiers do not), hold no word between two separators
    (:data:`_WORD_SEGMENT`: ``/keys/``, ``/Users/``, ``+the+``, ``-Hotfix-``) and no CamelCase
    piece (:func:`_camel_segment`: ``-HotfixQ4Release2026-``, ``+InvalidAccessKeyId2026+``)."""
    return (
        _UPPER.search(text) is not None
        and _LOWER.search(text) is not None
        and _DIGIT.search(text) is not None
        and _WORD_SEGMENT.search(text) is None
        and not _camel_segment(text)
    )


def _short_segments(before: bytes, after: bytes) -> bool:
    """Whether the 32 characters on each side of a match hold :data:`_PATH_SEPARATORS` or more of
    one separator: short segments (ids) joined into a path, not base64 data."""
    return any(
        before.count(sep) >= _PATH_SEPARATORS and after.count(sep) >= _PATH_SEPARATORS for sep in b"/+-_"
    )


def _one_alphabet(*parts: bytes) -> bool:
    """Whether the base64 characters of a match and around it use one alphabet: real base64 data
    has either the standard ``+`` and ``/`` or the URL-safe ``-`` and ``_``, while paths, URLs and
    text mix ``/`` or ``+`` with ``-`` or ``_`` (``/v1/org-a1/keys/``, ``s3://bucket-2026/run_1/``,
    a ``ghp_`` or ``sk-proj-`` key between ``/`` or ``+`` separators). The match counts: a key
    prefix that random base64 holds by chance is made of that data's characters."""
    standard = any(b"+" in p or b"/" in p for p in parts)
    urlsafe = any(b"-" in p or b"_" in p for p in parts)
    return not (standard and urlsafe)


def _data_line(line: bytes) -> bool:
    """Whether a neighbouring line looks like a line of random base64 data (:func:`_random_data`)
    and does not start with a key prefix (in a list of keys every line does)."""
    return _random_data(line) and not line.startswith(_KEY_PREFIXES)


def inside_base64(buf: bytes, start: int, end: int) -> bool:
    """Whether ``buf[start:end]`` (a pattern match) sits inside base64 data rather than starting
    and ending a token: at least 32 base64 characters right before it and right after it, which
    look like random data (:func:`_random_data`: letters of both cases and digits, no word between
    two of the same separator, no CamelCase piece), are not both short path segments
    (:func:`_short_segments`) and, with the match itself, use one alphabet (:func:`_one_alphabet`:
    not ``/`` or ``+`` together with ``-`` or ``_``), so a key in a URL path, an S3 URI, a file
    path, a form-encoded body or a branch name stays a finding. The run may continue across one
    line break (raw or JSON-escaped) into a neighbouring line of wrapped base64: lines of 40+ base64
    characters each, the later one no longer than the earlier one (the last line of a block is
    shorter), each neighbour looking like random data and starting with no key prefix
    (:func:`_data_line`).

    A match that fills its line (nothing else on it) is a key on a line of its own unless that line
    is a full line inside a block of wrapped base64: it is 64 or 76 characters wide
    (:data:`_B64_WRAP_WIDTHS`), the line before it is exactly as wide and the line after it no
    wider. So a key between two commit ids or digests, or in a list of keys, stays a finding, as
    does a key in prose, in a URL or after a field name (a non-base64 neighbour on one side).
    Member paths never count as base64 data (see :meth:`CanaryScrubber._path_rules`).
    """
    need = _B64_EMBEDDED
    before = start - _run_left(buf, start, need)
    after = _run_right(buf, end, need) - end
    if before >= need and not _random_data(buf[start - need : start]):
        return False
    if after >= need and not _random_data(buf[end : end + need]):
        return False
    if before >= need and after >= need:
        left, right = buf[start - need : start], buf[end : end + need]
        return not _short_segments(left, right) and _one_alphabet(left, right, buf[start:end])
    # the run stops near the match on one side: is that a line break inside wrapped base64?
    left = start - before if before < need else _run_left(buf, start, _B64_LINE)
    right = end + after if after < need else _run_right(buf, end, _B64_LINE)
    width = right - left  # the match's line (both ends are line ends when we cross)
    whole = before == 0 and after == 0  # the match is all there is on its line
    if whole and width not in _B64_WRAP_WIDTHS:
        return False
    data = [buf[left:start], buf[start:end], buf[end:right]]  # the match and around it: one alphabet
    if before < need:
        nl = _break_before(buf, left)
        if not nl:
            return False
        prev_end = left - nl
        prev_start = _run_left(buf, prev_end, _B64_LINE)
        prev = prev_end - prev_start
        if prev < max(_B64_WRAP_MIN, width) or (whole and prev != width):
            return False
        data.append(buf[prev_start:prev_end])
        if not _data_line(data[-1]):
            return False
        before += prev
    if after < need:
        nl = _break_after(buf, right)
        if not nl or width < _B64_WRAP_MIN:
            return False
        nxt_start = right + nl
        nxt = _run_right(buf, nxt_start, _B64_LINE) - nxt_start
        data.append(buf[nxt_start : nxt_start + nxt])
        if not 0 < nxt <= width or not _data_line(data[-1]):
            return False
        after += nxt
    return before >= need and after >= need and _one_alphabet(*data)


def _inside_base64_str(text: str, start: int, end: int) -> bool:
    """:func:`inside_base64` of a ``str`` (characters outside Latin-1 end a run, as in bytes)."""
    lo, hi = max(0, start - 4096), min(len(text), end + 4096)
    window = text[lo:hi].encode("latin-1", "replace")
    return inside_base64(window, start - lo, end - lo)


def _mixed_case_run(run: bytes) -> bool:
    """A run of a random base64url body: upper- and lower-case letters, and not CamelCase words."""
    return (
        _UPPER.search(run) is not None and _LOWER.search(run) is not None and not _CAMEL_WORDS.fullmatch(run)
    )


def _camel_identifier(run: bytes) -> bool:
    """CamelCase words and digits whose words average 4+ letters (``ProcessingPipelineStage2``):
    an identifier. Random text that happens to alternate case has shorter words (``Zq8TnWmXk2``)."""
    if not _CAMEL_WORDS.fullmatch(run):
        return False
    words = _CAMEL_WORD.findall(run)
    return bool(words) and sum(len(w) for w in words) >= _CAMEL_WORD_LETTERS * len(words)


def _key_body(body: bytes) -> bool:
    """A key-shaped body: a run of 16 or more letters and digits that looks random (see
    :func:`_random_value`) and is not a CamelCase identifier (:func:`_camel_identifier`), so
    hyphenated word runs (``sk-api-gateway-deployment-7f9c8d6b5-...``) and identifiers
    (``sk-ProcessingPipelineStageForTheIngestWorker``) are not keys. Lower-case hex counts: some
    providers issue ``sk-<32 hex>`` keys, which a digest (``sk-<md5>``) cannot be told apart from, so
    such ids are for ``worker.scrub.allow``.

    A random base64url body can have its runs split below 16 by ``-`` and ``_``, so two or more
    mixed-case runs of 8+ (not CamelCase words) with 20+ letters and digits together count too:
    of random 32-character bodies about 2% are still missed (10% without this rule), of 40-character
    ones about 0.3%, of 48-character ones almost none. Inject such keys as account credentials
    (exact canaries) to catch every echo."""
    if is_placeholder(body):
        return False
    if any(_random_value(run) and not _camel_identifier(run) for run in _ALNUM_RUN.findall(body)):
        return True
    mixed = [run for run in _SHORT_RUN.findall(body) if _mixed_case_run(run)]
    return len(mixed) >= 2 and sum(len(run) for run in mixed) >= _MIXED_RUNS_TOTAL


def _anthropic_body(body: bytes) -> bool:
    """The body after ``sk-ant-``: the ``<kind><2 digits>-`` structure (``api03-``, ``oat01-``), or,
    for an older or unknown shape, a key-shaped body (:func:`_key_body`), so slugs
    (``sk-ant-colony-optimization-...``) stay clean."""
    if is_placeholder(body):
        return False
    return _ANTHROPIC_KIND.match(body) is not None or _key_body(body)


def _random_value(value: bytes) -> bool:
    """A credential-shaped field value: letters and digits, or mixed-case letters; never an
    ``ALL_CAPS_WITH_UNDERSCORES`` placeholder (``YOUR_ACCESS_TOKEN_HERE``), a lower-case dotted or
    snake-case identifier (``config.oauth_refresh_token_path``) or a run of ``x``."""
    if is_placeholder(value):
        return False
    if _CAPS_PLACEHOLDER.fullmatch(value) or _LOWER_IDENTIFIER.fullmatch(value):
        return False
    upper, lower = _UPPER.search(value) is not None, _LOWER.search(value) is not None
    if _DIGIT.search(value) is not None:
        return upper or lower
    return upper and lower


DEFAULT_PATTERNS: tuple[TokenPattern, ...] = (
    TokenPattern(  # sk-ant-<kind><2 digits>-...: api03, oat01, admin01, ...; or a key-shaped body
        "anthropic-key",
        _LEFT_US + r"sk-ant-(?P<v>[A-Za-z0-9_-]{20,416})",
        anchors=("sk-ant-",),
        check=_anthropic_body,
        not_in_base64=True,
    ),
    TokenPattern(
        "openrouter-key",
        _LEFT_US + r"sk-or-v1-(?P<v>[A-Za-z0-9]{32,128})",
        anchors=("sk-or-v1-",),
        check=_not_placeholder,
        not_in_base64=True,
    ),
    TokenPattern(
        "openai-key",
        r"(?:"
        + _LEFT
        + r"sk-(?!ant-|or-v1-)(?:proj-|svcacct-|admin-)?|"
        + _LEFT_US
        + r"sk-(?:proj-|svcacct-|admin-))(?P<v>[A-Za-z0-9_-]{32,400})",
        anchors=("sk-",),
        check=_key_body,  # the body after sk- (and its proj-/svcacct-/admin- scope)
        not_in_base64=True,  # a wrapped base64url line can start with "sk-"
    ),
    TokenPattern(
        "google-oauth-access-token",
        r"ya29\.(?P<v>[A-Za-z0-9_-]{20,2048})",
        max_len=2100,
        anchors=("ya29.",),
        check=_not_placeholder,
    ),
    TokenPattern(  # the prefixes of these three (and gh?_) occur by chance in base64 data
        # (screenshots in a trajectory): a key starts a word (or follows "_") and, within base64,
        # is data (not_in_base64)
        "google-oauth-refresh-token",
        _LEFT_US + r"1//0(?P<v>[A-Za-z0-9_-]{30,512})",
        anchors=("1//0",),
        check=_not_placeholder,
        not_in_base64=True,
    ),
    TokenPattern(
        "google-api-key",
        _LEFT_US + r"AIza(?P<v>[0-9A-Za-z_-]{35})(?![A-Za-z0-9])",  # may end before "-" or "_" (a slug)
        anchors=("AIza",),
        check=_not_placeholder,
        not_in_base64=True,
    ),
    TokenPattern(
        "refresh-token-field",
        r"""["']?refresh_token["']?\s{0,8}[:=]\s{0,8}["']?(?P<v>[A-Za-z0-9._~+/=-]{16,2048})""",
        max_len=2100,
        anchors=("refresh_token",),
        lead=1,
        check=_random_value,
    ),
    TokenPattern(
        "aws-access-key-id",
        r"(?:(?<![A-Z0-9])|" + _ESCAPED + r")(?:AKIA|ASIA)(?P<v>[0-9A-Z]{16})(?![A-Z0-9])",
        anchors=("AKIA", "ASIA"),
        check=_aws_key_id,
        not_in_base64=True,
    ),
    TokenPattern(
        "github-token",
        _LEFT_US + r"(?:gh[pousr]_(?P<v>[A-Za-z0-9]{36,255})|github_pat_(?P<v_pat>[A-Za-z0-9_]{22,255}))",
        anchors=("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
        check=_not_placeholder,
        not_in_base64=True,
    ),
    TokenPattern(  # xoxb-, xoxp-, ... may follow "_" or "-" (SLACK_BOT_TOKEN_xoxb-..., a branch
        # Hotfix-xoxb-...): no word ends in them; xoxo- is a word ending (hugs-and-xoxo-...) and keeps
        # the strict boundary
        "slack-token",
        r"(?:" + _LEFT_US + r"xox[abcepsr]|" + _LEFT + r"xoxo)-(?P<v>(?=[0-9]{1,20}-)[A-Za-z0-9-]{10,250})",
        anchors=("xox",),
        check=_not_placeholder,
        not_in_base64=True,
    ),
    TokenPattern(
        "bearer-header",
        r"(?i:authorization)[\"']?\s{0,8}[:=]\s{0,8}[\"']?(?i:bearer)\s{1,8}(?P<v>[A-Za-z0-9._~+/-]{20,2048})",
        max_len=2100,
        anchors=("authorization",),
        anchors_ignore_case=True,
        check=_random_value,
    ),
)
"""Patterns that are essentially never benign in a trial's output (see :func:`is_placeholder` and
the per-pattern checks for the documented placeholders they skip)."""

_KEY_PREFIXES: tuple[bytes, ...] = tuple(
    dict.fromkeys(a.encode() for p in DEFAULT_PATTERNS if p.not_in_base64 for a in p.anchors)
)
"""The prefixes of the keys that are data inside base64: a neighbouring line that starts with one is
another key (a list of keys), not a line of base64 data (see :func:`_data_line`)."""

# a line break in a PEM block: raw, JSON-escaped, escaped twice (JSON inside JSON), or an HTML <br>
_PEM_NL = r"(?:\r?\n|\\r\\n|\\n|\\\\r\\\\n|\\\\n|<br[ \t]{0,4}/?>)"
# what may stand around a line break besides it: indentation (a YAML block scalar, a Markdown code
# block, a heredoc), the quotes and concatenation of a key written as string literals ("...\n" +,
# implicit concatenation, PHP's "."), escaped quotes and line continuations, and comment or quote
# markers (# // /* * > ; --); a backslash that starts a line break escaped twice (\\r, \\n) is
# that line break, not fill (possessive fill that took it hid a CRLF escaped twice)
_PEM_FILL = r"(?:[ \t\"'`+,.;#>*-]|//|/\*|\\(?=[\"'\r\n]|\\(?![rn])))"
_PEM_FILL_MAX = 128
"""Characters of :data:`_PEM_FILL` allowed around each line break of a PEM block."""
_PEM_FILLS = _PEM_FILL + "{0," + str(_PEM_FILL_MAX) + "}+"  # possessive: a long run costs one pass
# from the end of one PEM line to the start of the next: up to 4 line breaks (an escaped one inside
# a string literal and the raw one after it, blank lines), each with its fill
_PEM_GAP = r"(?:" + _PEM_FILLS + _PEM_NL + r"){1,4}+" + _PEM_FILLS
# a base64 body line: 24+ base64 characters that end the line (a line break, raw, escaped or <br>),
# end the body ("=" padding, the END marker's "-----", a closing quote) or end the buffer, so a word
# of prose after the header ("Paste your key here") is not a body
_PEM_BODY = r"[A-Za-z0-9+/]{24,}[ \t]*(?:[=\r\n\\\"'`<-]|\Z)"
_PEM_BREAK = re.compile(_PEM_NL.encode())
_PEM_RUN = re.compile(rb"[A-Za-z0-9+/]{24,}")
_PEM_HEADER_END = b"PRIVATE KEY-----"
_PEM_FILLED_MIN = 40
"""The shortest first body line of a PEM key whose header or body line has fill around the line
break between them (indentation, quotes, ``+``, comment markers): real keys wrap at 64, while a
header in a comment or a docstring is followed by a shorter word or example."""


def _pem_body(match: bytes) -> bool:
    """Whether the first body line of a private-key match (its last run of 24+ base64 characters)
    looks like base64 rather than a word or an identifier written after a header in code or docs:
    it holds a digit, ``+`` or ``/`` (random base64 lines of 64 almost always do; a
    ``ParsePrivateKeyFromEnvironmentVariable`` or a variable ``privateKeyBodyLoadedFromVault`` does
    not), it is not a CamelCase identifier (:func:`_camel_identifier`, also with a lower-case first
    letter), and when anything but the line break itself stands after the header or before the line
    (fill: indentation, quotes, ``+``, ``#``, ``*``, ``-``, ``>``) it is :data:`_PEM_FILLED_MIN`
    characters or more."""
    runs = list(_PEM_RUN.finditer(match))
    if not runs:
        return False
    body = runs[-1]
    start, line = body.start(), body.group(0)
    if start > 0 and match[start - 1 : start] == b"\\" and line[:1] in (b"n", b"r"):
        start, line = start + 1, line[1:]  # the n of an escaped line break (\n) before the line
    if _DIGIT.search(line) is None and b"+" not in line and b"/" not in line:
        return False
    if _camel_identifier(line) or _camel_identifier(line[:1].upper() + line[1:]):
        return False
    end = match.find(_PEM_HEADER_END)
    gap = match[end + len(_PEM_HEADER_END) : start] if end >= 0 else b""
    pieces = _PEM_BREAK.split(gap)
    fill = (pieces[0] + pieces[-1]).replace(b"\\", b"")  # (escape backslashes are not fill)
    return not fill or len(line) >= _PEM_FILLED_MIN


EXTENDED_PATTERNS: tuple[TokenPattern, ...] = (
    *DEFAULT_PATTERNS,
    TokenPattern(  # the header, then a base64 body line (line breaks between, raw, escaped or <br>,
        # with indentation, string-literal quotes and concatenation or comment markers, and RFC 1421
        # header lines), or a long base64 run after a space (the key joined onto one line), not prose
        # after the header
        "private-key",
        r"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY-----(?:(?:"
        + _PEM_GAP
        + r"[A-Za-z0-9-]{1,40}:[^\r\n\\<]{0,200}){0,4}+"
        + _PEM_GAP
        + _PEM_BODY
        + r"|[ \t]{1,8}[A-Za-z0-9+/]{40,})",
        max_len=5000,
        anchors=("-----BEGIN ",),
        check=_pem_body,
    ),
    TokenPattern(
        "jwt",
        r"eyJ[A-Za-z0-9_-]{10,2048}\.eyJ[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{10,1024}",
        max_len=7200,
        anchors=("eyJ",),
    ),
)
""":data:`DEFAULT_PATTERNS` plus PEM private keys and JWTs (``worker.scrub.patterns: extended``)."""

PATTERN_SETS: dict[str, tuple[TokenPattern, ...]] = {
    "default": DEFAULT_PATTERNS,
    "extended": EXTENDED_PATTERNS,
}
"""Named pattern sets for ``worker.scrub.patterns``."""


# ------------------------------------------------------------------------------- canary forms


def _b64_cores(raw: bytes) -> set[bytes]:
    """Base64 substrings that encode ``raw`` wherever it sits in a longer encoded byte stream."""
    cores: set[bytes] = set()
    n = len(raw)
    for shift in range(3):
        start = -(-8 * shift // 6)
        end = (8 * (shift + n)) // 6
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            core = encode(b"\x00" * shift + raw)[start:end]
            if len(core) >= 8:
                cores.add(core)
    return cores


def _json_forms(value: str) -> set[bytes]:
    """The value as it appears inside a JSON string, escaped once or twice (JSON in JSON), with
    and without ``\\uXXXX`` escapes for non-ASCII and with ``\\/`` for ``/``."""
    forms = set()
    for inner_ascii in (True, False):
        once = json.dumps(value, ensure_ascii=inner_ascii)[1:-1]
        forms.add(once.encode("utf-8"))
        forms.add(once.replace("/", "\\/").encode("utf-8"))
        for outer_ascii in (True, False):
            twice = json.dumps(json.dumps(value, ensure_ascii=inner_ascii), ensure_ascii=outer_ascii)
            forms.add(twice[3:-3].encode("utf-8"))
    return forms


CASE_INSENSITIVE_FORMS = frozenset({"hex", "case"})
"""Canary forms whose needles are lower case and match in any letter case."""


_WIDE_FORMS = (("utf16", ("utf-16-le", "utf-16-be")), ("utf32", ("utf-32-le", "utf-32-be")))
"""UTF-16 and UTF-32 encodings searched for every canary (without a byte order mark: the needle is
found after one too)."""

PCT_FORM = "pct"
"""The canary form found in a buffer after its ``%XX`` escapes are decoded (see :func:`pct_decode`);
it has no needle of its own: the raw needle is searched in the decoded buffer."""

_PCT_ESCAPE = re.compile(rb"%[0-9A-Fa-f]{2}")


def pct_decode(buf: bytes) -> bytes:
    """``buf`` with every ``%XX`` escape (either letter case) replaced by its byte; anything else,
    a stray ``%`` included, is kept as written."""
    return urllib.parse.unquote_to_bytes(buf)


def _pct_offset(buf: bytes, decoded_at: int) -> int:
    """The offset in ``buf`` of the byte at ``decoded_at`` in :func:`pct_decode` of ``buf``."""
    shift = 0
    for k, m in enumerate(_PCT_ESCAPE.finditer(buf)):
        if m.start() - 2 * k >= decoded_at:
            break
        shift = 2 * (k + 1)
    return decoded_at + shift


def _redact_pct(text: str, canaries: Sequence[Canary]) -> str:
    """``text`` with every span that :func:`pct_decode` turns into a canary form (any needle of
    :func:`canary_forms`, case-insensitive ones in any letter case) replaced by
    ``[REDACTED:<name>]``. Spans are taken left to right, the longest needle first at a position;
    the text after a replaced span is decoded again, so overlapping spans are not missed."""
    if "%" not in text or not canaries:
        return text
    needles: list[tuple[bytes, bytes, bool]] = []
    for canary in canaries:
        label = f"[REDACTED:{canary.name}]".encode("utf-8", "surrogatepass")
        for form, needle in canary_forms(canary):
            if needle:
                needles.append((needle, label, form in CASE_INSENSITIVE_FORMS))
    buf = text.encode("utf-8", "surrogatepass")
    out = bytearray()
    pos = 0
    while b"%" in buf[pos:]:
        rest = buf[pos:]
        decoded = pct_decode(rest)
        lowered = decoded.lower()
        best: tuple[int, int, bytes] | None = None
        for needle, label, ignore_case in needles:
            i = (lowered if ignore_case else decoded).find(needle)
            if i >= 0 and (best is None or i < best[0] or (i == best[0] and len(needle) > best[1])):
                best = (i, len(needle), label)
        if best is None:
            break
        i, n, label = best
        start, end = _pct_offset(rest, i), _pct_offset(rest, i + n)
        out += rest[:start] + label
        pos += end
    out += buf[pos:]
    try:
        return out.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:  # a span edge inside a raw multibyte character (a wide-form hit)
        return out.decode("utf-8", "replace")


def canary_forms(canary: Canary) -> list[tuple[str, bytes]]:
    """``(form, needle)`` pairs searched for one canary.

    ``form`` is ``raw`` (the exact value), ``json`` (JSON-escaped once or twice), ``base64``
    (standard and URL-safe alphabets at every alignment), ``hex`` (the UTF-8 bytes as hex digits, in
    any letter case), ``case`` (the value with its letters in any case, for example upper-cased),
    ``utf16`` or ``utf32`` (little- and big-endian). Needles of :data:`CASE_INSENSITIVE_FORMS` are
    lower case. The ``pct`` form (:data:`PCT_FORM`) has no needle: the scanner also searches the raw
    needle in each buffer with its ``%XX`` escapes decoded. The needles are derived from the secret
    value and must never be logged or stored.
    """
    value = canary.value.get_secret_value()
    raw = value.encode("utf-8")
    seen: set[bytes] = {raw}
    out: list[tuple[str, bytes]] = [("raw", raw)]
    for form, needles in (("json", _json_forms(value)), ("base64", _b64_cores(raw))):
        for needle in sorted(needles):
            if needle and needle not in seen:
                seen.add(needle)
                out.append((form, needle))
    out.append(("hex", raw.hex().encode("ascii")))
    if raw.lower() != raw.upper():  # the value has letters: also find it with their case changed
        out.append(("case", raw.lower()))
    for form, codecs in _WIDE_FORMS:
        for codec in codecs:
            needle = value.encode(codec)
            if needle not in seen:
                seen.add(needle)
                out.append((form, needle))
    return out


# ---------------------------------------------------------------------------------- scanning


_GZIP = b"\x1f\x8b"
_BZ2 = b"BZh"
_XZ = b"\xfd7zXZ\x00"
_ZSTD = b"\x28\xb5\x2f\xfd"
_ZIP = b"PK\x03\x04"


_DECOMPRESSORS: tuple[tuple[bytes, str, Callable[[BinaryIO], BinaryIO]], ...] = (
    (_GZIP, "gzip", lambda f: gzip.GzipFile(fileobj=f, mode="rb")),  # type: ignore[arg-type,return-value]
    (_BZ2, "bzip2", lambda f: bz2.BZ2File(f, "rb")),  # type: ignore[arg-type,return-value]
    (_XZ, "xz", lambda f: lzma.LZMAFile(f, "rb")),  # type: ignore[arg-type,return-value]  # noqa: SIM115
    (_ZSTD, "zstd", lambda f: pyzstd.ZstdFile(f, "rb")),  # type: ignore[arg-type,return-value]
)


class _ExpandLimit(Exception):
    pass


class _Budget:
    def __init__(self, limit: int) -> None:
        self.left = limit

    def take(self, n: int) -> None:
        self.left -= n
        if self.left < 0:
            raise _ExpandLimit


_DENSE_ANCHORS = 256
"""Anchor hits in one buffer after which a pattern scans the rest of the buffer in one regex pass."""

_RE2_CANARY_THRESHOLD = 64 << 10
"""Cumulative scanned bytes at which a scan with multiple canary needles compiles one RE2 Set."""

_RE2_MAX_MEM = 64 << 20
_RE2_META = frozenset(b"\\^$.|?*+()[]{}")

# Sound RE2 superset prefilters keyed by each built-in TokenPattern.regex. Every match of the
# pattern's full Python regex contains a match of its prefilter (with at most `pattern.lead` bytes
# before the prefilter start); RE2 hits are always verified by the exact Python regex and checks.
# Whitespace is spelled `_WS`, never `\s`: RE2's `\s` leaves out the vertical tab (0x0B) that
# Python's bytes `\s` matches, so a key after a `\v` would slip past the prefilter.
_WS = rb"[\t\n\x0b\f\r ]"
_BUILTIN_RE2_PREFILTERS: dict[str, bytes] = {
    p.regex: expr
    for p, expr in zip(
        EXTENDED_PATTERNS,
        (
            rb"sk-ant-[A-Za-z0-9_-]{20}",
            rb"sk-or-v1-[A-Za-z0-9]{32}",
            rb"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32}",
            rb"ya29\.[A-Za-z0-9_-]{20}",
            rb"1//0[A-Za-z0-9_-]{30}",
            rb"AIza[0-9A-Za-z_-]{35}",
            rb"""refresh_token["']?""" + _WS + rb"{0,8}[:=]" + _WS + rb"""{0,8}["']?[A-Za-z0-9._~+/=-]{16}""",
            rb"(?:AKIA|ASIA)[0-9A-Z]{16}",
            rb"(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22})",
            rb"xox[abcepsro]-[0-9]{1,20}-",
            rb"(?i:authorization)[\"']?"
            + _WS
            + rb"{0,8}[:=]"
            + _WS
            + rb"{0,8}[\"']?(?i:bearer)"
            + _WS
            + rb"{1,8}[A-Za-z0-9._~+/-]{20}",
            rb"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY-----",
            rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        ),
        strict=True,
    )
}


def _re2_options(*, case_sensitive: bool = True) -> Any:
    opts = _re2.Options()
    opts.encoding = _re2.Options.Encoding.LATIN1
    opts.log_errors = False
    opts.case_sensitive = case_sensitive
    opts.max_mem = _RE2_MAX_MEM
    return opts


def _re2_literal(needle: bytes) -> bytes:
    """RE2 byte-exact literal pattern with no raw control, non-ASCII or NUL bytes."""
    parts: list[bytes] = []
    for ch in needle:
        if ch in _RE2_META:
            parts.append(b"\\" + bytes([ch]))
        elif 0x20 <= ch <= 0x7E:
            parts.append(bytes([ch]))
        else:
            parts.append(f"\\x{ch:02x}".encode("ascii"))
    return b"".join(parts)


def _compile_re2_rx(expr: bytes, *, case_sensitive: bool = True) -> Any:
    if _re2 is None:
        return None
    try:
        return _re2.compile(expr, _re2_options(case_sensitive=case_sensitive))
    except Exception:
        return None


def _build_re2_set(items: Sequence[tuple[bytes, int]]) -> tuple[Any, tuple[int, ...]] | None:
    """Compile ``(expr, tag)`` entries into one RE2 SearchSet; returns ``(set, tag_by_index)`` or
    ``None`` when RE2 is unavailable or refuses the set."""
    if _re2 is None or not items:
        return None
    try:
        search_set = _re2.Set.SearchSet(_re2_options())
        tags: list[int] = []
        for expr, tag in items:
            idx = search_set.Add(expr)
            if idx < 0:
                return None
            tags.append(tag)
        search_set.Compile()
    except Exception:
        return None
    return search_set, tuple(tags)


def _build_pct_guard(needles: Sequence[_Needle]) -> Any:
    """Sound RE2 prefilter matching any ``%XX`` whose decoded byte appears in at least one raw
    canary needle. When it does not match ``buf``, no percent-encoded canary can appear in
    ``pct_decode(buf)`` without already matching raw in ``buf``."""
    if _re2 is None or not needles:
        return None
    alphabet: set[int] = set()
    for n in needles:
        alphabet.update(n.needle)
    if not alphabet:
        return None
    if len(alphabet) == 256:
        return _compile_re2_rx(rb"%[0-9A-Fa-f]{2}")
    by_hi: dict[int, list[int]] = {}
    for byte in sorted(alphabet):
        by_hi.setdefault(byte >> 4, []).append(byte & 0xF)
    branches: list[bytes] = []
    for hi, lows in by_hi.items():
        hi_ch = f"{hi:x}".encode("ascii")
        if len(lows) == 1:
            branches.append(hi_ch + f"{lows[0]:x}".encode("ascii"))
        else:
            lo_cls = b"".join(f"{lo:x}".encode("ascii") for lo in lows)
            branches.append(hi_ch + b"[" + lo_cls + b"]")
    return _compile_re2_rx(b"%(?:" + b"|".join(branches) + b")", case_sensitive=False)


def _value_groups(rx: re.Pattern[AnyStr]) -> tuple[str, ...]:
    """The groups that hold a pattern's value (``v``, ``v_<name>`` for alternatives)."""
    return tuple(name for name in rx.groupindex if name == "v" or name.startswith("v_"))


def _value(m: re.Match[AnyStr], groups: tuple[str, ...]) -> AnyStr:
    """The value of a match: the first of ``groups`` that matched, else the whole match."""
    for name in groups:
        found = m.group(name)
        if found is not None:
            return found
    return m.group(0)


def _allowed(allow: Sequence[re.Pattern[AnyStr]], whole: AnyStr, value: AnyStr) -> bool:
    """Whether an allow expression matches the whole match or its value (the token after a field
    name such as ``Authorization: Bearer ``, or a key's body), so an anchored ``^sk-test-`` covers
    the token in every context."""
    return any(a.search(whole) is not None or a.search(value) is not None for a in allow)


class _CompiledPattern:
    """A :class:`TokenPattern` compiled for bytes and tried at the occurrences of its anchors."""

    __slots__ = (
        "anchors",
        "check",
        "groups",
        "ignore_case",
        "lead",
        "not_in_base64",
        "re2_exprs",
        "re2_rx",
        "rule",
        "rx",
    )

    def __init__(self, pattern: TokenPattern) -> None:
        self.rule = f"regex:{pattern.name}"
        self.rx = re.compile(pattern.regex.encode("utf-8"))
        self.groups = _value_groups(self.rx)
        self.check = pattern.check
        self.not_in_base64 = pattern.not_in_base64
        self.ignore_case = pattern.anchors_ignore_case
        self.lead = max(0, pattern.lead)
        self.anchors = tuple(
            (a.lower() if self.ignore_case else a).encode("utf-8") for a in pattern.anchors if a
        )
        builtin_expr = _BUILTIN_RE2_PREFILTERS.get(pattern.regex)
        if builtin_expr is not None:
            self.re2_exprs: tuple[bytes, ...] = (builtin_expr,)
            self.re2_rx = _compile_re2_rx(builtin_expr)
        elif self.anchors:
            self.re2_exprs = tuple(
                (b"(?i:" + _re2_literal(a) + b")" if self.ignore_case else _re2_literal(a))
                for a in self.anchors
            )
            self.re2_rx = None
        else:
            self.re2_exprs = ()
            self.re2_rx = None

    def _accept(
        self, m: re.Match[bytes] | None, allow: Sequence[re.Pattern[bytes]], data: bool = True
    ) -> bool:
        if m is None:
            return False
        value = _value(m, self.groups)
        if self.check is not None and not self.check(value):
            return False
        if data and self.not_in_base64 and inside_base64(m.string, m.start(), m.end()):
            return False
        return not _allowed(allow, m.group(0), value)

    def _search(
        self, buf: bytes, start: int, allow: Sequence[re.Pattern[bytes]], data: bool = True
    ) -> int | None:
        for m in self.rx.finditer(buf, start):
            if self._accept(m, allow, data):
                return m.start()
        return None

    def first(
        self,
        buf: bytes,
        lowered: bytes | None,
        allow: Sequence[re.Pattern[bytes]],
        *,
        data: bool = True,
    ) -> int | None:
        """Offset of the first accepted match in ``buf`` (``lowered`` is ``buf.lower()`` when the
        anchors ignore case). ``data=False`` (a member path) never exempts a match as base64 data."""
        if not self.anchors:
            return self._search(buf, 0, allow, data)
        if self.re2_rx is not None:
            pos = 0
            hits = 0
            while (pm := self.re2_rx.search(buf, pos)) is not None:
                i = pm.start()
                hits += 1
                if hits > _DENSE_ANCHORS:
                    return self._search(buf, max(0, i - self.lead), allow, data)
                for start in range(max(0, i - self.lead), i + 1):
                    if self._accept(self.rx.match(buf, start), allow, data):
                        return start
                pos = i + 1
            return None
        hay = lowered if self.ignore_case and lowered is not None else buf
        best: int | None = None
        hits = 0
        for anchor in self.anchors:
            pos = 0
            while (i := hay.find(anchor, pos)) >= 0 and (best is None or i < best):
                hits += 1
                if hits > _DENSE_ANCHORS:
                    at = self._search(buf, max(0, i - self.lead), allow, data)
                    if at is not None:
                        best = at if best is None else min(best, at)
                    break
                for start in range(max(0, i - self.lead), i + 1):
                    if self._accept(self.rx.match(buf, start), allow, data):
                        best = start if best is None else min(best, start)
                        break
                else:
                    pos = i + 1
                    continue
                break
        return best


@dataclass(slots=True)
class _Needle:
    rule: str
    needle: bytes
    ignore_case: bool = False
    shadow: str | None = None  # a rule whose hit makes this one redundant (raw for case)


@dataclass(slots=True)
class _Matcher:
    needles: list[_Needle]
    patterns: list[_CompiledPattern]
    allow: list[re.Pattern[bytes]]
    overlap: int
    lower: bool  # some needle or anchor is case-insensitive: compute buf.lower() once per buffer
    should_stop: StopCheck | None = None  # asked between files and every chunk read (Stopped)
    decoded: list[_Needle] = field(default_factory=list)  # searched after pct_decode (canary pct)
    pattern_re2: tuple[Any, tuple[int, ...]] | None = None
    unanchored_patterns: tuple[int, ...] = ()
    combined_re2: tuple[Any, tuple[int, ...]] | None = None
    combined_tried: bool = False
    decoded_re2: tuple[Any, tuple[int, ...]] | None = None
    decoded_tried: bool = False
    pct_guard: Any = None
    pct_guard_tried: bool = False
    bytes_seen: int = 0

    def ensure_combined_re2(self) -> tuple[Any, tuple[int, ...]] | None:
        if self.combined_tried:
            return self.combined_re2
        self.combined_tried = True
        if _re2 is None:
            return None
        items: list[tuple[bytes, int]] = []
        n_needles = len(self.needles)
        for idx, n in enumerate(self.needles):
            expr = _re2_literal(n.needle)
            if n.ignore_case:
                expr = b"(?i:" + expr + b")"
            items.append((expr, idx))
        for p_idx, p in enumerate(self.patterns):
            tag = n_needles + p_idx
            for expr in p.re2_exprs:
                items.append((expr, tag))
        self.combined_re2 = _build_re2_set(items)
        return self.combined_re2

    def ensure_decoded_re2(self) -> tuple[Any, tuple[int, ...]] | None:
        if self.decoded_tried:
            return self.decoded_re2
        self.decoded_tried = True
        if _re2 is None or len(self.decoded) < 4:
            return None
        items = [(_re2_literal(n.needle), idx) for idx, n in enumerate(self.decoded)]
        self.decoded_re2 = _build_re2_set(items)
        return self.decoded_re2

    def ensure_pct_guard(self) -> Any:
        if self.pct_guard_tried:
            return self.pct_guard
        self.pct_guard_tried = True
        self.pct_guard = _build_pct_guard(self.decoded)
        return self.pct_guard


class CanaryScrubber:
    """Implements :class:`~nacra.core.interfaces.Scrubber`.

    ``patterns`` defaults to :data:`DEFAULT_PATTERNS`; pass :data:`EXTENDED_PATTERNS` (or your own
    tuple) to change what counts as a generic token. ``allow`` lists regular expressions: a token
    pattern match in which one of them matches (searched in the whole match and in its value, see
    :class:`TokenPattern`: every built-in prefixed pattern has one, the key's body) is not a finding
    (canary hits are never allowed).
    ``max_findings`` caps the report size (the report is never clean once anything is found).

    Each buffer is prefiltered in a single linear pass with RE2 (falling back to substring anchor
    searches when RE2 is unavailable), then verified with the exact canary search or pattern regex.
    """

    def __init__(
        self,
        *,
        patterns: Sequence[TokenPattern] = DEFAULT_PATTERNS,
        allow: Sequence[str] = (),
        chunk_size: int = 1 << 20,
        max_findings: int = 1000,
        max_expand_bytes: int = 256 << 20,
        scan_compressed: bool = True,
    ) -> None:
        self.patterns = tuple(patterns)
        self.allow = tuple(allow)
        self.chunk_size = max(4096, chunk_size)
        self.max_findings = max_findings
        self.max_expand_bytes = max_expand_bytes
        self.scan_compressed = scan_compressed
        self._compiled = [_CompiledPattern(p) for p in self.patterns]
        self._allow_bytes = [re.compile(a.encode("utf-8")) for a in self.allow]
        self._allow_str = [re.compile(a) for a in self.allow]
        self._str_patterns = [(p, re.compile(p.regex)) for p in self.patterns]
        self._pattern_overlap = max((p.max_len for p in self.patterns), default=1)
        self._lower_anchors = any(p.anchors_ignore_case and p.anchors for p in self.patterns)
        pat_items: list[tuple[bytes, int]] = []
        unanchored: list[int] = []
        for idx, cp in enumerate(self._compiled):
            if cp.re2_exprs:
                for expr in cp.re2_exprs:
                    pat_items.append((expr, idx))
            else:
                unanchored.append(idx)
        self._pattern_re2 = _build_re2_set(pat_items)
        self._unanchored_patterns = tuple(unanchored)

    # ------------------------------------------------------------------------------ public
    def scan(
        self,
        root: Path,
        canaries: Sequence[Canary],
        *,
        exclude: Sequence[str] = (),
        should_stop: StopCheck | None = None,
        sizes: Mapping[str, int] | None = None,
    ) -> ScrubReport:
        """Scan every regular file under ``root`` except ``exclude`` globs (symlinks are not followed).

        ``should_stop`` is asked between files and after every chunk read (``chunk_size``, also
        inside nested archives): once it returns true the scan raises :class:`Stopped` (it has no
        report), so a cancelled attempt does not wait for a large output to be read through.

        No file is read past its size: ``sizes`` (path relative to ``root`` -> size; the worker
        passes the stamp it took when it checked ``worker.output_max_bytes``) when given, else the
        size this scan's walk saw. A file that holds more bytes than that (a writer the trial left
        behind), or that is missing from ``sizes`` or has another size there, ends the scan with
        :class:`OutputChanged` after at most its size and one byte were read (round 11, C03)."""
        matcher = self._matcher(canaries)
        matcher.should_stop = should_stop
        tree = scan_tree(Path(root), exclude)
        findings: list[ScrubFinding] = []
        scanned_files = 0
        scanned_bytes = 0
        excluded = list(tree.excluded)
        secret_paths: dict[str, str] = {}  # real path -> placeholder

        def placeholder(path: str) -> str:
            return secret_paths.setdefault(path, f"<path #{len(secret_paths) + 1}>")

        for path in [*(m.path for m in tree.files), *(m.path for m in tree.invalid), *excluded]:
            for rule in self._path_rules(path, matcher):
                findings.append(ScrubFinding(path=placeholder(path), rule=rule, offset=None))
        excluded = [secret_paths.get(p, p) for p in excluded]
        bounds = [(m, member_bound(m, root, sizes)) for m in [*tree.files, *tree.invalid]]
        for member, bound in bounds:
            check_stop(should_stop)
            try:
                scanned_bytes += self._scan_file(member, bound, matcher, findings)
            except FileNotFoundError:
                continue
            except OSError:
                # A file that cannot be read cannot be cleared: quarantine rather than guess.
                findings.append(ScrubFinding(path=member.path, rule="scan:unreadable", offset=None))
                continue
            scanned_files += 1
        # No finding may carry a secret in its path (a member's, or an archive member's name).
        findings = [
            f.model_copy(update={"path": placeholder(f.path)}) if self._path_rules(f.path, matcher) else f
            for f in findings
        ]
        findings.sort(key=lambda f: (f.path, f.rule, f.offset or 0))
        return ScrubReport(
            clean=not findings,
            findings=findings[: self.max_findings],
            scanned_files=scanned_files,
            scanned_bytes=scanned_bytes,
            excluded=excluded,
        )

    def scan_bytes(
        self, data: bytes, canaries: Sequence[Canary], *, path: str = "<bytes>"
    ) -> list[ScrubFinding]:
        """Findings in an in-memory buffer (for example an RPC transcript before it is written)."""
        matcher = self._matcher(canaries)
        findings: list[ScrubFinding] = []
        self._scan_buffer(data, 0, path, matcher, set(), findings)
        return findings

    def redact(self, text: str, canaries: Sequence[Canary]) -> str:
        """Replace every canary form with ``[REDACTED:<name>]`` and every token pattern match with
        ``[REDACTED:<pattern>]``.

        Canary forms are also found percent-encoded (the ``pct`` form the scanner reports, with
        ``%XX`` escapes in either letter case, mixed with plain characters or not): the whole encoded
        span is replaced (round 10, C01)."""
        replacements: list[tuple[str, str, bool]] = []
        for canary in canaries:
            for form, needle in canary_forms(canary):
                try:
                    replacements.append(
                        (needle.decode("utf-8"), f"[REDACTED:{canary.name}]", form in CASE_INSENSITIVE_FORMS)
                    )
                except UnicodeDecodeError:
                    continue
        for needle, label, ignore_case in sorted(replacements, key=lambda r: (-len(r[0]), r[2])):
            if ignore_case:
                text = re.sub(re.escape(needle), lambda _m, label=label: label, text, flags=re.IGNORECASE)
            else:
                text = text.replace(needle, label)
        text = _redact_pct(text, canaries)
        for pattern, rx in self._str_patterns:
            text = rx.sub(lambda m, pattern=pattern: self._redacted(pattern, m), text)
        return text

    # ---------------------------------------------------------------------------- internals
    def _redacted(self, pattern: TokenPattern, m: re.Match[str]) -> str:
        value = _value(m, _value_groups(m.re))
        if pattern.check is not None and not pattern.check(value.encode("utf-8", "surrogateescape")):
            return m.group(0)
        if pattern.not_in_base64 and _inside_base64_str(m.string, m.start(), m.end()):
            return m.group(0)
        if _allowed(self._allow_str, m.group(0), value):
            return m.group(0)
        return f"[REDACTED:{pattern.name}]"

    def _path_rules(self, path: str, matcher: _Matcher) -> list[str]:
        """Rules whose needle or pattern occurs in a member path (``...:path``). A path is never
        base64 data: a key between two long directory names is still a finding."""
        raw = path.encode("utf-8", "surrogateescape")
        lowered = raw.lower()
        rules = [f"{n.rule}:path" for n in matcher.needles if n.needle in (lowered if n.ignore_case else raw)]
        if matcher.decoded and b"%" in raw:
            decoded = pct_decode(raw)
            rules += [
                f"{n.rule}:path" for n in matcher.decoded if n.needle in decoded and n.needle not in raw
            ]
        rules += [
            f"{p.rule}:path"
            for p in matcher.patterns
            if p.first(raw, lowered, matcher.allow, data=False) is not None
        ]
        return sorted(set(rules))

    def _matcher(self, canaries: Iterable[Canary]) -> _Matcher:
        needles: list[_Needle] = []
        decoded: list[_Needle] = []
        for canary in canaries:
            raw_rule = f"canary:{canary.name}:raw"
            for form, needle in canary_forms(canary):
                ignore_case = form in CASE_INSENSITIVE_FORMS
                shadow = raw_rule if form == "case" else None
                needles.append(_Needle(f"canary:{canary.name}:{form}", needle, ignore_case, shadow))
                if form == "raw":
                    decoded.append(_Needle(f"canary:{canary.name}:{PCT_FORM}", needle, False, raw_rule))
        longest = max((len(n.needle) for n in needles), default=1)
        # A percent-encoded value is up to three times as long as written: keep that much overlap.
        longest = max(longest, *(3 * len(n.needle) for n in decoded), 1)
        lower = self._lower_anchors or any(n.ignore_case for n in needles)
        return _Matcher(
            needles,
            self._compiled,
            self._allow_bytes,
            max(longest, self._pattern_overlap) - 1,
            lower,
            decoded=decoded,
            pattern_re2=self._pattern_re2,
            unanchored_patterns=self._unanchored_patterns,
        )

    def _scan_file(
        self, member: TreeFile, bound: int, matcher: _Matcher, findings: list[ScrubFinding]
    ) -> int:
        """Scan the first ``bound`` bytes of ``member`` (raw, then as an archive); raise
        :class:`OutputChanged` when the file holds more."""
        with os.fdopen(open_nofollow(member.abspath), "rb") as raw, BoundedFile(raw, bound) as f:
            scanned = self._scan_stream(f, member.path, matcher, findings)  # type: ignore[arg-type]
            if f.over:
                raise OutputChanged(member.path, f"more than its {bound} bytes")
            if self.scan_compressed:
                f.seek(0)
                self._scan_nested(f, member.path, matcher, findings)  # type: ignore[arg-type]
        return scanned

    def _scan_stream(
        self,
        f: BinaryIO,
        path: str,
        matcher: _Matcher,
        findings: list[ScrubFinding],
        budget: _Budget | None = None,
    ) -> int:
        found: set[str] = set()  # rules already reported for this path
        tail = b""
        pos = 0
        while True:
            chunk = f.read(self.chunk_size)
            if not chunk:
                break
            check_stop(matcher.should_stop)
            if budget is not None:
                budget.take(len(chunk))
            buf = tail + chunk
            self._scan_buffer(buf, pos - len(tail), path, matcher, found, findings)
            pos += len(chunk)
            tail = buf[-matcher.overlap :] if matcher.overlap else b""
        return pos

    def _scan_buffer(
        self,
        buf: bytes,
        base: int,
        path: str,
        matcher: _Matcher,
        found: set[str],
        findings: list[ScrubFinding],
    ) -> None:
        lowered: bytes | None = None

        def get_lowered() -> bytes:
            nonlocal lowered
            if lowered is None:
                lowered = buf.lower()
            return lowered

        matcher.bytes_seen += len(buf)
        combined = (
            matcher.ensure_combined_re2()
            if len(matcher.needles) >= 4 and matcher.bytes_seen >= _RE2_CANARY_THRESHOLD
            else None
        )
        if combined is not None:
            search_set, tags = combined
            n_needles = len(matcher.needles)
            raw_hits = search_set.Match(buf)
            needle_hits: set[int] = set()
            pattern_hits: set[int] = set(matcher.unanchored_patterns)
            if raw_hits:
                for hit in raw_hits:
                    tag = tags[hit]
                    if tag < n_needles:
                        needle_hits.add(tag)
                    else:
                        pattern_hits.add(tag - n_needles)
            for idx in sorted(needle_hits):
                n = matcher.needles[idx]
                if n.rule in found or (n.shadow is not None and n.shadow in found):
                    continue
                i = (get_lowered() if n.ignore_case else buf).find(n.needle)
                if i >= 0:
                    found.add(n.rule)
                    findings.append(ScrubFinding(path=path, rule=n.rule, offset=base + i))
            for p_idx in sorted(pattern_hits):
                p = matcher.patterns[p_idx]
                if p.rule in found:
                    continue
                at = p.first(
                    buf, get_lowered() if p.ignore_case and p.re2_rx is None else None, matcher.allow
                )
                if at is not None:
                    found.add(p.rule)
                    findings.append(ScrubFinding(path=path, rule=p.rule, offset=base + at))
        else:
            for n in matcher.needles:
                if n.rule in found or (n.shadow is not None and n.shadow in found):
                    continue
                i = (get_lowered() if n.ignore_case else buf).find(n.needle)
                if i >= 0:
                    found.add(n.rule)
                    findings.append(ScrubFinding(path=path, rule=n.rule, offset=base + i))
            if matcher.pattern_re2 is not None:
                pat_set, pat_tags = matcher.pattern_re2
                pat_raw_hits = pat_set.Match(buf)
                pat_indices = set(matcher.unanchored_patterns)
                if pat_raw_hits:
                    for hit in pat_raw_hits:
                        pat_indices.add(pat_tags[hit])
                for p_idx in sorted(pat_indices):
                    p = matcher.patterns[p_idx]
                    if p.rule in found:
                        continue
                    at = p.first(
                        buf, get_lowered() if p.ignore_case and p.re2_rx is None else None, matcher.allow
                    )
                    if at is not None:
                        found.add(p.rule)
                        findings.append(ScrubFinding(path=path, rule=p.rule, offset=base + at))
            else:
                for p in matcher.patterns:
                    if p.rule in found:
                        continue
                    at = p.first(buf, get_lowered() if p.ignore_case else None, matcher.allow)
                    if at is not None:
                        found.add(p.rule)
                        findings.append(ScrubFinding(path=path, rule=p.rule, offset=base + at))

        pending = [n for n in matcher.decoded if n.rule not in found and n.shadow not in found]
        if pending and b"%" in buf:
            pct_guard = matcher.ensure_pct_guard()
            if pct_guard is None or pct_guard.search(buf) is not None:
                decoded = pct_decode(buf)
                dec_re2 = matcher.ensure_decoded_re2()
                if dec_re2 is not None:
                    dec_set, dec_tags = dec_re2
                    dec_hits = dec_set.Match(decoded)
                    if dec_hits:
                        for idx in sorted({dec_tags[h] for h in dec_hits}):
                            n = matcher.decoded[idx]
                            if n.rule in found or (n.shadow is not None and n.shadow in found):
                                continue
                            i = decoded.find(n.needle)
                            if i >= 0:
                                found.add(n.rule)
                                findings.append(
                                    ScrubFinding(path=path, rule=n.rule, offset=base + _pct_offset(buf, i))
                                )
                else:
                    for n in pending:
                        i = decoded.find(n.needle)
                        if i >= 0:
                            found.add(n.rule)
                            findings.append(
                                ScrubFinding(path=path, rule=n.rule, offset=base + _pct_offset(buf, i))
                            )

    def _scan_nested(self, f: BinaryIO, path: str, matcher: _Matcher, findings: list[ScrubFinding]) -> None:
        magic = f.read(6)
        f.seek(0)
        budget = _Budget(self.max_expand_bytes)
        try:
            if magic.startswith(_ZIP):
                with zipfile.ZipFile(f) as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        with zf.open(info) as member:
                            self._scan_stream(member, f"{path}!{info.filename}", matcher, findings, budget)
                return
            for prefix, label, opener in _DECOMPRESSORS:
                if magic.startswith(prefix):
                    with opener(f) as stream:
                        self._scan_stream(stream, f"{path}!{label}", matcher, findings, budget)
                    return
        except _ExpandLimit:
            findings.append(ScrubFinding(path=path, rule="scan:expand-limit", offset=None))
        except (OSError, EOFError, ValueError, lzma.LZMAError, zipfile.BadZipFile, pyzstd.ZstdError):
            return  # not actually compressed, or corrupt: the raw bytes were scanned already
