from __future__ import annotations

import base64
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import random
import re
import urllib.parse
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest
import pyzstd
from pydantic import SecretStr

from nacra.core.interfaces import Scrubber
from nacra.core.secrets import Canary
from nacra.store.scrub import EXTENDED_PATTERNS, CanaryScrubber, canary_forms

MakeTrialDir = Callable[..., Path]

SECRET = "sk-test-FAKE-0123456789abcdef/+=xyz"
CANARY = Canary(name="account:alice-key:env:OPENAI_API_KEY", value=SecretStr(SECRET))


def _rules(report) -> set[str]:  # type: ignore[no-untyped-def]
    return {f.rule for f in report.findings}


@pytest.fixture
def scrubber() -> CanaryScrubber:
    return CanaryScrubber()


def test_implements_protocol(scrubber: CanaryScrubber) -> None:
    assert isinstance(scrubber, Scrubber)


def test_clean_directory(scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir) -> None:
    root = make_trial_dir()
    report = scrubber.scan(root, [CANARY])
    assert report.clean and report.findings == []
    assert report.scanned_files == 9 and report.scanned_bytes > 0


@pytest.mark.parametrize(
    ("content", "form"),
    [
        (f"leaked: {SECRET} end".encode(), "raw"),
        (json.dumps({"key": SECRET}).encode(), "raw"),
        (json.dumps({"k": SECRET}).replace("/", "\\/").encode(), "json"),
        (json.dumps({"k": json.dumps({"inner": SECRET})}).encode(), "raw"),  # nothing to escape
        (b"Basic " + base64.b64encode(SECRET.encode()), "base64"),
        (base64.b64encode(b"x" + SECRET.encode() + b"tail"), "base64"),
        (base64.b64encode(b"xy:" + SECRET.encode()), "base64"),
        (base64.urlsafe_b64encode(b"user:" + SECRET.encode()), "base64"),
    ],
)
def test_canary_forms_are_found(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir, content: bytes, form: str
) -> None:
    root = make_trial_dir(files={"output/agent/log.txt": content})
    report = scrubber.scan(root, [CANARY])
    assert not report.clean
    assert f"canary:{CANARY.name}:{form}" in _rules(report)
    hit = next(f for f in report.findings if f.rule.startswith("canary:"))
    assert hit.path == "output/agent/log.txt" and hit.offset is not None
    # findings never carry the value
    assert SECRET not in report.model_dump_json()


def test_json_escaped_non_ascii_canary(scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir) -> None:
    canary = Canary(name="file:token", value=SecretStr('päss"word-FAKE-123'))
    escaped = json.dumps({"v": canary.value.get_secret_value()})  # escapes the umlaut and the quote
    twice = json.dumps({"outer": json.dumps({"v": canary.value.get_secret_value()}, ensure_ascii=False)})
    root = make_trial_dir(files={"output/x.json": escaped.encode(), "output/y.json": twice.encode()})
    report = scrubber.scan(root, [canary])
    assert {(f.path, f.rule) for f in report.findings} == {
        ("output/x.json", f"canary:{canary.name}:json"),
        ("output/y.json", f"canary:{canary.name}:json"),
    }
    forms = {f for f, _ in canary_forms(canary)}
    assert forms == {"raw", "json", "base64", "hex", "case", "utf16", "utf32"}


@pytest.mark.parametrize(
    ("encode", "form"),
    [
        (lambda t: t.encode("utf-16-le"), "utf16"),
        (lambda t: t.encode("utf-16"), "utf16"),  # with a byte order mark
        (lambda t: t.encode("utf-16-be"), "utf16"),
        (lambda t: t.encode("utf-32-le"), "utf32"),
        (lambda t: t.encode("utf-32"), "utf32"),
        (lambda t: t.replace("-", "%2D").encode(), "pct"),
        (lambda t: t.replace("-", "%2d").encode(), "pct"),
        (lambda t: "".join(f"%{b:02X}" for b in t.encode()).encode(), "pct"),
    ],
)
def test_canary_utf16_utf32_and_percent_forms_are_found(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir, encode: Callable[[str], bytes], form: str
) -> None:
    """R9-ST-3: INTERFACES tells users to inject keys as canaries so UTF-16 and percent-encoded
    echoes are found: the canary search covers those forms."""
    key = "sk-ant-api03-FAKE" + "x9Qz" * 10
    canary = Canary(name="account:lab:env:ANTHROPIC_API_KEY", value=SecretStr(key))
    text = f"note=1&KEY={key}&x=%41\n"
    root = make_trial_dir(files={"output/log.txt": b"pad %zz " + encode(text)})
    report = scrubber.scan(root, [canary])
    rules = _rules(report)
    assert f"canary:{canary.name}:{form}" in rules
    assert f"canary:{canary.name}:raw" not in rules
    if form == "pct":
        hit = next(f for f in report.findings if f.rule.endswith(":pct"))
        data = (root / "output/log.txt").read_bytes()
        assert data[hit.offset :].startswith(encode(key)[:3])  # the offset is in the file as written
    assert key not in report.model_dump_json()


def test_unrelated_utf16_and_percent_text_is_clean(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir
) -> None:
    text = "query=a%20b%2Dc&path=%2Fhome%2Fuser plain text sk-ant-api03 nothing here\n"
    root = make_trial_dir(
        files={
            "output/a.txt": text.encode("utf-16"),
            "output/b.txt": text.encode(),
            "output/c.txt": text.encode("utf-32"),
        }
    )
    assert scrubber.scan(root, [CANARY]).clean


def test_percent_encoded_canary_across_chunk_boundary(make_trial_dir: MakeTrialDir) -> None:
    scrubber = CanaryScrubber(chunk_size=4096)
    encoded = "".join(f"%{b:02x}" for b in SECRET.encode()).encode()
    for pad in (4096 - 5, 4096 - len(encoded) // 2, 10):
        root = make_trial_dir(f"p{pad}", files={"output/big.log": b"." * pad + encoded + b"." * 9000})
        hits = [f for f in scrubber.scan(root, [CANARY]).findings if f.rule.endswith(":pct")]
        assert hits and hits[0].offset == pad


def test_percent_encoded_canary_in_a_member_path(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir
) -> None:
    name = urllib.parse.quote(SECRET, safe="")  # "/" and "+" escaped, "-" as written
    root = make_trial_dir(files={f"output/{name}.txt": b"ok"})
    report = scrubber.scan(root, [CANARY])
    assert f"canary:{CANARY.name}:pct:path" in _rules(report)
    assert name not in report.model_dump_json()


def test_offset_is_exact_and_chunk_boundaries(make_trial_dir: MakeTrialDir) -> None:
    scrubber = CanaryScrubber(chunk_size=4096)
    for pad in (4096 - 5, 4096 * 3 - 17, 10):
        root = make_trial_dir(f"b{pad}", files={"output/big.log": b"." * pad + SECRET.encode() + b"." * 9000})
        report = scrubber.scan(root, [CANARY])
        raw = [f for f in report.findings if f.rule.endswith(":raw")]
        assert raw and raw[0].offset == pad


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("key=sk-ant-api03-" + "A" * 40, "regex:anthropic-key"),
        ("OPENAI=sk-proj-" + "bQ7xW2" * 8, "regex:openai-key"),
        ("sk-or-v1-" + "c" * 64, "regex:openrouter-key"),
        ("Authorization: Bearer ya29." + "d" * 60, "regex:google-oauth-access-token"),
        ('{"refresh_token": "1//0' + "e" * 40 + '"}', "regex:refresh-token-field"),
        ("aws AKIA" + "FAKEFAKEFAKEFAKE" + " id", "regex:aws-access-key-id"),
        ("ghp_" + "f" * 36, "regex:github-token"),
        ("xoxb-" + "1234567890-abcdef", "regex:slack-token"),
        ("AIza" + "g" * 35, "regex:google-api-key"),
        ("authorization: Bearer " + "hQ7" * 10, "regex:bearer-header"),
        ("Authorization: Bearer " + "0f3a9c" * 6, "regex:bearer-header"),
        ("refresh_token=def50200" + "a1b2c3d4" * 4, "regex:refresh-token-field"),
        ("xoxp-1234567890-987654321-AbCdEf0123", "regex:slack-token"),
        ("key: AKIA" + "Z4QW7RT2YP5LMN3K", "regex:aws-access-key-id"),
    ],
)
def test_token_patterns(scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir, text: str, rule: str) -> None:
    root = make_trial_dir(files={"adapter/transcript.jsonl": text.encode()})
    report = scrubber.scan(root, [])
    assert rule in _rules(report)
    assert text not in report.model_dump_json()


def test_anthropic_key_is_not_double_reported(scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir) -> None:
    root = make_trial_dir(files={"output/a.txt": ("sk-ant-oat01-" + "Z" * 60).encode()})
    assert _rules(scrubber.scan(root, [])) == {"regex:anthropic-key"}


def test_extended_patterns_are_opt_in(make_trial_dir: MakeTrialDir) -> None:
    body = b"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"
    pem = b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + body + b"\n-----END OPENSSH PRIVATE KEY-----\n"
    root = make_trial_dir(files={"output/id_ed25519": pem})
    assert CanaryScrubber().scan(root, []).clean
    assert "regex:private-key" in _rules(CanaryScrubber(patterns=EXTENDED_PATTERNS).scan(root, []))


def test_excluded_paths_and_symlinks_are_not_scanned(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir, tmp_path: Path
) -> None:
    tmpfs = tmp_path / "tmpfs"
    tmpfs.mkdir()
    (tmpfs / "auth.json").write_text(json.dumps({"api_key": SECRET}))
    root = make_trial_dir(files={"output/.codex/auth.json": SECRET.encode()})
    (root / "output" / "auth-link.json").symlink_to(tmpfs / "auth.json")
    report = scrubber.scan(root, [CANARY], exclude=["output/.codex"])
    assert report.clean
    assert report.excluded == ["output/.codex/"]
    abs_report = scrubber.scan(root, [CANARY], exclude=[str(root / "output" / ".codex") + "/*"])
    assert abs_report.clean
    assert not scrubber.scan(root, [CANARY]).clean


def test_files_with_unusual_names_are_still_scanned(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir
) -> None:
    root = make_trial_dir(files={"output/we\\ird.txt": SECRET.encode()})
    assert not scrubber.scan(root, [CANARY]).clean


@pytest.mark.parametrize(
    ("name", "pack"),
    [
        ("log.gz", gzip.compress),
        ("log.bz2", bz2.compress),
        ("log.xz", lzma.compress),
        ("log.zst", pyzstd.compress),
    ],
)
def test_compressed_files_are_scanned(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir, name: str, pack: Callable[[bytes], bytes]
) -> None:
    root = make_trial_dir(files={f"output/{name}": pack(b"line\n" * 1000 + SECRET.encode())})
    report = scrubber.scan(root, [CANARY])
    assert any(f.path.startswith(f"output/{name}!") for f in report.findings)


def test_zip_members_are_scanned(scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("clean.txt", "nothing")
        zf.writestr("logs/agent.json", json.dumps({"k": SECRET}))
    root = make_trial_dir(files={"output/artifacts.zip": buf.getvalue()})
    paths = {f.path for f in scrubber.scan(root, [CANARY]).findings}
    assert "output/artifacts.zip!logs/agent.json" in paths


def test_expand_limit_quarantines(make_trial_dir: MakeTrialDir) -> None:
    scrubber = CanaryScrubber(max_expand_bytes=10_000)
    root = make_trial_dir(files={"output/bomb.gz": gzip.compress(b"\x00" * 1_000_000)})
    report = scrubber.scan(root, [])
    assert "scan:expand-limit" in _rules(report)
    assert CanaryScrubber(scan_compressed=False).scan(root, []).clean


def test_corrupt_compressed_file_is_scanned_raw_only(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir
) -> None:
    root = make_trial_dir(files={"output/fake.gz": b"\x1f\x8bnot really gzip"})
    assert scrubber.scan(root, [CANARY]).clean


def test_scan_bytes_and_redact(scrubber: CanaryScrubber) -> None:
    data = f"stderr: token {SECRET} and sk-ant-api03-{'Q' * 30}".encode()
    rules = {f.rule for f in scrubber.scan_bytes(data, [CANARY])}
    assert {f"canary:{CANARY.name}:raw", "regex:anthropic-key"} <= rules
    text = (
        "err " + SECRET + " b64=" + base64.b64encode(SECRET.encode()).decode() + " sk-ant-api03-" + "Q" * 30
    )
    redacted = scrubber.redact(text, [CANARY])
    assert SECRET not in redacted
    assert base64.b64encode(SECRET.encode()).decode()[:-4] not in redacted
    assert "sk-ant-api03-" not in redacted
    assert f"[REDACTED:{CANARY.name}]" in redacted and "[REDACTED:anthropic-key]" in redacted


def test_max_findings_caps_the_report(make_trial_dir: MakeTrialDir) -> None:
    files = {f"output/f{i}.txt": SECRET.encode() for i in range(20)}
    root = make_trial_dir(files=files)
    report = CanaryScrubber(max_findings=5).scan(root, [CANARY])
    assert not report.clean and len(report.findings) == 5


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
def test_unreadable_file_quarantines(scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir) -> None:
    root = make_trial_dir(files={"output/locked.txt": b"cannot read me"})
    locked = root / "output" / "locked.txt"
    locked.chmod(0)
    try:
        report = scrubber.scan(root, [CANARY])
    finally:
        locked.chmod(0o644)
    assert [(f.path, f.rule) for f in report.findings] == [("output/locked.txt", "scan:unreadable")]


def test_credentials_in_member_paths_are_found_and_never_reported(tmp_path: Path) -> None:
    value = "sk-test-FAKE-fname-0123456789abcdef"
    root = tmp_path / "spool"
    (root / "output" / f"dir-{value}").mkdir(parents=True)
    (root / "output" / f"cache-{value}.json").write_text("{}")
    (root / "output" / f"dir-{value}" / "x.txt").write_text("harmless")
    (root / "output" / "sk-ant-api03-FAKEFAKEFAKEFAKEFAKEFAKEFAKE.log").write_text("ok")
    (root / "creds").mkdir()
    (root / "creds" / f"{value}.bin").write_text("excluded content")
    canary = Canary(name="account:a:env:X", value=SecretStr(value))
    report = CanaryScrubber().scan(root, [canary], exclude=["creds"])
    assert not report.clean
    rules = _rules(report)
    assert "canary:account:a:env:X:raw:path" in rules and "regex:anthropic-key:path" in rules
    dumped = report.model_dump_json()
    assert value not in dumped and "sk-ant-api03" not in dumped  # placeholders, never the path
    assert all(f.path.startswith("<path #") for f in report.findings)


def test_a_clean_tree_has_no_path_findings(scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir) -> None:
    assert scrubber.scan(make_trial_dir(), [CANARY]).clean


# ------------------------------------------------------------------------- benign text, transforms

# Benign samples that the earlier patterns quarantined (no left boundary, placeholders, doc examples).
BENIGN = {
    "pip_log": "Collecting flask-sqlalchemy-migrations-helper-utilities==1.0.3\n"
    "Successfully installed flask-sqlalchemy-migrations-helper-utilities-1.0.3\n",
    "k8s_pod": "task-scheduler-deployment-7f9c8d6b5-xk2lpq9wzr    1/1     Running   0   3d\n",
    "url_slug": "See https://blog.example.org/posts/how-to-ask-good-questions-on-forums-and-get-answers\n",
    "risk_ant": "We compared it with the risk-ant-colony-optimization-heuristic-variant baseline.\n",
    "oauth_code": "creds = Credentials(token=None, refresh_token=config.oauth_refresh_token_path)\n",
    "readme_bearer": 'curl -H "Authorization: Bearer YOUR_ACCESS_TOKEN_HERE" https://api.example.org/v1\n',
    "xoxo": "Tickets for xoxo-festival-portland-2026 are on sale now.\n",
    "aws_doc_example": "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
    "placeholders": "OPENAI_API_KEY=sk-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\nid=AKIAXXXXXXXXXXXXXXXX\n",
    "prose": "commit 3f9a2c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39 uuid=7d444840-9dc0-11d1-b245-5ffdce74fad2\n",
}


def _b64url_blob_with_sk() -> bytes:
    """A base64url artifact in which ``sk-`` occurs by chance inside the encoded run."""
    body = base64.urlsafe_b64encode(bytes(range(256)) * 64).rstrip(b"=")
    return b'{"artifact": "' + body[:5000] + b"Xsk-" + body[5000:5060] + body[5060:] + b'"}'


@pytest.mark.parametrize("name", sorted(BENIGN))
def test_benign_text_is_not_a_finding(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir, name: str
) -> None:
    root = make_trial_dir(files={"output/notes.txt": BENIGN[name].encode()})
    assert scrubber.scan(root, []).clean, _rules(scrubber.scan(root, []))


def test_benign_base64url_blob_is_not_a_finding(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir
) -> None:
    root = make_trial_dir(files={"output/blob.json": _b64url_blob_with_sk()})
    assert scrubber.scan(root, []).clean


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("key=sk-ant-api03-FAKE0123456789abcdefFAKEFAKE-TESTONLY", "regex:anthropic-key"),
        ('"sk-proj-' + "Ab3dE5" * 8 + '"', "regex:openai-key"),
        ("token ghp_FAKE0123456789abcdefghij0123456789AB", "regex:github-token"),
        ("id AKIAFAKEEXAMPLE00000 here", "regex:aws-access-key-id"),
        ('{"refresh_token": "1//0' + "e" * 40 + '"}', "regex:google-oauth-refresh-token"),
        (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJGQUtFIn0.c2lnbmF0dXJl",
            "regex:bearer-header",
        ),
        ("REFRESH: refresh_token: 'Zq8TnWmXk2PvRb7YsLc4'", "regex:refresh-token-field"),
    ],
)
def test_real_shaped_tokens_are_still_found(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir, text: str, rule: str
) -> None:
    root = make_trial_dir(files={"output/leak.txt": text.encode()})
    assert rule in _rules(scrubber.scan(root, []))


def test_allow_patterns_suppress_configured_false_positives(make_trial_dir: MakeTrialDir) -> None:
    root = make_trial_dir(files={"output/leak.txt": b"OPENAI_API_KEY=sk-test-" + b"a1" * 20 + b"\n"})
    assert "regex:openai-key" in _rules(CanaryScrubber().scan(root, []))
    allowed = CanaryScrubber(allow=[r"^sk-test-"])
    assert allowed.scan(root, []).clean
    # an allow pattern never hides an injected credential
    canary = Canary(name="account:a:env:K", value=SecretStr("sk-test-" + "a1" * 20))
    assert "canary:account:a:env:K:raw" in _rules(allowed.scan(root, [canary]))
    assert "sk-test-" in allowed.redact("x sk-test-" + "a1" * 20, [])


def test_hex_and_case_changed_canaries_are_found(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir
) -> None:
    root = make_trial_dir(
        files={
            "output/hex.log": SECRET.encode().hex().encode(),
            "output/hex-upper.log": SECRET.encode()
            .hex()
            .upper()
            .encode(),  # not HEX.log: case-insensitive file systems
            "output/upper.log": SECRET.upper().encode(),
            "output/raw.log": SECRET.encode(),
        }
    )
    pairs = {(f.path, f.rule) for f in scrubber.scan(root, [CANARY]).findings}
    assert ("output/hex.log", f"canary:{CANARY.name}:hex") in pairs
    assert ("output/hex-upper.log", f"canary:{CANARY.name}:hex") in pairs
    assert ("output/upper.log", f"canary:{CANARY.name}:case") in pairs
    # an exact hit is reported once, as raw
    assert {r for p, r in pairs if p == "output/raw.log"} == {f"canary:{CANARY.name}:raw"}
    assert SECRET.upper() not in scrubber.redact("x " + SECRET.upper(), [CANARY])


def test_many_anchor_hits_fall_back_to_one_pass(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir
) -> None:
    data = b"sk- " * 50_000 + b"sk-ant-api03-" + b"Q1w2E3r4" * 5 + b"\n"
    root = make_trial_dir(files={"output/dense.txt": data})
    report = scrubber.scan(root, [])
    assert "regex:anthropic-key" in _rules(report)


def test_scan_throughput_budget(tmp_path: Path) -> None:
    """Non-gating benchmark: a 32 MiB mixed log scans well inside a generous budget."""
    import time

    line = b"2026-11-27T10:00:00Z INFO the agent ran task-7 tests; risk ok Authorization ok refresh_token\n"
    root = tmp_path / "spool"
    (root / "output").mkdir(parents=True)
    (root / "output" / "big.log").write_bytes(line * ((32 << 20) // len(line)))
    canary = Canary(name="account:a:env:K", value=SecretStr("sk-test-FAKE-0123456789abcdef"))
    start = time.monotonic()
    report = CanaryScrubber().scan(root, [canary])
    elapsed = time.monotonic() - start
    assert report.clean
    assert elapsed < 20, f"scan took {elapsed:.1f} s"


# ------------------------------------------------------------- keys after escapes and encodings

PREFIXED_KEYS = {
    "regex:anthropic-key": "sk-ant-api03-" + "Zq8TnWmXk2PvRb7YsLc4" * 4 + "-AbCdAA",
    "regex:openrouter-key": "sk-or-v1-" + "0123456789abcdef" * 4,
    "regex:openai-key": "sk-proj-" + "Ab3dE5fG7hJ9kL1mN3pQ" * 6,
    "regex:slack-token": "xoxb-" + "1234567890-0987654321-AbCdEfGhIjKlMnOp",
}


@pytest.mark.parametrize("rule", sorted(PREFIXED_KEYS))
def test_keys_after_json_escapes_and_percent_encoding_are_found(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir, rule: str
) -> None:
    key = PREFIXED_KEYS[rule]
    samples = {
        "trajectory_newline.json": json.dumps({"role": "tool", "content": "cat key.txt output:\n" + key}),
        "trajectory_tab.json": json.dumps({"content": "key:\t" + key}),
        "trajectory_cr.json": json.dumps({"content": "key\r" + key}),
        "trajectory_unicode.json": json.dumps({"content": "cl\u00e9" + key}),  # written as cl\u00e9sk-...
        "query_eq.txt": "GET /v1/models?api_key%3D" + key + " HTTP/1.1",
        "query_space.txt": "q=token%20" + key,
    }
    root = make_trial_dir(files={f"output/{name}": text.encode() for name, text in samples.items()})
    found = {f.path for f in scrubber.scan(root, []).findings if f.rule == rule}
    assert found == {f"output/{name}" for name in samples}
    for text in samples.values():
        assert key not in scrubber.redact(text, [])


@pytest.mark.parametrize("rule", ["regex:anthropic-key", "regex:openrouter-key", "regex:openai-key"])
def test_distinctive_prefixes_after_an_underscore_are_found(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir, rule: str
) -> None:
    root = make_trial_dir(files={"output/env.txt": ("PROVIDER_KEY_" + PREFIXED_KEYS[rule]).encode()})
    assert rule in _rules(scrubber.scan(root, []))


def test_words_that_merely_contain_a_prefix_stay_clean(
    scrubber: CanaryScrubber, make_trial_dir: MakeTrialDir
) -> None:
    text = (
        "flask-sk-" + "Ab3dE5fG7hJ9kL1mN3pQ" * 2 + "\n"  # plain sk- after '-' stays a word
        "task_sk-" + "Ab3dE5fG7hJ9kL1mN3pQ" * 2 + "\n"  # plain sk- after '_' stays a word
    )
    root = make_trial_dir(files={"output/notes.txt": text.encode()})
    assert scrubber.scan(root, []).clean, _rules(scrubber.scan(root, []))


# ------------------------------------------------------------- key-shaped bodies (round 2)

ROUND2_BENIGN = {
    "k8s_sk_prefix": "pod/sk-api-gateway-deployment-7f9c8d6b5-xk2lpq9wzr   1/1   Running\n",
    "slug_after_slash": "https://blog.example.org/sk-ant-colony-optimization-paper-review-2026\n",
    "one_letter_body": "sk-proj-" + "b" * 48 + "\n",
}
PEM_MENTION = "Paste the block that starts with -----BEGIN OPENSSH PRIVATE KEY----- into the form.\n"


@pytest.mark.parametrize("name", sorted(ROUND2_BENIGN))
def test_k8s_names_slugs_and_pem_mentions_stay_clean(make_trial_dir: MakeTrialDir, name: str) -> None:
    root = make_trial_dir(files={"output/notes.txt": ROUND2_BENIGN[name].encode()})
    for scrubber in (CanaryScrubber(), CanaryScrubber(patterns=EXTENDED_PATTERNS)):
        assert scrubber.scan(root, []).clean, _rules(scrubber.scan(root, []))


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("headers", [False, True])
def test_a_pem_key_escaped_twice_is_found_with_any_line_break(
    make_trial_dir: MakeTrialDir, newline: str, headers: bool
) -> None:
    """A PEM key inside JSON inside JSON (a transcript of a tool result) is found with LF or CRLF line
    breaks, with or without RFC 1421 header lines: the first backslash of a CRLF escaped twice
    (\\\\r\\\\n in the file) was taken as fill, which left no line break to match (R5 C37 follow-up)."""
    extended = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    body = base64.b64encode(bytes(range(256)) * 2).decode()
    rfc1421 = f"Proc-Type: 4,ENCRYPTED{newline}DEK-Info: AES-128-CBC,0123456789ABCDEF{newline}{newline}"
    pem = (
        f"-----BEGIN RSA PRIVATE KEY-----{newline}{rfc1421 if headers else ''}"
        + newline.join(body[i : i + 64] for i in range(0, len(body), 64))
        + f"{newline}-----END RSA PRIVATE KEY-----{newline}"
    )
    once = json.dumps({"content": pem})
    files = {"output/once.json": once.encode(), "output/twice.json": json.dumps({"log": once}).encode()}
    root = make_trial_dir(files=files)
    found = {f.path for f in extended.scan(root, []).findings if f.rule == "regex:private-key"}
    assert found == set(files)


def test_a_pem_header_without_a_key_body_is_not_a_private_key(make_trial_dir: MakeTrialDir) -> None:
    extended = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"
    openssh = "OPENSSH PRIVATE KEY-----"
    keys = {
        "output/id_ed25519": f"-----BEGIN {openssh}\n{body}\n-----END {openssh}\n",
        "output/key.pem": (
            "-----BEGIN RSA PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\n"
            "DEK-Info: AES-128-CBC,0123456789ABCDEF\r\n\r\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn\r\n"
        ),
        "output/transcript.json": json.dumps({"content": f"-----BEGIN PRIVATE KEY-----\n{body}\n"}),
        # JSON inside JSON: the line break is escaped twice (\\n in the file)
        "output/nested.json": json.dumps({"log": json.dumps({"k": f"-----BEGIN PRIVATE KEY-----\n{body}"})}),
        # the line breaks replaced by spaces (a key pasted into a one-line field)
        "output/oneline.txt": f"key=-----BEGIN RSA PRIVATE KEY----- {body} -----END RSA PRIVATE KEY-----\n",
    }
    files = {path: text.encode() for path, text in keys.items()}
    files["output/howto.md"] = PEM_MENTION.encode()  # only mentions the header
    root = make_trial_dir(files=files)
    found = {f.path for f in extended.scan(root, []).findings if f.rule == "regex:private-key"}
    assert found == set(keys)


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("sk-ant-api03-" + "Zq8TnWmXk2PvRb7YsLc4" * 4 + "-AbCdAA", "regex:anthropic-key"),
        ("sk-ant-oat01-" + "Q1w2E3r4" * 8, "regex:anthropic-key"),
        ("sk-ant-admin01-" + "Q1w2E3r4" * 8, "regex:anthropic-key"),
        ("sk-" + "T3BlbkFJ" + "aB3dE5fG7hJ9kL1mN3pQ4rS6tU8vW0xY", "regex:openai-key"),  # legacy, 48 chars
        ("sk-proj-" + "Ab3dE5fG7h-J9kL1mN3pQ_4rS6tU8vW0xY2zA" * 4, "regex:openai-key"),
        ("sk-svcacct-" + "Ab3dE5fG7hJ9kL1mN3pQ" * 3, "regex:openai-key"),
        # other providers issue sk- keys whose body is lower-case hex: a digest looks the same
        ("api_key = 'sk-" + "3f9a2c1d8e7b6a5f4e3d2c1b0a9f8e7d" + "'", "regex:openai-key"),
        ("key: sk-" + "3f9a2c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a3928170615", "regex:openai-key"),
        ("cache key sk-" + "0123456789abcdef" * 2 + " (md5 of the prompt)", "regex:openai-key"),
        # an sk-ant- key without the <kind>NN- part (an older or unknown shape)
        ("ANTHROPIC_API_KEY=sk-ant-" + "Zq8TnWmXk2PvRb7YsLc4" * 4 + "AbCdEfGhIj", "regex:anthropic-key"),
    ],
)
def test_keys_of_real_shape_are_still_found(make_trial_dir: MakeTrialDir, text: str, rule: str) -> None:
    root = make_trial_dir(files={"output/leak.txt": text.encode()})
    assert rule in _rules(CanaryScrubber().scan(root, []))


# ------------------------------------------------------------- round 3: PEM indentation

_PEM_HEAD = "-----BEGIN RSA " + "PRIVATE KEY-----"
_PEM_TAIL = "-----END RSA PRIVATE KEY-----"
_PEM_LINES = [base64.b64encode(bytes(range(i, i + 48))).decode() for i in (0, 48, 96, 144)]


def _pem(indent: str, nl: str = "\n") -> str:
    return indent + _PEM_HEAD + nl + nl.join(indent + line for line in _PEM_LINES) + nl + indent + _PEM_TAIL


def test_indented_pem_keys_are_found_and_prose_is_not() -> None:
    extended = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    keys = {
        "yaml-block-2": "stringData:\n  tls.key: |\n" + _pem("    ") + "\n",
        "yaml-block-4": "key: |\n" + _pem("  ") + "\n",
        "body-tab": _PEM_HEAD + "\n" + "\n".join("\t" + line for line in _PEM_LINES) + "\n",
        "markdown-code": "Example:\n\n" + _pem("    ") + "\n",
        "python-string": 'KEY = """\n' + _pem("    ") + '\n"""\n',
        "terraform-heredoc": "private_key = <<-EOT\n" + _pem("    ") + "\n  EOT\n",
        "json-indented": json.dumps({"k": _pem("  ")}),
        "json-in-json-indented": json.dumps({"log": json.dumps({"k": _pem("  ")})}),
        "crlf-indented": _pem("  ", "\r\n"),
        "unindented": _pem(""),
        "encrypted-indented": "  " + _PEM_HEAD + "\n  Proc-Type: 4,ENCRYPTED\n  DEK-Info: AES-128-CBC,0A1B\n"
        "  \n  " + _PEM_LINES[0] + "\n",
        "body-at-end": _PEM_HEAD + "\n  " + _PEM_LINES[0],
    }
    for name, text in keys.items():
        rules = {f.rule for f in extended.scan_bytes(text.encode(), [])}
        assert "regex:private-key" in rules, name
    prose = {
        "paste": _PEM_HEAD + "\nPaste your key here, then save the file.\n",
        "indented-paste": "  " + _PEM_HEAD + "\n    Paste the base64 body lines here\n",
        "short-word": _PEM_HEAD + "\n  MIIE then the rest\n",
    }
    for name, text in prose.items():
        assert not extended.scan_bytes(text.encode(), []), name


def test_pem_keys_in_code_literals_and_comments_are_found() -> None:
    """Keys written as string literals (Python, JS, PHP), behind comment or quote markers, joined
    with <br> or indented far are found under extended; prose and code around a header are not
    (round 4: R4-ST-7)."""
    extended = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    block = [_PEM_HEAD, *_PEM_LINES, _PEM_TAIL]

    def prefixed(prefix: str) -> str:
        return "\n".join(prefix + line for line in block) + "\n"

    python = "KEY = (\n" + "".join(f'    "{line}\\n"\n' for line in block) + ")\n"
    keys = {
        "python implicit concatenation": python,
        "python in a JSON transcript": json.dumps({"content": python}),
        "js + concatenation": "const key =\n" + " +\n".join(f'  "{line}\\n"' for line in block) + ";\n",
        "php . concatenation": "$key = " + " .\n  ".join(f"'{line}\\n'" for line in block) + ";\n",
        "shell comment": prefixed("# "),
        "c++ comment": prefixed("// "),
        "c block comment": "/*\n" + prefixed(" * ") + " */\n",
        "markdown quote": prefixed("> "),
        "html br": "<p>" + "<br>".join(block) + "</p>",
        "html br/": "<br />".join(block),
        "indented 34": prefixed(" " * 34),
        "indented 100": prefixed(" " * 100),
    }
    missed = [name for name, text in keys.items() if not extended.scan_bytes(text.encode(), [])]
    assert missed == []
    prose = {
        "commented paste": "# " + _PEM_HEAD + "\n# Paste the base64 body lines here\n# " + _PEM_TAIL,
        "doc example": _PEM_HEAD + "\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC...\n" + _PEM_TAIL,
        "built from a variable": 'pem = "' + _PEM_HEAD + '\\n" + keyBodyFromTheEnvironment + "\\n"\n',
        "concatenated mention": 'log("the file starts with " +\n  "' + _PEM_HEAD + ' and so on")\n',
    }
    found = [name for name, text in prose.items() if extended.scan_bytes(text.encode(), [])]
    assert found == []


# ------------------------------------------------------------- round 3: every pattern after escapes

_FAKE_B64URL = "Zq8TnWmXk2PvRb7YsLc4Ab3dE5fG7hJ9kL1mN3pQ"
EVERY_PATTERN = {  # one fake value of each built-in pattern (extended included), built at runtime
    "anthropic-key": "sk-ant-api03-" + _FAKE_B64URL * 2 + "-AbCdAA",
    "openrouter-key": "sk-or-v1-" + "0123456789abcdef" * 4,
    "openai-key": "sk-proj-" + _FAKE_B64URL * 3,
    "google-oauth-access-token": "ya29." + _FAKE_B64URL,
    "google-oauth-refresh-token": "1//0" + _FAKE_B64URL,
    "google-api-key": "AIza" + "FAKE" + _FAKE_B64URL[:31],
    "refresh-token-field": "refresh_token=" + _FAKE_B64URL,
    "aws-access-key-id": "AKIA" + "FAKE" + "Z4QW7RT2YP5L",
    "github-token": "ghp_" + "FAKE" + _FAKE_B64URL[:32],
    "slack-token": "xoxb-1234567890-0987654321-" + _FAKE_B64URL[:16],
    "bearer-header": "Authorization: Bearer " + _FAKE_B64URL,
    "private-key": "-----BEGIN RSA "
    + "PRIVATE KEY-----\n"
    + base64.b64encode(bytes(range(48))).decode()
    + "\n",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJGQUtFIn0.c2lnbmF0dXJlLUZBS0U",
}
_ESCAPE_CONTEXTS = {
    "space": "key {} end",
    "json_newline": None,
    "json_tab": None,
    "json_unicode": None,
    "u0022": "x\\u0022{}\\u0022",
    "pct3D": "AccessKeyId%3D{}&x=1",
    "pct20": "a%20{}",
    "pct2C": "x%2C{}",
}


def _in_context(context: str, key: str) -> str:
    if context == "json_newline":
        return json.dumps({"content": "output:\n" + key})
    if context == "json_tab":
        return json.dumps({"content": "k\t" + key})
    if context == "json_unicode":
        return json.dumps({"content": "clé" + key})  # written as clé<key>
    template = _ESCAPE_CONTEXTS[context]
    assert template is not None
    return template.format(key)


def test_every_pattern_is_found_after_escapes_and_percent_bytes() -> None:
    assert set(EVERY_PATTERN) == {p.name for p in EXTENDED_PATTERNS}  # a new pattern needs a sample
    extended = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    missed = []
    for name, key in EVERY_PATTERN.items():
        for context in _ESCAPE_CONTEXTS:
            text = _in_context(context, key)
            if f"regex:{name}" not in {f.rule for f in extended.scan_bytes(text.encode(), [])}:
                missed.append((name, context))
    assert missed == []


# ------------------------------------------------------------- round 3: base64 data is not a key

_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _wrap(text: str, width: int, nl: str = "\n") -> str:
    return nl.join(text[i : i + width] for i in range(0, len(text), width))


def test_key_prefixes_inside_base64_data_are_not_keys() -> None:
    rnd = random.Random(3)
    pad = "".join(rnd.choice(_STD) for _ in range(200))
    tail = "".join(rnd.choice(_STD[:62]) for _ in range(40))
    blobs = {}
    for anchor in ("AIza", "1//0", "/AIza", "+1//0", "+AKIA"):
        blobs[f"std {anchor}"] = pad + anchor + tail + pad  # a run any random base64 image can hold
    url_pad = pad.replace("+", "-").replace("/", "_")
    # (gh?_ prefixes hold "_": only URL-safe base64 can hold them by chance)
    for anchor in ("_AIza", "_ghu_", "-AIza", "_github_pat_", "-ghp_", "ghu_"):
        blobs[f"urlsafe {anchor}"] = url_pad + anchor + tail + url_pad
    urlsafe = base64.urlsafe_b64encode(random.Random(4).randbytes(600)).decode()
    # a wrapped base64url line that happens to start with sk- (raw and JSON-escaped line breaks)
    lines = _wrap(urlsafe, 76).split("\n")
    lines[3] = "sk-" + lines[3][3:]
    blobs["wrapped sk- line"] = "\n".join(lines)
    blobs["wrapped sk- line, json"] = json.dumps({"data": "\n".join(lines)})
    blobs["wrapped sk- line, crlf"] = "\r\n".join(lines)
    lines = _wrap(base64.b64encode(random.Random(5).randbytes(600)).decode(), 64).split("\n")
    lines[4] = lines[4][:20] + "AIza" + "Q" * 35 + lines[4][59:]  # mid-line, wrapped like PEM
    blobs["wrapped AIza"] = "\n".join(lines)
    scrubber = CanaryScrubber()
    for name, text in blobs.items():
        assert not scrubber.scan_bytes(text.encode(), []), name
        assert scrubber.redact(text, []) == text, name


def test_keys_next_to_base64_data_are_still_found() -> None:
    blob = base64.b64encode(random.Random(6).randbytes(3000)).decode()
    key = "ghp_" + "FAKE" + "Zq8TnWmXk2PvRb7YsLc4Ab3dE5fG7hJ9"
    wrapped = _wrap(blob, 76)
    texts = {
        "after a blob": blob + "\n" + key + "\n",
        "before a blob": key + "\n" + blob,
        "between wrapped blocks": wrapped + "\n" + key + "\n" + wrapped,  # its own (shorter) line
        "in a JSON field next to data": json.dumps({"image": blob, "token": key}),
        "in a URL": "https://" + key + "@github.example/org/repo.git",
        "after a std base64 char": "x+" + key + " end",
        "after an underscore": "PROVIDER_TOKEN_" + key,
        "a list of keys": "\n".join(key[:-2] + f"{i:02d}" for i in range(5)),
    }
    for name, text in texts.items():
        assert "regex:github-token" in {f.rule for f in CanaryScrubber().scan_bytes(text.encode(), [])}, name


def test_every_key_on_a_line_of_its_own_is_found_and_redacted() -> None:
    """A key that fills its line is a key, not wrapped base64, between two commit ids or digests
    and in a list of keys: every one is found and redacted, not only the first and the last."""
    sha1 = [hashlib.sha1(str(i).encode()).hexdigest() for i in range(3)]  # like commit ids
    sha256 = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(3)]
    gh = "ghp_" + "FAKE" + "Zq8TnWmXk2PvRb7YsLc4Ab3dE5fG7hJ9"  # 40 wide, like a commit id
    gh64 = gh + "Qw3Er5Ty7Ui9Op1As2Df4Gh6"  # 64 wide, like a sha256 digest or a PEM line
    gh76 = gh64 + "Jk8Lz0Xc2Vb4"  # 76 wide, like a MIME line
    refresh = "1//0" + "FAKE" + "eRt5Yu7Io9Pa1Sd3Fg5Hj7Kl9Zx1Cv3Bn5Mm7Qw9Er2Ty4Ui6Op8"
    sk = "sk-proj-" + "FAKE" + "Zq8TnWmXk2PvRb7YsLc4Ab3dE5fG7hJ9"
    cases: dict[str, tuple[list[str], list[str]]] = {  # name -> (lines, the keys among them)
        "between commit ids": ([sha1[0], gh, sha1[1]], [gh]),
        "between sha256 digests": ([sha256[0], gh64, sha256[1]], [gh64]),
        "a list of tokens": ([gh[:-2] + f"{i:02d}" for i in range(5)], []),
        "a list of 64-wide tokens": ([gh64[:-2] + f"{i:02d}" for i in range(4)], []),
        "a list of 76-wide tokens": ([gh76[:-2] + f"{i:02d}" for i in range(4)], []),
        "a list of refresh tokens": ([refresh[:-1] + str(i) for i in range(4)], []),
        "a list of mixed keys": ([gh, sk, gh[:-1] + "x", refresh], []),
    }
    scrubber = CanaryScrubber()
    for name, (lines, keys) in cases.items():
        keys = keys or lines
        text = "\n".join(lines) + "\n"
        assert scrubber.scan_bytes(text.encode(), []), name  # (one finding per rule and file)
        redacted = scrubber.redact(text, [])
        assert redacted.count("[REDACTED:") == len(keys), (name, redacted)
        assert not [k for k in keys if k in redacted], name
    # a key that fills a line inside a block of random base64 of a standard width is still data
    # (a gh?_ line in a URL-safe block, a 1//0 line in a standard one: each alphabet's own prefixes)
    rnd = random.Random(7)
    for width in (64, 76):
        for encode, prefix in ((base64.urlsafe_b64encode, "ghu_"), (base64.b64encode, "1//0")):
            block = _wrap(encode(rnd.randbytes(width * 6)).decode(), width).split("\n")
            block[2] = prefix + "".join(rnd.choice(_STD[:62]) for _ in range(width - 4))
            assert not scrubber.scan_bytes("\n".join(block).encode(), []), (width, prefix)


def test_random_base64_megabytes_are_clean(tmp_path: Path) -> None:
    """Seeded random base64 (standard and URL-safe, wrapped and not, raw and inside JSON) of the
    size of screenshot-heavy trajectories: no token pattern may fire on it."""
    rnd = random.Random(20261128)
    root = tmp_path / "spool"
    (root / "output").mkdir(parents=True)
    for i in range(8):
        raw = rnd.randbytes(1536 * 1024)
        text = (base64.b64encode if i % 2 == 0 else base64.urlsafe_b64encode)(raw).decode()
        if i % 4 >= 2:
            text = _wrap(text, 76 if i < 4 else 64)
        if i >= 6:
            text = json.dumps({"type": "image", "data": text})
        (root / "output" / f"b64-{i}.txt").write_text(text)
    for scrubber in (CanaryScrubber(), CanaryScrubber(patterns=EXTENDED_PATTERNS)):
        report = scrubber.scan(root, [])
        assert report.clean, [(f.path, f.rule, f.offset) for f in report.findings]


# ------------------------------------------------------- round 4: paths and URLs are not base64 data

_KEY_RND = random.Random(20261129)


def _alnum(n: int, alphabet: str = _STD[:62]) -> str:
    return "".join(_KEY_RND.choice(alphabet) for _ in range(n))


# one key of every pattern that exempts base64 data (not_in_base64), assembled at runtime
_EMBEDDABLE_KEYS = {
    "regex:anthropic-key": "sk-" + "ant-api03-" + "FAKE" + _alnum(60),
    "regex:openrouter-key": "sk-" + "or-v1-" + "FAKE" + _alnum(40),
    "regex:openai-key": "sk-" + "proj-" + "FAKE" + _alnum(44),
    "regex:google-oauth-refresh-token": "1/" + "/0" + "FAKE" + _alnum(40),
    "regex:google-api-key": "AI" + "za" + "FAKE" + _alnum(31),
    "regex:aws-access-key-id": "AK" + "IA" + "FAKE" + _alnum(12, _STD[:26] + _STD[52:62]),
    "regex:github-token": "gh" + "p_" + "FAKE" + _alnum(32),
    "regex:slack-token": "xo" + "xb-" + _alnum(11, "0123456789") + "-" + "FAKE" + _alnum(20),
}
_PATH_CONTEXTS = {
    "rest url": "GET https://api.example.com/v1/organizations/org-AbCdEf1234567890xyzQ/keys/{k}"
    "/usage/2026-11-28/daily-breakdown-by-model HTTP/1.1",
    "s3 uri": "upload: ./creds.json to s3://agent-rollouts-bucket-2026/credentials/{k}"
    "/backup-2026-11-28-full-snapshot",
    "gcs url": "https://storage.googleapis.com/download/storage/v1/b/my-bucket/o/{k}"
    "/metadata-and-content-v2?alt=media",
    "file path": "open('/srv/agent-workspaces/tenant-Acme42Corp7/run-2026-11-28T10/{k}"
    "/config/settings-production-v2/x')",
    "slashes only": "/Users/JaneDoe2026/Library/Caches/BuildProducts42/{k}/Intermediates/Debug2026/Objects",
    "lower-case path": "x /" + "a" * 31 + "/{k}/" + "b" * 40 + " y",
}


@pytest.mark.parametrize("context", sorted(_PATH_CONTEXTS))
def test_keys_in_url_paths_s3_uris_and_file_paths_are_found(context: str) -> None:
    """A key between two path segments of 32+ base64 characters is not inside base64 data: path
    and URL characters mix '/' with '-' or '_', or hold words between slashes, or lack the letters
    of both cases and the digits of random data (round 4: R4-ST-1)."""
    scrubber = CanaryScrubber()
    for rule, key in _EMBEDDABLE_KEYS.items():
        text = _PATH_CONTEXTS[context].format(k=key)
        assert rule in {f.rule for f in scrubber.scan_bytes(text.encode(), [])}, (context, rule)
        assert key not in scrubber.redact(text, []), (context, rule)


def test_keys_in_member_directory_names_are_found(tmp_path: Path) -> None:
    """A member path is never base64 data: a key used as a directory name between long directory
    names is a finding with a placeholder path (a ``1//0`` token cannot be one name)."""
    keys = {r: k for r, k in _EMBEDDABLE_KEYS.items() if "/" not in k}
    root = tmp_path / "spool"
    for i, key in enumerate(keys.values()):
        d = root / "output" / "workspaces" / "tenant-acme-research-2026" / key / "checkpoints"
        d = d / "run-0001-final-weights" / f"n{i}"
        d.mkdir(parents=True)
        (d / "notes.txt").write_text("hello\n")
    report = CanaryScrubber().scan(root, [])
    assert {f"{rule}:path" for rule in keys} <= _rules(report)
    assert all(f.path.startswith("<path #") for f in report.findings)
    assert not [k for k in keys.values() if k in report.model_dump_json()]


def test_certificate_bundles_and_mime_attachments_are_clean(tmp_path: Path) -> None:
    """The round-4 clean corpus shapes beside raw base64: a CA bundle (64-wide PEM certificates)
    and MIME mail (76-wide attachments), under both pattern sets."""
    rnd = random.Random(20261129)
    certs = []
    for _ in range(1500):
        b = base64.b64encode(rnd.randbytes(900)).decode()
        certs.append("-----BEGIN CERTIFICATE-----\n" + _wrap(b, 64) + "\n-----END CERTIFICATE-----")
    mails = [
        f"--b{k}\nContent-Type: image/png\nContent-Transfer-Encoding: base64\n\n"
        + base64.encodebytes(rnd.randbytes(6000)).decode()
        for k in range(300)
    ]
    root = tmp_path / "spool"
    (root / "output").mkdir(parents=True)
    (root / "output" / "ca-bundle.pem").write_text("\n".join(certs) + "\n")
    (root / "output" / "mail.eml").write_text("\n".join(mails))
    for scrubber in (CanaryScrubber(), CanaryScrubber(patterns=EXTENDED_PATTERNS)):
        report = scrubber.scan(root, [])
        assert report.clean, [(f.path, f.rule, f.offset) for f in report.findings]


# ------------------------------------------------------------- round 3: short base64url sk- bodies


def test_random_base64url_sk_keys_recall() -> None:
    """Random sk- keys with base64url bodies (whose '-' and '_' can split every run below 16) are
    found with the documented recall; hyphenated names, slugs and CamelCase stay clean."""
    rnd = random.Random(20261128)
    scrubber = CanaryScrubber()
    expected = {24: 0.96, 30: 0.99, 36: 0.995, 48: 0.999}  # random bytes -> recall at least
    for prefix in ("sk-", "sk-proj-", "sk-ant-"):
        for nbytes, recall in expected.items():
            n = 1000
            found = sum(
                bool(
                    scrubber.scan_bytes(
                        b"k="
                        + prefix.encode()
                        + base64.urlsafe_b64encode(rnd.randbytes(nbytes)).rstrip(b"="),
                        [],
                    )
                )
                for _ in range(n)
            )
            assert found / n >= recall, (prefix, nbytes, found)
    benign = [
        "sk-api-gateway-deployment-7f9c8d6b5-xk2lpq9wzr",
        "sk-frontend-deployment2026-production2026-abc",
        "sk-MyServiceName-AnotherService-ProdDeployment",
        "sk-a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6",
        "sk-A1B2C3D4-E5F6-A7B8-C9D0-E1F2A3B4C5D6",
        "sk-test-suite-for-the-parser-module-v2-and-v3",
    ]
    for text in benign:
        assert not scrubber.scan_bytes(text.encode(), []), text


def test_allow_matches_the_body_of_every_prefixed_pattern() -> None:
    """An allow anchored on a key's body (after its prefix) covers every prefixed pattern, not
    only those that had a value group (round 4: R4-ST-8)."""
    body = "FAKEALLOW" + "Zq8TnWmXk2PvRb7YsLc4Ab3dE5fG7hJ9kL1mN3pQ"
    keys = {
        "anthropic-key": "sk-" + "ant-" + body,
        "openrouter-key": "sk-" + "or-v1-" + body,
        "openai-key": "sk-" + "proj-" + body,
        "google-oauth-access-token": "ya" + "29." + body,
        "google-oauth-refresh-token": "1/" + "/0" + body,
        "google-api-key": "AI" + "za" + body[:35],
        "aws-access-key-id": "AK" + "IA" + "FAKEALLOW" + "Z4QW7R2",
        "github-token": "gh" + "p_" + body[:40],
        "github-token (pat)": "github" + "_pat_" + body[:30],
        "slack-token": "xo" + "xb-" + "0123456789-" + body[:20],
    }
    allowed = CanaryScrubber(allow=["^FAKEALLOW", "^0123456789-"])
    plain = CanaryScrubber()
    for name, key in keys.items():
        text = "token " + key + " end"
        rule = "regex:" + name.split(" ")[0]
        assert rule in {f.rule for f in plain.scan_bytes(text.encode(), [])}, name
        assert not allowed.scan_bytes(text.encode(), []), name
        assert allowed.redact(text, []) == text, name
        assert key not in plain.redact(text, []), name
    # the body must start with it: an allow does not match a key whose body only contains it
    assert allowed.scan_bytes(("token " + "gh" + "p_" + "Zq8T" + body[:36]).encode(), [])


def test_camel_case_identifiers_after_sk_are_not_keys() -> None:
    """A single run of 16+ letters and digits made of capitalised words and digits is an identifier,
    not a random key body (round 4: R4-ST-9); random bodies of that length are still keys."""
    scrubber = CanaryScrubber()
    for name in (
        "sk-ProcessingPipelineStageForTheIngestWorker",
        "sk-UserProfileSettingsPanelControllerFactory2026",
        "sk-ant-ProcessingPipelineStageForTheIngestWorker",
        "sk-proj-AbstractSingletonProxyFactoryBeanRegistry",
    ):
        assert not scrubber.scan_bytes(("component " + name + " loaded\n").encode(), []), name
    for key in (
        "sk-" + "Zq8TnWmXk2PvRb7YsLc4Ab3dE5fG7hJ9",
        "sk-" + "ProcessingPipeline" + "Q7xW2kL9pZ3mN8vR",
    ):
        assert scrubber.scan_bytes(("k=" + key).encode(), []), key


def test_anchored_allow_covers_field_contexts() -> None:
    test_key = "sk-test-FAKE" + "Zq8TnWmXk2PvRb7YsLc4Ab3dE5fG7hJ9"
    hex_key = "sk-" + "3f9a2c1d8e7b6a5f4e3d2c1b0a9f8e7d"
    allowed = CanaryScrubber(allow=["^sk-test-", "^sk-[0-9a-f]{32}$"])
    plain = CanaryScrubber()
    texts = [
        "k=" + test_key,
        "Authorization: Bearer " + test_key,
        "refresh_token=" + test_key,
        '{"refresh_token": "' + test_key + '"}',
        "cache key " + hex_key + "\n",
        "Authorization: Bearer " + hex_key,
    ]
    for text in texts:
        assert plain.scan_bytes(text.encode(), []), text  # a finding without the allow list
        assert not allowed.scan_bytes(text.encode(), []), text
        assert allowed.redact(text, []) == text
    # the anchors still mean what they say: a longer token is not the allowed shape
    assert allowed.scan_bytes(("Authorization: Bearer " + hex_key + "-v2").encode(), [])
    # an allow never hides an injected credential
    canary = Canary(name="account:a:env:K", value=SecretStr(test_key))
    rules = {f.rule for f in allowed.scan_bytes(("Authorization: Bearer " + test_key).encode(), [canary])}
    assert rules == {"canary:account:a:env:K:raw"}


# ------------------------------------------- round 5: words joined by + - _, short path segments

_JOINED_CONTEXTS = {
    "form body": "POST /api/notes body: text=Rotate+the+old+AWS+key+for+Team+42+now+{k}"
    "+and+the+new+one+for+Q3+2026+Release",
    "search query": "GET https://www.google.com/search?q=Why+does+AWS+S3+boto3+Python+reject+{k}"
    "+with+InvalidAccessKeyId+Error+in+2026&hl=en",
    "branch name": "remote: Create a pull request for 'Fix-Rotate-AWS-Keys-2026-Q4-Hotfix-{k}"
    "-Revert-PR-123-Fixup'",
    "file name": "saved to Prod-Backup-Snapshot-2026-11-28-us-East-1-{k}-Restore-Point-V2-Final-Copy.tar",
    "snake case": "wrote Nightly_Backup_Bucket_2026_Q4_Region_West_{k}_Restore_Point_V2_Final_Copy.json",
}
_JOINED_KEYS = {  # the five shapes of R5-ST-1, assembled at runtime
    "regex:aws-access-key-id": "AK" + "IA" + "FAKE" + _alnum(12, _STD[:26] + _STD[52:62]),
    "regex:github-token": "gh" + "p_" + "FAKE" + _alnum(32),
    "regex:openai-key": "sk-" + "proj-" + "FAKE" + _alnum(60),
    "regex:google-api-key": "AI" + "za" + "FAKE" + _alnum(31),
    "regex:anthropic-key": "sk-" + "ant-api03-" + "FAKE" + _alnum(80),
}


@pytest.mark.parametrize("context", sorted(_JOINED_CONTEXTS))
def test_keys_between_plus_or_dash_joined_words_are_found(context: str) -> None:
    """Words joined by '+' (a form-encoded body), '-' (a branch name, a slug) or '_' are text, not
    base64 data, even when they mix case and digits; a distinctive prefix may follow '-' (round 5:
    R5-ST-1, two such trials were committed with the key readable)."""
    scrubber = CanaryScrubber()
    for rule, key in _JOINED_KEYS.items():
        text = _JOINED_CONTEXTS[context].format(k=key)
        assert rule in {f.rule for f in scrubber.scan_bytes(text.encode(), [])}, (context, rule)
        assert key not in scrubber.redact(text, []), (context, rule)


def test_keys_between_short_random_path_segments_are_found() -> None:
    """Short random-looking ids joined by '/' (three or more '/' within 32 characters on each side)
    are a path, and a key whose own characters are of the other alphabet than its neighbours
    ('_' or '-' between '/' segments) is never base64 data (round 5: R5-ST-2)."""
    rnd = random.Random(20261130)

    def rid(n: int) -> str:
        while True:
            s = "".join(rnd.choice(_STD[:62]) for _ in range(n))
            if any(c.isupper() for c in s) and any(c.islower() for c in s) and any(c.isdigit() for c in s):
                return s

    short = "GET /v0/" + "/".join(rid(9) for _ in range(4)) + "/{k}/" + "/".join(rid(9) for _ in range(4))
    long_ids = "s3://bkt/" + rid(40) + "/{k}/" + rid(40) + "/x"  # ids of 32+ characters
    scrubber = CanaryScrubber()
    for rule, key in _EMBEDDABLE_KEYS.items():
        text = (short + " HTTP/1.1").format(k=key)
        assert rule in {f.rule for f in scrubber.scan_bytes(text.encode(), [])}, rule
        assert key not in scrubber.redact(text, []), rule
        if "_" in key or "-" in key:  # of the URL-safe alphabet: not inside '/'-joined data
            text = long_ids.format(k=key)
            assert rule in {f.rule for f in scrubber.scan_bytes(text.encode(), [])}, rule


def test_a_prefix_of_the_other_alphabet_is_never_base64_data() -> None:
    """A key prefix inside base64 data is made of that data's alphabet: 'ghp_' (URL-safe) between
    standard base64 characters, or '1//0' (standard) between URL-safe ones, is a key."""
    rnd = random.Random(8)
    std = base64.b64encode(rnd.randbytes(300)).decode()
    url = base64.urlsafe_b64encode(rnd.randbytes(300)).decode()
    ghp = "gh" + "p_" + "FAKE" + _alnum(32)
    refresh = "1/" + "/0" + "FAKE" + _alnum(40)
    scrubber = CanaryScrubber()
    for text, rule in (
        (std[:200] + "/" + ghp + "+" + std[200:], "regex:github-token"),
        (url[:200] + "-" + refresh + "-" + url[200:], "regex:google-oauth-refresh-token"),
    ):
        assert rule in {f.rule for f in scrubber.scan_bytes(text.encode(), [])}, rule
    # the same prefixes in data of their own alphabet stay data
    assert not scrubber.scan_bytes((url[:200] + "-" + ghp + "-" + url[200:]).encode(), [])
    assert not scrubber.scan_bytes((std[:200] + "+" + refresh + "/" + std[200:]).encode(), [])


def test_chance_key_matches_in_random_base64_are_mostly_data() -> None:
    """The documented cost of the exemption rules: of key prefixes that random base64 holds by
    chance (after a separator, as the word boundary needs), about 3 in 100 are reported."""
    rnd = random.Random(20261131)
    scrubber = CanaryScrubber()
    n, reported = 1500, 0
    for i in range(n):
        if i % 2:
            data = base64.urlsafe_b64encode(rnd.randbytes(240)).decode()
            sep, key = rnd.choice("-_"), "gh" + rnd.choice("pousr") + "_" + _alnum(36)
        else:
            data = base64.b64encode(rnd.randbytes(240)).decode()
            sep, key = rnd.choice("+/"), "1//0" + _alnum(30)
        text = data[:160] + sep + key + data[160:]
        reported += bool(scrubber.scan_bytes(text.encode(), []))
    assert reported / n <= 0.04, reported


# ------------------------------------------------- round 5: words after a PEM header are not bodies

_HEAD_RSA = "-----BEGIN RSA " + "PRIVATE KEY-----"
_HEAD_P8 = "-----BEGIN " + "PRIVATE KEY-----"
_TAIL_RSA = "-----END RSA " + "PRIVATE KEY-----"


def test_pem_header_then_camelcase_identifier_is_clean() -> None:
    """A header in code or docs followed by an identifier line, or by a short example after comment
    fill, is not a key (round 5: R5-ST-3); the same shapes with a real body line are."""
    extended = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    clean = {
        "comment identifier": 'PEM_HEADER = "' + _HEAD_RSA + '"\n# PrivateKeyLoaderImplementationForTests\n',
        "markdown bullet": "- `" + _HEAD_RSA + "`\n- ParsePrivateKeyFromEnvironmentVariable\n",
        "docstring": '"""Reads a key.\n\n    '
        + _HEAD_P8
        + "\n    ThisFunctionReturnsTheDecodedDERBytes\n"
        + '"""\n',
        "comment example": "/*\n * " + _HEAD_RSA + "\n * MIIEowIBAAKCAQEAexampleexampleexample\n */\n",
        "identifier with digits": "# " + _HEAD_RSA + "\n# Base64DecodedPrivateKeyLoader2026\n",
    }
    for name, text in clean.items():
        assert not extended.scan_bytes(text.encode(), []), name
    body = base64.b64encode(random.Random(9).randbytes(48)).decode()  # one 64-character line
    for name, text in clean.items():
        header_end = text.index("KEY-----") + len("KEY-----")
        word = re.compile(r"[A-Za-z0-9+/]{24,}").search(text, header_end)
        assert word is not None, name
        keyed = text[: word.start()] + body + text[word.end() :]
        assert "regex:private-key" in {f.rule for f in extended.scan_bytes(keyed.encode(), [])}, name
    # a short first line right after the break (no fill), raw or JSON-escaped, is still a body
    encrypted = (
        _HEAD_RSA + "\r\nProc-Type: 4,ENCRYPTED\r\nDEK-Info: AES-128-CBC,0123456789ABCDEF\r\n\r\n"
        "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn\r\n"
    )
    for text in (encrypted, json.dumps({"content": encrypted})):
        assert "regex:private-key" in {f.rule for f in extended.scan_bytes(text.encode(), [])}, text


def test_pem_concatenation_with_a_body_variable_is_clean() -> None:
    """A PEM assembled from a variable is not a key, whatever the variable's case or the operator's
    place (round 5: R5-ST-3; INTERFACES section 8)."""
    extended = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    for var in ("private_key_body", "privateKeyBodyLoadedFromVault", "PrivateKeyBodyLoadedFromVault"):
        for text in (
            'key = (\n    "' + _HEAD_RSA + '\\n"\n    + ' + var + '\n    + "\\n' + _TAIL_RSA + '\\n"\n)\n',
            "const pem = '" + _HEAD_RSA + "\\n' +\n  " + var + " +\n  '\\n" + _TAIL_RSA + "';\n",
            'key = "' + _HEAD_RSA + '\\n" + ' + var + ' + "\\n' + _TAIL_RSA + '\\n"\n',
        ):
            assert not extended.scan_bytes(text.encode(), []), (var, text)


# ------------------------------------- round 6: CamelCase pieces, Slack after '-' or '_', one pass

_CAMEL_CONTEXTS = {  # pieces of 16+ characters, so no three separators within 32 characters
    "dash branch": "remote: branch Fix-RotateAwsKeysForTeam42-HotfixQ4Release2026-{k}"
    "-RevertPullRequest123-FinalCopyV2Build9 created",
    "plus query": "GET /search?q=InvalidAccessKeyId2026+SignatureDoesNotMatch3+{k}"
    "+RequestTimeTooSkewed4+NoSuchBucket5Err HTTP/1.1",
    "underscore file": "saved Screenshot_RotateAwsKeys2026Q4_TeamAlphaBuild7_{k}"
    "_RevertedVersion2Final_CopyOf9.png",
    "slash path": "GET /api/RotateAwsKeysForTeam42/HotfixQ4Release2026/{k}"
    "/RevertPullRequest123/FinalBuild9 HTTP/1.1",
    "long pieces": "branch Feature-ScreenshotOfTheRotatedAwsKeysForTeamAlpha2026-{k}"
    "-RevertedVersionOfTheNightlyBackupJob2-x",
    "lower camel file": "wrote nightlyBackupSnapshot2026_{k}_restorePointFinalCopy2.json",
}


@pytest.mark.parametrize("context", sorted(_CAMEL_CONTEXTS))
def test_a_key_between_camelcase_segments_is_found(context: str) -> None:
    """CamelCase pieces with digits (branch names, query words, file names) are text, not base64
    data, also when they are too long for three separators within 32 characters (round 6: R6-ST-1,
    two such trials were committed with the key readable)."""
    scrubber = CanaryScrubber()
    for rule, key in _EMBEDDABLE_KEYS.items():
        text = _CAMEL_CONTEXTS[context].format(k=key)
        assert rule in {f.rule for f in scrubber.scan_bytes(text.encode(), [])}, (context, rule)
        assert key not in scrubber.redact(text, []), (context, rule)


def test_random_base64_neighbours_stay_exempt() -> None:
    """The CamelCase rule seldom sees words in random base64: of 32-character runs of either
    alphabet about 0.2% hold such a piece (no more than hold a word between two separators), and
    key prefixes random base64 holds by chance stay mostly data."""
    from nacra.store import scrub

    rnd = random.Random(20261129)
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        data = enc(rnd.randbytes(24 * 20000))
        runs = [data[i : i + 32] for i in range(0, len(data), 32)]
        camel = sum(scrub._camel_segment(run) for run in runs)
        assert camel <= 0.003 * len(runs), camel
    # a seeded slice of random base64 with chance key prefixes after its separators
    scrubber = CanaryScrubber()
    n, reported = 1200, 0
    for i in range(n):
        enc, seps = (base64.b64encode, "+/") if i % 2 else (base64.urlsafe_b64encode, "-_")
        data = enc(rnd.randbytes(1200)).decode()
        key = ("AI" + "za" + _alnum(35)) if i % 2 else ("gh" + rnd.choice("pousr") + "_" + _alnum(36))
        reported += bool(scrubber.scan_bytes((data[:600] + rnd.choice(seps) + key + data[600:]).encode(), []))
    assert reported / n <= 0.045, reported


def test_a_slack_token_after_a_dash_or_underscore_is_found() -> None:
    """xoxb-, xoxp-, ... are no word endings, so a Slack token may follow '-' or '_' (a branch name,
    an environment variable glued to its name), as the other distinctive prefixes may; xoxo- is a
    word ending and keeps the strict boundary (round 6: R6-ST-5)."""
    scrubber = CanaryScrubber()
    digits = "0123456789"
    for kind in "abcepsr":
        key = "xo" + "x" + kind + "-" + _alnum(11, digits) + "-" + _alnum(13, digits) + "-FAKE" + _alnum(20)
        for text in (
            "branch Hotfix-" + key + "-Revert",
            "SLACK_BOT_TOKEN_" + key,
            "remote: branch Fix-RotateAwsKeysForTeam42-" + key + "-RevertPullRequest123",
        ):
            assert "regex:slack-token" in {f.rule for f in scrubber.scan_bytes(text.encode(), [])}, text
            assert key not in scrubber.redact(text, []), text
    hugs = "with love-xoxo-2026-" + _alnum(12, digits) + "-forever"  # a word, as before
    assert not scrubber.scan_bytes(hugs.encode(), [])
    assert scrubber.scan_bytes(("love xoxo-2026-" + _alnum(12, digits) + "-forever").encode(), [])


def test_a_long_digit_run_in_a_key_body_costs_one_pass() -> None:
    """A key body or a PEM line that is a long digit run before a lower-case letter is checked in
    one pass: the CamelCase check backtracked over every split of the digits (24 digits took a
    second, 32 never ended in two minutes), which hung the scrubber on such output."""
    import time

    scrubber = CanaryScrubber()
    extended = CanaryScrubber(patterns=EXTENDED_PATTERNS)
    head = "-----BEGIN " + "PRIVATE KEY-----"
    started = time.monotonic()
    for n in (32, 40, 300):
        assert scrubber.scan_bytes(("x sk-" + "1" * n + "a y").encode(), [])
        extended.scan_bytes((head + "\n" + "1" * n + "a\n").encode(), [])
    assert time.monotonic() - started < 2.0


# ------------------------------- round 7: CamelCase pieces with a short first word or K8s-style words

_SHORT_FIRST_WORD_PIECES = (
    "isEnabledFeatureFlag42Rollout",
    "gRPCStreamingTimeoutFix42",
    "UpgradeK8sClusterIngress42",
    "iOSPushNotificationRetry42",
    "VerifySha256sumOfArtifacts42",
)


@pytest.mark.parametrize("piece", _SHORT_FIRST_WORD_PIECES)
def test_key_between_lower_camel_pieces_with_a_short_first_word_is_found(piece: str) -> None:
    """R7-ST-4: a CamelCase piece needed a lower-case first word of 3+ letters, and a digit run
    followed by lower-case letters (K8s, Sha256sum) broke it, so a key between such pieces
    (`isEnabledFeatureFlag42Rollout-...-<key>-...`, two on each side so the 32 characters around the
    key hold no word between separators) was taken for base64 data: 40 of 40 missed. INTERFACES
    defines the piece 'optionally after a lower-case word', of any length."""
    from nacra.store import scrub

    assert scrub._camel_segment(piece.encode())
    scrubber = CanaryScrubber()
    variants = [piece.replace("42", str(n)) for n in (7, 9, 3, 42)]
    for rule, key in _EMBEDDABLE_KEYS.items():
        if rule == "regex:slack-token":  # its digits-and-dashes body is never base64 data anyway
            continue
        text = f"branch {variants[0]}-{variants[1]}-{key}-{variants[2]}-{variants[3]} pushed"
        assert rule in {f.rule for f in scrubber.scan_bytes(text.encode(), [])}, (piece, rule)
        assert key not in scrubber.redact(text, []), (piece, rule)


# ------------------------------------------------------------- round 10, C01: the pct form


_PCT_VALUE = "sk-FAKE-" + "abcd" * 8 + "-Zz"
_PCT_CANARY = Canary("account:labkey:env:LAB_KEY", SecretStr(_PCT_VALUE))


def _pct_all(value: str, upper: bool) -> str:
    return "".join(f"%{b:02X}" if upper else f"%{b:02x}" for b in value.encode())


@pytest.mark.parametrize(
    "encoded",
    [
        urllib.parse.quote(_PCT_VALUE).replace("-", "%2D"),  # '-' escaped, letters plain
        _pct_all(_PCT_VALUE, upper=True),
        _pct_all(_PCT_VALUE, upper=False),
        "".join(f"%{ord(c):02X}" if i % 2 else c for i, c in enumerate(_PCT_VALUE)),  # mixed
        _pct_all(_PCT_VALUE.upper(), upper=True),  # the case form, escaped
    ],
)
def test_redact_replaces_the_percent_encoded_canary_the_scanner_finds(encoded: str) -> None:
    scrubber = CanaryScrubber()
    text = f"GET /v1/models?key={encoded}&x=1 returned 401 (100% sure)"
    redacted = scrubber.redact(text, [_PCT_CANARY])
    assert f"[REDACTED:{_PCT_CANARY.name}]" in redacted
    assert _PCT_VALUE.lower() not in urllib.parse.unquote(redacted).lower()
    assert redacted.endswith("&x=1 returned 401 (100% sure)") and redacted.startswith("GET /v1/models?key=")
    assert scrubber.scan_bytes(redacted.encode(), [_PCT_CANARY]) == []


def test_redact_pct_handles_several_hits_and_wide_forms() -> None:
    scrubber = CanaryScrubber()
    once = urllib.parse.quote(_PCT_VALUE).replace("-", "%2D")
    wide = urllib.parse.quote(_PCT_VALUE.encode("utf-16-le"))
    text = f"a={once} b={once}%2F c={wide} d=%ZZ é"
    redacted = scrubber.redact(text, [_PCT_CANARY])
    assert redacted.count(f"[REDACTED:{_PCT_CANARY.name}]") == 3
    assert redacted.endswith("%2F c=[REDACTED:account:labkey:env:LAB_KEY] d=%ZZ é")
    assert scrubber.scan_bytes(redacted.encode(), [_PCT_CANARY]) == []
    plain = "no escapes here, 50% off"
    assert scrubber.redact(plain, [_PCT_CANARY]) == plain


def test_re2_prefilter_matches_pure_python_fallback_on_large_files(
    make_trial_dir: MakeTrialDir, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Buffers past the combined-RE2 threshold (64 KiB) with binary NULs, UTF-16/32 canaries,
    percent-encoded canaries and dense benign anchors must report the exact same findings and
    offsets with RE2 enabled as with the pure-Python fallback."""
    from nacra.store import scrub as scrub_module

    canaries = [
        Canary(name="acc:k1", value=SecretStr("sk-live-FAKEcanary01AbCdEfGhIjKlMn")),
        Canary(name="acc:k2", value=SecretStr("secret/with+slash&pct%20+café")),
    ]
    pad = b"A" * 80_000 + b"\x00\xff\xfe"
    root = make_trial_dir(
        files={
            "output/raw.log": pad + b"sk-live-FAKEcanary01AbCdEfGhIjKlMn",
            "output/upper.log": pad + b"SK-LIVE-FAKECANARY01ABCDEFGHIJKLMN",
            "output/u16.log": pad + "sk-live-FAKEcanary01AbCdEfGhIjKlMn".encode("utf-16-le"),
            "output/u32.log": pad + "sk-live-FAKEcanary01AbCdEfGhIjKlMn".encode("utf-32-be"),
            "output/pct_hit.log": pad + b"sk-live-FAKE%63anary01AbCdEfGhIjKlMn",
            "output/pct_clean.log": pad + b"hello%20world%20%20",
            "output/dense_bearer.log": (b"Authorization: none\n" * 4000)
            + b"Authorization: Bearer AbCdEf1234567890GhIjKlMnOpQr\n",
            "output/dense_openai.log": (b"sk-test-short " * 5000)
            + b"sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\n",
            "output/slack.log": pad + b"xoxb-1234567890-a\n",
            "output/jwt.log": pad
            + b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            + b"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n",
        }
    )
    fast = CanaryScrubber(patterns=EXTENDED_PATTERNS).scan(root, canaries)
    monkeypatch.setattr(scrub_module, "_re2", None)
    fallback = CanaryScrubber(patterns=EXTENDED_PATTERNS).scan(root, canaries)
    assert fast == fallback
    assert not fast.clean and len(fast.findings) >= 9
