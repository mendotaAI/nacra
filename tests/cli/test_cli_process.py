"""Process commands: init, up, serve, worker, mcp, hookup, and the default runtime's wiring."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from nacra.cli.main import app
from nacra.cli.runtime import DefaultRuntime, MissingComponent
from nacra.cli.state import CliState
from nacra.control import ports
from nacra.core.config import load_config
from nacra.core.models import Brief, Principal, Role

ALICE = Principal(user="alice", role=Role.OWNER)
REAL_ADDRESS_IN_USE = ports.address_in_use


def test_init_bootstraps_and_shows_the_token_once(cli, fx) -> None:
    result = cli("init", "--user", "alice", "--display-name", "Alice")
    assert result.exit_code == 0, result.output
    assert cli.runtime.bootstraps == [{"home": cli.home, "user": "alice", "display_name": "Alice"}]
    assert result.stdout.count(fx.token) == 1
    assert "claude mcp add --transport http nacra http://127.0.0.1:7733/mcp" in result.stdout
    assert (cli.home / "store").is_dir()


def test_init_can_write_the_token_to_a_private_file(cli, fx, tmp_path: Path) -> None:
    target = tmp_path / "secrets" / "token"
    result = cli("init", "--token-file", str(target))
    assert result.exit_code == 0, result.output
    assert fx.token not in result.output
    assert target.read_text().strip() == fx.token
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    again = cli("init", "--token-file", str(target))
    assert again.exit_code == 1 and "already exists" in again.stderr


def test_init_after_a_replay_does_not_invent_a_token(cli, fx) -> None:
    cli.runtime.issued = fx.issued(token=None)
    result = cli("init")
    assert result.exit_code == 0
    assert "shown only once" in result.stderr


def test_init_recovers_an_owner_token_on_an_existing_home(cli, fx, tmp_path: Path) -> None:
    missing = cli("init", "--recover-owner", "alice")
    assert missing.exit_code == 1 and "run `nacra init` first" in missing.output
    assert cli("init", "--user", "alice").exit_code == 0
    target = tmp_path / "owner.token"
    result = cli("init", "--recover-owner", "alice", "--token-file", str(target))
    assert result.exit_code == 0, result.output
    assert cli.runtime.recoveries == ["alice"] and len(cli.runtime.bootstraps) == 1
    assert target.read_text().strip() == fx.token and fx.token not in result.output
    # the token message says to give agents sub-tokens "(see below)": the hookup lines follow (R4 C25)
    assert "sub-tokens (see below)" in result.stdout
    below = result.stdout.split("sub-tokens (see below)", 1)[1]
    assert "with its own sub-token" in below and "token create --role controller" in below
    again = cli("--json", "init", "--recover-owner", "alice", "--token-file", str(tmp_path / "second.token"))
    assert again.exit_code == 0, again.output
    data = json.loads(again.stdout)
    assert data["recovered"] is True and data["hookup"] and fx.token not in again.stdout


def _old_format_home(home: Path) -> Path:
    """A home of format 1 (no ``home_format`` row) whose database still uses a rollback journal."""
    import sqlite3

    home.mkdir(parents=True)
    db = home / "nacra.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("INSERT INTO meta VALUES ('schema_version', '1')")
    conn.commit()
    conn.close()
    return db


def _snapshot(home: Path) -> tuple[list[str], str, bytes]:
    import hashlib

    db = (home / "nacra.db").read_bytes()
    return sorted(p.name for p in home.iterdir()), hashlib.md5(db).hexdigest(), db[18:20]


def test_init_refuses_an_existing_token_file_before_bootstrapping(cli, tmp_path: Path) -> None:
    existing = tmp_path / "owner.token"
    existing.write_text("old\n")
    result = cli("init", "--user", "alice", "--token-file", str(existing))
    assert result.exit_code == 1 and "already exists" in result.stderr
    assert "nothing was created or minted" in result.stderr
    assert cli.runtime.bootstraps == [] and not cli.home.exists()  # no home, no token
    assert existing.read_text() == "old\n"
    up = cli("up", "--token-file", str(existing))
    assert up.exit_code == 1 and cli.runtime.bootstraps == [] and cli.runtime.served == []
    bad_dir = tmp_path / "not-a-dir"
    bad_dir.write_text("")
    result = cli("init", "--token-file", str(bad_dir / "owner.token"))
    assert result.exit_code == 1 and "not a directory you can write to" in result.stderr
    bad_user = cli("init", "--user", "no spaces")
    assert bad_user.exit_code == 1 and "bad user id" in bad_user.stderr and not cli.home.exists()


def test_init_with_the_real_runtime_mints_nothing_for_an_existing_token_file(
    nacra_home: Path, tmp_path: Path
) -> None:
    existing = tmp_path / "owner.token"
    existing.write_text("old\n")
    result = CliRunner().invoke(
        app, ["init", "--token-file", str(existing)], obj=CliState(runtime=DefaultRuntime())
    )
    assert result.exit_code == 1 and "already exists" in result.stderr
    assert not (nacra_home / "nacra.db").exists()  # no database, so no row in tokens


def test_recover_owner_refuses_an_existing_token_file_before_minting(cli, tmp_path: Path) -> None:
    assert cli("init", "--user", "alice").exit_code == 0
    existing = tmp_path / "owner.token"
    existing.write_text("old\n")
    result = cli("init", "--recover-owner", "alice", "--token-file", str(existing))
    assert result.exit_code == 1 and "already exists" in result.stderr
    assert cli.runtime.recoveries == [] and existing.read_text() == "old\n"
    both = cli("init", "--recover-owner", "alice", "--user", "bob")
    assert both.exit_code == 1 and "leave out --user" in both.stderr and cli.runtime.recoveries == []


def test_init_on_a_refused_home_leaves_it_unchanged(cli) -> None:
    _old_format_home(cli.home)
    before = _snapshot(cli.home)
    assert before[2] == b"\x01\x01"  # a rollback journal, not WAL
    for args in (["init", "--user", "q"], ["up"], ["init", "--recover-owner", "q"]):
        result = cli(*args)
        assert result.exit_code == 1, args
        assert "error: conflict" in result.stderr and "home format 1" in result.stderr
        assert _snapshot(cli.home) == before, args
    assert cli.runtime.bootstraps == [] and cli.runtime.served == [] and cli.runtime.recoveries == []


def test_serve_refuses_a_foreign_home_before_the_hookup(cli) -> None:
    """`nacra serve` on a home of another format prints only the refusal, as `up` does (R3 C40)."""
    _old_format_home(cli.home)
    before = _snapshot(cli.home)
    for args in (["serve"], ["--json", "serve"]):
        result = cli(*args)
        assert result.exit_code == 1, args
        assert "home format 1" in result.output and "Connect each agent" not in result.output
        assert "snippets" not in result.stdout and "mcp add" not in result.output
    assert cli.runtime.served == [] and _snapshot(cli.home) == before


def test_serve_reports_a_disk_error_opening_the_database_before_the_hookup(cli, monkeypatch) -> None:
    """R5-CH-7: a home whose database cannot be opened for a disk error (a full disk, a file-size
    limit) is `unavailable` in one line, or the wire error under --json, with exit code 3."""
    import sqlite3

    from nacra.control.db import Database

    Database(cli.home / "nacra.db").close()

    def connect(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(sqlite3, "connect", connect)
    result = cli("serve")
    assert result.exit_code == 3 and "Connect each agent" not in result.output
    assert "cannot open the database" in result.stderr and "free disk space" in result.stderr
    result = cli("--json", "serve")
    assert result.exit_code == 3
    error = json.loads(result.stdout)["error"]
    assert error["code"] == "unavailable" and error["reason"] == "disk" and "disk I/O error" in error["error"]
    assert cli.runtime.served == []


def test_a_database_on_a_refused_home_switches_nothing(tmp_path: Path) -> None:
    from nacra.control.db import Database, HomeFormatError

    home = tmp_path / "home"
    db = _old_format_home(home)
    before = _snapshot(home)
    with pytest.raises(HomeFormatError) as err:
        Database(db)
    assert err.value.expected == 2 and _snapshot(home) == before


def test_init_revokes_the_owner_token_it_could_not_write(cli, fx, monkeypatch, tmp_path: Path) -> None:
    import errno

    def full_disk(path: Path, value: str) -> None:
        path.write_text(value[:3])  # a partial write, then the disk is full
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr("nacra.cli.main.write_secret_file", full_disk)
    target = tmp_path / "owner.token"
    result = cli("init", "--user", "alice", "--token-file", str(target))
    assert result.exit_code == 1
    assert cli.runtime.revoked == [cli.runtime.issued.info.id]
    assert "No space left on device" in result.stderr and "revoked the new token" in result.stderr
    assert "nacra init --recover-owner alice --token-file" in result.stderr
    assert not target.exists() and fx.token not in result.output


def test_the_real_runtime_revokes_a_token_init_could_not_write(nacra_home: Path, monkeypatch) -> None:
    from nacra.cli import main
    from nacra.control.auth import TOKEN_PREFIX
    from nacra.control.plane import ControlPlane

    def refuse(path: Path, value: str) -> None:
        raise PermissionError(13, "Permission denied")

    real_write = main.write_secret_file
    monkeypatch.setattr(main, "write_secret_file", refuse)
    target = nacra_home.parent / "owner.token"
    result = CliRunner().invoke(
        app, ["init", "--user", "alice", "--token-file", str(target)], obj=CliState(runtime=DefaultRuntime())
    )
    assert result.exit_code == 1 and "revoked the new token" in result.stderr, result.output
    plane = ControlPlane(load_config(nacra_home, env={}))
    try:
        (token,) = plane.repo.tokens()
        assert token.revoked and token.user == "alice"
    finally:
        plane.close()
    monkeypatch.setattr(main, "write_secret_file", real_write)
    new_file = nacra_home.parent / "new.token"
    recovered = CliRunner().invoke(
        app,
        ["init", "--recover-owner", "alice", "--token-file", str(new_file)],
        obj=CliState(runtime=DefaultRuntime()),
    )
    assert recovered.exit_code == 0, recovered.output  # the way back the error named
    assert new_file.read_text().strip().startswith(TOKEN_PREFIX)


def test_init_json_is_one_object(cli, fx, tmp_path: Path) -> None:
    import json

    target = tmp_path / "owner.token"
    result = cli("--json", "init", "--user", "alice", "--token-file", str(target))
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)  # the whole of stdout is one object
    assert data["home"] == str(cli.home) and data["initialized"] is True
    assert (data["user"], data["token_id"]) == ("alice", cli.runtime.issued.info.id)
    assert data["token_file"] == str(target) and data["token"] is None
    assert fx.token not in result.output and target.read_text().strip() == fx.token
    assert data["hookup"]["agents_dir"].endswith("/nacra-home/agents") and data["hookup"]["snippets"]
    recovered = cli("init", "--recover-owner", "alice", "--json")  # no file: the value, once
    assert recovered.exit_code == 0, recovered.output
    again = json.loads(recovered.stdout)
    assert again["recovered"] is True and again["token"] == fx.token and again["token_file"] is None
    up = cli("--json", "up")
    assert up.exit_code == 0 and json.loads(up.stdout)["initialized"] is False
    assert json.loads(cli("--json", "serve").stdout)["snippets"]  # as nacra --json hookup prints them


def test_home_format_conflict_says_which_format_this_version_reads(cli) -> None:
    import json

    _old_format_home(cli.home)
    result = cli("--json", "init")
    assert result.exit_code == 1
    error = json.loads(result.stdout)["error"]
    assert (error["code"], error["reason"], error["current"], error["expected"]) == (
        "conflict",
        "home_format",
        1,
        2,
    )
    assert "move the home aside" in error["fix"] and "nacra init" in error["fix"]  # no server involved
    assert "current state" not in error["fix"]


def test_home_format_conflict_of_a_newer_home_says_to_run_that_version(tmp_path) -> None:
    from nacra.cli.runtime import _home_format_conflict
    from nacra.control.db import HOME_FORMAT, HomeFormatError

    err = _home_format_conflict(HomeFormatError(tmp_path / "nacra.db", HOME_FORMAT + 1))
    assert err is not None and err.details["reason"] == "home_format"
    assert err.details["fix"] == "run the Nacra version that created this home, or upgrade this installation"


def test_json_usage_errors_are_wire_form(cli) -> None:
    import json

    for args, message in (
        (["--json", "trials", "get"], "Missing argument"),
        (["trials", "get", "--json"], "Missing argument"),
        (["--json", "bogus-cmd"], "No such command"),
        (["--json", "trials", "list", "--limit", "0"], "--limit"),
        (["--json", "--bogus"], "No such option"),
    ):
        result = cli(*args)
        assert result.exit_code == 2, args
        error = json.loads(result.stdout)["error"]
        assert error["code"] == "usage" and message in error["message"], args
        assert error["usage"].startswith("Usage: ") and error["command"].startswith("nacra")
        assert result.stderr == "", args
    text = cli("trials", "get")
    assert text.exit_code == 2 and text.stdout == "" and "Missing argument" in text.stderr


def test_serve_prints_hookup_and_runs_the_daemon(cli) -> None:
    cli.runtime.exit_code = 5
    result = cli("serve", "--host", "127.0.0.1", "--port", "7744")
    assert result.exit_code == 5
    (cfg,) = cli.runtime.served
    assert (cfg.server.host, cfg.server.port) == ("127.0.0.1", 7744)
    assert "http://127.0.0.1:7744/mcp" in result.stdout
    assert "[mcp_servers.nacra]" in result.stdout and '"httpUrl"' in result.stdout


def test_serve_hookup_uses_the_public_url_not_the_client_url(cli, monkeypatch) -> None:
    (cli.home).mkdir(parents=True, exist_ok=True)
    (cli.home / "config.yaml").write_text("server:\n  public_url: https://cp.example.org\n")
    monkeypatch.setenv("NACRA_URL", "http://elsewhere.example:1")
    result = cli("serve", "--no-hookup")
    assert "mcp" not in result.stdout
    result = cli("serve")
    assert "https://cp.example.org/mcp" in result.stdout and "elsewhere" not in result.stdout


def test_up_initializes_only_once(cli, fx) -> None:
    first = cli("up", "--user", "alice")
    assert first.exit_code == 0, first.output
    assert fx.token in first.stdout and len(cli.runtime.bootstraps) == 1
    second = cli("up")
    assert second.exit_code == 0
    assert fx.token not in second.stdout and len(cli.runtime.bootstraps) == 1
    assert len(cli.runtime.served) == 2
    assert "claude mcp add" in second.stdout


@pytest.mark.parametrize("args", [["worker"], ["worker", "join"]])
def test_worker_join_applies_overrides(cli, tmp_path: Path, args: list[str]) -> None:
    result = cli(*args, "--work-dir", str(tmp_path / "spool"), "--slots", "3", "--label", "profile=dev")
    assert result.exit_code == 0, result.output
    (cfg,) = cli.runtime.workers
    assert cfg.worker.work_dir == (tmp_path / "spool").resolve()
    assert cfg.worker.slots == 3 and cfg.worker.labels == {"profile": "dev"}


def test_worker_rejects_unknown_actions(cli) -> None:
    assert cli("worker", "leave").exit_code == 2


def test_mcp_shim_acts_as_the_tokens_own_session(cli, monkeypatch, capsys) -> None:
    served: list[object] = []
    monkeypatch.setattr("nacra.mcp.stdio.run_stdio", lambda api, limits=None: served.append(api))
    monkeypatch.setenv("NACRA_TOKEN", "sk-test-FAKE-agent-token")
    result = cli("mcp", "--harness", "codex")
    assert result.exit_code == 0, result.output
    assert result.stdout == ""  # stdout belongs to the MCP protocol
    assert cli.runtime.controls == []  # nothing is contacted until the first tool call
    # a sub-token already is an agent session: one client, no session header
    cli.api.responses["whoami"] = ALICE.model_copy(
        update={
            "token_id": "tok_01JD3Z7K2M8Q4W5X6Y7Z8A9B0D",
            "agent_session": "ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0D",
        }
    )
    cli.api.responses["brief"] = "brief!"
    assert served[0].brief() == "brief!"  # type: ignore[attr-defined]
    (only,) = cli.runtime.controls
    assert only["session"] is None and only["harness"] == "codex" and only["token_file"] is None
    served[0].brief()  # type: ignore[attr-defined]
    assert len(cli.runtime.controls) == 1  # resolved once
    # an allowed human token still acts as an agent session, the token's own one, with a warning
    assert cli("mcp", "--allow-human-token").exit_code == 0
    cli.api.responses["whoami"] = ALICE.model_copy(update={"token_id": "tok_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C"})
    served[1].brief()  # type: ignore[attr-defined]
    probe, own = cli.runtime.controls[1:]
    assert probe["session"] is None and own["session"] == "ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C"
    assert "not an agent sub-token" in capsys.readouterr().err


def test_mcp_shim_refuses_the_client_token_file_fallback(cli, monkeypatch, tmp_path: Path) -> None:
    from nacra.core.errors import PolicyDenied

    served: list[object] = []
    monkeypatch.setattr("nacra.mcp.stdio.run_stdio", lambda api, limits=None: served.append(api))
    cli.home.mkdir(parents=True)
    (cli.home / "owner.token").write_text("sk-test-FAKE-owner-token\n")
    (cli.home / "config.yaml").write_text("client: {token_file: owner.token}\n")  # the quick start
    result = cli("mcp", "--harness", "codex")
    assert result.exit_code == 1 and served == []
    assert "NACRA_TOKEN or --token-file" in result.stderr and "client.token_file" in result.stderr
    # a human token is refused at the first call, with what to do instead
    monkeypatch.setenv("NACRA_TOKEN", "sk-test-FAKE-human-token")
    assert cli("mcp").exit_code == 0
    cli.api.responses["whoami"] = ALICE.model_copy(update={"token_id": "tok_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C"})
    cli.api.responses["brief"] = "brief!"
    with pytest.raises(PolicyDenied) as err:
        served[0].brief()  # type: ignore[attr-defined]
    assert err.value.rule == "core.mcp.sub_token" and "token create" in err.value.fix
    assert "brief" not in cli.api.names()
    with pytest.raises(PolicyDenied):  # every call, not only the first
        served[0].brief()  # type: ignore[attr-defined]
    # --token-file wins over NACRA_TOKEN, and is the only file read
    agent = tmp_path / "agent.token"
    agent.write_text("sk-test-FAKE-agent-token\n")
    assert cli("mcp", "--token-file", str(agent)).exit_code == 0
    cli.api.responses["whoami"] = ALICE.model_copy(
        update={
            "token_id": "tok_01JD3Z7K2M8Q4W5X6Y7Z8A9B0D",
            "agent_session": "ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0D",
        }
    )
    assert served[1].brief() == "brief!"  # type: ignore[attr-defined]
    assert cli.runtime.controls[-1]["token_file"] == agent.resolve()
    import os

    assert "NACRA_TOKEN" not in os.environ
    missing = cli("mcp", "--token-file", str(tmp_path / "nope"))
    assert missing.exit_code == 1 and "does not exist" in missing.stderr


def test_mcp_session_must_be_a_session_id(cli, monkeypatch) -> None:
    monkeypatch.setattr("nacra.mcp.stdio.run_stdio", lambda api, limits=None: None)
    monkeypatch.setenv("NACRA_TOKEN", "sk-test-FAKE-agent-token")
    assert cli("mcp", "--session", "ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C").exit_code == 0
    bad = cli("mcp", "--session", "abc")
    assert bad.exit_code == 1 and "ses_" in bad.stderr


def test_mcp_shim_keeps_http_request_lines_out_of_its_log(cli, monkeypatch) -> None:
    import logging

    monkeypatch.setattr("nacra.mcp.stdio.run_stdio", lambda api, limits=None: None)
    monkeypatch.setenv("NACRA_TOKEN", "sk-test-FAKE-agent-token")
    loggers = [logging.getLogger(name) for name in ("httpx", "httpcore")]
    saved = [(logger.level, list(logger.filters)) for logger in loggers]
    try:
        for logger in loggers:
            logger.setLevel(logging.NOTSET)
        assert cli("mcp").exit_code == 0
        assert all(logger.level == logging.WARNING for logger in loggers)
        assert logging.getLogger("httpx").filters  # URLs lose their query strings
    finally:
        for logger, (level, filters) in zip(loggers, saved, strict=True):
            logger.setLevel(level)
            logger.filters[:] = filters


def test_hookup_and_version(cli) -> None:
    result = cli("hookup", "https://cp.example.org")
    assert "https://cp.example.org/mcp" in result.stdout
    assert "$NACRA_AGENT_TOKEN" in result.stdout and "--agent claude --harness claude-code" in result.stdout
    assert cli("version").exit_code == 0


def test_global_url_option_overrides_the_config(cli, fx) -> None:
    cli.api.responses["brief"] = Brief(scope="all", cursor=1, generated_at=fx.now)
    result = cli("--url", "http://10.0.0.9:7733", "brief")
    assert result.exit_code == 0, result.output
    assert cli.runtime.controls[0]["url"] == "http://10.0.0.9:7733"


# ========================================================================= default runtime


def test_default_runtime_needs_a_token(nacra_home: Path) -> None:
    result = CliRunner().invoke(app, ["brief"], obj=CliState(runtime=DefaultRuntime()))
    assert result.exit_code == 1
    assert "error: unauthorized" in result.stderr and "NACRA_TOKEN" in result.stderr


def test_empty_nacra_token_exits_2_without_using_the_token_file(nacra_home: Path, monkeypatch) -> None:
    """R5 C30: `NACRA_TOKEN=$(cat missing) nacra ...` must not act as the owner whose token
    client.token_file holds: exit 2 (a usage error) before any client exists, in both output forms,
    and the stdio shim refuses it the same way."""
    created: list[str] = []
    module = type("M", (), {"HttpControlClient": lambda url, token, **kw: created.append(token)})
    monkeypatch.setattr("nacra.cli.runtime.wait_for_local_server", lambda cfg: None)
    monkeypatch.setattr("nacra.cli.runtime.importlib.import_module", lambda name: module)
    nacra_home.mkdir(parents=True)
    (nacra_home / "owner.token").write_text("sk-test-FAKE-owner-token\n")
    (nacra_home / "config.yaml").write_text("client: {token_file: owner.token}\n")
    monkeypatch.setenv("NACRA_TOKEN", "")
    runner = CliRunner()
    result = runner.invoke(app, ["brief"], obj=CliState(runtime=DefaultRuntime()))
    assert result.exit_code == 2, result.output
    assert "error: usage: NACRA_TOKEN is set but empty (did a $(cat ...) fail?)" in result.stderr
    assert "unset it to use client.token_file" in result.stderr
    as_json = runner.invoke(app, ["--json", "approve", "pl_x"], obj=CliState(runtime=DefaultRuntime()))
    assert as_json.exit_code == 2 and json.loads(as_json.stdout)["error"]["code"] == "usage"
    shim = runner.invoke(app, ["mcp"], obj=CliState(runtime=DefaultRuntime()))
    assert shim.exit_code == 2 and "NACRA_TOKEN is set but empty" in shim.stderr
    assert created == []  # no client, so no request with the owner's token


def test_an_empty_token_file_names_the_flag(nacra_home: Path, tmp_path: Path, monkeypatch) -> None:
    """Round 7 (C32c): `nacra worker --token-file <empty file>` said 'field: client.token_file',
    although the file came from --token-file; it names the flag now, as the stdio shim does, and
    exits 2 before any client exists."""
    created: list[str] = []
    module = type("M", (), {"HttpControlClient": lambda url, token, **kw: created.append(token)})
    monkeypatch.setattr("nacra.cli.runtime.importlib.import_module", lambda name: module)
    empty = tmp_path / "e.token"
    empty.write_text("")
    empty.chmod(0o600)
    runner = CliRunner()
    for command in (["worker", "--token-file", str(empty)], ["mcp", "--token-file", str(empty)]):
        result = runner.invoke(app, command, obj=CliState(runtime=DefaultRuntime()))
        assert result.exit_code == 2, result.output
        assert f"token file {empty} is empty" in result.stderr
        before_fix = result.stderr.split("fix:")[0]
        assert "field: --token-file" in result.stderr and "client.token_file" not in before_fix
    assert created == []


def test_default_runtime_reports_missing_components(nacra_home: Path, monkeypatch) -> None:
    cfg = load_config(nacra_home, env={})
    runtime = DefaultRuntime()
    monkeypatch.setattr("nacra.cli.runtime.importlib.import_module", _no_module)
    with pytest.raises(MissingComponent, match=r"nacra\.worker\.run_worker"):
        runtime.run_worker(cfg, object())  # type: ignore[arg-type]
    monkeypatch.setenv("NACRA_TOKEN", "sk-test-FAKE-runtime")
    with pytest.raises(MissingComponent, match="HttpControlClient"):
        runtime.control(load_config(nacra_home))


def test_missing_component_exit_code(nacra_home: Path, monkeypatch) -> None:
    monkeypatch.setattr("nacra.cli.runtime.importlib.import_module", _no_module)
    monkeypatch.setenv("NACRA_TOKEN", "sk-test-FAKE-worker")
    result = CliRunner().invoke(app, ["worker"], obj=CliState(runtime=DefaultRuntime()))
    assert result.exit_code == 3
    assert "not available" in result.stderr


def test_default_runtime_passes_token_session_and_harness(nacra_home: Path, monkeypatch) -> None:
    created: list[tuple[str, str, str | None, str | None]] = []
    options: list[dict[str, object]] = []

    class FakeClient:
        def __init__(
            self, url: str, token: str, session: str | None = None, harness: str | None = None, **kw
        ) -> None:
            created.append((url, token, session, harness))
            options.append(kw)

    module = type("M", (), {"HttpControlClient": FakeClient})
    monkeypatch.setattr("nacra.cli.runtime.wait_for_local_server", lambda cfg: None)
    monkeypatch.setattr("nacra.cli.runtime.importlib.import_module", lambda name: module)
    monkeypatch.setenv("NACRA_TOKEN", "sk-test-FAKE-runtime")
    DefaultRuntime().control(load_config(nacra_home), session="ses_x", harness="codex")
    assert created == [("http://127.0.0.1:7733", "sk-test-FAKE-runtime", "ses_x", "codex")]
    nacra_home.mkdir(parents=True, exist_ok=True)
    (nacra_home / "config.yaml").write_text("worker: {upload_stall_s: 7}\n")
    DefaultRuntime().worker_api(load_config(nacra_home))
    assert created[1] == ("http://127.0.0.1:7733", "sk-test-FAKE-runtime", None, None)
    # the CLI prints a mutation's warnings, so its client does not log them too (round 7, C16); the
    # worker gets its upload stall limit
    assert options == [{"log_mutation_notes": False}, {"upload_stall_s": 7.0}]


def test_the_resend_advice_is_the_cli_s_the_shim_s_or_none(nacra_home: Path, monkeypatch) -> None:
    """A mutation sent without an answer: the CLI says to run the command again, the MCP shim tells
    the agent to send the call again with the same op_id, the worker (it retries) gets neither (C37)."""
    from nacra.cli.main import _for_agents
    from nacra.control.client import AGENT_RESEND_FIX, CLI_RESEND_FIX

    monkeypatch.setattr("nacra.cli.runtime.wait_for_local_server", lambda cfg: None)
    monkeypatch.setenv("NACRA_TOKEN", "sk-test-FAKE-runtime")
    cfg = load_config(nacra_home)
    cli_client = DefaultRuntime().control(cfg)
    worker_client = DefaultRuntime().worker_api(cfg)
    shim_client = _for_agents(DefaultRuntime().control(cfg, session="ses_x"))
    try:
        assert cli_client.resend_fix == CLI_RESEND_FIX  # type: ignore[attr-defined]
        assert shim_client.resend_fix == AGENT_RESEND_FIX
        assert "nacra" not in worker_client.resend_fix  # type: ignore[attr-defined]
        # the CLI and the shim show a mutation's warnings; the worker logs them (round 7, C16)
        assert cli_client.log_mutation_notes is False and shim_client.log_mutation_notes is False  # type: ignore[attr-defined]
        assert worker_client.log_mutation_notes is True  # type: ignore[attr-defined]
    finally:
        for c in (cli_client, worker_client, shim_client):
            c.close()  # type: ignore[attr-defined]


def test_default_runtime_serve_passes_config_through_env(nacra_home: Path, monkeypatch) -> None:
    seen: dict[str, str] = {}

    def fake_main(argv: list[str]) -> int:
        import os

        seen.update({k: os.environ[k] for k in ("NACRA_HOME", "NACRA_HOST", "NACRA_PORT")})
        return 0

    module = type("M", (), {"main": staticmethod(fake_main)})
    monkeypatch.setattr("nacra.cli.runtime.importlib.import_module", lambda name: module)
    for var in ("NACRA_HOST", "NACRA_PORT"):
        monkeypatch.setenv(var, "restored-after-the-test")  # serve() sets them; monkeypatch undoes it
    cfg = load_config(nacra_home, env={})
    cfg = cfg.model_copy(update={"server": cfg.server.model_copy(update={"port": 7799})})
    assert DefaultRuntime().serve(cfg) == 0
    assert seen == {"NACRA_HOME": str(nacra_home), "NACRA_HOST": "127.0.0.1", "NACRA_PORT": "7799"}


def _no_module(name: str) -> object:
    raise ImportError(name)


def test_default_runtime_bootstraps_in_process_and_closes(nacra_home: Path, monkeypatch, fx) -> None:
    events: list[object] = []

    class FakePlane:
        def __init__(self, cfg) -> None:
            events.append(("open", cfg.home))

        def bootstrap(self, user: str, display_name: str = ""):
            events.append(("bootstrap", user, display_name))
            return fx.issued()

        def close(self) -> None:
            events.append("close")

    module = type("M", (), {"ControlPlane": FakePlane})
    monkeypatch.setattr("nacra.cli.runtime.importlib.import_module", lambda name: module)
    issued = DefaultRuntime().bootstrap(load_config(nacra_home, env={}), user="alice", display_name="A")
    assert issued.token == fx.token
    assert events == [("open", nacra_home), ("bootstrap", "alice", "A"), "close"]


def test_hookup_uses_the_configured_home(cli, monkeypatch, tmp_path: Path) -> None:
    import json

    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    text = cli("hookup").stdout
    assert f"--token-file {cli.home}/agents/claude-code.token" in text
    assert "~/.nacra/agents" not in text
    # not the default home: every nacra line names it, so pasting it elsewhere uses this home
    assert text.count(f"nacra --home {cli.home} token create") == 5  # one per agent harness
    assert f"-- nacra --home {cli.home} mcp" in text
    init = cli("init", "--user", "alice")
    assert f"{cli.home}/agents/codex.token" in init.stdout
    as_json = json.loads(cli("hookup", "--json").stdout)
    assert as_json["agents_dir"] == f"{cli.home}/agents"
    harnesses = [s["harness"] for s in as_json["snippets"]]
    assert harnesses[0] == "Claude Code" and "Gemini CLI" in harnesses
    assert all(isinstance(s["setup"], list) and s["text"] for s in as_json["snippets"])
    # a home under the user's home directory is printed with ~
    monkeypatch.setenv("HOME", str(cli.home.parent))
    assert f"~/{cli.home.name}/agents/claude-code.token" in cli("hookup").stdout
    assert f"nacra --home ~/{cli.home.name} token create" in cli("hookup").stdout


def test_json_anywhere_and_json_errors(cli, fx) -> None:
    import json

    from nacra.core.api import api_revision
    from nacra.core.errors import NotFound

    assert json.loads(cli("version", "--json").stdout) == {
        "version": __import__("nacra").__version__,
        "api_revision": api_revision(),
    }
    cli.api.responses["trial_list"] = []
    listed = cli("trials", "list", "--json")
    assert listed.exit_code == 0
    assert json.loads(listed.stdout) == {"trials": [], "truncated": False, "next_after": None}
    cli.api.responses["trial_get"] = NotFound("trial", "tr_x")
    missing = cli("trials", "get", "tr_x", "--json")
    assert missing.exit_code == 1
    assert json.loads(missing.stdout) == {"error": NotFound("trial", "tr_x").to_dict()}
    assert json.loads(missing.stdout)["error"]["fix"].startswith("check the trial id: trial_list")
    assert missing.stderr == ""
    text = cli("trials", "get", "tr_x")
    assert text.exit_code == 1 and text.stderr.startswith("error: not_found") and text.stdout == ""
    # after `--` it is an argument, not the flag
    from nacra.core.models import JournalNote

    note = JournalNote(
        id="jn_01JD3Z7K2M8Q4W5X6Y7Z8A9B0C", kind="note", author=ALICE, text="--json", ts=fx.now
    )
    cli.api.responses["journal_append"] = fx.mutation(note)
    written = cli("journal", "note", "--", "--json")
    assert written.exit_code == 0, written.output
    assert cli.api.last("journal_append")["arg0"] == "--json" and not written.stdout.startswith("{")


def test_role_choices_leave_out_system(cli) -> None:
    result = cli("user", "add", "bob", "--role", "system")
    assert result.exit_code == 2 and "system" in result.output  # a usage error, not a pydantic dump
    assert "errors.pydantic.dev" not in result.output
    assert cli("token", "create", "--role", "system").exit_code == 2


def test_flags_show_no_value_type_in_help(cli) -> None:
    out = cli("events", "--help").stdout
    follow = next(line for line in out.splitlines() if "--follow" in line)
    assert "<bool>" not in follow


@pytest.mark.parametrize("command", ["up", "serve"])
def test_a_busy_port_fails_before_anything_is_printed(cli, command: str, monkeypatch) -> None:
    import socket

    monkeypatch.setattr(ports, "address_in_use", REAL_ADDRESS_IN_USE)  # the cli fixture stubs it

    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        result = cli(command, "--port", str(port))
    assert result.exit_code == 5
    assert "already in use" in result.stderr and result.stdout == ""  # no hookup, no token
    assert cli.runtime.bootstraps == [] and cli.runtime.served == []


@pytest.mark.parametrize("command", ["up", "serve"])
def test_json_serve_port_in_use_prints_the_wire_error(cli, command: str, monkeypatch) -> None:
    """Under --json a taken address is the wire error on stdout, with exit code 5 kept (R4 C22)."""
    import socket

    monkeypatch.setattr(ports, "address_in_use", REAL_ADDRESS_IN_USE)  # the cli fixture stubs it

    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        result = cli("--json", command, "--host", "127.0.0.1", "--port", str(port))
    assert result.exit_code == 5
    error = json.loads(result.stdout)["error"]
    assert (error["code"], error["reason"], error["host"], error["port"]) == (
        "unavailable",
        "address_in_use",
        "127.0.0.1",
        port,
    )
    assert "already in use" in error["message"] and "--port" in error["fix"]
    assert cli.runtime.bootstraps == [] and cli.runtime.served == []


def test_commands_wait_for_a_local_nacrad_that_is_starting(nacra_home: Path, capsys) -> None:
    import os
    import socket

    from nacra.cli.runtime import STARTED_WAIT_S, STARTING_WAIT_S, wait_for_local_server
    from nacra.core.config import ensure_home

    with socket.socket() as probe:  # a free port nobody listens on
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    cfg = load_config(nacra_home, env={"NACRA_PORT": str(port)})
    ensure_home(cfg)
    now = [0.0]
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    wait_for_local_server(cfg, clock=lambda: now[0], sleep=sleep)
    assert STARTING_WAIT_S <= now[0] < STARTING_WAIT_S + 1  # may be starting: a short wait
    assert "waiting for nacrad" in capsys.readouterr().err
    (cfg.run_dir / "nacrad.pid").write_text(f"{os.getpid()}\n")  # alive, not listening yet
    now[0] = 0.0
    wait_for_local_server(cfg, clock=lambda: now[0], sleep=sleep)
    assert STARTED_WAIT_S <= now[0] < STARTED_WAIT_S + 1
    with socket.socket() as server:  # listening: no wait at all
        server.bind(("127.0.0.1", port))
        server.listen(1)
        now[0], slept[:] = 0.0, []
        wait_for_local_server(cfg, clock=lambda: now[0], sleep=sleep)
        assert slept == []
    remote = cfg.model_copy(
        update={"client": cfg.client.model_copy(update={"url": "https://cp.example.org"})}
    )
    wait_for_local_server(remote, clock=lambda: now[0], sleep=sleep)  # never waits for a remote server
    assert slept == []


def test_examples_are_copied_out(cli, tmp_path: Path) -> None:
    from nacra.mcp.shaping import parse_campaign_spec
    from nacra.tasks.layout import is_task_dir

    dest = tmp_path / "ex"
    result = cli("examples", str(dest))
    assert result.exit_code == 0, result.output
    for rel in (
        "campaign.yaml",
        "campaign-harbor.yaml",
        "campaign-rl.yaml",
        "policies/confirm_completed.cel",
        "tasks/hello/environment/agent.py",
        "tasks/hello/tests/check.py",
        "AGENTS.md",
    ):
        assert (dest / rel).is_file(), rel
    spec = parse_campaign_spec((dest / "campaign.yaml").read_text())
    assert {a.harness.kind for a in spec.arms} == {"command"} and not any(a.accounts for a in spec.arms)
    assert "harbor" in {
        a.harness.kind for a in parse_campaign_spec((dest / "campaign-harbor.yaml").read_text()).arms
    }
    rl = parse_campaign_spec((dest / "campaign-rl.yaml").read_text())
    assert rl.stop_when.mode == "expr" and rl.arms[0].policy_version is not None
    assert is_task_dir(dest / "tasks" / "hello")
    again = cli("examples", str(dest))
    assert again.exit_code == 1 and "already has" in again.stderr


def test_examples_into_a_file_is_a_clean_error(cli, tmp_path: Path) -> None:
    import json

    afile = tmp_path / "afile"
    afile.write_text("mine\n")
    for dest, message in ((afile, "is not a directory"), (afile / "sub", "is not a directory")):
        result = cli("examples", str(dest))
        assert result.exit_code == 1 and isinstance(result.exception, SystemExit)  # no traceback
        assert result.stderr.startswith("error: invalid:") and message in result.stderr
    as_json = json.loads(cli("--json", "examples", str(afile)).stdout)
    assert as_json["error"]["code"] == "invalid" and as_json["error"]["fix"]
    assert afile.read_text() == "mine\n"


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root writes anywhere")
def test_examples_into_an_unwritable_dir_is_invalid(cli, tmp_path: Path, monkeypatch) -> None:
    """A parent you cannot write to is a clean `invalid` with a fix, not a traceback (R3 C41)."""
    import json

    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        for dest in (ro / "sub", ro / "sub" / "deeper", ro):
            result = cli("examples", str(dest))
            assert result.exit_code == 1 and isinstance(result.exception, SystemExit), dest  # no traceback
            assert (
                result.stderr.startswith("error: invalid: cannot ") and "permission denied" in result.stderr
            )
            assert "fix: choose a directory you can write to" in result.stderr
        error = json.loads(cli("--json", "examples", str(ro / "sub")).stdout)["error"]
        assert error["code"] == "invalid" and "not writable" in error["message"] and error["fix"]
        assert list(ro.iterdir()) == []
    finally:
        ro.chmod(0o700)
    # an OSError the check cannot foresee (a full disk) is reported too, with what was written
    calls = {"n": 0}
    original = Path.write_bytes

    def full_disk(self: Path, data: bytes) -> int:
        calls["n"] += 1
        if calls["n"] > 1:
            raise OSError(28, "No space left on device")
        return original(self, data)

    monkeypatch.setattr(Path, "write_bytes", full_disk)
    result = cli("examples", str(tmp_path / "full"))
    assert result.exit_code == 1 and isinstance(result.exception, SystemExit)
    assert "no space left on device; 1 of " in result.stderr and "file(s) were written" in result.stderr


def test_examples_prefer_the_packaged_copy(monkeypatch, tmp_path: Path) -> None:
    from nacra.cli import examples

    packaged = tmp_path / "pkg"
    (packaged / "_examples" / "policies").mkdir(parents=True)
    (packaged / "_examples" / "campaign.yaml").write_text("name: x\n")
    (packaged / "_examples" / "policies" / "p.cel").write_text("// hook: confirm\ntrue\n")
    (packaged / "_examples" / "__pycache__").mkdir()
    monkeypatch.setattr(examples.resources, "files", lambda name: packaged)
    assert [rel for rel, _ in examples.example_files()] == [
        "campaign.yaml",
        "policies/p.cel",
        "adapters/nacra_adapter_sdk.py",
    ]


def test_examples_copy_the_adapter_sdk_next_to_the_echo_adapter(cli, tmp_path: Path) -> None:
    """R9-NC-9: examples/README.md says the SDK is copied next to echo_adapter.py, which imports it."""
    import subprocess
    import sys

    from nacra.sdk import SDK_PATH

    dest = tmp_path / "ex"
    assert cli("examples", str(dest)).exit_code == 0
    assert (dest / "adapters" / "nacra_adapter_sdk.py").read_bytes() == SDK_PATH.read_bytes()
    # the copied adapter imports the copied SDK (-I: no PYTHONPATH, no current directory)
    probe = "import sys; sys.path.insert(0, sys.argv[1]); import echo_adapter"
    done = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(dest / "adapters")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr


def test_the_wheel_ships_the_examples() -> None:
    import tomllib

    root = Path(__file__).resolve().parents[2]
    project = tomllib.loads((root / "pyproject.toml").read_text())
    included = project["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    assert included == {"examples": "nacra/_examples", "AGENTS.md": "nacra/_examples/AGENTS.md"}
    assert (root / "examples" / "campaign.yaml").is_file() and (root / "AGENTS.md").is_file()
