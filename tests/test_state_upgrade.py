"""The gateway's state folder: upgrade to version 2, backups, one gateway at a time, and audit retention."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import date

import httpx
import pytest
import yaml
from helpers import IS_WINDOWS, free_port, isolated_env, serve
from test_dashboard import grant
from test_oauth import COMPUTER_TOKEN, PASSPHRASE, next_code

from contextbridge.computer.audit import AuditError, ComputerAuditLog
from contextbridge.computer.server import main, prune_audit_log
from contextbridge.oauth import totp
from contextbridge.oauth.accounts import Accounts
from contextbridge.oauth.migrate import StateInUse, backups, exclusive_state, migrate_oauth_state
from contextbridge.oauth.store import OAuthStateError, OAuthStore
from contextbridge.oauth.usage import UsageCounter, archive_counts, archive_path


def version_1(tmp_path, *, clients: int = 1) -> OAuthStore:
    """An oauth.json as the previous release wrote it."""
    store = OAuthStore(tmp_path / "state" / "oauth.json")
    store.set_owner(PASSPHRASE, totp.new_secret())
    for n in range(clients):
        # Named apart: clients of one name are reconnects of one assistant, each replacing the one before.
        grant(store, client_id=f"client-{n}", name=f"Assistant {n}", devices=("hermes", "raven") if n % 2 else ("hermes",))
    state = json.loads(store.path.read_text())
    del state["accounts"], state["invites"]
    state["version"] = 1
    store.path.write_text(json.dumps(state))
    return OAuthStore(store.path)


@pytest.mark.parametrize("clients", [0, 1, 7])
def test_upgrade_keeps_everything_adds_the_admin_and_runs_once(tmp_path, clients):
    store = version_1(tmp_path, clients=clients)
    registry = store.path.with_name("devices.json")
    registry.write_text('{"version": 1}')
    original = store.path.read_bytes()
    old = json.loads(original)

    made = migrate_oauth_state(store, registry)
    assert [p.read_bytes() for p in made] == [original, b'{"version": 1}'] and registry.read_text() == '{"version": 1}'
    assert backups(store.path) == made[:1] and backups(registry) == made[1:]
    if not IS_WINDOWS:
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in [*made, store.path])
    new = json.loads(store.path.read_text())
    assert {k: v for k, v in new.items() if k not in ("version", "accounts", "invites")} == {
        k: v for k, v in old.items() if k != "version"
    }
    assert new["version"] == 2 and [a["kind"] for a in new["accounts"].values()] == ["admin"]
    assert store.verify_owner(PASSPHRASE, next_code(store)) is None

    settled = store.path.read_bytes()
    assert migrate_oauth_state(OAuthStore(store.path), registry) == [] and store.path.read_bytes() == settled
    assert len(backups(store.path)) == 1


def test_a_failed_upgrade_changes_nothing_and_names_the_backup(tmp_path, monkeypatch):
    store = version_1(tmp_path)
    original = store.path.read_bytes()

    def fail(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OAuthStateError, match="was not changed. Backups: .*before-v2"):
        migrate_oauth_state(store)
    monkeypatch.undo()
    assert store.path.read_bytes() == original
    assert migrate_oauth_state(store) and store.state["version"] == 2


def test_a_version_1_file_stays_usable_by_the_admin_command_until_the_gateway_restarts(tmp_path):
    store = version_1(tmp_path)
    store.unlock()
    store.set_owner(PASSPHRASE, totp.new_secret())
    state = json.loads(store.path.read_text())
    assert state["version"] == 1 and "accounts" not in state
    assert Accounts(store).all() == []


def test_unknown_versions_are_refused(tmp_path):
    store = version_1(tmp_path)
    store.path.write_text(store.path.read_text().replace('"version": 1', '"version": 3'))
    with pytest.raises(OAuthStateError, match="not a version"):
        migrate_oauth_state(store)
    assert backups(store.path) == []


def test_one_gateway_per_state_folder(tmp_path):
    with exclusive_state([tmp_path / "state", tmp_path / "state"]):
        with pytest.raises(StateInUse, match="already running"), exclusive_state([tmp_path / "state"]):
            pass
        with exclusive_state([tmp_path / "other"]):
            pass
    with exclusive_state([tmp_path / "state"]):
        pass


def test_a_real_gateway_upgrades_locks_and_hides_its_state(tmp_path):
    version_1(tmp_path)
    state = tmp_path / "state"
    config = tmp_path / "computer.yaml"
    ports = [free_port(), free_port()]

    def write(ports, **extra):
        config.write_text(yaml.safe_dump({
            "serve": {"port": ports[0], "audit_log": str(tmp_path / "audit.jsonl")},
            "audit": {"retention_days": 30},
            "filesystem": {"roots": [str(tmp_path)]},
            "remote": {"enabled": True, "port": ports[1], "public_url": "https://mcp.example.com",
                       "state": str(state / "oauth.json"), "accounts": {"enabled": True}, **extra},
        }), encoding="utf-8")

    write(ports)
    env = isolated_env(CONTEXTBRIDGE_COMPUTER_TOKEN=COMPUTER_TOKEN)
    from helpers import call

    with serve("contextbridge.computer", config, ports[0], env) as url:
        assert json.loads((state / "oauth.json").read_text())["version"] == 2
        [backup] = backups(state / "oauth.json")
        listing = call(url, COMPUTER_TOKEN, lambda c: c.call_tool("list_directory", {"path": str(state)}))
        assert "oauth.json" not in str(listing.structured_content)
        second = tmp_path / "second.yaml"
        write([free_port(), free_port()])
        second.write_text(config.read_text())
        refused = subprocess.run([sys.executable, "-m", "contextbridge.computer", "--config", str(second)],
                                 env=env, capture_output=True, text=True, timeout=60, check=False)
        assert refused.returncode == 1 and "already running" in refused.stderr
    write(ports)
    with serve("contextbridge.computer", config, ports[0], env):
        assert backups(state / "oauth.json") == [backup]


def test_the_access_log_leaves_out_link_tokens(tmp_path):
    OAuthStore(tmp_path / "state" / "oauth.json").set_owner(PASSPHRASE, totp.new_secret())
    ports, config, log = [free_port(), free_port()], tmp_path / "computer.yaml", tmp_path / "out.log"
    config.write_text(yaml.safe_dump({
        "serve": {"port": ports[0], "audit_log": str(tmp_path / "audit.jsonl")}, "audit": {"retention_days": 30},
        "filesystem": {"roots": [str(tmp_path)]},
        "remote": {"enabled": True, "port": ports[1], "public_url": "https://mcp.example.com",
                   "state": str(tmp_path / "state" / "oauth.json"), "accounts": {"enabled": True}},
    }), encoding="utf-8")
    with log.open("wb") as out:
        process = subprocess.Popen([sys.executable, "-m", "contextbridge.computer", "--config", str(config)],
                                   env=isolated_env(CONTEXTBRIDGE_COMPUTER_TOKEN=COMPUTER_TOKEN), stdout=out, stderr=out)
    try:
        with httpx.Client(transport=httpx.HTTPTransport(retries=8), base_url=f"http://127.0.0.1:{ports[1]}") as http:
            for page in ("invite", "reset"):
                answer = http.get(f"/account/{page}", params={"token": "very-secret-link"})
                assert answer.status_code == 404 and "does not work" in answer.text
    finally:
        process.terminate()
        process.wait(timeout=20)
    text = log.read_text(encoding="utf-8")
    assert "/account/invite?[hidden]" in text and "/account/reset?[hidden]" in text and "very-secret-link" not in text


@pytest.mark.parametrize(("remote", "audit", "message"), [
    ({"accounts": {"enabled": True}}, {}, "needs audit.retention_days"),
    ({"accounts": {"enabled": "yes"}}, {"retention_days": 90}, "must be true or false"),
    ({"accounts": {"enable": True}}, {"retention_days": 90}, "takes only"),
    ({}, {"retention_days": 0}, "from 1 to 3650"),
    ({"accounts": {"enabled": True, "google_client_id": "x"}}, {"retention_days": 90}, "CONTEXTBRIDGE_GOOGLE_CLIENT_SECRET"),
])
def test_bad_account_settings_stop_the_gateway(tmp_path, workspace, monkeypatch, remote, audit, message):
    monkeypatch.setenv("CONTEXTBRIDGE_COMPUTER_TOKEN", COMPUTER_TOKEN)
    monkeypatch.delenv("CONTEXTBRIDGE_GOOGLE_CLIENT_SECRET", raising=False)
    OAuthStore(tmp_path / "state" / "oauth.json").set_owner(PASSPHRASE, totp.new_secret())
    config = tmp_path / "computer.yaml"
    config.write_text(yaml.safe_dump({
        "serve": {"port": 8791, "audit_log": str(tmp_path / "audit.jsonl")}, "audit": audit,
        "filesystem": {"roots": [str(workspace)]},
        "remote": {"enabled": True, "port": 8793, "public_url": "https://mcp.example.com",
                   "state": str(tmp_path / "state" / "oauth.json"), **remote},
    }), encoding="utf-8")
    with pytest.raises(SystemExit, match=message):
        main(["--config", str(config)])


# ------------------------------------------------------------------ audit retention


def entry(day: str, event: str = "requested") -> str:
    return json.dumps({"ts": f"{day}T10:00:00Z", "event": event, "command": "secret-command"}) + "\n"


def test_pruning_keeps_the_usage_totals_and_nothing_else_of_old_calls(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text(entry("2026-08-30") * 3 + "damaged\n" + entry("2026-09-01") + entry("2026-09-01", "completed")
                    + entry("2026-12-01") * 2)
    audit, usage = ComputerAuditLog(path, echo=False), UsageCounter(path)
    today = date(2026, 12, 23)
    before = usage.summary(today)
    assert audit.prune("2026-09-20", lambda p: archive_counts(p, "2026-09-20")) > 0
    assert path.read_text() == entry("2026-12-01") * 2
    assert usage.summary(today) == before == UsageCounter(path).summary(today)
    assert json.loads(archive_path(path).read_text()) == {
        "before": "2026-09-20", "days": {"2026-08-30": 3, "2026-09-01": 1}
    }
    audit.record("still_writing")
    assert "still_writing" in path.read_text() and audit.prune("2026-09-20") == 0
    audit.prune("2026-12-02", lambda p: archive_counts(p, "2026-12-02"))
    assert usage.summary(today)["months"] == before["months"]
    if not IS_WINDOWS:
        assert path.stat().st_mode & 0o777 == 0o600 == archive_path(path).stat().st_mode & 0o777


def test_an_interrupted_prune_counts_no_day_twice(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text(entry("2026-09-01") * 4 + entry("2026-12-01"))
    before = UsageCounter(path).summary(date(2026, 12, 23))
    archive_counts(path, "2026-09-20")  # the archive was written, then the gateway died before the log was cut
    assert UsageCounter(path).summary(date(2026, 12, 23)) == before
    archive_counts(path, "2026-10-01")
    assert UsageCounter(path).summary(date(2026, 12, 23)) == before


def test_nothing_is_deleted_if_the_counts_cannot_be_saved_and_a_lost_log_stops_calls(tmp_path, monkeypatch, capsys):
    path = tmp_path / "audit.jsonl"
    path.write_text(entry("2020-01-01"))
    audit = ComputerAuditLog(path, echo=False)
    monkeypatch.setattr("contextbridge.oauth.usage.archive_counts", lambda *a: (_ for _ in ()).throw(OSError("full")))
    prune_audit_log(audit, 90)
    assert path.read_text() == entry("2020-01-01") and "could not prune" in capsys.readouterr().err

    def gone(*a):
        raise OSError("gone")

    monkeypatch.setattr("contextbridge.computer.audit.open_private_log", gone)
    with pytest.raises(OSError):
        audit.prune("2026-01-01")
    with pytest.raises(AuditError):
        audit.record("requested")


def test_without_retention_nothing_is_ever_deleted(tmp_path):
    from pathlib import Path

    from contextbridge.computer.server import load_retention_days

    assert load_retention_days({}, Path("x")) is None and load_retention_days({"audit": {}}, Path("x")) is None
    assert load_retention_days({"audit": {"retention_days": 90}}, Path("x")) == 90
