"""The gateway's state folder: upgrades, backups, one gateway at a time, and audit retention."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from datetime import date
from pathlib import Path

import httpx
import pytest
import yaml
from helpers import IS_WINDOWS, free_port, isolated_env, serve
from test_dashboard import grant, public_key
from test_oauth import COMPUTER_TOKEN, PASSPHRASE, next_code

from contextbridge.computer.audit import AuditError, ComputerAuditLog
from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.server import main, prune_audit_log
from contextbridge.oauth import totp
from contextbridge.oauth.accounts import Accounts
from contextbridge.oauth.migrate import (
    MARKER_NAME,
    StateInUse,
    backups,
    exclusive_state,
    migrate_state,
)
from contextbridge.oauth.store import OAuthStateError, OAuthStore
from contextbridge.oauth.usage import UsageCounter, archive_counts, archive_path
from contextbridge.ownership import Devices
from contextbridge.remote.registry import DeviceRegistry, RegistryError


def old_state(tmp_path, version: int = 2, *, clients: int = 1) -> tuple[OAuthStore, Path, dict[str, str]]:
    """State files as an earlier release wrote them (oauth.json 1 or 2, devices.json 1), and the devices' ids.

    Grants name devices. ``gone`` was removed since; ``raven`` was removed and enrolled again.
    """
    folder = tmp_path / "state"
    registry = DeviceRegistry(folder / "devices.json")
    for name in ("hermes", "gone", "raven"):
        registry.register(name, public_key(), [SCOPE_READ, SCOPE_WRITE])
    registry.revoke("gone")
    registry.revoke("raven")
    registry.register("raven", public_key(), [SCOPE_READ, SCOPE_WRITE])
    raw = json.loads(registry.path.read_text())
    for device in raw["devices"].values():
        del device["owner"]
    raw["version"] = 1
    registry.path.write_text(json.dumps(raw))

    store = OAuthStore(folder / "oauth.json")  # no registry: it stores the names it is given, as before
    store.set_owner(PASSPHRASE, totp.new_secret())
    for n in range(clients):
        # Named apart: clients of one name are reconnects of one assistant, each replacing the one before.
        grant(store, client_id=f"client-{n}", name=f"Assistant {n}",
              devices=("hermes", "raven", "local", "gone") if n % 2 else ("hermes",))
    state = json.loads(store.path.read_text())
    for record in [*state["grants"].values(), *state["clients"].values()]:
        record.pop("account", None)
    if clients:
        first = next(iter(state["grants"].values()))
        first["reauth_requested_at"], first["reauth_wanted"] = 1.0, {"raven": [SCOPE_WRITE], "gone": [SCOPE_READ]}
        del first["device_scopes"]  # from before per-device scopes
    if version == 1:
        del state["accounts"], state["invites"]
    state["version"] = version
    store.path.write_text(json.dumps(state))
    ids = {d.name: d.device_id for d in DeviceRegistry(registry.path).devices() if d.active}
    return OAuthStore(store.path), registry.path, ids


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("clients", [0, 1, 7])
def test_upgrade_gives_everything_to_the_admin_by_id_and_runs_once(tmp_path, version, clients):
    store, registry, ids = old_state(tmp_path, version, clients=clients)
    originals = [store.path.read_bytes(), registry.read_bytes()]
    old = json.loads(originals[0])

    upgrade = migrate_state(store, registry)
    assert [p.read_bytes() for p in upgrade.backups] == originals
    assert backups(store.path) == upgrade.backups[:1] and backups(registry) == upgrade.backups[1:]
    if not IS_WINDOWS:
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in [*upgrade.backups, store.path, registry])
    assert sorted(p.name for p in store.path.parent.iterdir() if "migrat" in p.name) == []

    new = json.loads(store.path.read_text())
    assert new["version"] == 3 and [a["kind"] for a in new["accounts"].values()] == ["admin"]
    devices = json.loads(registry.read_text())
    assert devices["version"] == 2 and {d["owner"] for d in devices["devices"].values()} == {"admin"}
    unchanged = ("client_id", "scopes", "access", "refresh_hash", "refresh_expires_at", "label", "history", "revision")
    for n, (gid, before) in enumerate(old["grants"].items()):
        after = new["grants"][gid]
        assert {k: after[k] for k in unchanged} == {k: before[k] for k in unchanged}
        named = [d for d in before["devices"] if d != "gone"]
        assert after["account"] == "admin" and after["devices"] == [ids.get(d, d) for d in named]
        assert after["device_scopes"] == {ids.get(d, d): [SCOPE_READ] for d in named}
        if n == 0:
            assert after["reauth_wanted"] == {ids["raven"]: [SCOPE_WRITE]}
    assert all(c["account"] == "admin" for c in new["clients"].values() if c["authorized"])
    assert {d["device"] for d in upgrade.dropped} == ({"gone"} if clients else set())
    assert store.verify_owner(PASSPHRASE, next_code(store)) is None

    settled = store.path.read_bytes(), registry.read_bytes()
    assert migrate_state(OAuthStore(store.path), registry) is None
    assert (store.path.read_bytes(), registry.read_bytes()) == settled and len(backups(store.path)) == 1


def test_tokens_issued_before_the_upgrade_work_after_it(tmp_path):
    store, registry, _ = old_state(tmp_path, clients=0)
    store.save_client({"client_id": "c", "client_name": "ChatGPT", "redirect_uris": ["https://chatgpt.com/cb"]})
    store.save_code("code", {"client_id": "c", "expires_at": 9e9})
    _, access, refresh = store.create_grant(
        client_id="c", scopes=[SCOPE_READ], devices=["hermes"], resource=None, code="code", access_seconds=600,
        refresh_seconds=600,
    )
    state = json.loads(store.path.read_text())
    state["version"] = 2
    store.path.write_text(json.dumps(state))
    migrate_state(store, registry)
    after = OAuthStore(store.path, Devices(DeviceRegistry(registry)))
    assert after.view(after.find_access(access)[1])["devices"] == ["hermes"] and after.find_refresh(refresh)


def test_the_two_files_may_be_in_different_folders(tmp_path):
    store, registry, ids = old_state(tmp_path)
    moved = tmp_path / "elsewhere" / "devices.json"
    moved.parent.mkdir()
    registry.rename(moved)
    upgrade = migrate_state(store, moved)
    assert [p.parent for p in upgrade.backups] == [store.path.parent, moved.parent]
    assert [g["devices"] for g in store.state["grants"].values()] == [[ids["hermes"]]]


@pytest.mark.skipif(IS_WINDOWS, reason="state files are locked only where a gateway runs")
def test_a_device_change_during_the_upgrade_waits_and_is_kept(tmp_path, monkeypatch):
    store, registry, ids = old_state(tmp_path)
    from contextbridge.oauth import migrate

    upgrade_registry, waiting, done = migrate._upgrade_registry, threading.Event(), threading.Event()

    def pair():
        waiting.set()
        DeviceRegistry(registry).register("tablet", public_key(), [SCOPE_READ])
        done.set()

    admin = threading.Thread(target=pair, daemon=True)

    def while_upgrading(state):  # the registry has been read and is about to be replaced
        admin.start()
        assert waiting.wait(5) and not done.wait(0.5), "the registry changed under the upgrade"
        return upgrade_registry(state)

    monkeypatch.setattr(migrate, "_upgrade_registry", while_upgrading)
    migrate_state(store, registry)
    assert done.wait(5)
    after = json.loads(registry.read_text())
    assert after["version"] == 2
    assert {d["name"] for d in after["devices"].values() if d["revoked_at"] is None} == {*ids, "tablet"}


class Killed(BaseException):
    """The process dying: nothing may catch it and tidy up."""


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("renames", [1, 2, 3])  # before the registry, the marker being there; then each file
def test_a_crash_at_any_step_is_finished_by_the_next_start(tmp_path, monkeypatch, version, renames):
    store, registry, ids = old_state(tmp_path, version, clients=3)
    originals = [store.path.read_bytes(), registry.read_bytes()]
    real, done = os.replace, []

    def replace(src, dst):
        real(src, dst)
        done.append(Path(dst).name)
        if len(done) == renames:
            raise Killed

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(Killed):
        migrate_state(store, registry)
    monkeypatch.undo()
    assert done == [MARKER_NAME, "devices.json", "oauth.json"][:renames]
    assert store.path.with_name(MARKER_NAME).exists()

    upgrade = migrate_state(OAuthStore(store.path), registry)
    assert [p.read_bytes() for p in upgrade.backups] == originals and len(backups(store.path)) == 1
    assert not store.path.with_name(MARKER_NAME).exists()
    new = json.loads(store.path.read_text())
    assert new["version"] == 3 and json.loads(registry.read_text())["version"] == 2
    known = {*ids.values(), "local"}
    assert all(set(g["devices"]) <= known and g["devices"] for g in new["grants"].values())
    assert migrate_state(OAuthStore(store.path), registry) is None


@pytest.mark.parametrize("damage", ["backup", "file", "marker"])
def test_an_interrupted_upgrade_that_cannot_be_finished_stops_the_gateway(tmp_path, monkeypatch, damage):
    store, registry, _ = old_state(tmp_path)
    real, done = os.replace, []

    def replace(src, dst):
        real(src, dst)
        done.append(dst)
        if len(done) == 2:
            raise Killed

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(Killed):
        migrate_state(store, registry)
    monkeypatch.undo()
    if damage == "backup":
        backups(store.path)[0].write_text("{}")
    elif damage == "file":
        registry.write_text('{"version": 7}')
    else:
        store.path.with_name(MARKER_NAME).write_text("{}")
    before = store.path.read_bytes(), registry.read_bytes()
    with pytest.raises(OAuthStateError, match="before-v"):
        migrate_state(OAuthStore(store.path), registry)
    assert (store.path.read_bytes(), registry.read_bytes()) == before


def test_a_failed_upgrade_changes_nothing_and_names_the_backups(tmp_path, monkeypatch):
    store, registry, _ = old_state(tmp_path)
    originals = store.path.read_bytes(), registry.read_bytes()

    def fail(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OAuthStateError, match="disk full. Nothing was changed. Backups: .*before-v3"):
        migrate_state(store, registry)
    monkeypatch.undo()
    assert (store.path.read_bytes(), registry.read_bytes()) == originals
    assert migrate_state(store, registry) and store.state["version"] == 3


def test_an_older_file_stays_usable_by_the_admin_command_until_the_gateway_restarts(tmp_path):
    store, registry, _ = old_state(tmp_path, 1)
    store.unlock()
    store.set_owner(PASSPHRASE, totp.new_secret())
    state = json.loads(store.path.read_text())
    assert state["version"] == 1 and "accounts" not in state
    assert Accounts(store).all() == []
    devices = DeviceRegistry(registry)
    devices.create_enrollment("new", [SCOPE_READ])
    devices.register("other", public_key(), [SCOPE_READ])
    raw = json.loads(registry.read_text())
    assert raw["version"] == 1 and not any("owner" in d for d in raw["devices"].values())
    with pytest.raises(RegistryError, match="restart the gateway"):
        devices.register("hers", public_key(), [SCOPE_READ], owner="acct_x")


@pytest.mark.parametrize("which", ["oauth.json", "devices.json"])
def test_unknown_versions_are_refused(tmp_path, which):
    store, registry, _ = old_state(tmp_path)
    path = store.path.with_name(which)
    path.write_text(json.dumps({**json.loads(path.read_text()), "version": 9}))
    with pytest.raises(OAuthStateError, match="not a version"):
        migrate_state(store, registry)
    assert backups(store.path) == [] == backups(registry)


def test_one_gateway_per_state_folder(tmp_path):
    with exclusive_state([tmp_path / "state", tmp_path / "state"]):
        with pytest.raises(StateInUse, match="already running"), exclusive_state([tmp_path / "state"]):
            pass
        with exclusive_state([tmp_path / "other"]):
            pass
    with exclusive_state([tmp_path / "state"]):
        pass


def test_a_real_gateway_upgrades_locks_and_hides_its_state(tmp_path):
    old_state(tmp_path, 1)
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
        assert json.loads((state / "oauth.json").read_text())["version"] == 3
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
    from contextbridge.computer.server import load_retention_days

    assert load_retention_days({}, Path("x")) is None and load_retention_days({"audit": {}}, Path("x")) is None
    assert load_retention_days({"audit": {"retention_days": 90}}, Path("x")) == 90
