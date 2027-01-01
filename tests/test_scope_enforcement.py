"""Milestone 1.1 (docs/phase-1-system-admin-design.md): scope enforcement and backward compatibility.

- LEGACY_SCOPES is a fixed literal, and every default that once meant "all scopes" uses it, so a
  scope added to ALL_SCOPES later is never handed to an existing config, pairing or client.
- Several required scopes are combined with AND at every layer: token, remote cap, per-device
  grant, device registry record.
- Argument scopes never affect listing; a call that needs one the caller lacks is denied at the
  gateway, before anything reaches a device, and audited.
- A tool the gateway does not know (a newer agent's) fails closed without disturbing known tools.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace

import anyio
import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer import server as server_mod
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.federation import tools_from_wire
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_EXECUTE,
    SCOPE_READ,
    SCOPE_WRITE,
)
from contextbridge.computer.server import (
    ARGUMENT_SCOPES,
    HOST_SCOPE_ENFORCEMENT,
    TOOL_SCOPES,
    ArgumentRule,
    AuthorizationError,
    DeviceRouter,
    as_scopes,
    create_computer_server,
    load_scopes,
    required_scopes,
    resolve_call,
    token_authorizer,
    tool_scopes,
)
from contextbridge.remote import hub as hub_mod
from contextbridge.remote.hub import AgentHub, unknown_tool_names

NEW_SCOPE = "logs:read"  # stands in for a scope a later milestone adds


def allow_scopes(*scopes: str):
    """Authorizer standing in for a bearer token that carries ``scopes`` (every needed scope required)."""

    def authorize(tool: str, scope=None) -> str:
        needs = as_scopes(scope) or tool_scopes(tool)
        if not needs or any(s not in scopes for s in needs):
            raise AuthorizationError(f"Token is not authorized for '{tool}'.")
        return "test-client"

    return authorize


@pytest.fixture
def audit_path(tmp_path: Path) -> Path:
    return tmp_path / "audit" / "computer.audit.jsonl"


@pytest.fixture
def audit(audit_path: Path) -> ComputerAuditLog:
    return ComputerAuditLog(audit_path, echo=False)


@pytest.fixture
def with_new_scope(monkeypatch):
    """ALL_SCOPES as it will be once a later milestone adds a scope."""
    extended = (*ALL_SCOPES, NEW_SCOPE)
    monkeypatch.setattr(server_mod, "ALL_SCOPES", extended)
    return extended


def events(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def run(server, fn):
    async def inner():
        async with Client(server) as client:
            return await fn(client)

    return anyio.run(inner)


# ------------------------------------------------------------------ legacy defaults


def test_legacy_scopes_is_the_fixed_pre_phase_1_set():
    assert LEGACY_SCOPES == (
        "computer:read",
        "computer:write",
        "computer:execute",
        "computer:process",
        "desktop:observe",
        "media:discover",
    )
    assert isinstance(LEGACY_SCOPES, tuple)
    assert set(LEGACY_SCOPES) <= set(ALL_SCOPES)


def test_static_token_default_does_not_gain_new_scopes(with_new_scope):
    assert load_scopes({}) == LEGACY_SCOPES
    assert load_scopes({"auth": {}}) == LEGACY_SCOPES
    assert NEW_SCOPE not in load_scopes({})
    # A new scope is granted only when the config names it.
    assert load_scopes({"auth": {"scopes": [SCOPE_READ, NEW_SCOPE]}}) == (SCOPE_READ, NEW_SCOPE)


def test_pairing_without_scopes_gets_the_legacy_set(tmp_path, capsys, monkeypatch):
    from contextbridge.remote import admin
    from contextbridge.remote.registry import DeviceRegistry

    monkeypatch.setattr(admin, "ALL_SCOPES", (*ALL_SCOPES, NEW_SCOPE))
    config = tmp_path / "gateway.yaml"
    config.write_text(
        yaml.safe_dump({"agents": {"enabled": True, "port": 8792, "registry": "devices.json"}}), encoding="utf-8"
    )
    admin.main(["--config", str(config), "pair", "laptop"])
    assert f"Scopes:  {', '.join(LEGACY_SCOPES)}" in capsys.readouterr().out
    pending = DeviceRegistry(tmp_path / "devices.json").pending_enrollments()
    assert [e["scopes"] for e in pending] == [list(LEGACY_SCOPES)]


def test_admin_add_scopes(tmp_path, capsys):
    from contextbridge.remote import admin
    from contextbridge.remote.registry import DeviceRegistry

    config = tmp_path / "gateway.yaml"
    config.write_text(
        yaml.safe_dump({"agents": {"enabled": True, "port": 8792, "registry": "devices.json"}}), encoding="utf-8"
    )
    registry = DeviceRegistry(tmp_path / "devices.json")
    key = base64.b64encode(bytes(range(32))).decode()
    registry.register("laptop", key, [SCOPE_READ])
    command = ["--config", str(config), "add-scopes", "laptop"]
    for bad in ("backup:raed", "backup:read,nope", "", " , "):  # nothing is added when any is wrong
        with pytest.raises(SystemExit) as stopped:
            admin.main([*command, bad])
        assert stopped.value.code not in (0, None)
    registry.refresh()
    assert registry.by_name("laptop").scopes == [SCOPE_READ]
    admin.main([*command, "backup:read, desktop:lock"])
    out = capsys.readouterr().out
    assert "Added:   backup:read, desktop:lock" in out and "agent config" in out
    registry.refresh()
    assert registry.by_name("laptop").scopes == [SCOPE_READ, "backup:read", "desktop:lock"]
    admin.main([*command, "backup:read"])
    assert "already had" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="no active device"):
        admin.main(["--config", str(config), "add-scopes", "desktop", "backup:read"])
    capsys.readouterr()
    admin.main(["--config", str(config), "remove-scopes", "laptop", "backup:read"])
    assert "Removed: backup:read" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="unknown scope"):
        admin.main(["--config", str(config), "remove-scopes", "laptop", "nope"])


def test_oauth_client_registration_defaults_to_the_legacy_set(tmp_path, monkeypatch):
    from contextbridge.oauth import provider as provider_mod
    from contextbridge.oauth.provider import ContextBridgeOAuthProvider, RemoteSettings
    from contextbridge.oauth.store import OAuthStore

    extended = (*ALL_SCOPES, NEW_SCOPE)
    monkeypatch.setattr(provider_mod, "ALL_SCOPES", extended)  # a later release has added a scope

    settings = RemoteSettings(
        public_url="https://cb.example.com",
        allow_scopes=(SCOPE_READ,),
        allow_devices=("local",),
        allowed_redirect_hosts=("claude.ai",),
    )
    store = OAuthStore(tmp_path / "oauth.json")
    provider = ContextBridgeOAuthProvider(
        settings, store, ComputerAuditLog(tmp_path / "a.jsonl", echo=False), offered_devices=lambda: ["local"]
    )
    options = provider.client_registration_options
    assert options.default_scopes == list(LEGACY_SCOPES)  # a client that names no scope never gets the new one
    assert NEW_SCOPE not in options.default_scopes
    assert options.valid_scopes == list(extended)  # but it may ask for it


# ------------------------------------------------------------------ required scopes


def test_every_built_in_tool_has_base_scopes_and_unknown_tools_have_none():
    assert TOOL_SCOPES and all(isinstance(v, tuple) and v for v in TOOL_SCOPES.values())
    assert all(s in ALL_SCOPES for v in TOOL_SCOPES.values() for s in v)
    assert tool_scopes("read_file") == (SCOPE_READ,)
    assert tool_scopes("tool_from_a_newer_agent") == ()
    assert required_scopes("tool_from_a_newer_agent", {"x": 1}) == ()


def _lower_enum(value):
    if not isinstance(value, str) or value.lower() not in {"notes", "secret"}:
        raise ValueError("not accepted")
    return value.lower()


def test_argument_scopes_add_to_base_and_fail_closed(monkeypatch):
    rule = ArgumentRule(
        field="path", normalize=_lower_enum, scopes=lambda v: (SCOPE_EXECUTE,) if v == "secret" else (), default="notes"
    )
    monkeypatch.setitem(ARGUMENT_SCOPES, "read_file", rule)
    assert resolve_call("read_file", {"path": "notes"}) == ((SCOPE_READ,), {"path": "notes"})
    # Authorization uses the normalized value, and the same value is what the call will run with.
    assert resolve_call("read_file", {"path": "SECRET"}) == ((SCOPE_READ, SCOPE_EXECUTE), {"path": "secret"})
    # An absent argument is authorized as the tool's default, and the default is written in explicitly.
    assert resolve_call("read_file", {}) == ((SCOPE_READ,), {"path": "notes"})
    assert resolve_call("read_file", None) == ((SCOPE_READ,), {"path": "notes"})
    # A value the normalizer rejects denies.
    assert required_scopes("read_file", {"path": "other"}) == ()
    assert required_scopes("read_file", {"path": 7}) == ()

    def broken(value):
        raise KeyError("boom")

    monkeypatch.setitem(ARGUMENT_SCOPES, "read_file", ArgumentRule("path", _lower_enum, broken, "notes"))
    assert required_scopes("read_file", {"path": "notes"}) == ()  # a broken rule denies
    monkeypatch.setitem(ARGUMENT_SCOPES, "read_file", ArgumentRule("path", _lower_enum, lambda v: ("made:up",), "notes"))
    assert required_scopes("read_file", {}) == ()  # an unknown scope denies


def test_gateway_and_device_share_one_scope_resolution():
    """The gateway re-exports the device's tables and function, so the two can never resolve a call differently."""
    from contextbridge.computer import authz

    assert HOST_SCOPE_ENFORCEMENT
    assert server_mod.TOOL_SCOPES is authz.TOOL_SCOPES
    assert server_mod.ARGUMENT_SCOPES is authz.ARGUMENT_SCOPES
    assert server_mod.resolve_call is authz.resolve_call
    assert server_mod.tool_scopes is authz.tool_scopes


def test_token_authorizer_requires_every_scope(monkeypatch):
    import fastmcp.server.dependencies as deps

    token = SimpleNamespace(client_id="c", scopes=[SCOPE_READ])
    monkeypatch.setattr(deps, "get_access_token", lambda: token)
    assert token_authorizer("read_file") == "c"
    with pytest.raises(AuthorizationError, match=f"needs {SCOPE_EXECUTE}$|needs {SCOPE_EXECUTE}\\)"):
        token_authorizer("read_file", (SCOPE_READ, SCOPE_EXECUTE))
    with pytest.raises(AuthorizationError, match="not available"):
        token_authorizer("tool_from_a_newer_agent")
    token.scopes = [SCOPE_READ, SCOPE_EXECUTE]
    assert token_authorizer("read_file", (SCOPE_READ, SCOPE_EXECUTE)) == "c"


def test_remote_cap_requires_every_scope(monkeypatch):
    import fastmcp.server.dependencies as deps

    from contextbridge.oauth.remote import remote_authorizer

    monkeypatch.setattr(
        deps, "get_access_token", lambda: SimpleNamespace(client_id="c", scopes=[SCOPE_READ, SCOPE_EXECUTE])
    )
    authorize = remote_authorizer(SimpleNamespace(allow_scopes=(SCOPE_READ,)))
    assert authorize("read_file") == "c"
    # The token holds both, but the remote cap allows only one: denied, naming the blocked scope.
    with pytest.raises(AuthorizationError, match=SCOPE_EXECUTE):
        authorize("read_file", (SCOPE_READ, SCOPE_EXECUTE))


class _FakeHub:
    """A hub with one online remote device whose registry record carries ``scopes``."""

    def __init__(self, scopes):
        record = SimpleNamespace(scopes=list(scopes), active=True)
        conn = SimpleNamespace(tools=frozenset({"read_file"}), federated={})
        self.registry = SimpleNamespace(refresh=lambda: None, by_name=lambda name: record if name == "pc" else None)
        self.connection = lambda name: conn if name == "pc" else None

    def add_tools_listener(self, listener):
        pass


def test_device_record_must_hold_every_scope():
    router = DeviceRouter(local=None, hub=_FakeHub([SCOPE_READ]))
    router.check("pc", "read_file")  # base scope held
    with pytest.raises(AuthorizationError, match=f"needs {SCOPE_WRITE}"):
        router.check("pc", "read_file", (SCOPE_READ, SCOPE_WRITE))
    with pytest.raises(AuthorizationError, match="not available"):
        router.check("pc", "tool_from_a_newer_agent")
    DeviceRouter(local=None, hub=_FakeHub([SCOPE_READ, SCOPE_WRITE])).check("pc", "read_file", (SCOPE_READ, SCOPE_WRITE))


# ------------------------------------------------------------------ gateway behaviour


ALIASES = {"@secret": "docs/secret.txt", "@notes": "docs/notes.md"}


def _strip_path(value):
    """Strip spaces and expand an alias. An alias names no file, so a call that ran with the raw
    value instead of the normalized one fails; spaces alone would not show that (paths are stripped)."""
    if not isinstance(value, str):
        raise TypeError("path must be a string")
    value = value.strip()
    return ALIASES.get(value, value)


def _argument_rule(monkeypatch):
    """read_file of docs/secret.txt needs computer:execute as well (an argument scope).

    The normalizer expands an alias, so the tests can tell whether the tool ran with the normalized
    value: the raw alias names no file.
    """
    monkeypatch.setitem(
        ARGUMENT_SCOPES,
        "read_file",
        ArgumentRule(
            field="path",
            normalize=_strip_path,
            scopes=lambda v: (SCOPE_EXECUTE,) if v.endswith("secret.txt") else (),
        ),
    )


def test_argument_scopes_do_not_change_listing_but_deny_the_call(policy, audit, audit_path, workspace, monkeypatch):
    _argument_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ))

    async def calls(client):
        tools = {t.name: t for t in await client.list_tools()}
        assert "read_file" in tools  # listed on its base scope alone
        await client.call_tool("read_file", {"path": "docs/notes.md"})
        with pytest.raises(ToolError, match="not authorized"):
            await client.call_tool("read_file", {"path": "docs/secret.txt"})
        return tools["read_file"].inputSchema

    schema = run(server, calls)
    denied = [e for e in events(audit_path) if e["event"] == "denied"]
    assert len(denied) == 1 and denied[0]["tool"] == "read_file"
    # Denied at the gateway: the denied call never started.
    assert not any(e["event"] == "started" and e.get("request_id") == denied[0]["request_id"] for e in events(audit_path))

    # Every caller sees the same schema, whatever its scopes.
    full = create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ, SCOPE_EXECUTE))

    async def full_schema(client):
        return {t.name: t for t in await client.list_tools()}["read_file"].inputSchema

    assert run(full, full_schema) == schema


def test_argument_scope_held_lets_the_call_through(policy, audit, workspace, monkeypatch):
    _argument_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ, SCOPE_EXECUTE))

    async def call(client):
        return await client.call_tool("read_file", {"path": "docs/secret.txt"})

    assert not run(server, call).is_error


def test_call_runs_with_the_normalized_value_it_was_authorized_for(policy, audit, workspace, monkeypatch):
    _argument_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")
    padded = " @secret "  # the raw value names no file; only the normalized one does

    async def calls(client):
        with pytest.raises(ToolError, match="not authorized"):
            await client.call_tool("read_file", {"path": padded})  # authorized as secret.txt: needs execute

    run(create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ)), calls)

    async def allowed(client):
        return await client.call_tool("read_file", {"path": padded})

    result = run(create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ, SCOPE_EXECUTE)), allowed)
    assert result.structured_content["content"] == "s"  # it ran with the expanded path, the one authorized


def test_grant_must_hold_every_scope_on_the_device(policy, audit, workspace, monkeypatch):
    """The per-device grant check: execute is granted, but not on 'local'."""
    _argument_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")

    def devices(scope=None):
        return frozenset() if scope == SCOPE_EXECUTE else frozenset({"local"})

    server = create_computer_server(
        policy, audit=audit, authorize=allow_scopes(SCOPE_READ, SCOPE_EXECUTE), devices=devices
    )

    async def calls(client):
        await client.call_tool("read_file", {"path": "docs/notes.md"})
        with pytest.raises(ToolError, match=f"needs {SCOPE_EXECUTE} there"):
            await client.call_tool("read_file", {"path": "docs/secret.txt"})

    run(server, calls)


# ------------------------------------------------------------------ unknown agent tools


def test_unknown_names_scanned_and_returned_are_bounded():
    reported = [f"tool_{i}" for i in range(5000)]
    names = unknown_tool_names(reported, frozenset())
    assert len(names) == hub_mod._MAX_UNKNOWN_TOOLS_AUDITED
    # Only the first _MAX_UNKNOWN_SCANNED entries are examined, however many are reported.
    late = ["read_file"] * hub_mod._MAX_UNKNOWN_SCANNED + ["late_tool"]
    assert unknown_tool_names(late, frozenset({"read_file"})) == []


def test_unknown_tool_tracking_per_connection_is_bounded(tmp_path):
    from contextbridge.remote.registry import DeviceRegistry

    audit_path = tmp_path / "gw.jsonl"
    hub = AgentHub(DeviceRegistry(tmp_path / "devices.json"), ComputerAuditLog(audit_path, echo=False))
    conn = SimpleNamespace(
        device=SimpleNamespace(name="pc", device_id="d1"), unknown_audited=set(), unknown_overflowed=False
    )
    for batch in range(20):  # 20 reports of 32 new names each: 640 names, more than the bound
        hub._audit_unknown(conn, [f"t{batch}_{i}" for i in range(32)], kind="federated_scope")
    assert len(conn.unknown_audited) == hub_mod._MAX_UNKNOWN_TRACKED
    records = [e for e in events(audit_path) if e["event"] == "device_tool_unknown"]
    assert sum(len(e.get("tools", [])) for e in records) == hub_mod._MAX_UNKNOWN_TRACKED
    assert [e for e in records if e.get("tracking_full")] and len([e for e in records if e.get("tracking_full")]) == 1
    # A name already audited is not audited again.
    before = len(records)
    hub._audit_unknown(conn, ["t0_0"], kind="federated_scope")
    assert len([e for e in events(audit_path) if e["event"] == "device_tool_unknown"]) == before


def test_unknown_built_in_names_are_reported_bounded_and_printable():
    known = frozenset({"read_file"})
    assert unknown_tool_names(["read_file", "list_services", "list_services", 7, None], known) == ["list_services"]
    assert unknown_tool_names("not a list", known) == []
    [name] = unknown_tool_names(["x\n" + "y" * 500], known)
    assert "\n" not in name and len(name) == 128


def test_federated_tool_with_an_unknown_scope_is_dropped_and_named():
    schema = {"type": "object", "properties": {}}
    raw = [
        {"name": "desk_snap", "server": "desk", "scope": SCOPE_READ, "input_schema": schema},
        {"name": "desk_admin", "server": "desk", "scope": "desktop:made_up", "input_schema": schema},
    ]
    unknown: list[str] = []
    tools = tools_from_wire(raw, reserved=frozenset(), unknown_scope=unknown)
    assert set(tools) == {"desk_snap"}
    assert unknown == ["desk_admin"]
