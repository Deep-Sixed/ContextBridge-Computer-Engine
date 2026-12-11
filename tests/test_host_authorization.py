"""Milestone 1.1b: each device enforces every call's scopes itself, independently of the gateway."""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path

import pytest
from fastmcp.exceptions import ToolError
from test_federation import FAKE_TOOLS, fake_section
from test_remote import DEVICE, HI, authorized, connected_agent, gateway, mcp, write_agent_config

from contextbridge.computer import authz
from contextbridge.computer import server as server_mod
from contextbridge.computer.authz import (
    ARGUMENT_SCOPES,
    HOST_SCOPE_ENFORCEMENT,
    TOOL_SCOPES,
    ArgumentRule,
    HostScopeDenied,
    host_authorize,
    load_host_scopes,
    needs_explicit_authorization,
    wire_scopes,
)
from contextbridge.computer.policy import PolicyError
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_EXECUTE,
    SCOPE_PROCESS,
    SCOPE_READ,
    SCOPE_WRITE,
)
from contextbridge.remote import hub as hub_mod
from contextbridge.remote.agent import load_agent_config
from contextbridge.remote import agent as agent_mod
from contextbridge.remote.hub import RemoteDenied, _Pending
from contextbridge.remote.protocol import (
    AGENT_FEATURES,
    FEATURE_CALL_SCOPES,
    FEATURE_HOST_SCOPES,
    FEATURE_TOOL_UPDATES,
    GATEWAY_FEATURES,
    features_from_wire,
)

EVERY = frozenset(ALL_SCOPES)


def events(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def agent_events(tmp_path: Path, event: str) -> list[dict]:
    return [e for e in events(tmp_path / "agent-audit.jsonl") if e["event"] == event]


ALIASES = {"@secret": "docs/secret.txt", "@notes": "docs/notes.md"}


def _strip(value):
    """Strip and expand an alias; a raw alias names no file, so running with it would fail."""
    if not isinstance(value, str):
        raise TypeError("path must be a string")
    value = value.strip()
    return ALIASES.get(value, value)


def _secret_rule(monkeypatch):
    """read_file of docs/secret.txt needs computer:execute as well; aliases are expanded."""
    monkeypatch.setitem(
        ARGUMENT_SCOPES,
        "read_file",
        ArgumentRule(field="path", normalize=_strip, scopes=lambda v: (SCOPE_EXECUTE,) if v.endswith("secret.txt") else ()),
    )


# ------------------------------------------------------------------ host ceiling config


def test_host_ceiling_defaults_to_the_legacy_scopes_and_rejects_unknown_names():
    assert load_host_scopes(None) == frozenset(LEGACY_SCOPES)
    assert load_host_scopes([SCOPE_READ]) == {SCOPE_READ}
    assert load_host_scopes([]) == frozenset()  # an owner may allow nothing
    with pytest.raises(PolicyError, match="unknown scope"):
        load_host_scopes([SCOPE_READ, "computer:reed"])
    with pytest.raises(PolicyError, match="list"):
        load_host_scopes("computer:read")


def test_host_ceiling_does_not_grow_when_a_scope_is_added(monkeypatch):
    monkeypatch.setattr(authz, "ALL_SCOPES", (*ALL_SCOPES, "registry:read"))
    assert "registry:read" not in load_host_scopes(None)  # an upgraded agent gains nothing
    assert load_host_scopes([SCOPE_READ, "registry:read"]) == {SCOPE_READ, "registry:read"}  # unless its owner lists it


def test_agent_config_reads_the_host_ceiling(tmp_path, workspace):
    default = load_agent_config(write_agent_config(tmp_path, workspace, "ws://127.0.0.1:8792"))
    assert default.scopes == frozenset(LEGACY_SCOPES)
    narrowed = load_agent_config(write_agent_config(tmp_path, workspace, "ws://127.0.0.1:8792", scopes=[SCOPE_READ]))
    assert narrowed.scopes == {SCOPE_READ}
    with pytest.raises(PolicyError, match="unknown scope"):
        load_agent_config(write_agent_config(tmp_path, workspace, "ws://127.0.0.1:8792", scopes=["root"]))


# ------------------------------------------------------------------ host_authorize


def test_host_requires_every_scope_in_its_ceiling_and_in_the_gateways_authorization():
    assert host_authorize("read_file", {"path": "x"}, ceiling=EVERY, authorized=(SCOPE_READ,)) == {}
    # Outside the device's own ceiling: denied even when the gateway authorized it.
    with pytest.raises(HostScopeDenied, match=r"own scope policy.*needs computer:execute"):
        host_authorize("run_command", {}, ceiling={SCOPE_READ}, authorized=EVERY)
    # Not authorized by the gateway: denied even when the ceiling allows it.
    with pytest.raises(HostScopeDenied, match=r"did not authorize.*missing computer:execute"):
        host_authorize("run_command", {}, ceiling=EVERY, authorized=(SCOPE_READ,))
    with pytest.raises(HostScopeDenied, match="did not authorize"):
        host_authorize("run_command", {}, ceiling=EVERY, authorized=())
    # A gateway that predates sending scopes: the ceiling alone applies.
    assert host_authorize("run_command", {}, ceiling=EVERY, authorized=None) == {}
    with pytest.raises(HostScopeDenied, match="own scope policy"):
        host_authorize("run_command", {}, ceiling={SCOPE_READ}, authorized=None)
    # A tool the device cannot resolve requirements for is never authorized.
    with pytest.raises(HostScopeDenied, match="not available"):
        host_authorize("list_scheduled_tasks", {}, ceiling=EVERY, authorized=EVERY)


def test_host_enforces_multi_scope_requirements(monkeypatch):
    assert HOST_SCOPE_ENFORCEMENT
    monkeypatch.setitem(TOOL_SCOPES, "run_command", (SCOPE_EXECUTE, SCOPE_PROCESS))
    with pytest.raises(HostScopeDenied, match="missing computer:process"):
        host_authorize("run_command", {}, ceiling=EVERY, authorized=(SCOPE_EXECUTE,))
    with pytest.raises(HostScopeDenied, match=r"own scope policy.*needs computer:process"):
        host_authorize("run_command", {}, ceiling={SCOPE_EXECUTE}, authorized=EVERY)
    assert host_authorize("run_command", {}, ceiling=EVERY, authorized=(SCOPE_EXECUTE, SCOPE_PROCESS)) == {}


def test_host_resolves_argument_scopes_itself_and_normalizes(monkeypatch):
    _secret_rule(monkeypatch)
    # The gateway said read was enough; the device resolves the argument scope itself.
    with pytest.raises(HostScopeDenied, match="missing computer:execute"):
        host_authorize("read_file", {"path": " @secret "}, ceiling=EVERY, authorized=(SCOPE_READ,))
    with pytest.raises(HostScopeDenied, match="own scope policy"):
        host_authorize("read_file", {"path": "docs/secret.txt"}, ceiling={SCOPE_READ}, authorized=EVERY)
    # Allowed: the normalized value is what the call runs with.
    updates = host_authorize("read_file", {"path": " @secret "}, ceiling=EVERY, authorized=EVERY)
    assert updates == {"path": "docs/secret.txt"}
    # A value the rule rejects is denied.
    with pytest.raises(HostScopeDenied, match="not available"):
        host_authorize("read_file", {"path": 7}, ceiling=EVERY, authorized=EVERY)


def test_host_checks_a_federated_tool_against_its_own_configured_scope():
    assert host_authorize("fake_echo", {}, ceiling=EVERY, authorized=(SCOPE_WRITE,), federated_scope=SCOPE_WRITE) == {}
    with pytest.raises(HostScopeDenied, match="own scope policy"):
        host_authorize("fake_echo", {}, ceiling={SCOPE_READ}, authorized=EVERY, federated_scope=SCOPE_WRITE)
    with pytest.raises(HostScopeDenied, match="did not authorize"):
        host_authorize("fake_echo", {}, ceiling=EVERY, authorized=(SCOPE_READ,), federated_scope=SCOPE_WRITE)


def test_malformed_wire_scopes_are_treated_as_none():
    assert wire_scopes([SCOPE_READ]) == (SCOPE_READ,)
    assert wire_scopes([]) == ()
    for bad in (None, "computer:read", [1], {"computer:read": True}, ["x"] * (len(ALL_SCOPES) + 1)):
        assert wire_scopes(bad) is None


def test_gateway_announces_call_scopes():
    assert FEATURE_CALL_SCOPES in GATEWAY_FEATURES


# ------------------------------------------------------------------ end to end


def test_ceiling_hides_tools_and_refuses_calls_the_gateway_authorized(tmp_path, workspace):
    """Token and registry record hold every scope; the device's own config allows only computer:read."""

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=[SCOPE_READ]):
            conn = gw.hub.connection(DEVICE)
            advertised = set(conn.tools)
            policy = conn.policy
            async with mcp(gw) as client:
                listed = {t.name for t in await client.list_tools()}
                await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})
            # A gateway that ignores what the device advertised, and authorizes everything, still fails.
            conn.tools = conn.tools | {"run_command", "write_file"}
            with pytest.raises(RemoteDenied, match=r"own scope policy.*needs computer:execute"):
                await gw.hub.call(DEVICE, "run_command", {"command": HI, "cwd": "work"}, authorized(gw, "run_command"))
            with pytest.raises(RemoteDenied, match=r"own scope policy.*needs computer:write"):
                await gw.hub.call(
                    DEVICE, "write_file", {"path": "work/x.txt", "content": "x"}, authorized(gw, "write_file")
                )
        return advertised, policy, listed

    advertised, policy, listed = asyncio.run(scenario())
    assert "read_file" in advertised and not {"run_command", "write_file", "kill_process"} & advertised
    assert policy["scopes"] == [SCOPE_READ]  # shown in list_devices
    assert "read_file" in listed and "run_command" not in listed and "write_file" not in listed
    assert not (workspace / "work" / "x.txt").exists()
    assert [e["tool"] for e in agent_events(tmp_path, "denied")] == ["run_command", "write_file"]
    assert [e["tool"] for e in agent_events(tmp_path, "started")] == ["read_file"]


def test_device_resolves_argument_scopes_even_if_the_gateway_does_not(tmp_path, workspace, monkeypatch):
    """Version skew: the gateway resolves base scopes only; the device knows the argument rule."""
    _secret_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")
    monkeypatch.setattr(server_mod, "resolve_call", lambda tool, arguments=None: (authz.tool_scopes(tool), {}))

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            async with mcp(gw) as client:  # holds every scope, but the middleware authorizes only computer:read
                # The transport boundary resolves the argument scope itself and refuses to send it.
                with pytest.raises(ToolError, match="does not include computer:execute"):
                    await client.call_tool("read_file", {"path": "@secret", "device": DEVICE})
                # Not normalized by the middleware; the device normalizes it and runs with that value.
                ok = await client.call_tool("read_file", {"path": "@notes", "device": DEVICE})
            # Sent anyway (a gateway with no transport check either), the device refuses it itself.
            device_denial = denial(await raw_call(gw, "read_file", {"path": "@secret"}, scopes=[SCOPE_READ]))
            return ok, device_denial

    ok, device_denial = asyncio.run(scenario())
    assert ok.structured_content["content"].startswith("alpha")
    assert "missing computer:execute" in device_denial
    assert [e["tool"] for e in agent_events(tmp_path, "denied")] == ["read_file"]
    (started,) = agent_events(tmp_path, "started")
    assert started["path"].replace("\\", "/").endswith("docs/notes.md")  # the alias, expanded on the device


def test_gateway_and_device_agree_when_both_resolve_argument_scopes(tmp_path, workspace, monkeypatch):
    _secret_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            async with mcp(gw) as client:
                allowed = await client.call_tool("read_file", {"path": " @secret ", "device": DEVICE})
            async with mcp(gw, scopes=(SCOPE_READ,)) as limited:
                with pytest.raises(ToolError, match="not authorized"):  # denied at the gateway first
                    await limited.call_tool("read_file", {"path": "docs/secret.txt", "device": DEVICE})
            return allowed

    assert asyncio.run(scenario()).structured_content["content"] == "s"
    assert not agent_events(tmp_path, "denied")  # the gateway's denial never reached the device


def test_federated_tools_outside_the_ceiling_are_not_offered_or_run(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=[SCOPE_READ], mcp_servers=fake_section()
        ) as remote:
            offered = set(gw.hub.connection(DEVICE).federated)
            local = set(remote.agent.engine.federated)
            scope = remote.agent.engine.federated["fake_echo"].scope
            with pytest.raises(HostScopeDenied, match="own scope policy"):
                remote.agent._authorize("fake_echo", {"text": "x"}, list(ALL_SCOPES))
        return offered, local, scope

    offered, local, scope = asyncio.run(scenario())
    assert scope != SCOPE_READ and FAKE_TOOLS <= local  # the server runs, its tools need more than read
    assert not offered  # so none is offered to the gateway


async def raw_call(gw, tool: str, args: dict, **extra) -> dict:
    """Send a call frame exactly as given (no authorization added) and return the agent's reply."""
    conn = gw.hub.connection(DEVICE)
    request_id = uuid.uuid4().hex[:16]
    future = asyncio.get_running_loop().create_future()
    conn.pending[request_id] = _Pending(future, None)
    try:
        await conn.send_call({"type": "call", "request_id": request_id, "tool": tool, "args": args, **extra})
        return await asyncio.wait_for(future, 5)
    finally:
        conn.pending.pop(request_id, None)


def _multi_scope_run_command(monkeypatch):
    """A future administrative tool's shape: run_command needing two base scopes."""
    monkeypatch.setitem(TOOL_SCOPES, "run_command", (SCOPE_EXECUTE, SCOPE_PROCESS))


def denial(reply: dict) -> str:
    assert reply["ok"] is False and reply["error"]["kind"] == "denied", reply
    return reply["error"]["message"]


# ------------------------------------------------------------------ incomplete authorization


def test_gateway_check_bypassed_is_refused_by_the_device(tmp_path, workspace, monkeypatch):
    """Acceptance criterion 1: with the gateway's authorization skipped, the device still refuses."""

    def bypass(self, name, device, arguments=None):
        return "bypassed", {}, ()  # authorizes nothing, checks nothing

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            monkeypatch.setattr(server_mod.ComputerPolicyMiddleware, "_check", bypass)
            async with mcp(gw, scopes=(SCOPE_READ,)) as client:
                # Refused at the transport boundary, before anything is sent.
                with pytest.raises(ToolError, match="does not include computer:execute"):
                    await client.call_tool("run_command", {"command": HI, "cwd": "work", "device": DEVICE})
            # And with that check gone too (the frame reaches the device), the device refuses it.
            return denial(await raw_call(gw, "run_command", {"command": HI, "cwd": "work"}, scopes=[]))

    assert "did not authorize" in asyncio.run(scenario())
    assert [e["tool"] for e in agent_events(tmp_path, "requested")] == ["run_command"]  # only the raw frame
    assert [e["tool"] for e in agent_events(tmp_path, "denied")] == ["run_command"]
    assert not agent_events(tmp_path, "started")


def test_incomplete_authorization_metadata_is_refused_at_both_ends(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            # The gateway refuses to send a call with missing, malformed, empty or insufficient authorization.
            with pytest.raises(RemoteDenied, match="no valid authorization"):
                await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, None)
            for bad in (None, "computer:read", (1,), {"computer:read": True}):
                call = authorized(gw, "read_file")
                call.scopes = bad
                with pytest.raises(RemoteDenied, match="no valid authorization"):
                    await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, call)
            for short in ((), (SCOPE_WRITE,)):
                with pytest.raises(RemoteDenied, match="does not include computer:read"):
                    await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file", short))
            # Frames that reach the agent without valid scopes are refused there.
            missing = denial(await raw_call(gw, "read_file", {"path": "docs/notes.md"}))
            malformed = [
                denial(await raw_call(gw, "read_file", {"path": "docs/notes.md"}, scopes=bad))
                for bad in ("computer:read", [1], {"computer:read": True}, ["computer:read"] * 20)
            ]
            empty = denial(await raw_call(gw, "read_file", {"path": "docs/notes.md"}, scopes=[]))
            return missing, malformed, empty

    missing, malformed, empty = asyncio.run(scenario())
    assert "carries no authorization" in missing
    assert all("carries no authorization" in m for m in malformed)
    assert "did not authorize" in empty
    assert not agent_events(tmp_path, "started")
    # The calls the gateway refused never reached the agent; only the six raw frames did.
    assert len(agent_events(tmp_path, "requested")) == 6


# ------------------------------------------------------------------ older gateway


def test_older_gateway_may_run_only_legacy_single_scope_tools(tmp_path, workspace, monkeypatch):
    """A gateway that sends no scopes: existing single-scope tools within the ceiling, nothing else."""
    monkeypatch.setattr(hub_mod, "GATEWAY_FEATURES", (FEATURE_TOOL_UPDATES,))

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=[SCOPE_READ, SCOPE_EXECUTE, SCOPE_PROCESS]
        ) as remote:
            assert FEATURE_CALL_SCOPES not in remote.agent._gateway_features
            conn = gw.hub.connection(DEVICE)
            conn.tools |= {"run_command", "write_file"}
            legacy = await raw_call(gw, "read_file", {"path": "docs/notes.md"})
            outside = denial(await raw_call(gw, "write_file", {"path": "work/x.txt", "content": "x"}))
            _multi_scope_run_command(monkeypatch)
            multi = denial(await raw_call(gw, "run_command", {"command": HI, "cwd": "work"}))
            monkeypatch.delitem(TOOL_SCOPES, "run_command")  # restored at teardown
            monkeypatch.setitem(TOOL_SCOPES, "run_command", (SCOPE_EXECUTE,))
            _secret_rule(monkeypatch)
            argument = denial(await raw_call(gw, "read_file", {"path": "docs/notes.md"}))  # even a value needing no extra
            return legacy, outside, multi, argument

    legacy, outside, multi, argument = asyncio.run(scenario())
    assert legacy["ok"] is True and legacy["result"]["content"].startswith("alpha")
    assert "own scope policy" in outside
    assert "explicit authorization" in multi
    assert "explicit authorization" in argument
    assert [e["tool"] for e in agent_events(tmp_path, "started")] == ["read_file"]


def test_explicit_authorization_classification():
    assert not needs_explicit_authorization("read_file")
    assert not needs_explicit_authorization("run_command")


def test_explicit_authorization_classification_follows_the_tables(monkeypatch):
    _multi_scope_run_command(monkeypatch)
    _secret_rule(monkeypatch)
    assert needs_explicit_authorization("run_command") and needs_explicit_authorization("read_file")
    # Under an older gateway (no authorized scopes), the host refuses both however the call is shaped.
    for tool, args in (("run_command", {}), ("read_file", {"path": "docs/notes.md"})):
        with pytest.raises(HostScopeDenied, match="explicit authorization"):
            host_authorize(tool, args, ceiling=EVERY, authorized=None)
    # A federated tool has one configured scope and no argument rule: allowed within the ceiling.
    assert host_authorize("fake_echo", {}, ceiling=EVERY, authorized=None, federated_scope=SCOPE_WRITE) == {}


# ------------------------------------------------------------------ older or malformed agents


def test_agent_declares_host_scopes_explicitly():
    assert FEATURE_HOST_SCOPES in AGENT_FEATURES


def test_malformed_feature_declarations_count_as_none():
    assert features_from_wire([FEATURE_HOST_SCOPES]) == {FEATURE_HOST_SCOPES}
    for bad in (None, FEATURE_HOST_SCOPES, {FEATURE_HOST_SCOPES: True}, [FEATURE_HOST_SCOPES, 1], ["x"] * 33):
        assert features_from_wire(bad) == frozenset()


@pytest.mark.parametrize("declared", [(), ({"host_scopes": True},), (1,)])
def test_gateway_refuses_explicit_calls_to_an_agent_without_the_feature(tmp_path, workspace, monkeypatch, declared):
    """An older agent (no feature) or a malformed declaration: no multi-scope or argument-rule calls.

    The agent still reports its ceiling in its policy; that is not taken as a declaration.
    """
    monkeypatch.setattr(agent_mod, "AGENT_FEATURES", declared)

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            conn = gw.hub.connection(DEVICE)
            assert not conn.enforces_scopes and isinstance(conn.policy.get("scopes"), list)
            # An empty authorization is never forwarded, least of all to an agent without its own check.
            with pytest.raises(RemoteDenied, match="does not include computer:read"):
                await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file", ()))
            _multi_scope_run_command(monkeypatch)
            # Understated metadata: the gateway resolves what the tool needs itself.
            with pytest.raises(RemoteDenied, match="does not include computer:process"):
                await gw.hub.call(
                    DEVICE, "run_command", {"command": HI, "cwd": "work"}, authorized(gw, "run_command", (SCOPE_EXECUTE,))
                )
            # Fully authorized, it still needs an agent that checks scopes itself.
            with pytest.raises(RemoteDenied, match="does not check scopes itself"):
                await gw.hub.call(
                    DEVICE, "run_command", {"command": HI, "cwd": "work"},
                    authorized(gw, "run_command", (SCOPE_EXECUTE, SCOPE_PROCESS)),
                )
            _secret_rule(monkeypatch)
            with pytest.raises(RemoteDenied, match="does not check scopes itself"):
                await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file", (SCOPE_READ,)))
            monkeypatch.delitem(ARGUMENT_SCOPES, "read_file")
            # Existing single-scope tools still work with such an agent.
            return await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file", (SCOPE_READ,)))

    assert asyncio.run(scenario())["content"].startswith("alpha")
    assert [e["tool"] for e in agent_events(tmp_path, "requested")] == ["read_file"]


def test_gateway_sends_explicit_calls_to_an_agent_with_the_feature(tmp_path, workspace, monkeypatch):
    _multi_scope_run_command(monkeypatch)

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            assert gw.hub.connection(DEVICE).enforces_scopes
            async with mcp(gw) as client:
                return await client.call_tool("run_command", {"command": HI, "cwd": "work", "device": DEVICE})

    assert not asyncio.run(scenario()).is_error


# ------------------------------------------------------------------ tools needing a new scope


def _future_tool(monkeypatch):
    """A future tool needing one newly introduced scope (read_registry with registry:read)."""
    monkeypatch.setattr(authz, "ALL_SCOPES", (*ALL_SCOPES, "registry:read"))
    monkeypatch.setitem(TOOL_SCOPES, "read_registry", ("registry:read",))


def test_a_single_new_scope_needs_explicit_authorization(monkeypatch):
    _future_tool(monkeypatch)
    assert needs_explicit_authorization("read_registry")
    assert not needs_explicit_authorization("read_file")  # a legacy single-scope tool
    ceiling = {*ALL_SCOPES, "registry:read"}
    # Under an older gateway: refused, even though it needs one scope within the ceiling.
    with pytest.raises(HostScopeDenied, match="explicit authorization"):
        host_authorize("read_registry", {}, ceiling=ceiling, authorized=None)
    # Explicitly authorized: allowed.
    assert host_authorize("read_registry", {}, ceiling=ceiling, authorized=("registry:read",)) == {}
    # The same holds for a federated tool configured with a new scope.
    with pytest.raises(HostScopeDenied, match="explicit authorization"):
        host_authorize("fake_echo", {}, ceiling=ceiling, authorized=None, federated_scope="registry:read")


def test_future_single_scope_tool_under_an_older_gateway_and_toward_an_older_agent(tmp_path, workspace, monkeypatch):
    _future_tool(monkeypatch)
    ceiling = [SCOPE_READ, "registry:read"]

    async def older_gateway():
        monkeypatch.setattr(hub_mod, "GATEWAY_FEATURES", (FEATURE_TOOL_UPDATES,))
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=ceiling):
            return denial(await raw_call(gw, "read_registry", {}))

    async def older_agent():
        monkeypatch.setattr(hub_mod, "GATEWAY_FEATURES", GATEWAY_FEATURES)
        monkeypatch.setattr(agent_mod, "AGENT_FEATURES", ())
        async with gateway(tmp_path / "b") as gw, connected_agent(tmp_path / "b", workspace, gw, host_scopes=ceiling):
            gw.hub.connection(DEVICE).tools |= {"read_registry"}
            with pytest.raises(RemoteDenied, match="does not check scopes itself"):
                await gw.hub.call(DEVICE, "read_registry", {}, authorized(gw, "read_registry", ("registry:read",)))

    (tmp_path / "b").mkdir()
    assert "explicit authorization" in asyncio.run(older_gateway())
    asyncio.run(older_agent())
    assert not agent_events(tmp_path / "b", "requested")  # never forwarded to the older agent
