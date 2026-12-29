"""Gateway hub and agent together, in one event loop, over real WebSocket connections."""

from __future__ import annotations

import asyncio
import os
import json
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastmcp import Client
from fastmcp.exceptions import ToolError
from helpers import PY, python_cmd

from contextbridge.computer.audit import CallAudit, ComputerAuditLog
from contextbridge.computer.policy import PolicyError
from contextbridge.computer.server import (
    ALL_SCOPES,
    AuthorizationError,
    as_scopes,
    create_computer_server,
    tool_scopes,
)
from contextbridge.computer.server import main as computer_main
from contextbridge.remote.agent import Agent, FatalAgentError, Identity, enroll, load_agent_config
from contextbridge.remote.hub import AgentHub, RemoteDenied, _Pending
from contextbridge.remote.protocol import encode
from contextbridge.remote.registry import DeviceRegistry
from contextbridge.remote.tls import PinMismatch, generate_self_signed, server_context



def test_agent_single_instance_lock(tmp_path: Path):
    from contextbridge.remote.agent import FatalAgentError, single_agent_instance

    identity = tmp_path / "agent-identity.json"
    with single_agent_instance(identity):
        with pytest.raises(FatalAgentError, match="already running"):
            with single_agent_instance(identity):
                pytest.fail("duplicate agent accepted")
    with single_agent_instance(identity):
        pass  # Lock is released on exit; no stale-lock enrollment barrier.

DEVICE = "thanatos"
HI = python_cmd("print('hi')")


def allow_scopes(*scopes: str):
    def authorize(tool: str, scope=None) -> str:
        needs = as_scopes(scope) or tool_scopes(tool)
        if not needs or any(s not in scopes for s in needs):
            raise AuthorizationError(f"Token is not authorized for '{tool}'.")
        return "test-client"

    return authorize


def events(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def lifecycle(path: Path, request_id: str) -> list[str]:
    return [e["event"] for e in events(path) if e.get("request_id") == request_id]


async def wait_for(predicate, timeout: float = 5.0, interval: float = 0.05) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(interval)


def write_agent_config(tmp_path: Path, workspace: Path, url: str, **overrides) -> Path:
    cfg = {
        "name": DEVICE,
        "gateway": {"url": url},
        "identity": str(tmp_path / "agent-state" / "identity.json"),
        "audit_log": str(tmp_path / "agent-audit.jsonl"),
        "filesystem": {"roots": [str(workspace)], "writable_roots": [str(workspace / "work")]},
        "commands": {"mode": "allowlist", "allow": [PY]},
    }
    for key, value in overrides.items():
        cfg[key] = value
    path = tmp_path / "agent.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return path


@asynccontextmanager
async def gateway(tmp_path: Path, *, heartbeat: float = 15.0, tls: bool = False):
    registry = DeviceRegistry(tmp_path / "state" / "devices.json")
    audit_path = tmp_path / "gateway-audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)
    hub = AgentHub(registry, audit, heartbeat_seconds=heartbeat, call_timeout_seconds=30)
    fingerprint = None
    ssl_context = None
    if tls:
        cert, key = tmp_path / "state" / "tls" / "gw.crt", tmp_path / "state" / "tls" / "gw.key"
        fingerprint = generate_self_signed(cert, key, hostnames=["localhost"], ips=["127.0.0.1"])
        ssl_context = server_context(cert, key)
    port = await hub.start("127.0.0.1", 0, ssl_context)
    url = f"{'wss' if tls else 'ws'}://127.0.0.1:{port}"
    try:
        yield SimpleNamespace(hub=hub, registry=registry, audit_path=audit_path, url=url, fingerprint=fingerprint)
    finally:
        await hub.close()


@asynccontextmanager
async def connected_agent(tmp_path: Path, workspace: Path, gw, *, scopes=ALL_SCOPES, host_scopes=None, **config_overrides):
    """An enrolled, connected agent. ``scopes`` is its registry record; ``host_scopes`` its own ceiling."""
    code, _ = gw.registry.create_enrollment(DEVICE, list(scopes))
    if host_scopes is not None:
        config_overrides["scopes"] = list(host_scopes)
    gateway_cfg = {"url": gw.url}
    if gw.fingerprint:
        gateway_cfg["fingerprint"] = gw.fingerprint
    config = load_agent_config(write_agent_config(tmp_path, workspace, gw.url, gateway=gateway_cfg, **config_overrides))
    identity = await enroll(config, code)
    agent = Agent(config, identity, audit=ComputerAuditLog(config.audit_path, route="agent", echo=False))
    task = asyncio.create_task(agent.run())
    await asyncio.wait_for(agent.connected.wait(), 5)
    await wait_for(lambda: gw.hub.connection(DEVICE) is not None)
    try:
        yield SimpleNamespace(agent=agent, task=task, config=config, identity=identity)
    finally:
        agent.stop()
        try:
            await asyncio.wait_for(task, 10)
        except FatalAgentError:
            pass


def mcp(gw, *, scopes=ALL_SCOPES, local_policy=None):
    server = create_computer_server(
        local_policy,
        audit=ComputerAuditLog(gw.audit_path, echo=False),
        hub=gw.hub,
        authorize=allow_scopes(*scopes),
    )
    return Client(server)


# ----------------------------------------------------------------- happy path


def test_enrolled_agent_serves_calls_through_the_gateway(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            async with mcp(gw) as client:
                tools = {t.name for t in await client.list_tools()}
                devices = (await client.call_tool("list_devices", {})).structured_content["devices"]
                text = await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})
                echoed = await client.call_tool("run_command", {"command": HI, "device": DEVICE})
                written = await client.call_tool(
                    "write_file", {"path": "work/remote.txt", "content": "from gateway", "device": DEVICE}
                )
            results = (text, echoed, written)
            return (tools, devices, *(r.structured_content for r in results), remote)

    tools, devices, text, echoed, written, remote = asyncio.run(scenario())
    assert "read_file" in tools and "list_devices" in tools
    assert [d["device"] for d in devices] == [DEVICE]
    assert devices[0]["online"] is True and "run_command" in devices[0]["tools"]
    assert text["content"] == "alpha\nbeta\ngamma\n"
    assert echoed["stdout"].strip() == "hi" and echoed["exit_code"] == 0
    assert (workspace / "work" / "remote.txt").read_text() == "from gateway"

    gateway_log = tmp_path / "gateway-audit.jsonl"
    agent_log = tmp_path / "agent-audit.jsonl"
    calls = [e for e in events(gateway_log) if e["event"] == "requested" and e["tool"] == "run_command"]
    request_id = calls[0]["request_id"]
    assert calls[0]["device"] == DEVICE
    assert lifecycle(gateway_log, request_id) == ["requested", "started", "completed"]
    assert lifecycle(agent_log, request_id) == ["requested", "started", "completed"]
    started = [e for e in events(gateway_log) if e.get("request_id") == request_id and e["event"] == "started"][0]
    assert started["argv"][-1] == "print('hi')"  # the agent's own view of what it ran
    assert {"device_enrolled", "device_connected"} <= {e["event"] for e in events(gateway_log)}


def test_local_and_remote_devices_side_by_side(tmp_path, workspace, policy):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            async with mcp(gw, local_policy=policy) as client:
                devices = (await client.call_tool("list_devices", {})).structured_content["devices"]
                local = await client.call_tool("read_file", {"path": "docs/notes.md"})
                return [d["device"] for d in devices], local.structured_content

    names, local = asyncio.run(scenario())
    assert names == ["local", DEVICE]
    assert local["content"].startswith("alpha")


# ------------------------------------------------------------- enforcement


def authorized(gw, tool: str, scopes=ALL_SCOPES) -> CallAudit:
    """A call as the gateway sends it after authorizing it for ``scopes``."""
    return CallAudit(ComputerAuditLog(gw.audit_path, echo=False), uuid.uuid4().hex[:16], tool, "test", scopes=tuple(scopes))


def test_agent_policy_is_authoritative_even_if_the_gateway_is_not(tmp_path, workspace):
    """A compromised gateway that ignores the agent's capabilities still cannot widen them."""

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, filesystem={"roots": [str(workspace)]}
        ):
            conn = gw.hub.connection(DEVICE)
            assert "write_file" not in conn.tools
            conn.tools = conn.tools | {"write_file", "kill_process"}  # gateway lies about what is allowed
            # Each call is sent as authorized for every scope, so it reaches the agent's own file and
            # command policy, which still refuses it.
            with pytest.raises(RemoteDenied, match="not enabled on this computer"):
                await gw.hub.call(DEVICE, "write_file", {"path": "work/x.txt", "content": "x"}, authorized(gw, "write_file"))
            with pytest.raises(RemoteDenied, match="outside"):
                await gw.hub.call(DEVICE, "read_file", {"path": "../outside.txt"}, authorized(gw, "read_file"))
            with pytest.raises(RemoteDenied, match="allowlist"):
                await gw.hub.call(
                    DEVICE, "run_command", {"command": "touch pwned", "cwd": "work"}, authorized(gw, "run_command")
                )

    asyncio.run(scenario())
    assert not (workspace / "work" / "x.txt").exists()
    assert not (workspace / "work" / "pwned").exists()
    agent_events = [e["event"] for e in events(tmp_path / "agent-audit.jsonl") if e.get("request_id")]
    assert agent_events.count("denied") == 3 and "started" not in agent_events


def test_an_error_the_agent_answers_with_is_told_from_no_answer(tmp_path, workspace):
    from contextbridge.remote.hub import RemoteFailed

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            with pytest.raises(RemoteFailed, match="No such file") as raised:
                await gw.hub.call(DEVICE, "get_file_info", {"path": "work/missing"}, authorized(gw, "get_file_info"))
            assert raised.value.answered is True

    asyncio.run(scenario())
    assert RemoteFailed("no answer", started=False).answered is False


def test_remote_traversal_and_hidden_identity_are_denied(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, identity=str(workspace / "work" / "identity.json")
        ):
            async with mcp(gw) as client:
                for args in (
                    {"path": "../outside.txt"},
                    {"path": "/etc/passwd"},
                    {"path": ".ssh/id_ed25519"},
                    {"path": "work/identity.json"},
                ):
                    with pytest.raises(ToolError, match="Denied by policy"):
                        await client.call_tool("read_file", {**args, "device": DEVICE})
                listing = await client.call_tool("list_directory", {"path": "work", "device": DEVICE})
                with pytest.raises(ToolError, match="Denied by policy"):
                    await client.call_tool(
                        "write_file", {"path": "work/identity.json", "content": "{}", "device": DEVICE}
                    )
                return listing.structured_content

    listing = asyncio.run(scenario())
    assert "identity.json" not in {e["path"] for e in listing["entries"]}
    assert "private_key" in (workspace / "work" / "identity.json").read_text()


def test_device_scopes_are_enforced_by_the_gateway(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, scopes=["computer:read"]):
            async with mcp(gw) as client:
                await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})
                with pytest.raises(ToolError, match="not authorized for 'run_command'"):
                    await client.call_tool("run_command", {"command": HI, "device": DEVICE})

    asyncio.run(scenario())
    agent_tools = [e["tool"] for e in events(tmp_path / "agent-audit.jsonl") if e["event"] == "requested"]
    assert agent_tools == ["read_file"]  # the denied call never reached the agent


def test_catalogue_lists_only_tools_the_device_record_allows(tmp_path, workspace):
    """The token holds every scope; the device's registry record holds only computer:read."""

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, scopes=["computer:read"]):
            async with mcp(gw) as client:
                return {t.name for t in await client.list_tools()}

    names = asyncio.run(scenario())
    assert "read_file" in names
    assert "run_command" not in names and "write_file" not in names and "start_process" not in names


def test_token_scopes_still_apply_to_remote_devices(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            async with mcp(gw, scopes=["computer:read"]) as client:
                with pytest.raises(ToolError, match="not authorized"):
                    await client.call_tool("run_command", {"command": HI, "device": DEVICE})

    asyncio.run(scenario())


def test_unknown_and_offline_devices(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw:
            code, _ = gw.registry.create_enrollment(DEVICE, list(ALL_SCOPES))
            config = load_agent_config(write_agent_config(tmp_path, workspace, gw.url))
            await enroll(config, code)  # enrolled but never connected
            async with mcp(gw) as client:
                with pytest.raises(ToolError, match="Unknown device 'friday'"):
                    await client.call_tool("read_file", {"path": "x", "device": "friday"})
                with pytest.raises(ToolError, match="offline"):
                    await client.call_tool("read_file", {"path": "x", "device": DEVICE})
                with pytest.raises(ToolError, match="no local device"):
                    await client.call_tool("read_file", {"path": "x"})
                devices = (await client.call_tool("list_devices", {})).structured_content["devices"]
            return devices

    devices = asyncio.run(scenario())
    assert devices[0]["device"] == DEVICE and devices[0]["online"] is False
    outcomes = [e["event"] for e in events(tmp_path / "gateway-audit.jsonl") if e.get("request_id")]
    assert outcomes[:6] == ["requested", "denied", "requested", "failed", "requested", "denied"]



def test_a_device_side_list_windows_failure_reaches_the_caller_with_its_reason(tmp_path, workspace, monkeypatch):
    """A desktop failure on the device must arrive as its reason, not as a bare tool error (seen on Friday)."""
    from contextbridge.computer import desktop

    reason = "no graphical desktop session: DISPLAY and WAYLAND_DISPLAY are unset in the agent's environment"

    def headless():
        raise desktop.DesktopUnavailable(reason)

    monkeypatch.setattr(desktop, "_linux_windows", headless)
    monkeypatch.setattr(desktop, "_windows_windows", headless)
    monkeypatch.setattr(desktop.sys, "platform", "linux")

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, desktop={"observe": True}):
            async with mcp(gw) as client:
                with pytest.raises(ToolError) as raised:
                    await client.call_tool("list_windows", {"device": DEVICE})
            return str(raised.value)

    message = asyncio.run(scenario())
    assert message == f"Device '{DEVICE}': {reason}"
    failed = [e for e in events(tmp_path / "agent-audit.jsonl") if e.get("tool") == "list_windows" and e["event"] == "failed"]
    assert failed and failed[0]["reason"] == reason and failed[0]["detail"] == "DesktopUnavailable"


# ---------------------------------------------------------- authentication


def test_handshake_timeout_is_not_a_fatal_error_for_the_agent(tmp_path, workspace, monkeypatch):
    # A stalled link or a suspended laptop can outlast the gateway's handshake wait. The agent
    # stops for good on a FATAL_ERRORS code, so a timeout must not be reported with one.
    from websockets.asyncio.client import connect

    from contextbridge.remote import agent as agent_module
    from contextbridge.remote import hub as hub_module
    from contextbridge.remote.agent import AgentError
    from contextbridge.remote.protocol import FATAL_ERRORS, PROTOCOL_VERSION

    monkeypatch.setattr(hub_module, "HANDSHAKE_TIMEOUT_SECONDS", 0.2)

    async def scenario():
        async with gateway(tmp_path) as gw:
            code, _ = gw.registry.create_enrollment(DEVICE, list(ALL_SCOPES))
            config = load_agent_config(write_agent_config(tmp_path, workspace, gw.url))
            identity = await enroll(config, code)

            async with connect(gw.url) as silent:  # connects, then never says hello
                first = json.loads(await asyncio.wait_for(silent.recv(), 5))
            async with connect(gw.url) as stalled:  # says hello, then never answers the challenge
                await stalled.send(
                    encode({"type": "hello", "version": PROTOCOL_VERSION, "device_id": identity.device_id})
                )
                assert json.loads(await asyncio.wait_for(stalled.recv(), 5))["type"] == "challenge"
                second = json.loads(await asyncio.wait_for(stalled.recv(), 5))
            # What the agent makes of that reply: it must be free to reconnect.
            with pytest.raises(AgentError):
                await agent_module._expect(SimpleNamespace(recv=lambda: asyncio.sleep(0, encode(second))), "auth")
            return first, second

    first, second = asyncio.run(scenario())
    for reply in (first, second):
        assert reply["type"] == "error"
        assert reply["code"] not in FATAL_ERRORS, reply


def test_malformed_handshake_is_still_fatal(tmp_path):
    from websockets.asyncio.client import connect

    from contextbridge.remote.protocol import FATAL_ERRORS

    async def scenario():
        async with gateway(tmp_path) as gw:
            async with connect(gw.url) as ws:
                await ws.send("not json")
                return json.loads(await asyncio.wait_for(ws.recv(), 5))

    reply = asyncio.run(scenario())
    assert reply["code"] == "protocol" and reply["code"] in FATAL_ERRORS


def test_wrong_key_and_unknown_device_are_refused(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw:
            code, _ = gw.registry.create_enrollment(DEVICE, list(ALL_SCOPES))
            config = load_agent_config(write_agent_config(tmp_path, workspace, gw.url))
            real = await enroll(config, code)
            audit = ComputerAuditLog(tmp_path / "agent-audit.jsonl", route="agent", echo=False)
            impostor = Identity(real.device_id, DEVICE, real.gateway_id, Ed25519PrivateKey.generate())
            with pytest.raises(FatalAgentError, match="bad_signature"):
                await Agent(config, impostor, audit=audit).run()
            stranger = Identity("dev_0000000000000000", DEVICE, real.gateway_id, Ed25519PrivateKey.generate())
            with pytest.raises(FatalAgentError, match="unknown_device"):
                await Agent(config, stranger, audit=audit).run()
            other_gateway = Identity(real.device_id, DEVICE, "gw_somewhere_else", real.private_key)
            with pytest.raises(FatalAgentError, match="gateway identity"):
                await Agent(config, other_gateway, audit=audit).run()

    asyncio.run(scenario())
    reasons = [e.get("reason") for e in events(tmp_path / "gateway-audit.jsonl") if e["event"] == "device_auth_failed"]
    assert reasons == ["bad_signature", "unknown_device"]


def test_enrollment_codes_are_single_use(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw:
            code, _ = gw.registry.create_enrollment(DEVICE, list(ALL_SCOPES))
            config = load_agent_config(write_agent_config(tmp_path, workspace, gw.url))
            await enroll(config, code)
            with pytest.raises(FatalAgentError, match="already enrolled"):
                await enroll(config, code)
            other = load_agent_config(
                write_agent_config(tmp_path, workspace, gw.url, identity=str(tmp_path / "second-identity.json"))
            )
            with pytest.raises(FatalAgentError, match="bad_code"):
                await enroll(other, code)
            with pytest.raises(FatalAgentError, match="bad_code"):
                await enroll(other, "AAAA-BBBB-CCCC-DDDD")

    asyncio.run(scenario())
    rejected = [e for e in events(tmp_path / "gateway-audit.jsonl") if e["event"] == "device_enroll_rejected"]
    assert len(rejected) == 2


def test_enrollment_name_must_match_the_code(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw:
            code, _ = gw.registry.create_enrollment("friday", list(ALL_SCOPES))
            config = load_agent_config(write_agent_config(tmp_path, workspace, gw.url))
            with pytest.raises(FatalAgentError, match="issued for device 'friday'"):
                await enroll(config, code)

    asyncio.run(scenario())
    assert not (tmp_path / "agent-state" / "identity.json").exists()


def test_revoked_device_is_refused_on_the_very_next_call(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            async with mcp(gw) as client:
                await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})
                DeviceRegistry(gw.registry.path).revoke(DEVICE)
                with pytest.raises(ToolError, match="Unknown device"):  # before the monitor's next sweep
                    await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})

    asyncio.run(scenario())


def test_revocation_disconnects_a_live_agent(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            DeviceRegistry(gw.registry.path).revoke(DEVICE)  # as the admin CLI would, from another process
            with pytest.raises(FatalAgentError, match="revoked"):
                await asyncio.wait_for(remote.task, 5)
            assert gw.hub.connection(DEVICE) is None
            async with mcp(gw) as client:
                with pytest.raises(ToolError, match="Unknown device"):
                    await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})
            # A revoked device cannot come back with its old key.
            audit = ComputerAuditLog(tmp_path / "agent-audit.jsonl", route="agent", echo=False)
            with pytest.raises(FatalAgentError, match="revoked"):
                await Agent(remote.config, remote.identity, audit=audit).run()

    asyncio.run(scenario())
    assert "device_revoked" in {e["event"] for e in events(tmp_path / "gateway-audit.jsonl")}


def test_tls_with_pinned_fingerprint(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path, tls=True) as gw:
            async with connected_agent(tmp_path, workspace, gw):
                conn = gw.hub.connection(DEVICE)
                assert conn.ws.transport.get_extra_info("ssl_object") is not None
                result = await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file"))
                assert result["content"].startswith("alpha")
            wrong = "sha256:" + ":".join(["00"] * 32)
            config = load_agent_config(
                write_agent_config(
                    tmp_path,
                    workspace,
                    gw.url,
                    gateway={"url": gw.url, "fingerprint": wrong},
                    identity=str(tmp_path / "other-identity.json"),
                )
            )
            code, _ = gw.registry.create_enrollment("friday", list(ALL_SCOPES))
            with pytest.raises(PinMismatch):
                await enroll(config, code)

    asyncio.run(scenario())


def test_agent_config_requires_tls_off_this_machine(tmp_path, workspace):
    with pytest.raises(PolicyError, match="wss://"):
        load_agent_config(write_agent_config(tmp_path, workspace, "ws://192.168.1.10:8792"))
    with pytest.raises(PolicyError, match="audit_log"):
        load_agent_config(write_agent_config(tmp_path, workspace, "ws://127.0.0.1:8792", audit_log=None))
    with pytest.raises(ValueError, match="fingerprint"):
        load_agent_config(
            write_agent_config(
                tmp_path, workspace, "wss://10.0.0.2:8792", gateway={"url": "wss://10.0.0.2:8792", "fingerprint": "abc"}
            )
        )
    assert load_agent_config(write_agent_config(tmp_path, workspace, "wss://10.0.0.2:8792")).tls


# ------------------------------------------------------------- transport


def test_replayed_and_out_of_order_calls_are_refused(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            first = await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file"))
            assert first["content"].startswith("alpha")
            conn = gw.hub.connection(DEVICE)
            loop = asyncio.get_running_loop()

            async def raw_call(seq: int, request_id: str) -> dict:
                future = loop.create_future()
                conn.pending[request_id] = _Pending(future, None)
                frame = {"type": "call", "seq": seq, "request_id": request_id, "tool": "read_file", "scopes": ["computer:read"]}
                await conn.ws.send(encode({**frame, "args": {"path": "docs/notes.md"}}))
                return await asyncio.wait_for(future, 5)

            replayed_seq = await raw_call(1, "fresh-id")
            used = [e["request_id"] for e in events(tmp_path / "agent-audit.jsonl") if e["event"] == "completed"]
            replayed_id = await raw_call(1000, used[0])
            accepted = await raw_call(1001, "another-fresh-id")
            return replayed_seq, replayed_id, accepted

    replayed_seq, replayed_id, accepted = asyncio.run(scenario())
    assert replayed_seq["ok"] is False and "sequence" in replayed_seq["error"]["message"]
    assert replayed_id["ok"] is False and "already used" in replayed_id["error"]["message"]
    assert accepted["ok"] is True


def test_missed_heartbeats_mark_the_device_offline_and_it_reconnects(tmp_path, workspace, monkeypatch):
    async def silent(self, ws, interval):
        await asyncio.sleep(3600)

    monkeypatch.setattr(Agent, "_heartbeats", silent)  # the agent stays connected but never reports in

    async def scenario():
        async with gateway(tmp_path, heartbeat=1.0) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            first = gw.hub.connection(DEVICE)
            await wait_for(lambda: gw.hub.connection(DEVICE) is not first, timeout=8)
            await wait_for(lambda: gw.hub.connection(DEVICE) is not None, timeout=8)
            assert not remote.task.done()

    asyncio.run(scenario())
    assert "device_heartbeat_lost" in {e["event"] for e in events(tmp_path / "gateway-audit.jsonl")}


def test_agent_reconnects_after_gateway_restart(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            port = gw.hub.port
            await gw.hub.close()
            await wait_for(lambda: not remote.agent.connected.is_set(), timeout=5)
            restarted = AgentHub(gw.registry, ComputerAuditLog(gw.audit_path, echo=False), call_timeout_seconds=30)
            await restarted.start("127.0.0.1", port)
            try:
                await asyncio.wait_for(remote.agent.connected.wait(), 10)
                await wait_for(lambda: restarted.connection(DEVICE) is not None)
                result = await restarted.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file"))
                assert result["content"].startswith("alpha")
            finally:
                await restarted.close()

    asyncio.run(scenario())


def test_last_seen_survives_gateway_restart(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw:
            async with connected_agent(tmp_path, workspace, gw):
                pass
            await wait_for(lambda: gw.hub.connection(DEVICE) is None)
            before = next(r for r in gw.hub.describe() if r["device"] == DEVICE)
            assert before["online"] is False and before["last_seen"]
            await gw.hub.close()
            assert gw.hub.last_seen_path.exists()
            assert oct(gw.hub.last_seen_path.stat().st_mode & 0o777) == "0o600" or os.name == "nt"
            restarted = AgentHub(gw.registry, ComputerAuditLog(gw.audit_path, echo=False))
            after = next(r for r in restarted.describe() if r["device"] == DEVICE)
            assert after["online"] is False
            assert after["last_seen"] == before["last_seen"]

    asyncio.run(scenario())


def test_unreadable_last_seen_file_is_ignored(tmp_path):
    registry = DeviceRegistry(tmp_path / "state" / "devices.json")
    path = tmp_path / "state" / "devices.last_seen.json"
    path.parent.mkdir(parents=True)
    path.write_text("{not json", encoding="utf-8")
    hub = AgentHub(registry, ComputerAuditLog(tmp_path / "audit.jsonl", echo=False))
    assert hub.last_seen_path == path
    assert hub._last_seen_wall == {}
    path.write_text('{"dev_a": 1700000000, "dev_b": "x", "dev_c": true, "dev_d": -5}', encoding="utf-8")
    assert AgentHub(registry, ComputerAuditLog(tmp_path / "audit.jsonl", echo=False))._last_seen_wall == {
        "dev_a": 1700000000.0
    }


def duplicate_of(remote, tmp_path: Path) -> Agent:
    """A second agent holding the same device key: a copy started by hand, or a restarted agent."""
    audit = ComputerAuditLog(tmp_path / "duplicate-audit.jsonl", route="agent", echo=False)
    return Agent(remote.config, remote.identity, audit=audit)


def count(path: Path, event: str) -> int:
    return sum(1 for e in events(path) if e["event"] == event)


def test_duplicate_agent_cannot_displace_a_live_connection(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            first = gw.hub.connection(DEVICE)
            duplicate = duplicate_of(remote, tmp_path)
            task = asyncio.create_task(duplicate.run())
            try:
                await wait_for(lambda: count(gw.audit_path, "device_duplicate_refused") >= 2, timeout=10)
                assert gw.hub.connection(DEVICE) is first and not first.dropped
                assert remote.agent.connected.is_set() and not duplicate.connected.is_set()
                result = await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file"))
                assert result["content"].startswith("alpha")
            finally:
                duplicate.stop()
                await asyncio.wait_for(task, 10)

    asyncio.run(scenario())
    served = [e["tool"] for e in events(tmp_path / "agent-audit.jsonl") if e["event"] == "requested"]
    assert served == ["read_file"]  # the established agent served the call
    assert count(tmp_path / "duplicate-audit.jsonl", "gateway_connected") == 0
    assert count(tmp_path / "gateway-audit.jsonl", "device_connected") == 1


def test_restarted_agent_takes_over_a_connection_that_stopped_answering(tmp_path, workspace):
    """A half-open connection (the agent rebooted or lost its network) must not lock the device out."""

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            gw.hub.takeover_probe_seconds = 0.5
            stale = gw.hub.connection(DEVICE)
            stale.ws.transport.pause_reading()  # nothing more from the old agent reaches the gateway
            restarted = duplicate_of(remote, tmp_path)
            task = asyncio.create_task(restarted.run())
            try:
                await asyncio.wait_for(restarted.connected.wait(), 5)
                fresh = gw.hub.connection(DEVICE)
                assert fresh is not stale and stale.dropped
                stale.ws.transport.resume_reading()
                # The old agent is told it was replaced; when it comes back, it is the duplicate.
                await wait_for(lambda: count(gw.audit_path, "device_duplicate_refused") >= 1, timeout=10)
                assert gw.hub.connection(DEVICE) is fresh
                result = await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file"))
                assert result["content"].startswith("alpha")
            finally:
                restarted.stop()
                await asyncio.wait_for(task, 10)

    asyncio.run(scenario())
    reasons = [e["reason"] for e in events(tmp_path / "gateway-audit.jsonl") if e["event"] == "device_disconnected"]
    assert "the previous connection stopped answering" in reasons
    served = [e["tool"] for e in events(tmp_path / "duplicate-audit.jsonl") if e["event"] == "requested"]
    assert served == ["read_file"]


def test_wake_device_wakes_a_computer_whose_connection_went_silent(tmp_path, workspace):
    """Asleep but still in the table: it must be sent a packet, and only news from it counts as online."""
    from contextbridge.computer.copyjobs import Caller
    from contextbridge.computer.server import DeviceRouter
    from contextbridge.computer.wake import Waker, WakeTarget

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            gw.hub.takeover_probe_seconds = 0.5
            router = DeviceRouter(None, gw.hub)
            target = WakeTarget(DEVICE, "e0:3f:49:7a:ad:e6", ("relay",))
            waker = Waker(router, gw.hub.audit, {DEVICE: target}, poll_seconds=0.05)
            sent = []

            async def send(caller, target, relay):
                sent.append(relay)
                return {"relay": relay, "sent": True, "packets_sent": 3}

            waker._send = send
            caller = Caller("assistant-1", lambda device, scope: True, "test")
            assert (await waker.wake(caller, DEVICE))["state"] == "already_online" and sent == []

            stale = gw.hub.connection(DEVICE)
            stale.ws.transport.pause_reading()  # asleep: nothing from it reaches the gateway
            assert router.connected(DEVICE)
            asleep = await waker.wake(caller, DEVICE, wait_seconds=0.3)
            assert asleep["state"] == "sent" and asleep["online"] is False and sent == ["relay"]
            assert gw.hub.connection(DEVICE) is stale and not stale.dropped  # its calls are left alone

            woken = duplicate_of(remote, tmp_path)
            waiting = asyncio.create_task(waker.wake(caller, DEVICE, wait_seconds=10))
            await wait_for(lambda: len(sent) == 2)
            task = asyncio.create_task(woken.run())
            try:
                assert (await waiting)["state"] == "online"
                assert gw.hub.connection(DEVICE) is not stale
            finally:
                stale.ws.transport.resume_reading()
                woken.stop()
                await asyncio.wait_for(task, 10)

    asyncio.run(scenario())


def test_only_one_newcomer_takes_over_a_stale_connection(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            gw.hub.takeover_probe_seconds = 0.5
            stale = gw.hub.connection(DEVICE)
            stale.ws.transport.pause_reading()
            newcomers = [duplicate_of(remote, tmp_path) for _ in range(2)]
            tasks = [asyncio.create_task(agent.run()) for agent in newcomers]
            try:
                await wait_for(lambda: count(gw.audit_path, "device_duplicate_refused") >= 1, timeout=10)
                winners = [agent for agent in newcomers if agent.connected.is_set()]
                assert len(winners) == 1
                result = await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file"))
                assert result["content"].startswith("alpha")
            finally:
                stale.ws.transport.resume_reading()
                for agent in newcomers:
                    agent.stop()
                await asyncio.wait_for(asyncio.gather(*tasks), 10)

    asyncio.run(scenario())


def test_stop_during_welcome_handshake_exits_without_serving(tmp_path, workspace, monkeypatch):
    """A stop after the hub has admitted the agent, but before _ws is set, must end run()."""
    from contextbridge.remote import agent as agent_module

    async def scenario():
        async with gateway(tmp_path) as gw:
            code, _ = gw.registry.create_enrollment(DEVICE, list(ALL_SCOPES))
            config = load_agent_config(write_agent_config(tmp_path, workspace, gw.url))
            identity = await enroll(config, code)
            agent = Agent(config, identity, audit=ComputerAuditLog(config.audit_path, route="agent", echo=False))
            original_expect = agent_module._expect
            saw_welcome = asyncio.Event()

            async def stop_at_welcome(ws, kind):
                reply = await original_expect(ws, kind)
                if kind == "welcome":
                    # The hub considers the device connected, but _session has not
                    # yet published _ws. Reproduces a shutdown in that window.
                    assert agent._ws is None
                    agent.stop()
                    saw_welcome.set()
                return reply

            monkeypatch.setattr(agent_module, "_expect", stop_at_welcome)
            await asyncio.wait_for(agent.run(), 5)
            assert saw_welcome.is_set()
            assert agent._stopping.is_set()
            assert not agent.connected.is_set()
            assert agent._ws is None
            await wait_for(lambda: gw.hub.connection(DEVICE) is None)

    asyncio.run(scenario())


def test_agent_reconnects_promptly_after_a_long_outage(tmp_path, workspace, monkeypatch):
    """Backoff built up while the device could not get in must not delay its next reconnect."""
    from contextbridge.remote import agent as agent_module

    monkeypatch.setattr(agent_module, "random", SimpleNamespace(uniform=lambda low, high: 0.04))

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            waiting = duplicate_of(remote, tmp_path)
            task = asyncio.create_task(waiting.run())
            try:
                # After six refusals its backoff is at the ceiling (60s, scaled to 2.4s here).
                await wait_for(lambda: count(gw.audit_path, "device_duplicate_refused") >= 7, timeout=15)
                remote.agent.stop()
                await asyncio.wait_for(remote.task, 10)
                await asyncio.wait_for(waiting.connected.wait(), 10)
                conn = gw.hub.connection(DEVICE)
                dropped_at = time.monotonic()
                gw.hub._disconnect(conn, "heartbeat", "no heartbeat received")
                await wait_for(lambda: gw.hub.connection(DEVICE) not in (None, conn), timeout=10)
                return time.monotonic() - dropped_at
            finally:
                waiting.stop()
                await asyncio.wait_for(task, 10)

    assert asyncio.run(scenario()) < 1.0  # the 1s base backoff, not the ceiling (both scaled by 0.04)


def test_remote_session_exit_reaches_the_gateway_audit(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            exit_3 = {"command": python_cmd("import sys; sys.exit(3)"), "wait_seconds": 2}
            session = await gw.hub.call(DEVICE, "start_process", exit_3, authorized(gw, "start_process"))
            await wait_for(
                lambda: any(e["event"] == "exited" for e in events(tmp_path / "gateway-audit.jsonl")), timeout=15
            )
            return session

    session = asyncio.run(scenario())
    exited = [e for e in events(tmp_path / "gateway-audit.jsonl") if e["event"] == "exited"][0]
    assert exited["device"] == DEVICE and exited["session_id"] == session["session_id"]
    assert exited["exit_code"] == 3 and exited["success"] is False


# ------------------------------------------------------- gateway startup


@pytest.fixture
def gateway_config(tmp_path, workspace, monkeypatch):
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("CONTEXTBRIDGE_COMPUTER_TOKEN", "t" * 40)

    def launch(**agents):
        cfg = {
            "serve": {"host": "127.0.0.1", "port": 18791, "audit_log": str(tmp_path / "gw.jsonl")},
            "agents": {"enabled": True, "port": 18792, "registry": str(tmp_path / "devices.json"), "tailnet_node_ids": ["node-fixture"], **agents},
        }
        path = tmp_path / "gateway.yaml"
        path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
        computer_main(["--config", str(path)])

    return launch


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "8.8.8.8", "friday.local"])
def test_agent_listener_refuses_public_or_wildcard_binds(gateway_config, host):
    with pytest.raises(SystemExit, match="could be public"):
        gateway_config(host=host, tls_cert="c", tls_key="k")


def test_agent_listener_off_loopback_requires_tls(gateway_config):
    with pytest.raises(SystemExit, match="required when agents.host is not loopback"):
        gateway_config(host="192.168.1.10")
    with pytest.raises(SystemExit, match="set together"):
        gateway_config(host="192.168.1.10", tls_cert="c")


def test_agent_listener_requires_a_registry_and_numeric_timing(gateway_config):
    with pytest.raises(SystemExit, match="registry is required"):
        gateway_config(registry=None)
    with pytest.raises(SystemExit, match="must be numbers"):
        gateway_config(heartbeat_seconds="soon")


def test_agent_listener_requires_tailnet_enrollment(gateway_config):
    with pytest.raises(SystemExit, match="tailnet_node_ids"):
        gateway_config(host="100.91.238.124", tls_cert="c", tls_key="k", tailnet_node_ids=[])


def test_a_call_from_a_dropped_connection_neither_runs_nor_reaches_the_new_one(tmp_path, workspace):
    """The gateway fails a connection's calls when it drops. If such a call could announce `started` on the
    agent's next connection, it would run although the client was told it did not start."""
    config = load_agent_config(write_agent_config(tmp_path, workspace, "ws://127.0.0.1:1"))
    identity = Identity("dev_1", DEVICE, "gw_1", Ed25519PrivateKey.generate())
    agent = Agent(config, identity, audit=ComputerAuditLog(config.audit_path, route="agent", echo=False))

    class FakeConnection:
        def __init__(self) -> None:
            self.sent: list = []

        async def send(self, data) -> None:
            self.sent.append(data)

    dropped, current = FakeConnection(), FakeConnection()
    target = workspace / "work" / "late.txt"

    async def scenario():
        agent._loop = asyncio.get_running_loop()
        agent._ws = current  # the call's connection is gone and the agent has reconnected
        await agent._run_call("r1", "write_file", {"path": str(target), "content": "x"}, dropped)
        with pytest.raises(Exception):  # heartbeats of the old session stop instead of using the new one
            await agent._send({"type": "heartbeat"}, session=dropped)
        await agent._send({"type": "heartbeat"}, session=current)

    asyncio.run(scenario())
    assert not target.exists()
    assert dropped.sent == [] and len(current.sent) == 1  # only the current session's own heartbeat
    logged = [e["event"] for e in events(config.audit_path)]
    assert "result_undelivered" in logged and "completed" not in logged


def test_a_failed_welcome_does_not_leave_a_dead_connection_registered(tmp_path, workspace, monkeypatch):
    from contextbridge.remote import hub as hub_module

    original = hub_module.AgentConnection.send
    broken: list = []

    async def flaky_send(self, message):
        if message.get("type") == "welcome" and not broken:
            broken.append(self)
            raise ConnectionResetError("connection reset while sending welcome")
        return await original(self, message)

    monkeypatch.setattr(hub_module.AgentConnection, "send", flaky_send)

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            assert broken and broken[0].dropped
            assert gw.hub.connection(DEVICE) is not broken[0]

    asyncio.run(scenario())
    # Dropped at once as lost, not left registered until the agent's retry had to take over a dead connection.
    reasons = [e["reason"] for e in events(tmp_path / "gateway-audit.jsonl") if e["event"] == "device_disconnected"]
    assert reasons[0] == "connection lost", reasons
    assert "the previous connection stopped answering" not in reasons


def test_tool_from_a_newer_agent_fails_closed_without_disrupting_known_tools(tmp_path, workspace, monkeypatch):
    """Milestone 1.1: a tool this gateway does not know is dropped, denied and audited once."""
    from contextbridge.computer import authz, dispatch
    from contextbridge.remote import agent as agent_mod

    original = dispatch.available_tools
    monkeypatch.setattr(dispatch, "available_tools", lambda policy: original(policy) | {"ping_host"})
    # A newer agent knows the new tool's scopes; this gateway does not.
    monkeypatch.setattr(
        agent_mod, "tool_scopes", lambda t: ("computer:read",) if t == "ping_host" else authz.tool_scopes(t)
    )

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            assert "ping_host" not in gw.hub.connection(DEVICE).tools
            async with mcp(gw) as client:
                assert "ping_host" not in {t.name for t in await client.list_tools()}
                with pytest.raises(ToolError):
                    await client.call_tool("ping_host", {"device": DEVICE})
                await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})  # still works

    asyncio.run(scenario())
    unknown = [e for e in events(tmp_path / "gateway-audit.jsonl") if e["event"] == "device_tool_unknown"]
    assert len(unknown) == 1
    assert unknown[0]["device"] == DEVICE and unknown[0]["kind"] == "builtin" and unknown[0]["tools"] == ["ping_host"]
    agent_tools = [e["tool"] for e in events(tmp_path / "agent-audit.jsonl") if e["event"] == "requested"]
    assert agent_tools == ["read_file"]  # the unknown tool never reached the agent


def test_remote_upload_ownership_is_enforced_on_agent(tmp_path, workspace):
    from contextbridge.computer.audit import transfer_owner_key
    from contextbridge.remote.protocol import FEATURE_TRANSFER_OWNER

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            conn = gw.hub.connection(DEVICE)
            assert FEATURE_TRANSFER_OWNER in conn.features

            async def call(client, tool, args):
                audit = authorized(gw, tool)
                audit.transfer_owner = transfer_owner_key("remote", client)
                return await gw.hub.call(DEVICE, tool, args, audit)

            tid = (await call("alice", "upload_begin", {"path": "work/owned-remote.bin", "size": 1}))["transfer_id"]
            for tool, extra in [
                ("upload_status", {}),
                ("upload_chunk", {"offset": 0, "data": "YQ=="}),
                ("upload_commit", {"sha256": "0" * 64}),
                ("upload_cancel", {}),
            ]:
                with pytest.raises(RemoteDenied, match="not owned"):
                    await call("bob", tool, {"transfer_id": tid, **extra})
            assert (await call("alice", "upload_status", {"transfer_id": tid}))["received"] == 0
            features = conn.features
            conn.features = features - {FEATURE_TRANSFER_OWNER}
            with pytest.raises(RemoteDenied, match="ownership-aware"):
                await call("alice", "upload_status", {"transfer_id": tid})
            conn.features = features
            assert (await call("alice", "upload_cancel", {"transfer_id": tid}))["cancelled"]

    asyncio.run(scenario())


# ------------------------------------------------------------------ Wake-on-LAN through a relay agent


def _offline_target(gw, name: str = "friday", scopes=ALL_SCOPES) -> None:
    """Enroll ``name`` without connecting it, as a computer that is asleep would be."""
    import base64

    from cryptography.hazmat.primitives import serialization

    key = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    gw.registry.register(name, base64.b64encode(key).decode(), list(scopes))


@pytest.mark.parametrize("ceiling, sends", [(None, True), (["computer:read"], False)])
def test_wake_device_reaches_a_relay_agent_only_within_its_own_ceiling(tmp_path, workspace, monkeypatch, ceiling, sends):
    # A relay whose own ceiling lacks computer:execute does not offer send_wake_packet at all, so the
    # gateway never sends it the call (the agent's check of a call that did arrive: tests/test_wake.py).
    from contextbridge.computer import wake
    from contextbridge.computer.server import build_router
    from contextbridge.computer.wake import WakeTarget, magic_packet

    packets: list = []

    class Sock:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def setsockopt(self, *args):
            pass

        def sendto(self, data, address):
            packets.append((bytes(data), address))

    monkeypatch.setattr(wake, "_udp_socket", Sock)
    monkeypatch.setattr(wake, "PACKET_INTERVAL_SECONDS", 0)
    mac = "e0:3f:49:7a:ad:e6"

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=ceiling, wake={"relay": True}
        ):
            _offline_target(gw)
            audit = ComputerAuditLog(gw.audit_path, echo=False)
            router = build_router(None, audit=audit, hub=gw.hub,
                                  wake_targets={"friday": WakeTarget("friday", mac, (DEVICE,), "10.0.0.255", 9)})
            server = create_computer_server(None, audit=audit, router=router, authorize=allow_scopes(*ALL_SCOPES))
            async with Client(server) as client:
                if not sends:
                    with pytest.raises(ToolError, match="'send_wake_packet' is not enabled on device 'thanatos'"):
                        await client.call_tool("wake_device", {"device": "friday"})
                    return None
                return (await client.call_tool("wake_device", {"device": "friday"})).structured_content

    result = asyncio.run(scenario())
    agent_log = [e for e in events(tmp_path / "agent-audit.jsonl") if e.get("tool") == "send_wake_packet"]
    if not sends:
        assert packets == [] and agent_log == []
        return
    assert result["state"] == "sent" and result["relays"] == [{"relay": DEVICE, "sent": True, "packets_sent": 3}]
    assert packets == [(magic_packet(mac), ("10.0.0.255", 9))] * 3
    assert [e["event"] for e in agent_log] == ["requested", "started", "completed"]
    assert agent_log[1]["mac"] == mac
