"""The gateway tells connected MCP clients when the tools it offers change (tools/list_changed).

The gateway advertises ``tools.listChanged``, so a client may cache the tool list until told
otherwise. Devices come and go, and their MCP servers start late, so the list does change.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket

import mcp.types
import pytest
import uvicorn
from fastmcp import Client
from fastmcp.client.messages import MessageHandler
from fastmcp.exceptions import ToolError
from test_federation import FAKE_TOOLS, _late_server
from test_remote import DEVICE, allow_scopes, connected_agent, events, gateway, wait_for

from contextbridge.computer import federation as fed
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.dispatch import build_federation
from contextbridge.computer.federation import load_mcp_servers
from contextbridge.computer.server import ALL_SCOPES, build_router, create_computer_server
from contextbridge.remote.registry import DeviceRegistry


class Recorder(MessageHandler):
    def __init__(self) -> None:
        super().__init__()
        self.changes = 0

    async def on_tool_list_changed(self, message: mcp.types.ToolListChangedNotification) -> None:
        self.changes += 1


def client_for(server) -> tuple[Client, Recorder]:
    recorder = Recorder()
    return Client(server, message_handler=recorder), recorder


def remote_server(gw):
    return create_computer_server(
        None, audit=ComputerAuditLog(gw.audit_path, echo=False), hub=gw.hub, authorize=allow_scopes(*ALL_SCOPES)
    )


def test_clients_hear_when_a_device_connects_and_disconnects(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw:
            client, recorder = client_for(remote_server(gw))
            async with client:
                before = {t.name for t in await client.list_tools()}
                async with connected_agent(tmp_path, workspace, gw):
                    await wait_for(lambda: recorder.changes >= 1)
                    online = {t.name for t in await client.list_tools()}
                    seen = recorder.changes
                await wait_for(lambda: recorder.changes > seen)
                after = {t.name for t in await client.list_tools()}
            return before, online, after

    before, online, after = asyncio.run(scenario())
    assert before == {"list_devices"} and "read_file" in online and after == {"list_devices"}


def test_a_scope_added_to_a_connected_device_works_without_a_reconnect(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw:
            async with connected_agent(tmp_path, workspace, gw, scopes=["computer:read"], host_scopes=["computer:read", "computer:write"]):
                conn = gw.hub.connection(DEVICE)
                client, recorder = client_for(remote_server(gw))
                write = {"device": DEVICE, "path": str(workspace / "work" / "new.txt"), "content": "x"}
                async with client:
                    before = {t.name for t in await client.list_tools()}
                    with pytest.raises(ToolError, match="not authorized"):
                        await client.call_tool("write_file", write)
                    # As the admin CLI would, from another process. The host still does not allow computer:execute.
                    DeviceRegistry(gw.registry.path).add_scopes(DEVICE, ["computer:write", "computer:execute"])
                    await wait_for(lambda: recorder.changes >= 1)
                    after = {t.name for t in await client.list_tools()}
                    await client.call_tool("write_file", write)
                    with pytest.raises(ToolError):
                        await client.call_tool("run_command", {"device": DEVICE, "command": "echo hi"})
                    await asyncio.sleep(1.5)  # more sweeps: the change is recorded once
                assert gw.hub.connection(DEVICE) is conn
        return before, after

    before, after = asyncio.run(scenario())
    assert "read_file" in before and "write_file" not in before
    assert "write_file" in after and "run_command" not in after
    assert (workspace / "work" / "new.txt").read_text(encoding="utf-8") == "x"
    changed = [e for e in events(tmp_path / "gateway-audit.jsonl") if e["event"] == "device_scopes_changed"]
    assert [(e["before"], e["after"]) for e in changed] == [
        (["computer:read"], ["computer:read", "computer:write", "computer:execute"])
    ]


def test_clients_hear_when_a_connected_device_gains_mcp_tools(tmp_path, workspace, monkeypatch):
    monkeypatch.setattr(fed, "RETRY_START_SECONDS", 0.2)
    ready = tmp_path / "ready"

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, mcp_servers=_late_server(ready)
        ):
            client, recorder = client_for(remote_server(gw))
            async with client:
                assert not FAKE_TOOLS & {t.name for t in await client.list_tools()}
                ready.write_text("", encoding="utf-8")
                await wait_for(lambda: recorder.changes >= 1, timeout=60)
                return {t.name for t in await client.list_tools()}

    assert FAKE_TOOLS <= asyncio.run(scenario())


def test_clients_hear_when_the_gateways_own_mcp_server_starts_late(policy, tmp_path, monkeypatch):
    monkeypatch.setattr(fed, "RETRY_START_SECONDS", 0.2)
    ready = tmp_path / "ready"
    federation = build_federation(load_mcp_servers({"mcp_servers": _late_server(ready)}), policy)
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    router = build_router(policy, audit=audit, federation=federation)
    server = create_computer_server(None, audit=audit, router=router, authorize=allow_scopes(*ALL_SCOPES))

    async def scenario():
        client, recorder = client_for(server)
        async with client:
            federation.start()
            assert not FAKE_TOOLS & {t.name for t in await client.list_tools()}
            ready.write_text("", encoding="utf-8")
            await wait_for(lambda: recorder.changes >= 1, timeout=60)
            return {t.name for t in await client.list_tools()}

    try:
        assert FAKE_TOOLS <= asyncio.run(scenario())
    finally:
        federation.close()


def test_only_a_change_to_the_offered_tools_notifies(tmp_path, workspace):
    # Only a change to what is offered is worth a notification; a heartbeat or a call is not.
    async def scenario():
        async with gateway(tmp_path) as gw:
            client, recorder = client_for(remote_server(gw))
            async with client:
                await client.list_tools()
                async with connected_agent(tmp_path, workspace, gw):
                    await wait_for(lambda: recorder.changes >= 1)
                    await client.call_tool("list_devices", {})
                    await asyncio.sleep(0.5)
                    return recorder.changes

    assert asyncio.run(scenario()) == 1


def test_notifications_reach_a_client_over_streamable_http(tmp_path, workspace):
    # Remote clients (Claude, ChatGPT) connect over HTTP, where a notification that answers no
    # request travels on the client's standing GET stream.
    #
    # The test holds the listening socket from the moment its port is chosen. Picking a free
    # port and letting the server bind it later left a window in which another process on a
    # busy CI runner could take it ("address already in use").
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    async def scenario():
        async with gateway(tmp_path) as gw:
            app = remote_server(gw).http_app()
            server = uvicorn.Server(uvicorn.Config(app, lifespan="on", log_level="warning"))
            serving = asyncio.create_task(server.serve(sockets=[sock]))
            try:
                await wait_for(lambda: _listening(port), timeout=30)
                recorder = Recorder()
                async with Client(f"http://127.0.0.1:{port}/mcp", message_handler=recorder) as client:
                    await client.list_tools()
                    async with connected_agent(tmp_path, workspace, gw):
                        await wait_for(lambda: recorder.changes >= 1, timeout=10)
                        return {t.name for t in await client.list_tools()}
            finally:
                server.should_exit = True
                with contextlib.suppress(asyncio.CancelledError):
                    await asyncio.wait_for(serving, timeout=10)

    try:
        assert "read_file" in asyncio.run(scenario())
    finally:
        sock.close()


def _listening(port: int) -> bool:
    with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), timeout=0.2):
        return True
    return False
