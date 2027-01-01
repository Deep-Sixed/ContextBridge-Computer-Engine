"""A call may leave its device out only where ``local`` can answer it; elsewhere the device is required."""

from __future__ import annotations

import asyncio

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.policy import load_policy
from contextbridge.computer.scopes import ALL_SCOPES
from contextbridge.computer.server import create_computer_server
from test_remote import DEVICE, allow_scopes, connected_agent, events, gateway

COPY = {"source_path": "docs/notes.md", "destination_path": "work/copied.md"}
DEVICE_ARGUMENTS = ("device", "source_device", "destination_device")


def client_of(gw, *, local=None, devices=None) -> Client:
    grant = {} if devices is None else {"devices": lambda scope=None: frozenset(devices)}
    return Client(create_computer_server(
        local, audit=ComputerAuditLog(gw.audit_path, echo=False), hub=gw.hub, authorize=allow_scopes(*ALL_SCOPES), **grant))


def local_policy(workspace):
    return load_policy({"filesystem": {"roots": [str(workspace)], "writable_roots": [str(workspace / "work")]}})


def device_arguments(tools) -> dict[tuple[str, str], tuple[object, bool]]:
    """(tool, argument) -> (its default, whether it is required), for every argument naming a device."""
    return {
        (t.name, a): (t.inputSchema["properties"][a].get("default"), a in t.inputSchema.get("required", []))
        for t in tools for a in DEVICE_ARGUMENTS if a in t.inputSchema.get("properties", {})
    }


def scenario(tmp_path, workspace, body, *, local=None, devices=None):
    async def go():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            async with client_of(gw, local=local, devices=devices) as client:
                return await body(client)

    return asyncio.run(go())


@pytest.mark.parametrize("has_local, devices, why", [
    (False, None, "This gateway has no local device"),
    (False, {DEVICE}, "This gateway has no local device"),
    (True, {DEVICE}, "This client is not authorized for device 'local'"),
], ids=["no-local", "no-local-and-limited-grant", "local-outside-the-grant"])
def test_without_a_usable_local_device_every_tool_requires_one(tmp_path, workspace, has_local, devices, why):
    async def body(client):
        found = device_arguments(await client.list_tools())
        assert {("get_system_info", "device"), ("write_file", "device"), ("copy_file", "source_device"),
                ("sync_folders", "destination_device")} <= set(found)
        assert set(found.values()) == {(None, True)}, found

        for arguments in ({}, {"device": ""}):
            with pytest.raises(ToolError, match=f"{why}; choose one from list_devices for device"):
                await client.call_tool("get_system_info", arguments)
        # The only device online is never chosen for the caller.
        with pytest.raises(ToolError, match=why):
            await client.call_tool("write_file", {"path": "work/stray.txt", "content": "x"})
        with pytest.raises(ToolError, match="for source_device and destination_device"):
            await client.call_tool("copy_file", COPY)
        with pytest.raises(ToolError, match="for destination_device"):
            await client.call_tool("copy_file", {**COPY, "source_device": DEVICE})

        # A named device works, and so do the tools that name none.
        assert (await client.call_tool("get_system_info", {"device": DEVICE})).structured_content["hostname"]
        await client.call_tool("copy_file", {**COPY, "source_device": DEVICE, "destination_device": DEVICE})
        await client.call_tool("copy_status", {})
        return (await client.call_tool("list_devices", {})).structured_content["devices"]

    listed = scenario(tmp_path, workspace, body, local=local_policy(workspace) if has_local else None, devices=devices)
    assert DEVICE in [d["device"] for d in listed]
    assert not (workspace / "work" / "stray.txt").exists()
    assert (workspace / "work" / "copied.md").exists()

    logged = events(tmp_path / "gateway-audit.jsonl")
    denied = [e for e in logged if e["event"] == "denied"]
    assert len(denied) == 5 and all(why in e["reason"] for e in denied)
    assert not {e["request_id"] for e in denied} & {e.get("request_id") for e in logged if e["event"] == "started"}


@pytest.mark.parametrize("devices", [None, {"local", DEVICE}], ids=["every-device", "granted"])
def test_with_a_usable_local_device_it_stays_the_default(tmp_path, workspace, devices):
    async def body(client):
        found = device_arguments(await client.list_tools())
        assert found and set(found.values()) == {("local", False)}, found
        assert "default 'local'" in client.initialize_result.instructions
        await client.call_tool("copy_file", COPY)
        return (await client.call_tool("get_system_info", {})).structured_content

    assert scenario(tmp_path, workspace, body, local=local_policy(workspace), devices=devices)["hostname"]
    assert (workspace / "work" / "copied.md").exists()


def test_one_callers_listing_does_not_change_anothers(tmp_path, workspace):
    """The listing is a copy: a limited caller must not take the default away from everyone else."""
    async def go():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            grant = {"now": frozenset({DEVICE})}
            server = create_computer_server(
                local_policy(workspace), audit=ComputerAuditLog(gw.audit_path, echo=False), hub=gw.hub,
                authorize=allow_scopes(*ALL_SCOPES), devices=lambda scope=None: grant["now"])
            async with Client(server) as client:
                limited = device_arguments(await client.list_tools())
                grant["now"] = frozenset({"local", DEVICE})
                return limited, device_arguments(await client.list_tools())

    limited, full = asyncio.run(go())
    assert set(limited.values()) == {(None, True)} and set(full.values()) == {("local", False)}


def test_the_instructions_do_not_promise_a_default_that_is_not_there(tmp_path, workspace):
    async def body(client):
        return client.initialize_result.instructions

    text = scenario(tmp_path, workspace, body)
    assert "'device' argument (required)" in text and "default 'local'" not in text
