from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from types import SimpleNamespace

import anyio
import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import ToolError
from helpers import PY, assert_no_injection_text

from contextbridge.computer.audit import AuditError, ComputerAuditLog
from contextbridge.computer.dispatch import BROWSER_TOOLS, DUPLICATE_TOOLS, SERVICE_TOOLS
from contextbridge.computer.policy import PolicyError, load_policy
from contextbridge.computer.server import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    COMMAND_TOOLS,
    DOCUMENT_READ_TOOLS,
    DOCUMENT_WRITE_TOOLS,
    HARDWARE_CONTROL_TOOLS,
    HARDWARE_READ_TOOLS,
    READ_TOOLS,
    SCOPE_READ,
    SERVER_TOOLS,
    TOOL_SCOPES,
    WRITE_TOOLS,
    AuthorizationError,
    advertised_tool_names,
    as_scopes,
    computer_tool_names,
    create_computer_server,
    load_scopes,
    tool_scopes,
)

posix_only = pytest.mark.skipif(os.name == "nt", reason="uses POSIX utilities")

COPY_TOOLS = {"copy_file", "copy_status", "copy_cancel", "copy_resume", "sync_folders"}


def allow_scopes(*scopes: str):
    """Authorizer standing in for a bearer token that carries ``scopes``."""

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


def events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def by_request(path: Path) -> list[list[str]]:
    """Event names grouped per request, in order."""
    groups: dict[str, list[str]] = {}
    for entry in events(path):
        if "request_id" in entry:
            groups.setdefault(entry["request_id"], []).append(entry["event"])
    return list(groups.values())


def run(server, fn):
    async def inner():
        async with Client(server) as client:
            return await fn(client)

    return anyio.run(inner)


# --------------------------------------------------------------- surface


def test_read_only_policy_exposes_only_read_tools(workspace, audit):
    policy = load_policy({"filesystem": {"roots": [str(workspace)]}, "processes": {"list": False}})
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))
    readable = READ_TOOLS | DOCUMENT_READ_TOOLS | HARDWARE_READ_TOOLS | DUPLICATE_TOOLS
    assert computer_tool_names(policy) == readable
    assert advertised_tool_names(server) == SERVER_TOOLS  # registered once; filtered per caller and device

    async def listed(client):
        return {t.name for t in await client.list_tools()}

    assert run(server, listed) == readable | {"list_devices"}


def test_empty_device_runs_on_the_device_it_was_authorized_and_audited_for(policy, audit, audit_path):
    # The middleware treats an empty device as "local" when it authorizes and audits the call;
    # the call has to be routed to that same device, not to a remote device named "".
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))

    async def read(client):
        return (await client.call_tool("read_file", {"path": "docs/notes.md", "device": ""})).structured_content

    assert run(server, read)["content"] == "alpha\nbeta\ngamma\n"
    assert by_request(audit_path) == [["requested", "started", "completed"]]
    assert {e["device"] for e in events(audit_path)} == {"local"}


def test_full_policy_surface(make_policy, audit):
    policy = make_policy(processes={"allow_kill": True})
    expected = (
        READ_TOOLS
        | WRITE_TOOLS
        | COMMAND_TOOLS
        | DOCUMENT_READ_TOOLS
        | DOCUMENT_WRITE_TOOLS
        | HARDWARE_READ_TOOLS
        | DUPLICATE_TOOLS | {"save_duplicate_report"}
        | {"list_processes", "kill_process", "delete_file", "list_deleted", "restore_deleted"}
    )
    assert computer_tool_names(policy) == expected
    from contextbridge.computer.direct import DIRECT_TOOLS

    assert (
        # direct-transfer tools and send_wake_packet are device tools only the gateway calls, never MCP tools
        set(TOOL_SCOPES) - DIRECT_TOOLS - {"send_wake_packet"}
        == expected | {"list_devices", "list_windows", "get_desktop_session", "lock_screen", "capture_screen", "live_view", "live_act",
                       "request_desktop_access", "end_desktop_access",
                       "media_inventory"}
        | {"wake_device"} | HARDWARE_CONTROL_TOOLS | COPY_TOOLS
        | SERVICE_TOOLS | {"read_logs", "read_registry", "write_registry", "empty_trash"}
        | {"list_scheduled_tasks", "create_scheduled_task", "delete_scheduled_task"}
        | {"get_reboot_history", "list_system_crashes", "get_crash_details", "get_system_reliability",
           "analyze_crash_dump"}
        | BROWSER_TOOLS | {
            "backup_plan", "backup_list", "backup_get", "backup_create", "backup_status", "backup_cancel", "backup_verify"}
        | {"get_clipboard_info", "read_clipboard_image", "read_clipboard_text"}
        == SERVER_TOOLS
    )
    assert DIRECT_TOOLS <= set(TOOL_SCOPES) and not DIRECT_TOOLS & SERVER_TOOLS
    assert "send_wake_packet" in TOOL_SCOPES and "send_wake_packet" not in SERVER_TOOLS
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))

    async def listed(client):
        return {t.name for t in await client.list_tools()}

    # The copy tools are listed because this device can be both read from and written to.
    assert run(server, listed) == expected | {"list_devices"} | COPY_TOOLS


def test_every_tool_has_a_plain_description(make_policy, audit):
    policy = make_policy(processes={"allow_kill": True}, filesystem={"empty_trash": True})

    async def described(client):
        return {t.name: t.description or "" for t in await client.list_tools()}

    descriptions = run(create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES)), described)
    assert descriptions
    for name, text in descriptions.items():
        assert len(text) >= 40, f"{name} has no useful description"
        assert_no_injection_text(f"{name} description", text)


_IDENTIFIER = re.compile(r"\b[a-z]+(?:_[a-z0-9]+)+\b")
# Result fields some descriptions name in a plain word, so the identifier scan can't see them.
_PLAIN_FIELDS = {
    "read_file": {"truncated"},
    "list_directory": {"truncated"},
    "search_files": {"truncated"},
    "search_code": {"truncated"},
    "start_process": {"prompt"},
    "read_process_output": {"running"},
}


def test_descriptions_name_only_real_parameters_tools_and_result_fields(make_policy, audit, workspace):
    """Every parameter, tool or result field a description names exists, the fields in real results."""
    policy = make_policy(processes={"allow_kill": True}, filesystem={"empty_trash": True})
    (workspace / "work" / "old.txt").write_text("x\n", encoding="utf-8")
    (workspace / "work" / "gone.txt").write_text("x\n", encoding="utf-8")

    async def explore(client):
        tools = {t.name: t for t in await client.list_tools()}

        async def call(name, args):
            return (await client.call_tool(name, args)).structured_content

        session = await call("start_process", {"command": f"{PY} -i -q -u", "wait_seconds": 20})
        results = {
            "read_file": await call("read_file", {"path": "docs/notes.md"}),
            "list_directory": await call("list_directory", {"path": "."}),
            "search_files": await call("search_files", {"path": ".", "pattern": "*.md"}),
            "search_code": await call("search_code", {"path": ".", "pattern": "alpha"}),
            "delete_file": await call("delete_file", {"path": "work/old.txt"}),
            "start_process": session,
            "read_process_output": await call("read_process_output", {"session_id": session["session_id"]}),
            "list_volumes": (await call("list_volumes", {}))["volumes"][0],
        }
        import base64
        import hashlib

        body = b"\x00\x01binary"
        digest = hashlib.sha256(body).hexdigest()
        begun = await call("upload_begin", {"path": "work/new.bin", "size": len(body), "sha256": digest})
        tid = begun["transfer_id"]
        results["upload_begin"] = begun
        results["upload_chunk"] = await call(
            "upload_chunk", {"transfer_id": tid, "offset": 0, "data": base64.b64encode(body).decode()}
        )
        results["upload_status"] = await call("upload_status", {"transfer_id": tid})
        results["upload_commit"] = await call("upload_commit", {"transfer_id": tid})
        other = await call("upload_begin", {"path": "work/other.bin", "size": 1})
        results["upload_cancel"] = await call("upload_cancel", {"transfer_id": other["transfer_id"]})
        results["file_checksum"] = await call("file_checksum", {"path": "work/new.bin"})
        results["read_file_bytes"] = await call("read_file_bytes", {"path": "work/new.bin"})
        copied = await call("copy_file", {"source_path": "docs/notes.md", "destination_path": "work/copied.md"})
        results["copy_file"] = copied
        results["copy_status"] = await call("copy_status", {"job_id": copied["job_id"]})
        results["copy_cancel"] = await call("copy_cancel", {"job_id": copied["job_id"]})
        results["copy_resume"] = copied
        synced = await call("sync_folders", {"source_path": "docs", "destination_path": "work/mirror", "dry_run": True})
        results["sync_folders"] = synced
        hardware = await call("list_hardware", {})  # its description names a device field too
        results["list_hardware"] = {**hardware, **hardware["categories"][0]["devices"][0]}
        storage = await call("list_disks", {})  # its description names disk and partition fields
        parts = [p for d in storage["disks"] for p in d["partitions"]]
        results["list_disks"] = {**storage, **storage["disks"][0], **(parts[0] if parts else {})}
        gone = await call("delete_file", {"path": "work/gone.txt"})
        results["empty_trash"] = await call("empty_trash", {"trash_id": gone["trash_id"]})
        results["list_deleted"] = (await call("list_deleted", {}))["items"][0]
        (workspace / "docs" / "again.md").write_bytes((workspace / "docs" / "notes.md").read_bytes())
        scan_id = (await call("start_duplicate_scan", {"path": "docs"}))["scan_id"]
        while (status := (await call("get_duplicate_scan_status", {"scan_id": scan_id}))["scans"][0])["state"] == "running":
            await anyio.sleep(0.05)
        results["get_duplicate_scan_status"] = results["start_duplicate_scan"] = status
        report = await call("get_duplicate_report", {"scan_id": scan_id})  # its description names fields of a file
        results["get_duplicate_report"] = {**report, **report["groups"][0]["files"][0]}
        await call("force_terminate", {"session_id": session["session_id"]})
        return tools, results

    tools, results = run(create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES)), explore)
    for name, tool in tools.items():
        parameters = set((tool.inputSchema or {}).get("properties") or {})
        fields = set(results.get(name, {}))
        named = set(_IDENTIFIER.findall(tool.description or "")) | _PLAIN_FIELDS.get(name, set())
        unknown = named - parameters - set(tools) - fields
        assert not unknown, f"{name}'s description names {sorted(unknown)}, which it neither takes nor returns"


def test_long_commands_are_steered_to_sessions(policy, audit):
    """A client stops waiting for a tool call long before run_command's own timeout: its result would be lost."""

    async def guidance(client):
        tools = {t.name: t.description or "" for t in await client.list_tools()}
        return tools["run_command"], client.initialize_result.instructions or ""

    described, instructions = run(
        create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES)), guidance
    )
    for text in (described, instructions):
        assert "start_process" in text and "read_process_output" in text and "45 seconds" in text
    assert_no_injection_text("server instructions", instructions)


def test_tool_annotations(policy, audit):
    async def annotations(client):
        return {t.name: t.annotations for t in await client.list_tools()}

    result = run(create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES)), annotations)
    assert result["read_file"].readOnlyHint is True
    assert result["write_file"].destructiveHint is True
    assert result["run_command"].readOnlyHint is False


# --------------------------------------------------------- authorization


def test_unauthenticated_calls_are_denied_at_execution(policy, audit, audit_path, workspace):
    """The default authorizer needs a bearer token; an in-process client has none."""
    server = create_computer_server(policy, audit=audit)

    async def calls(client):
        assert await client.list_tools() == []
        with pytest.raises(ToolError, match="Authentication required"):
            await client.call_tool("read_file", {"path": "docs/notes.md"})
        with pytest.raises(ToolError, match="Authentication required"):
            await client.call_tool("write_file", {"path": "work/x.txt", "content": "x"})

    run(server, calls)
    assert not (workspace / "work" / "x.txt").exists()
    assert by_request(audit_path) == [["requested", "denied"], ["requested", "denied"]]


def test_scopes_are_enforced_per_call(policy, audit, audit_path, workspace):
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ))

    async def calls(client):
        names = {t.name for t in await client.list_tools()}
        assert "read_file" in names and "write_file" not in names and "run_command" not in names
        await client.call_tool("read_file", {"path": "docs/notes.md"})
        with pytest.raises(ToolError, match="not authorized"):
            await client.call_tool("write_file", {"path": "work/x.txt", "content": "x"})
        with pytest.raises(ToolError, match="not authorized"):
            await client.call_tool("run_command", {"command": "echo hi"})

    run(server, calls)
    assert not (workspace / "work" / "x.txt").exists()
    assert by_request(audit_path) == [
        ["requested", "started", "completed"],
        ["requested", "denied"],
        ["requested", "denied"],
    ]


def test_reading_does_not_allow_starting_a_duplicate_scan(policy, audit):
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*LEGACY_SCOPES))

    async def calls(client):
        names = {t.name for t in await client.list_tools()}
        assert {"get_duplicate_scan_status", "get_duplicate_report"} <= names
        assert not {"start_duplicate_scan", "resume_duplicate_scan", "stop_duplicate_scan"} & names
        with pytest.raises(ToolError, match="not authorized"):
            await client.call_tool("start_duplicate_scan", {"path": "docs"})
        assert (await client.call_tool("get_duplicate_scan_status", {})).structured_content["count"] == 0

    run(server, calls)


def test_tools_outside_policy_are_rejected(workspace, audit, audit_path):
    policy = load_policy({"filesystem": {"roots": [str(workspace)]}})
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))

    async def call(client):
        with pytest.raises(ToolError, match="not permitted"):
            await client.call_tool("run_command", {"command": "echo hi"})
        with pytest.raises(ToolError, match="not permitted"):
            await client.call_tool("write_file", {"path": "work/x", "content": "x"})

    run(server, call)
    assert not (workspace / "work" / "x").exists()
    assert by_request(audit_path) == [["requested", "denied"], ["requested", "denied"]]


# ---------------------------------------------------------------- audit


def test_audit_lifecycle_for_successful_and_rejected_calls(policy, audit, audit_path):
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))

    async def calls(client):
        await client.call_tool("write_file", {"path": "work/a.txt", "content": "top secret body"})
        read = await client.call_tool("read_file", {"path": "work/a.txt"})
        with pytest.raises(ToolError, match="Denied by policy"):
            await client.call_tool("read_file", {"path": ".ssh/id_ed25519"})
        with pytest.raises(ToolError, match="No such file"):
            await client.call_tool("read_file", {"path": "docs/missing.md"})
        return read.structured_content

    assert run(server, calls)["content"] == "top secret body"
    assert by_request(audit_path) == [
        ["requested", "started", "completed"],
        ["requested", "started", "completed"],
        ["requested", "denied"],
        ["requested", "failed"],
    ]
    log = events(audit_path)
    write_requested, write_started, write_completed = log[0:3]
    assert write_requested["path"] == "work/a.txt"
    assert write_requested["content_bytes"] == len("top secret body")
    assert "top secret body" not in audit_path.read_text()
    assert write_started["path"].endswith(os.path.join("work", "a.txt"))
    assert write_completed["success"] is True
    assert write_completed["client"] == "test-client"
    denied = log[6:8]
    assert denied[1]["detail"] == "PolicyViolation"
    assert "outside" in denied[1]["reason"] or "denied" in denied[1]["reason"]


@posix_only
def test_audit_distinguishes_completed_from_successful_commands(policy, audit, audit_path):
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))

    async def calls(client):
        ok = await client.call_tool("run_command", {"command": "echo hi"})
        bad = await client.call_tool("run_command", {"command": "ls does-not-exist"})
        return ok.structured_content, bad.structured_content

    ok, bad = run(server, calls)
    assert ok["stdout"] == "hi\n" and bad["exit_code"] != 0
    completed = [e for e in events(audit_path) if e["event"] == "completed"]
    assert [(e["exit_code"] == 0, e["success"]) for e in completed] == [(True, True), (False, False)]
    started = [e for e in events(audit_path) if e["event"] == "started"]
    assert started[0]["argv"][-1] == "hi"
    assert completed[0]["pid"] > 0


@posix_only
def test_unlisted_command_is_denied_before_execution(policy, audit, audit_path, workspace):
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))

    async def call(client):
        with pytest.raises(ToolError, match="allowlist"):
            await client.call_tool("run_command", {"command": "touch pwned", "cwd": str(workspace / "work")})
        with pytest.raises(ToolError, match="Shell operators"):
            await client.call_tool("run_command", {"command": "echo hi > pwned", "cwd": str(workspace / "work")})

    run(server, call)
    assert not (workspace / "work" / "pwned").exists()
    assert by_request(audit_path) == [["requested", "denied"], ["requested", "denied"]]


@posix_only
def test_timed_out_command_is_completed_but_not_successful(make_policy, audit, audit_path):
    policy = make_policy(commands={"mode": "unrestricted"})
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))

    async def call(client):
        return (await client.call_tool("run_command", {"command": "sleep 30", "timeout_seconds": 1})).structured_content

    assert run(server, call)["timed_out"] is True
    completed = events(audit_path)[-1]
    assert completed["event"] == "completed"
    assert completed["timed_out"] is True and completed["success"] is False


@posix_only
def test_session_exit_is_audited(make_policy, audit, audit_path):
    policy = make_policy(commands={"mode": "unrestricted"})
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))

    async def call(client):
        return (await client.call_tool("start_process", {"command": "exit 3", "wait_seconds": 2})).structured_content

    session = run(server, call)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not any(e["event"] == "exited" for e in events(audit_path)):
        time.sleep(0.05)
    exited = [e for e in events(audit_path) if e["event"] == "exited"]
    assert len(exited) == 1
    assert exited[0]["session_id"] == session["session_id"]
    assert exited[0]["exit_code"] == 3 and exited[0]["success"] is False


def test_audit_failure_blocks_execution(policy, audit, workspace):
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))
    audit.close()
    audit._fh = open(os.devnull, "r")  # a handle that rejects writes, like a full or revoked disk

    async def call(client):
        with pytest.raises(ToolError, match="Audit log unavailable"):
            await client.call_tool("write_file", {"path": "work/blocked.txt", "content": "x"})

    run(server, call)
    assert not (workspace / "work" / "blocked.txt").exists()


def test_audit_log_that_cannot_be_opened_fails(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(AuditError):
        ComputerAuditLog(blocker / "audit.jsonl")


# --------------------------------------------------------------- config


def test_shipped_config_loads():
    config = Path(__file__).resolve().parents[1] / "configs" / "computer.yaml"
    cfg = yaml.safe_load(config.read_text(encoding="utf-8"))
    policy = load_policy(cfg, protected=(config,))
    assert policy.command_mode == "allowlist"
    assert not policy.can_write
    assert cfg["serve"]["host"] == "127.0.0.1"
    assert cfg["serve"]["audit_log"]


def test_scope_config_defaults_and_validation():
    assert load_scopes({}) == LEGACY_SCOPES  # never a scope added since (admin:write)
    assert load_scopes({"auth": {"scopes": ["computer:read", "computer:read"]}}) == ("computer:read",)
    for bad in ([], ["computer:root"], "computer:read"):
        with pytest.raises(PolicyError):
            load_scopes({"auth": {"scopes": bad}})


def test_desktop_observe_requires_host_opt_in_and_explicit_client_scope(workspace, audit, monkeypatch):
    from contextbridge.computer import desktop
    monkeypatch.setattr(desktop, "_linux_windows",
                        lambda: ([{"id": "0x1", "title": "Editor"}], {"display": ":0", "source": "environment"}))
    # Swap only desktop's view of the OS: patching os.name itself breaks pathlib on Windows.
    monkeypatch.setattr(desktop, "os", SimpleNamespace(name="posix", environ=os.environ))
    policy = load_policy({"filesystem": {"roots": [str(workspace)]}, "desktop": {"observe": True}})
    assert "list_windows" in computer_tool_names(policy)

    async def list_and_call(client):
        names = {tool.name for tool in await client.list_tools()}
        result = await client.call_tool("list_windows", {})
        return names, result.data

    limited = create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ))
    async def listed(client):
        return {t.name for t in await client.list_tools()}
    assert "list_windows" not in run(limited, listed)

    granted = create_computer_server(policy, audit=audit, authorize=allow_scopes(*ALL_SCOPES))
    names, result = run(granted, list_and_call)
    assert "list_windows" in names
    assert result["count"] == 1
