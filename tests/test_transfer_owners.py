"""Only the client that began an upload may continue, finish or cancel it (computer/transfer_owners.py)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import time

import anyio
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.authz import as_scopes, tool_scopes
from contextbridge.computer.server import (
    AuthorizationError,
    build_router,
    create_computer_server,
)
from contextbridge.computer.transfer_owners import (
    KEEP_SECONDS,
    TransferOwners,
    TransferOwnershipError,
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


# ------------------------------------------------------------------ the record itself


def begin(owners: TransferOwners, client: str, tid: str = "a" * 32, device: str = "local") -> None:
    owners.record(device, "upload_begin", {}, {"transfer_id": tid}, client)


def test_only_the_beginner_may_use_a_session():
    owners = TransferOwners()
    begin(owners, "alice")
    for tool in ("upload_chunk", "upload_status", "upload_commit", "upload_cancel"):
        owners.check("local", tool, {"transfer_id": "a" * 32}, "alice")
        with pytest.raises(TransferOwnershipError, match="another client"):
            owners.check("local", tool, {"transfer_id": "a" * 32}, "bob")
    with pytest.raises(TransferOwnershipError, match="another client"):
        owners.check("local", "upload_chunk", {"transfer_id": "a" * 32}, None)


def test_sessions_are_per_device_and_unknown_ones_are_refused():
    owners = TransferOwners()
    begin(owners, "alice", device="thanatos")
    with pytest.raises(TransferOwnershipError, match="no record"):
        owners.check("friday", "upload_chunk", {"transfer_id": "a" * 32}, "alice")
    with pytest.raises(TransferOwnershipError, match="no record"):
        owners.check("thanatos", "upload_chunk", {"transfer_id": "b" * 32}, "alice")
    with pytest.raises(TransferOwnershipError, match="transfer_id"):
        owners.check("thanatos", "upload_chunk", {}, "alice")
    owners.check("thanatos", "read_file", {"path": "x"}, "bob")  # other tools are not affected


def test_commit_and_cancel_end_the_record():
    owners = TransferOwners()
    for ending in ("upload_commit", "upload_cancel"):
        begin(owners, "alice")
        owners.record("local", ending, {"transfer_id": "a" * 32}, {}, "alice")
        with pytest.raises(TransferOwnershipError, match="no record"):
            owners.check("local", "upload_status", {"transfer_id": "a" * 32}, "alice")


def test_the_record_survives_a_restart_privately(tmp_path):
    path = tmp_path / "state" / "transfer-owners.json"
    begin(TransferOwners(path), "alice")
    again = TransferOwners(path)  # the gateway restarted
    again.check("local", "upload_chunk", {"transfer_id": "a" * 32}, "alice")
    with pytest.raises(TransferOwnershipError, match="another client"):
        again.check("local", "upload_chunk", {"transfer_id": "a" * 32}, "bob")
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "alice" in path.read_text() and not list(path.parent.glob(".*.tmp"))


def test_a_second_gateway_process_sees_new_sessions(tmp_path):
    path = tmp_path / "transfer-owners.json"
    first, second = TransferOwners(path), TransferOwners(path)
    begin(first, "alice", tid="c" * 32)
    second.check("local", "upload_chunk", {"transfer_id": "c" * 32}, "alice")  # read from the file on a miss


def test_an_unreadable_or_forged_file_fails_closed(tmp_path):
    path = tmp_path / "transfer-owners.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(TransferOwnershipError, match="no record"):
        TransferOwners(path).check("local", "upload_chunk", {"transfer_id": "a" * 32}, "alice")
    path.write_text(json.dumps({"owners": {"local\x00" + "a" * 32: {"client": 7, "at": time.time()}}}), encoding="utf-8")
    with pytest.raises(TransferOwnershipError, match="no record"):
        TransferOwners(path).check("local", "upload_chunk", {"transfer_id": "a" * 32}, "alice")


def test_records_expire_after_the_device_session_would(tmp_path):
    path = tmp_path / "transfer-owners.json"
    stale = {"local\x00" + "a" * 32: {"client": "alice", "at": time.time() - KEEP_SECONDS - 1}}
    path.write_text(json.dumps({"version": 1, "owners": stale}), encoding="utf-8")
    with pytest.raises(TransferOwnershipError, match="no record"):
        TransferOwners(path).check("local", "upload_chunk", {"transfer_id": "a" * 32}, "alice")


# ------------------------------------------------------------------ through the MCP server


def switchable_client():
    who = {"client": "alice"}

    def authorize(tool, scope=None) -> str:
        if not (as_scopes(scope) or tool_scopes(tool)):
            raise AuthorizationError(f"Tool '{tool}' is not available.")
        return who["client"]

    return who, authorize


@pytest.fixture
def two_clients(make_policy, tmp_path):
    def _make(owners_path=None):
        audit_path = tmp_path / "audit.jsonl"
        audit = ComputerAuditLog(audit_path, echo=False)
        router = build_router(make_policy(), audit=audit, transfer_owners=owners_path)
        who, authorize = switchable_client()
        server = create_computer_server(None, audit=audit, router=router, authorize=authorize)

        def events():
            return [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]

        return server, who, events

    return _make


def run(server, fn):
    async def inner():
        async with Client(server) as client:
            return await fn(client)

    return anyio.run(inner)


def test_another_client_cannot_touch_an_upload_and_the_refusal_is_audited(two_clients, workspace):
    server, who, events = two_clients()
    data = b"alice's upload"

    async def scenario(client):
        async def call(tool, **args):
            return (await client.call_tool(tool, args)).structured_content

        tid = (await call("upload_begin", path="work/a.bin", size=len(data), sha256=sha(data)))["transfer_id"]
        who["client"] = "bob"
        refused = {}
        for tool, args in (
            ("upload_chunk", {"offset": 0, "data": b64(b"bob's bytes!!!")}),
            ("upload_status", {}),
            ("upload_commit", {"sha256": sha(data)}),
            ("upload_cancel", {}),
        ):
            with pytest.raises(ToolError) as caught:
                await client.call_tool(tool, {"transfer_id": tid, **args})
            refused[tool] = str(caught.value)
        who["client"] = "alice"
        await call("upload_chunk", transfer_id=tid, offset=0, data=b64(data))
        return refused, await call("upload_commit", transfer_id=tid)

    refused, done = run(server, scenario)
    assert all("started by another client" in message for message in refused.values())
    assert done["sha256"] == sha(data) and (workspace / "work" / "a.bin").read_bytes() == data
    denied = [e for e in events() if e.get("event") == "denied" and e.get("tool", "").startswith("upload_")]
    assert len(denied) == 4 and all(e["client"] == "bob" for e in denied)
    started = [e for e in events() if e.get("event") == "started" and e.get("client") == "bob"]
    assert started == []  # nothing ran on the device for bob


def test_uploads_resume_after_a_gateway_restart_with_the_record(two_clients, workspace, tmp_path):
    owners_path = tmp_path / "state" / "transfer-owners.json"
    data = os.urandom(5000)

    async def start(client):
        tid = (await client.call_tool("upload_begin", {"path": "work/r.bin", "size": len(data), "sha256": sha(data)})).structured_content["transfer_id"]
        await client.call_tool("upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(data[:2000])})
        return tid

    server, _, _ = two_clients(owners_path)
    tid = run(server, start)

    restarted, who, _ = two_clients(owners_path)  # a new router, as after a restart

    async def finish(client):
        who["client"] = "bob"
        with pytest.raises(ToolError, match="another client"):
            await client.call_tool("upload_cancel", {"transfer_id": tid})
        who["client"] = "alice"
        status = (await client.call_tool("upload_status", {"transfer_id": tid})).structured_content
        await client.call_tool("upload_chunk", {"transfer_id": tid, "offset": status["received"], "data": b64(data[2000:])})
        return (await client.call_tool("upload_commit", {"transfer_id": tid})).structured_content

    assert run(restarted, finish)["sha256"] == sha(data)
    assert json.loads(owners_path.read_text())["owners"] == {}  # committed: forgotten


def test_without_a_record_file_a_restart_means_starting_over(two_clients, workspace):
    data = b"lost"

    async def start(client):
        return (await client.call_tool("upload_begin", {"path": "work/l.bin", "size": len(data)})).structured_content["transfer_id"]

    server, _, _ = two_clients()
    tid = run(server, start)
    restarted, _, _ = two_clients()

    async def resume(client):
        with pytest.raises(ToolError, match="no record"):
            await client.call_tool("upload_status", {"transfer_id": tid})

    run(restarted, resume)


# ------------------------------------------------------------------ with the device's own ownership check (PR #110)


def test_two_copy_jobs_of_one_client_cannot_touch_each_others_uploads(make_policy, tmp_path):
    """The gateway record allows the same client; the device's own record is bound to the job as well."""
    from contextbridge.computer.audit import transfer_owner_key
    from contextbridge.computer.copyjobs import Caller, CallFailed, authorized_call

    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    router = build_router(make_policy(), audit=audit)
    caller = Caller("alice", lambda device, scope: True, "remote")

    async def scenario():
        first = transfer_owner_key("remote", "alice", "job-1")
        second = transfer_owner_key("remote", "alice", "job-2")
        begun = await authorized_call(
            router, audit, caller, "local", "upload_begin", {"path": "work/j.bin", "size": 3}, upload_owner=first,
        )
        tid = begun["transfer_id"]
        with pytest.raises(CallFailed, match="not owned by this caller"):
            await authorized_call(router, audit, caller, "local", "upload_cancel", {"transfer_id": tid}, upload_owner=second)
        done = await authorized_call(router, audit, caller, "local", "upload_cancel", {"transfer_id": tid}, upload_owner=first)
        return done

    assert anyio.run(scenario)["cancelled"] is True


def test_a_folder_holding_an_upload_in_progress_cannot_be_deleted(make_policy, tmp_path, workspace):
    from contextbridge.computer.audit import transfer_owner_key
    from contextbridge.computer.copyjobs import Caller, CallFailed, authorized_call

    (workspace / "work" / "busy").mkdir()
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    router = build_router(make_policy(), audit=audit)
    caller = Caller("alice", lambda device, scope: True, "remote")
    owner = transfer_owner_key("remote", "alice")

    async def scenario():
        await authorized_call(
            router, audit, caller, "local", "upload_begin", {"path": "work/busy/big.bin", "size": 10}, upload_owner=owner,
        )
        listed = await authorized_call(router, audit, caller, "local", "list_directory", {"path": "work/busy"}, upload_owner=owner)
        with pytest.raises(CallFailed):
            await authorized_call(
                router, audit, caller, "local", "delete_file", {"path": "work/busy", "recursive": True}, upload_owner=owner,
            )
        return listed

    listed = anyio.run(scenario)
    assert listed["entries"] == []  # the staging file is not shown
    assert any(p.name.endswith(".cbpart") for p in (workspace / "work" / "busy").iterdir())  # and survived
