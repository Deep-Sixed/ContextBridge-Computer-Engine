"""Binary transfer: chunked, resumable, SHA-256-verified uploads and downloads (computer/transfer.py)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import stat
import time
import tracemalloc
from collections import namedtuple
from pathlib import Path

import pytest

from contextbridge.computer import transfer
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.authz import TOOL_SCOPES
from contextbridge.computer.dispatch import (
    TRANSFER_READ_TOOLS,
    TRANSFER_WRITE_TOOLS,
    Engine,
)
from contextbridge.computer.policy import PolicyViolation
from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.transfer import ChecksumMismatch, TransferError

CHUNK = 64 * 1024


@pytest.fixture
def engine(make_policy, tmp_path):
    policy = make_policy(filesystem={"max_read_bytes": CHUNK, "max_write_bytes": CHUNK})
    return Engine(policy, transfer_dir=tmp_path / "transfers")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def upload(engine, path: str, data: bytes, *, overwrite=False, chunk=CHUNK, commit=True, give_sha=True):
    begun = engine.execute(
        "upload_begin", {"path": path, "size": len(data), "overwrite": overwrite, "sha256": sha(data) if give_sha else None}
    )
    tid = begun["transfer_id"]
    for start in range(0, len(data), chunk):
        piece = data[start:start + chunk]
        engine.execute("upload_chunk", {"transfer_id": tid, "offset": start, "data": b64(piece), "sha256": sha(piece)})
    if not commit:
        return tid
    return engine.execute("upload_commit", {"transfer_id": tid, **({} if give_sha else {"sha256": sha(data)})})


def download(engine, path: str) -> bytes:
    out, offset, first = bytearray(), 0, None
    while True:
        got = engine.execute("read_file_bytes", {"path": path, "offset": offset, "expect_modified_ns": first})
        first = got["modified_ns"]
        piece = base64.b64decode(got["data"])
        assert sha(piece) == got["sha256"]
        out += piece
        offset += got["bytes_read"]
        if got["eof"]:
            return bytes(out)


def parts(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if p.name.endswith(transfer.PART_SUFFIX))


# ------------------------------------------------------------------ round trips


@pytest.mark.parametrize("size", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 5 * CHUNK + 17])
def test_any_bytes_round_trip_with_matching_checksums(engine, workspace, size):
    data = os.urandom(size)
    done = upload(engine, "work/blob.bin", data)
    assert done["sha256"] == sha(data) and done["size"] == size and done["replaced"] is False
    assert (workspace / "work" / "blob.bin").read_bytes() == data
    assert download(engine, "work/blob.bin") == data
    check = engine.execute("file_checksum", {"path": "work/blob.bin"})
    assert check["sha256"] == sha(data) and check["size"] == size and check["protocol"] == transfer.PROTOCOL_VERSION
    assert parts(workspace / "work") == []


def test_every_file_type_is_bytes_executables_and_null_bytes_included(engine, workspace):
    samples = {
        "photo.jpg": b"\xff\xd8\xff\xe0" + os.urandom(3000),
        "movie.mp4": b"\x00\x00\x00\x18ftypmp42" + os.urandom(3000),
        "doc.pdf": b"%PDF-1.7\n" + os.urandom(3000),
        "pack.zip": b"PK\x03\x04" + os.urandom(3000),
        "tool.exe": b"MZ\x90\x00" + os.urandom(3000),
        "utf16.txt": "héllo".encode("utf-16"),
    }
    for name, data in samples.items():
        upload(engine, f"work/{name}", data)
        assert download(engine, f"work/{name}") == data


def test_nothing_appears_at_the_destination_before_commit(engine, workspace):
    tid = upload(engine, "work/late.bin", os.urandom(CHUNK * 2), commit=False)
    assert not (workspace / "work" / "late.bin").exists()
    assert len(parts(workspace / "work")) == 1
    status = engine.execute("upload_status", {"transfer_id": tid})
    assert status["complete"] is True and status["received"] == CHUNK * 2


def test_the_checksum_can_be_given_at_commit_instead(engine, workspace):
    data = os.urandom(1000)
    upload(engine, "work/late-sha.bin", data, give_sha=False)
    assert (workspace / "work" / "late-sha.bin").read_bytes() == data


def test_commit_without_any_checksum_is_refused(engine):
    tid = engine.execute("upload_begin", {"path": "work/x.bin", "size": 1})["transfer_id"]
    engine.execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(b"x")})
    with pytest.raises(TransferError, match="SHA-256"):
        engine.execute("upload_commit", {"transfer_id": tid})


# ------------------------------------------------------------------ interruption and resume


def test_an_interrupted_upload_resumes_after_a_restart(make_policy, workspace, tmp_path):
    policy = make_policy(filesystem={"max_read_bytes": CHUNK, "max_write_bytes": CHUNK})
    data = os.urandom(CHUNK * 4 + 99)
    first = Engine(policy, transfer_dir=tmp_path / "t")
    tid = first.execute("upload_begin", {"path": "work/resume.bin", "size": len(data), "sha256": sha(data)})["transfer_id"]
    for start in (0, CHUNK):
        first.execute("upload_chunk", {"transfer_id": tid, "offset": start, "data": b64(data[start:start + CHUNK])})
    del first  # the agent restarts: the running hash is gone, the session record and staged bytes are not

    second = Engine(policy, transfer_dir=tmp_path / "t")
    status = second.execute("upload_status", {"transfer_id": tid})
    assert status["received"] == 2 * CHUNK and status["complete"] is False
    for start in range(status["received"], len(data), CHUNK):
        second.execute("upload_chunk", {"transfer_id": tid, "offset": start, "data": b64(data[start:start + CHUNK])})
    assert second.execute("upload_commit", {"transfer_id": tid})["sha256"] == sha(data)
    assert (workspace / "work" / "resume.bin").read_bytes() == data


def test_a_retried_chunk_is_acknowledged_without_writing_it_twice(engine, workspace):
    data = os.urandom(CHUNK * 2)
    tid = engine.execute("upload_begin", {"path": "work/retry.bin", "size": len(data), "sha256": sha(data)})["transfer_id"]
    engine.execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(data[:CHUNK])})
    again = engine.execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(data[:CHUNK])})
    assert again["duplicate"] is True and again["received"] == CHUNK
    engine.execute("upload_chunk", {"transfer_id": tid, "offset": CHUNK, "data": b64(data[CHUNK:])})
    engine.execute("upload_commit", {"transfer_id": tid})
    assert (workspace / "work" / "retry.bin").read_bytes() == data


def test_a_chunk_at_the_wrong_offset_or_past_the_size_is_refused(engine):
    tid = engine.execute("upload_begin", {"path": "work/order.bin", "size": 10})["transfer_id"]
    with pytest.raises(TransferError, match="offset 0"):
        engine.execute("upload_chunk", {"transfer_id": tid, "offset": 4, "data": b64(b"late")})
    with pytest.raises(TransferError, match="larger than"):
        engine.execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(b"x" * 11)})
    assert engine.execute("upload_status", {"transfer_id": tid})["received"] == 0


def test_an_incomplete_upload_cannot_be_committed(engine, workspace):
    data = os.urandom(CHUNK * 2)
    tid = engine.execute("upload_begin", {"path": "work/half.bin", "size": len(data), "sha256": sha(data)})["transfer_id"]
    engine.execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(data[:CHUNK])})
    with pytest.raises(TransferError, match=f"{CHUNK} of {2 * CHUNK} bytes"):
        engine.execute("upload_commit", {"transfer_id": tid})
    assert not (workspace / "work" / "half.bin").exists()


def test_cancel_removes_only_the_staging_file(engine, workspace):
    work = workspace / "work"
    (work / "keep").mkdir()
    (work / "keep" / "inside.txt").write_text("keep", encoding="utf-8")
    (work / "sibling.bin").write_bytes(b"keep")
    tid = upload(engine, "work/gone.bin", os.urandom(100), commit=False)
    assert engine.execute("upload_cancel", {"transfer_id": tid})["cancelled"] is True
    assert parts(work) == [] and not (work / "gone.bin").exists()
    assert (work / "keep" / "inside.txt").read_text(encoding="utf-8") == "keep"
    assert (work / "sibling.bin").read_bytes() == b"keep"
    with pytest.raises(TransferError, match="No upload"):
        engine.execute("upload_status", {"transfer_id": tid})


def test_abandoned_sessions_expire(engine, workspace, tmp_path):
    tid = upload(engine, "work/stale.bin", os.urandom(10), commit=False)
    record = tmp_path / "transfers" / f"{tid}.json"
    data = json.loads(record.read_text())
    data["updated"] = time.time() - transfer.SESSION_TTL_SECONDS - 1
    record.write_text(json.dumps(data))
    engine.execute("upload_begin", {"path": "work/fresh.bin", "size": 1})  # any new upload sweeps old ones
    assert not record.exists()
    assert [p for p in parts(workspace / "work") if tid in p] == []


# ------------------------------------------------------------------ integrity


def test_a_checksum_mismatch_discards_the_upload_and_keeps_the_original(engine, workspace):
    target = workspace / "work" / "precious.bin"
    target.write_bytes(b"original")
    data = os.urandom(CHUNK + 5)
    tid = engine.execute(
        "upload_begin", {"path": "work/precious.bin", "size": len(data), "overwrite": True, "sha256": "0" * 64}
    )["transfer_id"]
    for start in range(0, len(data), CHUNK):
        engine.execute("upload_chunk", {"transfer_id": tid, "offset": start, "data": b64(data[start:start + CHUNK])})
    with pytest.raises(ChecksumMismatch, match="discarded"):
        engine.execute("upload_commit", {"transfer_id": tid})
    assert target.read_bytes() == b"original"
    assert parts(workspace / "work") == []
    with pytest.raises(TransferError, match="No upload"):
        engine.execute("upload_commit", {"transfer_id": tid})


def test_a_corrupted_chunk_is_refused_before_it_is_written(engine):
    tid = engine.execute("upload_begin", {"path": "work/c.bin", "size": 4})["transfer_id"]
    with pytest.raises(ChecksumMismatch):
        engine.execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(b"abcd"), "sha256": sha(b"abce")})
    assert engine.execute("upload_status", {"transfer_id": tid})["received"] == 0


def test_staged_bytes_altered_behind_the_session_fail_the_checksum(engine, workspace):
    data = os.urandom(200)
    tid = upload(engine, "work/tamper.bin", data, commit=False)
    staged = next((workspace / "work").glob(f"*{tid}{transfer.PART_SUFFIX}"))
    staged.write_bytes(b"\x00" * 200)  # same size, other bytes
    engine.uploads._hashes.clear()  # as after a restart: the commit re-reads what is on disk
    with pytest.raises(ChecksumMismatch):
        engine.execute("upload_commit", {"transfer_id": tid})
    assert not (workspace / "work" / "tamper.bin").exists()


def test_bad_base64_and_bad_checksums_are_refused(engine):
    tid = engine.execute("upload_begin", {"path": "work/b.bin", "size": 4})["transfer_id"]
    with pytest.raises(TransferError, match="base64"):
        engine.execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": "not base64!"})
    with pytest.raises(TransferError, match="hexadecimal"):
        engine.execute("upload_begin", {"path": "work/c.bin", "size": 1, "sha256": "xyz"})
    with pytest.raises(TransferError, match="at most"):
        engine.execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(b"x" * (CHUNK + 1))})


def test_downloads_notice_a_file_changing_mid_transfer(engine, workspace):
    target = workspace / "work" / "moving.bin"
    target.write_bytes(os.urandom(CHUNK * 2))
    first = engine.execute("read_file_bytes", {"path": "work/moving.bin"})
    time.sleep(0.01)
    target.write_bytes(os.urandom(CHUNK * 2))
    os.utime(target, ns=(first["modified_ns"] + 10**9, first["modified_ns"] + 10**9))
    with pytest.raises(TransferError, match="changed"):
        engine.execute("read_file_bytes", {"path": "work/moving.bin", "offset": CHUNK, "expect_modified_ns": first["modified_ns"]})
    with pytest.raises(TransferError, match="changed"):
        engine.execute("file_checksum", {"path": "work/moving.bin", "expect_modified_ns": first["modified_ns"]})


# st_mtime_ns -> what a client that keeps JSON numbers as doubles sends back (seen on real devices).
ROUNDED = [
    (1790211379926726233, 1790211379926726100),  # shortest form, rounded down
    (1794960146986666700, 1794960146986666800),  # shortest form, rounded up
    (1797489898701444863, 1797489898701444900),
    (1797489898701444863, 1797489898701444864),  # the double's exact value
    (1796793392565168600, 1796793392565168600),  # survives unchanged
]


@pytest.mark.parametrize(("actual", "sent"), ROUNDED)
def test_a_modified_time_rounded_to_a_double_is_the_same_version(actual, sent):
    assert transfer._same_version(actual, actual)
    assert transfer._same_version(sent, actual)


@pytest.mark.parametrize("other", [1790211379926726232, 1790211379926726300, 1790211379926726400, 1790211379926725900])
def test_any_other_modified_time_is_a_different_version(other):
    assert not transfer._same_version(other, 1790211379926726233)


def test_reads_accept_a_rounded_modified_time_and_still_notice_a_change(engine, workspace):
    target = workspace / "work" / "rounded.bin"
    target.write_bytes(b"x" * 10)
    os.utime(target, ns=(1794960146986666700, 1794960146986666700))
    pinned = int(float(target.stat().st_mtime_ns))
    assert pinned != target.stat().st_mtime_ns
    for tool in ("file_checksum", "read_file_bytes"):
        assert engine.execute(tool, {"path": "work/rounded.bin", "expect_modified_ns": pinned})["size"] == 10
    os.utime(target, ns=(1794960146986666700 + 1000, 1794960146986666700 + 1000))
    for tool in ("file_checksum", "read_file_bytes"):
        with pytest.raises(TransferError, match="changed since"):
            engine.execute(tool, {"path": "work/rounded.bin", "expect_modified_ns": pinned})


# ------------------------------------------------------------------ overwriting


def test_an_existing_file_is_replaced_only_with_explicit_overwrite(engine, workspace):
    target = workspace / "work" / "exists.bin"
    target.write_bytes(b"old")
    with pytest.raises(TransferError, match="overwrite=true"):
        engine.execute("upload_begin", {"path": "work/exists.bin", "size": 3})
    if os.name != "nt":
        target.chmod(0o640)
    done = upload(engine, "work/exists.bin", b"new", overwrite=True)
    assert done["replaced"] is True and target.read_bytes() == b"new"
    if os.name != "nt":
        assert stat.S_IMODE(target.stat().st_mode) == 0o640  # the replaced file's permissions are kept


def test_a_file_created_during_the_upload_is_not_replaced(engine, workspace):
    tid = upload(engine, "work/race.bin", b"mine", commit=False)
    (workspace / "work" / "race.bin").write_bytes(b"theirs")
    with pytest.raises(TransferError, match="created while uploading"):
        engine.execute("upload_commit", {"transfer_id": tid})
    assert (workspace / "work" / "race.bin").read_bytes() == b"theirs"


def test_a_directory_is_never_a_destination(engine, workspace):
    (workspace / "work" / "folder").mkdir()
    with pytest.raises(TransferError, match="not a regular file"):
        engine.execute("upload_begin", {"path": "work/folder", "size": 1, "overwrite": True})


# ------------------------------------------------------------------ policy and authorization


@pytest.mark.parametrize(
    "path",
    [
        "docs/readonly.bin",  # readable but not writable
        "../outside.bin",  # outside every root
        "work/../../outside.bin",  # traversal
        "work/.env",  # denied pattern
        "work/server.key",  # denied pattern
        "work/id_ed25519",  # denied pattern
    ],
)
def test_uploads_obey_writable_roots_and_deny_patterns(engine, workspace, path):
    with pytest.raises(PolicyViolation):
        engine.execute("upload_begin", {"path": path, "size": 1})
    assert parts(workspace / "work") == [] and parts(workspace) == []


@pytest.mark.parametrize("path", ["../outside.txt", ".env", ".ssh/id_ed25519", "docs/../../outside.txt"])
def test_downloads_obey_readable_roots_and_deny_patterns(engine, path):
    for tool in ("read_file_bytes", "file_checksum"):
        with pytest.raises(PolicyViolation):
            engine.execute(tool, {"path": path})


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinks_cannot_lead_a_transfer_out_of_its_roots(engine, workspace):
    (workspace / "work" / "out").symlink_to(workspace.parent, target_is_directory=True)
    (workspace / "work" / "secret").symlink_to(workspace / ".ssh" / "id_ed25519")
    with pytest.raises(PolicyViolation):
        engine.execute("upload_begin", {"path": "work/out/planted.bin", "size": 1})
    with pytest.raises(PolicyViolation):
        engine.execute("read_file_bytes", {"path": "work/secret"})
    with pytest.raises(PolicyViolation):
        engine.execute("read_file_bytes", {"path": "work/out/outside.txt"})
    assert not (workspace.parent / "planted.bin").exists()


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_a_staging_file_swapped_for_a_symlink_is_refused(engine, workspace):
    victim = workspace.parent / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    tid = engine.execute("upload_begin", {"path": "work/swap.bin", "size": 4})["transfer_id"]
    staged = next((workspace / "work").glob(f"*{tid}{transfer.PART_SUFFIX}"))
    staged.unlink()
    staged.symlink_to(victim)
    with pytest.raises((TransferError, PolicyViolation)):
        engine.execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(b"evil")})
    engine.execute("upload_cancel", {"transfer_id": tid})
    assert victim.read_text(encoding="utf-8") == "untouched"


@pytest.mark.parametrize("tid", ["../../etc/passwd", "a" * 31, "A" * 32, "", "0" * 32 + "/x"])
def test_transfer_ids_cannot_name_other_files(engine, tid):
    for tool in ("upload_status", "upload_cancel", "upload_commit"):
        with pytest.raises(TransferError, match="not a valid transfer id"):
            engine.execute(tool, {"transfer_id": tid})


def test_a_read_only_policy_offers_downloads_but_no_uploads(make_policy, tmp_path):
    ro = Engine(make_policy(filesystem={"writable_roots": []}), transfer_dir=tmp_path / "t")
    assert TRANSFER_READ_TOOLS <= ro.tools and not (TRANSFER_WRITE_TOOLS & ro.tools)
    with pytest.raises(PolicyViolation, match="not enabled"):
        ro.execute("upload_begin", {"path": "work/x.bin", "size": 1})


def test_transfer_tools_need_read_or_write_scope():
    assert all(TOOL_SCOPES[t] == (SCOPE_READ,) for t in TRANSFER_READ_TOOLS)
    assert all(TOOL_SCOPES[t] == (SCOPE_WRITE,) for t in TRANSFER_WRITE_TOOLS)


def test_not_enough_free_space_is_refused_up_front(engine, monkeypatch):
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(100, 90, 10))
    with pytest.raises(TransferError, match="Not enough free space"):
        engine.execute("upload_begin", {"path": "work/big.bin", "size": 11})


def test_session_records_are_private(engine, tmp_path):
    upload(engine, "work/p.bin", b"x", commit=False)
    if os.name != "nt":
        assert stat.S_IMODE((tmp_path / "transfers").stat().st_mode) == 0o700


# ------------------------------------------------------------------ large files, bounded memory


def test_large_files_move_in_bounded_memory(engine, workspace):
    """32 MiB through 64 KiB chunks: memory stays near one chunk, whatever the file's size."""
    size = 32 * 1024 * 1024
    source = workspace / "docs" / "large.bin"
    block = os.urandom(1024 * 1024)
    with source.open("wb") as fh:
        for _ in range(size // len(block)):
            fh.write(block)
    expected = hashlib.sha256(source.read_bytes()).hexdigest()

    def copy_once(name):
        tracemalloc.start()
        try:
            assert engine.execute("file_checksum", {"path": "docs/large.bin"})["sha256"] == expected
            tid = engine.execute("upload_begin", {"path": name, "size": size, "sha256": expected})["transfer_id"]
            offset, first = 0, None
            while offset < size:  # copy device to device through the transfer tools, as a gateway would
                got = engine.execute("read_file_bytes",
                                     {"path": "docs/large.bin", "offset": offset, "expect_modified_ns": first})
                first = got["modified_ns"]
                engine.execute("upload_chunk",
                               {"transfer_id": tid, "offset": offset, "data": got["data"], "sha256": got["sha256"]})
                offset += got["bytes_read"]
            done = engine.execute("upload_commit", {"transfer_id": tid})
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert done["sha256"] == expected and done["size"] == size
        return peak

    # Python's own table of interned strings doubles now and then, by several MB in a long test run, and that can
    # fall within one copy. It can't fall within both; memory the transfer uses shows in both.
    peak = min(copy_once("work/copy.bin"), copy_once("work/copy2.bin"))
    assert peak < 6 * 1024 * 1024, f"peak {peak} bytes for a {size}-byte file"


# ------------------------------------------------------------------ MCP and audit


def test_transfers_over_mcp_are_audited_without_file_contents(make_policy, tmp_path):
    from test_computer_server import allow_scopes, run

    from contextbridge.computer.scopes import ALL_SCOPES
    from contextbridge.computer.server import create_computer_server

    audit_path = tmp_path / "audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)
    secret = b"TOP-SECRET-CONTENT-" + os.urandom(16)
    encoded = b64(secret)
    server = create_computer_server(make_policy(), audit=audit, authorize=allow_scopes(*ALL_SCOPES))

    async def scenario(client):
        async def call(name, **args):
            return (await client.call_tool(name, args)).structured_content

        begun = await call("upload_begin", path="work/s.bin", size=len(secret), sha256=sha(secret))
        await call("upload_chunk", transfer_id=begun["transfer_id"], offset=0, data=encoded)
        await call("upload_commit", transfer_id=begun["transfer_id"])
        return await call("read_file_bytes", path="work/s.bin")

    got = run(server, scenario)
    assert base64.b64decode(got["data"]) == secret
    log = audit_path.read_text(encoding="utf-8")
    assert encoded not in log and "TOP-SECRET" not in log
    events = [json.loads(line) for line in log.splitlines()]
    chunk = next(e for e in events if e.get("tool") == "upload_chunk" and e["event"] == "requested")
    assert chunk["data_bytes"] == len(encoded) and "data" not in chunk and chunk["offset"] == 0
    begin = next(e for e in events if e.get("tool") == "upload_begin" and e["event"] == "requested")
    assert begin["path"] == "work/s.bin" and begin["size"] == len(secret) and begin["sha256"] == sha(secret)
    assert any(e.get("tool") == "upload_commit" and e["event"] == "completed" and e.get("success") for e in events)


def test_upload_owner_persists_and_guards_all_session_tools(engine, workspace):
    from contextbridge.computer.audit import CallAudit, bind_call, unbind_call, transfer_owner_key

    audit = ComputerAuditLog(None, echo=False)

    def call(client, tool, args, *, listener="remote", target=engine):
        token = bind_call(CallAudit(audit, "test", tool, client,
                                    transfer_owner=transfer_owner_key(listener, client)))
        try:
            return target.execute(tool, args)
        finally:
            unbind_call(token)

    data = b"abc"
    tid = call("alice", "upload_begin", {"path": "work/owned.bin", "size": 3, "sha256": sha(data)})["transfer_id"]
    restarted = Engine(engine.policy, transfer_dir=engine.uploads.state_dir)
    for tool, args in [
        ("upload_status", {}),
        ("upload_chunk", {"offset": 0, "data": b64(data)}),
        ("upload_commit", {"sha256": sha(data)}),
        ("upload_cancel", {}),
    ]:
        with pytest.raises(PolicyViolation, match="not owned"):
            call("bob", tool, {"transfer_id": tid, **args}, target=restarted)
        with pytest.raises(PolicyViolation, match="not owned"):
            call("alice", tool, {"transfer_id": tid, **args}, listener="dashboard", target=restarted)
    assert call("alice", "upload_status", {"transfer_id": tid}, target=restarted)["received"] == 0
    call("alice", "upload_chunk", {"transfer_id": tid, "offset": 0, "data": b64(data)}, target=restarted)
    call("alice", "upload_commit", {"transfer_id": tid}, target=restarted)
    assert (workspace / "work" / "owned.bin").read_bytes() == data


def test_legacy_ownerless_upload_cannot_be_claimed(engine):
    tid = engine.execute("upload_begin", {"path": "work/legacy.bin", "size": 1})["transfer_id"]
    record = engine.uploads.state_dir / f"{tid}.json"
    contents = json.loads(record.read_text())
    del contents["owner"]
    record.write_text(json.dumps(contents))
    with pytest.raises(PolicyViolation, match="not owned"):
        engine.execute("upload_status", {"transfer_id": tid})
    with pytest.raises(PolicyViolation, match="not owned"):
        engine.execute("upload_cancel", {"transfer_id": tid})


def test_authenticated_call_missing_owner_fails_closed(engine):
    from contextbridge.computer.audit import CallAudit, bind_call, unbind_call

    token = bind_call(CallAudit(ComputerAuditLog(None, echo=False), "test", "upload_begin", "alice"))
    try:
        with pytest.raises(PolicyViolation, match="ownership is missing"):
            engine.execute("upload_begin", {"path": "work/no-owner.bin", "size": 1})
    finally:
        unbind_call(token)


def test_private_upload_records_and_staging_are_not_accessible_via_file_tools(make_policy, workspace):
    state = workspace / "work" / "private-transfers"
    engine = Engine(make_policy(), transfer_dir=state)
    tid = engine.execute("upload_begin", {"path": "work/protected.bin", "size": 1})["transfer_id"]
    record = state / f"{tid}.json"
    part = next((workspace / "work").glob(f"*{tid}{transfer.PART_SUFFIX}"))
    for target in (record, part):
        for tool, args in [
            ("read_file", {"path": str(target)}),
            ("write_file", {"path": str(target), "content": "tamper"}),
            ("read_file_bytes", {"path": str(target)}),
            ("delete_file", {"path": str(target)}),
            ("move_file", {"source": str(target), "destination": str(workspace / "work" / "stolen")}),
        ]:
            with pytest.raises(PolicyViolation):
                engine.execute(tool, args)
    with pytest.raises(PolicyViolation):
        engine.execute("delete_file", {"path": str(state), "recursive": True})
    assert engine.execute("upload_status", {"transfer_id": tid})["received"] == 0
    assert engine.execute("upload_cancel", {"transfer_id": tid})["cancelled"]
