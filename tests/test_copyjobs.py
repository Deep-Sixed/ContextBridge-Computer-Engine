"""Device-to-device copies run by the gateway (computer/copyjobs.py)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import stat
import time
import tracemalloc
from pathlib import Path
from types import SimpleNamespace

import pytest

from contextbridge.computer import transfer
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.copyjobs import Caller, CopyError, CopyJobs
from contextbridge.computer.dispatch import Engine
from contextbridge.computer.policy import load_policy
from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.oauth.provider import RemoteSettings
from contextbridge.oauth.remote import remote_caller_for

CHUNK = 64 * 1024


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TwoDevices:
    """A router with two real engines, ``a`` and ``b``, each with its own roots; either can go offline."""

    def __init__(self, tmp_path: Path) -> None:
        self.roots: dict[str, Path] = {}
        self.engines: dict[str, Engine] = {}
        self.offline: set[str] = set()
        self.fail_after: dict[str, int] = {}  # device -> calls left before it drops offline
        self.remote = False  # report a device's own errors as the hub does for an enrolled device
        self.calls: list[tuple[str, str, dict]] = []
        for name in ("a", "b"):
            root = tmp_path / name
            (root / "work").mkdir(parents=True)
            (root / "readonly").mkdir()
            policy = load_policy({
                "filesystem": {
                    "roots": [str(root)], "writable_roots": [str(root / "work")],
                    "max_read_bytes": CHUNK, "max_write_bytes": CHUNK,
                },
            })
            self.roots[name] = root
            self.engines[name] = Engine(policy, transfer_dir=tmp_path / f"state-{name}")

    def device_allows(self, device: str, scope: str) -> bool:
        return device in self.engines

    def check(self, device: str, tool: str, needs) -> None:
        from contextbridge.computer.server import AuthorizationError
        from contextbridge.remote.hub import DeviceUnavailable

        if device not in self.engines:
            raise AuthorizationError(f"Unknown device '{device}'.")
        if device in self.offline:
            raise DeviceUnavailable(f"Device '{device}' is offline.")
        if tool not in self.engines[device].tools:
            raise AuthorizationError(f"Tool '{tool}' is not enabled on device '{device}'.")

    async def call(self, device: str, tool: str, args: dict):
        from contextbridge.remote.hub import DeviceUnavailable

        left = self.fail_after.get(device)
        if left is not None:
            if left <= 0:
                self.offline.add(device)
                del self.fail_after[device]
                raise DeviceUnavailable(f"Device '{device}' disconnected.")
            self.fail_after[device] = left - 1
        self.calls.append((device, tool, {k: v for k, v in args.items() if k != "data"}))  # never keep chunks
        try:
            return await asyncio.to_thread(self.engines[device].execute, tool, args)
        except Exception as exc:
            from contextbridge.computer.policy import PolicyViolation
            from contextbridge.remote.hub import RemoteFailed

            if not self.remote or isinstance(exc, PolicyViolation):
                raise
            raise RemoteFailed(f"Device '{device}': {exc}", started=True, answered=True) from exc


def everyone(device: str, scope: str) -> bool:
    return True


def caller_of(allows=everyone, client="assistant-1", **kw) -> Caller:
    return Caller(client, allows, "test", **kw)


def source_of(caller: Caller | None):
    async def source():
        return caller

    return source


@pytest.fixture
def setup(tmp_path):
    devices = TwoDevices(tmp_path)
    audit_path = tmp_path / "audit.jsonl"
    jobs = CopyJobs(devices, ComputerAuditLog(audit_path, echo=False))

    def events():
        return [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    return devices, jobs, events


def run(coro):
    return asyncio.run(coro)


async def copy(jobs, caller=None, source=None, wait=30, **kw):
    caller = caller or caller_of()
    params = {"source_device": "a", "source_path": "work/src.bin", "destination_device": "b", "destination_path": "work/dst.bin"}
    job = jobs.start(caller, source or source_of(caller), **{**params, **kw})
    return await jobs.wait(job, wait)


def parts(folder: Path) -> list[str]:
    return [p.name for p in folder.iterdir() if p.name.endswith(transfer.PART_SUFFIX)]


# ------------------------------------------------------------------ copying


def test_a_binary_file_crosses_devices_verified(setup):
    devices, jobs, events = setup
    data = os.urandom(CHUNK * 5 + 123)
    (devices.roots["a"] / "work" / "src.bin").write_bytes(data)
    job = run(copy(jobs))
    assert job.state == "completed", job.error
    assert (devices.roots["b"] / "work" / "dst.bin").read_bytes() == data
    out = job.public()
    assert out["sha256"] == sha(data) and out["bytes_done"] == out["size"] == len(data) and out["percent"] == 100.0
    tools = [(d, t) for d, t, _ in devices.calls]
    assert tools[:3] == [("a", "get_file_info"), ("a", "file_checksum"), ("b", "upload_begin")]
    assert tools[-1] == ("b", "upload_commit")
    assert {t for d, t in tools if d == "a"} == {"get_file_info", "file_checksum", "read_file_bytes"}  # only read
    log = events()
    assert any(e["event"] == "copy_started" for e in log) and any(e["event"] == "copy_completed" and e["sha256"] == sha(data) for e in log)
    calls = [e for e in log if e.get("event") == "requested"]
    assert calls and all(e["job"] == job.job_id and e["client"] == "assistant-1" for e in calls)
    assert all("data" not in e for e in log)  # chunk contents are never logged


def test_a_copy_within_one_device(setup):
    devices, jobs, _ = setup
    (devices.roots["a"] / "work" / "src.bin").write_bytes(b"same device")
    job = run(copy(jobs, destination_device="a", destination_path="work/copy.bin"))
    assert job.state == "completed" and (devices.roots["a"] / "work" / "copy.bin").read_bytes() == b"same device"


def test_copying_a_file_onto_itself_is_refused(setup):
    _, jobs, _ = setup
    with pytest.raises(CopyError, match="same file"):
        run(copy(jobs, destination_device="a", destination_path="work/src.bin"))


def test_large_copies_use_bounded_memory(setup):
    devices, jobs, _ = setup
    path = devices.roots["a"] / "work" / "src.bin"
    with path.open("wb") as fh:
        for _ in range(16):
            fh.write(os.urandom(1024 * 1024))
    tracemalloc.start()
    try:
        job = run(copy(jobs, wait=120))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert job.state == "completed" and job.size == 16 * 1024 * 1024
    assert peak < 6 * 1024 * 1024, peak


# ------------------------------------------------------------------ authorization


def test_a_copy_needs_read_on_the_source_and_write_on_the_destination(setup):
    devices, jobs, _ = setup
    (devices.roots["a"] / "work" / "src.bin").write_bytes(b"x")
    read_only = caller_of(lambda d, s: s == SCOPE_READ)
    with pytest.raises(CopyError, match="write files on device 'b'"):
        run(copy(jobs, caller=read_only))
    no_source = caller_of(lambda d, s: d == "b")
    with pytest.raises(CopyError, match="read files on device 'a'"):
        run(copy(jobs, caller=no_source))
    assert devices.calls == []


def test_revoking_access_stops_a_running_copy_and_resume_continues(setup):
    devices, jobs, _ = setup
    data = os.urandom(CHUNK * 8)
    (devices.roots["a"] / "work" / "src.bin").write_bytes(data)
    caller = caller_of()
    lookups = {"n": 0}

    async def flaky_source():  # the credential is revoked after a few chunks
        lookups["n"] += 1
        return caller if lookups["n"] <= 6 else None

    async def scenario():
        job = await copy(jobs, caller=caller, source=flaky_source)
        stopped = job.public()
        resumed = await jobs.wait(jobs.resume(caller, source_of(caller), job.job_id), 30)
        return stopped, resumed

    stopped, resumed = run(scenario())
    assert stopped["state"] == "failed" and "revoked" in stopped["error"] and stopped["resumable"] is True
    assert 0 < stopped["bytes_done"] < len(data)
    assert resumed.state == "completed" and resumed.public()["restarted"] is False
    assert (devices.roots["b"] / "work" / "dst.bin").read_bytes() == data
    # Resuming continued from what b already had, not from the start.
    offsets = [args["offset"] for d, t, args in devices.calls if t == "upload_chunk"]
    assert offsets == sorted(set(offsets)) and offsets[0] == 0


def test_narrowed_access_is_applied_at_the_next_chunk(setup):
    devices, jobs, _ = setup
    (devices.roots["a"] / "work" / "src.bin").write_bytes(os.urandom(CHUNK * 6))
    may_write = {"b": True}
    caller = caller_of(lambda d, s: s == SCOPE_READ or may_write.get(d, False))
    calls = {"n": 0}

    async def source():
        calls["n"] += 1
        if calls["n"] == 5:
            may_write["b"] = False  # the owner removes write on b from this assistant's grant
        return caller

    job = run(copy(jobs, caller=caller, source=source))
    assert job.state == "failed" and "computer:write" in job.error
    assert not (devices.roots["b"] / "work" / "dst.bin").exists()


def test_jobs_are_private_to_their_client(setup):
    devices, jobs, _ = setup
    (devices.roots["a"] / "work" / "src.bin").write_bytes(b"x")
    job = run(copy(jobs))
    other = caller_of(client="assistant-2")
    with pytest.raises(CopyError, match="No copy"):
        jobs.get(other, job.job_id)
    with pytest.raises(CopyError, match="No copy"):
        run(jobs.cancel(other, job.job_id))
    assert jobs.list(other) == []
    owner = caller_of(client="owner_dashboard", sees_all_jobs=True)
    assert jobs.get(owner, job.job_id) is job and jobs.list(owner) == [job]


# ------------------------------------------------------------------ interruption, resume, cancel


def test_a_device_going_offline_mid_copy_can_be_resumed(setup):
    devices, jobs, _ = setup
    data = os.urandom(CHUNK * 10 + 7)
    (devices.roots["a"] / "work" / "src.bin").write_bytes(data)
    devices.fail_after["b"] = 5  # b drops after a few calls

    async def scenario():
        job = await copy(jobs)
        stopped = dict(job.public())
        devices.offline.clear()  # b reconnects
        before = len(devices.calls)
        resumed = await jobs.wait(jobs.resume(caller_of(), source_of(caller_of()), job.job_id), 30)
        return stopped, resumed, devices.calls[before:]

    stopped, resumed, later = run(scenario())
    assert stopped["state"] == "failed" and stopped["resumable"] is True and "b" in stopped["error"]
    assert resumed.state == "completed" and (devices.roots["b"] / "work" / "dst.bin").read_bytes() == data
    first_chunk = next(args for d, t, args in later if t == "upload_chunk")
    assert first_chunk["offset"] == stopped["bytes_done"] > 0  # continued, did not start over
    assert not any(t == "upload_begin" for _, t, _ in later)
    assert parts(devices.roots["b"] / "work") == []


def test_a_source_changed_before_resume_is_copied_again_from_the_start(setup):
    devices, jobs, _ = setup
    src = devices.roots["a"] / "work" / "src.bin"
    src.write_bytes(os.urandom(CHUNK * 6))
    devices.fail_after["b"] = 4

    async def scenario():
        job = await copy(jobs)
        devices.offline.clear()
        newer = os.urandom(CHUNK * 3)
        src.write_bytes(newer)
        os.utime(src, ns=(time.time_ns() + 10**9, time.time_ns() + 10**9))
        resumed = await jobs.wait(jobs.resume(caller_of(), source_of(caller_of()), job.job_id), 30)
        return resumed, newer

    resumed, newer = run(scenario())
    assert resumed.state == "completed" and resumed.public()["restarted"] is True
    assert (devices.roots["b"] / "work" / "dst.bin").read_bytes() == newer
    assert parts(devices.roots["b"] / "work") == []  # the old partial copy was discarded


def test_a_source_changing_during_the_copy_fails_it_without_mixing_versions(setup):
    devices, jobs, _ = setup
    src = devices.roots["a"] / "work" / "src.bin"
    src.write_bytes(os.urandom(CHUNK * 6))
    original_call = devices.call
    count = {"n": 0}

    async def call(device, tool, args):
        if tool == "read_file_bytes":
            count["n"] += 1
            if count["n"] == 3:
                src.write_bytes(os.urandom(CHUNK * 6))
                os.utime(src, ns=(time.time_ns() + 10**9, time.time_ns() + 10**9))
        return await original_call(device, tool, args)

    devices.call = call
    job = run(copy(jobs))
    assert job.state == "failed" and "changed" in job.error
    assert not (devices.roots["b"] / "work" / "dst.bin").exists()


def test_cancel_removes_the_partial_copy_and_nothing_else(setup):
    devices, jobs, _ = setup
    (devices.roots["a"] / "work" / "src.bin").write_bytes(os.urandom(CHUNK * 40))
    (devices.roots["b"] / "work" / "neighbour.txt").write_text("keep", encoding="utf-8")
    original_call = devices.call

    async def slow(device, tool, args):
        await asyncio.sleep(0.01)
        return await original_call(device, tool, args)

    devices.call = slow

    async def scenario():
        caller = caller_of()
        job = jobs.start(caller, source_of(caller), source_device="a", source_path="work/src.bin",
                         destination_device="b", destination_path="work/dst.bin")
        while job.bytes_done == 0:
            await asyncio.sleep(0.01)
        return await jobs.cancel(caller, job.job_id)

    job = run(scenario())
    assert job.state == "cancelled" and 0 < job.bytes_done < job.size
    assert sorted(p.name for p in (devices.roots["b"] / "work").iterdir()) == ["neighbour.txt"]
    assert (devices.roots["a"] / "work" / "src.bin").exists()
    with pytest.raises(CopyError, match="cancelled"):
        jobs.resume(caller_of(), source_of(caller_of()), job.job_id)


# ------------------------------------------------------------------ destination rules


def test_an_existing_destination_is_replaced_only_with_overwrite(setup):
    devices, jobs, _ = setup
    (devices.roots["a"] / "work" / "src.bin").write_bytes(b"new")
    dest = devices.roots["b"] / "work" / "dst.bin"
    dest.write_bytes(b"old")
    refused = run(copy(jobs))
    assert refused.state == "failed" and "overwrite" in refused.error and refused.resumable is False
    assert dest.read_bytes() == b"old"
    replaced = run(copy(jobs, overwrite=True))
    assert replaced.state == "completed" and replaced.public()["replaced"] is True and dest.read_bytes() == b"new"


@pytest.mark.parametrize("dest", ["readonly/x.bin", "../x.bin", "work/.env", "work/id_rsa"])
def test_destination_policy_still_applies(setup, dest):
    devices, jobs, _ = setup
    (devices.roots["a"] / "work" / "src.bin").write_bytes(b"x")
    job = run(copy(jobs, destination_path=dest))
    assert job.state == "failed" and job.resumable is False
    assert not (devices.roots["b"] / "x.bin").exists() and not (devices.roots["b"] / "readonly" / "x.bin").exists()


@pytest.mark.parametrize("source", ["../outside.txt", "work/.env", "missing.bin"])
def test_source_policy_still_applies(setup, tmp_path, source):
    devices, jobs, _ = setup
    (tmp_path / "outside.txt").write_text("secret", encoding="utf-8")
    (devices.roots["a"] / "work" / ".env").write_text("SECRET=1", encoding="utf-8")
    job = run(copy(jobs, source_path=source))
    assert job.state == "failed"
    assert not (devices.roots["b"] / "work" / "dst.bin").exists()


def test_an_offline_device_fails_fast_and_is_resumable(setup):
    devices, jobs, _ = setup
    (devices.roots["a"] / "work" / "src.bin").write_bytes(b"x")
    devices.offline.add("b")

    async def scenario():
        job = await copy(jobs)
        stopped = dict(job.public())
        devices.offline.clear()
        return stopped, await jobs.wait(jobs.resume(caller_of(), source_of(caller_of()), job.job_id), 30)

    stopped, resumed = run(scenario())
    assert stopped["state"] == "failed" and "offline" in stopped["error"] and stopped["resumable"] is True
    assert resumed.state == "completed" and (devices.roots["b"] / "work" / "dst.bin").read_bytes() == b"x"


# ------------------------------------------------------------------ the OAuth caller


def test_the_oauth_caller_follows_its_grant(tmp_path):
    settings = RemoteSettings(
        public_url="https://gw.example", allow_scopes=(SCOPE_READ, SCOPE_WRITE), allow_devices=("a", "b"),
        allowed_redirect_hosts=(), client_ip_header=None,
    )

    def token(scopes, per_device, *, expires=None):
        return SimpleNamespace(
            token="t", client_id="claude", scopes=scopes, expires_at=expires or int(time.time()) + 600,
            claims={"devices": list(per_device), "device_scopes": per_device},
        )

    current = {"token": token([SCOPE_READ, SCOPE_WRITE], {"a": [SCOPE_READ], "b": [SCOPE_READ, SCOPE_WRITE]})}

    class Provider:
        async def load_access_token(self, raw):
            return current["token"]

    now, source = remote_caller_for(settings, Provider(), current["token"])
    assert now.allows("a", SCOPE_READ) and not now.allows("a", SCOPE_WRITE) and now.allows("b", SCOPE_WRITE)
    assert not now.allows("c", SCOPE_READ)

    async def look():
        return await source()

    current["token"] = token([SCOPE_READ, SCOPE_WRITE], {"a": [SCOPE_READ], "b": [SCOPE_READ]})  # narrowed
    assert not asyncio.run(look()).allows("b", SCOPE_WRITE)
    current["token"] = None  # revoked
    assert asyncio.run(look()) is None
    current["token"] = token([SCOPE_READ], {"a": [SCOPE_READ]}, expires=int(time.time()) - 1)  # expired
    assert asyncio.run(look()) is None


# ------------------------------------------------------------------ folders


def make_tree(root: Path) -> dict[str, bytes]:
    files = {
        "a.txt": b"alpha",
        "photos/one.jpg": os.urandom(CHUNK * 2 + 5),
        "photos/2026/two.jpg": os.urandom(3000),
        "docs/report.pdf": os.urandom(CHUNK + 1),
    }
    for rel, data in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)
    (root / "empty" / "inner").mkdir(parents=True)
    return files


def tree_of(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*")
        if p.is_file() and not p.name.endswith(transfer.PART_SUFFIX)
    }


async def copy_dir(jobs, caller=None, source=None, wait=60, **kw):
    params = {"source_path": "work/tree", "destination_path": "work/copy", "recursive": True}
    return await copy(jobs, caller=caller, source=source, wait=wait, **{**params, **kw})


def test_a_folder_tree_crosses_devices_with_empty_folders(setup):
    devices, jobs, events = setup
    files = make_tree(devices.roots["a"] / "work" / "tree")
    job = run(copy_dir(jobs))
    out = job.public()
    assert job.state == "completed", job.error
    assert out["kind"] == "directory" and out["files"] == {"total": 4, "done": 4, "skipped": 0, "failed": 0}
    assert out["bytes_done"] == out["size"] == sum(len(d) for d in files.values())
    dest = devices.roots["b"] / "work" / "copy"
    assert tree_of(dest) == files and (dest / "empty" / "inner").is_dir()
    done = next(e for e in events() if e["event"] == "copy_completed")
    assert done["files"] == 4 and done["files_done"] == 4


def test_a_folder_needs_recursive(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    job = run(copy_dir(jobs, recursive=False))
    assert job.state == "failed" and "recursive=true" in job.error and job.resumable is False
    assert not (devices.roots["b"] / "work" / "copy").exists()


def test_existing_files_are_skipped_unless_overwrite(setup):
    devices, jobs, _ = setup
    files = make_tree(devices.roots["a"] / "work" / "tree")
    dest = devices.roots["b"] / "work" / "copy"
    (dest / "photos").mkdir(parents=True)
    (dest / "photos" / "one.jpg").write_bytes(b"mine")
    kept = run(copy_dir(jobs))
    out = kept.public()
    assert kept.state == "completed" and out["files"]["skipped"] == 1 and out["files"]["done"] == 3
    assert out["percent"] == 100.0 and out["bytes_done"] == out["size"]  # skipped files are not counted
    assert out["problems"] == [{"path": "photos/one.jpg", "state": "skipped", "error": "already exists"}]
    assert (dest / "photos" / "one.jpg").read_bytes() == b"mine"
    replaced = run(copy_dir(jobs, overwrite=True))
    assert replaced.state == "completed" and tree_of(dest) == files


def test_a_file_the_destination_refuses_is_reported_and_the_rest_are_copied(setup):
    devices, jobs, _ = setup
    tree = devices.roots["a"] / "work" / "tree"
    files = make_tree(tree)
    original = devices.call

    async def call(device, tool, args):  # b refuses one file
        if device == "b" and tool == "upload_begin" and args["path"].endswith("report.pdf"):
            from contextbridge.computer.policy import PolicyViolation

            raise PolicyViolation("work/copy/docs/report.pdf matches a denied path pattern.")
        return await original(device, tool, args)

    devices.call = call
    job = run(copy_dir(jobs))
    out = job.public()
    assert job.state == "failed" and out["files"]["failed"] == 1 and out["files"]["done"] == 3 and job.resumable
    assert out["problems"][0]["path"] == "docs/report.pdf" and "denied" in out["problems"][0]["error"]
    dest = devices.roots["b"] / "work" / "copy"
    assert not (dest / "docs" / "report.pdf").exists() and (dest / "photos" / "2026" / "two.jpg").exists()
    devices.call = original  # the refusal is lifted: resuming copies just that file
    before = len(devices.calls)

    async def again():
        return await jobs.wait(jobs.resume(caller_of(), source_of(caller_of()), job.job_id), 60)

    resumed = run(again())
    assert resumed.state == "completed" and (dest / "docs" / "report.pdf").read_bytes() == files["docs/report.pdf"]
    begun = [args["path"] for d, t, args in devices.calls[before:] if t == "upload_begin"]
    assert len(begun) == 1 and begun[0].endswith("report.pdf")


def test_an_error_an_enrolled_device_answers_with_fails_only_that_file(setup):
    """Found on live devices: the hub reports a device's own error and a silent device alike, so one
    unreadable file stopped the whole folder as if the device had gone."""
    devices, jobs, _ = setup
    devices.remote = True
    files = make_tree(devices.roots["a"] / "work" / "tree")
    original = devices.call

    async def call(device, tool, args):
        if tool == "file_checksum" and args["path"].endswith("a.txt"):
            from contextbridge.remote.hub import RemoteFailed

            raise RemoteFailed("Device 'a': Permission denied: a.txt", started=True, answered=True)
        return await original(device, tool, args)

    devices.call = call
    job = run(copy_dir(jobs))
    out = job.public()
    assert job.state == "failed" and job.resumable and out["files"] == {"total": 4, "done": 3, "skipped": 0, "failed": 1}
    assert out["problems"] == [{"path": "a.txt", "state": "failed", "error": "Device 'a': Permission denied: a.txt"}]
    devices.call = original

    async def again():
        return await jobs.wait(jobs.resume(caller_of(), source_of(caller_of()), job.job_id), 60)

    assert run(again()).state == "completed" and tree_of(devices.roots["b"] / "work" / "copy") == files


def test_a_device_that_does_not_answer_still_stops_the_folder(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    original = devices.call

    async def call(device, tool, args):
        if tool == "file_checksum":
            from contextbridge.remote.hub import RemoteFailed

            raise RemoteFailed("Device 'a' did not answer within 60s.", started=False)
        return await original(device, tool, args)

    devices.call = call
    job = run(copy_dir(jobs))
    assert job.state == "failed" and job.resumable and "did not answer" in job.error
    assert job.public()["files"]["failed"] == 0


@pytest.mark.parametrize("two_way", [False, True])
def test_a_sync_creates_a_missing_destination_on_an_enrolled_device(setup, two_way):
    devices, jobs, _ = setup
    devices.remote = True
    files = make_tree(devices.roots["a"] / "work" / "tree")

    async def scenario():
        job = jobs.start(caller_of(), source_of(caller_of()), source_device="a", source_path="work/tree",
                         destination_device="b", destination_path="work/copy", mode="sync",
                         direction="two_way" if two_way else "one_way")
        return await jobs.wait(job, 60)

    job = run(scenario())
    assert job.state == "completed", job.error
    assert tree_of(devices.roots["b"] / "work" / "copy") == files


def test_only_a_copy_that_can_be_resumed_says_so(setup):
    devices, jobs, _ = setup
    devices.remote = True
    (devices.roots["a"] / "work" / "f.bin").write_bytes(os.urandom(CHUNK * 4))
    (devices.roots["b"] / "work" / "there.bin").write_bytes(b"x")

    async def scenario():
        params = {"source_path": "work/f.bin", "wait": 60}
        exists = await copy(jobs, destination_path="work/there.bin", **params)
        devices.fail_after["b"] = 2
        stopped = await copy(jobs, destination_path="work/new.bin", **params)
        was = stopped.public()["resumable"]
        devices.offline.clear()
        await jobs.cancel(caller_of(), stopped.job_id)
        return exists, was, stopped

    exists, was, cancelled = run(scenario())
    assert exists.state == "failed" and "already exists" in exists.error and exists.resumable is False
    assert was is True and cancelled.state == "cancelled" and cancelled.public()["resumable"] is False
    with pytest.raises(CopyError, match="cancelled"):
        jobs.resume(caller_of(), source_of(caller_of()), cancelled.job_id)


def test_a_folder_copy_resumes_after_the_destination_goes_offline(setup):
    devices, jobs, _ = setup
    files = make_tree(devices.roots["a"] / "work" / "tree")
    devices.fail_after["b"] = 12  # b drops part-way through

    async def scenario():
        job = await copy_dir(jobs)
        stopped = job.public()
        devices.offline.clear()
        before = len(devices.calls)
        resumed = await jobs.wait(jobs.resume(caller_of(), source_of(caller_of()), job.job_id), 60)
        return stopped, resumed, devices.calls[before:]

    stopped, resumed, later = run(scenario())
    assert stopped["state"] == "failed" and stopped["resumable"] is True and stopped["files"]["done"] < 4
    assert resumed.state == "completed" and tree_of(devices.roots["b"] / "work" / "copy") == files
    done_before = stopped["files"]["done"]
    begun_again = [a["path"] for d, t, a in later if t == "upload_begin"]
    assert len(begun_again) <= 4 - done_before  # finished files are not copied again
    assert not any(t == "list_directory" for _, t, _ in later)  # nor is the folder listed again


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinks_are_not_followed_or_copied(setup, tmp_path):
    devices, jobs, _ = setup
    tree = devices.roots["a"] / "work" / "tree"
    make_tree(tree)
    (tmp_path / "secret.txt").write_text("outside a's roots", encoding="utf-8")
    (tree / "link.txt").symlink_to(tmp_path / "secret.txt")
    (tree / "loop").symlink_to(tree, target_is_directory=True)
    job = run(copy_dir(jobs))
    out = job.public()
    assert job.state == "completed" and out["files"]["skipped"] >= 1
    dest = devices.roots["b"] / "work" / "copy"
    assert not (dest / "link.txt").exists() and not (dest / "loop").exists()
    assert all("outside" not in d.decode(errors="ignore") for d in tree_of(dest).values())


def test_a_folder_cannot_be_copied_into_itself(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    job = run(copy_dir(jobs, destination_device="a", destination_path="work/tree/inside"))
    assert job.state == "failed" and "into itself" in job.error
    assert not any((devices.roots["a"] / "work" / "tree" / "inside").glob("**/*.jpg"))


def test_cancelling_a_folder_copy_keeps_finished_files_and_removes_the_partial_one(setup):
    devices, jobs, _ = setup
    tree = devices.roots["a"] / "work" / "tree"
    for n in range(6):
        (tree / f"f{n}.bin").parent.mkdir(parents=True, exist_ok=True)
        (tree / f"f{n}.bin").write_bytes(os.urandom(CHUNK * 4))
    original = devices.call

    async def slow(device, tool, args):
        await asyncio.sleep(0.005)
        return await original(device, tool, args)

    devices.call = slow

    async def scenario():
        caller = caller_of()
        job = jobs.start(caller, source_of(caller), source_device="a", source_path="work/tree",
                         destination_device="b", destination_path="work/copy", recursive=True)
        while job._count("done") < 2:
            await asyncio.sleep(0.01)
        return await jobs.cancel(caller, job.job_id)

    job = run(scenario())
    dest = devices.roots["b"] / "work" / "copy"
    assert job.state == "cancelled" and 2 <= job._count("done") < 6
    assert len(list(dest.glob("f*.bin"))) == job._count("done") and parts(dest) == []


def test_large_folder_copies_use_bounded_memory(setup):
    devices, jobs, _ = setup
    tree = devices.roots["a"] / "work" / "tree"
    for n in range(8):
        (tree / f"d{n % 3}").mkdir(parents=True, exist_ok=True)
        (tree / f"d{n % 3}" / f"f{n}.bin").write_bytes(os.urandom(2 * 1024 * 1024))
    tracemalloc.start()
    try:
        job = run(copy_dir(jobs, wait=120))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert job.state == "completed" and job.public()["files"]["done"] == 8
    assert peak < 6 * 1024 * 1024, peak


# ------------------------------------------------------------------ sync


async def sync(jobs, caller=None, source=None, wait=60, **kw):
    caller = caller or caller_of()
    params = {"source_device": "a", "source_path": "work/tree", "destination_device": "b", "destination_path": "work/mirror"}
    job = jobs.start(caller, source or source_of(caller), mode="sync", **{**params, **kw})
    return await jobs.wait(job, wait)


def uploads(devices) -> list[str]:
    return [args["path"] for d, t, args in devices.calls if t == "upload_begin"]


def test_a_first_sync_copies_everything_and_a_second_copies_nothing(setup):
    devices, jobs, events = setup
    files = make_tree(devices.roots["a"] / "work" / "tree")
    first = run(sync(jobs))
    assert first.state == "completed", first.error
    assert first.plan["new"] == 4 and first.plan["unchanged"] == 0
    mirror = devices.roots["b"] / "work" / "mirror"
    assert tree_of(mirror) == files and (mirror / "empty" / "inner").is_dir()
    before = len(uploads(devices))
    second = run(sync(jobs))
    assert second.state == "completed" and second.plan["unchanged"] == 4 and second.plan["new"] == 0
    assert len(uploads(devices)) == before  # nothing was sent again
    log = events()
    assert any(e["event"] == "sync_started" for e in log) and any(e["event"] == "sync_completed" for e in log)


def test_new_and_changed_files_are_found_by_size_and_checksum(setup):
    devices, jobs, _ = setup
    tree = devices.roots["a"] / "work" / "tree"
    files = make_tree(tree)
    run(sync(jobs))
    (tree / "a.txt").write_bytes(b"ALPHA")  # same size, other content
    (tree / "docs" / "report.pdf").write_bytes(b"shorter")  # other size
    (tree / "photos" / "new.jpg").write_bytes(b"new")
    os.utime(tree / "a.txt", ns=(time.time_ns() + 10**9,) * 2)
    os.utime(tree / "docs" / "report.pdf", ns=(time.time_ns() + 10**9,) * 2)
    before = len(uploads(devices))
    job = run(sync(jobs))
    assert job.state == "completed" and job.plan == {
        "new": 1, "changed": 2, "unchanged": 2, "newer_kept": 0, "conflicts": 0, "extra": 0, "extra_kept": 0,
        "quick": 2, "hashed": 1,  # the untouched files were known from the last sync; a.txt kept its size
    }
    sent = uploads(devices)[before:]
    assert len(sent) == 3 and not any(p.endswith(("one.jpg", "two.jpg")) for p in sent)
    files.update({"a.txt": b"ALPHA", "docs/report.pdf": b"shorter", "photos/new.jpg": b"new"})
    assert tree_of(devices.roots["b"] / "work" / "mirror") == files


def test_files_changed_at_the_destination_more_recently_are_kept(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    run(sync(jobs))
    theirs = devices.roots["b"] / "work" / "mirror" / "a.txt"
    theirs.write_bytes(b"edited on b")
    os.utime(theirs, ns=(time.time_ns() + 5 * 10**9,) * 2)
    kept = run(sync(jobs))
    assert kept.state == "completed" and kept.plan["newer_kept"] == 1 and theirs.read_bytes() == b"edited on b"
    problems = kept.public()["problems"]
    assert problems == [{"path": "a.txt", "state": "skipped", "error": "changed at the destination since the last sync; not replaced"}]
    replaced = run(sync(jobs, overwrite_newer=True))
    assert replaced.state == "completed" and theirs.read_bytes() == b"alpha"


def test_extra_files_are_kept_unless_delete_extra_and_then_go_to_the_trash(setup):
    devices, jobs, _ = setup
    files = make_tree(devices.roots["a"] / "work" / "tree")
    run(sync(jobs))
    mirror = devices.roots["b"] / "work" / "mirror"
    (mirror / "stray.txt").write_bytes(b"stray")
    (mirror / "old" / "deep").mkdir(parents=True)
    (mirror / "old" / "deep" / "x.txt").write_bytes(b"x")
    kept = run(sync(jobs))
    assert kept.plan["extra"] == 2 and kept.plan["extra_kept"] == 2 and (mirror / "stray.txt").exists()
    cleaned = run(sync(jobs, delete_extra=True))
    assert cleaned.state == "completed" and cleaned.plan["extra"] == 2
    assert tree_of(mirror) == files and not (mirror / "old").exists()
    deletes = [args for d, t, args in devices.calls if t == "delete_file"]
    assert len(deletes) == 2 and any(a["recursive"] for a in deletes)  # the extra folder once, as a whole
    trashed = devices.engines["b"].execute("list_deleted", {})
    assert {Path(i["original_path"]).name for i in trashed["items"]} == {"stray.txt", "old"}


def test_a_dry_run_changes_nothing_and_lists_what_would_happen(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    mirror = devices.roots["b"] / "work" / "mirror"
    mirror.mkdir()
    (mirror / "stray.txt").write_bytes(b"stray")
    job = run(sync(jobs, delete_extra=True, dry_run=True))
    out = job.public()
    assert job.state == "completed" and out["dry_run"] is True and out["plan"]["new"] == 4 and out["plan"]["extra"] == 1
    changes = {c["path"]: c["action"] for c in out["changes"]}
    assert changes["stray.txt"] == "delete" and changes["a.txt"] == "copy"
    assert sorted(p.name for p in mirror.iterdir()) == ["stray.txt"]  # nothing happened
    assert not any(t in ("upload_begin", "delete_file", "create_directory") for _, t, _ in devices.calls)


def test_nothing_is_deleted_when_a_copy_failed(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    mirror = devices.roots["b"] / "work" / "mirror"
    mirror.mkdir()
    (mirror / "stray.txt").write_bytes(b"stray")
    original = devices.call

    async def call(device, tool, args):
        if device == "b" and tool == "upload_begin" and args["path"].endswith("a.txt"):
            from contextbridge.computer.policy import PolicyViolation

            raise PolicyViolation("refused")
        return await original(device, tool, args)

    devices.call = call
    job = run(sync(jobs, delete_extra=True))
    assert job.state == "failed" and "Nothing was deleted yet" in job.error and job.resumable
    assert (mirror / "stray.txt").exists()
    devices.call = original

    async def again():
        return await jobs.wait(jobs.resume(caller_of(), source_of(caller_of()), job.job_id), 60)

    resumed = run(again())
    assert resumed.state == "completed" and not (mirror / "stray.txt").exists() and (mirror / "a.txt").exists()


@pytest.mark.parametrize(("source", "dest"), [("work/tree", "work/tree/mirror"), ("work/tree/photos", "work/tree")])
def test_overlapping_folders_are_refused(setup, source, dest):
    devices, jobs, _ = setup
    files = make_tree(devices.roots["a"] / "work" / "tree")
    job = run(sync(jobs, source_path=source, destination_device="a", destination_path=dest, delete_extra=True))
    assert job.state == "failed" and ("overlap" in job.error or "into itself" in job.error)
    assert tree_of(devices.roots["a"] / "work" / "tree") == files  # not a single file touched
    assert not any(t in ("delete_file", "upload_begin") for _, t, _ in devices.calls)


def test_sync_needs_read_on_the_destination_too(setup):
    _, jobs, _ = setup
    write_only = caller_of(lambda d, s: d == "a" and s == SCOPE_READ or d == "b" and s == SCOPE_WRITE)
    with pytest.raises(CopyError, match="read the destination"):
        run(sync(jobs, caller=write_only))


def test_a_file_where_the_destination_has_a_folder_is_reported(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    (devices.roots["b"] / "work" / "mirror" / "a.txt").mkdir(parents=True)
    job = run(sync(jobs, delete_extra=True))
    assert job.plan["conflicts"] == 1 and (devices.roots["b"] / "work" / "mirror" / "a.txt").is_dir()
    assert {"path": "a.txt", "state": "skipped", "error": "a folder or link with this name is at the destination"} in job.public()["problems"]


def test_sync_needs_folders(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    (devices.roots["b"] / "work" / "mirror").write_bytes(b"a file")
    not_dir = run(sync(jobs))
    assert not_dir.state == "failed" and "not a folder" in not_dir.error
    file_source = run(sync(jobs, source_path="work/tree/a.txt", destination_path="work/other"))
    assert file_source.state == "failed" and "not a folder" in file_source.error


def test_hidden_files_trash_and_staging_at_the_destination_are_never_deleted(setup):
    devices, jobs, _ = setup
    files = make_tree(devices.roots["a"] / "work" / "tree")
    mirror = devices.roots["b"] / "work" / "mirror"
    mirror.mkdir()
    (mirror / ".env").write_text("SECRET=1", encoding="utf-8")  # denied by b's policy: never listed
    (mirror / "server.key").write_text("key", encoding="utf-8")
    (mirror / ".contextbridge-trash").mkdir()
    (mirror / ".contextbridge-trash" / "x").write_text("x", encoding="utf-8")
    (mirror / f".a.txt.{'0' * 32}{transfer.PART_SUFFIX}").write_bytes(b"partial")
    job = run(sync(jobs, delete_extra=True))
    assert job.state == "completed" and job.plan["extra"] == 0
    assert (mirror / ".env").exists() and (mirror / "server.key").exists()
    assert (mirror / ".contextbridge-trash" / "x").exists()
    assert {k: v for k, v in tree_of(mirror).items() if k in files} == files


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_links_at_the_destination_are_never_deleted(setup, tmp_path):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    mirror = devices.roots["b"] / "work" / "mirror"
    mirror.mkdir()
    (mirror / "elsewhere").symlink_to(devices.roots["b"] / "readonly", target_is_directory=True)
    job = run(sync(jobs, delete_extra=True))
    assert job.state == "completed" and job.plan["extra_kept"] == 1 and (mirror / "elsewhere").is_symlink()


def test_a_sync_resumes_after_the_destination_goes_offline(setup):
    devices, jobs, _ = setup
    files = make_tree(devices.roots["a"] / "work" / "tree")
    devices.fail_after["b"] = 14

    async def scenario():
        job = await sync(jobs)
        stopped = job.public()
        devices.offline.clear()
        before = len(devices.calls)
        resumed = await jobs.wait(jobs.resume(caller_of(), source_of(caller_of()), job.job_id), 60)
        return stopped, resumed, devices.calls[before:]

    stopped, resumed, later = run(scenario())
    assert stopped["state"] == "failed" and stopped["resumable"] is True
    assert resumed.state == "completed" and tree_of(devices.roots["b"] / "work" / "mirror") == files
    assert not any(d == "a" and t == "list_directory" for d, t, _ in later)  # the plan is kept, not made again


# ------------------------------------------------------------------ incremental sync


def checksums(devices, since: int = 0) -> int:
    return sum(1 for _, t, _ in devices.calls[since:] if t == "file_checksum")


def later(path: Path, seconds: int = 5) -> None:
    stamp = time.time_ns() + seconds * 10**9
    os.utime(path, ns=(stamp, stamp))


def test_a_repeat_sync_reads_no_file_that_did_not_change(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    first = run(sync(jobs))
    assert first.public()["incremental"] is False
    mark = len(devices.calls)
    second = run(sync(jobs))
    out = second.public()
    assert out["incremental"] is True and second.plan["quick"] == 4 and second.plan["hashed"] == 0
    assert checksums(devices, mark) == 0
    assert not any(t == "upload_begin" for _, t, _ in devices.calls[mark:])


def test_a_touched_file_with_the_same_bytes_is_checked_once_then_known_again(setup):
    devices, jobs, _ = setup
    tree = devices.roots["a"] / "work" / "tree"
    make_tree(tree)
    run(sync(jobs))
    later(tree / "a.txt")  # touched, not changed
    sent = len(uploads(devices))
    touched = run(sync(jobs))
    assert touched.plan["unchanged"] == 4 and touched.plan["hashed"] == 1 and len(uploads(devices)) == sent
    mark = len(devices.calls)
    again = run(sync(jobs))
    assert again.plan["quick"] == 4 and checksums(devices, mark) == 0  # the record was refreshed


def test_an_edit_at_the_destination_is_kept_even_with_an_older_timestamp(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    run(sync(jobs))
    theirs = devices.roots["b"] / "work" / "mirror" / "a.txt"
    theirs.write_bytes(b"edited on b, longer")
    old = time.time_ns() - 3600 * 10**9
    os.utime(theirs, ns=(old, old))  # older than the source: a timestamp rule would overwrite it
    kept = run(sync(jobs))
    assert kept.plan["newer_kept"] == 1 and theirs.read_bytes() == b"edited on b, longer"
    replaced = run(sync(jobs, overwrite_newer=True))
    assert replaced.plan["changed"] == 1 and theirs.read_bytes() == b"alpha"


def test_changes_on_both_sides_are_a_conflict_until_resolved(setup):
    devices, jobs, _ = setup
    tree = devices.roots["a"] / "work" / "tree"
    make_tree(tree)
    run(sync(jobs))
    (tree / "a.txt").write_bytes(b"source edit")
    later(tree / "a.txt")
    theirs = devices.roots["b"] / "work" / "mirror" / "a.txt"
    theirs.write_bytes(b"destination edit")
    later(theirs, 7)
    first = run(sync(jobs))
    assert first.plan["conflicts"] == 1 and theirs.read_bytes() == b"destination edit"
    assert {"path": "a.txt", "state": "skipped", "error": "changed on both sides since the last sync; not replaced"} in first.public()["problems"]
    still = run(sync(jobs))
    assert still.plan["conflicts"] == 1  # remembered: it stays a conflict until someone decides
    resolved = run(sync(jobs, overwrite_newer=True))
    assert resolved.plan["changed"] == 1 and theirs.read_bytes() == b"source edit"
    calm = run(sync(jobs))
    assert calm.plan["conflicts"] == 0 and calm.plan["quick"] == 4


def test_a_change_at_the_source_only_is_copied_without_question(setup):
    devices, jobs, _ = setup
    tree = devices.roots["a"] / "work" / "tree"
    make_tree(tree)
    run(sync(jobs))
    (tree / "a.txt").write_bytes(b"newer alpha text")
    old = time.time_ns() - 3600 * 10**9
    os.utime(tree / "a.txt", ns=(old, old))  # even with an older timestamp than the destination's copy
    job = run(sync(jobs))
    assert job.plan["changed"] == 1 and job.plan["newer_kept"] == 0
    assert (devices.roots["b"] / "work" / "mirror" / "a.txt").read_bytes() == b"newer alpha text"


def test_a_file_deleted_at_the_destination_is_copied_again(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    run(sync(jobs))
    (devices.roots["b"] / "work" / "mirror" / "a.txt").unlink()
    job = run(sync(jobs))
    assert job.plan["new"] == 1 and (devices.roots["b"] / "work" / "mirror" / "a.txt").read_bytes() == b"alpha"


def test_verify_compares_every_file_and_ignores_the_record(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    run(sync(jobs))
    mark = len(devices.calls)
    checked = run(sync(jobs, verify=True))
    assert checked.public()["incremental"] is False and checked.plan["hashed"] == 4 and checked.plan["quick"] == 0
    assert checksums(devices, mark) == 8  # both sides of every file


def test_the_record_survives_a_gateway_restart_privately(tmp_path):
    from contextbridge.computer.sync_state import SyncStates

    devices = TwoDevices(tmp_path)
    files = make_tree(devices.roots["a"] / "work" / "tree")
    state = tmp_path / "gateway" / "sync-state"
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    run(sync(CopyJobs(devices, audit, SyncStates(state))))
    records = list(state.glob("*.json"))
    assert len(records) == 1
    saved = json.loads(records[0].read_text())
    assert set(saved["files"]) == set(files) and saved["destination"]["device"] == "b"
    if os.name != "nt":
        assert stat.S_IMODE(records[0].stat().st_mode) == 0o600 and stat.S_IMODE(state.stat().st_mode) == 0o700
    mark = len(devices.calls)
    restarted = run(sync(CopyJobs(devices, audit, SyncStates(state))))
    assert restarted.public()["incremental"] is True and checksums(devices, mark) == 0


def test_each_folder_pair_has_its_own_record_and_previews_and_failures_save_none(setup):
    devices, jobs, _ = setup
    make_tree(devices.roots["a"] / "work" / "tree")
    run(sync(jobs, dry_run=True))
    assert run(sync(jobs)).public()["incremental"] is False  # the preview remembered nothing
    other = run(sync(jobs, destination_path="work/other"))
    assert other.public()["incremental"] is False  # another destination, another record
    original = devices.call

    async def failing(device, tool, args):
        if device == "b" and tool == "upload_begin":
            from contextbridge.computer.policy import PolicyViolation

            raise PolicyViolation("refused")
        return await original(device, tool, args)

    (devices.roots["a"] / "work" / "tree" / "fresh.txt").write_bytes(b"fresh")
    devices.call = failing
    failed = run(sync(jobs, destination_path="work/third"))
    assert failed.state == "failed"
    devices.call = original
    assert run(sync(jobs, destination_path="work/third", dry_run=True)).public()["incremental"] is False


def test_an_unreadable_record_means_a_full_comparison(tmp_path):
    from contextbridge.computer.sync_state import SyncStates

    devices = TwoDevices(tmp_path)
    make_tree(devices.roots["a"] / "work" / "tree")
    state = tmp_path / "sync-state"
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    run(sync(CopyJobs(devices, audit, SyncStates(state))))
    for record in state.glob("*.json"):
        record.write_text("{broken", encoding="utf-8")
    job = run(sync(CopyJobs(devices, audit, SyncStates(state))))
    assert job.state == "completed" and job.public()["incremental"] is False and job.plan["hashed"] == 4


# ------------------------------------------------------------------ two-way sync


async def sync2(jobs, **kw):
    return await sync(jobs, direction="two_way", **kw)


def sides(devices) -> tuple[Path, Path]:
    return devices.roots["a"] / "work" / "tree", devices.roots["b"] / "work" / "mirror"


def test_two_way_merges_both_folders_and_then_has_nothing_to_do(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    files = make_tree(a)
    b.mkdir(parents=True)
    (b / "from-b.txt").write_bytes(b"made on b")
    (b / "b-folder" / "inner").mkdir(parents=True)
    first = run(sync2(jobs))
    assert first.state == "completed", first.error
    assert first.plan["to_destination"] == 4 and first.plan["to_source"] == 1
    merged = {**files, "from-b.txt": b"made on b"}
    assert tree_of(a) == merged == tree_of(b)
    assert (a / "b-folder" / "inner").is_dir() and (b / "empty" / "inner").is_dir()  # folders both ways
    mark = len(devices.calls)
    second = run(sync2(jobs))
    assert second.plan["quick"] == 5 and checksums(devices, mark) == 0
    assert not any(t in ("upload_begin", "delete_file", "move_file") for _, t, _ in devices.calls[mark:])


def test_changes_flow_each_way_in_one_sync(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    make_tree(a)
    run(sync2(jobs))
    (a / "a.txt").write_bytes(b"edited on a")
    later(a / "a.txt")
    (b / "docs" / "report.pdf").write_bytes(b"edited on b")
    later(b / "docs" / "report.pdf")
    job = run(sync2(jobs))
    assert job.plan["to_destination"] == 1 and job.plan["to_source"] == 1 and job.plan["conflicts"] == 0
    assert (b / "a.txt").read_bytes() == b"edited on a" and (a / "docs" / "report.pdf").read_bytes() == b"edited on b"
    assert tree_of(a) == tree_of(b)


def edit_both(a: Path, b: Path, *, newer: str) -> None:
    (a / "a.txt").write_bytes(b"version from a")
    (b / "a.txt").write_bytes(b"version from b!")
    later(a / "a.txt", 10 if newer == "a" else 5)
    later(b / "a.txt", 10 if newer == "b" else 5)


def test_a_conflict_is_left_alone_by_default_and_stays_one(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    make_tree(a)
    run(sync2(jobs))
    edit_both(a, b, newer="b")
    first = run(sync2(jobs))
    assert first.plan["conflicts"] == 1 and first.state == "completed"
    assert (a / "a.txt").read_bytes() == b"version from a" and (b / "a.txt").read_bytes() == b"version from b!"
    assert {"path": "a.txt", "state": "skipped", "error": "changed on both sides since the last sync; not changed"} in first.public()["problems"]
    assert run(sync2(jobs)).plan["conflicts"] == 1  # remembered


@pytest.mark.parametrize(("policy", "newer", "expected"), [
    ("newer", "b", b"version from b!"), ("newer", "a", b"version from a"),
    ("source", "b", b"version from a"), ("destination", "a", b"version from b!"),
])
def test_conflict_policies_pick_one_version(setup, policy, newer, expected):
    devices, jobs, _ = setup
    a, b = sides(devices)
    make_tree(a)
    run(sync2(jobs))
    edit_both(a, b, newer=newer)
    job = run(sync2(jobs, on_conflict=policy))
    assert job.plan["resolved"] == 1 and job.plan["conflicts"] == 0
    assert (a / "a.txt").read_bytes() == expected == (b / "a.txt").read_bytes()
    assert run(sync2(jobs)).plan["conflicts"] == 0


def test_keeping_both_versions_loses_nothing(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    make_tree(a)
    run(sync2(jobs))
    edit_both(a, b, newer="b")
    job = run(sync2(jobs, on_conflict="both"))
    assert job.state == "completed" and job.plan["resolved"] == 1, job.error
    assert (a / "a.txt").read_bytes() == b"version from b!" == (b / "a.txt").read_bytes()  # the newer keeps the name
    copies_a = sorted(p.name for p in a.glob("a (conflict from a *).txt"))
    copies_b = sorted(p.name for p in b.glob("a (conflict from a *).txt"))
    assert len(copies_a) == 1 and copies_a == copies_b
    assert (a / copies_a[0]).read_bytes() == b"version from a" == (b / copies_b[0]).read_bytes()
    assert tree_of(a) == tree_of(b)
    calm = run(sync2(jobs))
    assert calm.plan["conflicts"] == calm.plan["resolved"] == 0 and calm.plan["to_source"] == calm.plan["to_destination"] == 0


def test_a_failed_step_stops_the_rest_of_its_conflict_resolution(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    make_tree(a)
    run(sync2(jobs))
    edit_both(a, b, newer="b")
    original = devices.call

    async def no_renames(device, tool, args):
        if tool == "move_file":
            from contextbridge.computer.policy import PolicyViolation

            raise PolicyViolation("refused")
        return await original(device, tool, args)

    devices.call = no_renames
    job = run(sync2(jobs, on_conflict="both"))
    assert job.state == "failed" and job.resumable
    assert (a / "a.txt").read_bytes() == b"version from a" and (b / "a.txt").read_bytes() == b"version from b!"
    assert not list(a.glob("*conflict*")) and not list(b.glob("*conflict*"))


def test_files_that_differ_but_were_never_synced_are_a_conflict(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    a.mkdir(parents=True)
    b.mkdir(parents=True)
    (a / "same-name.txt").write_bytes(b"from a")
    (b / "same-name.txt").write_bytes(b"from b")
    (a / "equal.txt").write_bytes(b"equal")
    (b / "equal.txt").write_bytes(b"equal")
    job = run(sync2(jobs))
    assert job.plan["conflicts"] == 1 and job.plan["unchanged"] == 1
    problem = job.public()["problems"][0]
    assert problem["path"] == "same-name.txt" and "never synced" in problem["error"]


def test_a_deletion_is_put_back_unless_propagated(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    make_tree(a)
    run(sync2(jobs))
    (b / "a.txt").unlink()
    restored = run(sync2(jobs))
    assert restored.plan["to_destination"] == 1 and (b / "a.txt").read_bytes() == b"alpha"
    (b / "a.txt").unlink()
    deleted = run(sync2(jobs, propagate_deletes=True))
    assert deleted.plan["delete_at_source"] == 1 and not (a / "a.txt").exists()
    trashed = devices.engines["a"].execute("list_deleted", {})
    assert [Path(i["original_path"]).name for i in trashed["items"]] == ["a.txt"]  # recoverable


def test_an_edit_wins_over_a_deletion(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    make_tree(a)
    run(sync2(jobs))
    (a / "a.txt").write_bytes(b"edited after b deleted it")
    later(a / "a.txt")
    (b / "a.txt").unlink()
    job = run(sync2(jobs, propagate_deletes=True))
    assert job.plan["edits_kept"] == 1 and job.plan["delete_at_source"] == 0
    assert (b / "a.txt").read_bytes() == b"edited after b deleted it" == (a / "a.txt").read_bytes()


def test_no_deletion_happens_when_a_copy_failed(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    make_tree(a)
    run(sync2(jobs))
    (b / "a.txt").unlink()
    (a / "docs" / "report.pdf").write_bytes(b"changed")
    later(a / "docs" / "report.pdf")
    original = devices.call

    async def refuse_b(device, tool, args):
        if device == "b" and tool == "upload_begin":
            from contextbridge.computer.policy import PolicyViolation

            raise PolicyViolation("refused")
        return await original(device, tool, args)

    devices.call = refuse_b
    job = run(sync2(jobs, propagate_deletes=True))
    assert job.state == "failed" and "Nothing was deleted yet" in job.error and (a / "a.txt").exists()


def test_two_way_needs_read_and_write_on_both_sides_and_its_own_options(setup):
    _, jobs, _ = setup
    read_only_source = caller_of(lambda d, s: d == "b" or s == SCOPE_READ)
    with pytest.raises(CopyError, match="both on 'a'"):
        run(sync2(jobs, caller=read_only_source))
    with pytest.raises(CopyError, match="propagate_deletes and on_conflict"):
        run(sync2(jobs, delete_extra=True))
    with pytest.raises(CopyError, match="propagate_deletes and on_conflict"):
        run(sync2(jobs, overwrite_newer=True))
    with pytest.raises(CopyError, match="on_conflict must be"):
        run(sync2(jobs, on_conflict="whatever"))


def test_two_way_refuses_overlapping_folders(setup):
    devices, jobs, _ = setup
    files = make_tree(devices.roots["a"] / "work" / "tree")
    job = run(sync2(jobs, destination_device="a", destination_path="work/tree/photos", propagate_deletes=True))
    assert job.state == "failed" and "overlap" in job.error
    assert tree_of(devices.roots["a"] / "work" / "tree") == files


def test_a_two_way_preview_changes_nothing(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    make_tree(a)
    b.mkdir(parents=True)
    (b / "only-b.txt").write_bytes(b"b")
    job = run(sync2(jobs, dry_run=True))
    out = job.public()
    assert out["direction"] == "two_way" and out["plan"]["to_destination"] == 4 and out["plan"]["to_source"] == 1
    assert sorted(p.name for p in b.iterdir()) == ["only-b.txt"] and not (a / "only-b.txt").exists()


def test_a_two_way_sync_resumes_after_a_side_goes_offline(setup):
    devices, jobs, _ = setup
    a, b = sides(devices)
    files = make_tree(a)
    b.mkdir(parents=True)
    (b / "from-b.txt").write_bytes(b"made on b")
    devices.fail_after["b"] = 12

    async def scenario():
        job = await sync2(jobs)
        stopped = job.public()
        devices.offline.clear()
        return stopped, await jobs.wait(jobs.resume(caller_of(), source_of(caller_of()), job.job_id), 60)

    stopped, resumed = run(scenario())
    assert stopped["state"] == "failed" and stopped["resumable"] and resumed.state == "completed"
    assert tree_of(a) == {**files, "from-b.txt": b"made on b"} == tree_of(b)


def test_two_way_between_two_folders_on_one_device(setup):
    """Both folders on device a: the sides must be told apart by folder, not by device name."""
    devices, jobs, _ = setup
    left, right = devices.roots["a"] / "work" / "left", devices.roots["a"] / "work" / "right"
    left.mkdir(parents=True)
    right.mkdir(parents=True)
    (left / "l.txt").write_bytes(b"left")
    (right / "r.txt").write_bytes(b"right")
    same = {"destination_device": "a", "source_path": "work/left", "destination_path": "work/right"}
    first = run(sync2(jobs, **same))
    assert first.state == "completed" and first.plan["to_destination"] == 1 and first.plan["to_source"] == 1
    assert tree_of(left) == tree_of(right) == {"l.txt": b"left", "r.txt": b"right"}
    (left / "l.txt").write_bytes(b"left edit")
    (right / "l.txt").write_bytes(b"right edit!")
    later(left / "l.txt", 5)
    later(right / "l.txt", 10)
    both = run(sync2(jobs, on_conflict="both", **same))
    assert both.state == "completed", both.error
    assert (left / "l.txt").read_bytes() == b"right edit!" == (right / "l.txt").read_bytes()
    kept = [p.name for p in left.glob("l (conflict from a *).txt")]
    assert len(kept) == 1 and (left / kept[0]).read_bytes() == b"left edit" == (right / kept[0]).read_bytes()


# ------------------------------------------------------------------ two-way folder deletions


def synced_pair(devices, jobs) -> tuple[Path, Path, dict[str, bytes]]:
    a, b = sides(devices)
    files = make_tree(a)  # a.txt, photos/one.jpg, photos/2026/two.jpg, docs/report.pdf, empty/inner/
    run(sync2(jobs))
    assert tree_of(a) == tree_of(b) == files and (b / "empty" / "inner").is_dir()
    return a, b, files


def trashed(devices, device: str) -> list[str]:
    return sorted(Path(i["original_path"]).name for i in devices.engines[device].execute("list_deleted", {})["items"])


def test_an_empty_folder_deleted_on_one_side_is_deleted_on_the_other(setup):
    devices, jobs, _ = setup
    a, b, _ = synced_pair(devices, jobs)
    shutil.rmtree(b / "empty")
    job = run(sync2(jobs, propagate_deletes=True))
    assert job.state == "completed" and job.plan["folders_deleted_at_source"] == 1, job.error
    assert not (a / "empty").exists() and trashed(devices, "a") == ["empty"]  # recoverable
    assert run(sync2(jobs)).plan["folders_deleted_at_source"] == 0  # and it stays gone


def test_without_propagation_a_deleted_folder_is_put_back(setup):
    devices, jobs, _ = setup
    a, b, _ = synced_pair(devices, jobs)
    shutil.rmtree(b / "empty")
    job = run(sync2(jobs))
    assert job.state == "completed" and (b / "empty" / "inner").is_dir() and (a / "empty").is_dir()


def test_a_nested_folder_tree_is_deleted_as_one_recoverable_delete(setup):
    devices, jobs, _ = setup
    a, b, files = synced_pair(devices, jobs)
    shutil.rmtree(a / "photos")  # photos/one.jpg and photos/2026/two.jpg
    job = run(sync2(jobs, propagate_deletes=True))
    assert job.state == "completed", job.error
    assert job.plan["folders_deleted_at_destination"] == 1 and job.plan["delete_at_destination"] == 0
    assert not (b / "photos").exists() and trashed(devices, "b") == ["photos"]
    deletes = [args for d, t, args in devices.calls if t == "delete_file"]
    assert len(deletes) == 1 and deletes[0]["recursive"] is True
    left = {k: v for k, v in files.items() if not k.startswith("photos/")}
    assert tree_of(a) == tree_of(b) == left


def test_an_edit_inside_a_folder_deleted_elsewhere_is_kept(setup):
    devices, jobs, _ = setup
    a, b, _ = synced_pair(devices, jobs)
    shutil.rmtree(a / "photos")
    (b / "photos" / "2026" / "two.jpg").write_bytes(b"edited on b after a deleted it")
    later(b / "photos" / "2026" / "two.jpg")
    job = run(sync2(jobs, propagate_deletes=True))
    assert job.state == "completed", job.error
    assert job.plan["folders_kept"] >= 1 and job.plan["folders_deleted_at_destination"] == 0
    assert job.plan["edits_kept"] == 1
    edited = b"edited on b after a deleted it"
    assert (b / "photos" / "2026" / "two.jpg").read_bytes() == edited == (a / "photos" / "2026" / "two.jpg").read_bytes()
    assert not (b / "photos" / "one.jpg").exists()  # the unchanged file follows the deletion


def test_a_new_file_or_folder_inside_a_deleted_folder_keeps_it(setup):
    devices, jobs, _ = setup
    a, b, _ = synced_pair(devices, jobs)
    shutil.rmtree(a / "docs")
    (b / "docs" / "added.txt").write_bytes(b"new on b")
    shutil.rmtree(a / "empty")
    (b / "empty" / "inner" / "brand-new").mkdir()
    job = run(sync2(jobs, propagate_deletes=True))
    assert job.state == "completed", job.error
    assert job.plan["folders_deleted_at_destination"] == 0 and job.plan["folders_kept"] >= 2
    assert (a / "docs" / "added.txt").read_bytes() == b"new on b" and (b / "docs" / "added.txt").exists()
    assert (a / "empty" / "inner" / "brand-new").is_dir() and (b / "empty" / "inner" / "brand-new").is_dir()


def test_a_folder_created_after_the_last_sync_is_new_not_deleted(setup):
    devices, jobs, _ = setup
    a, b, _ = synced_pair(devices, jobs)
    (a / "fresh" / "deeper").mkdir(parents=True)
    job = run(sync2(jobs, propagate_deletes=True))
    assert job.state == "completed" and job.plan["folders_deleted_at_source"] == 0
    assert (b / "fresh" / "deeper").is_dir() and (a / "fresh" / "deeper").is_dir()


def test_no_folder_is_deleted_when_a_device_goes_offline_first(setup):
    devices, jobs, _ = setup
    a, b, _ = synced_pair(devices, jobs)
    shutil.rmtree(a / "photos")
    (a / "a.txt").write_bytes(b"a change to copy first, much longer than before")
    later(a / "a.txt")
    devices.fail_after["b"] = 3  # b drops before the copy phase finishes
    job = run(sync2(jobs, propagate_deletes=True))
    assert job.state == "failed" and job.resumable
    assert (b / "photos" / "one.jpg").exists() and not any(t == "delete_file" for _, t, _ in devices.calls)


def test_a_record_without_folders_treats_every_folder_as_new(setup, tmp_path):
    from contextbridge.computer.sync_state import SyncStates

    devices = TwoDevices(tmp_path / "fresh")
    a, b = sides(devices)
    make_tree(a)
    state = tmp_path / "sync-state"
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    run(sync2(CopyJobs(devices, audit, SyncStates(state))))
    for record in state.glob("*.json"):  # as written before folders were recorded
        data = json.loads(record.read_text())
        data.pop("folders", None)
        record.write_text(json.dumps(data))
    shutil.rmtree(b / "empty")
    job = run(sync2(CopyJobs(devices, audit, SyncStates(state)), propagate_deletes=True))
    assert job.state == "completed" and job.plan["folders_deleted_at_source"] == 0
    assert (a / "empty").is_dir() and (b / "empty" / "inner").is_dir()  # put back, never deleted


def test_verify_still_knows_which_side_changed(setup):
    devices, jobs, _ = setup
    a, b, _ = synced_pair(devices, jobs)
    (a / "a.txt").write_bytes(b"changed on a only")
    later(a / "a.txt")
    job = run(sync2(jobs, verify=True))
    assert job.plan["to_destination"] == 1 and job.plan["conflicts"] == 0 and job.plan["quick"] == 0
    assert (b / "a.txt").read_bytes() == b"changed on a only"
