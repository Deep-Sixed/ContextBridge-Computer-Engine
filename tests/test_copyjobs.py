"""Device-to-device copies run by the gateway (computer/copyjobs.py)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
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
        return await asyncio.to_thread(self.engines[device].execute, tool, args)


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
