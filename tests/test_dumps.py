"""analyze_crash_dump (milestone 1.7b; docs/phase-1-crash-diagnostics-addendum.md, local symbols only)."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from contextbridge.computer import crash, dumps
from contextbridge.computer.audit import (
    CallAudit,
    ComputerAuditLog,
    bind_call,
    unbind_call,
)
from contextbridge.computer.authz import (
    HostScopeDenied,
    host_authorize,
    load_host_scopes,
    tool_scopes,
)
from contextbridge.computer.crash import CrashDenied, CrashError
from contextbridge.computer.dispatch import DUMP_TOOL, available_tools
from contextbridge.computer.policy import load_policy
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_DIAGNOSTICS_CRASH,
    SCOPE_LOGS_READ,
)
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS

pytestmark = pytest.mark.skipif(os.name == "nt", reason="drives a fake debugger script")

MARKER = "MARKER-9c1d-password-in-memory"
EVERY = frozenset(ALL_SCOPES)


def windows_dump(dump_type: int) -> bytes:
    header = bytearray(b"PAGEDU64" + b"\0" * 0x1000)
    header[0xF98:0xF9C] = dump_type.to_bytes(4, "little")
    return bytes(header) + f"\0{MARKER}\0".encode() * 10


def kdump(release="6.1.0-crashed") -> bytes:
    return b"\x7fELF" + b"\0" * 60 + f"OSRELEASE={release}\n".encode() + f"{MARKER}\n".encode() * 10


CDB_OUTPUT = f"""Loading Dump File
BUGCHECK_CODE:  9f
BUGCHECK_P1: 3
BUGCHECK_P2: ffffc486`4a4f1060
BUGCHECK_P3: fffff803`3c4fdb40
BUGCHECK_P4: ffffc486`4ad05010
MODULE_NAME: mydrv
IMAGE_NAME:  mydrv.sys
IMAGE_VERSION:  1.2.3.4
PROCESS_NAME:  {MARKER}
STACK_TEXT:
fffff803`3c4fd9a8 fffff803`3a1c0b3a : 00000000`0000009f : nt!KeBugCheckEx
fffff803`3c4fd9b0 fffff803`3a0f2a10 : {MARKER} : mydrv!PowerIrpHandler+0x5a
fffff803`3c4fd9c0 fffff803`3a0f2a20 : 00000000`00000000 : nt!PopIrpWorker+0x1f0

STRING: {MARKER}
"""

CRASH_OUTPUT = f"""      KERNEL: vmlinux
       PANIC: "Kernel panic - not syncing: Fatal exception"
     COMMAND: "{MARKER}"
PID: 1234  TASK: ffff  CPU: 1  COMMAND: "{MARKER}"
 #0 [ffffb3c1] machine_kexec at ffffffff8106b5c1
 #1 [ffffb3c2] nv_ioctl at ffffffffc0a1b2c3 [nvidia]
 #2 [ffffb3c3] do_syscall_64 at ffffffff81a0c8e3
"""

FAKE = r'''#!{python}
import json, os, resource, subprocess, sys, time
STATE = {state!r}
state = json.load(open(STATE))
args = sys.argv[1:]
if args and args[0] in ("-version", "--version"):
    print("cdb version 10.0.22621.1" if args[0] == "-version" else "crash 8.0.4")
    sys.exit(0)
stdin = sys.stdin.read() if not sys.stdin.isatty() else ""
with open(state["log"], "a") as fh:
    fh.write(json.dumps({{"argv": args, "env": dict(os.environ), "cwd": os.getcwd(), "stdin": stdin,
                         "cpu": resource.getrlimit(resource.RLIMIT_CPU)[0],
                         "mem": resource.getrlimit(resource.RLIMIT_AS)[0]}}) + "\n")
if state.get("behavior") == "hang":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    open(state["pidfile"], "w").write(f"{{os.getpid()}} {{child.pid}}")
    time.sleep(60)
dump = args[args.index("-z") + 1] if "-z" in args else args[-1]
sys.stdout.write(state["output"])
sys.stdout.write(open(dump, "rb").read().decode("latin-1"))  # a debugger can print memory strings
'''


class FakeDebugger:
    def __init__(self, tmp_path: Path, output: str) -> None:
        self.exe = tmp_path / "debugger"
        self.state = tmp_path / "debugger.json"
        self.log = tmp_path / "debugger.log"
        self.pidfile = tmp_path / "debugger.pid"
        self.exe.write_text(FAKE.format(python=sys.executable, state=str(self.state)), encoding="utf-8")
        self.exe.chmod(0o755)
        self.set(output)

    def set(self, output: str, **state: Any) -> None:
        self.state.write_text(json.dumps({"output": output, "log": str(self.log), "pidfile": str(self.pidfile), **state}))

    def calls(self) -> list[dict[str, Any]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]


@pytest.fixture
def win(tmp_path, monkeypatch):
    """A Windows-rules device whose Minidump folder holds a small dump, with a fake cdb."""
    debugger = FakeDebugger(tmp_path, CDB_OUTPUT)
    monkeypatch.setattr(dumps, "CDB_CANDIDATES", (str(debugger.exe),))
    monkeypatch.setattr(dumps, "_SELF_CHECK", {})
    minidump = tmp_path / "Minidump"
    minidump.mkdir()
    (minidump / "121125-01.dmp").write_bytes(windows_dump(4))
    monkeypatch.setattr(crash, "WINDOWS_DUMPS", (("minidump", minidump, "*.dmp"), ("memory", tmp_path, "MEMORY.DMP")))
    monkeypatch.setattr(crash, "supported", lambda p: True)
    return debugger, minidump


def policy(*, windows=True, **crash_cfg):
    cfg = {"enabled": True, "dump_analysis": True, **crash_cfg}
    return load_policy({"filesystem": {"roots": [str(Path.cwd())]}, "diagnostics": {"crash": cfg}}, windows=windows)


def dump_id(p, name=None):
    dumps_listed = crash.listed_dumps(p)
    return next(entry["id"] for entry, path in dumps_listed if name is None or path.name == name)


# ------------------------------------------------------------------ scopes and catalogue


def test_dump_analysis_needs_both_scopes_and_neither_is_a_default():
    assert tool_scopes(DUMP_TOOL) == (SCOPE_DIAGNOSTICS_CRASH, SCOPE_LOGS_READ)
    assert SCOPE_DIAGNOSTICS_CRASH not in LEGACY_SCOPES and SCOPE_DIAGNOSTICS_CRASH not in load_host_scopes(None)
    assert "passwords, keys and documents" in SCOPE_DESCRIPTIONS[SCOPE_DIAGNOSTICS_CRASH]
    args = {"id": "d-" + "0" * 24}
    for held in ((SCOPE_DIAGNOSTICS_CRASH,), (SCOPE_LOGS_READ,), tuple(s for s in ALL_SCOPES if s != SCOPE_DIAGNOSTICS_CRASH)):
        with pytest.raises(HostScopeDenied):
            host_authorize(DUMP_TOOL, args, ceiling=EVERY, authorized=held)
    assert host_authorize(DUMP_TOOL, args, ceiling=EVERY, authorized=(SCOPE_DIAGNOSTICS_CRASH, SCOPE_LOGS_READ)) == {}


def test_offered_only_with_dump_analysis_and_a_usable_debugger(monkeypatch):
    monkeypatch.setattr(crash, "supported", lambda p: True)
    monkeypatch.setattr(dumps, "supported", lambda p: True)
    assert DUMP_TOOL in available_tools(policy(windows=False))
    assert DUMP_TOOL not in available_tools(policy(windows=False, dump_analysis=False))
    monkeypatch.setattr(dumps, "supported", lambda p: False)
    assert DUMP_TOOL not in available_tools(policy(windows=False))


def test_the_debugger_must_be_at_its_fixed_path_and_pass_its_self_check(tmp_path, monkeypatch):
    monkeypatch.setattr(dumps, "_SELF_CHECK", {})
    monkeypatch.setattr(dumps, "CDB_CANDIDATES", (str(tmp_path / "missing.exe"),))
    assert dumps.debugger(policy()) is None
    impostor = tmp_path / "cdb"
    impostor.write_text("#!/bin/sh\necho hello\n")
    impostor.chmod(0o755)
    monkeypatch.setattr(dumps, "CDB_CANDIDATES", (str(impostor),))
    assert dumps.debugger(policy()) is None  # answers, but is not a debugger


# ------------------------------------------------------------------ analysis


def test_a_small_dump_is_analyzed_on_a_verified_private_copy(win, monkeypatch, tmp_path):
    debugger, minidump = win
    monkeypatch.setenv("_NT_SYMBOL_PATH", "srv*https://evil.example/symbols")
    monkeypatch.setenv("_NT_DEBUGGER_EXTENSION_PATH", str(tmp_path))
    p = policy()
    result = dumps.analyze_crash_dump(p, dump_id(p))
    assert result["outcome"] == "completed"
    assert result["code"] == {"value": "0x0000009F", "name": "DRIVER_POWER_STATE_FAILURE"}
    assert result["parameters"] == ["0x3", "0xffffc4864a4f1060", "0xfffff8033c4fdb40", "0xffffc4864ad05010"]
    assert result["module"] == {"name": "mydrv", "image": "mydrv.sys", "version": "1.2.3.4"}
    assert result["stack"] == ["mydrv!PowerIrpHandler+0x5a", "nt!PopIrpWorker+0x1f0"]
    assert all(f["confidence"] in ("suspected", "insufficient_evidence") for f in result["findings"])
    assert result["dump"] == {"location": "minidump", "type": "small", "size": len(windows_dump(4))}
    assert MARKER not in json.dumps(result)
    (call,) = debugger.calls()
    staged = Path(call["argv"][1])
    assert call["argv"] == ["-z", str(staged), "-y", "", "-c", dumps.CDB_COMMANDS]
    assert staged.parent == Path(call["cwd"]) and str(minidump) not in json.dumps(call["argv"])
    assert not staged.parent.exists()  # the private folder is gone
    assert ".netsyms 0" in dumps.CDB_COMMANDS
    assert not {k for k in call["env"] if k.startswith("_NT_")} and "srv*" not in json.dumps(call)
    assert call["cpu"] == dumps.CPU_SECONDS and call["mem"] == dumps.MEMORY_BYTES


def test_only_local_symbol_folders_reach_the_debugger(win, tmp_path):
    debugger, _ = win
    symbols = tmp_path / "symbols"
    symbols.mkdir()
    p = policy(symbol_sources=[str(symbols)])
    dumps.analyze_crash_dump(p, dump_id(p))
    assert debugger.calls()[0]["argv"][3] == str(symbols)


def test_full_dumps_need_their_own_setting_whatever_their_name(win):
    _, minidump = win
    (minidump / "121125-01.dmp").write_bytes(windows_dump(2))  # a kernel dump named like a minidump
    p = policy()
    with pytest.raises(CrashDenied, match="allow_full_memory_dumps"):
        dumps.analyze_crash_dump(p, dump_id(p))
    full = policy(allow_full_memory_dumps=True)
    assert dumps.analyze_crash_dump(full, dump_id(full))["dump"]["type"] == "full"


def test_application_dumps_are_refused_by_their_header(win):
    debugger, minidump = win
    (minidump / "121125-01.dmp").write_bytes(b"MDMP" + MARKER.encode() * 20)
    p = policy(allow_full_memory_dumps=True)
    with pytest.raises(CrashDenied, match="application dump"):
        dumps.analyze_crash_dump(p, dump_id(p))
    assert not debugger.calls()


@pytest.mark.parametrize("bad", ["../../etc/shadow", "/var/crash/x/vmcore", "C:\\Windows\\MEMORY.DMP", "d-xyz",
                                 "d-" + "0" * 24, "w-77", "", 5])
def test_ids_that_were_not_listed_are_refused(win, bad):
    with pytest.raises(CrashDenied):
        dumps.analyze_crash_dump(policy(), bad)
    assert not win[0].calls()


def test_links_and_swapped_files_are_refused(win, tmp_path):
    debugger, minidump = win
    secret = tmp_path / "elsewhere.dmp"
    secret.write_bytes(windows_dump(4))
    (minidump / "linked.dmp").symlink_to(secret)
    p = policy()
    assert [path.name for _, path in crash.listed_dumps(p)] == ["121125-01.dmp"]  # the link is never listed
    original = dump_id(p)
    (minidump / "121125-01.dmp").write_bytes(windows_dump(4) + b"changed")  # a new version after listing
    with pytest.raises(CrashDenied, match="No dump with that id"):
        dumps.analyze_crash_dump(p, original)
    target = minidump / "121125-01.dmp"
    target.unlink()
    target.symlink_to(secret)
    with pytest.raises(CrashDenied):
        dumps._open_checked(target)
    hard = minidump / "hard.dmp"
    os.link(secret, hard)
    with pytest.raises(CrashDenied, match="link"):
        dumps._open_checked(hard)
    assert not debugger.calls()


def test_the_staged_copy_must_match_what_was_read(tmp_path):
    source = tmp_path / "d.dmp"
    source.write_bytes(b"x" * 1000)
    fd = os.open(source, os.O_RDONLY)
    try:
        with pytest.raises(CrashDenied, match="grew"):
            dumps.stage(fd, tmp_path, 10)
    finally:
        os.close(fd)


def test_a_debugger_past_its_deadline_is_ended_with_its_tree(win, monkeypatch):
    import psutil

    debugger, _ = win
    debugger.set(CDB_OUTPUT, behavior="hang")
    monkeypatch.setattr(dumps, "DEADLINE_SECONDS", 1.0)
    p = policy()
    result = dumps.analyze_crash_dump(p, dump_id(p))
    assert result["outcome"] == "cancelled" and "findings" not in result
    parent, child = (int(x) for x in debugger.pidfile.read_text().split())

    def running(pid):
        # A process can exit between any two psutil calls, so "gone" is any NoSuchProcess.
        try:
            return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return False

    end = time.monotonic() + 5
    while time.monotonic() < end and any(running(x) for x in (parent, child)):
        time.sleep(0.05)
    assert not any(running(x) for x in (parent, child))


def test_one_analysis_at_a_time(win):
    p = policy()
    assert dumps._LOCK.acquire(blocking=False)
    try:
        with pytest.raises(CrashError, match="Another dump analysis"):
            dumps.analyze_crash_dump(p, dump_id(p))
    finally:
        dumps._LOCK.release()


def test_dump_contents_never_reach_the_audit_log(win, tmp_path):
    p = policy()
    log = tmp_path / "audit.jsonl"
    binding = bind_call(CallAudit(ComputerAuditLog(log, echo=False), "r1", DUMP_TOOL, "test"))
    try:
        dumps.analyze_crash_dump(p, dump_id(p))
    finally:
        unbind_call(binding)
    text = log.read_text()
    assert MARKER not in text
    event = next(json.loads(line) for line in text.splitlines() if json.loads(line)["event"] == "dump_analysis")
    assert event["dump_type"] == "small" and event["outcome"] == "completed" and event["code"] == "0x0000009F"


# ------------------------------------------------------------------ Linux kdump


@pytest.fixture
def lin(tmp_path, monkeypatch):
    debugger = FakeDebugger(tmp_path, CRASH_OUTPUT)
    monkeypatch.setattr(dumps, "CRASH_CANDIDATES", (str(debugger.exe),))
    monkeypatch.setattr(dumps, "_SELF_CHECK", {})
    folder = tmp_path / "crash" / "202612111000"
    folder.mkdir(parents=True)
    (folder / "vmcore").write_bytes(kdump())
    monkeypatch.setattr(crash, "LINUX_KDUMP", tmp_path / "crash")
    debug = tmp_path / "debug"
    monkeypatch.setattr(dumps, "VMLINUX_PATTERNS", (str(debug / "vmlinux-{release}"),))
    return debugger, debug


def test_a_kdump_needs_full_dumps_and_symbols_of_the_kernel_that_crashed(lin):
    debugger, debug = lin
    p = policy(windows=False)
    with pytest.raises(CrashDenied, match="allow_full_memory_dumps"):
        dumps.analyze_crash_dump(p, dump_id(p))
    full = policy(windows=False, allow_full_memory_dumps=True)
    missing = dumps.analyze_crash_dump(full, dump_id(full))
    assert missing["symbols"] == "missing for the kernel that crashed (6.1.0-crashed)"
    assert missing["findings"][0]["confidence"] == "insufficient_evidence"
    assert not debugger.calls()  # never analyzed with another kernel's symbols
    debug.mkdir()
    (debug / "vmlinux-6.1.0-crashed").write_bytes(b"\x7fELF vmlinux")
    result = dumps.analyze_crash_dump(full, dump_id(full))
    assert result["code"] == {"value": None, "name": "Kernel panic - not syncing: Fatal exception"}
    assert result["stack"] == ["kernel!machine_kexec", "nvidia!nv_ioctl", "kernel!do_syscall_64"]
    assert result["module"] == {"name": "nvidia"}
    assert MARKER not in json.dumps(result)
    (call,) = debugger.calls()
    assert call["argv"][:3] == ["-s", "--no_crashrc", str(debug / "vmlinux-6.1.0-crashed")]
    assert call["stdin"] == dumps.CRASH_COMMANDS.decode()
    assert call["env"]["HOME"] == call["cwd"] and call["env"]["PATH"] == "/usr/bin:/bin"


def test_dump_types_come_from_headers():
    assert dumps.dump_kind(windows_dump(4)) == "small"
    for full in (1, 2, 5, 6, 7):
        assert dumps.dump_kind(windows_dump(full)) == "full"
    assert dumps.dump_kind(b"MDMP" + b"\0" * 100) == "user_mode"
    assert dumps.dump_kind(kdump()) == "full"
    assert dumps.dump_kind(b"KDUMP   " + b"\0" * 10) == "full"
    for bad in (windows_dump(3), b"PAGEDU64", b"MZ\x90\0", b"", b"hello"):
        with pytest.raises(CrashDenied):
            dumps.dump_kind(bad)


def test_parsers_keep_only_matched_fields():
    text = CDB_OUTPUT + "\n".join(f"x : mod!fn{i}+0x1" for i in range(50))
    parsed = dumps.parse_cdb(text)
    assert len(parsed["stack"]) <= dumps.MAX_FRAMES
    assert set(parsed) == {"code", "parameters", "module", "stack"}
    assert MARKER not in json.dumps(parsed) and MARKER not in json.dumps(dumps.parse_crash(CRASH_OUTPUT))
