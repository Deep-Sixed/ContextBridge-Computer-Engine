"""Milestone 1.7a: crash and reliability diagnostics (docs/phase-1-crash-diagnostics-addendum.md).

The four record-reading tools. analyze_crash_dump and the diagnostics:crash scope are milestone 1.7b.
"""

from __future__ import annotations

import ast
import asyncio
import datetime as dt
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from contextbridge.computer import crashes, dispatch, logs
from contextbridge.computer.authz import (
    host_authorize,
    load_host_scopes,
    required_scopes,
)
from contextbridge.computer.crashes import (
    Boot,
    CrashDenied,
    CrashRecord,
    classify_line,
    findings,
    kernel_crashes,
    windows_bugcheck,
)
from contextbridge.computer.dispatch import (
    CRASH_LOG_TOOLS,
    CRASH_TOOLS,
    REBOOT_HISTORY_TOOL,
    available_tools,
)
from contextbridge.computer.logs import Classification, Deadline, LogCancelled, LogError
from contextbridge.computer.policy import PolicyError, load_policy
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_LOGS_READ,
    SCOPE_READ,
)

posix_only = pytest.mark.skipif(os.name == "nt", reason="drives a fake journalctl script")
windows_only = pytest.mark.skipif(os.name != "nt", reason="reads the real Windows System log")

EVERY = frozenset(ALL_SCOPES)
MARKER = "MARKER-7c1e-dump-contents"
BOOT_A, BOOT_B, BOOT_C, BOOT_D = ("a" * 32, "b" * 32, "c" * 32, "d" * 32)


def policy_with(workspace: Path, crash: dict[str, Any] | None = None, *, windows: bool = False, **extra: Any):
    cfg: dict[str, Any] = {"filesystem": {"roots": [str(workspace)]}, **extra}
    if crash is not None:
        cfg["diagnostics"] = {"crash": crash}
    return load_policy(cfg, windows=windows)


@pytest.fixture
def supported(monkeypatch):
    monkeypatch.setattr(crashes, "supported", lambda policy: True)


def us(when: dt.datetime) -> str:
    return str(int(when.timestamp() * 1_000_000))


T0 = dt.datetime(2026, 12, 1, 8, 0, tzinfo=dt.UTC)


def kentry(message: str, at: dt.datetime, **fields: Any) -> dict[str, Any]:
    return {"__REALTIME_TIMESTAMP": us(at), "MESSAGE": message, "_TRANSPORT": "kernel", "SYSLOG_IDENTIFIER": "kernel",
            "PRIORITY": "3", **fields}


OOPS = [
    "BUG: kernel NULL pointer dereference, address: 0000000000000008",
    "#PF: supervisor read access in kernel mode",
    f"CPU: 3 PID: 4242 Comm: worker Tainted: G O 6.8.0 #1 {MARKER}",
    "RIP: 0010:nvidia_frobnicate+0x1a/0x80 [nvidia]",
    "Call Trace:",
    " <TASK>",
    " ? show_regs+0x60/0x70",
    " nvidia_frobnicate+0x1a/0x80 [nvidia]",
    " nv_ioctl+0x2b4/0x3c0 [nvidia]",
    " __x64_sys_ioctl+0x95/0xd0",
    " do_syscall_64+0x5b/0x110",
    " </TASK>",
    "---[ end trace 0000000000000000 ]---",
]


def oops_entries(start: dt.datetime) -> list[dict[str, Any]]:
    return [kentry(m, start + dt.timedelta(milliseconds=i)) for i, m in enumerate(OOPS)]


# ------------------------------------------------------------------ scopes and policy


def test_scopes_follow_the_addendum_and_add_nothing_new():
    assert required_scopes(REBOOT_HISTORY_TOOL, {}) == (SCOPE_READ,)
    for tool in CRASH_LOG_TOOLS:
        assert required_scopes(tool, {}) == (SCOPE_LOGS_READ,)
    assert "diagnostics:crash" not in ALL_SCOPES  # arrives with analyze_crash_dump (milestone 1.7b)
    assert "analyze_crash_dump" not in dispatch.ENGINE_TOOLS
    # logs:read is not in an upgraded device's default ceiling, so the three log tools need the owner's say.
    assert SCOPE_LOGS_READ not in load_host_scopes(None) and SCOPE_LOGS_READ not in LEGACY_SCOPES


def test_host_checks_the_crash_tools_scopes():
    for tool in CRASH_LOG_TOOLS:
        with pytest.raises(Exception, match="missing logs:read"):
            host_authorize(tool, {}, ceiling=EVERY, authorized=(SCOPE_READ,))
        assert host_authorize(tool, {}, ceiling=EVERY, authorized=(SCOPE_LOGS_READ,)) == {}
    assert host_authorize(REBOOT_HISTORY_TOOL, {}, ceiling=EVERY, authorized=(SCOPE_READ,)) == {}


def test_tools_are_off_until_enabled_and_absent_where_unsupported(workspace, supported, monkeypatch):
    """Acceptance 1: with the policy absent or enabled: false, no tool is advertised."""
    for windows in (False, True):
        assert not CRASH_TOOLS & available_tools(policy_with(workspace, None, windows=windows))
        assert not CRASH_TOOLS & available_tools(policy_with(workspace, {"enabled": False}, windows=windows))
        assert CRASH_TOOLS <= available_tools(policy_with(workspace, {"enabled": True}, windows=windows))
    monkeypatch.setattr(crashes, "supported", lambda policy: False)
    assert not CRASH_TOOLS & available_tools(policy_with(workspace, {"enabled": True}))


@pytest.mark.parametrize("tool, args", [
    ("get_reboot_history", {}), ("list_system_crashes", {}), ("get_crash_details", {"id": f"lnx-{BOOT_A}-1"}),
    ("get_system_reliability", {}),
])
def test_disabled_tools_refuse_even_when_called_directly(workspace, supported, tool, args):
    with pytest.raises(CrashDenied, match="diagnostics.crash.enabled"):
        getattr(crashes, tool)(policy_with(workspace, {"enabled": False}), *args.values())


@pytest.mark.parametrize("bad, message", [
    ({"enabled": True, "allow_external_upload": True}, "never uploaded"),
    ({"dump_analysis": True}, "needs diagnostics.crash.enabled"),
    ({"enabled": True, "dump_analysis": True}, "milestone 1.7b"),
    ({"enabled": True, "allow_full_memory_dumps": True}, "milestone 1.7b"),
    ({"enabled": True, "symbol_sources": ["https://msdl.microsoft.com/download/symbols"]}, "milestone 1.7b"),
    ({"enabled": "yes"}, "true or false"),
    ({"enabled": True, "upload_to": "x"}, "unknown setting"),
])
def test_settings_are_validated_and_dump_analysis_settings_wait_for_1_7b(workspace, bad, message):
    """Acceptance 8 (configuration): allow_external_upload: true is an error."""
    with pytest.raises(PolicyError, match=message):
        policy_with(workspace, bad)
    with pytest.raises(PolicyError, match="unknown setting"):
        load_policy({"filesystem": {"roots": [str(workspace)]}, "diagnostics": {"memory": {}}})
    assert policy_with(workspace, {"enabled": True, "allow_external_upload": False}).crash.enabled


def test_hardware_discovery_is_independent_of_crash_diagnostics(workspace, supported):
    """Acceptance 19: device problem codes stay with list_hardware under hardware.discover."""
    policy = policy_with(workspace, {"enabled": True}, hardware={"discover": False})
    tools = available_tools(policy)
    assert "list_hardware" not in tools and CRASH_TOOLS <= tools


# ------------------------------------------------------------------ findings


def test_findings_never_confirm_from_correlation():
    """Acceptance 12."""
    module = CrashRecord("x", None, "oops", code={"class": "null_pointer_dereference"},
                         module={"name": "nvidia", "function": "f"})
    corrected_nearby = CrashRecord("x", None, "bugcheck", code={"value": 0x9F},
                                   hardware=[{"component": "memory", "error_type": "edac", "corrected": True}])
    uncorrected_nearby = CrashRecord("x", None, "bugcheck", code={"value": 0xD1},
                                     hardware=[{"component": "memory", "error_type": "whea_46", "corrected": False}])
    for record in (module, corrected_nearby, uncorrected_nearby):
        assert all(f["confidence"] != "confirmed" for f in findings(record))
    assert findings(module) == [{"confidence": "suspected", "reason": "faulting_module", "based_on": ["module", "stack"],
                                 "module": "nvidia"}]
    assert findings(corrected_nearby)[0]["reason"] == "hardware_error_near_crash"
    # The system's own report of an uncorrectable hardware error is conclusive.
    assert findings(CrashRecord("x", None, "bugcheck", code={"value": 0x124}))[0]["confidence"] == "confirmed"
    mce_panic = CrashRecord("x", None, "panic", code={"class": "machine_check"},
                            hardware=[{"component": "cpu0", "error_type": "machine_check", "corrected": False}])
    assert findings(mce_panic)[0] == {"confidence": "confirmed", "reason": "hardware_error", "based_on": ["code", "hardware"]}
    # A machine-check panic without an uncorrected record is not confirmed.
    assert findings(CrashRecord("x", None, "panic", code={"class": "machine_check"}))[0]["confidence"] == "insufficient_evidence"
    assert findings(CrashRecord("x", None, "bugcheck", code={"value": 0x9F}))[0]["reason"] == "dump_analysis_needed"
    for record in (module, corrected_nearby, mce_panic, CrashRecord("x", None, "hang")):
        for finding in findings(record):
            assert finding["confidence"] in crashes.CONFIDENCE and finding["reason"] in crashes.REASONS


# ------------------------------------------------------------------ Linux kernel-log parsing


@pytest.mark.parametrize("line, expected", [
    ("Kernel panic - not syncing: Fatal machine check", ("panic", "machine_check")),
    ("Kernel panic - not syncing: Attempted to kill init! exitcode=0x0000000b", ("panic", "init_killed")),
    ("Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)", ("panic", "root_fs_mount_failed")),
    ("watchdog: BUG: soft lockup - CPU#2 stuck for 22s! [kworker:12]", ("hang", "soft_lockup")),
    ("INFO: task jbd2/sda1-8:300 blocked for more than 120 seconds.", ("hang", "hung_task")),
    ("BUG: kernel NULL pointer dereference, address: 0000000000000008", ("oops", "null_pointer_dereference")),
    ("general protection fault, probably for non-canonical address", ("oops", "general_protection_fault")),
    ("mce: [Hardware Error]: Machine check events logged", None),  # corrected: a hardware record, not a crash
    ("Machine Check Exception: 4 Bank 5: be00000000800400", ("mce", "machine_check")),
    ("eth0: link up", None),
])
def test_kernel_lines_are_classified(line, expected):
    assert classify_line(line) == expected


def test_an_oops_gives_module_and_stack_and_nothing_else(workspace):
    entries = [kentry("eth0: link up", T0), *oops_entries(T0 + dt.timedelta(minutes=5)),
               kentry("EDAC MC0: 1 CE memory read error on CPU_SrcID#0", T0 + dt.timedelta(minutes=6)),
               kentry("unrelated later line", T0 + dt.timedelta(minutes=30))]
    (crash,) = kernel_crashes(BOOT_A, entries, Classification.for_policy(policy_with(workspace, {"enabled": True})))
    details = crash.record.details()
    assert details["crash"]["type"] == "oops" and details["code"] == {"class": "null_pointer_dereference"}
    assert details["module"] == {"name": "nvidia", "function": "nvidia_frobnicate"}
    assert details["stack"] == ["nvidia!nvidia_frobnicate+0x1a", "nvidia!nv_ioctl+0x2b4", "vmlinux!__x64_sys_ioctl+0x95",
                                "vmlinux!do_syscall_64+0x5b"]  # the "?" frame is left out
    assert details["hardware"] == [{"component": "memory", "error_type": "edac", "corrected": True}]
    assert {f["reason"] for f in details["findings"]} == {"hardware_error_near_crash", "faulting_module"}
    assert MARKER not in json.dumps(details)  # free text from the log is never passed through
    assert crash.record.id == f"lnx-{BOOT_A}-{us(T0 + dt.timedelta(minutes=5))}"


def test_security_entries_never_feed_crash_records(workspace):
    sneaky = kentry("Kernel panic - not syncing: from sudo", T0, SYSLOG_IDENTIFIER="sudo", _TRANSPORT="syslog",
                    SYSLOG_FACILITY="10")
    assert not kernel_crashes(BOOT_A, [sneaky], Classification.for_policy(policy_with(workspace, {"enabled": True})))


def test_the_stack_is_bounded(workspace):
    lines = ["BUG: kernel NULL pointer dereference", "Call Trace:"] + [f" f{i}+0x1/0x2" for i in range(100)]
    entries = [kentry(m, T0 + dt.timedelta(milliseconds=i)) for i, m in enumerate(lines)]
    (crash,) = kernel_crashes(BOOT_A, entries, Classification.for_policy(policy_with(workspace, {"enabled": True})))
    assert len(crash.record.details()["stack"]) == crashes.MAX_FRAMES


# ------------------------------------------------------------------ Linux tools through a fake journal


class FakeJournal:
    def __init__(self, boots: list[Boot], kernel: dict[str, list], full: dict[str, list]) -> None:
        self._boots, self.kernel, self.full = boots, kernel, full
        self.calls: list[tuple] = []

    def boots(self, deadline):
        return list(self._boots)

    def entries(self, boot, deadline, *, kernel, tail=None, priority=None, head=None):
        self.calls.append((boot, kernel, tail, priority))
        rows = (self.kernel if kernel else self.full).get(boot, [])
        if priority is not None:
            rows = [r for r in rows if int(r.get("PRIORITY", "6")) <= priority]
        return rows[-tail:] if tail else list(rows)


def linux_world():
    day = dt.timedelta(days=1)
    boots = [Boot(BOOT_A, T0, T0 + dt.timedelta(hours=5)), Boot(BOOT_B, T0 + day, T0 + day + dt.timedelta(hours=2)),
             Boot(BOOT_C, T0 + 2 * day, T0 + 2 * day + dt.timedelta(hours=1)),
             Boot(BOOT_D, T0 + 3 * day, T0 + 3 * day + dt.timedelta(minutes=10))]
    full = {
        BOOT_A: [kentry("Journal stopped", T0 + dt.timedelta(hours=5), SYSLOG_IDENTIFIER="systemd-journald",
                        _TRANSPORT="driver")],
        BOOT_B: [kentry("eth0: link up", T0 + day)],
        BOOT_C: [kentry("Failed to start backup.service - Nightly backup.", T0 + 2 * day, SYSLOG_IDENTIFIER="systemd",
                        _COMM="systemd", UNIT="backup.service", _TRANSPORT="journal"),
                 kentry("Accepted password for root", T0 + 2 * day, SYSLOG_IDENTIFIER="sshd", SYSLOG_FACILITY="4")],
    }
    kernel = {
        BOOT_B: [*oops_entries(T0 + day + dt.timedelta(hours=1)),
                 kentry("Kernel panic - not syncing: Fatal exception", T0 + day + dt.timedelta(hours=2), PRIORITY="0")],
        BOOT_C: [kentry("watchdog: BUG: soft lockup - CPU#0 stuck for 23s!", T0 + 2 * day + dt.timedelta(minutes=5))],
    }
    return FakeJournal(boots, kernel, full)


def test_linux_reboot_history_kinds_and_nothing_about_who(workspace, supported, monkeypatch):
    journal = linux_world()
    monkeypatch.setattr(crashes, "_journal", lambda: journal)
    result = crashes.get_reboot_history(policy_with(workspace, {"enabled": True}))
    assert [b["kind"] for b in result["boots"]] == ["running", "unexpected", "crash", "clean"]
    assert result["boots"][-1] == {"time": "2026-12-01T08:00:00Z", "ended": "2026-12-01T13:00:00Z", "kind": "clean",
                                   "uptime_seconds": 5 * 3600}
    for boot in result["boots"]:
        assert set(boot) == {"time", "ended", "kind", "uptime_seconds"}
    assert crashes.get_reboot_history(policy_with(workspace, {"enabled": True}), 2)["count"] == 2


def test_linux_lists_crashes_and_details_share_one_field_set(workspace, supported, monkeypatch):
    journal = linux_world()
    monkeypatch.setattr(crashes, "_journal", lambda: journal)
    monkeypatch.setattr(crashes, "PSTORE_DIR", workspace / "no-pstore")
    monkeypatch.setattr(crashes, "KDUMP_DIR", workspace / "no-crash")
    policy = policy_with(workspace, {"enabled": True})
    listed = crashes.list_system_crashes(policy)
    assert [c["type"] for c in listed["crashes"]] == ["hang", "panic", "oops"]
    panic_id = listed["crashes"][1]["id"]
    details = crashes.get_crash_details(policy, panic_id)
    assert details["code"] == {"class": "fatal_exception"}
    assert set(details) == {"crash", "code", "parameters", "module", "stack", "hardware", "findings"}
    with pytest.raises(LogError, match="No crash"):
        crashes.get_crash_details(policy, f"lnx-{BOOT_A}-123")


@pytest.mark.parametrize("bad", [
    "/var/crash/vmcore", "..\\..\\x", "dump-abc", "lnx-xyz-1", f"lnx-{BOOT_A}-1;rm", "win-5", "", "x" * 200, 5,
])
def test_only_ids_from_the_listing_shape_are_accepted(workspace, supported, monkeypatch, bad):
    """Acceptance 9 (for crash ids): paths and foreign ids are refused before anything is read."""
    journal = linux_world()
    monkeypatch.setattr(crashes, "_journal", lambda: journal)
    with pytest.raises(CrashDenied):
        crashes.get_crash_details(policy_with(workspace, {"enabled": True}), bad)
    assert not journal.calls


def test_pstore_records_and_their_limits(workspace, supported, monkeypatch, tmp_path):
    pstore = tmp_path / "pstore"
    pstore.mkdir()
    (pstore / "dmesg-ramoops-0").write_text("Panic#1 Part1\n<0>Kernel panic - not syncing: Fatal exception\n"
                                            "Call Trace:\n f1+0x1/0x2 [mymod]\n", encoding="utf-8")
    (pstore / "console-ramoops-0").write_text("user console " + MARKER, encoding="utf-8")
    if os.name != "nt":
        (pstore / "dmesg-link").symlink_to(pstore / "dmesg-ramoops-0")
    monkeypatch.setattr(crashes, "PSTORE_DIR", pstore)
    monkeypatch.setattr(crashes, "KDUMP_DIR", tmp_path / "none")
    monkeypatch.setattr(crashes, "_journal", lambda: FakeJournal([], {}, {}))
    policy = policy_with(workspace, {"enabled": True})
    listed = crashes.list_system_crashes(policy)
    assert [c["id"] for c in listed["crashes"]] == ["pstore-dmesg-ramoops-0"]
    details = crashes.get_crash_details(policy, "pstore-dmesg-ramoops-0")
    assert details["crash"]["type"] == "panic" and details["stack"] == ["mymod!f1+0x1"]
    assert MARKER not in json.dumps(listed)


def test_dumps_are_listed_without_being_opened(workspace, supported, monkeypatch, tmp_path):
    """Acceptance 5: no logs:read tool opens a dump; links and hard links are not offered."""
    crash_dir = tmp_path / "crash"
    (crash_dir / "202612010800").mkdir(parents=True)
    vmcore = crash_dir / "202612010800" / "vmcore"
    vmcore.write_text(MARKER * 100, encoding="utf-8")
    (crash_dir / "202612010800" / "vmcore-dmesg.txt").write_text(MARKER, encoding="utf-8")
    (crash_dir / "app.crash").write_text(MARKER, encoding="utf-8")  # a user-space report: never a dump here
    if os.name != "nt":
        # Each named exactly like a real dump, so only the link checks keep them out.
        (crash_dir / "202612020800").mkdir()
        (crash_dir / "202612020800" / "vmcore").symlink_to(vmcore)
        (crash_dir / "202612030800").mkdir()
        os.link(vmcore, crash_dir / "202612030800" / "vmcore")
        vmcore.chmod(0)  # unreadable: listing must not need to open it
    monkeypatch.setattr(crashes, "KDUMP_DIR", crash_dir)
    monkeypatch.setattr(crashes, "PSTORE_DIR", tmp_path / "none")
    monkeypatch.setattr(crashes, "_journal", lambda: FakeJournal([], {}, {}))
    opened: list[str] = []
    real_open = os.open

    def spy(path, *args, **kwargs):
        opened.append(str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy)
    try:
        listed = crashes.list_system_crashes(policy_with(workspace, {"enabled": True}))
    finally:
        if os.name != "nt":
            vmcore.chmod(0o600)
    dumps = listed["dumps"]
    if os.name != "nt":
        assert dumps == []  # a symlink, and a file with a second hard link, are never offered
    assert not any("crash" in p for p in opened)
    assert MARKER not in json.dumps(listed)


@posix_only
def test_a_plain_kdump_is_listed_by_stat(workspace, supported, monkeypatch, tmp_path):
    crash_dir = tmp_path / "crash"
    (crash_dir / "1").mkdir(parents=True)
    (crash_dir / "1" / "vmcore").write_bytes(b"x" * 1000)
    monkeypatch.setattr(crashes, "KDUMP_DIR", crash_dir)
    (dump,) = crashes.linux_dumps()
    assert dump["kind"] == "kdump" and dump["size"] == 1000 and dump["id"].startswith("dump-")
    assert str(crash_dir) not in json.dumps(dump)  # ids are opaque, never paths


def test_linux_reliability(workspace, supported, monkeypatch, tmp_path):
    journal = linux_world()
    monkeypatch.setattr(crashes, "_journal", lambda: journal)
    edac = tmp_path / "edac"
    for mc, ce, ue in (("mc0", 3, 0), ("mc1", 1, 2)):
        (edac / mc).mkdir(parents=True)
        (edac / mc / "ce_count").write_text(f"{ce}\n")
        (edac / mc / "ue_count").write_text(f"{ue}\n")
    monkeypatch.setattr(crashes, "EDAC_DIR", edac)
    monkeypatch.setattr(crashes.dt, "datetime", _Frozen)
    result = crashes.get_system_reliability(policy_with(workspace, {"enabled": True}), days=30)
    assert result["crashes"] == {"panic": 1, "oops": 1, "mce": 0, "hang": 1}
    assert result["memory_errors"] == {"corrected": 4, "uncorrected": 2}
    assert result["failed_units_previous_boot"] == ["backup.service"]
    assert "Accepted" not in json.dumps(result)


class _Frozen(dt.datetime):
    @classmethod
    def now(cls, tz=None):
        return dt.datetime(2026, 12, 5, tzinfo=dt.UTC)


# ------------------------------------------------------------------ Windows, through fake events


def wevent(record_id: int, provider: str, event_id: int, at: dt.datetime, message: str = "", **data: str) -> dict[str, Any]:
    return {"record_id": record_id, "provider": provider, "event_id": event_id, "level": 2,
            "time": at.strftime("%Y-%m-%dT%H:%M:%S.1234567Z"), "message": message, "data": data}


class FakeEvents:
    def __init__(self, events: list[dict[str, Any]]) -> None:
        self.all = events
        self.queries: list[tuple[str, tuple]] = []

    def events(self, xpath, deadline, *, data=()):
        self.queries.append((xpath, data))
        import re

        wanted_ids = {int(i) for i in re.findall(r"EventID=(\d+)", xpath)}
        record = re.search(r"EventRecordID=(\d+)", xpath)
        providers = set(re.findall(r"Provider\[@Name='([^']+)'\]", xpath))
        rows = []
        for e in sorted(self.all, key=lambda e: e["time"], reverse=True):
            if record:
                if e["record_id"] == int(record.group(1)):
                    rows.append(e)
                continue
            if providers and e["provider"] not in providers:
                continue
            if wanted_ids and e["event_id"] not in wanted_ids and e["provider"] != crashes.WHEA:
                continue
            rows.append({**e, "data": {k: v for k, v in e["data"].items() if k in data}})
        yield from rows


def windows_world() -> FakeEvents:
    h = dt.timedelta(hours=1)
    return FakeEvents([
        wevent(1, "EventLog", 6005, T0),
        wevent(2, "User32", 1074, T0 + 3 * h, "The process C:\\Windows\\system32\\shutdown.exe (PC) has initiated the "
               f"restart on behalf of user CORP\\alice for the following reason: {MARKER}", param6="CORP\\alice"),
        wevent(3, "EventLog", 6006, T0 + 3 * h),
        wevent(4, "EventLog", 6005, T0 + 4 * h),
        wevent(5, crashes.WHEA, 19, T0 + 5 * h),
        wevent(6, "Microsoft-Windows-Kernel-Power", 41, T0 + 6 * h, BugcheckCode="159", BugcheckParameter1="3",
               BugcheckParameter2="0", BugcheckParameter3="0", BugcheckParameter4="0"),
        wevent(7, "EventLog", 6005, T0 + 6 * h + dt.timedelta(minutes=1)),
        wevent(8, crashes.WER, 1001, T0 + 6 * h + dt.timedelta(minutes=2),
               "The computer has rebooted from a bugcheck.",
               param1="0x0000009f (0x0000000000000003, 0xffffb90b, 0xfffff8070, 0xffffb90b1)", param2=MARKER),
        wevent(9, "Microsoft-Windows-Kernel-Power", 41, T0 + 9 * h, BugcheckCode="0"),
        wevent(10, "EventLog", 6005, T0 + 9 * h + dt.timedelta(minutes=1)),
        wevent(11, "EventLog", 6008, T0 + 12 * h),
        wevent(12, "EventLog", 6005, T0 + 12 * h),
        wevent(13, "Microsoft-Windows-Kernel-PnP", 219, T0 + 13 * h, "The driver \\Driver\\WUDFRd failed to load"),
        wevent(14, "Microsoft-Windows-WindowsUpdateClient", 20, T0 + 13 * h, updateTitle="2026-11 Cumulative Update"),
    ])


@pytest.fixture
def windows(monkeypatch, supported):
    events = windows_world()
    monkeypatch.setattr(crashes, "_events", lambda: events)
    monkeypatch.setattr(crashes, "_windows_dir", lambda: Path("/nonexistent-windows"))
    return events


def test_windows_reboot_history_never_reads_who_initiated_a_shutdown(workspace, windows):
    """Acceptance 13."""
    result = crashes.get_reboot_history(policy_with(workspace, {"enabled": True}, windows=True))
    assert [b["kind"] for b in result["boots"]] == ["running", "unexpected", "power_loss", "crash", "clean"]
    assert result["boots"][-1]["uptime_seconds"] == 3 * 3600
    text = json.dumps(result)
    assert "alice" not in text and MARKER not in text and "shutdown.exe" not in text
    for xpath, data in windows.queries:
        assert "1074" not in xpath
        assert not {"param6", "param2"} & set(data)


def test_windows_bug_checks_and_details(workspace, windows):
    policy = policy_with(workspace, {"enabled": True}, windows=True)
    listed = crashes.list_system_crashes(policy)
    (crash,) = listed["crashes"]  # Kernel-Power 41 and WER 1001 for one bug check are one crash
    assert crash["type"] == "bugcheck" and crash["code"]["name"] == "DRIVER_POWER_STATE_FAILURE"
    details = crashes.get_crash_details(policy, crash["id"])
    assert set(details) == {"crash", "code", "parameters", "module", "stack", "hardware", "findings"}
    assert details["code"]["hex"] == "0x0000009F" and len(details["parameters"]) == 4
    assert details["hardware"] == [{"component": "processor", "error_type": "whea_19", "corrected": True}]
    assert details["findings"][0]["confidence"] == "suspected"
    assert MARKER not in json.dumps([listed, details])
    with pytest.raises(LogError, match="No crash"):
        crashes.get_crash_details(policy, "win-9")  # a Kernel-Power 41 without a bug check is not a crash
    with pytest.raises(CrashDenied):
        crashes.get_crash_details(policy, f"lnx-{BOOT_A}-1")


def test_windows_bugcheck_parsing():
    record = windows_bugcheck(wevent(8, crashes.WER, 1001, T0, "",
                                     param1="0x00000124 (0x0000000000000000, 0xffffa0, 0xbe000000, 0x800400)"))
    assert record.code == {"value": 0x124, "hex": "0x00000124", "name": "WHEA_UNCORRECTABLE_ERROR"}
    assert findings(record)[0] == {"confidence": "confirmed", "reason": "hardware_error", "based_on": ["code"]}
    assert windows_bugcheck(wevent(9, crashes.WER, 1001, T0, "no code here")) is None
    assert windows_bugcheck(wevent(9, "Other", 1001, T0, "", param1="0x0000009f (0x1, 0x2, 0x3, 0x4)")) is None


def test_windows_reliability(workspace, windows, monkeypatch):
    monkeypatch.setattr(crashes.dt, "datetime", _Frozen)
    result = crashes.get_system_reliability(policy_with(workspace, {"enabled": True}, windows=True), days=30)
    assert result["bugchecks"] == 1 and result["kernel_power_41"] == 2 and result["unexpected_shutdowns"] == 1
    assert result["hardware_errors_corrected"] == 1 and result["driver_load_failures"] == 1
    assert result["failed_drivers"] == ["WUDFRd"] and result["failed_updates"] == ["2026-11 Cumulative Update"]
    assert "problem" not in json.dumps(result).lower()  # no device problem codes (acceptance 19)


def test_both_platforms_report_one_field_set(workspace, windows, monkeypatch):
    """Acceptance 14."""
    win = crashes.get_crash_details(policy_with(workspace, {"enabled": True}, windows=True), "win-8")
    journal = linux_world()
    monkeypatch.setattr(crashes, "_journal", lambda: journal)
    policy = policy_with(workspace, {"enabled": True})
    lnx_id = f"lnx-{BOOT_B}-{us(T0 + dt.timedelta(days=1, hours=2))}"
    lnx = crashes.get_crash_details(policy, lnx_id)
    assert set(win) == set(lnx) and set(win["crash"]) == set(lnx["crash"]) == {"id", "time", "type"}


# ------------------------------------------------------------------ journalctl itself

FAKE = r'''#!{python}
import json, os, subprocess, sys, time
LOG = {log!r}
with open(LOG, "a") as fh:
    fh.write(json.dumps({{"argv": sys.argv[1:], "path": os.environ.get("PATH")}}) + "\n")
if "--hang" in open({mode!r}).read():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    with open({pids!r}, "w") as fh:
        fh.write(f"{{os.getpid()}} {{child.pid}}")
    time.sleep(60)
if "--list-boots" in sys.argv:
    print(json.dumps([{{"index": 0, "boot_id": "{boot}", "first_entry": 1796000000000000, "last_entry": 1796003600000000}}]))
else:
    print(json.dumps({{"__REALTIME_TIMESTAMP": "1796000000000000", "MESSAGE": "Kernel panic - not syncing: Fatal exception",
                      "_TRANSPORT": "kernel", "PRIORITY": "0"}}))
'''


@pytest.fixture
def fake_journalctl(tmp_path, monkeypatch):
    log, mode, pids = tmp_path / "calls.jsonl", tmp_path / "mode", tmp_path / "pids"
    mode.write_text("")
    exe = tmp_path / "journalctl"
    exe.write_text(FAKE.format(python=sys.executable, log=str(log), mode=str(mode), pids=str(pids), boot=BOOT_A))
    exe.chmod(0o755)
    monkeypatch.setattr(logs, "JOURNALCTL_CANDIDATES", (str(exe),))
    monkeypatch.setattr(crashes.sys, "platform", "linux")

    class Fake:
        def calls(self):
            return [json.loads(line) for line in log.read_text().splitlines()]

        def hang(self):
            mode.write_text("--hang")

        def pids(self):
            return [int(p) for p in pids.read_text().split()]

    return Fake()


@posix_only
def test_journalctl_gets_fixed_flags_and_a_validated_boot(workspace, fake_journalctl, monkeypatch):
    monkeypatch.setattr(crashes, "PSTORE_DIR", workspace / "none")
    monkeypatch.setattr(crashes, "KDUMP_DIR", workspace / "none")
    listed = crashes.list_system_crashes(policy_with(workspace, {"enabled": True}))
    assert listed["crashes"][0]["type"] == "panic"
    calls = fake_journalctl.calls()
    assert calls[0]["argv"] == ["--no-pager", "--quiet", "--list-boots", "--output=json"]
    assert calls[1]["argv"] == ["--no-pager", "--quiet", "--output=json",
                                "--output-fields=" + ",".join(crashes.JOURNAL_FIELDS), f"--boot={BOOT_A}", "--dmesg"]
    for call in calls:
        assert call["path"] == logs._CHILD_ENV["PATH"]
        for forbidden in ("--file", "--directory", "--root", "--merge", "-D"):
            assert not any(a.startswith(forbidden) for a in call["argv"])
    with pytest.raises(LogError):
        crashes.Journalctl().entries("../../etc", Deadline(5), kernel=True)


@posix_only
def test_a_journal_read_past_its_deadline_ends_its_tree(workspace, fake_journalctl, monkeypatch):
    import psutil

    monkeypatch.setattr(crashes, "DEADLINE_SECONDS", 1.0)
    fake_journalctl.hang()
    started = time.monotonic()
    with pytest.raises(LogCancelled):
        crashes.get_reboot_history(policy_with(workspace, {"enabled": True}))
    assert time.monotonic() - started < 15
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and any(
        psutil.pid_exists(p) and psutil.Process(p).status() != "zombie" for p in fake_journalctl.pids()
    ):
        time.sleep(0.05)
    for pid in fake_journalctl.pids():
        assert not psutil.pid_exists(pid) or psutil.Process(pid).status() == "zombie"


def test_journal_fields_cover_the_classification():
    """Every field the security classification reads is requested, or a rule would silently never match."""
    import inspect
    import re
    import textwrap

    source = textwrap.dedent(inspect.getsource(logs.is_security_entry))
    read = {n.value for n in ast.walk(ast.parse(source))
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.match(r"^_{0,2}[A-Z][A-Z0-9_]*$", n.value)}
    assert read <= set(crashes.JOURNAL_FIELDS)


def test_crashes_module_never_calls_subprocess_or_a_shell():
    tree = ast.parse(Path(crashes.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "subprocess":
            assert node.attr in {"DEVNULL", "PIPE", "TimeoutExpired"}, node.attr
        if isinstance(node, ast.keyword) and node.arg == "shell":
            pytest.fail("shell=")


# ------------------------------------------------------------------ gateway and device


def test_gateway_lists_by_scope_and_the_device_refuses_without_logs_read(tmp_path, workspace, monkeypatch):
    """Acceptance 3 (the logs:read part) and 4 (the engine's own check)."""
    from test_host_authorization import raw_call
    from test_remote import DEVICE, connected_agent, gateway

    monkeypatch.setattr(crashes, "supported", lambda policy: True)
    monkeypatch.setattr(crashes, "_journal", lambda: FakeJournal([Boot(BOOT_A, T0, T0)], {}, {}))
    monkeypatch.setattr(crashes, "_events", lambda: FakeEvents([]))
    monkeypatch.setattr(crashes, "PSTORE_DIR", tmp_path / "none")
    monkeypatch.setattr(crashes, "KDUMP_DIR", tmp_path / "none")
    monkeypatch.setattr(crashes, "_windows_dir", lambda: tmp_path / "none")

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=list(ALL_SCOPES), diagnostics={"crash": {"enabled": True}}
        ):
            offered = set(gw.hub.connection(DEVICE).tools)
            denied = await raw_call(gw, "list_system_crashes", {}, scopes=[SCOPE_READ])
            allowed = await raw_call(gw, "list_system_crashes", {}, scopes=[SCOPE_LOGS_READ])
            history = await raw_call(gw, "get_reboot_history", {}, scopes=[SCOPE_READ])
            return offered, denied, allowed, history

    offered, denied, allowed, history = asyncio.run(scenario())
    assert CRASH_TOOLS <= offered
    assert denied["ok"] is False and "logs:read" in denied["error"]["message"]
    assert allowed["ok"] is True and history["ok"] is True


def test_a_device_with_the_default_ceiling_offers_only_reboot_history(tmp_path, workspace, monkeypatch):
    from test_remote import DEVICE, connected_agent, gateway

    monkeypatch.setattr(crashes, "supported", lambda policy: True)

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw,
                                                            diagnostics={"crash": {"enabled": True}}):
            return set(gw.hub.connection(DEVICE).tools)

    offered = asyncio.run(scenario())
    assert REBOOT_HISTORY_TOOL in offered and not CRASH_LOG_TOOLS & offered


@windows_only
def test_windows_reads_the_real_system_log(workspace):  # pragma: no cover - Windows
    policy = policy_with(workspace, {"enabled": True}, windows=True)
    history = crashes.get_reboot_history(policy, 5)
    assert history["boots"] and history["boots"][0]["kind"] == "running"
    for boot in history["boots"]:
        assert set(boot) == {"time", "ended", "kind", "uptime_seconds"}
    listed = crashes.list_system_crashes(policy)
    assert set(listed) == {"crashes", "dumps", "note"}
    reliability = crashes.get_system_reliability(policy, 30)
    assert reliability["days"] == 30 and isinstance(reliability["bugchecks"], int)
