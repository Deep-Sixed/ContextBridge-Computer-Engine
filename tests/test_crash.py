"""Crash and reliability records (milestone 1.7a; docs/phase-1-crash-diagnostics-addendum.md)."""

from __future__ import annotations

import json
import os
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from contextbridge.computer import crash
from contextbridge.computer.authz import tool_scopes
from contextbridge.computer.crash import CrashDenied, CrashError
from contextbridge.computer.dispatch import (
    CRASH_LOG_TOOLS,
    CRASH_READ_TOOL,
    CRASH_TOOLS,
    Engine,
    available_tools,
)
from contextbridge.computer.policy import PolicyError, load_policy
from contextbridge.computer.scopes import ALL_SCOPES, SCOPE_LOGS_READ, SCOPE_READ

MARKER = "MARKER-7f3a-in-memory-secret"
BOOT = ["a" * 32, "b" * 32, "c" * 32, "d" * 32]  # newest first


def policy(*, windows=False, **crash_cfg):
    cfg = {"filesystem": {"roots": [str(Path.cwd())]}}
    if crash_cfg is not None:
        cfg["diagnostics"] = {"crash": {"enabled": True, **crash_cfg}}
    return load_policy(cfg, windows=windows)


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setattr(crash, "supported", lambda p: True)


# ------------------------------------------------------------------ policy, scopes, catalogue


@pytest.mark.parametrize("cfg, message", [
    ({"dump_analysis": True}, "needs diagnostics.crash.enabled"),
    ({"enabled": True, "allow_full_memory_dumps": True}, "needs dump_analysis"),
    ({"enabled": True, "allow_external_upload": True}, "reserved and must be false"),
    ({"enabled": True, "allow_external_upload": "no"}, "true or false"),
    ({"enabled": True, "symbol_sources": ["https://msdl.microsoft.com/download/symbols"]}, "not a local directory"),
    ({"enabled": True, "symbol_sources": ["http://msdl.microsoft.com/download/symbols"]}, "not a local directory"),
    ({"enabled": True, "symbol_sources": ["ftp://x"]}, "not a local directory"),
    ({"enabled": True, "symbol_sources": ["symbols"]}, "not a local directory"),
    ({"enabled": True, "symbol_sources": ["\\\\server\\symbols"]}, "not a local directory"),
    ({"enabled": True, "symbol_sources": ["//server/symbols"]}, "not a local directory"),
    ({"enabled": True, "upload_to": "x"}, "unknown setting"),
])
def test_bad_crash_settings_fail_to_load(cfg, message):
    with pytest.raises(PolicyError, match=message):
        load_policy({"filesystem": {"roots": [str(Path.cwd())]}, "diagnostics": {"crash": cfg}})


def test_good_settings_load_and_everything_defaults_off():
    off = load_policy({"filesystem": {"roots": [str(Path.cwd())]}})
    assert off.crash.enabled is False and off.crash.dump_analysis is False
    full = load_policy({"filesystem": {"roots": [str(Path.cwd())]}, "diagnostics": {"crash": {
        "enabled": True, "dump_analysis": True, "allow_full_memory_dumps": True, "allow_external_upload": False,
        "symbol_sources": [str(Path.cwd())]}}})
    assert full.crash.symbol_sources == (str(Path.cwd()),)


def test_scopes_and_catalogue(monkeypatch):
    assert tool_scopes(CRASH_READ_TOOL) == (SCOPE_READ,)
    assert all(tool_scopes(t) == (SCOPE_LOGS_READ,) for t in CRASH_LOG_TOOLS)
    assert "diagnostics:crash" in ALL_SCOPES  # added with analyze_crash_dump (1.7b)
    monkeypatch.setattr(crash, "supported", lambda p: True)
    assert not CRASH_TOOLS & available_tools(load_policy({"filesystem": {"roots": [str(Path.cwd())]}}))
    assert not CRASH_TOOLS & available_tools(load_policy({"filesystem": {"roots": [str(Path.cwd())]},
                                                          "diagnostics": {"crash": {"enabled": False}}}))
    readers = CRASH_TOOLS - {"analyze_crash_dump"}
    assert readers <= available_tools(policy()) and "analyze_crash_dump" not in available_tools(policy())
    monkeypatch.setattr(crash, "supported", lambda p: False)
    assert not CRASH_TOOLS & available_tools(policy())
    with pytest.raises(CrashDenied, match="not enabled"):
        crash.get_reboot_history(load_policy({"filesystem": {"roots": [str(Path.cwd())]}}))


def test_no_crash_tool_returns_device_problem_codes():
    assert "list_hardware" not in CRASH_TOOLS
    assert not {"problem", "problems_only", "instance_id"} & set(crash.__dict__)


# ------------------------------------------------------------------ Windows


def event(provider, eid, time, *, record=1, message="", level=2):
    return {"provider": provider, "event_id": eid, "time": time, "record_id": record, "message": message, "level": level}


EVENTLOG, POWER, WER, WHEA = ("EventLog", "Microsoft-Windows-Kernel-Power",
                              "Microsoft-Windows-WER-SystemErrorReporting", "Microsoft-Windows-WHEA-Logger")
BUGCHECK = ("The computer has rebooted from a bugcheck.  The bugcheck was: 0x0000009f (0x0000000000000003, "
            "0xffffc4864a4f1060, 0xfffff8033c4fdb40, 0xffffc4864ad05010). A dump was saved in: "
            f"C:\\Windows\\MEMORY.DMP. Report Id: x. User {MARKER}")


@pytest.fixture
def windows_log(monkeypatch, on):
    events: list[dict[str, Any]] = []
    queries: list[str] = []

    def fake(xpath, deadline, *, limit):
        queries.append(xpath)
        if "EventRecordID=" in xpath:
            wanted = int(xpath.split("EventRecordID=")[1].split("]")[0])
            return [e for e in events if e["record_id"] == wanted][:limit]
        if "WHEA" in xpath and "Provider[@Name='Microsoft-Windows-WHEA-Logger']" in xpath:
            return [e for e in events if e["provider"] == WHEA][:limit]
        if "EventID=1001" in xpath and "Kernel-Power" in xpath and "6005" not in xpath:
            return newest([e for e in events if e["provider"] in (POWER, WER)])[:limit]
        return newest(events)[:limit]

    def newest(items):
        return sorted(items, key=lambda e: e["time"], reverse=True)  # the Event Log API reads newest first

    monkeypatch.setattr(crash, "windows_events", fake)
    return events


def test_windows_reboots_say_how_each_run_ended_and_never_who(windows_log):
    windows_log += [
        event(EVENTLOG, 6005, "2026-12-01T08:00:00.0000000Z"),
        event(EVENTLOG, 6006, "2026-12-01T20:00:00.0000000Z", message=f"shutdown by {MARKER}"),
        event(EVENTLOG, 6005, "2026-12-02T08:00:00.0000000Z"),
        event(POWER, 41, "2026-12-02T09:00:05.0000000Z"),
        event(EVENTLOG, 6008, "2026-12-02T09:00:06.0000000Z"),
        event(EVENTLOG, 6005, "2026-12-02T09:00:00.0000000Z"),
        event(WER, 1001, "2026-12-03T10:00:30.0000000Z", message=BUGCHECK),
        event(EVENTLOG, 6005, "2026-12-03T10:00:00.0000000Z"),
    ]
    result = crash.get_reboot_history(policy(windows=True))
    boots = result["boots"]
    assert [b.get("previous_run") for b in boots] == ["crash", "unexpected", "clean", None]
    assert boots[2]["previous_uptime_seconds"] == 12 * 3600
    assert MARKER not in json.dumps(result)
    assert all(set(b) <= {"time", "previous_run", "previous_uptime_seconds"} for b in boots)


def test_windows_crashes_list_codes_and_dumps_without_opening_them(windows_log, tmp_path, monkeypatch):
    windows_log += [event(WER, 1001, "2026-12-03T10:00:30Z", record=77, message=BUGCHECK),
                    event(POWER, 41, "2026-12-02T09:00:05Z", record=50)]
    minidump = tmp_path / "Minidump"
    minidump.mkdir()
    dump = minidump / "121025-1.dmp"
    dump.write_text(f"PAGEDU64 {MARKER}", encoding="utf-8")
    if os.name != "nt":
        dump.chmod(0)  # listing must not need to open it
        (tmp_path / "elsewhere.dmp").write_text("outside the dump folder", encoding="utf-8")
        (minidump / "link.dmp").symlink_to(tmp_path / "elsewhere.dmp")  # a link to a real file is still skipped
    monkeypatch.setattr(crash, "WINDOWS_DUMPS", (("minidump", minidump, "*.dmp"), ("memory", tmp_path, "MEMORY.DMP")))
    result = crash.list_system_crashes(policy(windows=True))
    assert result["crashes"][0] == {"id": "w-77", "time": "2026-12-03T10:00:30Z", "type": "bugcheck",
                                    "code": {"value": "0x0000009F", "name": "DRIVER_POWER_STATE_FAILURE"}}
    assert result["crashes"][1]["type"] == "unexpected_reboot"
    assert [d["name"] for d in result["dumps"]] == ["121025-1.dmp"]
    assert result["dumps"][0]["location"] == "minidump" and result["dumps"][0]["id"].startswith("d-")
    assert MARKER not in json.dumps(result)


def test_windows_details_parse_the_bugcheck_and_nearby_hardware_errors(windows_log):
    windows_log += [
        event(WER, 1001, "2026-12-03T10:00:30Z", record=77, message=BUGCHECK),
        event(WHEA, 18, "2026-12-03T09:59:00Z", level=2,
              message=f"A fatal hardware error has occurred.\r\nComponent: Processor Core\r\nError Source: Machine Check Exception\r\n{MARKER}"),
    ]
    details = crash.get_crash_details(policy(windows=True), "w-77")
    assert details["code"] == {"value": "0x0000009F", "name": "DRIVER_POWER_STATE_FAILURE"}
    assert details["parameters"] == ["0x0000000000000003", "0xffffc4864a4f1060", "0xfffff8033c4fdb40", "0xffffc4864ad05010"]
    assert details["hardware"] == [{"time": "2026-12-03T09:59:00Z", "event_id": 18, "corrected": False,
                                    "component": "Processor Core", "error_type": "Machine Check Exception"}]
    assert {f["confidence"] for f in details["findings"]} <= {"suspected", "insufficient_evidence"}
    assert MARKER not in json.dumps(details)


@pytest.mark.parametrize("bad", ["C:\\Windows\\MEMORY.DMP", "../etc", "w-12; drop", "w-", "x-1", "", 5, "w-" + "9" * 200])
def test_bad_crash_ids_are_refused(windows_log, bad):
    with pytest.raises(CrashDenied, match="crash id from list_system_crashes"):
        crash.get_crash_details(policy(windows=True), bad)


def test_ids_that_were_not_listed_and_dump_ids_are_refused(windows_log):
    with pytest.raises(CrashError, match="No crash"):
        crash.get_crash_details(policy(windows=True), "w-12345")
    with pytest.raises(CrashDenied, match="analyze_crash_dump"):
        crash.get_crash_details(policy(windows=True), "d-" + "a" * 24)


def test_windows_reliability_counts(windows_log):
    windows_log += [event(WER, 1001, "2026-12-03T10:00:30Z"), event(WHEA, 19, "2026-12-03T09:00:00Z", level=3)]
    counts = crash.get_system_reliability(policy(windows=True), days=30)["counts"]
    assert set(counts) == {"bugchecks", "unexpected_reboots", "hardware_errors", "driver_failures", "update_failures"}
    with pytest.raises(CrashDenied, match="days"):
        crash.get_system_reliability(policy(windows=True), days=0)


# ------------------------------------------------------------------ Linux


def k(message, **fields):
    return {"__REALTIME_TIMESTAMP": "1765440000000000", "MESSAGE": message, "SYSLOG_IDENTIFIER": "kernel",
            "_TRANSPORT": "kernel", **fields}


PANIC_LOG = [
    k("mce: [Hardware Error]: Machine check events logged"),
    k("BUG: kernel NULL pointer dereference, address: 0000000000000008"),
    k("Modules linked in: nvidia(POE) snd_hda_intel e1000e"),
    k("Call Trace:"),
    k(" <TASK>"),
    k(" ? nv_ioctl+0x1a2/0x300 [nvidia]"),
    k(" do_syscall_64+0x5b/0x80"),
    k(" </TASK>"),
    k("Kernel panic - not syncing: Fatal exception"),
    k(f"sudo: alice : COMMAND=/bin/cat {MARKER}", SYSLOG_FACILITY="10", SYSLOG_IDENTIFIER="sudo", _TRANSPORT="syslog"),
]


@pytest.fixture
def journal(monkeypatch, on):
    state: dict[str, Any] = {
        "boots": [{"index": -i, "boot_id": b, "first_entry": 1765400000000000 + (3 - i) * 86_400_000_000,
                   "last_entry": 1765400000000000 + (3 - i) * 86_400_000_000 + 3_600_000_000} for i, b in enumerate(BOOT)],
        "clean": {BOOT[2]}, "kernel": {BOOT[1]: PANIC_LOG}, "systemd": {
            BOOT[1]: [{"MESSAGE": "backup.service: Failed with result 'exit-code'.", "SYSLOG_IDENTIFIER": "systemd"}]},
    }
    calls: list[list[str]] = []

    def fake(args, deadline, *, limit=crash.MAX_JOURNAL):
        calls.append(list(args))
        if args == ["--list-boots"]:
            return state["boots"]
        if "--identifier=systemd-shutdown" in args:
            return [{"MESSAGE": "Syncing filesystems"}] if args[1] in state["clean"] else []
        if args[:2] == ["-k", "-b"]:
            return state["kernel"].get(args[2], [])
        if "--identifier=systemd" in args:
            return state["systemd"].get(args[1], [])
        raise AssertionError(args)

    monkeypatch.setattr(crash, "journal", fake)
    state["calls"] = calls
    return state


def test_linux_reboots_say_how_each_previous_boot_ended(journal):
    boots = crash.get_reboot_history(policy())["boots"]
    assert len(boots) == 4 and "previous_run" not in boots[3]
    assert [b.get("previous_run") for b in boots[:3]] == ["crash", "clean", "unexpected"]
    assert boots[0]["previous_uptime_seconds"] == 3600
    assert all(c[0] in ("--list-boots", "-b", "-k") for c in journal["calls"])


def test_linux_crashes_and_details_from_the_kernel_log(journal, tmp_path, monkeypatch):
    monkeypatch.setattr(crash, "LINUX_PSTORE", tmp_path / "pstore")
    monkeypatch.setattr(crash, "LINUX_KDUMP", tmp_path / "crash")
    listed = crash.list_system_crashes(policy())
    assert listed["crashes"] == [{"id": f"k-{BOOT[1]}", "time": "2025-12-11T08:00:00Z", "type": "panic",
                                  "source": "kernel log"}]
    details = crash.get_crash_details(policy(), f"k-{BOOT[1]}")
    assert details["code"] == {"value": None, "name": "Fatal exception"}
    assert details["stack"] == ["nvidia!nv_ioctl+0x1a2", "kernel!do_syscall_64+0x5b"]
    assert details["module"] == {"name": "nvidia"}
    assert details["hardware"][0]["error_type"] == "mce"
    assert [f["confidence"] for f in details["findings"]] == ["suspected", "suspected"]
    assert MARKER not in json.dumps(details) and "sudo" not in json.dumps(details)


def test_security_entries_never_feed_crash_records(journal):
    journal["kernel"][BOOT[1]] = [k(f"Kernel panic - not syncing: {MARKER}", SYSLOG_FACILITY="4")]
    assert crash.list_system_crashes(policy())["crashes"] == []


def test_pstore_and_kdump_are_listed_not_opened(journal, tmp_path, monkeypatch):
    pstore = tmp_path / "pstore"
    pstore.mkdir()
    (pstore / "dmesg-ramoops-0").write_text("Kernel panic - not syncing: VFS: Unable to mount root fs\n", encoding="utf-8")
    kdump = tmp_path / "crash" / "202612031000"
    kdump.mkdir(parents=True)
    vmcore = kdump / "vmcore"
    vmcore.write_text(f"KDUMP {MARKER}", encoding="utf-8")
    vmcore.chmod(0)
    monkeypatch.setattr(crash, "LINUX_PSTORE", pstore)
    monkeypatch.setattr(crash, "LINUX_KDUMP", tmp_path / "crash")
    listed = crash.list_system_crashes(policy())
    assert {"id": "p-dmesg-ramoops-0", "type": "panic", "source": "pstore"}.items() <= listed["crashes"][-1].items()
    assert listed["dumps"][0]["location"] == "kdump" and listed["dumps"][0]["name"] == "202612031000/vmcore"
    assert crash.get_crash_details(policy(), "p-dmesg-ramoops-0")["code"]["name"] == "VFS: Unable to mount root fs"
    assert MARKER not in json.dumps(listed)
    with pytest.raises(CrashError, match="No crash"):
        crash.get_crash_details(policy(), "p-not-listed")


def test_linux_reliability(journal, tmp_path, monkeypatch):
    edac = tmp_path / "edac"
    (edac / "mc0").mkdir(parents=True)
    (edac / "mc0" / "ce_count").write_text("3\n")
    (edac / "mc0" / "ue_count").write_text("0\n")
    monkeypatch.setattr(crash, "LINUX_EDAC", edac)
    # The journal fixture's boots are dated December 2025: look back from just after them, not from today,
    # or the year-long window stops reaching them as the calendar moves on.
    real = crash.dt

    class Frozen(real.datetime):
        @classmethod
        def now(cls, tz=None):
            return real.datetime(2025, 12, 14, tzinfo=tz or real.UTC)

    monkeypatch.setattr(crash, "dt", types.SimpleNamespace(**{**vars(real), "datetime": Frozen}))
    result = crash.get_system_reliability(policy(), days=365)
    assert result["failed_units_previous_boot"] == ["backup.service"]
    assert result["edac"] == [{"controller": "mc0", "corrected": 3, "uncorrected": 0}]
    assert sum(b["panics"] for b in result["boots"]) == 1


def test_findings_never_confirm_from_records_alone():
    assert crash.findings({"module": {"name": "nvidia"}}) == [
        {"confidence": "suspected", "reason": "module_on_faulting_stack", "based_on": ["stack", "module"]}]
    assert crash.findings({"code": {"name": "CRITICAL_PROCESS_DIED"}})[0]["confidence"] == "insufficient_evidence"
    assert crash.findings({})[0]["reason"] == "no_usable_evidence"
    for details in ({"module": {"name": "x"}, "hardware": [{"corrected": False}]}, {"code": {"name": "WHEA_UNCORRECTABLE_ERROR"}}):
        assert all(f["confidence"] != "confirmed" for f in crash.findings(details))


def test_output_is_bounded_and_printable():
    frames = [k("Call Trace:")] + [k(f" fn{i}+0x1/0x2 [mod]") for i in range(50)] + [k("Kernel panic - not syncing: x\x07y" + "z" * 500)]
    finding = crash.kernel_findings(frames)
    assert len(finding["stack"]) == crash.MAX_FRAMES
    assert "\x07" not in finding["reason"] and len(finding["reason"]) <= crash.MAX_FIELD


@pytest.mark.skipif(os.name == "nt", reason="drives a fake journalctl script")
def test_the_journal_runs_from_its_fixed_path_and_reads_boot_lists(tmp_path, monkeypatch):
    script = tmp_path / "journalctl"
    log = tmp_path / "argv.json"
    script.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                      f"open({str(log)!r}, 'w').write(json.dumps([sys.argv[1:], os.environ.get('TZ')]))\n"
                      "print(json.dumps([{'index': 0, 'boot_id': 'a' * 32, 'first_entry': 1, 'last_entry': 2}]))\n",
                      encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setattr(crash, "journalctl_path", lambda: str(script))
    deadline = crash.Deadline(10)
    assert crash.journal(["--list-boots"], deadline)[0]["boot_id"] == "a" * 32
    argv, tz = json.loads(log.read_text())
    assert argv == ["--no-pager", "--output=json", "--list-boots"] and tz == "UTC"


def test_the_engine_routes_crash_tools(journal, tmp_path, monkeypatch):
    monkeypatch.setattr(crash, "LINUX_PSTORE", tmp_path / "none")
    monkeypatch.setattr(crash, "LINUX_KDUMP", tmp_path / "none")
    monkeypatch.setattr(crash, "LINUX_EDAC", tmp_path / "none")
    engine = Engine(policy())
    assert engine.execute("get_reboot_history", {"limit": 2})["boots"]
    assert engine.execute("list_system_crashes", {})["crashes"]
    assert engine.execute("get_crash_details", {"id": f"k-{BOOT[1]}"})["stack"]
    assert "boots" in engine.execute("get_system_reliability", {"days": 7})


@pytest.mark.skipif(os.name != "nt", reason="reads the real Windows System log")
def test_windows_reads_the_real_system_log():  # pragma: no cover - Windows
    real = policy(windows=True)
    boots = crash.get_reboot_history(real, limit=5)["boots"]
    assert boots and all(set(b) <= {"time", "previous_run", "previous_uptime_seconds"} for b in boots)
    listed = crash.list_system_crashes(real, limit=5)
    assert set(listed) == {"crashes", "dumps"}
    reliability = crash.get_system_reliability(real, days=30)
    assert set(reliability["counts"]) == {"bugchecks", "unexpected_reboots", "hardware_errors", "driver_failures",
                                          "update_failures"}
