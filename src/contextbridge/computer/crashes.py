"""System crash and reliability diagnostics, milestone 1.7a (docs/phase-1-crash-diagnostics-addendum.md).

Four tools read records *about* crashes; none opens a crash dump:

* ``get_reboot_history`` (``computer:read``): boot and shutdown times, the kind of each shutdown
  (``clean``, ``unexpected``, ``crash``, ``power_loss``) and uptime. Never the account, process or
  comment that initiated a shutdown (Windows event 1074 is not read).
* ``list_system_crashes`` (``logs:read``): bug checks and kernel panics, oopses, machine checks and
  hangs, plus the crash dumps that exist (an opaque id, kind, size and time from a directory listing).
* ``get_crash_details`` (``logs:read``): one crash, from its event and log records, in the fixed
  field set of the addendum (crash, code, parameters, module, stack, hardware, findings).
* ``get_system_reliability`` (``logs:read``): crash, hardware-error, driver and update counts.

All four need ``diagnostics.crash.enabled`` on the device. Windows reads the System event log through
the milestone 1.3 ``EvtQuery`` code; Linux reads previous boots' journals with ``journalctl`` from a
fixed path through :mod:`.proctree`, and applies the milestone 1.3 security classification, so a
security record never comes back. Debugger output and dump contents play no part here
(``analyze_crash_dump`` is milestone 1.7b).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import queue
import re
import stat
import subprocess
import sys
import threading
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .audit import bounded_target, mark_started
from .logs import (
    _CHILD_ENV,
    POLL_SECONDS,
    Classification,
    Deadline,
    LogCancelled,
    LogError,
    LogOperatingSystemDenied,
    _iso,
    _read_lines,
    _values,
    is_security_entry,
    journalctl_path,
)
from .policy import ComputerPolicy, PolicyViolation
from .proctree import ProcessTree

IS_WINDOWS = os.name == "nt"

DEADLINE_SECONDS = 60.0
DEFAULT_LIMIT = 20
MAX_LIMIT = 50
MAX_BOOTS_SCANNED = 30
MAX_JOURNAL_ENTRIES = 200_000
MAX_BURST_LINES = 300
BURST_SECONDS = 5.0
HARDWARE_WINDOW = dt.timedelta(hours=24)
MAX_FRAMES = 32
MAX_HARDWARE = 16
MAX_FINDINGS = 8
MAX_FIELD = 128
MAX_NAMES = 10
MAX_PSTORE_BYTES = 256 * 1024
MAX_WINDOWS_EVENTS = 2000

CRASH_TYPES = ("bugcheck", "panic", "oops", "mce", "hang")
CONFIDENCE = ("confirmed", "suspected", "insufficient_evidence")
REASONS = (
    "hardware_error",            # the system itself reported an uncorrectable hardware error as the cause
    "hardware_error_near_crash",  # hardware errors were logged around the crash
    "faulting_module",            # a module or driver was executing, or on the stack, when it failed
    "dump_analysis_needed",       # the records name no cause; a crash dump would be needed
    "no_usable_evidence",
)

# Linux: the fixed directories crash records and dumps are listed from.
PSTORE_DIR = Path("/sys/fs/pstore")
KDUMP_DIR = Path("/var/crash")
EDAC_DIR = Path("/sys/devices/system/edac/mc")

# The journal fields read here; every one is also read for the security classification.
JOURNAL_FIELDS = (
    "__REALTIME_TIMESTAMP", "MESSAGE", "PRIORITY", "SYSLOG_FACILITY", "_TRANSPORT", "SYSLOG_IDENTIFIER",
    "_COMM", "_PID", "_SYSTEMD_UNIT", "UNIT", "OBJECT_SYSTEMD_UNIT",
)

_BOOT_ID = re.compile(r"^[0-9a-f]{32}$")
_LINUX_CRASH_ID = re.compile(r"^lnx-([0-9a-f]{32})-([0-9]{1,20})$")
_PSTORE_ID = re.compile(r"^pstore-([A-Za-z0-9._-]{1,64})$")
_WINDOWS_CRASH_ID = re.compile(r"^win-([0-9]{1,20})$")


class CrashDenied(PolicyViolation):
    """ContextBridge policy refused the call."""


# ------------------------------------------------------------------ shared output


def _text(value: Any, limit: int = MAX_FIELD) -> str | None:
    """A bounded, printable string, or None."""
    if value is None:
        return None
    cleaned = "".join(c for c in str(value) if c.isprintable()).strip()
    return cleaned[:limit] or None


@dataclass
class CrashRecord:
    """One crash as both platforms report it."""

    id: str
    time: str | None
    type: str
    code: dict[str, Any] = field(default_factory=dict)
    parameters: list[str] = field(default_factory=list)
    module: dict[str, Any] | None = None
    stack: list[str] = field(default_factory=list)
    hardware: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {"id": self.id, "time": self.time, "type": self.type, "code": self.code or None}

    def details(self) -> dict[str, Any]:
        return {
            "crash": {"id": self.id, "time": self.time, "type": self.type},
            "code": self.code or None,
            "parameters": self.parameters[:4],
            "module": self.module,
            "stack": self.stack[:MAX_FRAMES],
            "hardware": self.hardware[:MAX_HARDWARE],
            "findings": findings(self),
        }


def _finding(confidence: str, reason: str, basis: list[str], **extra: Any) -> dict[str, Any]:
    assert confidence in CONFIDENCE and reason in REASONS
    return {"confidence": confidence, "reason": reason, "based_on": basis, **extra}


# Bug checks that are themselves the system's report of an uncorrectable hardware error.
_HARDWARE_BUGCHECKS = frozenset({0x124, 0x9C})
_HARDWARE_PANICS = frozenset({"machine_check"})


def findings(record: CrashRecord) -> list[dict[str, Any]]:
    """What the records say about the cause, each with its confidence.

    ``confirmed`` only when the system itself recorded the crash as an uncorrectable hardware error
    (bug check 0x124 or 0x9C, a machine-check panic with an uncorrected error logged). A module on the
    faulting stack, or hardware errors logged around the crash, are only ``suspected``: correlation is
    never enough to confirm a cause.
    """
    out: list[dict[str, Any]] = []
    uncorrected = [h for h in record.hardware if h.get("corrected") is False]
    code = record.code or {}
    if code.get("value") in _HARDWARE_BUGCHECKS or (code.get("class") in _HARDWARE_PANICS and uncorrected):
        out.append(_finding("confirmed", "hardware_error", ["code", "hardware"] if uncorrected else ["code"]))
    elif record.hardware:
        out.append(_finding("suspected", "hardware_error_near_crash", ["hardware"]))
    module = (record.module or {}).get("name")
    if module and module not in ("vmlinux", "ntoskrnl.exe", "nt"):
        out.append(_finding("suspected", "faulting_module", ["module", "stack"], module=module))
    if not out:
        reason = "dump_analysis_needed" if record.type == "bugcheck" else "no_usable_evidence"
        out.append(_finding("insufficient_evidence", reason, ["code"] if code else []))
    return out[:MAX_FINDINGS]


# ------------------------------------------------------------------ Linux: kernel log parsing

_PANIC = re.compile(r"Kernel panic - not syncing:\s*(.*)")
_HANG = (
    (re.compile(r"watchdog: BUG: soft lockup"), "soft_lockup"),
    (re.compile(r"hard LOCKUP"), "hard_lockup"),
    (re.compile(r"INFO: task .{1,64} blocked for more than \d+ seconds"), "hung_task"),
)
_OOPS = (
    (re.compile(r"BUG: kernel NULL pointer dereference"), "null_pointer_dereference"),
    (re.compile(r"BUG: unable to handle (?:kernel )?(?:page fault|paging request)"), "page_fault"),
    (re.compile(r"general protection fault"), "general_protection_fault"),
    (re.compile(r"kernel BUG at "), "kernel_bug"),
    (re.compile(r"^Oops: "), "oops"),
)
_MCE = re.compile(r"mce: \[Hardware Error\]|Machine check events logged|Machine Check Exception")
# Only a fatal machine check is a crash; corrected ones are hardware records, not crashes.
_MCE_FATAL = re.compile(r"Machine Check Exception|Fatal machine check")
_PANIC_CLASSES = (
    (re.compile(r"machine check", re.IGNORECASE), "machine_check"),
    (re.compile(r"Attempted to kill init"), "init_killed"),
    (re.compile(r"Fatal exception"), "fatal_exception"),
    (re.compile(r"Out of memory|deadlocked on memory"), "out_of_memory"),
    (re.compile(r"softlockup|hard LOCKUP|hung_task", re.IGNORECASE), "lockup"),
    (re.compile(r"Unable to mount root fs"), "root_fs_mount_failed"),
)
_RIP = re.compile(
    r"RIP: [0-9a-f]{4}:(?:\[<[0-9a-f]+>\] )?([A-Za-z0-9_.$]+)\+0x([0-9a-f]+)/0x[0-9a-f]+(?: \[([A-Za-z0-9_]+)\])?"
)
_FRAME = re.compile(r"^\s*(\?\s+)?([A-Za-z0-9_.$]+)\+0x([0-9a-f]+)/0x[0-9a-f]+(?:\s+\[([A-Za-z0-9_]+)\])?\s*$")
_EDAC = re.compile(r"EDAC [A-Za-z0-9_]+: \d+ (CE|UE) ")
_MCE_CPU = re.compile(r"CPU (\d+): Machine Check")


def classify_line(message: str) -> tuple[str, str] | None:
    """(type, class) when a kernel line starts a crash record, else None."""
    panic = _PANIC.search(message)
    if panic:
        reason = next((cls for pattern, cls in _PANIC_CLASSES if pattern.search(panic.group(1))), "other")
        return "panic", reason
    for pattern, cls in _HANG:
        if pattern.search(message):
            return "hang", cls
    for pattern, cls in _OOPS:
        if pattern.search(message):
            return "oops", cls
    if _MCE_FATAL.search(message):
        return "mce", "machine_check"
    return None


def hardware_record(message: str) -> dict[str, Any] | None:
    """A machine-check or memory-controller (EDAC) line as a bounded hardware record."""
    edac = _EDAC.search(message)
    if edac:
        return {"component": "memory", "error_type": "edac", "corrected": edac.group(1) == "CE"}
    if _MCE.search(message):
        corrected = None if "Machine Check Exception" not in message else False
        if "Machine check events logged" in message or "Corrected" in message:
            corrected = True
        cpu = _MCE_CPU.search(message)
        return {"component": f"cpu{cpu.group(1)}" if cpu else "cpu", "error_type": "machine_check",
                "corrected": corrected}
    return None


def parse_burst(record: CrashRecord, messages: Iterable[str]) -> None:
    """Fill ``record``'s module and stack from the lines of one oops or panic; everything else is dropped."""
    in_trace = False
    for message in messages:
        for line in message.splitlines() or [message]:
            rip = _RIP.search(line)
            if rip and record.module is None:
                record.module = {"name": _text(rip.group(3) or "vmlinux"), "function": _text(rip.group(1))}
            if "Call Trace:" in line:
                in_trace = True
                continue
            if not in_trace:
                continue
            frame = _FRAME.match(line)
            if frame:
                if frame.group(1):  # "?" marks a frame the unwinder is unsure of
                    continue
                if len(record.stack) < MAX_FRAMES:
                    module = frame.group(4) or "vmlinux"
                    record.stack.append(_text(f"{module}!{frame.group(2)}+0x{frame.group(3)}"))
            elif line.strip() in ("<IRQ>", "</IRQ>", "<TASK>", "</TASK>", "<NMI>", "</NMI>"):
                continue
            elif "end trace" in line or line.strip().startswith(("RIP:", "Code:", "---[")):
                in_trace = False


# ------------------------------------------------------------------ Linux: the journal


@dataclass(frozen=True)
class Boot:
    id: str
    first: dt.datetime | None
    last: dt.datetime | None


def _when_us(value: str) -> dt.datetime | None:
    return dt.datetime.fromtimestamp(int(value) / 1_000_000, tz=dt.UTC) if value.isdigit() else None


class JournalSource(Protocol):
    def boots(self, deadline: Deadline) -> list[Boot]: ...
    def entries(self, boot: str, deadline: Deadline, *, kernel: bool, tail: int | None = None,
                priority: int | None = None) -> list[dict[str, Any]]: ...


class Journalctl:
    """Journal reads through ``journalctl`` from a fixed path, with fixed flags and validated boot ids."""

    def __init__(self, executable: str | None = None) -> None:
        exe = executable or journalctl_path()
        if exe is None:
            raise LogError("journalctl was not found in the system directories; crash diagnostics are not available.")
        self.executable = exe

    def _run(self, args: list[str], deadline: Deadline, max_lines: int) -> list[bytes]:
        tree = ProcessTree(
            [self.executable, "--no-pager", "--quiet", *args], cwd="/", env=dict(_CHILD_ENV),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        lines: queue.Queue[bytes | None] = queue.Queue(maxsize=1024)
        errors: list[bytes] = []
        reader = threading.Thread(target=_read_lines, args=(tree.proc.stdout, lines), daemon=True)
        err_reader = threading.Thread(target=lambda: errors.append(tree.proc.stderr.read(64 * 1024)),  # type: ignore[union-attr]
                                      daemon=True)
        reader.start()
        err_reader.start()
        out: list[bytes] = []
        stopped = False
        try:
            while True:
                if deadline.expired():
                    tree.kill()
                    raise LogCancelled(
                        "cancelled: the journal query did not finish before the deadline and was ended; "
                        "nothing was returned."
                    )
                try:
                    line = lines.get(timeout=min(POLL_SECONDS, max(deadline.remaining(), 0.01)))
                except queue.Empty:
                    continue
                if line is None:
                    break
                if line.strip():
                    out.append(line)
                if len(out) >= max_lines:
                    stopped = True
                    break
        finally:
            if stopped or deadline.expired():
                tree.kill()
            try:
                tree.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                tree.kill()
                tree.proc.wait()
            tree.release()
            reader.join(1)
            err_reader.join(1)
        if not stopped and tree.proc.returncode not in (0, None) and not out:
            text = b"".join(errors).decode("utf-8", "replace")
            first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "journalctl failed")[:300]
            if re.search(r"insufficient permissions|permission denied|access denied", text, re.IGNORECASE):
                raise LogOperatingSystemDenied(first)
            raise LogError(first)
        return out

    def boots(self, deadline: Deadline) -> list[Boot]:
        lines = self._run(["--list-boots", "--output=json"], deadline, 10_000)
        text = b"".join(lines).decode("utf-8", "replace").strip()
        boots: list[Boot] = []
        try:
            data = json.loads(text) if text.startswith("[") else None
        except ValueError:
            data = None
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and _BOOT_ID.match(str(item.get("boot_id", ""))):
                    boots.append(Boot(item["boot_id"], _when_us(str(item.get("first_entry", ""))),
                                      _when_us(str(item.get("last_entry", "")))))
            return boots
        # An older journalctl prints a table; its times are local text, so read each boot's own ends.
        for line in text.splitlines():
            match = re.match(r"^\s*-?\d+\s+([0-9a-f]{32})\s", line)
            if match:
                boots.append(Boot(match.group(1), None, None))
        return [self._with_times(b, deadline) for b in boots[-MAX_BOOTS_SCANNED:]]

    def _with_times(self, boot: Boot, deadline: Deadline) -> Boot:
        first = self.entries(boot.id, deadline, kernel=False, head=1)
        last = self.entries(boot.id, deadline, kernel=False, tail=1)
        return Boot(boot.id, _first_stamp(first), _first_stamp(last))

    def entries(self, boot: str, deadline: Deadline, *, kernel: bool, tail: int | None = None,
                priority: int | None = None, head: int | None = None) -> list[dict[str, Any]]:
        if not _BOOT_ID.match(boot):
            raise LogError("invalid boot id")
        args = ["--output=json", f"--output-fields={','.join(JOURNAL_FIELDS)}", f"--boot={boot}"]
        if kernel:
            args.append("--dmesg")
        if priority is not None:
            args.append(f"--priority={int(priority)}")
        if tail is not None:
            args.append(f"--lines={int(tail)}")
        out = []
        for line in self._run(args, deadline, head or MAX_JOURNAL_ENTRIES):
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict):
                out.append(entry)
        return out


def _first_stamp(entries: list[dict[str, Any]]) -> dt.datetime | None:
    values = _values(entries[0], "__REALTIME_TIMESTAMP") if entries else []
    return _when_us(values[0]) if values else None


@dataclass
class _KernelCrash:
    record: CrashRecord
    start: dt.datetime
    lines: list[str]


def _general(entries: Iterable[dict[str, Any]], classification: Classification) -> Iterator[dict[str, Any]]:
    """Entries that are not security records (the milestone 1.3 classification)."""
    for entry in entries:
        if not is_security_entry(entry, classification):
            yield entry


def kernel_crashes(boot: str, entries: list[dict[str, Any]], classification: Classification) -> list[_KernelCrash]:
    """The crash records in one boot's kernel log, oldest first, each with the lines of its burst."""
    found: list[_KernelCrash] = []
    hardware: list[tuple[dt.datetime, dict[str, Any]]] = []
    current: _KernelCrash | None = None
    for entry in _general(entries, classification):
        stamp = (_values(entry, "__REALTIME_TIMESTAMP") or [""])[0]
        when = _when_us(stamp)
        if when is None:
            continue
        message = "\n".join(_values(entry, "MESSAGE"))
        record = hardware_record(message)
        if record is not None:
            hardware.append((when, record))
        if current is not None and (when - current.start).total_seconds() <= BURST_SECONDS:
            if len(current.lines) < MAX_BURST_LINES:
                current.lines.append(message)
            continue
        kind = classify_line(message)
        if kind is None:
            current = None
            continue
        crash_type, reason = kind
        crash = CrashRecord(id=f"lnx-{boot}-{stamp}", time=_iso(when), type=crash_type,
                            code={"class": reason})
        current = _KernelCrash(crash, when, [message])
        found.append(current)
    for crash in found:
        parse_burst(crash.record, crash.lines)
        crash.record.hardware = [h for when, h in hardware if abs(when - crash.start) <= HARDWARE_WINDOW][:MAX_HARDWARE]
    return found


def _pstore_records() -> list[tuple[str, dt.datetime, Path]]:
    """Kernel crash records the firmware kept across the reboot (``dmesg-*`` files only)."""
    out = []
    try:
        names = sorted(os.listdir(PSTORE_DIR))
    except OSError:
        return out
    for name in names:
        if not name.startswith("dmesg-") or not re.match(r"^[A-Za-z0-9._-]{1,64}$", name):
            continue
        path = PSTORE_DIR / name
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        out.append((name, dt.datetime.fromtimestamp(info.st_mtime, tz=dt.UTC), path))
    return out


def _read_pstore(path: Path) -> list[str]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        return fh.read(MAX_PSTORE_BYTES).decode("utf-8", "replace").splitlines()


def _pstore_crash(name: str, when: dt.datetime, lines: list[str]) -> CrashRecord:
    header = lines[0] if lines else ""
    crash_type, reason = "oops", "oops"
    for line in lines[:400]:
        kind = classify_line(line)
        if kind:
            crash_type, reason = kind
            break
    else:
        if header.startswith("Panic"):
            crash_type, reason = "panic", "other"
    record = CrashRecord(id=f"pstore-{name}", time=_iso(when), type=crash_type, code={"class": reason})
    parse_burst(record, lines)
    record.hardware = [h for h in (hardware_record(line) for line in lines) if h][:MAX_HARDWARE]
    return record


# ------------------------------------------------------------------ dumps (listing only)


def _dump_id(kind: str, path: Path) -> str:
    return "dump-" + hashlib.sha256(f"{kind}\0{path}".encode()).hexdigest()[:20]


def _is_link(entry: os.DirEntry[str]) -> bool:
    if entry.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)
    return bool(isjunction and isjunction(entry.path))


def _list_files(directory: Path, kind: str, *, names: re.Pattern[str], depth: int = 0) -> list[dict[str, Any]]:
    """Regular files directly in ``directory`` (or one level of subdirectories), by lstat only: never opened."""
    out: list[dict[str, Any]] = []
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return out
    for entry in entries:
        if _is_link(entry):
            continue
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode) and depth > 0:
            out.extend(_list_files(Path(entry.path), kind, names=names, depth=depth - 1))
        elif stat.S_ISREG(info.st_mode) and names.match(entry.name) and info.st_nlink <= 1:
            out.append({
                "id": _dump_id(kind, Path(entry.path)),
                "kind": kind,
                "size": info.st_size,
                "time": _iso(dt.datetime.fromtimestamp(info.st_mtime, tz=dt.UTC)),
            })
    return out


def _windows_dir() -> Path:  # pragma: no cover - Windows
    import ctypes

    buffer = ctypes.create_unicode_buffer(260)
    if ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buffer, 260):
        return Path(buffer.value)
    return Path(r"C:\Windows")


def linux_dumps() -> list[dict[str, Any]]:
    # The dump itself only: not vmcore-dmesg.txt, the text log kdump writes beside it.
    return _list_files(KDUMP_DIR, "kdump", names=re.compile(r"^(?:vmcore(?:\.flat)?|dump\.\d{1,12})$"), depth=1)


def windows_dumps(root: Path) -> list[dict[str, Any]]:
    return (
        _list_files(root / "Minidump", "minidump", names=re.compile(r"(?i)^[A-Za-z0-9._-]+\.dmp$"))
        + _list_files(root, "memory_dump", names=re.compile(r"(?i)^MEMORY\.DMP$"))
        + _list_files(root / "LiveKernelReports", "live_kernel_report",
                      names=re.compile(r"(?i)^[A-Za-z0-9._-]+\.dmp$"), depth=1)
    )


# ------------------------------------------------------------------ Windows: the System log

SYSTEM = "System"
WER = "Microsoft-Windows-WER-SystemErrorReporting"
KERNEL_POWER = "Microsoft-Windows-Kernel-Power"
EVENTLOG = "EventLog"
WHEA = "Microsoft-Windows-WHEA-Logger"
KERNEL_PNP = "Microsoft-Windows-Kernel-PnP"
WINDOWS_UPDATE = "Microsoft-Windows-WindowsUpdateClient"
BUGCHECK_DATA = ("param1", "BugcheckCode", "BugcheckParameter1", "BugcheckParameter2", "BugcheckParameter3",
                 "BugcheckParameter4")
UPDATE_DATA = ("updateTitle",)

# Symbolic names of common bug checks.
BUGCHECK_NAMES = {
    0x0A: "IRQL_NOT_LESS_OR_EQUAL", 0x1A: "MEMORY_MANAGEMENT", 0x1E: "KMODE_EXCEPTION_NOT_HANDLED",
    0x24: "NTFS_FILE_SYSTEM", 0x3B: "SYSTEM_SERVICE_EXCEPTION", 0x50: "PAGE_FAULT_IN_NONPAGED_AREA",
    0x7A: "KERNEL_DATA_INPAGE_ERROR", 0x7E: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", 0x7F: "UNEXPECTED_KERNEL_MODE_TRAP",
    0x9C: "MACHINE_CHECK_EXCEPTION", 0x9F: "DRIVER_POWER_STATE_FAILURE",
    0xC2: "BAD_POOL_CALLER", 0xC5: "DRIVER_CORRUPTED_EXPOOL", 0xD1: "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
    0xEF: "CRITICAL_PROCESS_DIED", 0xF4: "CRITICAL_OBJECT_TERMINATION", 0x101: "CLOCK_WATCHDOG_TIMEOUT",
    0x109: "CRITICAL_STRUCTURE_CORRUPTION", 0x116: "VIDEO_TDR_FAILURE", 0x117: "VIDEO_TDR_TIMEOUT_DETECTED",
    0x119: "VIDEO_SCHEDULER_INTERNAL_ERROR", 0x124: "WHEA_UNCORRECTABLE_ERROR",
    0x133: "DPC_WATCHDOG_VIOLATION", 0x139: "KERNEL_SECURITY_CHECK_FAILURE", 0x13A: "KERNEL_MODE_HEAP_CORRUPTION",
    0x154: "UNEXPECTED_STORE_EXCEPTION", 0x15F: "CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP",
    0x1A8: "BUGCODE_NDIS_DRIVER_LIVE_DUMP", 0x1CA: "SYNTHETIC_WATCHDOG_TIMEOUT",
}
# WHEA-Logger event ids: (component, corrected).
WHEA_EVENTS = {
    1: ("hardware", False), 17: ("pci_express", True), 18: ("processor", False), 19: ("processor", True),
    20: ("hardware", False), 46: ("memory", False), 47: ("memory", True),
}
_PARAM1 = re.compile(
    r"0x([0-9a-fA-F]{1,16})\s*\(\s*(0x[0-9a-fA-F]{1,16}),\s*(0x[0-9a-fA-F]{1,16}),\s*(0x[0-9a-fA-F]{1,16}),"
    r"\s*(0x[0-9a-fA-F]{1,16})\s*\)"
)


class EventSource(Protocol):
    def events(self, xpath: str, deadline: Deadline, *, data: tuple[str, ...] = ()) -> Iterator[dict[str, Any]]: ...


class WindowsEvents:  # pragma: no cover - Windows
    def events(self, xpath: str, deadline: Deadline, *, data: tuple[str, ...] = ()) -> Iterator[dict[str, Any]]:
        from . import _evt

        yield from _evt.query(SYSTEM, xpath, deadline, data=data)


def _xpath_time(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _provider_ids(provider: str, ids: Iterable[int]) -> str:
    return f"(Provider[@Name='{provider}'] and ({' or '.join(f'EventID={int(i)}' for i in ids)}))"


def windows_xpath(clauses: Iterable[str], since: dt.datetime | None = None, until: dt.datetime | None = None) -> str:
    """A System-log query built only from fixed provider names, event ids and validated times."""
    parts = ["(" + " or ".join(clauses) + ")"]
    times = []
    if since is not None:
        times.append(f"@SystemTime>='{_xpath_time(since)}'")
    if until is not None:
        times.append(f"@SystemTime<='{_xpath_time(until)}'")
    if times:
        parts.append(f"TimeCreated[{' and '.join(times)}]")
    return f"*[System[{' and '.join(parts)}]]"


def _event_time(event: dict[str, Any]) -> dt.datetime | None:
    raw = event.get("time")
    if not isinstance(raw, str):
        return None
    text = re.sub(r"(\.\d{6})\d*", r"\1", raw.replace("Z", "+00:00"))
    try:
        return dt.datetime.fromisoformat(text).astimezone(dt.UTC)
    except ValueError:
        return None


def _hex(value: int) -> str:
    return f"0x{value:08X}"


def windows_bugcheck(event: dict[str, Any]) -> CrashRecord | None:
    """A crash record from event 1001 (WER bug check) or Kernel-Power 41 with a bug-check code."""
    data = event.get("data") or {}
    record_id = event.get("record_id")
    if not isinstance(record_id, int):
        return None
    when = _event_time(event)
    time = _iso(when) if when else None
    code: int | None = None
    params: list[str] = []
    if event.get("provider") == WER and event.get("event_id") == 1001:
        match = _PARAM1.search(data.get("param1") or "") or _PARAM1.search(event.get("message") or "")
        if match is None:
            return None
        code = int(match.group(1), 16)
        params = [_hex(int(match.group(i), 16)) for i in range(2, 6)]
    elif event.get("provider") == KERNEL_POWER and event.get("event_id") == 41:
        raw = (data.get("BugcheckCode") or "0").strip()
        code = int(raw, 16) if raw.lower().startswith("0x") else int(raw) if raw.isdigit() else 0
        if code == 0:
            return None  # a power loss or hard hang, not a bug check: see get_reboot_history
        for name in ("BugcheckParameter1", "BugcheckParameter2", "BugcheckParameter3", "BugcheckParameter4"):
            raw = (data.get(name) or "0").strip()
            value = int(raw, 16) if raw.lower().startswith("0x") else int(raw) if raw.isdigit() else 0
            params.append(_hex(value))
    else:
        return None
    return CrashRecord(
        id=f"win-{record_id}", time=time, type="bugcheck",
        code={"value": code, "hex": _hex(code), "name": BUGCHECK_NAMES.get(code)}, parameters=params,
    )


def whea_record(event: dict[str, Any]) -> dict[str, Any] | None:
    if event.get("provider") != WHEA or not isinstance(event.get("event_id"), int):
        return None
    component, corrected = WHEA_EVENTS.get(event["event_id"], ("hardware", None))
    return {"component": component, "error_type": f"whea_{event['event_id']}", "corrected": corrected}


# ------------------------------------------------------------------ the tools


def supported(policy: ComputerPolicy) -> bool:
    if policy.windows:
        return IS_WINDOWS
    return sys.platform.startswith("linux") and journalctl_path() is not None


def _check(policy: ComputerPolicy) -> Deadline:
    if not policy.crash.enabled:
        raise CrashDenied("Crash diagnostics are not enabled on this computer (diagnostics.crash.enabled).")
    if not supported(policy):
        raise LogError("Crash diagnostics are not available on this computer.")
    return Deadline(min(DEADLINE_SECONDS, policy.max_timeout_seconds))


def _limit(value: Any, default: int = DEFAULT_LIMIT, maximum: int = MAX_LIMIT) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise CrashDenied("limit must be a positive whole number")
    return min(value, maximum)


def _journal() -> JournalSource:
    return Journalctl()


def _events() -> EventSource:  # pragma: no cover - Windows
    return WindowsEvents()


# --- reboot history

_CLEAN_SHUTDOWN = re.compile(
    r"Journal stopped|System is (?:rebooting|powering down|halting)|Reached target (?:System )?"
    r"(?:Shutdown|Power-Off|Reboot|Halt)|^Shutting down\.?$"
)
_KIND_RANK = {"clean": 0, "unexpected": 1, "power_loss": 2, "crash": 3}


def _session(time: dt.datetime | None, ended: dt.datetime | None, kind: str) -> dict[str, Any]:
    uptime = int((ended - time).total_seconds()) if time and ended and ended >= time else None
    return {"time": _iso(time) if time else None, "ended": _iso(ended) if ended else None, "kind": kind,
            "uptime_seconds": uptime}


def linux_reboots(source: JournalSource, policy: ComputerPolicy, limit: int, deadline: Deadline) -> list[dict[str, Any]]:
    classification = Classification.for_policy(policy)
    boots = source.boots(deadline)[-(limit + 1):]
    out = []
    for index, boot in enumerate(boots):
        if index == len(boots) - 1:
            out.append(_session(boot.first, boot.last, "running"))
            continue
        tail = list(_general(source.entries(boot.id, deadline, kernel=False, tail=200), classification))
        clean = any(_CLEAN_SHUTDOWN.search("\n".join(_values(e, "MESSAGE"))) for e in tail)
        kernel = source.entries(boot.id, deadline, kernel=True)
        crashed = any(c.record.type == "panic" for c in kernel_crashes(boot.id, kernel, classification))
        kind = "crash" if crashed else "clean" if clean else "unexpected"
        out.append(_session(boot.first, boot.last, kind))
    return list(reversed(out))[:limit]


REBOOT_EVENTS = (
    _provider_ids(EVENTLOG, (6005, 6006, 6008)), _provider_ids(KERNEL_POWER, (41,)), _provider_ids(WER, (1001,)),
)
# Events that report how the previous session ended are logged early in the next boot; Kernel-Power 41
# is logged before the EventLog service starts, so a little before that boot's 6005.
_END_REPORT_WINDOW = dt.timedelta(minutes=15)
_END_REPORT_EARLY = dt.timedelta(minutes=5)


def windows_reboots(source: EventSource, limit: int, deadline: Deadline) -> list[dict[str, Any]]:
    events = []
    for index, event in enumerate(source.events(windows_xpath(REBOOT_EVENTS), deadline, data=BUGCHECK_DATA)):
        if index >= MAX_WINDOWS_EVENTS:
            break
        when = _event_time(event)
        if when is not None:
            events.append((when, event))
    events.sort(key=lambda item: item[0])
    starts = [when for when, e in events if e.get("provider") == EVENTLOG and e.get("event_id") == 6005]
    sessions = []
    for i, start in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else None
        if nxt is None:
            sessions.append(_session(start, None, "running"))
            continue
        kind, ended = "unexpected", None
        for when, event in events:
            if start < when < nxt and event.get("provider") == EVENTLOG and event.get("event_id") == 6006:
                kind, ended = "clean", when
        for when, event in events:
            if not (max(start, nxt - _END_REPORT_EARLY) < when <= nxt + _END_REPORT_WINDOW):
                continue
            if event.get("provider") == EVENTLOG and event.get("event_id") == 6006:
                continue
            found = None
            if windows_bugcheck(event) is not None:
                found = "crash"
            elif event.get("provider") == KERNEL_POWER and event.get("event_id") == 41:
                found = "power_loss"
            elif event.get("provider") == EVENTLOG and event.get("event_id") == 6008:
                found = "unexpected"
            if found and _KIND_RANK[found] > _KIND_RANK[kind]:
                kind, ended = found, None
        sessions.append(_session(start, ended, kind))
    return list(reversed(sessions))[:limit]


def get_reboot_history(policy: ComputerPolicy, limit: int | None = None) -> dict[str, Any]:
    limit = _limit(limit)
    deadline = _check(policy)
    mark_started(target=bounded_target("reboot_history"))
    if policy.windows:
        boots = windows_reboots(_events(), limit, deadline)
    else:
        boots = linux_reboots(_journal(), policy, limit, deadline)
    return {"boots": boots, "count": len(boots)}


# --- crash listing and details

CRASH_EVENTS = (_provider_ids(WER, (1001,)), _provider_ids(KERNEL_POWER, (41,)))


def _windows_crashes(source: EventSource, deadline: Deadline, limit: int) -> list[CrashRecord]:
    records: list[CrashRecord] = []
    for index, event in enumerate(source.events(windows_xpath(CRASH_EVENTS), deadline, data=BUGCHECK_DATA)):
        if index >= MAX_WINDOWS_EVENTS or len(records) >= limit:
            break
        record = windows_bugcheck(event)
        if record is None:
            continue
        # Kernel-Power 41 and WER 1001 report the same bug check: keep one per few minutes.
        when = _event_time(event)
        if any(r.code.get("value") == record.code.get("value") and r.time and when and
               abs(dt.datetime.fromisoformat(r.time) - when) <= _END_REPORT_WINDOW
               for r in records):
            continue
        records.append(record)
    return records


def _linux_crashes(source: JournalSource, policy: ComputerPolicy, deadline: Deadline, limit: int) -> list[CrashRecord]:
    classification = Classification.for_policy(policy)
    records: list[CrashRecord] = []
    for boot in reversed(source.boots(deadline)[-MAX_BOOTS_SCANNED:]):
        entries = source.entries(boot.id, deadline, kernel=True)
        for crash in reversed(kernel_crashes(boot.id, entries, classification)):
            records.append(crash.record)
        if len(records) >= limit:
            break
    for name, when, path in _pstore_records():
        try:
            records.append(_pstore_crash(name, when, _read_pstore(path)))
        except OSError:
            continue
    records.sort(key=lambda r: r.time or "", reverse=True)
    return records[:limit]


def list_system_crashes(policy: ComputerPolicy, limit: int | None = None) -> dict[str, Any]:
    limit = _limit(limit)
    deadline = _check(policy)
    mark_started(target=bounded_target("system_crashes"))
    if policy.windows:
        crashes = _windows_crashes(_events(), deadline, limit)
        dumps = windows_dumps(_windows_dir())
    else:
        crashes = _linux_crashes(_journal(), policy, deadline, limit)
        dumps = linux_dumps()
    dumps.sort(key=lambda d: d["time"], reverse=True)
    return {
        "crashes": [c.summary() for c in crashes],
        "dumps": dumps[:limit],
        "note": "Dumps are listed only; nothing here opens or analyzes them.",
    }


def _windows_details(source: EventSource, record_id: int, deadline: Deadline) -> CrashRecord | None:
    xpath = f"*[System[EventRecordID={int(record_id)}]]"
    record = None
    for event in source.events(xpath, deadline, data=BUGCHECK_DATA):
        record = windows_bugcheck(event)
        break
    if record is None or record.time is None:
        return record
    when = dt.datetime.fromisoformat(record.time)
    near = windows_xpath([f"Provider[@Name='{WHEA}']"], when - HARDWARE_WINDOW, when + _END_REPORT_WINDOW)
    for index, event in enumerate(source.events(near, deadline)):
        if index >= MAX_HARDWARE:
            break
        hardware = whea_record(event)
        if hardware:
            record.hardware.append(hardware)
    return record


def _linux_details(source: JournalSource, policy: ComputerPolicy, crash_id: str, deadline: Deadline) -> CrashRecord | None:
    match = _LINUX_CRASH_ID.match(crash_id)
    if match:
        boot = match.group(1)
        if boot not in {b.id for b in source.boots(deadline)}:
            return None
        entries = source.entries(boot, deadline, kernel=True)
        crashes = kernel_crashes(boot, entries, Classification.for_policy(policy))
        return next((c.record for c in crashes if c.record.id == crash_id), None)
    match = _PSTORE_ID.match(crash_id)
    if match:
        for name, when, path in _pstore_records():
            if name == match.group(1):
                return _pstore_crash(name, when, _read_pstore(path))
    return None


def get_crash_details(policy: ComputerPolicy, id: str) -> dict[str, Any]:
    if not isinstance(id, str) or len(id) > 80:
        raise CrashDenied("id must be a crash id from list_system_crashes")
    deadline = _check(policy)
    windows = _WINDOWS_CRASH_ID.match(id)
    if policy.windows:
        if windows is None:
            raise CrashDenied("id must be a crash id from list_system_crashes")
        mark_started(target=bounded_target(id))
        record = _windows_details(_events(), int(windows.group(1)), deadline)
    else:
        if not (_LINUX_CRASH_ID.match(id) or _PSTORE_ID.match(id)):
            raise CrashDenied("id must be a crash id from list_system_crashes")
        mark_started(target=bounded_target(id))
        record = _linux_details(_journal(), policy, id, deadline)
    if record is None:
        raise LogError("No crash with that id on this computer.")
    return record.details()


# --- reliability

MAX_DAYS = 90


def _edac_counters() -> dict[str, int] | None:
    totals = {"corrected": 0, "uncorrected": 0}
    found = False
    try:
        controllers = sorted(p for p in os.listdir(EDAC_DIR) if re.match(r"^mc\d+$", p))
    except OSError:
        return None
    for name in controllers:
        for key, file in (("corrected", "ce_count"), ("uncorrected", "ue_count")):
            try:
                totals[key] += int((EDAC_DIR / name / file).read_text().strip())
                found = True
            except (OSError, ValueError):
                continue
    return totals if found else None


_FAILED_UNIT = re.compile(r"Failed to start |Failed with result ")


def _linux_reliability(source: JournalSource, policy: ComputerPolicy, days: int, deadline: Deadline) -> dict[str, Any]:
    classification = Classification.for_policy(policy)
    since = dt.datetime.now(dt.UTC) - dt.timedelta(days=days)
    boots = [b for b in source.boots(deadline)[-MAX_BOOTS_SCANNED:] if b.last is None or b.last >= since]
    per_boot = []
    totals = dict.fromkeys(CRASH_TYPES[1:], 0)
    for boot in boots:
        counts = dict.fromkeys(CRASH_TYPES[1:], 0)
        for crash in kernel_crashes(boot.id, source.entries(boot.id, deadline, kernel=True), classification):
            counts[crash.record.type] += 1
            totals[crash.record.type] += 1
        per_boot.append({"boot_time": _iso(boot.first) if boot.first else None, **counts})
    failed: list[str] = []
    if len(boots) >= 2:
        for entry in _general(source.entries(boots[-2].id, deadline, kernel=False, priority=3), classification):
            if (_values(entry, "_COMM") or _values(entry, "SYSLOG_IDENTIFIER") or [""])[0] != "systemd":
                continue
            if not _FAILED_UNIT.search("\n".join(_values(entry, "MESSAGE"))):
                continue
            unit = _text((_values(entry, "UNIT") or [None])[0])
            if unit and unit not in failed and len(failed) < MAX_NAMES:
                failed.append(unit)
    return {
        "days": days,
        "boots": len(boots),
        "crashes": totals,
        "per_boot": list(reversed(per_boot)),
        "memory_errors": _edac_counters(),
        "failed_units_previous_boot": failed,
    }


RELIABILITY_EVENTS = (
    _provider_ids(WER, (1001,)), _provider_ids(KERNEL_POWER, (41,)), _provider_ids(EVENTLOG, (6008,)),
    f"Provider[@Name='{WHEA}']", _provider_ids(KERNEL_PNP, (219,)), _provider_ids(WINDOWS_UPDATE, (20,)),
)
_DRIVER = re.compile(r"\\Driver\\([A-Za-z0-9_.-]{1,64})")


def _windows_reliability(source: EventSource, days: int, deadline: Deadline) -> dict[str, Any]:
    since = dt.datetime.now(dt.UTC) - dt.timedelta(days=days)
    counts = {"bugchecks": 0, "unexpected_shutdowns": 0, "kernel_power_41": 0, "hardware_errors_corrected": 0,
              "hardware_errors_uncorrected": 0, "driver_load_failures": 0, "update_failures": 0}
    drivers: list[str] = []
    updates: list[str] = []
    xpath = windows_xpath(RELIABILITY_EVENTS, since)
    for index, event in enumerate(source.events(xpath, deadline, data=BUGCHECK_DATA + UPDATE_DATA)):
        if index >= MAX_WINDOWS_EVENTS:
            break
        provider, event_id = event.get("provider"), event.get("event_id")
        if provider == WER and event_id == 1001:
            counts["bugchecks"] += 1
        elif provider == KERNEL_POWER and event_id == 41:
            counts["kernel_power_41"] += 1
        elif provider == EVENTLOG and event_id == 6008:
            counts["unexpected_shutdowns"] += 1
        elif provider == WHEA:
            hardware = whea_record(event)
            key = "hardware_errors_corrected" if hardware and hardware["corrected"] else "hardware_errors_uncorrected"
            counts[key] += 1
        elif provider == KERNEL_PNP and event_id == 219:
            counts["driver_load_failures"] += 1
            name = _DRIVER.search(event.get("message") or "")
            if name and name.group(1) not in drivers and len(drivers) < MAX_NAMES:
                drivers.append(name.group(1))
        elif provider == WINDOWS_UPDATE and event_id == 20:
            counts["update_failures"] += 1
            title = _text((event.get("data") or {}).get("updateTitle"))
            if title and title not in updates and len(updates) < MAX_NAMES:
                updates.append(title)
    return {"days": days, **counts, "failed_drivers": drivers, "failed_updates": updates}


def get_system_reliability(policy: ComputerPolicy, days: int | None = None) -> dict[str, Any]:
    days = _limit(days, default=30, maximum=MAX_DAYS)
    deadline = _check(policy)
    mark_started(target=bounded_target("system_reliability"))
    if policy.windows:
        return _windows_reliability(_events(), days, deadline)
    return _linux_reliability(_journal(), policy, days, deadline)
