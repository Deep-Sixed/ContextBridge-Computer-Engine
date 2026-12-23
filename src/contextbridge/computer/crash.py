"""System crash and reliability records (milestone 1.7a, docs/phase-1-crash-diagnostics-addendum.md).

Four tools read records *about* crashes; none opens a dump file:

- ``get_reboot_history`` (``computer:read``): boot time, how the previous run ended (``clean``,
  ``unexpected``, ``crash``) and its uptime. Never who or what initiated a shutdown, or its comment.
- ``list_system_crashes`` (``logs:read``): bug checks and unexpected reboots (Windows), kernel panics,
  oopses and pstore records (Linux), and the crash dumps present (directory listing only: id, location,
  size, time).
- ``get_crash_details`` (``logs:read``): one crash's code, parameters, faulting module, stack
  (``module!function+offset`` only) and related hardware-error records, as bounded structured fields.
- ``get_system_reliability`` (``logs:read``): counts of crashes, unexpected reboots, hardware errors,
  failed drivers and updates (Windows) or failed units (Linux), and EDAC counters.

Host policy ``diagnostics.crash.enabled`` gates all of them. ``analyze_crash_dump`` and its scope,
``diagnostics:crash``, are milestone 1.7b. Records are read with the milestone 1.3 code: the Event Log
API on Windows and ``journalctl`` (fixed path, proctree, fixed flags plus validated values) on Linux,
and a journal entry classified as security is never used. Free text is never passed through: only
values matched into the fields below, each bounded and stripped of control characters.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .audit import bounded_target, mark_started
from .logs import (
    _CHILD_ENV,
    Classification,
    Deadline,
    LogCancelled,
    _iso,
    _values,
    is_security_entry,
    journalctl_path,
)
from .policy import ComputerPolicy, PolicyViolation
from .proctree import ProcessTree

IS_WINDOWS = os.name == "nt"
DEADLINE_SECONDS = 60.0
MAX_BOOTS = 20
MAX_CRASHES = 100
MAX_FRAMES = 32
MAX_HARDWARE = 16
MAX_FIELD = 128
MAX_JOURNAL = 20_000
AFTER_BOOT = dt.timedelta(minutes=15)  # how soon after a boot its "previous run ended badly" events appear

_SYSTEM_ROOT = Path(os.environ.get("SystemRoot") or r"C:\Windows")
WINDOWS_DUMPS: tuple[tuple[str, Path, str], ...] = (
    ("minidump", _SYSTEM_ROOT / "Minidump", "*.dmp"),
    ("memory", _SYSTEM_ROOT, "MEMORY.DMP"),
    ("live_kernel_report", _SYSTEM_ROOT / "LiveKernelReports", "*.dmp"),
)
LINUX_PSTORE = Path("/sys/fs/pstore")
LINUX_KDUMP = Path("/var/crash")
LINUX_EDAC = Path("/sys/devices/system/edac/mc")

_ID = re.compile(r"^(w|k|p|d)-[0-9a-zA-Z_.-]{1,96}$")
_BOOT = re.compile(r"^[0-9a-f]{32}$")
_HEX = r"0x[0-9a-fA-F]+"
_BUGCHECK = re.compile(rf"bugcheck was: ({_HEX}) \(({_HEX}), ({_HEX}), ({_HEX}), ({_HEX})\)", re.IGNORECASE)
_PANIC = re.compile(r"Kernel panic - not syncing: (.{1,200})")
_OOPS = re.compile(r"^(?:BUG: (.{1,120})|Oops: (.{1,60})|general protection fault)")
_FRAME = re.compile(r"^\s*(?:\? )?([A-Za-z_][A-Za-z0-9_.]{0,96})\+(0x[0-9a-f]+)/0x[0-9a-f]+(?: \[([A-Za-z0-9_-]{1,64})\])?\s*$")
_MODULE = re.compile(r"\bModules linked in:")
_TAINTED_MODULE = re.compile(r"\[([A-Za-z0-9_-]{1,64})\]")
_MCE = re.compile(r"mce: \[Hardware Error\]: (.{1,160})")
_FAILED_UNIT = re.compile(r"^([A-Za-z0-9@:._\\-]{1,200}\.(?:service|mount|socket|target|timer)): Failed with result")
_WHEA_COMPONENT = re.compile(r"Component:\s*(.{1,64})")
_WHEA_TYPE = re.compile(r"Error Source:\s*(.{1,64})")

BUGCHECK_NAMES = {
    0x0A: "IRQL_NOT_LESS_OR_EQUAL", 0x1E: "KMODE_EXCEPTION_NOT_HANDLED", 0x3B: "SYSTEM_SERVICE_EXCEPTION",
    0x50: "PAGE_FAULT_IN_NONPAGED_AREA", 0x7E: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", 0x9F: "DRIVER_POWER_STATE_FAILURE",
    0xA0: "INTERNAL_POWER_ERROR", 0xC2: "BAD_POOL_CALLER", 0xD1: "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
    0xEF: "CRITICAL_PROCESS_DIED", 0x101: "CLOCK_WATCHDOG_TIMEOUT", 0x116: "VIDEO_TDR_FAILURE",
    0x124: "WHEA_UNCORRECTABLE_ERROR", 0x133: "DPC_WATCHDOG_VIOLATION", 0x139: "KERNEL_SECURITY_CHECK_FAILURE",
    0x154: "UNEXPECTED_STORE_EXCEPTION", 0x1A: "MEMORY_MANAGEMENT",
}


class CrashError(RuntimeError):
    """The records could not be read; the message says why."""


class CrashDenied(PolicyViolation):
    """ContextBridge policy refused the request."""


def clean(value: Any, limit: int = MAX_FIELD) -> str:
    """A string from a record as it may be returned: printable characters only, bounded."""
    text = "".join(c for c in str(value) if c.isprintable())
    return text[:limit]


# ------------------------------------------------------------------ record sources (replaceable in tests)


def windows_events(xpath: str, deadline: Deadline, *, limit: int) -> list[dict[str, Any]]:  # pragma: no cover - Windows
    from . import _evt

    out = []
    for fields in _evt.query("System", xpath, deadline):
        out.append(fields)
        if len(out) >= limit:
            break
    return out


def journal(args: list[str], deadline: Deadline, *, limit: int = MAX_JOURNAL) -> list[dict[str, Any]]:
    """Entries from ``journalctl --output=json`` with ``args`` (built here from validated values only)."""
    exe = journalctl_path()
    if exe is None:
        raise CrashError("journalctl was not found in the system directories.")
    tree = ProcessTree([exe, "--no-pager", "--output=json", *args], cwd="/", env={**_CHILD_ENV, "TZ": "UTC"},
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        try:
            out, err = tree.proc.communicate(timeout=max(deadline.remaining(), 0.1))
        except subprocess.TimeoutExpired:
            tree.kill()
            tree.proc.communicate()
            raise LogCancelled("cancelled: the journal query did not finish before the deadline and was ended.") from None
    finally:
        tree.release()
    if tree.proc.returncode != 0:
        line = next((ln for ln in err.decode("utf-8", "replace").splitlines() if ln.strip()), "journalctl failed")
        raise CrashError(clean(line, 300))
    entries = []
    for line in out.splitlines()[:limit]:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    if not entries and out.strip().startswith(b"["):  # --list-boots prints one JSON array
        try:
            parsed = json.loads(out)
        except ValueError:
            parsed = []
        entries = [e for e in parsed if isinstance(e, dict)][:limit]
    return entries


# ------------------------------------------------------------------ Windows


_WIN_BOOT = "*[System[(Provider[@Name='EventLog'] and (EventID=6005 or EventID=6006 or EventID=6008)) or " \
            "(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or " \
            "(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001)]]"
_WIN_CRASH = "*[System[(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or " \
             "(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001)]]"


def _when(text: Any) -> dt.datetime | None:
    if not isinstance(text, str):
        return None
    value = text.strip().replace("Z", "+00:00")
    value = re.sub(r"(\.\d{6})\d+", r"\1", value)
    try:
        when = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=dt.UTC)


def windows_reboots(events: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """Boots, newest first, each with how the run before it ended.

    6006 (clean shutdown) is logged before the next boot. 6008 (unexpected shutdown), Kernel-Power 41
    and the 1001 bug check are logged *during* the next boot, so they describe the run that ended before
    the boot they follow (within ``AFTER_BOOT``).
    """
    dated = sorted(((_when(e.get("time")), e) for e in events if _when(e.get("time"))), key=lambda p: p[0])
    starts = [when for when, e in dated if e.get("provider") == "EventLog" and e.get("event_id") == 6005]
    boots: list[dict[str, Any]] = []
    for index, start in enumerate(starts):
        entry: dict[str, Any] = {"time": _iso(start)}
        if index > 0:
            before = starts[index - 1]
            clean_stop = next((w for w, e in dated if before <= w < start and e.get("provider") == "EventLog"
                               and e.get("event_id") == 6006), None)
            after = [e for w, e in dated if start <= w < start + AFTER_BOOT]
            if any((e.get("provider") or "").endswith("SystemErrorReporting") and e.get("event_id") == 1001 for e in after):
                ended = "crash"
            elif any((e.get("provider") == "EventLog" and e.get("event_id") == 6008)
                     or ((e.get("provider") or "").endswith("Kernel-Power") and e.get("event_id") == 41) for e in after):
                ended = "unexpected"
            elif clean_stop is not None:
                ended = "clean"
            else:
                ended = "unknown"
            entry["previous_run"] = ended
            if ended == "clean" and clean_stop is not None:
                entry["previous_uptime_seconds"] = int((clean_stop - before).total_seconds())
        boots.append(entry)
    return list(reversed(boots))[:limit]


def windows_crash(event: dict[str, Any]) -> dict[str, Any]:
    provider = event.get("provider") or ""
    kind = "bugcheck" if provider.endswith("SystemErrorReporting") else "unexpected_reboot"
    crash: dict[str, Any] = {"id": f"w-{int(event.get('record_id') or 0)}", "time": event.get("time"), "type": kind}
    match = _BUGCHECK.search(event.get("message") or "")
    if match:
        code = int(match.group(1), 16)
        crash["code"] = {"value": f"0x{code:08X}", "name": BUGCHECK_NAMES.get(code)}
    return crash


def dump_id(path: Path, st: os.stat_result) -> str:
    """A dump's id: a digest of where it is and which version of it was listed."""
    return "d-" + hashlib.sha256(f"{path}|{st.st_size}|{st.st_mtime_ns}".encode()).hexdigest()[:24]


def _dump_entry(path: Path, st: os.stat_result, location: str, name: str) -> dict[str, Any]:
    return {"id": dump_id(path, st), "location": location, "name": clean(name, 64), "size": st.st_size,
            "time": _iso(dt.datetime.fromtimestamp(st.st_mtime, tz=dt.UTC))}


def listed_dumps(policy: ComputerPolicy) -> list[tuple[dict[str, Any], Path]]:
    """Every dump this agent lists itself, with its path: the only files analyze_crash_dump may use."""
    return _windows_dump_paths() if policy.windows else _kdump_paths()


def windows_dumps(limit: int) -> list[dict[str, Any]]:
    """The dumps present: location, size and time from a directory listing; never opened."""
    return [entry for entry, _ in _windows_dump_paths()][:limit]


def _windows_dump_paths() -> list[tuple[dict[str, Any], Path]]:
    found = []
    for location, folder, pattern in WINDOWS_DUMPS:
        try:
            paths = sorted(folder.glob(pattern)) if "*" in pattern else [folder / pattern]
        except OSError:
            continue
        for path in paths:
            try:
                st = path.lstat()
            except OSError:
                continue
            if not path.is_file() or path.is_symlink():
                continue
            found.append((_dump_entry(path, st, location, path.name), path))
    found.sort(key=lambda d: d[0]["time"], reverse=True)
    return found


def _whea(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for event in events:
        message = event.get("message") or ""
        record: dict[str, Any] = {"time": event.get("time"), "event_id": event.get("event_id"),
                                  "corrected": event.get("level") not in (1, 2)}
        for key, pattern in (("component", _WHEA_COMPONENT), ("error_type", _WHEA_TYPE)):
            match = pattern.search(message)
            if match:
                record[key] = clean(match.group(1).strip(), 64)
        out.append(record)
        if len(out) >= MAX_HARDWARE:
            break
    return out


# ------------------------------------------------------------------ Linux


def _security_free(entries: list[dict[str, Any]], classification: Classification) -> list[dict[str, Any]]:
    return [e for e in entries if not is_security_entry(e, classification)]


def _boots(deadline: Deadline) -> list[dict[str, Any]]:
    boots = []
    for entry in journal(["--list-boots"], deadline, limit=1000):
        boot = entry.get("boot_id")
        if isinstance(boot, str) and _BOOT.match(boot):
            boots.append(entry)
    boots.sort(key=lambda b: int(b.get("first_entry") or 0), reverse=True)
    return boots


def _usec(value: Any) -> dt.datetime | None:
    try:
        return dt.datetime.fromtimestamp(int(value) / 1_000_000, tz=dt.UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def kernel_findings(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    """A panic or oops in a boot's kernel log (oldest first): its class, reason, stack and module list."""
    found: dict[str, Any] | None = None
    frames: list[str] = []
    modules: list[str] = []
    hardware: list[dict[str, Any]] = []
    in_trace = False
    for entry in entries:
        for line in "\n".join(_values(entry, "MESSAGE")).splitlines():
            panic = _PANIC.search(line)
            oops = _OOPS.search(line)
            mce = _MCE.search(line)
            if mce and len(hardware) < MAX_HARDWARE:
                hardware.append({"time": _iso(_usec(entry.get("__REALTIME_TIMESTAMP")) or dt.datetime.now(dt.UTC)),
                                 "error_type": "mce", "detail": clean(mce.group(1), 128)})
            if panic and (found is None or found["type"] != "panic"):
                found = {"type": "panic", "reason": clean(panic.group(1).strip()),
                         "time": _usec(entry.get("__REALTIME_TIMESTAMP"))}
            elif oops and found is None:
                found = {"type": "oops", "reason": clean((oops.group(1) or oops.group(2) or "general protection fault").strip()),
                         "time": _usec(entry.get("__REALTIME_TIMESTAMP"))}
            if "Call Trace:" in line:
                in_trace = True
                continue
            if in_trace:
                frame = _FRAME.match(line)
                if frame and len(frames) < MAX_FRAMES:
                    module = frame.group(3) or "kernel"
                    frames.append(f"{module}!{frame.group(1)}+{frame.group(2)}")
                    continue
                if line.strip() in ("</TASK>", "<TASK>"):
                    continue
                in_trace = False
            if _MODULE.search(line) and not modules:
                modules = [clean(m, 64) for m in line.split(":", 1)[1].split()[:64]]
    if found is None and not hardware:
        return None
    result = found or {"type": "mce", "reason": "machine check", "time": None}
    result["stack"] = frames
    result["hardware"] = hardware
    culprit = next((f.split("!")[0] for f in frames if not f.startswith("kernel!")), None)
    result["module"] = {"name": culprit} if culprit else None
    return result


def _pstore() -> list[dict[str, Any]]:
    out = []
    try:
        names = sorted(p for p in LINUX_PSTORE.iterdir() if re.match(r"^[A-Za-z0-9_.-]{1,64}$", p.name))
    except OSError:
        return out
    for path in names[:MAX_CRASHES]:
        try:
            st = path.lstat()
        except OSError:
            continue
        if path.is_symlink() or not path.is_file():
            continue
        out.append({"id": f"p-{path.name}", "time": _iso(dt.datetime.fromtimestamp(st.st_mtime, tz=dt.UTC)),
                    "type": "panic" if "dmesg" in path.name else "pstore", "source": "pstore"})
    return out


def _kdumps() -> list[dict[str, Any]]:
    return [entry for entry, _ in _kdump_paths()]


def _kdump_paths() -> list[tuple[dict[str, Any], Path]]:
    out = []
    try:
        folders = sorted(LINUX_KDUMP.iterdir())
    except OSError:
        return out
    for folder in folders[:MAX_CRASHES]:
        if folder.is_symlink() or not folder.is_dir():
            continue
        for name in ("vmcore", "dump.vmcore"):
            path = folder / name
            try:
                st = path.lstat()
            except OSError:
                continue
            if path.is_symlink() or not path.is_file():
                continue
            out.append((_dump_entry(path, st, "kdump", f"{folder.name}/{name}"), path))
    return out


def _previous_boot_kernel(boot: str, deadline: Deadline, classification: Classification) -> list[dict[str, Any]]:
    return _security_free(journal(["-k", "-b", boot], deadline), classification)


def _clean_shutdown(boot: str, deadline: Deadline) -> bool:
    return bool(journal(["-b", boot, "--identifier=systemd-shutdown", "--lines=1"], deadline, limit=1))


# ------------------------------------------------------------------ the tools


def supported(policy: ComputerPolicy) -> bool:
    if policy.windows:
        return IS_WINDOWS
    return os.name != "nt" and journalctl_path() is not None


def _enabled(policy: ComputerPolicy) -> Deadline:
    if not policy.crash.enabled:
        raise CrashDenied("Crash diagnostics are not enabled on this computer (diagnostics.crash.enabled).")
    if not supported(policy):
        raise CrashError("Crash diagnostics are not available on this computer.")
    return Deadline(min(DEADLINE_SECONDS, policy.max_timeout_seconds))


def _limit(value: Any, default: int, maximum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise CrashDenied("limit must be a whole number.")
    return max(1, min(value, maximum)) if value else default


def get_reboot_history(policy: ComputerPolicy, *, limit: int = 10) -> dict[str, Any]:
    deadline = _enabled(policy)
    limit = _limit(limit, 10, MAX_BOOTS)
    mark_started(target=bounded_target("reboot history"))
    if policy.windows:
        boots = windows_reboots(windows_events(_WIN_BOOT, deadline, limit=2000), limit)
        return {"boots": boots}
    classification = Classification.for_policy(policy)
    found = _boots(deadline)[:limit]
    boots = []
    for index, boot in enumerate(found):
        start, end = _usec(boot.get("first_entry")), _usec(boot.get("last_entry"))
        boots.append({"time": _iso(start) if start else None})
        if index == 0:
            continue  # the running boot has not ended
        # A previous boot: how it ended and how long it ran, shown on the boot that followed it.
        boot_id = boot["boot_id"]
        if _clean_shutdown(boot_id, deadline):
            ended = "clean"
        elif kernel_findings(_previous_boot_kernel(boot_id, deadline, classification)):
            ended = "crash"
        else:
            ended = "unexpected"
        boots[index - 1]["previous_run"] = ended
        if start and end:
            boots[index - 1]["previous_uptime_seconds"] = int((end - start).total_seconds())
    return {"boots": boots}


def list_system_crashes(policy: ComputerPolicy, *, limit: int = 50) -> dict[str, Any]:
    deadline = _enabled(policy)
    limit = _limit(limit, 50, MAX_CRASHES)
    mark_started(target=bounded_target("crashes"))
    if policy.windows:
        crashes = [windows_crash(e) for e in windows_events(_WIN_CRASH, deadline, limit=limit)]
        return {"crashes": crashes, "dumps": windows_dumps(limit)}
    classification = Classification.for_policy(policy)
    crashes = []
    for boot in _boots(deadline)[1:MAX_BOOTS + 1]:
        finding = kernel_findings(_previous_boot_kernel(boot["boot_id"], deadline, classification))
        if finding:
            when = finding.get("time") or _usec(boot.get("last_entry"))
            crashes.append({"id": f"k-{boot['boot_id']}", "time": _iso(when) if when else None,
                            "type": finding["type"], "source": "kernel log"})
        if len(crashes) >= limit:
            break
    crashes.extend(_pstore())
    return {"crashes": crashes[:limit], "dumps": _kdumps()[:limit]}


def _crash_id(value: Any) -> str:
    if not isinstance(value, str) or not _ID.match(value):
        raise CrashDenied("id must be a crash id from list_system_crashes.")
    return value


def get_crash_details(policy: ComputerPolicy, id: str) -> dict[str, Any]:
    deadline = _enabled(policy)
    crash_id = _crash_id(id)
    mark_started(target=bounded_target(crash_id))
    kind, _, rest = crash_id.partition("-")
    if kind == "d":
        raise CrashDenied("That is a dump; its contents are only read by analyze_crash_dump.")
    if policy.windows:
        if kind != "w" or not rest.isdigit():
            raise CrashDenied("id must be a crash id from list_system_crashes.")
        found = windows_events(f"*[System[EventRecordID={int(rest)}]]", deadline, limit=1)
        if not found or not windows_crash(found[0])["id"] == crash_id:
            raise CrashError(f"No crash {crash_id}.")
        event = found[0]
        crash = windows_crash(event)
        details: dict[str, Any] = {"crash": {k: crash[k] for k in ("id", "time", "type")}}
        match = _BUGCHECK.search(event.get("message") or "")
        if match:
            details["code"] = crash["code"]
            details["parameters"] = [match.group(i).lower() for i in range(2, 6)]
        when = _when(event.get("time"))
        if when is not None:
            window = (when - dt.timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            after = (when + dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.999Z")
            whea = windows_events(
                "*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger'] and "
                f"TimeCreated[@SystemTime>='{window}' and @SystemTime<='{after}']]]", deadline, limit=MAX_HARDWARE)
            details["hardware"] = _whea(whea)
        details["findings"] = findings(details)
        return details
    if kind == "k":
        if not _BOOT.match(rest):
            raise CrashDenied("id must be a crash id from list_system_crashes.")
        if rest not in {b["boot_id"] for b in _boots(deadline)}:
            raise CrashError(f"No crash {crash_id}.")
        finding = kernel_findings(_previous_boot_kernel(rest, deadline, Classification.for_policy(policy)))
        if not finding:
            raise CrashError(f"No crash {crash_id}.")
        details = {
            "crash": {"id": crash_id, "time": _iso(finding["time"]) if finding.get("time") else None, "type": finding["type"]},
            "code": {"value": None, "name": finding["reason"]},
            "module": finding["module"], "stack": finding["stack"], "hardware": finding["hardware"],
        }
        details["findings"] = findings(details)
        return details
    if kind == "p":
        names = {c["id"] for c in _pstore()}
        if crash_id not in names:
            raise CrashError(f"No crash {crash_id}.")
        try:
            text = (LINUX_PSTORE / rest).read_text(encoding="utf-8", errors="replace")[: 512 * 1024]
        except OSError as exc:
            raise CrashError(f"The pstore record could not be read: {exc.strerror}.") from None
        entries = [{"MESSAGE": line} for line in text.splitlines()]
        finding = kernel_findings(entries) or {"type": "pstore", "reason": "record", "stack": [], "hardware": [],
                                               "module": None, "time": None}
        details = {"crash": {"id": crash_id, "time": None, "type": finding["type"]},
                   "code": {"value": None, "name": finding["reason"]}, "module": finding["module"],
                   "stack": finding["stack"], "hardware": finding["hardware"]}
        details["findings"] = findings(details)
        return details
    raise CrashDenied("id must be a crash id from list_system_crashes.")


def findings(details: dict[str, Any]) -> list[dict[str, Any]]:
    """What the records support, with a confidence. Records alone never confirm a root cause."""
    out = []
    module = details.get("module") or {}
    code = (details.get("code") or {}).get("name")
    hardware = details.get("hardware") or []
    if any(not h.get("corrected", False) for h in hardware) or code == "WHEA_UNCORRECTABLE_ERROR":
        out.append({"confidence": "suspected", "reason": "uncorrected_hardware_error", "based_on": ["hardware", "code"]})
    if module.get("name"):
        out.append({"confidence": "suspected", "reason": "module_on_faulting_stack", "based_on": ["stack", "module"]})
    if code and not out:
        out.append({"confidence": "insufficient_evidence", "reason": "code_without_attribution", "based_on": ["code"]})
    if not out:
        out.append({"confidence": "insufficient_evidence", "reason": "no_usable_evidence", "based_on": []})
    return out[:8]


_WIN_RELIABILITY = {
    "bugchecks": "(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001)",
    "unexpected_reboots": "(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41)",
    "hardware_errors": "(Provider[@Name='Microsoft-Windows-WHEA-Logger'])",
    "driver_failures": "(Provider[@Name='Microsoft-Windows-Kernel-PnP'] and (Level=1 or Level=2))",
    "update_failures": "(Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and EventID=20)",
}


def get_system_reliability(policy: ComputerPolicy, *, days: int = 30) -> dict[str, Any]:
    deadline = _enabled(policy)
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 365:
        raise CrashDenied("days must be a whole number from 1 to 365.")
    mark_started(target=bounded_target(f"reliability {days}d"))
    since = dt.datetime.now(dt.UTC) - dt.timedelta(days=days)
    if policy.windows:
        stamp = since.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        counts: dict[str, Any] = {}
        for name, clause in _WIN_RELIABILITY.items():
            found = windows_events(f"*[System[{clause} and TimeCreated[@SystemTime>='{stamp}']]]", deadline, limit=1000)
            counts[name] = {"count": len(found), **({"latest": found[0].get("time")} if found else {})}
        return {"days": days, "counts": counts}
    classification = Classification.for_policy(policy)
    boots = [b for b in _boots(deadline) if (_usec(b.get("last_entry")) or since) >= since][:MAX_BOOTS]
    per_boot = []
    for boot in boots[1:]:
        finding = kernel_findings(_previous_boot_kernel(boot["boot_id"], deadline, classification))
        per_boot.append({"time": _iso(_usec(boot.get("first_entry"))) if boot.get("first_entry") else None,
                         "panics": int(bool(finding and finding["type"] == "panic")),
                         "oopses": int(bool(finding and finding["type"] == "oops")),
                         "machine_checks": len(finding["hardware"]) if finding else 0})
    failed: list[str] = []
    if len(boots) > 1:
        for entry in _security_free(journal(["-b", boots[1]["boot_id"], "--identifier=systemd"], deadline), classification):
            for line in _values(entry, "MESSAGE"):
                match = _FAILED_UNIT.match(line)
                if match and clean(match.group(1)) not in failed:
                    failed.append(clean(match.group(1)))
    return {"days": days, "boots": per_boot, "failed_units_previous_boot": failed[:64], "edac": _edac()}


def _edac() -> list[dict[str, Any]]:
    out = []
    try:
        controllers = sorted(p for p in LINUX_EDAC.iterdir() if re.match(r"^mc\d{1,3}$", p.name))
    except OSError:
        return out
    for mc in controllers[:16]:
        counts = {}
        for name in ("ce_count", "ue_count"):
            try:
                counts[name] = int((mc / name).read_text().strip())
            except (OSError, ValueError):
                counts[name] = None
        out.append({"controller": mc.name, "corrected": counts["ce_count"], "uncorrected": counts["ue_count"]})
    return out

