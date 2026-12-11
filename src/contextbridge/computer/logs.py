"""System, application and security logs (milestone 1.3, docs/phase-1-system-admin-design.md, "Logs").

One tool, ``read_logs``. ``log`` is chosen from a fixed set (``system``, ``application``,
``security``); callers never supply a channel name, query, XPath, ``journalctl`` match expression,
file or directory. Filters are typed: time range, minimum level, maximum entries and an optional
source name validated against a strict pattern. ``logs:read`` is needed for every call and
``logs:security`` as well for ``security``, at the gateway and again on the device.

Windows reads the ``System``, ``Application`` and ``Security`` channels with ``EvtQuery``; the
structured query is built here from the typed filters (:func:`windows_query`).

Linux reads the journal with ``journalctl`` from a fixed path, through :mod:`.proctree`. journald
has no separate security log, so every entry is classified by :func:`Classifier.is_security`, one
function shared by both paths: ``system`` and ``application`` drop every entry it matches (after
``journalctl`` returns, before any limit), and ``security`` returns only those entries. The owner
can extend the classification in host policy, never reduce it.

General logs are not guaranteed free of sensitive data: applications log tokens, URLs with
credentials, paths and user names. ``logs:read`` is access to potentially sensitive data.
"""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .audit import bounded_target, mark_started
from .policy import ComputerPolicy, PolicyViolation
from .proctree import ProcessTree
from .services import (
    _CHILD_ENV,
    Deadline,
    OperatingSystemDenied,
    StepInterrupted,
    run_with_deadline,
)

IS_WINDOWS = os.name == "nt"

LOG_NAMES = ("system", "application", "security")
LEVELS = ("critical", "error", "warning", "info", "debug")
DEFAULT_LEVEL = "info"
MESSAGE_LIMIT = 4 * 1024
RESPONSE_LIMIT = 1024 * 1024
DEADLINE_SECONDS = 60.0
# How many journal entries one call may look at before it stops, so a filter that matches
# almost nothing cannot scan the whole journal.
MAX_SCANNED = 100_000
_MAX_LINE = 2 * 1024 * 1024

SOURCE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{0,127}$")

JOURNALCTL_CANDIDATES: tuple[str, ...] = ("/usr/bin/journalctl", "/bin/journalctl")
# The only fields journalctl is asked for; everything else in an entry never leaves journalctl.
JOURNAL_FIELDS = (
    "__REALTIME_TIMESTAMP", "PRIORITY", "SYSLOG_FACILITY", "_TRANSPORT", "SYSLOG_IDENTIFIER", "_COMM",
    "_SYSTEMD_UNIT", "_PID", "MESSAGE",
)
_JOURNAL_PRIORITY = {"critical": 2, "error": 3, "warning": 4, "info": 6, "debug": 7}
_PRIORITY_NAMES = {0: "critical", 1: "critical", 2: "critical", 3: "error", 4: "warning", 5: "info", 6: "info",
                   7: "debug"}

WINDOWS_CHANNELS = {"system": "System", "application": "Application", "security": "Security"}
_WINDOWS_LEVELS = {
    "critical": (1,), "error": (1, 2), "warning": (1, 2, 3), "info": (0, 1, 2, 3, 4), "debug": (0, 1, 2, 3, 4, 5),
}
WINDOWS_LEVEL_NAMES = {0: "info", 1: "critical", 2: "error", 3: "warning", 4: "info", 5: "debug"}

# ------------------------------------------------------------------ security classification (Linux)

SECURITY_FACILITIES = frozenset({"4", "10"})  # auth, authpriv
SECURITY_TRANSPORTS = frozenset({"audit"})
SECURITY_IDENTIFIERS: tuple[str, ...] = (
    "sudo", "su", "sshd", "sshd-session", "login", "polkitd", "pkexec", "systemd-logind", "gdm-password",
    "passwd", "chpasswd", "useradd", "usermod",
)
# The protected security and remote-access units (see policy.BUILTIN_PROTECTED_SERVICES), by base name.
SECURITY_UNITS: tuple[str, ...] = ("sshd", "ssh", "tailscaled", "polkit", "auditd", "systemd-logind")


class LogError(RuntimeError):
    """The log query could not be done; the message says why."""


class LogCancelled(LogError):
    """The query did not finish before its deadline; it was ended and nothing is returned."""


class LogDenied(PolicyViolation):
    """ContextBridge policy refused the read."""


def normalize_log(value: Any) -> str:
    """The canonical log name for ``value``; raises for anything not one of :data:`LOG_NAMES`.

    Letter case and surrounding whitespace are ignored, so every spelling of ``security`` is
    authorized (and needs ``logs:security``) as ``security``. Anything else is refused.
    """
    if value is None:
        return "system"
    if not isinstance(value, str):
        raise TypeError("log must be a string")
    name = value.strip().casefold()
    if name not in LOG_NAMES:
        raise ValueError(f"log must be one of {', '.join(LOG_NAMES)}")
    return name


def _unit_base(unit: str) -> str:
    """``sshd@3-10.0.0.1:22.service`` and ``SSHD.service`` both become ``sshd``."""
    name = unit.strip().casefold()
    name = name.removesuffix(".service")
    return name.split("@", 1)[0]


def _values(value: Any) -> list[str]:
    """A journal field's values as text: a string, a byte array, or a list of either."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        if value and all(isinstance(b, int) for b in value):
            return [bytes(b & 0xFF for b in value).decode("utf-8", "replace")]
        return [v for item in value for v in _values(item)]
    return [str(value)]


@dataclass(frozen=True)
class Classifier:
    """Decides whether a journal entry is a security record. The general and security paths share it."""

    identifiers: frozenset[str]
    units: frozenset[str]

    @classmethod
    def for_policy(cls, policy: ComputerPolicy) -> Classifier:
        ids = {i.casefold() for i in (*SECURITY_IDENTIFIERS, *policy.logs.security_identifiers_additional)}
        units = {_unit_base(u) for u in (*SECURITY_UNITS, *policy.logs.security_units_additional)}
        return cls(frozenset(ids), frozenset(units))

    def is_security(self, entry: Mapping[str, Any]) -> bool:
        if any(v.strip() in SECURITY_FACILITIES for v in _values(entry.get("SYSLOG_FACILITY"))):
            return True
        if any(v.strip().casefold() in SECURITY_TRANSPORTS for v in _values(entry.get("_TRANSPORT"))):
            return True
        names = _values(entry.get("SYSLOG_IDENTIFIER")) + _values(entry.get("_COMM"))
        if any(n.strip().casefold() in self.identifiers for n in names):
            return True
        return any(_unit_base(u) in self.units for u in _values(entry.get("_SYSTEMD_UNIT")))


# ------------------------------------------------------------------ filters


@dataclass(frozen=True)
class Filters:
    log: str
    since: datetime | None
    until: datetime | None
    level: str
    limit: int
    source: str | None


def _parse_time(value: str | None, field: str) -> datetime | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 40:
        raise LogError(f"{field} must be an ISO 8601 date and time, e.g. 2026-12-01T08:00:00Z")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise LogError(f"{field} must be an ISO 8601 date and time, e.g. 2026-12-01T08:00:00Z") from None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)  # a time without an offset is taken as UTC
    return moment.astimezone(UTC)


def build_filters(
    policy: ComputerPolicy,
    *,
    log: Any,
    since: str | None,
    until: str | None,
    min_level: str | None,
    max_entries: int | None,
    source: str | None,
) -> Filters:
    try:
        name = normalize_log(log)
    except (TypeError, ValueError) as exc:
        raise PolicyViolation(str(exc)) from None
    level = DEFAULT_LEVEL if min_level is None else min_level
    level = level.strip().casefold() if isinstance(level, str) else ""
    if level not in LEVELS:
        raise LogError(f"min_level must be one of {', '.join(LEVELS)}")
    if source is not None and source != "":
        if not isinstance(source, str) or not SOURCE_PATTERN.match(source):
            raise LogError(
                "source must be a plain program or provider name (letters, digits, space, . _ -; up to 128)"
            )
    else:
        source = None
    start, end = _parse_time(since, "since"), _parse_time(until, "until")
    if start and end and start > end:
        raise LogError("since must not be later than until")
    cap = policy.logs.max_entries
    if max_entries is None:
        limit = cap
    elif isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
        raise LogError("max_entries must be a positive whole number")
    else:
        limit = min(max_entries, cap)
    return Filters(name, start, end, level, limit, source)


def _truncate(message: str) -> tuple[str, bool]:
    data = message.encode("utf-8")
    if len(data) <= MESSAGE_LIMIT:
        return message, False
    return data[:MESSAGE_LIMIT].decode("utf-8", "ignore"), True


class _Collector:
    """Accumulates entries up to the entry limit and the 1 MB response limit."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.entries: list[dict[str, Any]] = []
        self.size = 0
        self.truncated = False

    def add(self, entry: dict[str, Any]) -> bool:
        """Add ``entry``; False once nothing more may be added."""
        if len(self.entries) >= self.limit:
            self.truncated = True
            return False
        size = len(json.dumps(entry, default=str))
        if self.size + size > RESPONSE_LIMIT:
            self.truncated = True
            return False
        self.entries.append(entry)
        self.size += size
        return True

    @property
    def full(self) -> bool:
        return len(self.entries) >= self.limit


# ------------------------------------------------------------------ Linux: journalctl


def journalctl_path() -> str | None:
    for candidate in JOURNALCTL_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def journal_argv(executable: str, filters: Filters) -> list[str]:
    """Fixed flags plus the validated filters; never --file, --directory, --root, --merge or a raw match."""
    argv = [
        executable, "--no-pager", "--quiet", "--reverse", "--output=json",
        f"--output-fields={','.join(JOURNAL_FIELDS)}",
        f"--priority={_JOURNAL_PRIORITY[filters.level]}",
    ]
    if filters.since is not None:
        argv.append(f"--since=@{int(filters.since.timestamp())}")
    if filters.until is not None:
        argv.append(f"--until=@{int(filters.until.timestamp()) + 1}")
    if filters.source is not None:
        argv.append(f"--identifier={filters.source}")
    return argv


def _journal_entry(raw: Mapping[str, Any]) -> dict[str, Any]:
    stamp = _values(raw.get("__REALTIME_TIMESTAMP"))
    when = None
    if stamp and stamp[0].isdigit():
        when = datetime.fromtimestamp(int(stamp[0]) / 1_000_000, UTC).isoformat().replace("+00:00", "Z")
    priority = _values(raw.get("PRIORITY"))
    level = _PRIORITY_NAMES.get(int(priority[0]), "info") if priority and priority[0].isdigit() else None
    source = (_values(raw.get("SYSLOG_IDENTIFIER")) or _values(raw.get("_COMM")) or [None])[0]
    unit = (_values(raw.get("_SYSTEMD_UNIT")) or [None])[0]
    pid = (_values(raw.get("_PID")) or [""])[0]
    message, cut = _truncate("\n".join(_values(raw.get("MESSAGE"))))
    entry: dict[str, Any] = {
        "time": when, "level": level, "source": source, "unit": unit,
        "pid": int(pid) if pid.isdigit() else None, "message": message,
    }
    if cut:
        entry["message_truncated"] = True
    return entry


def _journal_visibility_note() -> str | None:
    """Why system entries may be missing: the agent's user cannot read other users' or system journals."""
    import grp  # POSIX only

    if os.geteuid() == 0:
        return None
    try:
        names = {grp.getgrgid(g).gr_name for g in os.getgroups()}
    except (KeyError, OSError):
        names = set()
    if names & {"systemd-journal", "adm", "wheel"}:
        return None
    return (
        "The agent's user is not in the systemd-journal or adm group, so the system's and other users' "
        "entries are not visible to it; the operating system, not ContextBridge, limits this."
    )


def _read_lines(stream: Any, out: queue.Queue) -> None:
    """Reader thread: journal lines into ``out``; an over-long line is skipped as a whole."""
    skipping = False
    try:
        while True:
            line = stream.readline(_MAX_LINE)
            if not line:
                break
            complete = line.endswith(b"\n")
            if skipping:
                skipping = not complete
                continue
            if not complete and len(line) >= _MAX_LINE:
                skipping = True
                out.put(("oversized", None))
                continue
            out.put(("line", line))
    except (OSError, ValueError):
        pass
    finally:
        out.put(("eof", None))


def read_journal(policy: ComputerPolicy, filters: Filters, deadline: Deadline) -> dict[str, Any]:
    exe = journalctl_path()
    if exe is None:
        raise LogError("journalctl was not found in the system directories; logs are not available.")
    classifier = Classifier.for_policy(policy)
    want_security = filters.log == "security"
    collector = _Collector(filters.limit)
    scanned = skipped = 0
    scan_limited = False
    with tempfile.TemporaryFile() as errors:
        tree = ProcessTree(
            journal_argv(exe, filters), cwd="/", env=dict(_CHILD_ENV),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors,
        )
        lines: queue.Queue = queue.Queue(maxsize=1024)
        reader = threading.Thread(target=_read_lines, args=(tree.proc.stdout, lines), daemon=True)
        reader.start()
        finished = False
        try:
            while True:
                if deadline.expired():
                    raise StepInterrupted("read")
                try:
                    kind, line = lines.get(timeout=min(0.25, max(deadline.remaining(), 0.01)))
                except queue.Empty:
                    continue
                if kind == "eof":
                    finished = True
                    break
                if kind == "oversized":
                    skipped += 1
                    continue
                scanned += 1
                if scanned > MAX_SCANNED:
                    scan_limited = True
                    break
                try:
                    raw = json.loads(line)
                except ValueError:
                    skipped += 1
                    continue
                if not isinstance(raw, dict):
                    continue
                # The classification runs on every entry, whatever the caller's filters.
                if classifier.is_security(raw) != want_security:
                    continue
                if collector.full:
                    collector.truncated = True
                    break
                if not collector.add(_journal_entry(raw)):
                    break
        except StepInterrupted:
            raise LogCancelled(
                "cancelled: the log query did not finish before the deadline and was ended; nothing is returned."
            ) from None
        finally:
            tree.kill()
            try:
                tree.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            tree.release()
            reader.join(timeout=5)
            if tree.proc.stdout is not None:
                tree.proc.stdout.close()
        errors.seek(0)
        error_text = errors.read(64 * 1024).decode("utf-8", "replace")
    code = tree.proc.returncode
    if finished and code not in (0, None) and not collector.entries:
        line = next((ln.strip() for ln in error_text.splitlines() if ln.strip()), f"journalctl exited with {code}")
        if re.search(r"permission denied|access denied|not permitted", error_text, re.IGNORECASE):
            raise OperatingSystemDenied(line[:300])
        raise LogError(line[:300])
    result: dict[str, Any] = {
        "log": filters.log,
        "entries": collector.entries,
        "returned": len(collector.entries),
        "truncated": collector.truncated or scan_limited,
        "scanned": min(scanned, MAX_SCANNED),
    }
    if scan_limited:
        result["note"] = f"Stopped after looking at {MAX_SCANNED} entries; narrow the time range or source."
    if skipped:
        result["skipped_unreadable"] = skipped
    if not want_security:
        result["excludes"] = "security and sign-in records (read them with log=security)"
    visibility = _journal_visibility_note()
    if visibility:
        result["visibility"] = visibility
    return result


# ------------------------------------------------------------------ Windows: EvtQuery


def _xpath_time(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def windows_query(filters: Filters) -> str:
    """The ``EvtQuery`` XPath built from the typed filters; no caller text reaches it unvalidated."""
    conditions = ["(" + " or ".join(f"Level={n}" for n in _WINDOWS_LEVELS[filters.level]) + ")"]
    times = []
    if filters.since is not None:
        times.append(f"@SystemTime>='{_xpath_time(filters.since)}'")
    if filters.until is not None:
        times.append(f"@SystemTime<='{_xpath_time(filters.until)}'")
    if times:
        conditions.append(f"TimeCreated[{' and '.join(times)}]")
    if filters.source is not None:
        if not SOURCE_PATTERN.match(filters.source):  # checked again: it is placed inside quotes
            raise LogError("invalid source")
        conditions.append(f"Provider[@Name='{filters.source}']")
    return f"*[System[{' and '.join(conditions)}]]"


_EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _int(text: str | None) -> int | None:
    try:
        return int(text) if text is not None else None
    except ValueError:
        return None


def event_fields(xml: str) -> dict[str, Any]:
    """The fixed fields of one rendered event (no EventData, no user SID)."""
    from defusedxml import ElementTree

    root = ElementTree.fromstring(xml)
    system = root.find(f"{_EVENT_NS}System")
    if system is None:
        return {}
    provider = system.find(f"{_EVENT_NS}Provider")
    created = system.find(f"{_EVENT_NS}TimeCreated")
    execution = system.find(f"{_EVENT_NS}Execution")
    level = _int(system.findtext(f"{_EVENT_NS}Level"))
    return {
        "time": created.get("SystemTime") if created is not None else None,
        "level": WINDOWS_LEVEL_NAMES.get(level, "info") if level is not None else None,
        "source": provider.get("Name") if provider is not None else None,
        "event_id": _int(system.findtext(f"{_EVENT_NS}EventID")),
        "pid": _int(execution.get("ProcessID")) if execution is not None else None,
        "record_id": _int(system.findtext(f"{_EVENT_NS}EventRecordID")),
    }



def read_windows(policy: ComputerPolicy, filters: Filters, deadline: Deadline) -> dict[str, Any]:  # pragma: no cover
    from . import _evt

    stop = threading.Event()
    collector = _Collector(filters.limit)
    try:
        run_with_deadline(
            lambda: _evt.query(WINDOWS_CHANNELS[filters.log], windows_query(filters), collector, stop),
            deadline,
            "read",
        )
    except StepInterrupted:
        stop.set()  # the worker stops at its next batch and closes its own handles
        raise LogCancelled(
            "cancelled: the log query did not finish before the deadline and was ended; nothing is returned."
        ) from None
    return {
        "log": filters.log,
        "entries": collector.entries,
        "returned": len(collector.entries),
        "truncated": collector.truncated,
    }


# ------------------------------------------------------------------ the tool


def supported(policy: ComputerPolicy) -> bool:
    if policy.windows:
        return IS_WINDOWS
    return sys.platform.startswith("linux") and journalctl_path() is not None


def read_logs(
    policy: ComputerPolicy,
    *,
    log: Any = "system",
    since: str | None = None,
    until: str | None = None,
    min_level: str | None = DEFAULT_LEVEL,
    max_entries: int | None = None,
    source: str | None = None,
    cancel: threading.Event | None = None,
) -> dict[str, Any]:
    filters = build_filters(
        policy, log=log, since=since, until=until, min_level=min_level, max_entries=max_entries, source=source
    )
    if not policy.logs.read:
        raise LogDenied("Reading logs is not enabled on this computer (admin.logs.read).")
    if filters.log == "security" and not policy.logs.security:
        raise LogDenied("Reading the security log is not enabled on this computer (admin.logs.security).")
    if not supported(policy):
        raise LogError("Log tools are not available on this computer.")
    deadline = Deadline(min(DEADLINE_SECONDS, policy.max_timeout_seconds), cancel)
    mark_started(target=bounded_target(filters.log))
    if policy.windows:
        return read_windows(policy, filters, deadline)
    return read_journal(policy, filters, deadline)

