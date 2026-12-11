"""System, application and security logs (milestone 1.3, docs/phase-1-system-admin-design.md, "Logs").

One tool, ``read_logs``. The log is chosen from a fixed set (``system``, ``application``, ``security``);
a caller never supplies a channel, query, XPath, ``journalctl`` match, file or directory. Filters are
typed: a time range, a minimum level, an optional source name checked against a strict pattern, and a
limit. ``logs:read`` is needed for every call and ``logs:security`` as well for ``security`` (the
argument rule in :mod:`.authz`); host policy (``admin.logs``) enables the tool and, separately, the
security log.

**Windows** reads the ``System``, ``Application`` and ``Security`` channels through the Event Log API
(``wevtapi``, :mod:`._evt`), with a structured query the agent builds from the typed filters.

**Linux** runs ``journalctl --output=json --reverse`` from a fixed system directory (never PATH),
through :mod:`.proctree`, with fixed flags plus validated ``--since``, ``--until``, ``--priority`` and
``--identifier``, and never ``--file``, ``--directory``, ``--root``, ``--merge`` or a raw match. journald
has no separate security log, so every entry is classified by :func:`is_security_entry` (one function
for both paths): ``system`` and ``application`` drop every security entry, and ``security`` keeps only
those, *before* the limit is applied, whatever the filters. The newest entries come first; once the
limit is reached the process is ended.

Each entry has a fixed set of fields (time, level, source, unit, process ID, event ID, message).
Messages are cut to 4 KB and a response to 1 MB. Nothing else from the record (command lines, user
IDs, boot IDs, event data) is returned, and log contents are never written to the audit log.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .audit import bounded_target, mark_started
from .policy import ComputerPolicy, PolicyViolation
from .proctree import ProcessTree

IS_WINDOWS = os.name == "nt"

LOG_NAMES = ("system", "application", "security")
LEVELS = ("critical", "error", "warning", "info", "verbose")
DEFAULT_LIMIT = 100
MAX_ENTRIES = 1000
MAX_MESSAGE_CHARS = 4096
MAX_RESPONSE_BYTES = 1024 * 1024
DEADLINE_SECONDS = 60.0
POLL_SECONDS = 0.25
# How many journal entries one call may look at before it stops, whatever it found: a general read on a
# machine whose recent journal is mostly security entries must not scan forever.
MAX_SCANNED = 200_000
_MAX_LINE_BYTES = 1024 * 1024

# Fixed places journalctl is run from; PATH is never searched.
JOURNALCTL_CANDIDATES: tuple[str, ...] = ("/usr/bin/journalctl", "/bin/journalctl")
_CHILD_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    "LANG": "C",
    "SYSTEMD_PAGER": "cat",
    "SYSTEMD_COLORS": "0",
    "SYSTEMD_LESS": "",
}

# A source name: a journald SYSLOG_IDENTIFIER or a Windows event provider. No quotes, brackets or
# other characters that mean something in a query, and never a leading "-".
_SOURCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.@:+/-]{0,127}$")

# ---------------------------------------------------------------- Linux security classification
# The single list both paths use (design, "Linux: preventing a bypass of security-log authorization").
# Host policy can add to it (admin.logs.security_identifiers_additional / _units_additional), never
# remove from it.

SECURITY_FACILITIES = frozenset({"4", "10"})  # auth, authpriv
SECURITY_IDENTIFIERS: tuple[str, ...] = (
    "sudo", "su", "sshd", "sshd-session", "login", "polkitd", "pkexec", "systemd-logind",
    "gdm-password", "passwd", "chpasswd", "useradd", "usermod",
)
# The protected security and remote-access units (policy.BUILTIN_PROTECTED_SERVICES' Linux remote-access
# and security entries). A unit's template instances ("sshd@3-10.0.0.2:22-10.0.0.9:51234.service")
# count as the template.
SECURITY_UNITS: tuple[str, ...] = (
    "sshd.service", "ssh.service", "tailscaled.service", "polkit.service", "systemd-logind.service",
    "auditd.service",
)


class LogError(RuntimeError):
    """The log could not be read; the message says why."""


class LogOperatingSystemDenied(LogError):
    """The operating system refused (not ContextBridge policy)."""

    def __init__(self, detail: str) -> None:
        super().__init__(f"Denied by the operating system: {detail}")


class LogCancelled(LogError):
    """The read did not finish by its deadline; it was ended and nothing was returned."""


class LogDenied(PolicyViolation):
    """ContextBridge policy refused the read."""


# ------------------------------------------------------------------ arguments


def normalize_log(value: Any) -> str:
    """The canonical log name for ``value``; the argument rule authorizes and runs with this value.

    Case and surrounding space are ignored (``casefold``, so every spelling of ``security`` is the
    security log). Anything else is refused.
    """
    if not isinstance(value, str):
        raise ValueError("log must be one of system, application, security")
    name = value.strip().casefold()
    if name not in LOG_NAMES:
        raise ValueError("log must be one of system, application, security")
    return name


def _source(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not _SOURCE.match(value):
        raise LogDenied("source must be a plain source name (letters, digits, space and . _ @ : + / -).")
    return value


def _when(value: Any, name: str) -> dt.datetime | None:
    """An ISO 8601 time as an aware UTC datetime (a time without a zone is taken as UTC)."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 64:
        raise LogDenied(f"{name} must be an ISO 8601 date and time.")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        when = dt.datetime.fromisoformat(text)
    except ValueError:
        raise LogDenied(f"{name} must be an ISO 8601 date and time.") from None
    if when.tzinfo is None:
        when = when.replace(tzinfo=dt.UTC)
    return when.astimezone(dt.UTC)


@dataclass(frozen=True)
class Query:
    log: str
    since: dt.datetime | None = None
    until: dt.datetime | None = None
    min_level: str | None = None
    source: str | None = None
    limit: int = DEFAULT_LIMIT


@dataclass
class Deadline:
    seconds: float
    expires: float = field(init=False)

    def __post_init__(self) -> None:
        self.expires = time.monotonic() + self.seconds

    def remaining(self) -> float:
        return max(0.0, self.expires - time.monotonic())

    def expired(self) -> bool:
        return self.remaining() <= 0


# ------------------------------------------------------------------ results


@dataclass
class Collector:
    """Entries kept so far, within the entry, message and response limits."""

    limit: int
    entries: list[dict[str, Any]] = field(default_factory=list)
    size: int = 0
    truncated: bool = False  # stopped at a limit with more entries (possibly) left
    messages_truncated: int = 0

    def full(self) -> bool:
        return len(self.entries) >= self.limit or self.truncated

    def add(self, entry: dict[str, Any]) -> None:
        message = entry.get("message")
        if isinstance(message, str) and len(message) > MAX_MESSAGE_CHARS:
            entry["message"] = message[:MAX_MESSAGE_CHARS]
            entry["message_truncated"] = True
            self.messages_truncated += 1
        cost = len(json.dumps(entry, ensure_ascii=False, default=str).encode("utf-8")) + 2
        if self.size + cost > MAX_RESPONSE_BYTES:
            self.truncated = True
            return
        self.size += cost
        self.entries.append(entry)


def _iso(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).isoformat().replace("+00:00", "Z")


# ------------------------------------------------------------------ Linux


def journalctl_path() -> str | None:
    for candidate in JOURNALCTL_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


# journald PRIORITY (syslog severity) for each minimum level, and the level each priority is shown as.
_PRIORITY_FOR_LEVEL = {"critical": 2, "error": 3, "warning": 4, "info": 6, "verbose": 7}
_LEVEL_FOR_PRIORITY = {0: "critical", 1: "critical", 2: "critical", 3: "error", 4: "warning",
                       5: "info", 6: "info", 7: "verbose"}


def _values(entry: dict[str, Any], key: str) -> list[str]:
    """A journal field's values as text: journald repeats a field as a list, and sends binary as bytes."""
    raw = entry.get(key)
    if raw is None:
        return []
    items = raw if isinstance(raw, list) and not all(isinstance(i, int) for i in raw) else [raw]
    out = []
    for item in items:
        if isinstance(item, list):  # binary data: a list of byte values
            try:
                out.append(bytes(item).decode("utf-8", "replace"))
            except (TypeError, ValueError):
                continue
        elif item is not None:
            out.append(str(item))
    return out


def _unit_key(unit: str) -> str:
    """A unit as compared for classification: case-folded, an instance reduced to its template."""
    unit = unit.strip().casefold()
    if "@" in unit and unit.endswith(".service"):
        unit = unit.split("@", 1)[0] + ".service"
    elif not unit.endswith(".service") and "." not in unit:
        unit += ".service"
    return unit


@dataclass(frozen=True)
class Classification:
    """Which journal entries are security entries: the built-in list plus the owner's additions."""

    identifiers: frozenset[str]
    units: frozenset[str]

    @classmethod
    def for_policy(cls, policy: ComputerPolicy) -> Classification:
        logs = policy.logs
        return cls(
            identifiers=frozenset(i.casefold() for i in SECURITY_IDENTIFIERS + logs.security_identifiers_additional),
            units=frozenset(_unit_key(u) for u in SECURITY_UNITS + logs.security_units_additional),
        )


def is_security_entry(entry: dict[str, Any], classification: Classification) -> bool:
    """Whether a journal entry is a security record (the one function both paths use)."""
    if any(v.strip() in SECURITY_FACILITIES for v in _values(entry, "SYSLOG_FACILITY")):
        return True
    if any(v.strip().casefold() == "audit" for v in _values(entry, "_TRANSPORT")):
        return True
    for key in ("SYSLOG_IDENTIFIER", "_COMM"):
        if any(v.strip().casefold() in classification.identifiers for v in _values(entry, key)):
            return True
    for key in ("_SYSTEMD_UNIT", "UNIT", "OBJECT_SYSTEMD_UNIT"):
        if any(_unit_key(v) in classification.units for v in _values(entry, key)):
            return True
    return False


def journal_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """The fixed fields shown for a journal entry, and nothing else."""
    out: dict[str, Any] = {}
    stamp = (_values(entry, "__REALTIME_TIMESTAMP") or [""])[0]
    if stamp.isdigit():
        out["time"] = _iso(dt.datetime.fromtimestamp(int(stamp) / 1_000_000, tz=dt.UTC))
    priority = (_values(entry, "PRIORITY") or [""])[0]
    out["level"] = _LEVEL_FOR_PRIORITY.get(int(priority), "info") if priority.isdigit() else "info"
    source = (_values(entry, "SYSLOG_IDENTIFIER") or _values(entry, "_COMM") or [None])[0]
    out["source"] = source
    unit = (_values(entry, "_SYSTEMD_UNIT") or [None])[0]
    if unit is not None:
        out["unit"] = unit
    pid = (_values(entry, "_PID") or [""])[0]
    if pid.isdigit():
        out["pid"] = int(pid)
    message = _values(entry, "MESSAGE")
    out["message"] = "\n".join(message) if message else ""
    return out


def journal_argv(executable: str, query: Query) -> list[str]:
    """``journalctl``'s arguments: fixed flags plus validated filters, nothing else."""
    argv = [executable, "--no-pager", "--output=json", "--reverse"]
    if query.since is not None:
        argv.append(f"--since=@{int(query.since.timestamp())}")
    if query.until is not None:
        argv.append(f"--until=@{int(query.until.timestamp())}")
    if query.min_level is not None:
        argv.append(f"--priority={_PRIORITY_FOR_LEVEL[query.min_level]}")  # this level and more severe
    if query.source is not None:
        argv.append(f"--identifier={query.source}")
    return argv


_JOURNAL_DENIED = re.compile(r"insufficient permissions|permission denied|access denied", re.IGNORECASE)


def _read_lines(stream: Any, out: queue.Queue[bytes | None]) -> None:
    """Hand ``stream``'s lines to ``out`` (a line longer than the cap is replaced by b""), then None."""
    try:
        while True:
            line = stream.readline(_MAX_LINE_BYTES)
            if not line:
                break
            if not line.endswith(b"\n") and len(line) >= _MAX_LINE_BYTES:
                while True:  # skip the rest of an oversized line
                    rest = stream.readline(_MAX_LINE_BYTES)
                    if not rest or rest.endswith(b"\n"):
                        break
                line = b""
            out.put(line)
    except (OSError, ValueError):
        pass
    finally:
        out.put(None)


def read_journal(policy: ComputerPolicy, query: Query, deadline: Deadline) -> dict[str, Any]:
    executable = journalctl_path()
    if executable is None:
        raise LogError("journalctl was not found in the system directories; logs are not available.")
    classification = Classification.for_policy(policy)
    want_security = query.log == "security"
    collector = Collector(query.limit)
    scanned = dropped = 0
    tree = ProcessTree(
        journal_argv(executable, query), cwd="/", env=dict(_CHILD_ENV),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    lines: queue.Queue[bytes | None] = queue.Queue(maxsize=1024)
    errors: list[bytes] = []
    reader = threading.Thread(target=_read_lines, args=(tree.proc.stdout, lines), name="journal-out", daemon=True)
    err_reader = threading.Thread(
        target=lambda: errors.append(tree.proc.stderr.read(64 * 1024)), name="journal-err", daemon=True,  # type: ignore[union-attr]
    )
    reader.start()
    err_reader.start()
    ended_early = False
    try:
        while True:
            if deadline.expired():
                tree.kill()
                raise LogCancelled(
                    "cancelled: the log query did not finish before the deadline and was ended; nothing was returned."
                )
            try:
                line = lines.get(timeout=min(POLL_SECONDS, max(deadline.remaining(), 0.01)))
            except queue.Empty:
                continue
            if line is None:
                break
            if not line.strip():
                continue
            scanned += 1
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            # Classified before anything is kept or counted against the limit.
            if is_security_entry(entry, classification) != want_security:
                dropped += 1
            else:
                collector.add(journal_entry(entry))
            if collector.full() or scanned >= MAX_SCANNED:
                if not collector.truncated:
                    collector.truncated = True
                ended_early = True
                break
    finally:
        if ended_early or deadline.expired():
            tree.kill()
        try:
            tree.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            tree.kill()
            tree.proc.wait()
        tree.release()
        reader.join(1)
        err_reader.join(1)
    stderr = b"".join(errors).decode("utf-8", "replace")
    if not ended_early and tree.proc.returncode not in (0, None):
        first = next((ln.strip() for ln in stderr.splitlines() if ln.strip()), "journalctl failed")
        if _JOURNAL_DENIED.search(stderr):
            raise LogOperatingSystemDenied(
                f"{first[:300]}. The agent does not elevate; membership in systemd-journal (or adm) lets it read "
                "the system journal."
            )
        raise LogError(first[:300])
    result: dict[str, Any] = {"entries": collector.entries, "truncated": collector.truncated}
    if collector.messages_truncated:
        result["messages_truncated"] = collector.messages_truncated
    if "not seeing messages from other users and the system" in stderr:
        result["note"] = ("Only this user's entries are visible: the agent's account is not in systemd-journal "
                          "(or adm). ContextBridge does not elevate.")
    if scanned >= MAX_SCANNED and len(collector.entries) < query.limit:
        result["note"] = f"Stopped after looking at {MAX_SCANNED} entries; narrow the time range or source."
    return result


# ------------------------------------------------------------------ Windows


WINDOWS_CHANNELS = {"system": "System", "application": "Application", "security": "Security"}
# Event Log levels: 1 critical, 2 error, 3 warning, 4 information, 5 verbose (0 is "log always").
_WIN_LEVELS_FOR = {"critical": (1,), "error": (1, 2), "warning": (1, 2, 3), "info": (0, 1, 2, 3, 4),
                   "verbose": None}
_LEVEL_FOR_WIN = {0: "info", 1: "critical", 2: "error", 3: "warning", 4: "info", 5: "verbose"}


def windows_xpath(query: Query) -> str:
    """The structured query for ``query``'s filters; every value in it was validated or computed here."""
    parts = []
    levels = _WIN_LEVELS_FOR.get(query.min_level) if query.min_level else None
    if levels:
        parts.append("(" + " or ".join(f"Level={n}" for n in levels) + ")")
    if query.since is not None:
        parts.append(f"TimeCreated[@SystemTime>='{query.since.strftime('%Y-%m-%dT%H:%M:%S.000Z')}']")
    if query.until is not None:
        parts.append(f"TimeCreated[@SystemTime<='{query.until.strftime('%Y-%m-%dT%H:%M:%S.999Z')}']")
    if query.source is not None:
        if "'" in query.source or '"' in query.source:  # the pattern already excludes these
            raise LogDenied("source must be a plain source name.")
        parts.append(f"Provider[@Name='{query.source}']")
    return "*" if not parts else "*[System[" + " and ".join(parts) + "]]"


_EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def event_data(xml: str, names: tuple[str, ...]) -> dict[str, str]:
    """The named ``EventData`` values of one rendered event, and no others.

    Only a caller-fixed allowlist of names is read (a bug-check code, say); every other insertion string
    stays out, as does anything outside ``EventData``. An empty ``names`` returns nothing.
    """
    if not names:
        return {}
    from defusedxml import ElementTree

    root = ElementTree.fromstring(xml)
    out: dict[str, str] = {}
    section = root.find(f"{_EVENT_NS}EventData")
    if section is None:
        return out
    for node in section.findall(f"{_EVENT_NS}Data"):
        name = node.get("Name")
        if name in names and name not in out:
            out[name] = (node.text or "").strip()[:512]
    return out


def windows_entry(fields: dict[str, Any]) -> dict[str, Any]:
    """The fixed fields shown for an event (from :mod:`._evt`), and nothing else."""
    out: dict[str, Any] = {}
    if fields.get("time"):
        out["time"] = fields["time"]
    level = fields.get("level")
    out["level"] = _LEVEL_FOR_WIN.get(level, "info") if isinstance(level, int) else "info"
    out["source"] = fields.get("provider")
    if isinstance(fields.get("event_id"), int):
        out["event_id"] = fields["event_id"]
    if isinstance(fields.get("pid"), int):
        out["pid"] = fields["pid"]
    message = fields.get("message")
    if isinstance(message, str):
        out["message"] = message
    else:
        out["message"] = ""
        out["message_unavailable"] = True
    return out


def read_windows(query: Query, deadline: Deadline) -> dict[str, Any]:  # pragma: no cover - Windows
    from . import _evt

    collector = Collector(query.limit)
    for fields in _evt.query(WINDOWS_CHANNELS[query.log], windows_xpath(query), deadline):
        collector.add(windows_entry(fields))
        if collector.full():
            collector.truncated = True
            break
    result: dict[str, Any] = {"entries": collector.entries, "truncated": collector.truncated}
    if collector.messages_truncated:
        result["messages_truncated"] = collector.messages_truncated
    return result


# ------------------------------------------------------------------ the tool


def supported(policy: ComputerPolicy) -> bool:
    """Whether this agent implements ``read_logs`` for ``policy``'s platform."""
    if policy.windows:
        return IS_WINDOWS
    return sys.platform.startswith("linux") and journalctl_path() is not None


def read_logs(
    policy: ComputerPolicy,
    log: str = "system",
    *,
    since: str | None = None,
    until: str | None = None,
    min_level: str | None = None,
    source: str | None = None,
    limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    settings = policy.logs
    if not settings.read:
        raise LogDenied("Reading logs is not enabled on this computer (admin.logs.read).")
    try:
        name = normalize_log(log)
    except ValueError as exc:
        raise LogDenied(str(exc)) from None
    if name == "security" and not settings.security:
        raise LogDenied("Reading the security log is not enabled on this computer (admin.logs.security).")
    if min_level is not None and min_level not in LEVELS:
        raise LogDenied(f"min_level must be one of {', '.join(LEVELS)}.")
    if not isinstance(limit, int) or isinstance(limit, bool):
        raise LogDenied("limit must be a whole number.")
    query = Query(
        log=name, since=_when(since, "since"), until=_when(until, "until"), min_level=min_level,
        source=_source(source), limit=max(1, min(limit, settings.max_entries)),
    )
    if query.since and query.until and query.since > query.until:
        raise LogDenied("since must be before until.")
    if not supported(policy):
        raise LogError("Log reading is not available on this computer.")
    deadline = Deadline(min(DEADLINE_SECONDS, policy.max_timeout_seconds))
    mark_started(target=bounded_target(f"log:{name}"))
    result = read_windows(query, deadline) if policy.windows else read_journal(policy, query, deadline)
    return {"log": name, "count": len(result["entries"]), **result}
