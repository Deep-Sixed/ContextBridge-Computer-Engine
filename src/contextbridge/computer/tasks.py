"""Scheduled tasks (milestone 1.5, docs/phase-1-system-admin-design.md, "Scheduled tasks").

``list_scheduled_tasks`` (``computer:read``) lists the tasks the agent's account can see: on Windows
through ``schtasks /Query /XML``; on Linux the systemd timers and the cron tables (``/etc/crontab``,
``/etc/cron.d`` and the agent user's own). ``create_scheduled_task`` and ``delete_scheduled_task``
(``admin:write`` and ``computer:execute``) are Windows only and work only in the ``\\ContextBridge\\``
folder. Host policy ``admin.scheduled_tasks`` is ``off`` (default), ``read`` or ``manage``.

Callers never send XML. A task is built here from typed fields (a name, one ``Exec`` action, one
trigger, an optional working directory and time limit) and **registered disabled**: the agent reads it
back and checks every rule (the agent's own account, ``LeastPrivilege``, ``InteractiveToken``, ``Exec``
actions only, hard termination allowed, at most 72 hours) and that it is what was asked for, and only
then enables it and reads it back again. Any failure deletes the task; if that fails too, the error says
the task is present but disabled. Success is never reported unless every step passed. ``replace``
keeps the old definition until the new one is verified and enabled, and restores it otherwise.

Action arguments are never returned: a task's action shows its executable and how many arguments it
has, as for services. ``schtasks.exe`` comes from ``%SystemRoot%\\System32`` and ``systemctl`` and
``crontab`` from fixed system directories, all through :mod:`.proctree` with an argument list.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import shlex
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as SafeET

from .audit import bounded_target, mark_started
from .policy import ComputerPolicy, PolicyViolation
from .proctree import ProcessTree
from .services import (
    Deadline,
    StepInterrupted,
    SystemctlBackend,
    _count_windows_arguments,
    split_exec_start,
)

IS_WINDOWS = os.name == "nt"

FOLDER = "\\ContextBridge\\"
NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"
_N = f"{{{NS}}}"
MAX_HOURS = 72
DEFAULT_LIMIT = 200
MAX_LIMIT = 1000
DEADLINE_SECONDS = 60.0
POLL_SECONDS = 0.1
_MAX_OUTPUT = 16 * 1024 * 1024
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")
_WIN_ABSOLUTE = re.compile(r'^[A-Za-z]:\\[^"<>|?*\x00-\x1f]*$')
DAYS = ("sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday")
TRIGGERS = ("once", "daily", "weekly", "logon", "idle")

CRONTAB_CANDIDATES = ("/usr/bin/crontab", "/bin/crontab")
CRON_FILES = (Path("/etc/crontab"),)
CRON_DIRS = (Path("/etc/cron.d"),)
_CRON_SHELL = re.compile(r"[;&|<>`$(){}\n\\%]")
_CHILD_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C"}


class TaskError(RuntimeError):
    """The task could not be read, created or deleted; the message says why."""


class TaskOperatingSystemDenied(TaskError):
    def __init__(self, detail: str) -> None:
        super().__init__(f"Denied by the operating system: {detail}")


class TaskDenied(PolicyViolation):
    """ContextBridge policy refused the request or the task definition."""


# ------------------------------------------------------------------ the definition


@dataclass(frozen=True)
class Trigger:
    kind: str
    start: dt.datetime | None = None
    every: int = 1
    days: tuple[str, ...] = ()


@dataclass(frozen=True)
class Definition:
    name: str
    executable: str
    arguments: tuple[str, ...]
    trigger: Trigger
    working_directory: str | None = None
    time_limit_hours: int = MAX_HOURS

    @property
    def path(self) -> str:
        return FOLDER + self.name


def task_name(value: Any) -> str:
    if not isinstance(value, str) or not _NAME.match(value):
        raise TaskDenied("name must be 1-64 letters, digits, spaces, dots, dashes or underscores, starting "
                         "with a letter or digit; tasks live in the \\ContextBridge\\ folder.")
    return value


def _windows_path(value: Any, what: str) -> str:
    if not isinstance(value, str) or len(value) > 260 or not _WIN_ABSOLUTE.match(value) or ".." in value.split("\\"):
        raise TaskDenied(f"{what} must be an absolute Windows path such as C:\\Tools\\app.exe.")
    return value


def _start(value: Any) -> dt.datetime:
    if not isinstance(value, str):
        raise TaskDenied("trigger.start must be an ISO 8601 date and time.")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        when = dt.datetime.fromisoformat(text)
    except ValueError:
        raise TaskDenied("trigger.start must be an ISO 8601 date and time.") from None
    if when.tzinfo is None:
        raise TaskDenied("trigger.start needs a time zone (for example 2026-12-12T09:00:00Z).")
    return when.astimezone(dt.UTC).replace(microsecond=0)


def parse_trigger(raw: Any) -> Trigger:
    if not isinstance(raw, dict):
        raise TaskDenied("trigger must be an object with a type.")
    kind = raw.get("type")
    if kind not in TRIGGERS:
        raise TaskDenied(f"trigger.type must be one of {', '.join(TRIGGERS)}.")
    allowed = {"once": {"type", "start"}, "daily": {"type", "start", "every"},
               "weekly": {"type", "start", "every", "days"}, "logon": {"type"}, "idle": {"type"}}[kind]
    extra = sorted(set(raw) - allowed)
    if extra:
        raise TaskDenied(f"trigger type {kind} does not take {', '.join(extra)}.")
    if kind in ("logon", "idle"):
        return Trigger(kind)
    start = _start(raw.get("start"))
    every = raw.get("every", 1)
    if not isinstance(every, int) or isinstance(every, bool) or not 1 <= every <= 365:
        raise TaskDenied("trigger.every must be a whole number from 1 to 365.")
    days: tuple[str, ...] = ()
    if kind == "weekly":
        listed = raw.get("days")
        if not isinstance(listed, list) or not listed or not all(isinstance(d, str) for d in listed):
            raise TaskDenied("A weekly trigger needs days, such as [\"monday\", \"thursday\"].")
        folded = {d.casefold() for d in listed}
        if not folded <= set(DAYS):
            raise TaskDenied(f"days must be from {', '.join(DAYS)}.")
        days = tuple(sorted(folded, key=DAYS.index))
    return Trigger(kind, start, every, days)


def parse_definition(
    name: Any, executable: Any, arguments: Any, trigger: Any, working_directory: Any = None,
    time_limit_hours: Any = MAX_HOURS,
) -> Definition:
    args = [] if arguments is None else arguments
    if not isinstance(args, list) or len(args) > 64 or not all(
        isinstance(a, str) and "\x00" not in a and "\n" not in a and "\r" not in a and len(a) <= 2048 for a in args
    ):
        raise TaskDenied("arguments must be a list of at most 64 single-line strings.")
    if not isinstance(time_limit_hours, int) or isinstance(time_limit_hours, bool) or not 1 <= time_limit_hours <= MAX_HOURS:
        raise TaskDenied(f"time_limit_hours must be a whole number from 1 to {MAX_HOURS}.")
    return Definition(
        name=task_name(name),
        executable=_windows_path(executable, "executable"),
        arguments=tuple(args),
        trigger=parse_trigger(trigger),
        working_directory=None if working_directory in (None, "") else _windows_path(working_directory, "working_directory"),
        time_limit_hours=time_limit_hours,
    )


def _boundary(when: dt.datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_xml(definition: Definition, user_sid: str) -> str:
    """The task XML for ``definition``, always disabled; every value is placed by ElementTree (escaped)."""
    ET.register_namespace("", NS)
    task = ET.Element(f"{_N}Task", {"version": "1.2"})
    info = ET.SubElement(task, f"{_N}RegistrationInfo")
    ET.SubElement(info, f"{_N}Description").text = "Created by ContextBridge"
    triggers = ET.SubElement(task, f"{_N}Triggers")
    trig = definition.trigger
    if trig.kind == "once":
        node = ET.SubElement(triggers, f"{_N}TimeTrigger")
        ET.SubElement(node, f"{_N}StartBoundary").text = _boundary(trig.start)  # type: ignore[arg-type]
    elif trig.kind in ("daily", "weekly"):
        node = ET.SubElement(triggers, f"{_N}CalendarTrigger")
        ET.SubElement(node, f"{_N}StartBoundary").text = _boundary(trig.start)  # type: ignore[arg-type]
        if trig.kind == "daily":
            sched = ET.SubElement(node, f"{_N}ScheduleByDay")
            ET.SubElement(sched, f"{_N}DaysInterval").text = str(trig.every)
        else:
            sched = ET.SubElement(node, f"{_N}ScheduleByWeek")
            ET.SubElement(sched, f"{_N}WeeksInterval").text = str(trig.every)
            days = ET.SubElement(sched, f"{_N}DaysOfWeek")
            for day in trig.days:
                ET.SubElement(days, f"{_N}{day.capitalize()}")
    elif trig.kind == "logon":
        node = ET.SubElement(triggers, f"{_N}LogonTrigger")
        ET.SubElement(node, f"{_N}UserId").text = user_sid
    else:
        node = ET.SubElement(triggers, f"{_N}IdleTrigger")
    ET.SubElement(node, f"{_N}Enabled").text = "true"
    principals = ET.SubElement(task, f"{_N}Principals")
    principal = ET.SubElement(principals, f"{_N}Principal", {"id": "Author"})
    ET.SubElement(principal, f"{_N}UserId").text = user_sid
    ET.SubElement(principal, f"{_N}LogonType").text = "InteractiveToken"
    ET.SubElement(principal, f"{_N}RunLevel").text = "LeastPrivilege"
    settings = ET.SubElement(task, f"{_N}Settings")
    for tag, text in (
        ("MultipleInstancesPolicy", "IgnoreNew"), ("DisallowStartIfOnBatteries", "false"),
        ("StopIfGoingOnBatteries", "false"), ("AllowHardTerminate", "true"), ("StartWhenAvailable", "false"),
        ("AllowStartOnDemand", "true"), ("Enabled", "false"), ("Hidden", "false"),
        ("ExecutionTimeLimit", f"PT{definition.time_limit_hours}H"),
    ):
        ET.SubElement(settings, f"{_N}{tag}").text = text
    if trig.kind == "idle":
        idle = ET.SubElement(settings, f"{_N}IdleSettings")
        ET.SubElement(idle, f"{_N}StopOnIdleEnd").text = "true"
        ET.SubElement(idle, f"{_N}RestartOnIdle").text = "false"
    actions = ET.SubElement(task, f"{_N}Actions", {"Context": "Author"})
    exec_ = ET.SubElement(actions, f"{_N}Exec")
    ET.SubElement(exec_, f"{_N}Command").text = definition.executable
    if definition.arguments:
        ET.SubElement(exec_, f"{_N}Arguments").text = subprocess.list2cmdline(list(definition.arguments))
    if definition.working_directory:
        ET.SubElement(exec_, f"{_N}WorkingDirectory").text = definition.working_directory
    return '<?xml version="1.0" encoding="UTF-16"?>\n' + ET.tostring(task, encoding="unicode")


# ------------------------------------------------------------------ checking a registered task

_DURATION = re.compile(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$")


def _hours(duration: str) -> float | None:
    match = _DURATION.match(duration.strip())
    if not match or duration.strip() in ("P", "PT"):
        return None
    d, h, m, s = (int(x) if x else 0 for x in match.groups())
    return d * 24 + h + m / 60 + s / 3600


def parse_task_xml(text: str) -> ET.Element:
    """A task's XML as schtasks prints it (the encoding declaration removed: the text is already decoded)."""
    body = re.sub(r"^\ufeff?\s*<\?xml[^>]*\?>", "", text.strip(), count=1)
    try:
        return SafeET.fromstring(body)
    except ET.ParseError as exc:
        raise TaskError(f"The task definition could not be read ({exc}).") from None


def _text(node: ET.Element | None, path: str) -> str | None:
    if node is None:
        return None
    found = node.find("/".join(f"{_N}{part}" for part in path.split("/")))
    return found.text.strip() if found is not None and found.text is not None else None


def check_task(root: ET.Element, user_sid: str, expected: Definition | None = None) -> list[str]:
    """Every rule the task breaks (empty: none). With ``expected``, also where it differs from what was asked."""
    problems: list[str] = []
    principals = root.findall(f"{_N}Principals/{_N}Principal")
    if len(principals) != 1:
        problems.append("the task must have exactly one principal")
    for principal in principals:
        if principal.find(f"{_N}GroupId") is not None:
            problems.append("a group principal is not allowed")
        user = _text(principal, "UserId")
        if (user or "").casefold() != user_sid.casefold():
            problems.append("the task must run as the agent's own account")
        if (_text(principal, "LogonType") or "InteractiveToken") != "InteractiveToken":
            problems.append("only InteractiveToken logon is allowed (no stored password, no S4U)")
        if (_text(principal, "RunLevel") or "LeastPrivilege") != "LeastPrivilege":
            problems.append("the task must run with LeastPrivilege")
    actions = root.find(f"{_N}Actions")
    children = list(actions) if actions is not None else []
    if not children:
        problems.append("the task must have an action")
    for child in children:
        if child.tag != f"{_N}Exec":
            problems.append(f"only Exec actions are allowed, not {child.tag.removeprefix(_N)}")
    if len(children) > 1:
        problems.append("the task must have exactly one action")
    settings = root.find(f"{_N}Settings")
    if (_text(settings, "AllowHardTerminate") or "true").casefold() == "false":
        problems.append("AllowHardTerminate=false is not allowed")
    limit = _text(settings, "ExecutionTimeLimit")
    hours = MAX_HOURS if limit is None else _hours(limit)
    if hours is None or hours <= 0 or hours > MAX_HOURS:
        problems.append(f"the execution time limit must be set and at most {MAX_HOURS} hours")
    if expected is not None:
        problems.extend(_differences(root, user_sid, expected))
    return problems


def _differences(root: ET.Element, user_sid: str, expected: Definition) -> list[str]:
    exec_ = root.find(f"{_N}Actions/{_N}Exec")
    want_args = subprocess.list2cmdline(list(expected.arguments)) if expected.arguments else None
    got = (_text(exec_, "Command"), _text(exec_, "Arguments"), _text(exec_, "WorkingDirectory"))
    out = []
    if got != (expected.executable, want_args, expected.working_directory):
        out.append("the registered action differs from the one requested")
    triggers = root.find(f"{_N}Triggers")
    kinds = [t.tag.removeprefix(_N) for t in (list(triggers) if triggers is not None else [])]
    want = {"once": "TimeTrigger", "daily": "CalendarTrigger", "weekly": "CalendarTrigger",
            "logon": "LogonTrigger", "idle": "IdleTrigger"}[expected.trigger.kind]
    if kinds != [want]:
        out.append("the registered trigger differs from the one requested")
    elif expected.trigger.kind == "logon":
        if (_text(triggers[0], "UserId") or "").casefold() != user_sid.casefold():  # type: ignore[index]
            out.append("the logon trigger must be for the agent's own account")
    elif expected.trigger.start is not None:
        start = _text(triggers[0], "StartBoundary")  # type: ignore[index]
        if start is None or _start(start if start[-1:] in "Zz" or "+" in start[10:] else start + "Z") != expected.trigger.start:
            out.append("the registered start time differs from the one requested")
    return out


def task_enabled(root: ET.Element) -> bool:
    return (_text(root.find(f"{_N}Settings"), "Enabled") or "true").casefold() == "true"


def task_view(path: str, root: ET.Element) -> dict[str, Any]:
    """The fixed fields shown for a task: never action arguments."""
    principal = root.find(f"{_N}Principals/{_N}Principal")
    triggers = root.find(f"{_N}Triggers")
    view: dict[str, Any] = {
        "path": path,
        "enabled": task_enabled(root),
        "account": _text(principal, "UserId") or _text(principal, "GroupId"),
        "run_level": _text(principal, "RunLevel") or "LeastPrivilege",
        "triggers": [t.tag.removeprefix(_N) for t in (list(triggers) if triggers is not None else [])],
        "actions": [],
    }
    actions = root.find(f"{_N}Actions")
    for child in list(actions) if actions is not None else []:
        kind = child.tag.removeprefix(_N)
        if kind != "Exec":
            view["actions"].append({"type": kind})
            continue
        args = _text(child, "Arguments")
        view["actions"].append({
            "type": "Exec", "executable": _text(child, "Command"),
            "argument_count": _count_windows_arguments(args) if args else 0,
        })
    return view


# ------------------------------------------------------------------ schtasks


def schtasks_path() -> str:
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    return os.path.join(root, "System32", "schtasks.exe")


def _decode(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    for encoding in ("utf-8", "mbcs" if IS_WINDOWS else "latin-1"):
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1")


class Interrupted(Exception):
    """A schtasks process was ended by the deadline while it ran."""


def run_schtasks(args: list[str], deadline: Deadline) -> tuple[int, str, str]:  # pragma: no cover - Windows
    """Run ``schtasks.exe`` with ``args`` through proctree; end it at the deadline."""
    if deadline.expired():
        raise StepInterrupted("schtasks")
    tree = ProcessTree([schtasks_path(), *args], cwd=None, env=dict(os.environ),
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        while True:
            try:
                out, err = tree.proc.communicate(timeout=min(POLL_SECONDS, max(deadline.remaining(), 0.01)))
                break
            except subprocess.TimeoutExpired:
                if deadline.expired():
                    tree.kill()
                    tree.proc.communicate()
                    raise Interrupted() from None
    finally:
        tree.release()
    return tree.proc.returncode, _decode(out[:_MAX_OUTPUT]), _decode(err[:_MAX_OUTPUT])


Runner = Callable[[list[str], Deadline], tuple[int, str, str]]


def _runner() -> Runner:
    return run_schtasks


def _sid() -> str:  # pragma: no cover - Windows
    from ._winreg import current_user_sid

    return current_user_sid()


class Schtasks:
    """The operations, on top of a runner (``schtasks.exe``, or a fake in tests)."""

    def __init__(self, run: Runner, deadline: Deadline) -> None:
        self.run = run
        self.deadline = deadline

    def _ok(self, args: list[str], what: str) -> str:
        code, out, err = self.run(args, self.deadline)
        if code != 0:
            text = (err or out).strip().splitlines()
            line = text[0][:300] if text else "schtasks failed"
            if re.search(r"access is denied", line, re.IGNORECASE):
                raise TaskOperatingSystemDenied(f"{what}: {line}. The agent does not elevate.")
            raise TaskError(f"{what}: {line}")
        return out

    def query(self, path: str) -> ET.Element | None:
        code, out, err = self.run(["/Query", "/TN", path, "/XML"], self.deadline)
        if code != 0:
            if re.search(r"cannot find|does not exist", err + out, re.IGNORECASE):
                return None
            raise TaskError(f"reading {path}: {(err or out).strip()[:300]}")
        return parse_task_xml(out)

    def query_xml(self, path: str) -> str | None:
        code, out, _err = self.run(["/Query", "/TN", path, "/XML"], self.deadline)
        return out if code == 0 else None

    def create(self, path: str, xml: str, *, replace: bool) -> None:
        handle, name = tempfile.mkstemp(prefix="cb-task-", suffix=".xml")  # in this user's own temp folder
        try:
            with os.fdopen(handle, "wb") as fh:
                fh.write(xml.encode("utf-16"))  # with a byte-order mark, as schtasks expects
            self._ok(["/Create", "/TN", path, "/XML", name, *(["/F"] if replace else [])], f"creating {path}")
        finally:
            try:
                os.unlink(name)
            except OSError:
                pass

    def enable(self, path: str, on: bool) -> None:
        self._ok(["/Change", "/TN", path, "/ENABLE" if on else "/DISABLE"], f"{'enabling' if on else 'disabling'} {path}")

    def delete(self, path: str) -> None:
        self._ok(["/Delete", "/TN", path, "/F"], f"deleting {path}")

    def list_all(self) -> list[tuple[str, ET.Element]]:
        out = self._ok(["/Query", "/XML", "ONE"], "listing tasks")
        body = re.sub(r"^\ufeff?\s*<\?xml[^>]*\?>", "", out.strip(), count=1)
        parser = SafeET.DefusedXMLParser(target=ET.TreeBuilder(insert_comments=True))
        parser.feed(body)
        root = parser.close()
        found: list[tuple[str, ET.Element]] = []
        path = None
        for node in list(root):
            if node.tag is ET.Comment:
                path = (node.text or "").strip()
            elif node.tag == f"{_N}Task" and path:
                found.append((path, node))
                path = None
        return found


# ------------------------------------------------------------------ Linux listing


def _fixed(candidates: tuple[str, ...]) -> str | None:
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def cron_command(command: str) -> dict[str, Any]:
    """A cron command as shown: its executable and argument count, or withheld when it is shell syntax."""
    if _CRON_SHELL.search(command):
        return {"executable": None, "argument_count": None, "executable_path_withheld": "the command uses shell syntax"}
    try:
        words = shlex.split(command)
    except ValueError:
        words = []
    if not words:
        return {"executable": None, "argument_count": None, "executable_path_withheld": "the command could not be split"}
    return {"executable": words[0], "argument_count": len(words) - 1}


def parse_crontab(text: str, source: str, *, system: bool) -> list[dict[str, Any]]:
    """Entries of one crontab; system tables (/etc/crontab, /etc/cron.d) have a user field."""
    entries = []
    for raw in text.splitlines()[:5000]:
        line = raw.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue
        fields = line.split()
        if fields[0].startswith("@"):
            schedule, rest = fields[0], fields[1:]
        else:
            schedule, rest = " ".join(fields[:5]), fields[5:]
            if len(fields) < 6:
                continue
        user = None
        if system:
            if not rest:
                continue
            user, rest = rest[0], rest[1:]
        if not rest:
            continue
        command = line.split(None, (1 if fields[0].startswith("@") else 5) + (1 if system else 0))[-1]
        entry = {"source": source, "schedule": schedule, **({"user": user} if user else {}),
                 "actions": [{"type": "command", **cron_command(command)}]}
        entries.append(entry)
    return entries


def _read_small(path: Path) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > 1024 * 1024:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def linux_tasks(deadline: Deadline) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    systemctl = None
    try:
        systemctl = SystemctlBackend()
    except Exception:  # noqa: BLE001 -- no systemd: cron only
        systemctl = None
    if systemctl is not None:
        out = systemctl._checked(["list-units", "--type=timer", "--all", "--no-legend", "--plain", "--full"], deadline, "timers")
        timers = [line.split()[0] for line in out.splitlines() if line.split() and line.split()[0].endswith(".timer")]
        blocks = systemctl.show(timers, ("Id", "Unit", "ActiveState", "UnitFileState"), deadline, "timers") if timers else []
        units = [(b.get("Unit") or [""])[0] for b in blocks]
        targets = {}
        wanted = [u for u in units if u]
        if wanted:
            for block in systemctl.show(wanted, ("Id", "ExecStart"), deadline, "timer units"):
                targets[(block.get("Id") or [""])[0]] = block
        for block, unit in zip(blocks, units, strict=False):
            exe, count, withheld = split_exec_start(targets.get(unit, {}).get("ExecStart", []))
            action = {"type": "unit", "unit": unit, "executable": exe, "argument_count": count}
            if withheld:
                action["executable_path_withheld"] = withheld
            tasks.append({
                "source": "systemd", "path": (block.get("Id") or [""])[0],
                "enabled": (block.get("UnitFileState") or [""])[0] in ("enabled", "static", "enabled-runtime"),
                "state": (block.get("ActiveState") or [""])[0], "actions": [action],
            })
    for path in CRON_FILES:
        text = _read_small(path)
        if text is not None:
            tasks.extend(parse_crontab(text, str(path), system=True))
    for folder in CRON_DIRS:
        try:
            names = sorted(p for p in folder.iterdir() if re.match(r"^[A-Za-z0-9_-]+$", p.name))[:200]
        except OSError:
            names = []
        for path in names:
            text = _read_small(path)
            if text is not None:
                tasks.extend(parse_crontab(text, str(path), system=True))
    crontab = _fixed(CRONTAB_CANDIDATES)
    if crontab is not None:
        tree = ProcessTree([crontab, "-l"], cwd="/", env=dict(_CHILD_ENV), stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            out, _ = tree.proc.communicate(timeout=max(deadline.remaining(), 0.1))
        except subprocess.TimeoutExpired:
            tree.kill()
            tree.proc.communicate()
            raise StepInterrupted("crontab") from None
        finally:
            tree.release()
        if tree.proc.returncode == 0:
            tasks.extend(parse_crontab(out[:1024 * 1024].decode("utf-8", "replace"), "user crontab", system=False))
    return tasks


# ------------------------------------------------------------------ the tools


def supported(policy: ComputerPolicy) -> bool:
    if policy.windows:
        return IS_WINDOWS
    return sys.platform.startswith("linux")


def manage_supported(policy: ComputerPolicy) -> bool:
    return policy.windows and IS_WINDOWS


def _deadline(policy: ComputerPolicy) -> Deadline:
    return Deadline(min(DEADLINE_SECONDS, policy.max_timeout_seconds))


def _cancelled(step: str) -> TaskError:
    return TaskError(f"cancelled: the task query ({step}) did not finish before the deadline and was ended; nothing changed.")


def list_scheduled_tasks(
    policy: ComputerPolicy, *, filter: str | None = None, offset: int = 0, limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    if policy.scheduled_tasks not in ("read", "manage"):
        raise TaskDenied("Listing scheduled tasks is not enabled on this computer (admin.scheduled_tasks).")
    if not supported(policy):
        raise TaskError("Scheduled tasks are not available on this computer.")
    limit = max(1, min(int(limit), MAX_LIMIT))
    offset = max(0, int(offset))
    deadline = _deadline(policy)
    mark_started()
    try:
        if policy.windows:
            views = [task_view(path, root) for path, root in Schtasks(_runner(), deadline).list_all()]
        else:
            views = linux_tasks(deadline)
    except (StepInterrupted, Interrupted) as exc:
        raise _cancelled(getattr(exc, "step", "schtasks")) from None
    if filter:
        needle = filter.casefold()
        views = [v for v in views if needle in str(v.get("path") or v.get("source") or "").casefold()]
    page = views[offset:offset + limit]
    end = offset + len(page)
    return {"tasks": page, "total": len(views), "offset": offset,
            "next_offset": end if end < len(views) else None, "truncated": end < len(views)}


def _manage(policy: ComputerPolicy) -> None:
    if policy.scheduled_tasks != "manage":
        raise TaskDenied("Managing scheduled tasks is not enabled on this computer (admin.scheduled_tasks: manage).")
    if not manage_supported(policy):
        raise TaskError("Creating and deleting scheduled tasks is available only on Windows.")


def create_scheduled_task(
    policy: ComputerPolicy, name: str, executable: str, trigger: dict[str, Any], *,
    arguments: list[str] | None = None, working_directory: str | None = None,
    time_limit_hours: int = MAX_HOURS, replace: bool = False,
) -> dict[str, Any]:
    _manage(policy)
    definition = parse_definition(name, executable, arguments, trigger, working_directory, time_limit_hours)
    sid = _sid()
    xml = build_xml(definition, sid)
    problems = check_task(parse_task_xml(xml), sid)
    if problems:  # what we built must pass our own rules
        raise TaskDenied("; ".join(problems))
    ops = Schtasks(_runner(), _deadline(policy))
    path = definition.path
    mark_started(target=bounded_target(path), operation="replace" if replace else "create")
    try:
        old_xml = ops.query_xml(path)
        if old_xml is not None and not replace:
            raise TaskDenied(f"{path} already exists; pass replace=true to replace it.")
        if old_xml is not None:
            ops.enable(path, False)  # the old version can no longer run while it is replaced
        try:
            ops.create(path, xml, replace=old_xml is not None)
            _verify(ops, path, sid, definition, enabled=False)
            ops.enable(path, True)
            _verify(ops, path, sid, definition, enabled=True)
        except Exception as exc:
            raise _roll_back(ops, path, old_xml, exc) from exc
    except Interrupted:
        return {"path": path, "outcome": "indeterminate", "step": "schtasks",
                "note": "schtasks was ended at the deadline; check with list_scheduled_tasks."}
    return {"path": path, "outcome": "completed", "enabled": True, "replaced": old_xml is not None}


def _verify(ops: Schtasks, path: str, sid: str, definition: Definition, *, enabled: bool) -> None:
    root = ops.query(path)
    if root is None:
        raise TaskError(f"{path} was not found after it was registered.")
    problems = check_task(root, sid, definition)
    if task_enabled(root) != enabled:
        problems.append(f"the task is {'enabled' if task_enabled(root) else 'disabled'}, expected "
                        f"{'enabled' if enabled else 'disabled'}")
    if problems:
        raise TaskError(f"{path} did not verify after registration: {'; '.join(problems)}.")


def _roll_back(ops: Schtasks, path: str, old_xml: str | None, cause: Exception) -> Exception:
    """Undo a failed create or replace; the error always says what state the task is left in."""
    if isinstance(cause, Interrupted):
        return cause
    if old_xml is not None:
        try:
            ops.create(path, re.sub(r"^\ufeff?\s*<\?xml[^>]*\?>", '<?xml version="1.0" encoding="UTF-16"?>',
                                    old_xml.strip(), count=1), replace=True)
            return TaskError(f"{cause} The previous definition of {path} was restored.")
        except Exception:  # noqa: BLE001 -- reported below
            try:
                ops.enable(path, False)
                return TaskError(f"{cause} The previous definition of {path} could not be restored; {path} is "
                                 "present but disabled.")
            except Exception:  # noqa: BLE001
                return TaskError(f"{cause} The previous definition of {path} could not be restored, and its state "
                                 "could not be confirmed; check with list_scheduled_tasks.")
    try:
        ops.delete(path)
        return TaskError(f"{cause} {path} was deleted.")
    except Exception:  # noqa: BLE001 -- reported below
        return TaskError(f"{cause} Deleting {path} failed: it is present but disabled.")


def delete_scheduled_task(policy: ComputerPolicy, name: str) -> dict[str, Any]:
    _manage(policy)
    path = FOLDER + task_name(name)
    ops = Schtasks(_runner(), _deadline(policy))
    mark_started(target=bounded_target(path), operation="delete")
    try:
        if ops.query_xml(path) is None:
            raise TaskError(f"No scheduled task {path}.")
        ops.delete(path)
        if ops.query_xml(path) is not None:
            raise TaskError(f"{path} is still present after deletion.")
    except Interrupted:
        return {"path": path, "outcome": "indeterminate", "step": "delete",
                "note": "schtasks was ended at the deadline; check with list_scheduled_tasks."}
    return {"path": path, "outcome": "completed"}
