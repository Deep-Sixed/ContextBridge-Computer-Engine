"""Service inspection and control (milestone 1.2, docs/phase-1-system-admin-design.md, "Services").

Tools: ``list_services`` and ``get_service`` (``computer:read``); ``stop_service`` (``admin:write``);
``start_service``, ``restart_service`` and ``set_service_start_type`` (``admin:write`` and
``computer:execute``). Host policy (``admin.services``) enables each group, and every control
operation needs the service in ``admin.services.control`` and outside the protected list.

Windows uses the Service Control Manager through ``ctypes`` (advapi32); start type is changed with
``ChangeServiceConfigW`` and nothing else in the configuration is touched. Linux uses ``systemctl``
from a fixed system directory (never PATH), run through :mod:`.proctree` with an argument list and a
fixed environment, and only for ``.service`` units.

What is returned for a service is fixed: name, display name, state, start type, process ID, account,
executable path, and whether it has arguments and how many. Arguments, environment, credentials and
failure actions are never returned under any scope. The executable path is split from the arguments
here, and withheld too when it cannot be split unambiguously.

Every call has a deadline. A read that runs out of time is ended (its process tree killed) and
reported as cancelled. A write reports exactly one outcome: ``completed`` (the OS finished the
change), ``submitted`` (the OS accepted it but it had not finished by the deadline), ``indeterminate``
(it may or may not have been handed to the OS: a ``systemctl`` process was ended while running, or
a native call had not returned) or ``cancelled`` (shown not to have been handed to the OS).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from .audit import bounded_target, current_call, mark_started
from .policy import ComputerPolicy, PolicyViolation, service_key
from .proctree import ProcessTree

IS_WINDOWS = os.name == "nt"

DEFAULT_LIST_LIMIT = 200
MAX_LIST_LIMIT = 1000
DEADLINE_SECONDS = 60.0
POLL_SECONDS = 0.25
START_TYPES = ("automatic", "manual", "disabled")
# How many units a dependency or conflict walk may visit before ContextBridge refuses, rather than
# act on a partial answer.
MAX_RELATED_UNITS = 512
_SHOW_CHUNK = 100
_MAX_OUTPUT_BYTES = 8 * 1024 * 1024

# Fixed places systemctl is run from. PATH is never searched, so a program earlier on PATH named
# systemctl is never run in its place.
SYSTEMCTL_CANDIDATES: tuple[str, ...] = ("/usr/bin/systemctl", "/bin/systemctl", "/usr/sbin/systemctl", "/sbin/systemctl")
_CHILD_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    "LANG": "C",
    "SYSTEMD_PAGER": "cat",
    "SYSTEMD_COLORS": "0",
}

# The only properties ever requested from `systemctl show`, so a property added to systemd later
# (or Environment=, EnvironmentFile=, which are never asked for) cannot leak through.
SHOW_PROPERTIES = (
    "Id", "Names", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState",
    "MainPID", "User", "DynamicUser", "ExecStart",
)
IDENTITY_PROPERTIES = ("Id", "Names", "LoadState")
# Units that stopping (or restarting) a unit also stops: reverse Requires=, Requisite=, BindsTo=, PartOf=.
STOP_PROPAGATION = ("RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf")
# Units that starting a unit also starts, and the units their start stops.
START_PULLS = ("Requires", "Requisite", "Wants", "BindsTo")
START_STOPS = ("Conflicts", "ConflictedBy")


class ServiceError(RuntimeError):
    """The service query or change could not be done; the message says why."""


class ServiceNotFound(ServiceError):
    """No such service on this computer."""


class OperatingSystemDenied(ServiceError):
    """The operating system refused the operation (not ContextBridge policy)."""

    def __init__(self, detail: str) -> None:
        super().__init__(f"Denied by the operating system: {detail}")


class ServiceCancelled(ServiceError):
    """A read did not finish by its deadline; it was ended and nothing changed."""


class ServiceDenied(PolicyViolation):
    """ContextBridge policy refused the operation."""


# ------------------------------------------------------------------ deadlines


@dataclass
class Deadline:
    """When the call's own work must end, and an optional cancel signal."""

    seconds: float
    cancel: threading.Event | None = None
    expires: float = field(init=False)

    def __post_init__(self) -> None:
        self.expires = time.monotonic() + self.seconds

    def remaining(self) -> float:
        return max(0.0, self.expires - time.monotonic())

    def expired(self) -> bool:
        return self.remaining() <= 0 or (self.cancel is not None and self.cancel.is_set())


class StepInterrupted(Exception):
    """A step was ended by the deadline or a cancel while it was running."""

    def __init__(self, step: str) -> None:
        super().__init__(step)
        self.step = step


def _deadline(policy: ComputerPolicy, cancel: threading.Event | None) -> Deadline:
    return Deadline(min(DEADLINE_SECONDS, policy.max_timeout_seconds), cancel)


def run_with_deadline(fn: Callable[[], Any], deadline: Deadline, step: str) -> Any:
    """Run a blocking native call on a worker thread, waiting no longer than the deadline.

    A call that has not returned by then raises :class:`StepInterrupted`; the worker is left to
    finish on its own (a native call cannot be interrupted), and its result is discarded.
    """
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 -- handed back to the caller
            box["error"] = exc

    worker = threading.Thread(target=work, name=f"service-{step}", daemon=True)
    worker.start()
    while worker.is_alive():
        if deadline.expired():
            raise StepInterrupted(step)
        worker.join(min(POLL_SECONDS, max(deadline.remaining(), 0.01)))
    if "error" in box:
        raise box["error"]
    return box.get("value")


# ------------------------------------------------------------------ withheld configuration


def split_windows_command(command: str | None) -> tuple[str | None, int | None, str | None]:
    """Split a service's ``lpBinaryPathName`` into (executable path, argument count, withheld reason).

    The executable is taken by the ``CommandLineToArgvW`` rule for the first argument: a quoted
    first token runs to the next quote; otherwise it runs to the first space or tab. An unquoted
    path is only accepted when it cannot have been cut at a space (the command has no whitespace, or
    its first token ends in ``.exe``); otherwise path and count are withheld. The arguments
    themselves are only counted, with the ``CommandLineToArgvW`` rules for later arguments.
    """
    if not command or not command.strip():
        return None, None, "the service has no executable path"
    text = command.lstrip(" \t")
    if text.startswith('"'):
        end = text.find('"', 1)
        if end < 0:
            return None, None, "the executable path could not be separated from its arguments"
        path, rest = text[1:end], text[end + 1 :]
        if rest and rest[0] not in " \t":
            return None, None, "the executable path could not be separated from its arguments"
    else:
        match = re.search(r"[ \t]", text)
        if match is None:
            return text, 0, None
        path, rest = text[: match.start()], text[match.start() :]
        if not path.casefold().endswith(".exe"):
            return None, None, "the executable path could not be separated from its arguments"
    if not path:
        return None, None, "the service has no executable path"
    return path, _count_windows_arguments(rest), None


def _count_windows_arguments(rest: str) -> int:
    """How many arguments ``CommandLineToArgvW`` finds in ``rest`` (everything after the first argument)."""
    count, i, n = 0, 0, len(rest)
    while True:
        while i < n and rest[i] in " \t":
            i += 1
        if i >= n:
            return count
        count += 1
        in_quotes = False
        while i < n:
            c = rest[i]
            if c in " \t" and not in_quotes:
                break
            if c == "\\":
                j = i
                while j < n and rest[j] == "\\":
                    j += 1
                if j < n and rest[j] == '"' and (j - i) % 2 == 1:
                    i = j + 1  # an escaped quote is a literal character
                    continue
                i = j
                continue
            if c == '"':
                if in_quotes and i + 1 < n and rest[i + 1] == '"':
                    # shell32's rule: "" inside quotes is a literal quote and also ends the quoted part.
                    i += 2
                    in_quotes = False
                    continue
                in_quotes = not in_quotes
            i += 1


_EXEC_PATH = re.compile(r"^\{ path=(.*?) ; argv\[\]=(.*?) ; ignore_errors=")


def split_exec_start(values: list[str]) -> tuple[str | None, int | None, str | None]:
    """(executable path, argument count, withheld reason) from a unit's ``ExecStart=`` lines.

    systemd reports the executable in its own ``path=`` field, so it is never cut out of the
    command line. A unit with no start command, more than one, or a line that does not parse
    unambiguously has its path withheld. The count is the number of words after the program in
    ``argv[]`` as systemd prints it.
    """
    commands = [v for v in values if v.strip()]
    if not commands:
        return None, None, "the unit has no start command"
    if len(commands) > 1:
        return None, None, f"the unit has {len(commands)} start commands"
    line = commands[0]
    match = _EXEC_PATH.match(line)
    if match is None or line.count(" ; argv[]=") != 1 or not match.group(1):
        return None, None, "the executable path could not be separated from its arguments"
    words = match.group(2).split()
    return match.group(1), max(0, len(words) - 1), None


def _service_view(
    *,
    name: str,
    display_name: str | None,
    state: str,
    platform_state: str | None,
    start_type: str | None,
    pid: int | None,
    account: str | None,
    split: tuple[str | None, int | None, str | None],
) -> dict[str, Any]:
    """The fixed set of fields returned for a service. Nothing else from a backend is ever returned."""
    path, count, withheld = split
    view: dict[str, Any] = {
        "name": name,
        "display_name": display_name,
        "state": state,
        "platform_state": platform_state,
        "start_type": start_type,
        "pid": pid or None,
        "account": account,
        "executable_path": path,
        "has_arguments": None if count is None else count > 0,
        "argument_count": count,
    }
    if withheld:
        view["executable_path_withheld"] = withheld
    return view


# ------------------------------------------------------------------ Linux: systemctl


def systemctl_path() -> str | None:
    for candidate in SYSTEMCTL_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


_OS_DENIED = re.compile(r"access denied|interactive authentication required|authentication is required|"
                        r"not authorized|permission denied", re.IGNORECASE)
_NOT_FOUND = re.compile(r"not (?:be )?found|not loaded|no such unit|does not exist", re.IGNORECASE)


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:300]
    return ""


def _linux_state(active: str) -> str:
    return {
        "active": "running",
        "reloading": "running",
        "inactive": "stopped",
        "failed": "failed",
        "activating": "starting",
        "deactivating": "stopping",
        "maintenance": "stopping",
    }.get(active, "unknown")


def parse_show(text: str) -> list[dict[str, list[str]]]:
    """Blocks of ``systemctl show`` output, one per unit, each mapping a property to its values."""
    blocks: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] = {}
    for line in text.splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = {}
            continue
        key, sep, value = line.partition("=")
        if sep:
            current.setdefault(key, []).append(value)
    if current:
        blocks.append(current)
    return blocks


def _one(block: dict[str, list[str]], key: str) -> str:
    values = block.get(key) or [""]
    return values[0]


def _words(block: dict[str, list[str]], key: str) -> list[str]:
    return [w for v in block.get(key, []) for w in v.split()]


class SystemctlBackend:
    """systemd system services, through ``systemctl`` at a fixed path."""

    windows = False

    def __init__(self, executable: str | None = None) -> None:
        exe = executable or systemctl_path()
        if exe is None:
            raise ServiceError("systemctl was not found in the system directories; services are not available.")
        self.executable = exe

    # -------------------------------------------------------------- running systemctl

    def run(self, args: list[str], deadline: Deadline, step: str) -> tuple[int, str, str]:
        """Run ``systemctl`` with ``args`` through proctree; end the whole tree at the deadline."""
        argv = [self.executable, "--system", "--no-pager", "--no-ask-password", *args]
        if deadline.expired():
            raise StepInterrupted(step)
        tree = ProcessTree(
            argv, cwd="/", env=dict(_CHILD_ENV),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            while True:
                try:
                    out, err = tree.proc.communicate(timeout=min(POLL_SECONDS, max(deadline.remaining(), 0.01)))
                    break
                except subprocess.TimeoutExpired:
                    if deadline.expired():
                        tree.kill()
                        tree.proc.communicate()
                        raise StepInterrupted(step) from None
        finally:
            tree.release()
        stdout = out[:_MAX_OUTPUT_BYTES].decode("utf-8", "replace")
        stderr = err[:_MAX_OUTPUT_BYTES].decode("utf-8", "replace")
        return tree.proc.returncode, stdout, stderr

    def _checked(self, args: list[str], deadline: Deadline, step: str, unit: str | None = None) -> str:
        code, out, err = self.run(args, deadline, step)
        if code != 0:
            raise self._error(err or out, unit)
        return out

    @staticmethod
    def _error(text: str, unit: str | None) -> ServiceError:
        line = _first_line(text) or "systemctl failed"
        if _OS_DENIED.search(text):
            return OperatingSystemDenied(
                f"{line}. The agent does not elevate; a polkit rule can allow this user to manage named units."
            )
        if unit is not None and _NOT_FOUND.search(text):
            return ServiceNotFound(f"No service named {unit!r}.")
        return ServiceError(line)

    def show(self, units: list[str], properties: Iterable[str], deadline: Deadline, step: str) -> list[dict[str, list[str]]]:
        props = ",".join(properties)
        blocks: list[dict[str, list[str]]] = []
        for start in range(0, len(units), _SHOW_CHUNK):
            chunk = units[start : start + _SHOW_CHUNK]
            out = self._checked([f"--property={props}", "show", "--", *chunk], deadline, step)
            parsed = parse_show(out)
            if len(parsed) != len(chunk):
                raise ServiceError("systemctl show returned an unexpected number of units.")
            blocks.extend(parsed)
        return blocks

    # -------------------------------------------------------------- reads

    @staticmethod
    def unit(name: str) -> str:
        """``name`` as the unit systemctl is given (validated, with its ``.service`` suffix)."""
        service_key(name, windows=False)
        name = name.strip()
        return name if name.casefold().endswith(".service") else name + ".service"

    def list_names(self, deadline: Deadline) -> list[tuple[str, str]]:
        """(unit, description) for every loaded service unit."""
        out = self._checked(
            ["list-units", "--type=service", "--all", "--no-legend", "--plain", "--full"], deadline, "list"
        )
        units: list[tuple[str, str]] = []
        for line in out.splitlines():
            parts = line.split(None, 4)
            if len(parts) < 4 or not parts[0].endswith(".service") or parts[1] == "not-found":
                continue
            units.append((parts[0], parts[4] if len(parts) > 4 else ""))
        return units

    def describe(self, units: list[str], deadline: Deadline) -> list[dict[str, Any]]:
        views = []
        for block in self.show(units, SHOW_PROPERTIES, deadline, "query"):
            if _one(block, "LoadState") == "not-found":
                views.append({"name": _one(block, "Id"), "not_found": True})
                continue
            active, sub = _one(block, "ActiveState"), _one(block, "SubState")
            user = _one(block, "User")
            dynamic = _one(block, "DynamicUser") == "yes"
            account = user or ("(dynamic)" if dynamic else "root")
            try:
                pid = int(_one(block, "MainPID") or 0)
            except ValueError:
                pid = 0
            views.append(_service_view(
                name=_one(block, "Id"),
                display_name=_one(block, "Description") or None,
                state=_linux_state(active),
                platform_state=f"{active} ({sub})" if sub else active,
                start_type=_one(block, "UnitFileState") or None,
                pid=pid,
                account=account,
                split=split_exec_start(block.get("ExecStart", [])),
            ))
        return views

    def state(self, unit: str, deadline: Deadline, step: str) -> str:
        return self.poll(unit, deadline, step)[0]

    def poll(self, unit: str, deadline: Deadline, step: str) -> tuple[str, bool]:
        """(state, pending): pending while systemd still has a job queued or running for the unit."""
        block = self.show([unit], ("ActiveState", "Job"), deadline, step)[0]
        state = _linux_state(_one(block, "ActiveState"))
        job = _one(block, "Job").strip()
        return state, bool(job and job != "0") or state in ("starting", "stopping")

    # -------------------------------------------------------------- protection

    def identities(self, unit: str, deadline: Deadline) -> set[str]:
        """Every name ``unit`` is known by (its Id and aliases), case-folded."""
        block = self.show([unit], IDENTITY_PROPERTIES, deadline, "resolve")[0]
        if _one(block, "LoadState") == "not-found":
            raise ServiceNotFound(f"No service named {unit!r}.")
        return {n.casefold() for n in [_one(block, "Id"), *_words(block, "Names")] if n}

    def protected_identities(self, keys: Iterable[str], deadline: Deadline) -> set[str]:
        """The protected names plus every name the protected units that exist here are known by."""
        units = sorted({k for k in keys if k.endswith(".service")})
        names = set(units)
        for block in self.show(units, IDENTITY_PROPERTIES, deadline, "resolve") if units else []:
            names.update(n.casefold() for n in [_one(block, "Id"), *_words(block, "Names")] if n)
        return names

    def _walk(self, start: str, follow: tuple[str, ...], deadline: Deadline) -> tuple[set[str], list[dict[str, list[str]]]]:
        seen = {start}
        frontier = [start]
        blocks: list[dict[str, list[str]]] = []
        while frontier:
            found = self.show(frontier, ("Id", "Names", *follow, *START_STOPS), deadline, "dependencies")
            blocks.extend(found)
            frontier = []
            for block in found:
                for name in (w for key in follow for w in _words(block, key)):
                    if name not in seen:
                        seen.add(name)
                        frontier.append(name)
            if len(seen) > MAX_RELATED_UNITS:
                raise ServiceDenied(
                    f"{start} is related to more than {MAX_RELATED_UNITS} units; ContextBridge cannot check "
                    "them all, so it will not change it."
                )
        return seen, blocks

    def stop_impact(self, unit: str, deadline: Deadline) -> set[str]:
        """Every unit that stopping ``unit`` would also stop, by all its names, case-folded."""
        _, blocks = self._walk(unit, STOP_PROPAGATION, deadline)
        return {n.casefold() for b in blocks for n in [_one(b, "Id"), *_words(b, "Names")] if n}

    def start_impact(self, unit: str, deadline: Deadline) -> set[str]:
        """Every unit that starting ``unit`` (and what it pulls in) would stop, case-folded."""
        _, blocks = self._walk(unit, START_PULLS, deadline)
        conflicts = [n for b in blocks for key in START_STOPS for n in _words(b, key)]
        if not conflicts:
            return set()
        names = {n.casefold() for n in conflicts}
        for block in self.show(sorted(set(conflicts)), IDENTITY_PROPERTIES, deadline, "dependencies"):
            names.update(n.casefold() for n in [_one(block, "Id"), *_words(block, "Names")] if n)
        return names

    # -------------------------------------------------------------- writes

    def submit(self, unit: str, operation: str, deadline: Deadline) -> None:
        """Queue the job without waiting for it (``--no-block``); returning means systemd accepted it."""
        self._checked(["--no-block", operation, "--", unit], deadline, operation, unit)

    def set_start_type(self, unit: str, start_type: str, deadline: Deadline) -> None:
        verb = "enable" if start_type == "automatic" else "disable"
        self._checked([verb, "--", unit], deadline, verb, unit)

    def start_type(self, unit: str, deadline: Deadline) -> str | None:
        block = self.show([unit], ("UnitFileState",), deadline, "verify")[0]
        return _one(block, "UnitFileState") or None


# ------------------------------------------------------------------ Windows: Service Control Manager

_WIN_STATES = {
    1: "stopped", 2: "starting", 3: "stopping", 4: "running", 5: "starting", 6: "stopping", 7: "paused",
}
_WIN_PLATFORM_STATES = {
    1: "STOPPED", 2: "START_PENDING", 3: "STOP_PENDING", 4: "RUNNING", 5: "CONTINUE_PENDING",
    6: "PAUSE_PENDING", 7: "PAUSED",
}
_WIN_START_TYPES = {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}
_WIN_START_CODES = {"automatic": 2, "manual": 3, "disabled": 4}


class ScmBackend:  # pragma: no cover - exercised on Windows CI
    """Windows services, through the Service Control Manager (advapi32) with ``ctypes``."""

    windows = True

    def __init__(self) -> None:
        if not IS_WINDOWS:
            raise ServiceError("The Service Control Manager is only available on Windows.")
        self.api = _scm_api()

    @staticmethod
    def unit(name: str) -> str:
        service_key(name, windows=True)
        return name.strip()

    def list_names(self, deadline: Deadline) -> list[tuple[str, str]]:
        return run_with_deadline(self.api.enumerate, deadline, "list")

    def describe(self, units: list[str], deadline: Deadline) -> list[dict[str, Any]]:
        views = []
        for unit in units:
            info = run_with_deadline(lambda u=unit: self.api.query(u), deadline, "query")
            if info is None:
                views.append({"name": unit, "not_found": True})
                continue
            views.append(_service_view(
                name=info["name"],
                display_name=info["display_name"],
                state=_WIN_STATES.get(info["state"], "unknown"),
                platform_state=_WIN_PLATFORM_STATES.get(info["state"]),
                start_type=_WIN_START_TYPES.get(info["start_type"]),
                pid=info["pid"],
                account=info["account"],
                split=split_windows_command(info.pop("binary_path")),
            ))
        return views

    def state(self, unit: str, deadline: Deadline, step: str) -> str:
        code = run_with_deadline(lambda: self.api.status(unit), deadline, step)
        return _WIN_STATES.get(code, "unknown")

    def poll(self, unit: str, deadline: Deadline, step: str) -> tuple[str, bool]:
        state = self.state(unit, deadline, step)
        return state, state in ("starting", "stopping")

    def identities(self, unit: str, deadline: Deadline) -> set[str]:
        name = run_with_deadline(lambda: self.api.canonical_name(unit), deadline, "resolve")
        if name is None:
            raise ServiceNotFound(f"No service named {unit!r}.")
        return {unit.casefold(), name.casefold()}

    def protected_identities(self, keys: Iterable[str], deadline: Deadline) -> set[str]:
        return set(keys)

    def stop_impact(self, unit: str, deadline: Deadline) -> set[str]:
        names = run_with_deadline(lambda: self.api.active_dependents(unit), deadline, "dependencies")
        return {n.casefold() for n in names}

    def start_impact(self, unit: str, deadline: Deadline) -> set[str]:
        return set()

    def submit(self, unit: str, operation: str, deadline: Deadline) -> None:
        run_with_deadline(lambda: self.api.control(unit, operation), deadline, operation)

    def set_start_type(self, unit: str, start_type: str, deadline: Deadline) -> None:
        run_with_deadline(lambda: self.api.set_start_type(unit, _WIN_START_CODES[start_type]), deadline, "configure")

    def start_type(self, unit: str, deadline: Deadline) -> str | None:
        info = run_with_deadline(lambda: self.api.query(unit), deadline, "verify")
        return None if info is None else _WIN_START_TYPES.get(info["start_type"])


def _scm_api() -> Any:  # pragma: no cover - Windows
    from . import _scm

    return _scm.ScmApi()


# ------------------------------------------------------------------ backend selection


def supported(policy: ComputerPolicy) -> bool:
    """Whether this agent implements the service tools for ``policy``'s platform."""
    if policy.windows:
        return IS_WINDOWS
    return sys.platform.startswith("linux") and systemctl_path() is not None


def backend_for(policy: ComputerPolicy) -> Any:
    if not supported(policy):
        raise ServiceError("Service tools are not available on this computer.")
    return ScmBackend() if policy.windows else SystemctlBackend()


# ------------------------------------------------------------------ reads


def _read_policy(policy: ComputerPolicy) -> None:
    if not policy.services.read:
        raise ServiceDenied("Reading services is not enabled on this computer (admin.services.read).")


def _cancelled_read(exc: StepInterrupted) -> ServiceCancelled:
    return ServiceCancelled(
        f"cancelled: the service query ({exc.step}) did not finish before the deadline and was ended; "
        "nothing was changed."
    )


def list_services(
    policy: ComputerPolicy,
    *,
    filter: str | None = None,
    offset: int = 0,
    limit: int = DEFAULT_LIST_LIMIT,
    cancel: threading.Event | None = None,
) -> dict[str, Any]:
    _read_policy(policy)
    limit = max(1, min(int(limit), MAX_LIST_LIMIT))
    offset = max(0, int(offset))
    backend = backend_for(policy)
    deadline = _deadline(policy, cancel)
    mark_started()
    try:
        names = backend.list_names(deadline)
        if filter:
            needle = filter.casefold()
            names = [(n, d) for n, d in names if needle in n.casefold() or needle in (d or "").casefold()]
        names.sort(key=lambda nd: nd[0].casefold())
        page = names[offset : offset + limit]
        views = [v for v in backend.describe([n for n, _ in page], deadline) if not v.get("not_found")]
    except StepInterrupted as exc:
        raise _cancelled_read(exc) from None
    end = offset + len(page)
    return {
        "services": views,
        "total": len(names),
        "offset": offset,
        "next_offset": end if end < len(names) else None,
        "truncated": end < len(names),
    }


def get_service(policy: ComputerPolicy, name: str, *, cancel: threading.Event | None = None) -> dict[str, Any]:
    _read_policy(policy)
    backend = backend_for(policy)
    unit = backend.unit(name)
    deadline = _deadline(policy, cancel)
    mark_started(target=bounded_target(unit))
    try:
        view = backend.describe([unit], deadline)[0]
    except StepInterrupted as exc:
        raise _cancelled_read(exc) from None
    if view.get("not_found"):
        raise ServiceNotFound(f"No service named {name!r}.")
    return view


# ------------------------------------------------------------------ writes


_DESIRED = {"start": "running", "restart": "running", "stop": "stopped"}


def _check_control(policy: ComputerPolicy, backend: Any, name: str, operation: str, deadline: Deadline) -> str:
    """Policy checks every control operation needs; returns the unit name to act on.

    The service must be named in ``admin.services.control`` and must not be protected by any of
    its names (case-insensitive; on Linux every alias systemd resolves). Stopping or restarting is
    refused when it would stop a protected service through a dependency, and starting when it would
    stop one through a conflict.
    """
    windows = policy.windows
    key = service_key(name, windows=windows)
    svc = policy.services
    if key not in svc.control_keys(windows=windows):
        raise ServiceDenied(f"{name!r} is not in this computer's admin.services.control list.")
    unit = backend.unit(name)
    protected_keys = svc.protected_keys(windows=windows)
    protected = backend.protected_identities(protected_keys, deadline)

    def is_protected(n: str) -> bool:
        return n.startswith("contextbridge") or n in protected or svc.is_protected(n, windows=windows)

    hits = sorted(n for n in backend.identities(unit, deadline) if is_protected(n))
    if hits:
        raise ServiceDenied(f"{name!r} is a protected service ({', '.join(hits)}); ContextBridge never changes it.")
    if operation in ("stop", "restart"):
        hits = sorted(n for n in backend.stop_impact(unit, deadline) if is_protected(n))
        if hits:
            raise ServiceDenied(
                f"Stopping {name!r} would also stop protected service(s) {', '.join(hits)}; refused."
            )
    if operation in ("start", "restart"):
        hits = sorted(n for n in backend.start_impact(unit, deadline) if is_protected(n))
        if hits:
            raise ServiceDenied(
                f"Starting {name!r} would stop protected service(s) {', '.join(hits)} it conflicts with; refused."
            )
    return unit


def _audit_outcome(event: str, **fields: Any) -> None:
    call = current_call()
    if call is not None:
        call.emit(event, **fields)


def _interrupted_before_change(name: str, operation: str, exc: StepInterrupted) -> ServiceCancelled:
    return ServiceCancelled(
        f"cancelled: checking {name!r} before the {operation} ({exc.step}) did not finish before the "
        "deadline; nothing was submitted to the operating system."
    )


@dataclass
class _Write:
    """Tracks where a write is, so a deadline or cancel reports the outcome that is actually known."""

    name: str
    operation: str
    target: str
    state_before: str | None = None
    last_state: str | None = None
    submitted: bool = False
    steps: list[str] = field(default_factory=list)

    def result(self, outcome: str, *, step: str | None = None, note: str | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name,
            "operation": self.operation,
            "outcome": outcome,
            "succeeded": outcome == "completed" and self.last_state == _DESIRED.get(self.operation, self.last_state),
            "state_before": self.state_before,
            "state": self.last_state,
        }
        if outcome in ("submitted", "indeterminate"):
            result["note"] = note or "The outcome may still change."
            result["check_with"] = "get_service"
        if outcome == "indeterminate" and step:
            result["step"] = step
        if outcome == "cancelled":
            result["note"] = note or "Nothing was submitted to the operating system."
        if outcome != "completed":
            event = {"cancelled": "cancelled", "submitted": "cancelled_after_submit",
                     "indeterminate": "cancelled_indeterminate"}[outcome]
            _audit_outcome(event, target=self.target, operation=self.operation, step=step)
        return result


def control_service(
    policy: ComputerPolicy, name: str, operation: str, *, cancel: threading.Event | None = None
) -> dict[str, Any]:
    """Start, stop or restart an allowlisted, unprotected service; see the module docstring for outcomes."""
    if operation not in _DESIRED:
        raise ValueError(f"unknown service operation {operation!r}")
    if not policy.services.control:
        raise ServiceDenied("Controlling services is not enabled on this computer (admin.services.control).")
    backend = backend_for(policy)
    deadline = _deadline(policy, cancel)
    try:
        unit = _check_control(policy, backend, name, operation, deadline)
        before = backend.state(unit, deadline, "query")
    except StepInterrupted as exc:
        raise _interrupted_before_change(name, operation, exc) from None
    write = _Write(unit, operation, bounded_target(unit), state_before=before, last_state=before)
    mark_started(target=write.target, operation=operation)
    steps = ("stop", "start") if operation == "restart" and backend.windows else (operation,)
    for index, step in enumerate(steps):
        if deadline.expired():
            if write.submitted:
                return write.result("submitted", note=f"The {steps[index - 1]} was submitted; the {step} was not.")
            return write.result("cancelled")
        if step == "start" and index > 0 and write.last_state != "stopped":
            return write.result(
                "submitted", note="The stop was submitted but the service had not stopped, so it was not started."
            )
        try:
            backend.submit(unit, step, deadline)
        except StepInterrupted as exc:
            return write.result(
                "indeterminate", step=exc.step,
                note=f"The {exc.step} request may or may not have reached the operating system.",
            )
        write.submitted = True
        if not _wait_for(backend, unit, _DESIRED[step], deadline, write):
            if write.last_state is None:
                return write.result("indeterminate", step="verify",
                                    note=f"The {step} was submitted but its result could not be read back.")
            return write.result(
                "submitted",
                note=f"The {step} was submitted but the service was {write.last_state} at the deadline; "
                "it may still change.",
            )
    return write.result("completed")


def _wait_for(backend: Any, unit: str, desired: str, deadline: Deadline, write: _Write) -> bool:
    """Poll until the operating system has finished the request, or the deadline passes.

    Finished means: the service reached ``desired``; or, once it was seen in transition (or, on
    Linux, once systemd has no job left for the unit), it settled in any other state, such as a
    service that failed to start. The state it settled in is reported.
    """
    seen_transition = False
    while True:
        try:
            write.last_state, pending = backend.poll(unit, deadline, "verify")
        except StepInterrupted:
            return False
        if pending:
            seen_transition = True
        elif write.last_state == desired or seen_transition or not backend.windows:
            return True
        if deadline.expired():
            return False
        time.sleep(min(POLL_SECONDS, deadline.remaining()))


def set_start_type(
    policy: ComputerPolicy, name: str, start_type: str, *, cancel: threading.Event | None = None
) -> dict[str, Any]:
    """Change only the start type of an allowlisted, unprotected service (needs ``admin.services.configure``).

    Linux has two states: ``automatic`` enables the unit; ``manual`` and ``disabled`` both disable it
    (ContextBridge never masks a unit).
    """
    if start_type not in START_TYPES:
        raise PolicyViolation(f"start_type must be one of {', '.join(START_TYPES)}.")
    if not (policy.services.configure and policy.services.control):
        raise ServiceDenied("Changing service configuration is not enabled on this computer (admin.services.configure).")
    backend = backend_for(policy)
    deadline = _deadline(policy, cancel)
    try:
        unit = _check_control(policy, backend, name, "configure", deadline)
        before = backend.start_type(unit, deadline)
    except StepInterrupted as exc:
        raise _interrupted_before_change(name, "start type change", exc) from None
    write = _Write(unit, "set_start_type", bounded_target(unit), state_before=before, last_state=before)
    mark_started(target=write.target, operation="set_start_type", start_type=start_type)
    if deadline.expired():
        return write.result("cancelled")
    try:
        backend.set_start_type(unit, start_type, deadline)
    except StepInterrupted as exc:
        return write.result("indeterminate", step=exc.step,
                            note="The start type change may or may not have been applied.")
    write.submitted = True
    try:
        write.last_state = backend.start_type(unit, deadline)
    except StepInterrupted:
        return write.result("submitted", note="The change was applied but could not be read back before the deadline.")
    result = write.result("completed")
    result["succeeded"] = _start_type_matches(write.last_state, start_type, windows=policy.windows)
    result["start_type_requested"] = start_type
    return result


def _start_type_matches(actual: str | None, requested: str, *, windows: bool) -> bool:
    if windows:
        return actual == requested
    if requested == "automatic":
        return actual in ("enabled", "enabled-runtime", "alias")
    return actual in ("disabled", "static", "indirect")


__all__ = [
    "DEFAULT_LIST_LIMIT", "MAX_LIST_LIMIT", "OperatingSystemDenied", "ServiceCancelled", "ServiceDenied",
    "ServiceError", "ServiceNotFound", "SystemctlBackend", "control_service", "get_service", "list_services",
    "set_start_type", "split_exec_start", "split_windows_command", "supported",
]
