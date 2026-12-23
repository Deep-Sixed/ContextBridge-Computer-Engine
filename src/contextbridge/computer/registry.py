"""The Windows registry (milestone 1.4, docs/phase-1-system-admin-design.md, "Registry").

``read_registry`` (``registry:read``) reads one key's values and subkey names, or one value.
``write_registry`` (``admin:write`` and ``computer:execute``) sets or deletes one value of an existing key.
Host policy (``admin.registry``) enables each and lists the key prefixes each may reach. Windows only.

**Canonical paths.** Every path is reduced to one canonical form before any check: root aliases,
case, ``/`` or ``\\``, repeated and trailing separators; ``CurrentControlSet`` and every
``ControlSetNNN`` compare as one; ``HKCR`` is checked as both ``HKLM\\SOFTWARE\\Classes`` and
``HKCU\\Software\\Classes``; ``HKCC`` as ``HKLM\\SYSTEM\\CurrentControlSet\\Hardware Profiles\\Current``;
``HKU\\<this agent's SID>`` as ``HKCU``. A prefix matches only on a ``\\`` boundary. ``view`` ``32`` is
checked (and opened) at the ``WOW6432Node`` location, and a path that names ``WOW6432Node`` itself is the
same key, so the two spellings cannot disagree.

**Always denied**, in every form and whatever the host policy lists: ``HKLM\\SAM``, ``HKLM\\SECURITY``,
``...ControlSet...\\Control\\Lsa``, the Winlogon auto-logon values and secret-named values under a
service's ``Parameters``.

**Links.** A key can be a symbolic link to anywhere. Keys are therefore opened one component at a time
from the root with ``REG_OPTION_OPEN_LINK`` (a link is opened as itself, never followed). When a
component is a link, its target is checked again with the rest of the path appended, and the walk starts
over from the target. More than 8 links, a loop, or a target that is not a registry path is denied.
The value is then read or written through the handle that was validated, never by opening the path again.
``write_registry`` refuses a key that is itself a link and never writes ``REG_LINK``.

Limits: one key per call; 500 values and 500 subkey names; 64 KB per value (``REG_BINARY`` as hex);
1 MB per response, with ``truncated`` and how many were left out.
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from .audit import bounded_target, mark_started
from .policy import ComputerPolicy, PolicyViolation

IS_WINDOWS = os.name == "nt"

VIEWS = ("64", "32")
MAX_LINKS = 8
MAX_VALUES = 500
MAX_SUBKEYS = 500
MAX_VALUE_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
DEADLINE_SECONDS = 60.0
POLL_SECONDS = 0.1

REG_NONE, REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_LINK, REG_MULTI_SZ = range(8)
REG_QWORD = 11
TYPE_NAMES = {
    REG_NONE: "REG_NONE", REG_SZ: "REG_SZ", REG_EXPAND_SZ: "REG_EXPAND_SZ", REG_BINARY: "REG_BINARY",
    REG_DWORD: "REG_DWORD", REG_DWORD_BIG_ENDIAN: "REG_DWORD_BIG_ENDIAN", REG_LINK: "REG_LINK",
    REG_MULTI_SZ: "REG_MULTI_SZ", REG_QWORD: "REG_QWORD",
}
WRITABLE_TYPES = {"REG_SZ": REG_SZ, "REG_EXPAND_SZ": REG_EXPAND_SZ, "REG_DWORD": REG_DWORD,
                  "REG_QWORD": REG_QWORD, "REG_MULTI_SZ": REG_MULTI_SZ}


class RegistryError(RuntimeError):
    """The registry could not be read or written; the message says why."""


class RegistryNotFound(RegistryError):
    """No such key or value."""


class RegistryOperatingSystemDenied(RegistryError):
    """Windows refused (not ContextBridge policy)."""

    def __init__(self, detail: str) -> None:
        super().__init__(f"Denied by the operating system: {detail}")


class RegistryDenied(PolicyViolation):
    """ContextBridge policy refused the path, value or operation."""


# ------------------------------------------------------------------ canonical paths

_ROOTS = {
    "hklm": "HKLM", "hkey_local_machine": "HKLM",
    "hkcu": "HKCU", "hkey_current_user": "HKCU",
    "hku": "HKU", "hkey_users": "HKU",
    "hkcr": "HKCR", "hkey_classes_root": "HKCR",
    "hkcc": "HKCC", "hkey_current_config": "HKCC",
}
_CONTROL_SET = re.compile(r"^(currentcontrolset|controlset\d{3})$")
CONTROL_SET = "<controlset>"  # how every control set compares
WOW = "wow6432node"
_SID = re.compile(r"^s-1-[0-9-]+(_classes)?$", re.IGNORECASE)
_BAD_COMPONENT = re.compile(r"[\x00-\x1f]")


@dataclass(frozen=True)
class KeyPath:
    """A registry key in canonical form: a root (HKLM, HKCU or HKU) and its components as written.

    ``key`` is what is compared: components case-folded and every control set as one token.
    """

    root: str
    parts: tuple[str, ...]

    @property
    def key(self) -> tuple[str, ...]:
        folded = [p.casefold() for p in self.parts]
        return (self.root.casefold(), *(CONTROL_SET if _CONTROL_SET.match(p) else p for p in folded))

    @property
    def exact(self) -> tuple[str, ...]:
        """Case-folded, control sets kept apart: what a link loop is detected by."""
        return (self.root.casefold(), *(p.casefold() for p in self.parts))

    def __str__(self) -> str:
        return "\\".join((self.root, *self.parts))

    def child(self, *parts: str) -> KeyPath:
        return KeyPath(self.root, self.parts + tuple(parts))


def _components(text: str) -> list[str]:
    parts = [p for p in re.split(r"[\\/]+", text.strip()) if p]
    for p in parts:
        if _BAD_COMPONENT.search(p) or len(p) > 255 or p in (".", ".."):
            raise RegistryDenied("A registry path component is not allowed.")
    return parts


def _wow64(path: KeyPath, view: str) -> KeyPath:
    """The key ``view`` reaches for ``path``: ``32`` inserts WOW6432Node where Windows redirects."""
    if view != "32":
        return path
    folded = [p.casefold() for p in path.parts]
    if path.root == "HKLM" and folded[:1] == ["software"] and folded[1:2] != [WOW]:
        if folded[1:2] == ["classes"]:
            return path if folded[2:3] == [WOW] else KeyPath("HKLM", (*path.parts[:2], "WOW6432Node", *path.parts[2:]))
        return KeyPath("HKLM", (path.parts[0], "WOW6432Node", *path.parts[1:]))
    if path.root == "HKCU" and folded[:2] == ["software", "classes"] and folded[2:3] != [WOW]:
        return KeyPath("HKCU", (*path.parts[:2], "WOW6432Node", *path.parts[2:]))
    return path


def canonical_paths(text: str, *, user_sid: str | None, view: str = "64") -> tuple[KeyPath, ...]:
    """Every canonical form ``text`` names (two for HKCR); each must pass every check.

    Raises :class:`RegistryDenied` for a path that cannot be canonicalized.
    """
    if not isinstance(text, str) or not text.strip() or len(text) > 2048:
        raise RegistryDenied("A registry key path is required.")
    if view not in VIEWS:
        raise RegistryDenied("view must be 64 or 32.")
    parts = _components(text)
    root = _ROOTS.get(parts[0].casefold())
    if root is None:
        raise RegistryDenied(f"{parts[0]!r} is not a registry root (HKLM, HKCU, HKU, HKCR or HKCC).")
    rest = tuple(parts[1:])
    if root == "HKCR":
        forms = [KeyPath("HKLM", ("SOFTWARE", "Classes", *rest)), KeyPath("HKCU", ("Software", "Classes", *rest))]
    elif root == "HKCC":
        forms = [KeyPath("HKLM", ("SYSTEM", "CurrentControlSet", "Hardware Profiles", "Current", *rest))]
    elif root == "HKU":
        forms = [_user_path(rest, user_sid)]
    else:
        forms = [KeyPath(root, rest)]
    return tuple(_wow64(f, view) for f in forms)


def _user_path(rest: tuple[str, ...], user_sid: str | None) -> KeyPath:
    """``HKU\\<rest>``: this agent's own hive is HKCU (and its ``_Classes`` hive HKCU\\Software\\Classes)."""
    if rest and user_sid:
        head = rest[0].casefold()
        if head == user_sid.casefold():
            return KeyPath("HKCU", rest[1:])
        if head == f"{user_sid}_classes".casefold():
            return KeyPath("HKCU", ("Software", "Classes", *rest[1:]))
    return KeyPath("HKU", rest)


def link_target_path(target: str, *, user_sid: str | None) -> KeyPath:
    """A ``SymbolicLinkValue`` (``\\REGISTRY\\MACHINE\\...``) as a canonical path, or denied."""
    parts = _components(target) if isinstance(target, str) else []
    if len(parts) < 2 or parts[0].casefold() != "registry":
        raise RegistryDenied("A registry link points outside the registry.")
    hive, rest = parts[1].casefold(), tuple(parts[2:])
    if hive == "machine":
        return KeyPath("HKLM", rest)
    if hive == "user":
        return _user_path(rest, user_sid)
    raise RegistryDenied("A registry link points somewhere ContextBridge cannot check.")


def _has_prefix(key: tuple[str, ...], prefix: tuple[str, ...]) -> bool:
    return len(key) >= len(prefix) and key[: len(prefix)] == prefix


# ------------------------------------------------------------------ always denied

_DENIED_KEYS: tuple[tuple[str, ...], ...] = (
    ("hklm", "sam"),
    ("hklm", "security"),
    ("hklm", "system", CONTROL_SET, "control", "lsa"),
)
_WINLOGON = ("hklm", "software", "microsoft", "windows nt", "currentversion", "winlogon")
_WINLOGON_VALUES = frozenset({"defaultpassword", "autoadminlogon", "defaultusername", "altdefaultpassword"})
_SECRET_WORDS = ("password", "secret", "token", "key")


def _without_wow(key: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(p for p in key if p != WOW)


def key_denied(path: KeyPath) -> bool:
    """Whether the key itself is always denied (checked with and without WOW6432Node)."""
    for key in (path.key, _without_wow(path.key)):
        if any(_has_prefix(key, denied) for denied in _DENIED_KEYS):
            return True
    return False


def value_denied(path: KeyPath, value: str) -> bool:
    """Whether a value of the key is always denied: auto-logon credentials and secret-named service parameters."""
    name = value.casefold()
    for key in (path.key, _without_wow(path.key)):
        if key == _WINLOGON and name in _WINLOGON_VALUES:
            return True
        if (len(key) == 6 and key[:3] == ("hklm", "system", CONTROL_SET) and key[3] == "services"
                and key[5] == "parameters" and any(w in name for w in _SECRET_WORDS)):
            return True
    return False


# ------------------------------------------------------------------ host policy checks


def allowed_prefixes(entries: Iterable[str], *, user_sid: str | None) -> tuple[tuple[str, ...], ...]:
    """The canonical keys a ``read_paths`` / ``write_paths`` list allows (both views: each entry as written)."""
    out = []
    for entry in entries:
        out.extend(p.key for p in canonical_paths(entry, user_sid=user_sid))
    return tuple(out)


def check_path(path: KeyPath, prefixes: tuple[tuple[str, ...], ...], *, what: str) -> None:
    if key_denied(path):
        raise RegistryDenied(f"{path} is never {what} by ContextBridge.")
    if not any(_has_prefix(path.key, p) for p in prefixes):
        raise RegistryDenied(f"{path} is not in this computer's allowed registry paths ({what}).")


# ------------------------------------------------------------------ walking keys, links included


class Backend:
    """What the walker needs from a registry: implemented by :class:`WinregBackend` and test fakes."""

    def user_sid(self) -> str | None:  # pragma: no cover - interface
        raise NotImplementedError

    def root(self, name: str) -> Any:  # "HKLM" or "HKU"; never closed
        raise NotImplementedError

    def open(self, parent: Any, name: str, *, write: bool, final: bool) -> Any:
        """Open ``name`` under ``parent`` as itself (a link is not followed)."""
        raise NotImplementedError

    def link_target(self, handle: Any) -> str | None:
        """The ``SymbolicLinkValue`` of a link key, else None."""
        raise NotImplementedError

    def close(self, handle: Any) -> None:
        raise NotImplementedError

    def values(self, handle: Any) -> Iterable[tuple[str, int, Any]]:
        raise NotImplementedError

    def subkeys(self, handle: Any) -> Iterable[str]:
        raise NotImplementedError

    def query(self, handle: Any, name: str) -> tuple[int, Any]:
        raise NotImplementedError

    def set(self, handle: Any, name: str, kind: int, data: Any) -> None:
        raise NotImplementedError

    def delete(self, handle: Any, name: str) -> None:
        raise NotImplementedError


def _physical(path: KeyPath, user_sid: str | None) -> tuple[str, tuple[str, ...]]:
    """Where a canonical path is opened: HKLM, or HKU (this user's hive by SID)."""
    if path.root == "HKLM":
        return "HKLM", path.parts
    if path.root == "HKCU":
        if not user_sid:
            raise RegistryError("This agent's user SID is unknown; HKCU cannot be checked.")
        if [p.casefold() for p in path.parts[:2]] == ["software", "classes"]:
            return "HKU", (f"{user_sid}_Classes", *path.parts[2:])
        return "HKU", (user_sid, *path.parts)
    return "HKU", path.parts


@dataclass
class Opened:
    handle: Any
    path: KeyPath  # where the key actually is, after any links
    links: int


def open_checked(
    backend: Backend, path: KeyPath, prefixes: tuple[tuple[str, ...], ...], *, write: bool,
    deadline: Callable[[], bool] = lambda: False,
) -> Opened:
    """Open ``path`` one component at a time, checking every link target; return the validated handle.

    Nothing is opened through a link: a link's target is checked (with the rest of the path appended)
    and the walk starts again from the target's root. The caller reads or writes through the returned
    handle and closes it.
    """
    what = "written" if write else "read"
    sid = backend.user_sid()
    check_path(path, prefixes, what=what)
    seen: set[tuple[str, ...]] = {path.exact}
    links = 0
    current = path
    while True:
        root_name, parts = _physical(current, sid)
        if not parts:
            raise RegistryDenied("A hive root cannot be opened directly; name a key under it.")
        handle: Any = backend.root(root_name)
        owned = False  # whether ``handle`` is ours to close (a root never is)
        restart: KeyPath | None = None
        try:
            for index, part in enumerate(parts):
                if deadline():
                    raise RegistryError("The registry did not answer before the deadline.")
                final = index == len(parts) - 1
                child = backend.open(handle, part, write=write, final=final)
                if owned:
                    backend.close(handle)
                handle, owned = child, True
                target = backend.link_target(handle)
                if target is None:
                    continue
                if write and final:
                    raise RegistryDenied(f"{current} is a registry link; ContextBridge does not write through one.")
                links += 1
                if links > MAX_LINKS:
                    raise RegistryDenied(f"{path} goes through more than {MAX_LINKS} registry links.")
                restart = link_target_path(target, user_sid=sid).child(*parts[index + 1:])
                if restart.exact in seen:
                    raise RegistryDenied(f"{path} goes through a registry link loop.")
                seen.add(restart.exact)
                check_path(restart, prefixes, what=what)
                break
            if restart is None:
                owned = False  # handed to the caller
                return Opened(handle, current, links)
        finally:
            if owned:
                backend.close(handle)
        current = restart


# ------------------------------------------------------------------ values


def _value_view(name: str, kind: int, data: Any) -> tuple[dict[str, Any], bool]:
    """A value as shown, and whether it was cut to the per-value limit."""
    out: dict[str, Any] = {"name": name, "type": TYPE_NAMES.get(kind, f"type {kind}")}
    cut = False
    if kind in (REG_SZ, REG_EXPAND_SZ, REG_LINK) and isinstance(data, str):
        if len(data.encode("utf-16-le")) > MAX_VALUE_BYTES:
            data, cut = data[: MAX_VALUE_BYTES // 2], True
        out["data"] = data
    elif kind == REG_MULTI_SZ and isinstance(data, list):
        kept, size = [], 0
        for item in data:
            size += len(str(item).encode("utf-16-le")) + 2
            if size > MAX_VALUE_BYTES:
                cut = True
                break
            kept.append(str(item))
        out["data"] = kept
    elif kind in (REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD) and isinstance(data, int):
        out["data"] = data
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
        if len(raw) > MAX_VALUE_BYTES:
            raw, cut = raw[:MAX_VALUE_BYTES], True
        out["data"] = raw.hex()
    elif data is None:
        out["data"] = None
    else:
        out["data"] = str(data)[:MAX_VALUE_BYTES]
    if cut:
        out["data_truncated"] = True
    return out, cut


def _size(item: Any) -> int:
    import json

    return len(json.dumps(item, ensure_ascii=False, default=str).encode("utf-8")) + 2


# ------------------------------------------------------------------ the tools


def supported(policy: ComputerPolicy) -> bool:
    return policy.windows and IS_WINDOWS


def backend_for(policy: ComputerPolicy) -> Backend:
    if not supported(policy):
        raise RegistryError("The registry tools are available only on Windows.")
    from ._winreg import WinregBackend  # pragma: no cover - Windows

    return WinregBackend()  # pragma: no cover - Windows


def _deadline(policy: ComputerPolicy) -> Callable[[], bool]:
    expires = time.monotonic() + min(DEADLINE_SECONDS, policy.max_timeout_seconds)
    return lambda: time.monotonic() >= expires


def _target(path: KeyPath, value: str | None) -> str:
    return bounded_target(str(path) + (f" : {value}" if value is not None else ""))


def read_registry(policy: ComputerPolicy, key: str, value: str | None = None, view: str = "64") -> dict[str, Any]:
    settings = policy.registry
    if not settings.read:
        raise RegistryDenied("Reading the registry is not enabled on this computer (admin.registry.read).")
    backend = backend_for(policy)
    sid = backend.user_sid()
    prefixes = allowed_prefixes(settings.read_paths, user_sid=sid)
    forms = canonical_paths(key, user_sid=sid, view=str(view))
    for form in forms:  # HKCR: both forms must pass before either is opened
        check_path(form, prefixes, what="read")
    if value is not None and not isinstance(value, str):
        raise RegistryDenied("value must be a value name.")
    deadline = _deadline(policy)
    mark_started(target=_target(forms[0], value))
    last: Exception | None = None
    for form in forms:
        try:
            opened = open_checked(backend, form, prefixes, write=False, deadline=deadline)
        except RegistryNotFound as exc:
            last = exc
            continue
        try:
            return _read_opened(backend, opened, value)
        finally:
            backend.close(opened.handle)
    raise last or RegistryNotFound(f"No registry key {key!r}.")


def _read_opened(backend: Backend, opened: Opened, value: str | None) -> dict[str, Any]:
    path = opened.path
    result: dict[str, Any] = {"key": str(path)}
    if opened.links:
        result["links_followed"] = opened.links
    if value is not None:
        if value_denied(path, value):
            raise RegistryDenied(f"The value {value!r} of {path} is never read by ContextBridge.")
        kind, data = backend.query(opened.handle, value)
        shown, _ = _value_view(value, kind, data)
        result["value"] = shown
        return result
    values: list[dict[str, Any]] = []
    subkeys: list[str] = []
    size, left_out, withheld = 0, 0, 0
    for count, (name, kind, data) in enumerate(backend.values(opened.handle)):
        if count >= MAX_VALUES:
            left_out += 1
            continue
        if value_denied(path, name):
            shown: dict[str, Any] = {"name": name, "type": TYPE_NAMES.get(kind, f"type {kind}"), "withheld": True}
            withheld += 1
        else:
            shown, _ = _value_view(name, kind, data)
        cost = _size(shown)
        if size + cost > MAX_RESPONSE_BYTES:
            left_out += 1
            continue
        size += cost
        values.append(shown)
    for count, name in enumerate(backend.subkeys(opened.handle)):
        cost = _size(name)
        if count >= MAX_SUBKEYS or size + cost > MAX_RESPONSE_BYTES:
            left_out += 1
            continue
        size += cost
        subkeys.append(name)
    result.update(values=values, subkeys=subkeys, truncated=left_out > 0)
    if left_out:
        result["left_out"] = left_out
    if withheld:
        result["withheld"] = withheld
    return result


def _write_data(kind: str, data: Any) -> tuple[int, Any]:
    code = WRITABLE_TYPES.get(kind)
    if code is None:
        raise RegistryDenied(f"type must be one of {', '.join(WRITABLE_TYPES)} (REG_BINARY and REG_LINK are never written).")
    if code in (REG_SZ, REG_EXPAND_SZ):
        if not isinstance(data, str) or "\x00" in data:
            raise RegistryDenied(f"{kind} data must be text without NUL characters.")
        size = len(data.encode("utf-16-le"))
    elif code == REG_MULTI_SZ:
        if not isinstance(data, list) or not all(isinstance(s, str) and s and "\x00" not in s for s in data):
            raise RegistryDenied("REG_MULTI_SZ data must be a list of non-empty strings without NUL characters.")
        size = sum(len(s.encode("utf-16-le")) + 2 for s in data)
    else:
        bits = 32 if code == REG_DWORD else 64
        if not isinstance(data, int) or isinstance(data, bool) or not 0 <= data < 2 ** bits:
            raise RegistryDenied(f"{kind} data must be a whole number from 0 to {2 ** bits - 1}.")
        size = bits // 8
    if size > MAX_VALUE_BYTES:
        raise RegistryDenied(f"A value may be at most {MAX_VALUE_BYTES} bytes.")
    return code, data


def write_registry(
    policy: ComputerPolicy, key: str, value: str, *, data: Any = None, type: str | None = None,
    delete: bool = False, view: str = "64",
) -> dict[str, Any]:
    settings = policy.registry
    if not settings.write:
        raise RegistryDenied("Writing the registry is not enabled on this computer (admin.registry.write).")
    if not isinstance(value, str) or len(value) > 16383 or "\x00" in value:
        raise RegistryDenied("value must be a value name.")
    if delete:
        if data is not None or type is not None:
            raise RegistryDenied("delete takes no data or type.")
        code, payload = None, None
    else:
        if type is None:
            raise RegistryDenied("type is required to write a value.")
        code, payload = _write_data(type, data)
    backend = backend_for(policy)
    sid = backend.user_sid()
    prefixes = allowed_prefixes(settings.write_paths, user_sid=sid)
    forms = canonical_paths(key, user_sid=sid, view=str(view))
    if len(forms) != 1:
        raise RegistryDenied("Write to HKLM\\SOFTWARE\\Classes or HKCU\\Software\\Classes, not HKCR.")
    path = forms[0]
    check_path(path, prefixes, what="written")
    if value_denied(path, value):
        raise RegistryDenied(f"The value {value!r} of {path} is never written by ContextBridge.")
    deadline = _deadline(policy)
    opened = open_checked(backend, path, prefixes, write=True, deadline=deadline)
    try:
        if value_denied(opened.path, value):  # where a link led
            raise RegistryDenied(f"The value {value!r} of {opened.path} is never written by ContextBridge.")
        operation = "delete" if delete else "set"
        target = _target(opened.path, value)
        mark_started(target=target, operation=operation)
        done = _submit(lambda: backend.delete(opened.handle, value) if delete else
                       backend.set(opened.handle, value, code, payload), deadline)
    finally:
        backend.close(opened.handle)
    result: dict[str, Any] = {"key": str(opened.path), "value": value, "operation": operation}
    if not done:
        result.update(outcome="indeterminate", step=operation,
                      note="The registry call had not returned by the deadline; check with read_registry.")
        _audit("cancelled_indeterminate", target=target, operation=operation)
        return result
    result["outcome"] = "completed"
    return result


def _submit(fn: Callable[[], None], deadline: Callable[[], bool]) -> bool:
    """Run the registry call on a worker; True once it returned, False if the deadline came first.

    An exception from the call is raised here. A call still blocked at the deadline is left to finish
    on its own (a native call cannot be interrupted): the outcome is then indeterminate, never cancelled.
    """
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            fn()
            box["done"] = True
        except BaseException as exc:  # noqa: BLE001 -- handed back to the caller
            box["error"] = exc

    worker = threading.Thread(target=work, name="registry-write", daemon=True)
    worker.start()
    while worker.is_alive():
        if deadline():
            return False
        worker.join(POLL_SECONDS)
    if "error" in box:
        raise box["error"]
    return True


def _audit(event: str, **fields: Any) -> None:
    from .audit import AuditError, current_call

    call = current_call()
    if call is not None:
        try:
            call.emit(event, **fields)
        except AuditError:
            pass
