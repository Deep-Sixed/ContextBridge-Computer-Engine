"""Device registry: who may connect as an agent, with what key, and with what scopes.

Stored as one JSON file on the gateway host (mode 0600). The admin CLI creates
one-time enrollment codes, adds scopes to devices, removes them, and revokes devices; the gateway
redeems codes and re-reads the file whenever it changes, so an added scope or a
revocation takes effect on a running gateway within about a second.

Enrollment codes are stored only as SHA-256 hashes, expire, and work once.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import itertools
import json
import os
import re
import secrets
import tempfile
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..computer.policy import valid_prompt_limit

try:
    import fcntl
except ImportError:  # Windows: the gateway runs on Linux; agents never touch the registry
    fcntl = None  # type: ignore[assignment]

NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
RESERVED_NAMES = frozenset({"local", "all", "gateway"})
DEFAULT_ENROLLMENT_MINUTES = 15
REGISTRY_VERSION = 1


class RegistryError(ValueError):
    """Raised for invalid registry operations."""


class EnrollmentRejected(PermissionError):
    """Raised when an enrollment code is unknown, expired, or already used."""


def _now() -> float:
    return time.time()


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _code_hash(code: str) -> str:
    normalized = code.replace("-", "").replace(" ", "").upper()
    return hashlib.sha256(normalized.encode("ascii", errors="ignore")).hexdigest()


def validate_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_PATTERN.match(name) or name in RESERVED_NAMES:
        raise RegistryError(
            f"invalid device name {name!r}: use 1-63 lowercase letters, digits, or '-', not {sorted(RESERVED_NAMES)}"
        )
    return name


def load_public_key(text: str) -> Ed25519PublicKey:
    try:
        raw = base64.b64decode(text, validate=True)
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        raise RegistryError("public key must be a base64 raw Ed25519 key") from None


@dataclass
class DeviceRecord:
    device_id: str
    name: str
    public_key: str
    scopes: list[str]
    created_at: str
    revoked_at: str | None = None
    info: dict[str, Any] = field(default_factory=dict)

    @property
    def active(self) -> bool:
        return self.revoked_at is None

    def verify(self, signature: bytes, payload: bytes) -> bool:
        try:
            load_public_key(self.public_key).verify(signature, payload)
        except Exception:  # InvalidSignature, malformed key
            return False
        return True


_never_twice = itertools.count(1)


def _changed_at(path: Path, st: os.stat_result) -> int:
    """When the file last changed in any way. Unlike the time of its last write, a program can't simply put it back.
    Where it can't be told, a number that is never the same: each look then counts as another version."""
    if os.name != "nt":
        return st.st_ctime_ns
    changed = _windows_change_time(path)  # st_ctime is when the file was made there
    return changed if changed else -next(_never_twice)


def _windows_change_time(path: Path) -> int | None:  # pragma: no cover - Windows
    import ctypes
    from ctypes import wintypes as w

    class BASIC(ctypes.Structure):  # FILE_BASIC_INFO
        _fields_ = [("created", ctypes.c_longlong), ("accessed", ctypes.c_longlong), ("written", ctypes.c_longlong),
                    ("changed", ctypes.c_longlong), ("attributes", w.DWORD)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    kernel32.CreateFileW.restype = w.HANDLE
    kernel32.GetFileInformationByHandleEx.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD]
    kernel32.CloseHandle.argtypes = [w.HANDLE]
    # Its attributes only, sharing everything, so that it is never in the way of a write or a replacement.
    handle = kernel32.CreateFileW(str(path), 0x80, 0x7, None, 3, 0, None)
    if handle in (None, w.HANDLE(-1).value):
        return None
    try:
        info = BASIC()
        found = kernel32.GetFileInformationByHandleEx(handle, 0, ctypes.byref(info), ctypes.sizeof(info))
        return info.changed if found else None
    finally:
        kernel32.CloseHandle(handle)


def _records_changes(folder: Path) -> bool:
    try:
        fd, name = tempfile.mkstemp(dir=folder, prefix=".change-test.")
        os.close(fd)
        path = Path(name)
        try:
            path.write_bytes(b"same")
            first = path.stat()
            before = _changed_at(path, first)
            time.sleep(0.05)  # several steps of the clock that files are stamped by
            path.write_bytes(b"same")
            os.utime(path, ns=(first.st_atime_ns, first.st_mtime_ns))
            return 0 < before < _changed_at(path, path.stat())
        finally:
            path.unlink()
    except OSError:
        return False


def _revision(state: dict[str, Any]) -> int:
    value = state.get("revision")
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


class DeviceRegistry:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._state: dict[str, Any] | None = None
        self._stamp: tuple[int, ...] | None = None
        self._digest = ""
        self._tells: bool | None = None

    # -------------------------------------------------------------- storage

    def _empty(self) -> dict[str, Any]:
        return {
            "version": REGISTRY_VERSION,
            "gateway_id": "gw_" + secrets.token_hex(8),
            "devices": {},
            "enrollments": {},
        }

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            return self._empty()
        try:
            state = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RegistryError(f"cannot read device registry {self.path}: {exc}") from None
        if not isinstance(state, dict) or state.get("version") != REGISTRY_VERSION:
            raise RegistryError(f"{self.path} is not a version {REGISTRY_VERSION} device registry")
        return state

    def _write(self, state: dict[str, Any]) -> None:
        state["revision"] = _revision(state) + 1  # beside the devices, where an older gateway ignores it
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, indent=2, sort_keys=True)
                fh.write("\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        # Read back at the next look, like any change: a stamp taken now could be that of somebody's later edit.
        self._state = self._stamp = None

    def _file_stamp(self) -> tuple[int, ...] | None:
        """Identity of the file on disk; every atomic write replaces the inode."""
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size, _changed_at(self.path, st))

    @contextlib.contextmanager
    def _locked(self) -> Iterator[dict[str, Any]]:
        """Read-modify-write under an exclusive lock shared with other processes."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_name(self.path.name + ".lock")
        with open(lock_path, "a") as lock:
            if fcntl is not None:
                fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                state = self._read()
                yield state
                self._write(state)
            finally:
                if fcntl is not None:
                    fcntl.flock(lock, fcntl.LOCK_UN)

    def refresh(self, *, reread: bool = False) -> bool:
        """Reload if the file changed on disk, or in any case with ``reread``. Returns True when it did reload.

        The stamp is taken before the contents, so these are never older than it says."""
        stamp = self._file_stamp()
        if stamp is None:
            with self._locked():
                pass  # creates the file with a fresh gateway_id
            stamp = self._file_stamp()
        elif self._state is not None and stamp == self._stamp and not reread:
            return False
        state = self._read()
        self._state, self._stamp = state, stamp
        self._digest = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
        return True

    @property
    def state(self) -> dict[str, Any]:
        if self._state is None:
            self.refresh()
        assert self._state is not None
        return self._state

    @property
    def gateway_id(self) -> str:
        return self.state["gateway_id"]

    @property
    def generation(self) -> tuple[int, tuple[int, ...] | None, str]:
        """Which version of the registry this is. Every change makes another one, for good: a change that is undone
        does not bring the earlier one back. ``revision`` counts the changes made here; the file's own identity also
        tells of one made by hand, seen or not, where :meth:`tells_changes`."""
        state = self.state
        return _revision(state), self._stamp, self._digest

    def tells_changes(self) -> bool:
        """Whether the disk the registry is on records a change that leaves the same contents and the same time of the
        last write. Tried once, with a file of its own beside the registry; a failure to try counts as no."""
        if self._tells is None:
            self._tells = _records_changes(self.path.parent)
        return self._tells

    # ------------------------------------------------------------- queries

    def devices(self) -> list[DeviceRecord]:
        return [DeviceRecord(**d) for d in self.state["devices"].values()]

    def get(self, device_id: str) -> DeviceRecord | None:
        raw = self.state["devices"].get(device_id)
        return DeviceRecord(**raw) if raw else None

    def by_name(self, name: str) -> DeviceRecord | None:
        for device in self.devices():
            if device.name == name and device.active:
                return device
        return None

    # ----------------------------------------------------------- mutations

    def create_enrollment(
        self, name: str, scopes: list[str], *, minutes: float = DEFAULT_ENROLLMENT_MINUTES
    ) -> tuple[str, float]:
        """Return a one-time code and its expiry (epoch seconds)."""
        validate_name(name)
        if not scopes:
            raise RegistryError("a device needs at least one scope")
        raw = base64.b32encode(secrets.token_bytes(10)).decode("ascii")
        code = "-".join(raw[i : i + 4] for i in range(0, 16, 4))
        expires = _now() + minutes * 60
        with self._locked() as state:
            self._prune(state)
            if any(d["name"] == name and d["revoked_at"] is None for d in state["devices"].values()):
                raise RegistryError(f"a device named {name!r} is already enrolled; revoke it first")
            if any(e["name"] == name for e in state["enrollments"].values()):
                raise RegistryError(f"an enrollment for {name!r} is already pending")
            state["enrollments"][_code_hash(code)] = {"name": name, "scopes": list(scopes), "expires_at": expires}
        return code, expires

    def redeem(self, code: str, public_key: str, info: dict[str, Any] | None = None) -> DeviceRecord:
        load_public_key(public_key)
        digest = _code_hash(code if isinstance(code, str) else "")
        with self._locked() as state:
            self._prune(state)
            match = next(
                (key for key in state["enrollments"] if hmac.compare_digest(key, digest)),
                None,
            )
            if match is None:
                raise EnrollmentRejected("enrollment code is invalid, expired, or already used")
            pending = state["enrollments"].pop(match)
            if any(d["public_key"] == public_key for d in state["devices"].values()):
                raise EnrollmentRejected("this device key is already enrolled")
            return self._add_device(state, pending["name"], public_key, pending["scopes"], info)

    def register(
        self, name: str, public_key: str, scopes: list[str], info: dict[str, Any] | None = None
    ) -> DeviceRecord:
        """Enroll a device the owner approved in the browser (activation), without a one-time code."""
        validate_name(name)
        load_public_key(public_key)
        if not scopes:
            raise RegistryError("a device needs at least one scope")
        with self._locked() as state:
            self._prune(state)
            if any(d["name"] == name and d["revoked_at"] is None for d in state["devices"].values()):
                raise RegistryError(f"a device named {name!r} is already enrolled; revoke it first")
            if any(e["name"] == name for e in state["enrollments"].values()):
                raise RegistryError(f"an enrollment for {name!r} is already pending")
            if any(d["public_key"] == public_key for d in state["devices"].values()):
                raise RegistryError("this device key is already enrolled")
            return self._add_device(state, name, public_key, list(scopes), info)

    @staticmethod
    def _add_device(
        state: dict[str, Any], name: str, public_key: str, scopes: list[str], info: dict[str, Any] | None
    ) -> DeviceRecord:
        record = DeviceRecord(
            device_id="dev_" + secrets.token_hex(8),
            name=name,
            public_key=public_key,
            scopes=scopes,
            created_at=_iso(_now()),
            info=dict(info or {}),
        )
        state["devices"][record.device_id] = asdict(record)
        return record

    def name_taken(self, name: str) -> bool:
        """Whether an active device or a pending enrollment already uses ``name``."""
        self.refresh()
        state = self.state
        now = _now()
        return any(d["name"] == name and d["revoked_at"] is None for d in state["devices"].values()) or any(
            e["name"] == name and e["expires_at"] > now for e in state["enrollments"].values()
        )

    def add_scopes(self, name: str, scopes: list[str]) -> tuple[DeviceRecord, list[str]]:
        """Add ``scopes`` to an active device, which keeps its key and id. Returns it and the scopes it lacked."""
        if not scopes:
            raise RegistryError("name at least one scope to add")
        with self._locked() as state:
            for raw in state["devices"].values():
                if raw["revoked_at"] is None and raw["name"] == name:
                    added = [s for s in dict.fromkeys(scopes) if s not in raw["scopes"]]
                    raw["scopes"] = [*raw["scopes"], *added]
                    return DeviceRecord(**raw), added
        raise RegistryError(f"no active device named {name!r}")

    def remove_scopes(self, name: str, scopes: list[str]) -> tuple[DeviceRecord, list[str]]:
        """Take ``scopes`` from an active device, which keeps its key and id. Returns it and the scopes it lost."""
        if not scopes:
            raise RegistryError("name at least one scope to remove")
        with self._locked() as state:
            for raw in state["devices"].values():
                if raw["revoked_at"] is None and raw["name"] == name:
                    removed = [s for s in raw["scopes"] if s in scopes]
                    if len(removed) == len(raw["scopes"]):
                        raise RegistryError(f"{name!r} would have no scopes left; revoke it instead")
                    raw["scopes"] = [s for s in raw["scopes"] if s not in scopes]
                    return DeviceRecord(**raw), removed
        raise RegistryError(f"no active device named {name!r}")

    def revoke(self, name_or_id: str) -> str:
        """Revoke an active device, or cancel a pending enrollment. Returns what was revoked."""
        with self._locked() as state:
            for device_id, raw in state["devices"].items():
                if raw["revoked_at"] is None and name_or_id in (device_id, raw["name"]):
                    raw["revoked_at"] = _iso(_now())
                    state.get("prompt_limits", {}).pop(device_id, None)
                    return f"device {raw['name']} ({device_id})"
            removed = [h for h, e in state["enrollments"].items() if e["name"] == name_or_id]
            for h in removed:
                del state["enrollments"][h]
            if removed:
                return f"pending enrollment for {name_or_id}"
        raise RegistryError(f"no active device or pending enrollment named {name_or_id!r}")

    # Beside the devices, not in their records: an older gateway ignores an unknown section but not an unknown field.
    def prompt_limit(self, device_id: str) -> int | None:
        """How many consent prompts an hour the owner chose for a device; None if they didn't."""
        limits = self.state.get("prompt_limits")
        value = limits.get(device_id) if isinstance(limits, dict) else None
        return value if valid_prompt_limit(value) else None

    def set_prompt_limit(self, device_id: str, limit: int) -> None:
        if not valid_prompt_limit(limit):
            raise RegistryError("the prompt limit is out of range")
        with self._locked() as state:
            raw = state["devices"].get(device_id)
            if raw is None or raw["revoked_at"] is not None:
                raise RegistryError("no such active device")
            state.setdefault("prompt_limits", {})[device_id] = limit

    @staticmethod
    def _prune(state: dict[str, Any]) -> None:
        now = _now()
        for key in [k for k, e in state["enrollments"].items() if e["expires_at"] <= now]:
            del state["enrollments"][key]

    def pending_enrollments(self) -> list[dict[str, Any]]:
        now = _now()
        return [
            {"name": e["name"], "scopes": e["scopes"], "expires_at": _iso(e["expires_at"])}
            for e in self.state["enrollments"].values()
            if e["expires_at"] > now
        ]
