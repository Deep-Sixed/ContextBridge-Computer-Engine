"""Device registry: who may connect as an agent, with what key, and with what scopes.

Stored as one JSON file on the gateway host (mode 0600). The admin CLI creates
one-time enrollment codes, adds scopes to devices and revokes them; the gateway
redeems codes and re-reads the file whenever it changes, so an added scope or a
revocation takes effect on a running gateway within about a second.

Enrollment codes are stored only as SHA-256 hashes, expire, and work once.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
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

from ..ownership import ADMIN

try:
    import fcntl
except ImportError:  # Windows: the gateway runs on Linux; agents never touch the registry
    fcntl = None  # type: ignore[assignment]

NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
RESERVED_NAMES = frozenset({"local", "all", "gateway"})
DEFAULT_ENROLLMENT_MINUTES = 15
REGISTRY_VERSION = 2  # 2 adds each device's owner (an account); see oauth/migrate.py
READABLE_VERSIONS = (1, REGISTRY_VERSION)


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
    owner: str = ADMIN  # whose device it is: "admin" or a user's account id (ownership.py)
    transfer: dict[str, Any] | None = None
    """While the device moves to another account: ``{"id", "to", "started_at"}``. It refuses every call until then."""

    quarantine: dict[str, Any] | None = None
    """Its owner's account was removed: ``{"id", "at"}``. It refuses every call until it has a new owner."""

    @property
    def active(self) -> bool:
        return self.revoked_at is None

    @property
    def blocked(self) -> str | None:
        """Why the device refuses every call, whoever makes it; None when it serves its owner."""
        if self.transfer is not None:
            return "is being transferred to another account and refuses every call until that is done"
        return "is quarantined: its owner's account was removed, and it refuses every call" if self.quarantine else None

    def verify(self, signature: bytes, payload: bytes) -> bool:
        try:
            load_public_key(self.public_key).verify(signature, payload)
        except Exception:  # InvalidSignature, malformed key
            return False
        return True


class DeviceRegistry:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._state: dict[str, Any] | None = None
        self._stamp: tuple[int, int, int] | None = None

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
        if not isinstance(state, dict) or state.get("version") not in READABLE_VERSIONS:
            # Version 1 stays version 1, and everything in it the admin's, until the gateway upgrades it at startup.
            raise RegistryError(f"{self.path} is not a version {REGISTRY_VERSION} device registry")
        return state

    def _write(self, state: dict[str, Any]) -> None:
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
        self._state = state
        self._stamp = self._file_stamp()

    def _file_stamp(self) -> tuple[int, int, int] | None:
        """Identity of the file on disk; every atomic write replaces the inode."""
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        """Hold the file's lock, shared with other processes, without reading or writing it."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_name(self.path.name + ".lock")
        with open(lock_path, "a") as lock:
            if fcntl is not None:
                fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(lock, fcntl.LOCK_UN)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[dict[str, Any]]:
        """Read-modify-write under an exclusive lock shared with other processes."""
        with self.locked():
            state = self._read()
            yield state
            self._write(state)

    def refresh(self) -> bool:
        """Reload if the file changed on disk. Returns True when it did."""
        stamp = self._file_stamp()
        if self._state is not None and stamp == self._stamp:
            return False
        if stamp is None:
            with self._locked():
                pass  # creates the file with a fresh gateway_id
            return True
        self._state = self._read()
        self._stamp = stamp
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

    # ------------------------------------------------------------- queries

    def devices(self) -> list[DeviceRecord]:
        return [DeviceRecord(**d) for d in self.state["devices"].values()]

    def get(self, device_id: str) -> DeviceRecord | None:
        raw = self.state["devices"].get(device_id)
        return DeviceRecord(**raw) if raw else None

    def by_name(self, name: str, owner: str = ADMIN) -> DeviceRecord | None:
        """``owner``'s active device called ``name``. Another account's device of that name is never found."""
        for device in self.devices():
            if device.name == name and device.owner == owner and device.active:
                return device
        return None

    # ----------------------------------------------------------- mutations

    def create_enrollment(
        self, name: str, scopes: list[str], *, minutes: float = DEFAULT_ENROLLMENT_MINUTES
    ) -> tuple[str, float]:
        """Return a one-time code and its expiry (epoch seconds). The device will be the admin's."""
        validate_name(name)
        if not scopes:
            raise RegistryError("a device needs at least one scope")
        raw = base64.b32encode(secrets.token_bytes(10)).decode("ascii")
        code = "-".join(raw[i : i + 4] for i in range(0, 16, 4))
        expires = _now() + minutes * 60
        with self._locked() as state:
            self._prune(state)
            self._check_name_free(state, name, ADMIN)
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
        self, name: str, public_key: str, scopes: list[str], info: dict[str, Any] | None = None, *, owner: str = ADMIN
    ) -> DeviceRecord:
        """Enroll a device approved in the browser (activation), without a one-time code; ``owner`` approved it."""
        validate_name(name)
        load_public_key(public_key)
        if not scopes:
            raise RegistryError("a device needs at least one scope")
        with self._locked() as state:
            self._prune(state)
            self._check_name_free(state, name, owner)
            if any(d["public_key"] == public_key for d in state["devices"].values()):
                raise RegistryError("this device key is already enrolled")
            if owner != ADMIN and state["version"] < 2:
                raise RegistryError("the device registry must be upgraded first; restart the gateway")
            return self._add_device(state, name, public_key, list(scopes), info, owner)

    @staticmethod
    def _taken(state: dict[str, Any], name: str, owner: str) -> bool:
        """Whether ``owner`` has an active device called ``name``, or one of that name on its way to them."""
        return any(
            d["name"] == name and d["revoked_at"] is None
            and owner in (d.get("owner", ADMIN), (d.get("transfer") or {}).get("to"))
            for d in state["devices"].values()
        )

    @classmethod
    def _check_name_free(cls, state: dict[str, Any], name: str, owner: str) -> None:
        if cls._taken(state, name, owner):
            raise RegistryError(f"a device named {name!r} is already enrolled; revoke it first")
        if owner == ADMIN and any(e["name"] == name for e in state["enrollments"].values()):
            raise RegistryError(f"an enrollment for {name!r} is already pending")

    @staticmethod
    def _add_device(
        state: dict[str, Any], name: str, public_key: str, scopes: list[str], info: dict[str, Any] | None,
        owner: str = ADMIN,
    ) -> DeviceRecord:
        record = DeviceRecord(
            device_id="dev_" + secrets.token_hex(8),
            name=name,
            public_key=public_key,
            scopes=scopes,
            created_at=_iso(_now()),
            info=dict(info or {}),
            owner=owner,
        )
        raw = asdict(record)
        del raw["transfer"], raw["quarantine"]  # stored only while there is one
        if state["version"] < 2:
            del raw["owner"]  # an older gateway that is still running would not accept the field
        state["devices"][record.device_id] = raw
        return record

    def note_info(self, device_id: str, info: dict[str, Any]) -> None:
        """Keep what an agent says about its machine and version now; until here it was that of its enrollment."""
        known = self.get(device_id)
        if known is None or not info or known.info == info:
            return
        with self._locked() as state:
            if device_id in state["devices"]:
                state["devices"][device_id]["info"] = dict(info)

    # A device changes accounts in two steps: start_transfer blocks it, and complete_transfer moves it once its
    # agent has confirmed that nothing of the old owner is still running there (AgentHub.check_transfers).

    def start_transfer(self, device_id: str, *, owner: str, to: str) -> DeviceRecord:
        """Block ``owner``'s active device and mark it as going to account ``to``."""
        with self._locked() as state:
            self._prune(state)
            raw = state["devices"].get(device_id)
            if raw is None or raw["revoked_at"] is not None or raw.get("owner", ADMIN) != owner:
                raise RegistryError("there is no such device")
            if raw.get("transfer"):
                raise RegistryError(f"{raw['name']} is already being transferred")
            if to == owner:
                raise RegistryError(f"{raw['name']} already belongs to that account")
            if state["version"] < 2:
                raise RegistryError("the device registry must be upgraded first; restart the gateway")
            if self._taken(state, raw["name"], to):
                raise RegistryError(f"that account already has a device named {raw['name']!r}")
            raw["transfer"] = {"id": secrets.token_hex(16), "to": to, "started_at": _iso(_now())}
            return DeviceRecord(**raw)

    def cancel_transfer(self, device_id: str, *, owner: str) -> DeviceRecord:
        """Let ``owner`` keep the device."""
        with self._locked() as state:
            raw = state["devices"].get(device_id)
            if raw is None or raw["revoked_at"] is not None or raw.get("owner", ADMIN) != owner or not raw.get("transfer"):
                raise RegistryError("that device is not being transferred")
            del raw["transfer"]
            return DeviceRecord(**raw)

    def complete_transfer(self, device_id: str, transfer_id: str) -> DeviceRecord:
        """Give the device to its new owner, if ``transfer_id`` is still the transfer in progress."""
        with self._locked() as state:
            raw = state["devices"].get(device_id)
            transfer = (raw or {}).get("transfer")
            if raw is None or raw["revoked_at"] is not None or not transfer or transfer["id"] != transfer_id:
                raise RegistryError("that transfer is no longer in progress")
            raw["owner"] = transfer["to"]
            del raw["transfer"]
            raw.pop("quarantine", None)
            return DeviceRecord(**raw)

    def quarantine_account(self, account: str) -> list[DeviceRecord]:
        """Block every active device of a user account that is being removed, and keep any on its way to it.

        They stay enrolled, still under that account's id, which no one is given again. Returns them.
        """
        if account == ADMIN:
            raise RegistryError("the site admin's devices cannot be quarantined")
        found = []
        with self._locked() as state:
            for raw in state["devices"].values():
                if (raw.get("transfer") or {}).get("to") == account:
                    del raw["transfer"]
                if raw.get("owner", ADMIN) == account and raw["revoked_at"] is None:
                    raw.pop("transfer", None)
                    raw.setdefault("quarantine", {"id": secrets.token_hex(16), "at": _iso(_now())})
                    found.append(DeviceRecord(**raw))
        return found

    def quarantined(self) -> list[DeviceRecord]:
        return sorted((d for d in self.devices() if d.active and d.quarantine), key=lambda d: (d.name, d.device_id))

    def name_taken(self, name: str) -> bool:
        """Whether one of the admin's active devices or a pending enrollment already uses ``name``."""
        self.refresh()
        state = self.state
        now = _now()
        return self._taken(state, name, ADMIN) or any(
            e["name"] == name and e["expires_at"] > now for e in state["enrollments"].values()
        )

    def add_scopes(self, name: str, scopes: list[str]) -> tuple[DeviceRecord, list[str]]:
        """Add ``scopes`` to the admin's active device ``name``, which keeps its key and id. Returns it and the
        scopes it lacked. A user's device is never found: its owner chose its scopes."""
        if not scopes:
            raise RegistryError("name at least one scope to add")
        with self._locked() as state:
            for raw in state["devices"].values():
                if raw["revoked_at"] is None and raw["name"] == name and raw.get("owner", ADMIN) == ADMIN:
                    added = [s for s in dict.fromkeys(scopes) if s not in raw["scopes"]]
                    raw["scopes"] = [*raw["scopes"], *added]
                    return DeviceRecord(**raw), added
        raise RegistryError(f"no active device named {name!r}")

    def revoke(self, name_or_id: str) -> str:
        """Revoke an active device, or cancel a pending enrollment. Returns what was revoked.

        A name means the admin's device; name a user's device by its id.
        """
        with self._locked() as state:
            for device_id, raw in state["devices"].items():
                if raw["revoked_at"] is None and (
                    name_or_id == device_id or (name_or_id == raw["name"] and raw.get("owner", ADMIN) == ADMIN)
                ):
                    raw["revoked_at"] = _iso(_now())
                    return f"device {raw['name']} ({device_id})"
            removed = [h for h, e in state["enrollments"].items() if e["name"] == name_or_id]
            for h in removed:
                del state["enrollments"][h]
            if removed:
                return f"pending enrollment for {name_or_id}"
        raise RegistryError(f"no active device or pending enrollment named {name_or_id!r}")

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
