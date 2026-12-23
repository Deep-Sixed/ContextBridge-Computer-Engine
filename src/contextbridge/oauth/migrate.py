"""Gateway state files: one gateway at a time, and upgrades that keep a backup.

* :func:`exclusive_state` holds a lock on each state folder for the gateway's lifetime, so a second
  gateway process on the same folder refuses to start instead of competing for devices and sessions.
* :func:`migrate_state` upgrades ``oauth.json`` and ``devices.json`` together, once: accounts, an owner for
  every device (the admin), and grants that name devices by permanent id. Each file is replaced in one
  rename. The two cannot be replaced together, so a marker, ``migration.json``, is written before the first
  and removed after the second; a gateway that finds it finishes the upgrade, or refuses to start if the
  files are not ones that upgrade could have left. Backups are made first, mode 0600. An older release
  refuses the new files; restoring both backups rolls back.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..ownership import ADMIN, LOCAL
from ..remote.registry import REGISTRY_VERSION, DeviceRegistry
from .accounts import new_admin_account
from .store import STATE_VERSION, OAuthStateError, OAuthStore

LOCK_NAME = "gateway.run.lock"
BACKUP_MARK = ".before-v"
MARKER_NAME = "migration.json"
TEMP_MARK = ".migrating"


class StateInUse(RuntimeError):
    """Another gateway process holds this state folder."""


def _lock(fh: Any) -> None:
    if os.name == "nt":
        import msvcrt

        fh.seek(0)
        if fh.read(1) == b"":
            fh.write(b"\0")
            fh.flush()
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


@contextlib.contextmanager
def exclusive_state(folders: Iterable[Path]) -> Iterator[None]:
    """Hold every folder's gateway lock, or raise :class:`StateInUse`. The system drops it if we die."""
    held = []
    try:
        for folder in sorted({Path(f).resolve() for f in folders}):
            folder.mkdir(parents=True, exist_ok=True)
            fh = open(folder / LOCK_NAME, "a+b")  # noqa: SIM115 -- held until the gateway stops
            held.append(fh)
            try:
                _lock(fh)
            except OSError as exc:
                raise StateInUse(
                    f"another ContextBridge gateway is already running with the state folder {folder}; stop it first"
                ) from exc
        yield
    finally:
        for fh in held:
            fh.close()  # releases the lock


def backups(path: Path) -> list[Path]:
    """The backups made of ``path``. They hold what it held, so they are hidden from file tools too."""
    return sorted(path.parent.glob(path.name + BACKUP_MARK + "*"))


def _write_private(path: Path, data: bytes, *, replace: bool = True) -> None:
    """Write ``path`` whole and durably, mode 0600: over what is there in one rename, or only if it is new."""
    target = path.with_name(path.name + TEMP_MARK) if replace else path
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | (os.O_TRUNC if replace else os.O_EXCL)
    fd = os.open(target, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    if replace:
        if os.name != "nt":
            os.chmod(target, 0o600)
        os.replace(target, path)
    if os.name != "nt":  # the rename itself must reach the disk before the next step relies on it
        folder = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)


def _load(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise OAuthStateError(f"cannot read {path}: {exc}") from None
    if not isinstance(data, dict):
        raise OAuthStateError(f"cannot read {path}: not a state file")
    return data


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass
class Upgrade:
    """What :func:`migrate_state` did."""

    backups: list[Path] = field(default_factory=list)
    dropped: list[dict[str, str]] = field(default_factory=list)
    """``{"grant", "device"}`` for each name in a grant that is no active device: that access is gone."""


def _upgrade_registry(state: dict[str, Any]) -> dict[str, Any]:
    for device in state.get("devices", {}).values():
        device.setdefault("owner", ADMIN)
    return {**state, "version": REGISTRY_VERSION}


def _upgrade_oauth(state: dict[str, Any], ids: dict[str, str], dropped: list[dict[str, str]]) -> dict[str, Any]:
    if state["version"] == 1:
        state["accounts"], state["invites"] = {}, {}
        if state.get("owner"):
            admin = new_admin_account()
            state["accounts"][admin["id"]] = admin

    def by_id(grant_id: str, scopes: dict[str, list[str]]) -> dict[str, list[str]]:
        for name in scopes:
            entry = {"grant": grant_id, "device": name}
            if name not in ids and entry not in dropped:
                dropped.append(entry)
        return {ids[n]: s for n, s in scopes.items() if n in ids}

    for grant_id, grant in state["grants"].items():
        per_device = by_id(grant_id, OAuthStore.device_scopes(grant))
        grant.update(account=ADMIN, devices=list(per_device), device_scopes=per_device)
        if isinstance(grant.get("reauth_wanted"), dict):
            grant["reauth_wanted"] = by_id(grant_id, grant["reauth_wanted"])
    for client in state["clients"].values():
        if client.get("authorized"):
            client["account"] = ADMIN
    state["codes"] = {}  # they last five minutes: an assistant waiting on one asks again
    return {**state, "version": STATE_VERSION}


def _check_marker(marker: Path, targets: dict[Path, int], roles: dict[Path, str]) -> list[Path]:
    """The backups an interrupted upgrade made, if its files can still be finished from where it stopped."""
    found = _load(marker)
    try:
        files = found["files"]
        saved = [f["backup"] for f in files.values()]
        problem = "" if set(files) == {roles[p] for p in targets} else "it upgraded other files than these"
        for path, target in targets.items():
            if problem:
                break
            record = files[roles[path]]
            backup = path.with_name(record["backup"])
            if not backup.exists() or _sha256(backup) != record["sha256"]:
                problem = f"the backup {backup} is missing or changed"
            elif not path.exists() or _load(path).get("version") not in (record["from"], target):
                problem = f"{path} is neither the old nor the new version"
    except (KeyError, TypeError, AttributeError):
        raise OAuthStateError(f"{marker} is damaged; restore the state files from their {BACKUP_MARK}* backups") from None
    if problem:
        raise OAuthStateError(
            f"an upgrade of the state files was interrupted and cannot be finished: {problem}. "
            f"Restore {' and '.join(saved)} over the files they were copied from, then delete {marker}."
        )
    return [p.with_name(files[roles[p]]["backup"]) for p in targets]


def migrate_state(store: OAuthStore, registry: Path | None = None) -> Upgrade | None:
    """Upgrade ``store``'s file and the device registry to this release's versions, once. None if both are current.

    The caller holds :func:`exclusive_state`, so no gateway is using them.
    """
    targets = {
        p: v for p, v in ((store.path, STATE_VERSION), (registry, REGISTRY_VERSION)) if p is not None and p.exists()
    }
    roles = {store.path: "oauth", registry: "devices"}  # they need not be in one folder; the marker is by oauth.json
    marker = store.path.with_name(MARKER_NAME)
    result = Upgrade()
    if marker.exists():
        result.backups = _check_marker(marker, targets, roles)
    else:
        old = {store.path: (1, 2), registry: (1,)}
        versions = {p: _load(p).get("version") for p in targets}
        for path, target in targets.items():
            if versions[path] != target and versions[path] not in old[path]:
                raise OAuthStateError(f"{path} is not a version {target} state file")
        if versions == targets:
            return None
    wrote = False
    devices_lock = DeviceRegistry(registry).locked() if registry in targets else contextlib.nullcontext()
    try:
        with store.locked(), devices_lock:  # an admin command may be running beside us
            if not marker.exists():
                stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(3)
                files = {}
                for path in targets:
                    backup = path.with_name(f"{path.name}{BACKUP_MARK}{STATE_VERSION}-{stamp}")
                    data = path.read_bytes()
                    _write_private(backup, data, replace=False)
                    result.backups.append(backup)
                    files[roles[path]] = {
                        "from": json.loads(data)["version"], "to": targets[path], "backup": backup.name,
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                _write_private(marker, json.dumps({"migration": "ownership", "files": files}, indent=1).encode())
            ids = {LOCAL: LOCAL}
            if registry in targets:
                devices = _load(registry)
                ids.update({
                    d["name"]: i for i, d in devices.get("devices", {}).items()
                    if d.get("revoked_at") is None and d.get("owner", ADMIN) == ADMIN
                })
                if devices["version"] != REGISTRY_VERSION:
                    _write_private(registry, json.dumps(_upgrade_registry(devices), indent=2, sort_keys=True).encode())
                    wrote = True
            if store.path in targets:
                state = _load(store.path)
                if state["version"] != STATE_VERSION:
                    new = _upgrade_oauth(state, ids, result.dropped)
                    _write_private(store.path, json.dumps(new, indent=1, sort_keys=True).encode())
                    wrote = True
            marker.unlink()
    except (OSError, KeyError, TypeError, AttributeError, OAuthStateError) as exc:
        kept = f" Backups: {', '.join(map(str, result.backups))}." if result.backups else ""
        state_now = (
            "Start this release again to finish, or restore every backup and delete "
            f"{marker} to go back." if marker.exists() else "Nothing was changed."
        ) if not wrote or marker.exists() else ""
        raise OAuthStateError(f"could not upgrade {store.path}: {type(exc).__name__}: {exc}. {state_now}{kept}") from None
    return result
