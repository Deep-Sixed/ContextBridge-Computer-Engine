"""Gateway state files: one gateway at a time, and upgrades that keep a backup.

* :func:`exclusive_state` holds a lock on each state folder for the gateway's lifetime, so a second
  gateway process on the same folder refuses to start instead of competing for devices and sessions.
* :func:`migrate_oauth_state` upgrades ``oauth.json`` from version 1 (one owner) to version 2 (accounts).
  It changes that one file, replaced in a single rename, so a crash leaves either the old or the new
  version. Before writing it copies ``oauth.json`` and ``devices.json`` beside themselves, mode 0600.
  An older release refuses a version 2 file; restoring the backup of ``oauth.json`` rolls back.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from .accounts import new_admin_account
from .store import STATE_VERSION, OAuthStateError, OAuthStore

LOCK_NAME = "gateway.run.lock"
BACKUP_MARK = ".before-v"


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


def _backup(path: Path, stamp: str) -> Path:
    target = path.with_name(f"{path.name}{BACKUP_MARK}{STATE_VERSION}-{stamp}")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(path.read_bytes())
        fh.flush()
        os.fsync(fh.fileno())
    return target


def migrate_oauth_state(store: OAuthStore, registry: Path | None = None) -> list[Path]:
    """Upgrade ``store``'s file to this release's version, once. Returns the backups made (none if current)."""
    if not store.path.exists():
        return []
    try:
        version = json.loads(store.path.read_text(encoding="utf-8")).get("version")
    except (OSError, ValueError, AttributeError) as exc:
        raise OAuthStateError(f"cannot read OAuth state {store.path}: {exc}") from None
    if version == STATE_VERSION:
        return []
    made: list[Path] = []
    try:
        with store.update() as state:  # refuses any version but 1 and the current one
            if state["version"] == STATE_VERSION:
                return []  # upgraded since we looked
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(3)
            made.append(_backup(store.path, stamp))
            if registry is not None and registry.exists():
                made.append(_backup(registry, stamp))
            state["accounts"] = {}
            state["invites"] = {}
            if state.get("owner"):
                admin = new_admin_account()
                state["accounts"][admin["id"]] = admin
            state["version"] = STATE_VERSION
    except (OSError, OAuthStateError) as exc:
        kept = f" Backups: {', '.join(map(str, made))}." if made else ""
        raise OAuthStateError(f"could not upgrade {store.path}: {exc}. The file was not changed.{kept}") from None
    return made
