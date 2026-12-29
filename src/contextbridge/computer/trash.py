"""Native deletion: ``delete_file``, ``list_deleted``, ``restore_deleted``, and ``empty_trash``.

``filesystem.delete`` chooses what deleting means on a device:

* ``trash`` (default): the item moves to ``.contextbridge-trash/<id>/`` inside the
  writable root that held it, with a ``<id>.json`` manifest beside it, and
  ``restore_deleted`` puts it back. No file tool can reach the trash, so a client
  cannot make its own deletions permanent; the owner empties it on the host, unless
  the owner sets ``filesystem.empty_trash: true``, which adds ``empty_trash``.
  The layout matches the filesystem route's (``contextbridge.filesystem.fs``), so either route's
  deletions in a shared folder can be listed and restored here.
* ``permanent``: the item is removed outright.
* ``disabled``: there is no delete tool.

Whatever the mode, deletion only happens inside writable roots and never touches
a root, a protected or hidden path, or a folder holding anything the file tools
may not see (a ``.ssh`` or ``.env`` inside, say). Folders need ``recursive=true``
and are capped at ``filesystem.max_delete_entries`` entries.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
import sys
import time
from pathlib import Path
from typing import Any

from . import markers
from .audit import mark_started
from .files import FileOperationError
from .policy import TRASH_DIRNAME, ComputerPolicy, PolicyViolation, _is_plain_entry

_TRASH_ID = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")


def _kind(path: Path) -> str:
    # A Windows junction is a link too: deleting it must remove the link, never walk its target.
    if path.is_symlink() or (os.path.lexists(path) and not _is_plain_entry(path)):
        return "symlink"
    if path.is_dir():
        return "directory"
    return "file"


def _inventory(policy: ComputerPolicy, target: Path, raw: str) -> tuple[str, int, int]:
    """(kind, entries inside, bytes). Refuses a folder holding anything the file tools may not touch."""
    kind = _kind(target)
    if kind != "directory":
        return kind, 0, 0 if kind == "symlink" else target.stat().st_size
    entries = size = 0
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        for name in (*dirnames, *filenames):
            child = Path(dirpath) / name
            entries += 1
            if policy.is_untouchable(child):
                rel = child.relative_to(target)
                raise PolicyViolation(f"{raw} contains {rel}, which ContextBridge may not touch; nothing was deleted.")
            if entries > policy.max_delete_entries:
                raise FileOperationError(
                    f"{raw} holds more than {policy.max_delete_entries} entries (filesystem.max_delete_entries); "
                    "nothing was deleted."
                )
            if name in filenames:
                try:
                    size += child.lstat().st_size
                except OSError:
                    pass
    return kind, entries, size


def _force_remove(func, path, _exc) -> None:
    """Retry once after clearing a read-only bit (Windows refuses to delete read-only files)."""
    if func not in (os.unlink, os.rmdir):
        # Not a removal that failed (rmtree refusing a link, a folder that cannot be listed):
        # "retrying" would pass silently and report a deletion that never happened.
        raise _exc if isinstance(_exc, BaseException) else _exc[1]
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _remove_tree(path: Path) -> None:
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_force_remove)
    else:  # pragma: no cover - exercised on 3.11
        shutil.rmtree(path, onerror=_force_remove)


def delete_file(policy: ComputerPolicy, path: str, *, recursive: bool = False) -> dict[str, Any]:
    if not policy.can_delete:
        raise PolicyViolation("Deleting is disabled on this computer.")
    target = policy.resolve(path, write=True, follow_symlinks=False)
    if not os.path.lexists(target):
        raise FileNotFoundError(f"No such file or directory: {path}")
    policy.guard_move(target)  # never a root, never a folder holding protected paths
    kind, entries, size = _inventory(policy, target, path)
    if kind == "directory" and entries and not recursive:
        raise FileOperationError(
            f"{path} is a folder with {entries} entries; pass recursive=true to delete it and everything in it."
        )
    result: dict[str, Any] = {"path": str(target), "type": kind, "entries": entries, "bytes": size}

    if policy.delete_mode == "permanent":
        mark_started(path=str(target), mode="permanent", entries=entries)
        if kind == "directory":
            _remove_tree(target)
        else:
            target.unlink()
        return {**result, "mode": "permanent", "restorable": False}

    root = policy.writable_root_for(target)
    if root is None:  # resolve(write=True) guarantees one; never act on an unexpected path
        raise PolicyViolation(f"{path} is outside the writable roots of this computer.")
    trash = root / TRASH_DIRNAME
    trash_id = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(4)}"
    holder = trash / trash_id
    manifest = trash / f"{trash_id}.json"
    mark_started(path=str(target), mode="trash", entries=entries, trash_id=trash_id)
    trash.mkdir(mode=0o700, exist_ok=True)
    holder.mkdir(mode=0o700)
    manifest.write_text(
        json.dumps(
            {
                "trash_id": trash_id,
                "original_path": str(target),
                "root": str(root),
                "name": target.name,
                "type": kind,
                "entries": entries,
                "bytes": size,
                "deleted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
            indent=1,
        ),
        encoding="utf-8",
    )
    try:
        shutil.move(str(target), str(holder / target.name))
    except BaseException:
        manifest.unlink(missing_ok=True)
        shutil.rmtree(holder, ignore_errors=True)
        raise
    return {**result, "mode": "trash", "trash_id": trash_id, "restorable": True}


def _on_this_drive(record: dict[str, Any], root: Path) -> dict[str, Any]:
    """``record`` with its original path on the drive as it is mounted now.

    A drive can come back under another letter, and its old one may now be a different drive: an item must go
    back to the drive whose trash holds it. The result is still checked against the policy before a restore.
    """
    original = Path(record["original_path"])
    if original.is_relative_to(root):
        return record
    old_root = record.get("root")
    base = Path(old_root) if isinstance(old_root, str) and old_root else Path(original.anchor)
    if not original.is_relative_to(base):
        return record
    return {**record, "original_path": str(root / original.relative_to(base))}


def _manifests(policy: ComputerPolicy) -> list[tuple[Path, dict[str, Any]]]:
    found = []
    drives = policy.drive_roots()
    for root in policy.all_writable_roots():
        trash = root / TRASH_DIRNAME
        if not trash.is_dir() or markers.hidden(root):
            continue
        for manifest in trash.glob("*.json"):
            if not _TRASH_ID.match(manifest.stem):
                continue
            try:
                record = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(record, dict) or not isinstance(record.get("original_path"), str):
                continue
            if root in drives:
                record = _on_this_drive(record, root)
            # The filesystem route's manifests carry less: derive what they leave out.
            # The item's name always comes from its original path, never from the manifest's own fields:
            # a manifest edited outside ContextBridge must not point restore at a file elsewhere.
            name = Path(record["original_path"]).name
            if name in ("", ".", ".."):
                continue
            record = {**record, "trash_id": manifest.stem, "name": name}
            if os.path.lexists(trash / manifest.stem / name):
                found.append((trash, record))
    return found


def list_deleted(policy: ComputerPolicy, *, limit: int = 50) -> dict[str, Any]:
    if policy.delete_mode != "trash":
        raise PolicyViolation("This computer deletes permanently or not at all; there is no trash.")
    mark_started()
    rows = sorted((record for _, record in _manifests(policy)), key=lambda r: r.get("trash_id", ""), reverse=True)
    limit = max(1, min(int(limit), 500))
    items = [
        {
            **{k: r.get(k) for k in ("trash_id", "original_path", "type", "entries", "bytes", "deleted_at")},
            "original_exists": os.path.lexists(str(r.get("original_path", ""))),
        }
        for r in rows[:limit]
    ]
    return {"items": items, "total": len(rows), "truncated": len(rows) > limit}


def restore_deleted(policy: ComputerPolicy, trash_id: str) -> dict[str, Any]:
    if policy.delete_mode != "trash":
        raise PolicyViolation("This computer deletes permanently or not at all; there is no trash.")
    if not isinstance(trash_id, str) or not _TRASH_ID.match(trash_id):
        raise FileOperationError(f"{trash_id!r} is not a trash id; see list_deleted.")
    match = next(((trash, r) for trash, r in _manifests(policy) if r.get("trash_id") == trash_id), None)
    if match is None:
        raise FileNotFoundError(f"Nothing in the trash has id {trash_id}; see list_deleted.")
    trash, record = match
    original = str(record["original_path"])
    destination = policy.resolve(original, write=True, follow_symlinks=False)  # still allowed today?
    if os.path.lexists(destination):
        raise FileOperationError(f"{original} exists again; move it aside before restoring.")
    if not destination.parent.is_dir():
        raise FileOperationError(f"The folder {destination.parent} no longer exists; create or restore it first.")
    item = trash / trash_id / str(record["name"])
    if item.parent != trash / trash_id:  # one component inside this trash entry, nothing else
        raise FileOperationError(f"Trash entry {trash_id} is damaged; it cannot be restored.")
    mark_started(path=str(destination), trash_id=trash_id)
    shutil.move(str(item), str(destination))
    (trash / f"{trash_id}.json").unlink(missing_ok=True)
    shutil.rmtree(trash / trash_id, ignore_errors=True)
    return {"path": str(destination), "trash_id": trash_id, "type": record.get("type"), "restored": True}


def _refuse_repository(holder: Path, trash_id: str) -> None:
    """An agent from before markers may have put a marked backup repository in the trash: never destroy one."""
    folders = [holder, *(Path(base) / name for base, names, _ in os.walk(holder, followlinks=False) for name in names)]
    if any(_kind(folder) == "directory" and markers.state(folder) != markers.CLEAR for folder in folders):
        raise FileOperationError(
            f"Trash entry {trash_id} may hold a backup repository; it was left in place. Restore it instead."
        )


def empty_trash(policy: ComputerPolicy, *, trash_id: str | None = None, all_items: bool = False) -> dict[str, Any]:
    """Permanently remove one trash entry (``trash_id``) or every entry (``all_items``).

    Only entries ``list_deleted`` shows are touched: a holder folder and its manifest, both named by a
    validated trash id inside a writable root's trash. Nothing else in the trash, and nothing outside it.
    """
    if not policy.can_empty_trash:
        raise PolicyViolation("Emptying the trash is not enabled on this computer (filesystem.empty_trash).")
    if (trash_id is None) == (not all_items):
        raise FileOperationError("Pass either trash_id (one item) or all_items=true (everything), not both or neither.")
    if trash_id is not None and (not isinstance(trash_id, str) or not _TRASH_ID.match(trash_id)):
        raise FileOperationError(f"{trash_id!r} is not a trash id; see list_deleted.")
    entries = [(trash, r) for trash, r in _manifests(policy) if all_items or r.get("trash_id") == trash_id]
    if trash_id is not None and not entries:
        raise FileNotFoundError(f"Nothing in the trash has id {trash_id}; see list_deleted.")

    mark_started(mode="empty", trash_id=trash_id, items=len(entries))
    emptied: list[str] = []
    failed: list[dict[str, str]] = []
    freed = 0
    for trash, record in entries:
        tid = str(record["trash_id"])
        holder = trash / tid
        try:
            # The holder is a folder ContextBridge made; a link or junction in its place is never followed.
            if _kind(holder) != "directory" or holder.parent != trash:
                raise FileOperationError(f"Trash entry {tid} is damaged; it was left in place.")
            _refuse_repository(holder, tid)
            _remove_tree(holder)
            (trash / f"{tid}.json").unlink(missing_ok=True)
        except (OSError, FileOperationError) as exc:
            if trash_id is not None:
                raise
            failed.append({"trash_id": tid, "error": str(exc)})
            continue
        emptied.append(tid)
        size = record.get("bytes")
        freed += size if isinstance(size, int) and size > 0 else 0
    remaining = len(_manifests(policy))
    return {"emptied": emptied, "failed": failed, "bytes_freed": freed, "remaining": remaining}
