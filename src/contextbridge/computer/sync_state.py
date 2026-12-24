"""What the last successful sync of each folder pair left behind, so the next sync can be incremental.

For every file a sync left identical on both sides, the record keeps the source's and the destination's
size and modification time as their folders listed them, and the file's SHA-256. The next sync of the
same pair (same devices, same resolved folders) then knows, without reading a byte:

* neither side changed since: unchanged, no hashing;
* only the source changed: update the destination;
* only the destination changed: it was edited there; kept unless ``overwrite_newer``;
* both changed: a conflict; kept and reported unless ``overwrite_newer``.

A file with no record falls back to comparing sizes and SHA-256 on both sides. ``verify=true`` ignores
the record. Records are private JSON files (0600, written atomically), one per folder pair, beside the
gateway's other state; without a state directory they are kept in memory.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

Signature = tuple[Any, Any]  # (size, modified) as list_directory reports them


def signature(entry: dict[str, Any]) -> Signature:
    return (entry.get("size"), entry.get("modified"))


class SyncStates:
    def __init__(self, directory: str | Path | None = None) -> None:
        self.directory = Path(directory) if directory else None
        self._memory: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def key(source_device: str, source_root: str, destination_device: str, destination_root: str) -> str:
        raw = json.dumps([source_device, source_root, destination_device, destination_root])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def _path(self, key: str) -> Path:
        assert self.directory is not None
        return self.directory / f"{key}.json"

    def _data(self, key: str) -> Any:
        with self._lock:
            if self.directory is None:
                return self._memory.get(key)
            try:
                return json.loads(self._path(key).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None  # no record (or an unreadable one): every file is compared in full

    def load_folders(self, key: str) -> set[str]:
        """The folders both sides held after the last sync of this pair (relative paths).

        A folder on one side only is a deletion on the other side when it is listed here, and new
        otherwise. A record from before folders were kept lists none: every folder then counts as new.
        """
        data = self._data(key)
        folders = data.get("folders") if isinstance(data, dict) else None
        return {f for f in folders if isinstance(f, str) and f} if isinstance(folders, list) else set()

    def load(self, key: str) -> dict[str, dict[str, Any]]:
        """The files of the last sync of this pair: ``{relative path: {"src", "dst", "sha256"}}``."""
        data = self._data(key)
        files = data.get("files") if isinstance(data, dict) else None
        if not isinstance(files, dict):
            return {}
        return {
            rel: entry for rel, entry in files.items()
            if isinstance(rel, str) and isinstance(entry, dict)
            and isinstance(entry.get("src"), list) and isinstance(entry.get("dst"), list)
        }

    def save(
        self, key: str, meta: dict[str, Any], files: dict[str, dict[str, Any]], folders: list[str] | None = None,
    ) -> None:
        data = {"version": 1, **meta, "synced_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files": files}
        if folders is not None:
            data["folders"] = sorted(folders)
        with self._lock:
            if self.directory is None:
                self._memory[key] = data
                return
            self.directory.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                os.chmod(self.directory, 0o700)
            path = self._path(key)
            tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)

    def forget(self, account: str) -> None:
        """Delete the records of a removed user account's syncs: they list its files."""
        with self._lock:
            self._memory = {k: v for k, v in self._memory.items() if v.get("account") != account}
            for path in list(self.directory.glob("*.json")) if self.directory is not None else []:
                try:
                    if json.loads(path.read_text(encoding="utf-8")).get("account") == account:
                        path.unlink()
                except (OSError, ValueError, AttributeError):
                    continue
