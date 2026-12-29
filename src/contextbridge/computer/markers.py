"""The marker file that hides a backup repository (docs/disk-backup-design.md, D7).

A disk image holds every file of the disk, including those the file tools refuse. ``backup.repositories``
hides a repository by its path, but its drive can come back under another letter, or be plugged into a
computer whose config never named it. So a folder that holds an entry named :data:`MARKER` is hidden with
everything below it, whatever its path and whatever the config says. The name alone counts: the entry can be
empty, and what it contains is never read.

Nothing here creates a marker. The owner can, by hand; no file tool may create, change, move or remove one.
"""

from __future__ import annotations

import errno
import os
import stat
import time
from pathlib import Path

from .oscompat import IS_WINDOWS

MARKER = ".contextbridge-repository"

CLEAR = "clear"
MARKED = "marked"  # it holds a marker, or whether it does cannot be told
UNREACHABLE = "unreachable"  # POSIX: this user may not enter the folder, so nothing inside it can be opened

# How long a folder found unmarked is trusted when something below it is checked: a listing or search asks about
# the same folders once per entry. A marker is therefore honored everywhere below it within this time.
CACHE_SECONDS = 1.0
_CACHE_LIMIT = 4096
_seen_clear: dict[Path, float] = {}

_ABSENT = frozenset({errno.ENOENT, errno.ENOTDIR, errno.ELOOP})
_LONG_PATH = 200  # past this, Windows can report a path as missing only because it is too long


def _probe(folder: Path) -> str:
    path = str(folder / MARKER)
    if IS_WINDOWS and len(path) > _LONG_PATH and not path.startswith("\\\\?\\"):
        path = "\\\\?\\UNC" + path[1:] if path.startswith("\\\\") else "\\\\?\\" + path
    return path


def state(folder: Path) -> str:
    """Whether ``folder`` is itself marked; the folders above it are the caller's to check.

    A path that does not exist or is not a folder is clear. Any failure that leaves the question open counts
    as marked, except a folder this user cannot enter on POSIX, whose contents no tool could open anyway.
    """
    try:
        os.lstat(_probe(folder))
        return MARKED
    except OSError as exc:
        if exc.errno in _ABSENT:
            return CLEAR
        if exc.errno == errno.EACCES and not IS_WINDOWS:
            return UNREACHABLE
    except ValueError:  # a name the OS cannot express, so nothing by that name exists
        return CLEAR
    try:
        # Windows answers oddly for something "below" some special files (such as app execution aliases).
        return CLEAR if stat.S_ISREG(os.lstat(folder).st_mode) else MARKED
    except OSError:
        return MARKED


def _clear(folder: Path) -> bool:
    """Whether a folder above the path being checked is unmarked, asking the disk at most once per CACHE_SECONDS."""
    now = time.monotonic()
    seen = _seen_clear.get(folder)
    if seen is not None and now - seen < CACHE_SECONDS:
        return True
    if state(folder) == MARKED:
        return False
    if len(_seen_clear) >= _CACHE_LIMIT:
        _seen_clear.clear()
    _seen_clear[folder] = now
    return True


def hidden(path: Path) -> bool:
    """True when ``path`` (absolute) or any folder above it is marked."""
    return state(path) == MARKED or not all(_clear(folder) for folder in path.parents)
