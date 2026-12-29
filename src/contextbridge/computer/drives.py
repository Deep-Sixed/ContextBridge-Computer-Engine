"""Plug-and-play drives: ``filesystem.drives``.

``filesystem.roots`` is a fixed list, read once when the agent starts. With ``filesystem.drives: read`` or
``write`` the local drives connected *right now* are roots as well, so a USB disk works when it is plugged
in and stops being a root when it is removed, with no config change and no restart.

What counts as a drive:

* Windows: a drive letter Windows calls fixed or removable. An external hard disk is "fixed" to Windows,
  exactly like an internal one, so the two cannot be told apart by type: internal data drives count too.
  Network drives, optical drives and ``subst`` letters (which name a folder elsewhere) never do.
* Linux and macOS: a local file system mounted under the places the desktop mounts removable media
  (``/media``, ``/run/media``, ``/Volumes``).

Never included, because the config or the machine already decides about them: the Windows system drive, a
drive holding a folder the config lists (it keeps exactly the access the config gives it), and a drive
holding the agent's own code, config, key or state. Nor is a drive marked as a backup repository at its top,
or one that cannot be checked for that marker (markers.py).
"""

from __future__ import annotations

import os
import sys
import threading
import time
from collections.abc import Iterable
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

import psutil

from . import markers
from .oscompat import IS_WINDOWS

# How long one look at the connected drives is reused: a listing checks the policy once per entry.
CACHE_SECONDS = 1.0
_MEDIA_DIRS = tuple(PurePosixPath(p) for p in ("/media", "/run/media", "/Volumes"))

_lock = threading.Lock()
_cached: tuple[float, tuple[Path, ...]] | None = None


def candidate(mount: str, opts: str, *, windows: bool) -> bool:
    """Whether a mounted partition (as psutil reports it) is a drive this feature may offer."""
    if windows:
        path = PureWindowsPath(mount)
        is_letter = len(path.drive) == 2 and path.drive[1] == ":" and len(path.parts) == 1 and bool(path.root)
        return is_letter and bool({"fixed", "removable"} & set(opts.split(",")))
    path = PurePosixPath(mount)
    return any(path != base and path.is_relative_to(base) for base in _MEDIA_DIRS)


def connected() -> tuple[Path, ...]:
    """The local drives connected now, by mount point."""
    global _cached
    with _lock:
        now = time.monotonic()
        if _cached is not None and now - _cached[0] < CACHE_SECONDS:
            return _cached[1]
        try:
            parts = psutil.disk_partitions(all=False)
        except OSError:
            parts = []
        found = []
        for part in parts:
            if not candidate(part.mountpoint, part.opts, windows=IS_WINDOWS):
                continue
            path = Path(part.mountpoint)
            # A subst letter or a link resolves to a folder on another drive; adding that folder would open
            # something nobody plugged in. An empty card reader or a locked drive is not a directory.
            if os.path.realpath(path) == str(path) and path.is_dir() and markers.state(path) == markers.CLEAR:
                found.append(path)
        _cached = (time.monotonic(), tuple(sorted(set(found))))
        return _cached[1]


def _agent_paths() -> tuple[Path, ...]:
    return tuple(Path(os.path.realpath(p)) for p in (__file__, sys.prefix, sys.base_prefix))


def usable(
    drives: Iterable[PurePath], *, configured: Iterable[PurePath], private: Iterable[PurePath], windows: bool,
    system_drive: str | None = None,
) -> tuple[PurePath, ...]:
    """``drives`` without the system drive and those holding a ``configured`` root or a ``private`` path."""
    kept = [*configured, *private]
    if windows:
        kept.append(PureWindowsPath((system_drive or "C:") + "\\"))
    folded = [type(p)(str(p).casefold()) for p in kept]
    return tuple(d for d in drives if not any(p.is_relative_to(type(d)(str(d).casefold())) for p in folded))


def drive_roots(configured: Iterable[Path], private: Iterable[Path], *, windows: bool) -> tuple[Path, ...]:
    """The plug-and-play roots right now, for a policy with these ``configured`` roots."""
    found = connected()
    if not found:
        return ()
    return usable(  # type: ignore[return-value]
        found, configured=configured, private=[*private, *_agent_paths()], windows=windows,
        system_drive=os.environ.get("SystemDrive"),
    )
