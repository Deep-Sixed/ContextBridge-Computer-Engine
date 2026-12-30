"""Finding files that are identical in every byte: background scans and their reports. Nothing is ever deleted.

A scan runs in a thread of the agent and belongs to the device, so it goes on when the client or the gateway
goes away. It lists the files under one folder, sets aside those no other file shares a size with, tells most of
the rest apart by a quick fingerprint of their two ends, and has a :class:`.duplicate_engine.ContentEngine`
compare what is left byte for byte. Its record and checkpoint live in the agent's private state folder, so
``resume_duplicate_scan`` continues where a stopped or interrupted scan was.

What a scan never opens: what the policy hides, credential files (the built-in deny list, even where the config
replaced it), operating system and program folders, links, and online-only cloud files, which reading would
download. A report is filtered by the policy again when it is read.
"""

from __future__ import annotations

import contextlib
import csv
import errno
import fnmatch
import json
import os
import re
import secrets
import shutil
import stat
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from .audit import mark_started
from .duplicate_engine import (
    SAMPLE_BYTES,
    ContentEngine,
    FileChanged,
    FileRef,
    PythonEngine,
    ReadControl,
    ScanStopped,
    matches,
    native_path,
)
from .files import _atomic_write, _iso
from .oscompat import IS_WINDOWS
from .policy import DEFAULT_DENY, WINDOWS_DEFAULT_DENY, ComputerPolicy, PolicyViolation

FOLDER = "duplicate-scans"
KEPT_SCANS = 5
MAX_FILES = 3_000_000
MAX_NOTED = 200  # paths kept per kind of skipped file; the counts are always complete
MAX_DISK_ERRORS = 50
MAX_GROUPS = 200
PERMITTED_SECONDS = 60.0  # how long a report checked against the policy is reused while it is paged through
MAX_LISTED = 100  # files shown per group; save_duplicate_report writes them all
SAVE_SECONDS = 5.0
STOP_SECONDS = 10.0
RESUMABLE = frozenset({"stopped", "interrupted", "failed"})
_SCAN_ID = re.compile(r"scan_([0-9a-f]{32})")

# Folders that belong to the system or to a program, by name, wherever they are: a copy of an old system drive
# holds them too, and programs need their own copies of files.
_PROGRAM_FOLDERS = frozenset({
    "$recycle.bin", "system volume information", "windows.old", "$windows.~bt", "$windows.~ws", "$winreagent",
    "program files", "program files (x86)", "programdata", "appdata", "windowsapps", "windowsimagebackup",
    "lost+found", ".trash", ".trashes", ".spotlight-v100", ".fseventsd", ".snapshots",
    "node_modules", ".git", ".hg", ".svn", ".venv", "site-packages", "__pycache__", ".cache",
})
_PROGRAM_SUFFIXES = (".app", ".photoslibrary")  # macOS shows these folders as one file
_SYSTEM_FILES = frozenset({"pagefile.sys", "hiberfil.sys", "swapfile.sys"})
_SYSTEM_TREES = tuple(Path(p) for p in (
    "/proc", "/sys", "/dev", "/run", "/boot", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/usr", "/etc",
    "/snap", "/nix", "/var/lib", "/var/cache", "/var/log", "/var/spool", "/var/run",
    "/System", "/Library", "/Applications", "/private/etc", "/private/var/db", "/private/var/vm",
))
# Removable drives are mounted here, below /run.
_NOT_SYSTEM = (Path("/run/media"),)
_ALWAYS_DENIED = tuple(p.casefold() for p in (*DEFAULT_DENY, *WINDOWS_DEFAULT_DENY))

# Reading one of these makes a cloud client download it: offline, recall on open, recall on data access.
_WIN_ONLINE_ONLY = 0x1000 | 0x40000 | 0x400000
_MAC_DATALESS = 0x40000000
_WIN_REPARSE_POINT = 0x400
_LINK_TAGS = frozenset({0xA0000003, 0xA000000C})  # junction, symbolic link

# The kinds of file a person keeps, for which an extra copy is usually only an extra copy.
_PERSONAL = frozenset(
    "jpg jpeg png gif bmp tif tiff heic heif webp avif psd ai eps svg raw cr2 cr3 nef arw dng orf rw2 "
    "mov mp4 m4v avi mkv wmv mpg mpeg 3gp flv webm mts m2ts mp3 m4a wav wma flac aac ogg opus aiff "
    "pdf doc docx xls xlsx ppt pptx odt ods odp rtf epub mobi zip rar 7z iso tgz gz bz2 xz tar".split()
)
# (points against keeping, what the name matches, why)
_WORSE_COPIES = (
    (100, re.compile(r"(^|[\\/])\.?(trash|recycle[^\\/]*|deleted[^\\/]*)[\\/]", re.I), "in a trash folder"),
    (40, re.compile(r"[\\/](te?mp|cache)[\\/]", re.I), "in a temporary folder"),
    (30, re.compile(r"[\\/][^\\/]*(backup|takeout|export|dump|\bold\b)[^\\/]*[\\/]", re.I), "in a backup or export"),
    (20, re.compile(r"[\\/][^\\/]*(downloads?|torrents?)[^\\/]*[\\/]", re.I), "in a downloads folder"),
    (10, re.compile(r"(\(\d+\)|[ _-]copy( \d+)?|[\\/]copy of [^\\/]*)(\.[^.\\/]*)?$", re.I), "named like a copy"),
)


_NOT_READABLE = ("that scan's folder is not readable on this computer now. If it is on an external drive, connect the "
                 "drive and try again")


class DuplicateScanError(ValueError):
    """Raised when a duplicate scan cannot do what was asked."""


# ------------------------------------------------------------------ what is left out


def _in_system_tree(path: Path) -> bool:
    return any(path.is_relative_to(p) for p in _SYSTEM_TREES) and not any(path.is_relative_to(p) for p in _NOT_SYSTEM)


def system_folder(path: Path, *, windows: bool) -> bool:
    """Whether ``path`` belongs to the operating system. Never scanned, not even when it is asked for by name."""
    # "Windows" can be anyone's folder name; the system's own has a System32.
    if path.name.casefold() == "windows" and os.path.isdir(native_path(str(path / "System32"))):
        return True
    return not windows and _in_system_tree(path)


def program_folder(path: Path) -> bool:
    """Whether ``path`` is a folder programs keep their files in. Skipped, unless a scan starts there."""
    name = path.name.casefold()
    return (name in _PROGRAM_FOLDERS or name.endswith(_PROGRAM_SUFFIXES)
            or (name == "library" and path.parent.parent == Path("/Users")))


def _denied(name: str, patterns: tuple[str, ...]) -> bool:
    folded = name.casefold()
    return any(fnmatch.fnmatchcase(folded, pattern) for pattern in patterns)


def _online_only(st: os.stat_result) -> bool:
    if getattr(st, "st_file_attributes", 0) & _WIN_ONLINE_ONLY:
        return True
    return not IS_WINDOWS and bool(getattr(st, "st_flags", 0) & _MAC_DATALESS)


def _is_link(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_POINT) and st.st_reparse_tag in _LINK_TAGS


def _disk_error(exc: BaseException) -> bool:
    """An error of the disk itself, not of permissions or a file in use."""
    if not isinstance(exc, OSError):
        return False
    # ERROR_CRC, ERROR_SECTOR_NOT_FOUND, ERROR_READ_FAULT, ERROR_IO_DEVICE, ERROR_DISK_OPERATION_FAILED
    return exc.errno == errno.EIO or getattr(exc, "winerror", None) in (23, 27, 30, 1117, 1127)


# ------------------------------------------------------------------ one scan


def _now() -> str:
    return _iso(time.time())


class _Checkpoint:
    """What a scan already knows about files, so a resumed one reads only the rest. One JSON list per line.

    ``["s", path, size, mtime_ns, ino, fingerprint]`` for a sampled file, and ``["g", [[path, size, mtime_ns, ino,
    class, sha256], ...]]`` for a compared group; class is null for a file identical to no other. An entry counts
    only while the file still has the same size, time and number.
    """

    def __init__(self, path: Path) -> None:
        self.samples: dict[str, tuple[Any, ...]] = {}
        self.groups: dict[str, tuple[Any, ...]] = {}
        with contextlib.suppress(FileNotFoundError), path.open(encoding="utf-8", errors="replace") as fh:
            for number, line in enumerate(fh):
                try:
                    entry = json.loads(line)
                    if entry[0] == "s":
                        _, name, size, mtime, ino, sample = entry
                        self.samples[name] = (size, mtime, ino, sample)
                    elif entry[0] == "g":
                        for name, size, mtime, ino, same, sha256 in entry[1]:
                            self.groups[name] = (size, mtime, ino, number, same, sha256)
                except (ValueError, TypeError, IndexError, KeyError):
                    continue  # the line being written when the agent was cut off
        self._file = path.open("a", encoding="utf-8", newline="\n")
        self._file.write("\n")
        self._flushed = time.monotonic()

    def sample(self, file: FileRef) -> str | None:
        known = self.samples.get(file.path)
        return known[3] if known and known[:3] == (file.size, file.mtime_ns, file.ino) else None

    def compared(self, files: list[FileRef]) -> list[tuple[str, list[int]]] | None:
        """The result for exactly these files, if they were all compared with each other."""
        classes: dict[Any, tuple[str, list[int]]] = {}
        group = None
        for index, file in enumerate(files):
            known = self.groups.get(file.path)
            if known is None or known[:3] != (file.size, file.mtime_ns, file.ino) or (group is not None and known[3] != group):
                return None
            group = known[3]
            if known[4] is not None:
                classes.setdefault(known[4], (known[5], []))[1].append(index)
        return [found for found in classes.values() if len(found[1]) > 1]

    def add_sample(self, file: FileRef, sample: str) -> None:
        self._write(["s", file.path, file.size, file.mtime_ns, file.ino, sample])

    def add_group(self, files: list[FileRef], same: list[tuple[str, list[int]]], problems: dict[int, Exception]) -> None:
        found = {i: (number, sha256) for number, (sha256, members) in enumerate(same) for i in members}
        rows = [[f.path, f.size, f.mtime_ns, f.ino, *found.get(i, (None, None))]
                for i, f in enumerate(files) if i not in problems]
        self._write(["g", rows])

    def _write(self, entry: list[Any]) -> None:
        self._file.write(json.dumps(entry, separators=(",", ":")) + "\n")
        if time.monotonic() - self._flushed > SAVE_SECONDS:
            self._file.flush()
            self._flushed = time.monotonic()

    def close(self) -> None:
        self._file.close()


class _Scan:
    """One run of a scan, in its own thread. ``record`` is what is saved and shown."""

    def __init__(
        self, policy: ComputerPolicy, engine: ContentEngine, folder: Path, record: dict[str, Any]
    ) -> None:
        self.policy = policy
        self.engine = engine
        self.folder = folder
        self.record = record
        self.stop_as = "stopped"
        limit = record["options"]["max_mb_per_second"]
        self.control = ReadControl(bytes_per_second=limit * 1_000_000 if limit else None)
        self.root = Path(record["path"])
        self._patterns = tuple(p.casefold() for p in record["options"]["exclude"])
        self._disk_errors = 0
        self._saved = 0.0
        self._phase_started: tuple[float, int] | None = None
        self._read_before = 0  # bytes_compared that this run took from the checkpoint
        self._ended: dict[str, Any] | None = None  # the final record, until publish() shows it
        self._lock = threading.Lock()
        self.thread: threading.Thread  # set by DuplicateScans, which starts it

    # ---------------------------------------------------------------- progress

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            record = json.loads(json.dumps(self.record))
        if record["state"] == "running":
            record["bytes_read"] += self.control.bytes_read
        started = self._phase_started
        if started is not None and record["state"] == "running":
            seconds = time.monotonic() - started[0]
            read = self.control.bytes_read - started[1]
            if seconds >= 1 and read:
                record["mb_per_second"] = round(read / seconds / 1_000_000, 1)
                if record["phase"] == "comparing":
                    progress = record["progress"]
                    left = progress["bytes_to_compare"] - max(progress.get("bytes_compared", 0), self._read_before + read)
                    record["eta_seconds"] = max(0, round(left * seconds / read))
        return record

    def _set(self, **progress: Any) -> None:
        with self._lock:
            self.record["progress"].update(progress)
        self._save()

    def _phase(self, name: str) -> None:
        with self._lock:
            self.record["phase"] = name
        self._phase_started = (time.monotonic(), self.control.bytes_read)
        self._save(now=True)

    def save(self) -> None:
        with self._lock:
            record = self._ended or self.record
            record["updated_at"] = _now()
            data = json.dumps(record).encode("utf-8")
        _atomic_write(self.folder / "scan.json", data)
        self._saved = time.monotonic()

    def _save(self, *, now: bool = False) -> None:
        if now or time.monotonic() - self._saved >= SAVE_SECONDS:
            # Progress that could not be saved (Windows refuses while a virus scanner has the file open) is saved
            # the next time; only the checkpoint and the report have to be written.
            with contextlib.suppress(OSError):
                self.save()

    def _skip(self, kind: str, path: str | None, why: str | None = None) -> None:
        with self._lock:
            entry = self.record["skipped"].setdefault(kind, {"count": 0, "first": []})
            entry["count"] += 1
            if path is not None and len(entry["first"]) < MAX_NOTED:
                entry["first"].append({"path": path, "why": why})

    def _problem(self, file: str, exc: Exception) -> None:
        """Leave one file out, unless the drive is gone or failing: then the whole scan has to stop."""
        if isinstance(exc, FileChanged):
            self._check_root()
            self._skip("changed", file, str(exc))
            return
        self._check_root()
        self._skip("unreadable", file, getattr(exc, "strerror", None) or str(exc))
        if _disk_error(exc):
            self._disk_errors += 1
            if self._disk_errors >= MAX_DISK_ERRORS:
                raise DuplicateScanError(
                    f"stopped after {MAX_DISK_ERRORS} read errors from the disk itself: it may be failing. Check it "
                    "with get_disk_health before reading more from it")

    def _check_root(self) -> None:
        if not os.path.isdir(self.root):
            raise DuplicateScanError("the folder can no longer be read. If it is on an external drive, reconnect it "
                                     "and resume the scan")

    # ---------------------------------------------------------------- the run

    def run(self) -> None:
        checkpoint = None
        try:
            checkpoint = _Checkpoint(self.folder / "checkpoint.jsonl")
            self._scan(checkpoint)
            state, error = "completed", None
        except ScanStopped:
            state, error = self.stop_as, None
        except (DuplicateScanError, OSError) as exc:
            state, error = "failed", str(exc)
        except Exception as exc:  # noqa: BLE001 -- a thread has nobody to raise to; the record says what happened
            state, error = "failed", f"{type(exc).__name__}: {exc}"
        finally:
            with contextlib.suppress(OSError):
                if checkpoint is not None:
                    checkpoint.close()
        with self._lock:
            self._ended = {**self.record, "state": state, "error": error,
                           "finished_at": _now() if state == "completed" else None,
                           "bytes_read": self.record["bytes_read"] + self.control.bytes_read}
        self._save(now=True)  # an ending that could not be saved reads as interrupted, which can be resumed

    def publish(self) -> None:
        """Show the ending. Called once the lock file is free, so whoever sees it can start the next scan."""
        with self._lock:
            if self._ended is not None:
                self.record = self._ended

    def _scan(self, checkpoint: _Checkpoint) -> None:
        self._phase("listing")
        by_size: dict[int, list[FileRef]] = {}
        links: dict[tuple[int, int], list[FileRef]] = {}
        found = 0
        for file in self._files():
            found += 1
            if found > MAX_FILES:
                raise DuplicateScanError(f"there are more than {MAX_FILES:,} files; scan a smaller folder")
            if file.nlink > 1:
                # Names of one file on the disk, not copies: read once, and never counted as space to gain.
                names = links.setdefault((file.dev, file.ino), [])
                names.append(file)
                if len(names) > 1:
                    continue
            by_size.setdefault(file.size, []).append(file)
            self._set(files_found=found)
        self._check_root()
        candidates = [files for files in by_size.values() if len(files) > 1]
        self._set(files_found=found, files_sharing_a_size=sum(map(len, candidates)))

        self._phase("sampling")
        groups = self._sampled(candidates, checkpoint)
        groups.sort(key=lambda files: (-files[0].size, files[0].path))
        self._set(groups_to_compare=len(groups), bytes_to_compare=sum(f[0].size * len(f) for f in groups))

        self._phase("comparing")
        identical: list[tuple[str, list[FileRef]]] = []
        compared = read = 0
        for files in groups:
            self.control.check()
            same = checkpoint.compared(files)
            if same is None:
                result = self.engine.compare(files, self.control)
                for index, exc in result.problems.items():
                    self._problem(files[index].path, exc)
                same = result.same
                checkpoint.add_group(files, same, result.problems)
            else:
                self._read_before += files[0].size * len(files)
            identical.extend((sha256, [files[i] for i in members]) for sha256, members in same)
            compared += 1
            read += files[0].size * len(files)
            self._set(groups_compared=compared, bytes_compared=read)
        self._set(groups_compared=compared, bytes_compared=read)

        self._phase("reporting")
        report = self._report(identical, links)
        _atomic_write(self.folder / "report.json", json.dumps(report, separators=(",", ":")).encode("utf-8"))

    def _files(self) -> Iterator[FileRef]:
        """Every file under the root that a scan may read, in an order that keeps a hard disk's arm calm."""
        windows = self.policy.windows
        pending = [self.root]
        while pending:
            self.control.check()
            folder = pending.pop()
            try:
                with os.scandir(native_path(str(folder))) as entries:
                    names = sorted(entry.name for entry in entries)
            except OSError as exc:
                self._problem(str(folder), exc)
                continue
            folders = []
            for name in names:
                self.control.check()
                path = folder / name
                text = str(path)
                try:
                    text.encode("utf-8")
                except UnicodeEncodeError:
                    self._skip("unsupported_name", text.encode("utf-8", "backslashreplace").decode("ascii", "replace"))
                    continue
                if _denied(name, _ALWAYS_DENIED) or not self.policy.is_visible(path):
                    self._skip("hidden_by_policy", None)
                    continue
                if _denied(name, self._patterns):
                    self._skip("excluded", text)
                    continue
                try:
                    st = os.lstat(native_path(text))
                except OSError as exc:
                    self._problem(text, exc)
                    continue
                if _is_link(st):
                    self._skip("link", text)
                elif stat.S_ISDIR(st.st_mode):
                    if program_folder(path) or system_folder(path, windows=windows):
                        self._skip("system_or_program_folder", text)
                    else:
                        folders.append(path)
                elif stat.S_ISREG(st.st_mode) and st.st_size >= self.record["options"]["min_size"]:
                    if name.casefold() in _SYSTEM_FILES:
                        self._skip("system_or_program_folder", text)
                    elif _online_only(st):
                        self._skip("online_only", text)
                    else:
                        yield FileRef(text, st.st_size, st.st_mtime_ns, st.st_dev, st.st_ino, st.st_nlink)
            pending.extend(reversed(folders))

    def _sampled(self, candidates: list[list[FileRef]], checkpoint: _Checkpoint) -> list[list[FileRef]]:
        """The candidates again, split by fingerprint. Small files go straight to the comparison, which costs less."""
        groups = [files for files in candidates if files[0].size <= 2 * SAMPLE_BYTES]
        large = sorted((f for files in candidates if files[0].size > 2 * SAMPLE_BYTES for f in files), key=lambda f: f.path)
        self._set(files_to_sample=len(large))
        alike: dict[tuple[int, str], list[FileRef]] = {}
        for number, file in enumerate(large, 1):
            self.control.check()
            sample = checkpoint.sample(file)
            if sample is None:
                try:
                    sample = self.engine.sample(file, self.control)
                except (OSError, FileChanged) as exc:
                    self._problem(file.path, exc)
                    continue
                checkpoint.add_sample(file, sample)
            alike.setdefault((file.size, sample), []).append(file)
            self._set(files_sampled=number)
        self._set(files_sampled=len(large))
        return groups + [files for files in alike.values() if len(files) > 1]

    def _report(
        self, identical: list[tuple[str, list[FileRef]]], links: dict[tuple[int, int], list[FileRef]]
    ) -> dict[str, Any]:
        groups = []
        for sha256, files in identical:
            copies = []
            for file in files:
                self.control.check()
                names = links.get((file.dev, file.ino), [file]) if file.nlink > 1 else [file]
                # The report is of now: a file that changed since it was compared may be a copy no longer.
                try:
                    current = matches(file, os.lstat(native_path(file.path)))
                except OSError:
                    current = False
                if current:
                    copies.append((file, [n.path for n in names]))
                else:
                    self._check_root()
                    self._skip("changed", file.path, "it changed after it was compared")
            if len(copies) > 1:
                groups.append(_group(sha256, copies, str(self.root)))
        return {"version": 1, "groups": _numbered(groups)}


# ------------------------------------------------------------------ reports


def _penalty(path: str, root: str) -> tuple[int, list[str]]:
    # Folders above the scanned one say nothing: every copy is in them.
    path = os.sep + os.path.relpath(path, root)
    found = [(points, why) for points, pattern, why in _WORSE_COPIES if pattern.search(path)]
    return sum(points for points, _ in found), [why for _, why in found]


def _group(sha256: str, copies: list[tuple[FileRef, list[str]]], root: str) -> dict[str, Any]:
    """One group of identical files. Which to keep is a suggestion from the names; that they are equal is a fact."""

    def rank(copy: tuple[FileRef, list[str]]) -> tuple[Any, ...]:
        file, names = copy
        # Removing a copy that has another name elsewhere frees nothing, so it is the one to keep.
        return (file.nlink <= len(names), min(_penalty(n, root)[0] for n in names), len(Path(file.path).parts), len(file.path),
                file.path)

    personal = all(os.path.splitext(n)[1][1:].casefold() in _PERSONAL for _, names in copies for n in names)
    files = []
    for number, (file, names) in enumerate(sorted(copies, key=rank), 1):
        for name in sorted(names, key=lambda n: (_penalty(n, root)[0], len(n), n)):
            files.append({
                "path": name,
                "modified": _iso(file.mtime_ns / 1e9),
                "suggestion": None,
                "reasons": _penalty(name, root)[1],
                "copy": number,  # names with the same number are hard links to one file on the disk
                "frees_space": file.nlink <= len(names),
            })
    return _counted({"group": 0, "sha256": sha256, "size": copies[0][0].size, "personal": personal, "files": files})


def _counted(group: dict[str, Any]) -> dict[str, Any]:
    """``group`` with its counts and suggestions worked out from its files, which are in the order to keep them."""
    kept = group["files"][0]["copy"]
    frees = {f["copy"]: f["frees_space"] for f in group["files"]}
    files = [{**f, "suggestion": "review" if not group["personal"] else "keep" if f["copy"] == kept else "extra"}
             for f in group["files"]]
    return {**group, "copies": len(frees), "files": files,
            "recoverable_bytes": group["size"] * sum(free for copy, free in frees.items() if copy != kept)}


def _numbered(groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``groups`` with the most space to gain first, numbered from 1."""
    ordered = sorted(groups, key=lambda g: (-g["recoverable_bytes"], g["files"][0]["path"]))
    return [{**group, "group": number} for number, group in enumerate(ordered, 1)]


def _totals(groups: list[dict[str, Any]]) -> dict[str, Any]:
    review = [g for g in groups if not g["personal"]]
    return {
        "groups": len(groups),
        "extra_copies": sum(g["copies"] - 1 for g in groups),
        "recoverable_bytes": sum(g["recoverable_bytes"] for g in groups),
        "review_groups": len(review),
        "review_bytes": sum(g["recoverable_bytes"] for g in review),
    }


def _csv_rows(groups: list[dict[str, Any]]) -> Iterator[list[Any]]:
    yield ["Group", "Suggestion", "Path", "Size (bytes)", "Modified (UTC)", "Copies", "Copy", "Frees space",
           "Recoverable in group (bytes)", "Reasons", "SHA-256"]
    for g in groups:
        for f in g["files"]:
            yield [g["group"], f["suggestion"], f["path"], g["size"], f["modified"], g["copies"], f["copy"],
                   "yes" if f["frees_space"] else "no", g["recoverable_bytes"], "; ".join(f["reasons"]), g["sha256"]]


# ------------------------------------------------------------------ the tools


@contextlib.contextmanager
def _exclusive(path: Path) -> Iterator[None]:
    """Hold ``path`` as a lock between processes: a gateway and an agent on one computer can share this state."""
    with path.open("a+b") as fh:
        fh.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise DuplicateScanError("another ContextBridge process on this computer is running a duplicate scan") from None
        try:
            yield
        finally:
            fh.seek(0)
            if os.name == "nt":
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class DuplicateScans:
    """The duplicate scans of one device: at most one runs, and the last few are kept."""

    def __init__(
        self, policy: ComputerPolicy, state: Path, engine: Callable[[], ContentEngine] = PythonEngine
    ) -> None:
        self.policy = policy
        self.folder = state / FOLDER
        self._engine = engine
        self._current: _Scan | None = None
        self._closed = False
        self._checked: tuple[str, float, list[dict[str, Any]], dict[str, Any]] | None = None
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- start, stop, resume

    def start(
        self, path: str, *, min_size: int = 1, exclude: list[str] | None = None, max_mb_per_second: float | None = None
    ) -> dict[str, Any]:
        root = self._root(path)
        options = {"min_size": min_size, "exclude": list(exclude or []),
                   "max_mb_per_second": _speed(max_mb_per_second)}
        if min_size < 1:
            raise DuplicateScanError("min_size must be at least 1: empty files are never listed")
        for pattern in options["exclude"]:
            if not pattern.strip() or "/" in pattern or "\\" in pattern:
                raise DuplicateScanError(f"exclude: {pattern!r} must be a file or folder name (or glob), not a path")
        with self._lock:
            self._none_running()
            scan = f"scan_{secrets.token_hex(16)}"
            mark_started(path=str(root), scan_id=scan)
            record = {
                "scan_id": scan, "path": str(root), "state": "running", "phase": "listing", "options": options,
                "started_at": _now(), "updated_at": _now(), "finished_at": None, "error": None, "runs": 1,
                "bytes_read": 0, "progress": {}, "skipped": {},
            }
            self._make_folder()
            self._forget_old()
            return self._launch(record)

    def resume(self, scan_id: str, *, max_mb_per_second: float | None = None) -> dict[str, Any]:
        with self._lock:
            self._none_running()
            record = self._load(scan_id)
            if record["state"] not in RESUMABLE:
                raise DuplicateScanError("that scan is complete; start a new one to look again")
            if not self._readable(record["path"]):
                raise PolicyViolation(_NOT_READABLE)
            self._root(record["path"])
            if max_mb_per_second is not None:
                record["options"]["max_mb_per_second"] = _speed(max_mb_per_second)
            mark_started(path=record["path"], scan_id=scan_id)
            # Files are listed again, so what the last run counted would be counted twice.
            record.update(state="running", phase="listing", error=None, runs=record["runs"] + 1, progress={}, skipped={})
            return self._launch(record)

    def stop(self, scan_id: str) -> dict[str, Any]:
        record = self._load(scan_id)
        mark_started(scan_id=scan_id)
        with self._lock:
            scan = self._current if self._current and self._current.record["scan_id"] == scan_id else None
        if scan is None:
            if record["state"] == "running":
                raise DuplicateScanError("another ContextBridge process on this computer is running that scan")
            return self._public(record)
        scan.control.stop.set()
        scan.thread.join(STOP_SECONDS)
        result = self._public(scan.snapshot())
        if scan.thread.is_alive():
            result["note"] = "Asked to stop; it stops when the disk answers. Check get_duplicate_scan_status."
        return result

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            scan = self._current
        if scan is not None and scan.thread.is_alive():
            scan.stop_as = "interrupted"
            scan.control.stop.set()
            scan.thread.join(STOP_SECONDS)

    # ---------------------------------------------------------------- reading

    def status(self, scan_id: str | None = None) -> dict[str, Any]:
        mark_started()
        if scan_id is not None:
            records = [self._load(scan_id)]
        else:
            records = [self._load(name) for name in self._names()]
            records.sort(key=lambda r: r["started_at"], reverse=True)
        return {"scans": [self._public(r) for r in records], "count": len(records)}

    def report(self, scan_id: str, *, offset: int = 0, limit: int = 20) -> dict[str, Any]:
        if offset < 0 or limit < 1:
            raise DuplicateScanError("offset must be 0 or more, and limit at least 1")
        record = self._finished(scan_id)
        mark_started(scan_id=scan_id)
        groups, totals = self._permitted(scan_id)
        after = offset + min(limit, MAX_GROUPS)
        page = []
        # The totals may be a minute old; what is shown is checked every time.
        for group in self._allowed(groups[offset:after]):
            listed = group["files"][:MAX_LISTED]
            page.append({**group, "files": listed, "files_omitted": len(group["files"]) - len(listed)})
        return {
            "scan_id": scan_id, "path": record["path"], "finished_at": record["finished_at"], "totals": totals,
            "skipped": {kind: entry["count"] for kind, entry in record["skipped"].items()},
            "groups": page, "offset": offset, "next_offset": after if after < len(groups) else None,
            "note": "The files in a group were identical in every byte when the scan compared them. Which copy to keep "
                    "is only suggested, from the names. Compare them again before removing any.",
        }

    def save(self, scan_id: str, path: str, *, format: str = "csv") -> dict[str, Any]:
        if format not in ("csv", "json"):
            raise DuplicateScanError("format must be 'csv' or 'json'")
        record = self._finished(scan_id)
        target = self.policy.resolve(path, write=True)
        if not target.parent.is_dir():
            raise DuplicateScanError(f"Parent directory of {path} does not exist; create it first.")
        if os.path.lexists(target):
            raise DuplicateScanError(f"{path} already exists; choose another name")
        mark_started(path=str(target), scan_id=scan_id)
        groups, totals = self._permitted(scan_id, fresh=True)
        # A byte order mark, so that Excel reads names in every language.
        fh = target.open("x", encoding="utf-8-sig" if format == "csv" else "utf-8", newline="")
        try:
            with fh:
                if format == "csv":
                    csv.writer(fh).writerows(_csv_rows(groups))
                else:
                    json.dump({"scan_id": scan_id, "path": record["path"], "finished_at": record["finished_at"],
                               "totals": totals, "groups": groups,
                               "skipped": {
                                   kind: {**entry, "first": [p for p in entry["first"] if self._readable(p["path"])]}
                                   for kind, entry in record["skipped"].items()}},
                              fh, indent=1, ensure_ascii=False)
        except BaseException:
            with contextlib.suppress(OSError):
                target.unlink()
            raise
        return {"path": str(target), "format": format, "groups": len(groups), "bytes_written": target.stat().st_size}

    # ---------------------------------------------------------------- inside

    def _root(self, path: str) -> Path:
        root = self.policy.resolve(path)
        if not root.is_dir():
            raise DuplicateScanError(f"Not a directory: {path}")
        for folder in (root, *root.parents):
            if system_folder(folder, windows=self.policy.windows) or _denied(folder.name, _ALWAYS_DENIED):
                raise DuplicateScanError(f"{folder} holds system files or credentials, so it is never scanned")
        return root

    def _readable(self, path: str) -> bool:
        return self.policy.is_visible(Path(path))

    def _none_running(self) -> None:
        if self._closed:
            raise DuplicateScanError("this computer's agent is shutting down")
        current = self._current
        if current is not None and current.thread.is_alive() and current.snapshot()["state"] == "running":
            raise DuplicateScanError(f"{current.record['scan_id']} is still running; one scan runs at a time")

    def _make_folder(self) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.folder, 0o700)

    def _launch(self, record: dict[str, Any]) -> dict[str, Any]:
        """Start the thread. It holds the lock file for as long as it runs."""
        folder = self.folder / record["scan_id"]
        scan = _Scan(self.policy, self._engine(), folder, record)
        ready: list[Exception | None] = []
        begun = threading.Event()

        def run() -> None:
            try:
                with _exclusive(self.folder / "lock"):
                    folder.mkdir(exist_ok=True)
                    scan.save()
                    ready.append(None)
                    begun.set()
                    scan.run()
            except (DuplicateScanError, OSError) as exc:
                ready.append(exc)
            finally:
                scan.publish()
                begun.set()

        scan.thread = threading.Thread(target=run, name="duplicate-scan", daemon=True)
        scan.thread.start()
        begun.wait()
        if ready[0] is not None:
            raise ready[0]
        self._current = scan
        return self._public(scan.snapshot())

    def _names(self) -> list[str]:
        try:
            return [p.name for p in self.folder.iterdir() if _SCAN_ID.fullmatch(p.name) and (p / "scan.json").is_file()]
        except FileNotFoundError:
            return []

    def _load(self, scan_id: str) -> dict[str, Any]:
        if not isinstance(scan_id, str) or not _SCAN_ID.fullmatch(scan_id):
            raise DuplicateScanError("scan_id must be one that start_duplicate_scan returned")
        current = self._current
        if current is not None and current.record["scan_id"] == scan_id:
            return current.snapshot()
        try:
            record = json.loads((self.folder / scan_id / "scan.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise DuplicateScanError(f"there is no record of that scan; only the last {KEPT_SCANS} are kept") from None
        except ValueError:
            raise DuplicateScanError("that scan's record is damaged; start a new scan") from None
        if record["state"] == "running":
            # Nobody in this process runs it, so either another process does or it was cut off.
            try:
                with _exclusive(self.folder / "lock"):
                    record["state"] = "interrupted"
            except DuplicateScanError:
                pass
        return record

    def _finished(self, scan_id: str) -> dict[str, Any]:
        record = self._load(scan_id)
        if not self._readable(record["path"]):
            raise PolicyViolation(_NOT_READABLE)
        if record["state"] != "completed":
            raise DuplicateScanError(f"that scan is {record['state']}, so it has no report yet")
        return record

    def _permitted(self, scan_id: str, *, fresh: bool = False) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """A report's groups and totals as the policy allows them now: nothing in them, not even a count, tells of
        files it hides."""
        known = self._checked
        if not fresh and known and known[0] == scan_id and time.monotonic() - known[1] < PERMITTED_SECONDS:
            return known[2], known[3]
        try:
            report = json.loads((self.folder / scan_id / "report.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise DuplicateScanError("that scan's report cannot be read; start a new scan") from exc
        groups = _numbered(list(self._allowed(report["groups"])))
        totals = _totals(groups)
        self._checked = (scan_id, time.monotonic(), groups, totals)
        return groups, totals

    def _allowed(self, groups: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
        """``groups`` without the files the policy hides now, which may be more than when the scan ran."""
        for group in groups:
            files = [f for f in group["files"] if self.policy.is_visible(Path(f["path"]))]
            if len(files) == len(group["files"]):
                yield group
                continue
            # A copy that keeps a name nobody may see is still on the disk after its other names are gone.
            hidden = {f["copy"] for f in group["files"]} - {f["copy"] for f in files}
            partly = {f["copy"] for f in group["files"] if f not in files} - hidden
            if len({f["copy"] for f in files}) > 1:
                yield _counted({**group, "files": [
                    {**f, "frees_space": f["frees_space"] and f["copy"] not in partly} for f in files]})

    def _forget_old(self) -> None:
        """Make room for a new scan among this device's own records."""
        records = sorted((self._load(name) for name in self._names()), key=lambda r: r["started_at"], reverse=True)
        for record in records[KEPT_SCANS - 1 :]:
            if record["state"] != "running":
                shutil.rmtree(self.folder / record["scan_id"], ignore_errors=True)

    def _public(self, record: dict[str, Any]) -> dict[str, Any]:
        if not self._readable(record["path"]):
            # Its drive is unplugged, or the owner has closed the folder since. Which one cannot be told without
            # the drive, so neither the path nor anything that was found is shown.
            return {**{key: record[key] for key in ("scan_id", "state", "started_at", "updated_at", "finished_at")},
                    "path": None, "note": _NOT_READABLE}
        result = {key: record.get(key) for key in (
            "scan_id", "path", "state", "phase", "progress", "mb_per_second", "eta_seconds", "error", "options",
            "runs", "bytes_read", "started_at", "updated_at", "finished_at")}
        result["skipped"] = {
            kind: {"count": entry["count"], "first": [p for p in entry["first"][:10] if self._readable(p["path"])]}
            for kind, entry in record["skipped"].items()}
        result["note"] = ("Nothing was lost: resume_duplicate_scan continues it." if record["state"] in RESUMABLE
                          else "Read the result with get_duplicate_report." if record["state"] == "completed" else None)
        return result


def _speed(value: float | None) -> float | None:
    if value is None:
        return None
    if not 0.1 <= value <= 100_000:
        raise DuplicateScanError("max_mb_per_second must be between 0.1 and 100000")
    return float(value)
