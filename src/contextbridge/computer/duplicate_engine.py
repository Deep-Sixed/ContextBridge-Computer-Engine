"""Deciding whether files hold the same bytes: the part of a duplicate scan that reads them.

:mod:`.duplicates` finds the files, applies the policy, keeps the checkpoints and writes the report. It asks a
:class:`ContentEngine` only two questions: what a quick fingerprint of one file is, and which files of a group are
identical. Another engine (a native one, say) can take :class:`PythonEngine`'s place without the rest changing.

An engine only ever reads. It opens the exact file the scan listed, never a link put in its place since, and
reports a file that is not what was listed, or changes while it is read, as a :class:`FileChanged` problem.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Protocol

from .oscompat import IS_WINDOWS

SAMPLE_BYTES = 64 * 1024  # read at each end of a file for its fingerprint
MAX_OPEN_FILES = 32
MAX_CHUNK_BYTES = 8 * 1024 * 1024
MEMORY_BYTES = 64 * 1024 * 1024  # across all the files read side by side
_LONG_PATH = 200


class ScanStopped(Exception):
    """The scan was asked to stop; raised between two reads."""


class FileChanged(Exception):
    """The file is no longer the one the scan listed."""


@dataclass(frozen=True, slots=True)
class FileRef:
    """One file as the scan listed it."""

    path: str
    size: int
    mtime_ns: int
    dev: int
    ino: int
    nlink: int = 1


@dataclass
class Comparison:
    """``same``: every set of two or more identical files, as (sha256, indexes). ``problems``: files left out."""

    same: list[tuple[str, list[int]]] = field(default_factory=list)
    problems: dict[int, Exception] = field(default_factory=dict)


class ReadControl:
    """Counts what is read, keeps it under a speed limit, and stops the scan between two reads."""

    def __init__(self, stop: threading.Event | None = None, bytes_per_second: float | None = None) -> None:
        self.stop = stop or threading.Event()
        self.limit = bytes_per_second
        self.bytes_read = 0
        self._ready = 0.0

    def check(self) -> None:
        if self.stop.is_set():
            raise ScanStopped

    def spend(self, count: int) -> None:
        """Account for ``count`` bytes just read, then wait as long as the limit asks."""
        self.bytes_read += count
        if self.limit:
            now = time.monotonic()
            self._ready = max(self._ready, now) + count / self.limit
            self.stop.wait(self._ready - now)
        self.check()


class ContentEngine(Protocol):
    def sample(self, file: FileRef, control: ReadControl) -> str:
        """A fingerprint of part of the file. Files with different ones differ; equal ones prove nothing."""

    def compare(self, files: Sequence[FileRef], control: ReadControl) -> Comparison:
        """Which of these files, all of one size, are identical in every byte."""


def native_path(path: str) -> str:
    """``path`` as the OS opens it, also when it is longer than Windows' old limit."""
    if IS_WINDOWS and len(path) > _LONG_PATH and not path.startswith("\\\\?\\"):
        return "\\\\?\\UNC" + path[1:] if path.startswith("\\\\") else "\\\\?\\" + path
    return path


def matches(file: FileRef, st: os.stat_result) -> bool:
    """Whether ``st`` is still the file the scan listed."""
    if not stat.S_ISREG(st.st_mode) or (st.st_size, st.st_mtime_ns) != (file.size, file.mtime_ns):
        return False
    # Windows does not promise that a path and an open handle report the same IDs.
    return IS_WINDOWS or (st.st_dev, st.st_ino) == (file.dev, file.ino)


@contextmanager
def open_listed(file: FileRef) -> Iterator[BinaryIO]:
    flags = os.O_RDONLY
    for name in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOINHERIT"):
        flags |= getattr(os, name, 0)
    try:
        fd = os.open(native_path(file.path), flags)
    except FileNotFoundError as exc:
        raise FileChanged("it was moved or deleted") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:  # O_NOFOLLOW met a link
            raise FileChanged("it was replaced by a link") from exc
        raise
    with os.fdopen(fd, "rb", buffering=0) as fh:
        if not matches(file, os.fstat(fh.fileno())):
            raise FileChanged("it changed after it was listed")
        yield fh


def _read(fh: Any, count: int) -> bytes:
    data = fh.read(count)
    if len(data) == count:
        return data
    parts = [data]
    got = len(data)
    while data and got < count:
        data = fh.read(count - got)
        parts.append(data)
        got += len(data)
    if got < count:
        raise FileChanged("it became shorter while it was read")
    return b"".join(parts)


class PythonEngine:
    """Reads the files of a group side by side, comparing each block and hashing it in the same pass."""

    def __init__(self, *, max_open: int = MAX_OPEN_FILES, chunk: int = MAX_CHUNK_BYTES) -> None:
        self.max_open = max(2, max_open)
        self.chunk = chunk

    def sample(self, file: FileRef, control: ReadControl) -> str:
        control.check()
        digest = hashlib.sha256()
        with open_listed(file) as fh:
            head = _read(fh, min(SAMPLE_BYTES, file.size))
            digest.update(head)
            control.spend(len(head))
            if file.size > SAMPLE_BYTES:
                fh.seek(max(SAMPLE_BYTES, file.size - SAMPLE_BYTES))
                tail = _read(fh, min(SAMPLE_BYTES, file.size - SAMPLE_BYTES))
                digest.update(tail)
                control.spend(len(tail))
        return digest.hexdigest()

    def compare(self, files: Sequence[FileRef], control: ReadControl) -> Comparison:
        result = Comparison()
        everyone = list(range(len(files)))
        batches = [everyone[i : i + self.max_open] for i in range(0, len(everyone), self.max_open)]
        classes: list[tuple[str, list[int]]] = []
        for batch in batches:
            for sha256, members in self._batch(files, batch, control, result.problems, alone=len(batches) == 1):
                # Batches are joined by hash, and then, like everything else here, by comparing the bytes.
                for known, group in classes:
                    if known == sha256 and self._equal(files, group[0], members[0], control, result.problems):
                        group.extend(members)
                        break
                else:
                    classes.append((sha256, members))
        for sha256, members in classes:
            kept = [i for i in members if i not in result.problems]
            if len(kept) > 1:
                result.same.append((sha256, kept))
        return result

    def _equal(
        self, files: Sequence[FileRef], a: int, b: int, control: ReadControl, problems: dict[int, Exception]
    ) -> bool:
        found = self._batch(files, [a, b], control, problems, alone=True)
        return any(len(members) == 2 for _, members in found)

    def _batch(
        self, files: Sequence[FileRef], batch: list[int], control: ReadControl, problems: dict[int, Exception],
        *, alone: bool,
    ) -> list[tuple[str, list[int]]]:
        """Read one batch to the end. Files share a class only while every byte so far was equal.

        ``alone``: there is no other batch, so a file that differs from all the others needs no more reading.
        """
        size = files[batch[0]].size
        step = min(self.chunk, max(SAMPLE_BYTES, MEMORY_BYTES // len(batch)))
        opened: dict[int, tuple[Any, BinaryIO]] = {}
        hashes = {i: hashlib.sha256() for i in batch}
        classes: list[list[int]] = [[]]

        def drop(i: int, exc: Exception) -> None:
            problems[i] = exc
            for members in classes:
                if i in members:
                    members.remove(i)

        try:
            for i in batch:
                control.check()
                manager = open_listed(files[i])
                try:
                    opened[i] = (manager, manager.__enter__())
                except (OSError, FileChanged) as exc:
                    problems[i] = exc
                    continue
                classes[0].append(i)
            done = 0
            while done < size and any(classes):
                want = min(step, size - done)
                split: list[list[int]] = []
                for members in classes:
                    blocks: list[tuple[bytes, list[int]]] = []
                    for i in list(members):
                        try:
                            data = _read(opened[i][1], want)
                        except (OSError, FileChanged) as exc:
                            drop(i, exc)
                            continue
                        control.spend(want)
                        hashes[i].update(data)
                        for block, same in blocks:
                            if block == data:
                                same.append(i)
                                break
                        else:
                            blocks.append((data, [i]))
                    split.extend(same for _, same in blocks)
                classes = [members for members in split if len(members) > 1 or not alone]
                done += want
            for i in [i for members in classes for i in members]:
                try:
                    if not matches(files[i], os.fstat(opened[i][1].fileno())):
                        raise FileChanged("it changed while it was read")
                except (OSError, FileChanged) as exc:
                    drop(i, exc)
            return [(hashes[members[0]].hexdigest(), members) for members in classes if members]
        finally:
            for manager, _ in opened.values():
                manager.__exit__(None, None, None)
