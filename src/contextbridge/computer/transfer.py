"""Binary file transfer: chunked, resumable, SHA-256-verified reads and uploads of any file type.

This is a Computer Engine capability, not a dashboard feature: the device tools below are offered over
MCP like any other, and the dashboard's Files page is one client of them. They are also the primitives
for later device-to-device copies and synchronization: a gateway reads a file from one device with
:func:`read_file_bytes` and writes it to another with an upload session, then compares
:func:`file_checksum` on the source with the SHA-256 the destination verified at commit.

Downloading (read scope) is stateless, so it resumes from any offset:

* ``file_checksum(path)``: size, modification time and SHA-256 of the whole file.
* ``read_file_bytes(path, offset, length, expect_modified_ns)``: one chunk, base64-encoded, with its
  own SHA-256. ``expect_modified_ns`` makes a read fail if the file changed since the transfer began.

Uploading (write scope) goes through a session, so it can be watched, resumed and cancelled:

* ``upload_begin(path, size, overwrite, sha256)`` checks the destination against the policy now
  (writable root, deny patterns, protected paths), refuses an existing file unless ``overwrite`` is
  true, checks free space, and creates an empty staging file next to the destination.
* ``upload_chunk(transfer_id, offset, data, sha256)`` appends a chunk at exactly the staged size; a
  chunk the device already has is acknowledged without writing it again, so a retry is harmless.
* ``upload_status(transfer_id)`` reports how much arrived: resume from ``received``.
* ``upload_commit(transfer_id, sha256)`` requires every byte, flushes the staging file to disk,
  compares its SHA-256 with the expected one, and only then puts it in place: atomically, and without
  replacing a file that appeared meanwhile unless the session was begun with ``overwrite``. A mismatch
  deletes the staging file and leaves the destination untouched.
* ``upload_cancel(transfer_id)`` deletes the staging file. Nothing else is ever deleted: cleanup
  removes only the exact staging file this session created, never a directory.

Memory use is bounded by one chunk (``filesystem.max_read_bytes`` / ``max_write_bytes``) however large
the file is. Session records live in a private per-user state directory, so an upload survives an
agent restart; the staging file lives beside the destination, on the same filesystem, so the final
placement is a rename. Abandoned sessions are removed after :data:`SESSION_TTL_SECONDS`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

from .audit import current_call, mark_started, transfer_owner_key
from .files import FileOperationError
from .policy import ComputerPolicy, PolicyViolation

PROTOCOL_VERSION = 1
"""Reported by every transfer result. A client that needs a newer protocol checks it; a device that
lacks the transfer tools entirely does not list them, which is the capability check older agents pass."""

SESSION_TTL_SECONDS = 24 * 3600
HASH_BLOCK = 1024 * 1024
PART_SUFFIX = ".cbpart"
_ID = re.compile(r"^[0-9a-f]{32}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class TransferError(FileOperationError):
    """A transfer request that cannot be done as asked; the message says why."""


class ChecksumMismatch(TransferError):
    """The bytes received do not have the SHA-256 they were sent with."""


def _owner() -> str:
    call = current_call()
    if call is None:
        # Trusted in-process engine use (no network caller).
        return transfer_owner_key("engine", "local")
    owner = call.transfer_owner
    if not isinstance(owner, str) or not _SHA256.fullmatch(owner):
        raise PolicyViolation("Upload ownership is missing; upgrade the gateway and agent.")
    return owner


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _sha256_arg(value: str | None, field: str = "sha256") -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256.match(value.strip().lower()):
        raise TransferError(f"{field} must be 64 hexadecimal characters.")
    return value.strip().lower()


def _decode(data: Any, limit: int) -> bytes:
    if not isinstance(data, str):
        raise TransferError("data must be base64 text.")
    if len(data) > (limit + 2) // 3 * 4 + 4:
        raise TransferError(f"A chunk may be at most {limit} bytes (filesystem.max_write_bytes).")
    try:
        raw = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise TransferError("data is not valid base64.") from None
    if len(raw) > limit:
        raise TransferError(f"A chunk may be at most {limit} bytes (filesystem.max_write_bytes).")
    return raw


def _hash_file(path: Path, *, upto: int | None = None) -> tuple[Any, int]:
    """A running SHA-256 of ``path`` (its first ``upto`` bytes), reading one block at a time."""
    digest = hashlib.sha256()
    done = 0
    with path.open("rb") as fh:
        while upto is None or done < upto:
            block = fh.read(HASH_BLOCK if upto is None else min(HASH_BLOCK, upto - done))
            if not block:
                break
            digest.update(block)
            done += len(block)
    return digest, done


def _require_file(path: Path, raw: str) -> None:
    if not path.exists():
        raise FileNotFoundError(f"No such file: {raw}")
    if not path.is_file():
        raise TransferError(f"Not a regular file: {raw}")


# ------------------------------------------------------------------ reading


def _same_version(expected: int, actual: int) -> bool:
    """Whether ``expected`` is the modification time ``actual`` as a client sends it back.

    A time in nanoseconds has 19 digits, more than a double holds, so a client that keeps JSON
    numbers as doubles (JavaScript does) returns it rounded. Besides the exact value, only the two
    ways such a client writes that double are accepted: its shortest form and its exact value.
    """
    if expected == actual:
        return True
    rounded = float(actual)
    return expected in (int(Decimal(repr(rounded))), int(rounded))


def file_checksum(policy: ComputerPolicy, path: str, *, expect_modified_ns: int | None = None) -> dict[str, Any]:
    """Size, modification time and SHA-256 of a file of any type, read in bounded blocks."""
    resolved = policy.resolve(path)
    _require_file(resolved, path)
    mark_started(path=str(resolved))
    before = resolved.stat()
    if expect_modified_ns is not None and not _same_version(expect_modified_ns, before.st_mtime_ns):
        raise TransferError(f"{path} changed since the transfer began.")
    digest, size = _hash_file(resolved)
    after = resolved.stat()
    if (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns) or size != after.st_size:
        raise TransferError(f"{path} changed while its checksum was computed; try again.")
    return {
        "path": str(resolved),
        "size": size,
        "modified": _iso(after.st_mtime),
        "modified_ns": after.st_mtime_ns,
        "sha256": digest.hexdigest(),
        "protocol": PROTOCOL_VERSION,
    }


def read_file_bytes(
    policy: ComputerPolicy,
    path: str,
    *,
    offset: int = 0,
    length: int | None = None,
    expect_modified_ns: int | None = None,
) -> dict[str, Any]:
    """One chunk of a file of any type, base64-encoded: at most ``filesystem.max_read_bytes``."""
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise TransferError("offset must be 0 or more.")
    if length is not None and (not isinstance(length, int) or isinstance(length, bool) or length < 1):
        raise TransferError("length must be at least 1.")
    resolved = policy.resolve(path)
    _require_file(resolved, path)
    want = min(length or policy.max_read_bytes, policy.max_read_bytes)
    mark_started(path=str(resolved), offset=offset)
    with resolved.open("rb") as fh:
        st = os.fstat(fh.fileno())
        if expect_modified_ns is not None and not _same_version(expect_modified_ns, st.st_mtime_ns):
            raise TransferError(f"{path} changed since the transfer began.")
        if offset > st.st_size:
            raise TransferError(f"offset {offset} is past the end of {path} ({st.st_size} bytes).")
        fh.seek(offset)
        data = fh.read(want)
    return {
        "path": str(resolved),
        "offset": offset,
        "bytes_read": len(data),
        "size": st.st_size,
        "modified": _iso(st.st_mtime),
        "modified_ns": st.st_mtime_ns,
        "eof": offset + len(data) >= st.st_size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "data": base64.b64encode(data).decode("ascii"),
        "protocol": PROTOCOL_VERSION,
    }


# ------------------------------------------------------------------ uploading


def default_state_dir() -> Path:
    """Where upload sessions are recorded: private to this user, and kept across restarts."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "ContextBridge"
    else:
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "contextbridge"
    return base / "transfers"


class Uploads:
    """Upload sessions on this machine, under one policy."""

    def __init__(self, policy: ComputerPolicy, state_dir: Path | None = None) -> None:
        self.policy = policy
        self.state_dir = Path(state_dir) if state_dir is not None else default_state_dir()
        self.device = "local"  # whose uploads these are; an agent sets its device id (they may share the folder)
        self._lock = threading.Lock()
        # Running hashes of staged bytes, so a commit need not read the file again. Lost on restart, when
        # the staged bytes are hashed once more on the next chunk or commit.
        self._hashes: dict[str, tuple[Any, int]] = {}

    # ---------------------------------------------------------- records

    def _dir(self) -> Path:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.state_dir, 0o700)
        return self.state_dir

    def _record_path(self, transfer_id: str) -> Path:
        if not isinstance(transfer_id, str) or not _ID.match(transfer_id):
            raise TransferError("transfer_id is not a valid transfer id.")
        return self._dir() / f"{transfer_id}.json"

    def _load(self, transfer_id: str) -> dict[str, Any]:
        path = self._record_path(transfer_id)
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise TransferError(f"No upload {transfer_id} on this computer; it finished, was cancelled or expired.") from None
        except (OSError, ValueError) as exc:
            raise TransferError(f"The record of upload {transfer_id} is unreadable: {exc}") from None
        if not isinstance(record, dict) or record.get("id") != transfer_id:
            raise TransferError(f"The record of upload {transfer_id} is invalid.")
        if record.get("owner") != _owner():
            # Do not disclose the owner, target or progress of another caller.
            raise PolicyViolation("Upload is not owned by this caller or predates ownership support.")
        if time.time() - float(record.get("updated", 0)) > SESSION_TTL_SECONDS:
            raise TransferError("Upload expired; start a new upload.")
        return record

    def _save(self, record: dict[str, Any]) -> None:
        path = self._record_path(record["id"])
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)

    def _drop(self, record: dict[str, Any]) -> None:
        """Delete this session's staging file and record: exactly those two files, nothing else."""
        part = Path(record["part"])
        if part.name.endswith(PART_SUFFIX) and record["id"] in part.name:
            try:
                resolved = self.policy.resolve(str(part), write=True, follow_symlinks=False, allow_transfer_staging=True)
                if resolved == part and part.is_file() and not part.is_symlink():
                    part.unlink()
            except (FileNotFoundError, PolicyViolation):
                pass
        self._hashes.pop(record["id"], None)
        try:
            self._record_path(record["id"]).unlink()
        except FileNotFoundError:
            pass

    def _target(self, record: dict[str, Any]) -> Path:
        """The destination, checked against the policy again: it may have changed since the upload began."""
        return self.policy.resolve(record["target"], write=True)

    def _part(self, record: dict[str, Any]) -> Path:
        part = Path(record["part"])
        # The staging file must still be a plain file where this session made it, inside the writable roots.
        resolved = self.policy.resolve(str(part), write=True, follow_symlinks=False, allow_transfer_staging=True)
        if resolved != part or part.is_symlink() or not part.is_file():
            raise TransferError(f"The staging file of upload {record['id']} is missing or was replaced; cancel and start again.")
        return part

    def _expire(self) -> None:
        now = time.time()
        try:
            names = list(self._dir().glob("*.json"))
        except OSError:
            return
        for path in names:
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
                if now - float(record.get("updated", 0)) > SESSION_TTL_SECONDS:
                    self._drop(record)
            except (OSError, ValueError, KeyError, TypeError):
                continue

    def release(self) -> bool:
        """Drop every unfinished upload of this device, whoever began it, with its staging file.

        One recorded before uploads named their device may be another agent's on this computer; it is dropped
        too, since it may as well be this one's. True once none is left.
        """
        left = False
        with self._lock:
            for path in list(self.state_dir.glob("*.json")) if self.state_dir.is_dir() else []:
                try:
                    record = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(record, dict) and record.get("device", self.device) == self.device and "part" in record:
                        self._drop(record)
                except FileNotFoundError:
                    continue
                except ValueError:
                    continue  # damaged: nobody can continue it either
                except (OSError, KeyError):
                    left = True
        return not left

    def _status(self, record: dict[str, Any], received: int, **extra: Any) -> dict[str, Any]:
        return {
            "transfer_id": record["id"],
            "path": record["target"],
            "size": record["size"],
            "received": received,
            "complete": received == record["size"],
            "overwrite": record["overwrite"],
            "chunk_size": self.policy.max_write_bytes,
            "expires": _iso(record["updated"] + SESSION_TTL_SECONDS),
            "protocol": PROTOCOL_VERSION,
            **extra,
        }

    def _running_hash(self, transfer_id: str, part: Path, received: int) -> Any:
        known = self._hashes.get(transfer_id)
        if known is None or known[1] != received:
            known = _hash_file(part, upto=received)
            self._hashes[transfer_id] = known
        return known[0]

    # ---------------------------------------------------------- tools

    def begin(self, path: str, size: int, *, overwrite: bool = False, sha256: str | None = None) -> dict[str, Any]:
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise TransferError("size must be 0 or more bytes.")
        owner = _owner()
        expected = _sha256_arg(sha256)
        target = self.policy.resolve(path, write=True)
        if os.path.lexists(target) and not target.is_file():
            raise TransferError(f"{path} exists and is not a regular file.")
        if not target.parent.is_dir():
            raise TransferError(f"Parent directory of {path} does not exist; create it first.")
        exists = target.exists()
        if exists and overwrite is not True:
            raise TransferError(f"{path} already exists. Replacing it needs explicit authorization: overwrite=true.")
        free = shutil.disk_usage(target.parent).free
        if size > free:
            raise TransferError(f"Not enough free space for {path}: {size} bytes needed, {free} available.")
        transfer_id = secrets.token_hex(16)
        part = target.parent / f".{target.name}.{transfer_id}{PART_SUFFIX}"
        self.policy.resolve(str(part), write=True, allow_transfer_staging=True)  # the staging name must be allowed too
        with self._lock:
            self._expire()
            mark_started(path=str(target), size=size, overwrite=bool(overwrite), replacing=exists)
            with part.open("xb"):
                pass
            now = time.time()
            record = {
                "id": transfer_id, "target": str(target), "part": str(part), "size": size,
                "overwrite": bool(overwrite), "sha256": expected, "created": now, "updated": now, "owner": owner,
                "device": self.device,
            }
            try:
                self._save(record)
            except BaseException:
                part.unlink(missing_ok=True)
                raise
            self._hashes[transfer_id] = (hashlib.sha256(), 0)
        return self._status(record, 0, replacing=exists)

    def chunk(self, transfer_id: str, offset: int, data: str, *, sha256: str | None = None) -> dict[str, Any]:
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise TransferError("offset must be 0 or more.")
        raw = _decode(data, self.policy.max_write_bytes)
        chunk_sha = _sha256_arg(sha256)
        if chunk_sha is not None and hashlib.sha256(raw).hexdigest() != chunk_sha:
            raise ChecksumMismatch("The chunk's SHA-256 does not match its data; it was not written. Send it again.")
        with self._lock:
            record = self._load(transfer_id)
            self._target(record)
            part = self._part(record)
            received = part.stat().st_size
            if offset + len(raw) <= received:
                # Already here: a retry after a lost reply. Acknowledge without writing.
                return self._status(record, received, duplicate=True)
            if offset != received:
                raise TransferError(f"Upload {transfer_id} has {received} bytes; send the chunk at offset {received}.")
            if received + len(raw) > record["size"]:
                raise TransferError(f"This chunk would make the file larger than the {record['size']} bytes announced.")
            digest = self._running_hash(transfer_id, part, received)
            mark_started(path=record["target"], offset=offset, bytes=len(raw))
            with part.open("ab") as fh:
                fh.write(raw)
            digest.update(raw)
            received += len(raw)
            self._hashes[transfer_id] = (digest, received)
            record["updated"] = time.time()
            self._save(record)
        return self._status(record, received)

    def status(self, transfer_id: str) -> dict[str, Any]:
        with self._lock:
            record = self._load(transfer_id)
            self._target(record)
            part = self._part(record)
            mark_started(path=record["target"])
            return self._status(record, part.stat().st_size)

    def commit(self, transfer_id: str, *, sha256: str | None = None) -> dict[str, Any]:
        given = _sha256_arg(sha256)
        with self._lock:
            record = self._load(transfer_id)
            expected = record.get("sha256")
            if given is not None and expected is not None and given != expected:
                raise TransferError("sha256 differs from the one given when the upload began.")
            expected = expected or given
            if expected is None:
                raise TransferError("Committing needs the file's SHA-256 (sha256), at upload_begin or here.")
            target = self._target(record)
            part = self._part(record)
            received = part.stat().st_size
            if received != record["size"]:
                raise TransferError(
                    f"Upload {transfer_id} has {received} of {record['size']} bytes; send the rest from offset {received}."
                )
            mark_started(path=str(target), size=received, overwrite=record["overwrite"])
            with part.open("rb+") as fh:
                os.fsync(fh.fileno())
            actual = self._running_hash(transfer_id, part, received).hexdigest()
            if actual != expected:
                self._drop(record)
                raise ChecksumMismatch(
                    f"The received file's SHA-256 is {actual}, not {expected}. It was discarded and {record['target']} "
                    "was left as it was."
                )
            replaced = self._place(part, target, overwrite=record["overwrite"], raw=record["target"])
            self._hashes.pop(transfer_id, None)
            try:
                self._record_path(transfer_id).unlink()
            except FileNotFoundError:
                pass
        return {
            "transfer_id": transfer_id, "path": str(target), "size": received, "sha256": actual,
            "replaced": replaced, "protocol": PROTOCOL_VERSION,
        }

    @staticmethod
    def _place(part: Path, target: Path, *, overwrite: bool, raw: str) -> bool:
        """Move the verified staging file onto ``target`` in one rename. Returns whether a file was replaced."""
        if os.path.lexists(target) and not target.is_file():
            raise TransferError(f"{raw} is no longer a regular file; nothing was replaced.")
        if overwrite and target.exists():
            shutil.copymode(target, part)
            os.replace(part, target)
            return True
        if not overwrite and os.path.lexists(target):
            raise TransferError(f"{raw} was created while uploading. Replacing it needs overwrite=true; start again.")
        if os.name == "nt":
            try:
                os.rename(part, target)  # fails if the target exists: never replaces
            except FileExistsError:
                raise TransferError(f"{raw} was created while uploading; nothing was replaced.") from None
            return False
        try:
            os.link(part, target)  # fails if the target exists: never replaces
        except FileExistsError:
            raise TransferError(f"{raw} was created while uploading; nothing was replaced.") from None
        except OSError:
            # A filesystem without hard links: rename, after the check above.
            os.rename(part, target)
            return False
        part.unlink()
        return False

    def cancel(self, transfer_id: str) -> dict[str, Any]:
        with self._lock:
            record = self._load(transfer_id)
            self._target(record)
            mark_started(path=record["target"])
            self._drop(record)
        return {"transfer_id": transfer_id, "path": record["target"], "cancelled": True, "protocol": PROTOCOL_VERSION}
