"""Which client started each upload session, so only that client can continue, finish or cancel it.

Upload sessions (:mod:`.transfer`) live on devices, and a device cannot tell callers apart: the gateway
sends it only the tool, its arguments and the scopes it authorized. Without this record any client with
write access to a device could, knowing another client's ``transfer_id``, add to, commit or cancel that
client's upload. The gateway therefore records the client that ran ``upload_begin`` and refuses
``upload_chunk``, ``upload_status``, ``upload_commit`` and ``upload_cancel`` from anyone else, on every
path that reaches a device: MCP calls, the dashboard, and copy jobs.

The record is kept in a private JSON file (0600, written atomically) so uploads can be resumed after a
gateway restart; without a file it lives in memory only. A session the gateway has no record of is
refused (fail closed): an upload begun before this check existed, or lost with an in-memory record,
must start over. Records are dropped when the upload is committed or cancelled, and after the device's
own session lifetime.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from .policy import PolicyViolation
from .transfer import SESSION_TTL_SECONDS

SESSION_TOOLS = frozenset({"upload_chunk", "upload_status", "upload_commit", "upload_cancel"})
BEGIN_TOOL = "upload_begin"
ENDING_TOOLS = frozenset({"upload_commit", "upload_cancel"})
KEEP_SECONDS = SESSION_TTL_SECONDS + 3600  # a little past the device's own expiry


class TransferOwnershipError(PolicyViolation):
    """A call on an upload session by a client that did not start it (or that the gateway does not know)."""


class TransferOwners:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._owners: dict[str, dict[str, Any]] = {}
        if self.path is not None:
            self._owners = self._read()

    @staticmethod
    def _key(device: str, transfer_id: str) -> str:
        return f"{device}\x00{transfer_id}"

    # ---------------------------------------------------------- storage

    def _read(self) -> dict[str, dict[str, Any]]:
        assert self.path is not None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            return {}  # unreadable: every session is unknown, so every call on one is refused
        owners = data.get("owners") if isinstance(data, dict) else None
        if not isinstance(owners, dict):
            return {}
        now = time.time()
        return {
            k: v for k, v in owners.items()
            if isinstance(v, dict) and isinstance(v.get("client"), str) and now - float(v.get("at", 0)) < KEEP_SECONDS
        }

    def _write(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "owners": self._owners}, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def _prune(self) -> None:
        now = time.time()
        self._owners = {k: v for k, v in self._owners.items() if now - float(v.get("at", 0)) < KEEP_SECONDS}

    # ---------------------------------------------------------- the rule

    def check(self, device: str, tool: str, args: Any, client: str | None, *, name: str | None = None) -> None:
        """Raise unless ``client`` may run ``tool`` (an upload session tool) on that session.

        ``device`` is the device's permanent id, as in :meth:`record`; ``name`` is what to call it in a refusal.
        """
        if tool not in SESSION_TOOLS:
            return
        transfer_id = args.get("transfer_id") if isinstance(args, dict) else None
        if not isinstance(transfer_id, str) or not transfer_id:
            raise TransferOwnershipError(f"'{tool}' needs the transfer_id that upload_begin returned.")
        key = self._key(device, transfer_id)
        with self._lock:
            record = self._owners.get(key)
            if record is None and self.path is not None:
                # Another gateway process sharing this state may have started it since we last read.
                self._owners.update(self._read())
                record = self._owners.get(key)
        if record is None:
            raise TransferOwnershipError(
                f"This gateway has no record of upload {transfer_id} on '{name or device}'; start the upload again."
            )
        if record.get("client") != client:
            raise TransferOwnershipError(f"Upload {transfer_id} on '{name or device}' was started by another client.")

    def record(self, device: str, tool: str, args: Any, result: Any, client: str | None) -> None:
        """After a call succeeds: remember who began an upload, or forget one that ended."""
        if tool == BEGIN_TOOL:
            transfer_id = result.get("transfer_id") if isinstance(result, dict) else None
            if not isinstance(transfer_id, str) or client is None:
                return
            with self._lock:
                if self.path is not None:
                    self._owners.update(self._read())
                self._prune()
                self._owners[self._key(device, transfer_id)] = {"client": client, "at": time.time()}
                self._write()
        elif tool in ENDING_TOOLS:
            transfer_id = args.get("transfer_id") if isinstance(args, dict) else None
            with self._lock:
                if self.path is not None:
                    self._owners.update(self._read())
                if self._owners.pop(self._key(device, str(transfer_id)), None) is not None:
                    self._write()
        elif tool in SESSION_TOOLS:
            transfer_id = args.get("transfer_id") if isinstance(args, dict) else None
            with self._lock:
                record = self._owners.get(self._key(device, str(transfer_id)))
                if record is not None and time.time() - float(record.get("at", 0)) > 3600:
                    record["at"] = time.time()  # an active upload stays known as long as the device keeps it
                    self._write()
