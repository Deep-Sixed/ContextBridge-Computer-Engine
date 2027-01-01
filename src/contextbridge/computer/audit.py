"""Audit trail for the computer route.

Each tool call produces a sequence of events sharing one ``request_id``:

``requested``  the call arrived (always written first)
``denied``     authentication, authorization, or policy refused it; nothing ran
``failed``     it was refused for another reason before anything ran (bad input, missing file)
``started``    every check passed and the operation is about to touch the machine
``completed``  the operation finished; ``success`` says whether it achieved its goal
               (for commands: exit code 0 and no timeout)

Background sessions add ``exited`` when their process ends.

Writes are fail-closed: if an event cannot be recorded, :class:`AuditError` is
raised, and an operation whose ``requested`` or ``started`` event fails never runs.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import sys
import threading
import time
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from pydantic import ValidationError

from ..hardening import open_private_log, prune_private_log


class AuditError(RuntimeError):
    """Raised when an audit event cannot be written."""


_AUDITED_ARGS = (
    "path",
    "source",
    "destination",
    "command",
    "cwd",
    "pattern",
    "file_pattern",
    "mode",
    "session_id",
    "pid",
    "force",
    "timeout_seconds",
    "device",
    "recursive",
    "trash_id",
    "transfer_id",
    "offset",
    "size",
    "overwrite",
    "sha256",
    "expect_modified_ns",
    "pages",
    "sheet",
    "cell_range",
    "start_cell",
    "find",
    "delete_pages",
    "rotate_pages",
    "insert_pdf",
    "insert_at",
    "output_path",
    "repository",
    "backup_id",
    "plan_id",
    "job_id",
    "scan_id",
)
_DIGESTED_ARGS = ("data", "content", "old_string", "new_string", "input", "old_text", "new_text", "rows", "text")
_OUTCOME_FIELDS = ("pid", "session_id", "exit_code", "timed_out", "stdout_truncated", "stderr_truncated", "decision", "access_id")
MAX_AUDIT_VALUE = 1000


def summarize_args(arguments: dict[str, Any] | None) -> dict[str, Any]:
    """Audit-safe view of tool arguments: paths and commands verbatim, content as size + hash, URLs as scheme+host."""
    fields: dict[str, Any] = {}
    args = arguments if isinstance(arguments, dict) else {}
    for key in _AUDITED_ARGS:
        value = args.get(key)
        if value is None:
            continue
        if isinstance(value, str) and len(value) > MAX_AUDIT_VALUE:
            value = value[: MAX_AUDIT_VALUE - 3] + "..."
        fields[key] = value
    raw_url = args.get("url")
    if isinstance(raw_url, str) and raw_url:
        from urllib.parse import urlsplit

        try:
            parts = urlsplit(raw_url)
            fields["url_scheme"] = parts.scheme.lower()
            fields["url_host"] = (parts.hostname or "").lower()
        except ValueError:
            fields["url_scheme"] = "invalid"
    for key in _DIGESTED_ARGS:
        value = args.get(key)
        if value is not None:
            text = value if isinstance(value, str) else json.dumps(value, default=str, sort_keys=True)
            data = text.encode("utf-8")
            fields[f"{key}_bytes"] = len(data)
            fields[f"{key}_sha256"] = hashlib.sha256(data).hexdigest()[:16]
    return fields


def rejected_arguments(exc: BaseException | None) -> str | None:
    """What was wrong with a call's arguments, if that is what ``exc`` is about, without the arguments themselves.

    The text of such an error repeats what was rejected: a file's content, typed text, a password in the wrong place."""
    seen = 0
    while exc is not None and seen < 8:
        if isinstance(exc, ValidationError):
            errors = exc.errors(include_url=False, include_context=False, include_input=False)
            return _what_was_wrong(errors, exc.title.startswith("call["))  # then the names are the tool's own
        exc, seen = exc.__cause__ or exc.__context__, seen + 1
    return None


def _what_was_wrong(errors: list[Any], names: bool = False) -> str:
    return "invalid arguments: " + ", ".join(f"{_named(e) if names else 'an argument'} ({e['type']})" for e in errors[:8])


def _named(error: Any) -> str:
    """An argument's name as the tool knows it; one the caller made up could be anything."""
    name = error["loc"][0] if error["loc"] else ""
    known = isinstance(name, str) and name.isidentifier() and error["type"] not in ("unexpected_keyword_argument", "extra_forbidden")
    return name if known else "an argument"


class NoRejectedText(logging.Filter):
    """Keeps what :func:`rejected_arguments` leaves out from the server's own log too, where FastMCP writes it."""

    def filter(self, record: logging.LogRecord) -> bool:
        about = rejected_arguments(record.exc_info[1]) if isinstance(record.exc_info, tuple) else None
        if about is not None:
            record.msg, record.args, record.exc_info, record.exc_text = f"{record.getMessage()}: {about}", (), None, None
        elif isinstance(record.msg, str) and record.msg.startswith("Invalid arguments for tool"):
            tool, errors = (*record.args, None, None)[:2] if isinstance(record.args, tuple) else (None, None)
            detail = "details left out"
            with contextlib.suppress(Exception):
                detail = _what_was_wrong(errors)
            record.msg, record.args = f"Invalid arguments for tool {tool!r}: {detail}", ()
        return True


MAX_TARGET_CHARS = 256


def bounded_target(text: str) -> str:
    """An admin tool's target (a service name, say) as it may appear in the audit log.

    Newlines are removed and other control characters escaped; a target longer than
    :data:`MAX_TARGET_CHARS` is truncated and followed by the SHA-256 of the full value, so it can
    still be matched.
    """
    full = str(text)
    cleaned = "".join(
        "" if c in "\r\n" else (c if c.isprintable() else f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}")
        for c in full
    )
    if len(cleaned) <= MAX_TARGET_CHARS:
        return cleaned
    digest = hashlib.sha256(full.encode("utf-8", "surrogatepass")).hexdigest()
    return f"{cleaned[:MAX_TARGET_CHARS]}...(sha256:{digest})"


def digest_args(arguments: dict[str, Any]) -> dict[str, Any]:
    """Size and hash of a whole argument object (for tools whose arguments ContextBridge does not know)."""
    data = json.dumps(arguments, default=str, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {"args_bytes": len(data), "args_sha256": hashlib.sha256(data).hexdigest()[:16]}


def outcome_fields(result: Any) -> dict[str, Any]:
    if not isinstance(result, dict):
        return {}
    return {k: result[k] for k in _OUTCOME_FIELDS if k in result}


class ComputerAuditLog:
    """Append-only JSONL audit sink shared by tool calls and session threads."""

    def __init__(self, path: str | Path | None, *, route: str = "computer", echo: bool = True) -> None:
        self.path = Path(path) if path else None
        self.route = route
        self._echo = echo
        self._lock = threading.Lock()
        self._fh: TextIO | None = None
        if self.path is not None:
            try:
                self._fh = open_private_log(self.path)
            except OSError as exc:
                raise AuditError(f"Cannot open audit log {self.path}: {exc}") from exc

    def record(self, event: str, **fields: Any) -> None:
        entry: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "route": self.route,
            "event": event,
        }
        entry.update({k: v for k, v in fields.items() if v is not None})
        line = json.dumps(entry, separators=(",", ":"), default=str)
        with self._lock:
            if self._fh is not None:
                try:
                    self._fh.write(line + "\n")
                    self._fh.flush()
                except (OSError, ValueError) as exc:
                    raise AuditError(f"Cannot write audit log {self.path}: {exc}") from exc
            if self._echo:
                print(f"[{self.route} audit] {line}", file=sys.stderr, flush=True)

    def prune(self, before: str, archive: Callable[[Path], None] | None = None) -> int:
        """Delete the entries at the start of the log older than ``before`` (``YYYY-MM-DD``). Returns the bytes freed.

        ``archive`` first sees the whole log, for example to keep its daily call counts; if it fails,
        nothing is deleted. Calls wait while the log is rewritten, so no entry is lost. If the log cannot
        be opened again afterwards, recording fails (and so do calls) instead of going unlogged.
        """
        with self._lock:
            if self.path is None or self._fh is None:
                return 0
            size = self.path.stat().st_size
            offset = _first_entry_since(self.path, before)
            if offset == 0:
                return 0
            if archive is not None:
                archive(self.path)
            self._fh.close()  # stays set: a closed file makes record() raise
            try:
                prune_private_log(self.path, offset)
            finally:
                self._fh = open_private_log(self.path)
            return size - self.path.stat().st_size

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None


def _first_entry_since(path: Path, before: str) -> int:
    """The offset of the first entry dated ``before`` or later, or the end of the last complete line."""
    offset = 0
    with open(path, "rb") as fh:
        for line in fh:
            if not line.endswith(b"\n"):
                break
            try:
                entry = json.loads(line)
                stamp = entry.get("ts") if isinstance(entry, dict) else None
            except ValueError:
                stamp = None  # an unreadable line goes with the entries around it
            if isinstance(stamp, str) and stamp[:10] >= before:
                break
            offset += len(line)
    return offset


@dataclass
class CallAudit:
    """Audit state for the tool call currently executing."""

    log: ComputerAuditLog
    request_id: str
    tool: str
    client: str | None
    device: str | None = None
    on_started: Callable[[dict[str, Any]], None] | None = None
    started: bool = False
    scopes: tuple[str, ...] | None = None
    """On the gateway, the scopes it authorized this call for. Sent to the device with the call, which
    refuses it unless every scope the device itself resolves as required is among them. None (never
    authorized) makes the device refuse the call."""

    transfer_owner: str | None = None
    """Opaque stable owner assigned by the authenticated gateway, never a tool argument."""

    owner_claim: str | None = None
    """On a device, the owner value exactly as the gateway sent it (``transfer_owner`` is derived from it).
    A direct-transfer ticket names the owner by this value, so the device can check it. None on the
    gateway, where ``transfer_owner`` is that value."""

    caller_name: str | None = None
    """What the calling client calls itself (its own claim, never verified), for the consent prompt."""

    caller_key: str | None = None
    """Opaque key of the client itself, the same for all its grants; consent prompt limits count by it."""

    prompt_limit: int | None = None
    """On a device, how many consent prompts an hour the owner chose for it on the gateway's dashboard."""

    clipboard_epoch: tuple[int, int] | None = None
    """On a device, what a read of copied text was authorized under: this connection to the gateway, and the gateway's
    number for the permissions."""

    listener: str | None = None
    """On the gateway, the listener ``client`` signed in to; client IDs mean something only within one."""

    def emit(self, event: str, **fields: Any) -> None:
        self.log.record(
            event, request_id=self.request_id, tool=self.tool, device=self.device, client=self.client, **fields
        )

    def mark_started(self, **fields: Any) -> None:
        """Record ``started`` once; ``on_started`` (e.g. telling the gateway) must succeed too."""
        if self.started:
            return
        self.emit("started", **fields)
        if self.on_started is not None:
            self.on_started(fields)
        self.started = True


_current_call: ContextVar[CallAudit | None] = ContextVar("contextbridge_current_call", default=None)


def bind_call(call: CallAudit):
    return _current_call.set(call)


def unbind_call(token) -> None:
    _current_call.reset(token)


def current_call() -> CallAudit | None:
    return _current_call.get()


def transfer_owner_key(listener: str, client: str, job: str | None = None) -> str:
    """Namespace authenticated client identities by listener and, for internal copies, job."""
    return hashlib.sha256(json.dumps([listener, client, job], separators=(",", ":")).encode()).hexdigest()


def browser_owner_key(listener: str, client: str, grant_id: str, revision: int = 0) -> str:
    """Namespace managed browser instances by ``(listener, client, grant_id, revision)``.

    ``revision`` increments when a grant's browser scopes are narrowed so superseded permissions
    can be permanently fenced without blocking newly authorized calls on later revisions.
    """
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
        raise ValueError("revision must be a non-negative integer")
    scoped_grant = grant_id if revision == 0 else f"{grant_id}:r{revision}"
    return hashlib.sha256(
        json.dumps(["browser", listener, client, scoped_grant], separators=(",", ":")).encode()
    ).hexdigest()


def mark_started(**fields: Any) -> None:
    """Record that the current operation passed every check and is about to run.

    Engine functions call this immediately before touching the machine. Outside a
    tool call (direct engine use in tests or scripts) it does nothing.
    """
    call = _current_call.get()
    if call is not None:
        call.mark_started(**fields)
