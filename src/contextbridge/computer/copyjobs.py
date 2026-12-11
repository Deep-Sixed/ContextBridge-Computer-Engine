"""Device-to-device file copies, run by the gateway.

Devices only ever talk to their gateway, so a copy from device A to device B is a gateway job that
chains the binary transfer tools of :mod:`.transfer`:

1. ``file_checksum`` on A: the size, version (``modified_ns``) and SHA-256 to copy;
2. ``upload_begin`` on B with that SHA-256, so B itself refuses any other bytes;
3. ``read_file_bytes`` on A (pinned to that version) and ``upload_chunk`` on B, one chunk at a time,
   each chunk carrying its own SHA-256: the gateway never holds more than one chunk;
4. ``upload_commit`` on B: B verifies the whole file and places it atomically.

Every one of those calls is authorized like an assistant's own: :func:`authorized_call` checks the
caller (read on A, write on B), the device registry grant, that the device is online and offers the
tool, and the device then checks its own policy and scope ceiling. The caller is re-checked before
every call from a fresh look at its credential (:data:`CallerSource`), so revoking or narrowing an
assistant's access stops its running copies at the next chunk. Each call is audited with the job id.

Copies run in the background. A copy that stops (a device went offline, the credential expired)
keeps its upload session on B, and :meth:`CopyJobs.resume` continues from the bytes B already has. If
A's file changed meanwhile, the copy starts over with the new version. Cancelling deletes B's staging
file and nothing else. Same device, other path: a copy within one device.

Folders (``recursive``): the gateway lists the source folder level by level, creates the same folder
tree on B (empty folders included), then copies each file as above. Each file is placed atomically;
the folder as a whole is not. Without ``overwrite``, files that already exist on B are skipped and
reported; a file that cannot be copied (refused by B's policy, say) is recorded and the rest go on.
A device going offline or a revoked credential stops the whole job; resuming retries only the files
that did not finish, continuing the one in progress. Symlinks are not followed and not copied.

Jobs live in the gateway's memory. A gateway restart forgets them; B's staging file then expires
after 24 hours (see :data:`.transfer.SESSION_TTL_SECONDS`).
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from .audit import (
    AuditError,
    CallAudit,
    ComputerAuditLog,
    bind_call,
    outcome_fields,
    summarize_args,
    unbind_call,
    transfer_owner_key,
)
from .authz import required_scopes
from .policy import PolicyViolation
from .scopes import SCOPE_READ, SCOPE_WRITE

COPY_TOOLS = ("copy_file", "copy_status", "copy_cancel", "copy_resume")
MAX_RUNNING = 4
MAX_FILES = 20000
"""The most files and folders one folder copy may hold."""
MAX_PROBLEMS_SHOWN = 20
KEEP_FINISHED_SECONDS = 3600
MAX_JOBS = 500


# ------------------------------------------------------------------ callers and authorized calls


@dataclass(frozen=True)
class Caller:
    """Who a call is for, and what they may do: ``allows(device, scope)``."""

    client: str
    allows: Callable[[str, str], bool]
    listener: str = "gateway"
    sees_all_jobs: bool = False


CallerSource = Callable[[], Awaitable["Caller | None"]]
"""Looks the caller up again (a revoked or expired credential gives None). Called before every
device call a background job makes."""


class CallFailed(Exception):
    """A device call that was refused or failed; ``kind`` is ``denied``, ``unavailable`` or ``failed``."""

    def __init__(self, message: str, kind: str = "failed") -> None:
        super().__init__(message)
        self.kind = kind


def _elapsed_ms(started: float) -> int:
    return max(0, round((time.monotonic() - started) * 1000))


def _quiet(audit: ComputerAuditLog, event: str, **fields: Any) -> None:
    with contextlib.suppress(AuditError):
        audit.record(event, **fields)


async def authorized_call(
    router: Any,
    audit: ComputerAuditLog,
    caller: Caller,
    device: str,
    tool: str,
    args: dict[str, Any],
    *,
    upload_owner: str | None = None,
    **context: Any,
) -> dict[str, Any]:
    """Run ``tool`` on ``device`` for ``caller``, authorized and audited exactly like an MCP call.

    ``context`` (a job id, say) is added to every audit event of the call.
    """
    from fastmcp.exceptions import ToolError

    from .server import AuthorizationError, _device_errors, _invoke

    started = time.monotonic()
    request_id = uuid.uuid4().hex[:16]
    common = {"request_id": request_id, "tool": tool, "device": device, "client": caller.client, **context}
    try:
        audit.record("requested", listener=caller.listener, **common, **summarize_args(args))
    except AuditError as exc:
        raise CallFailed("The audit log is unavailable, so nothing was done.") from exc
    needs = required_scopes(tool, args)
    try:
        if not needs:
            raise AuthorizationError(f"'{tool}' cannot be authorized.")
        for scope in needs:
            if not caller.allows(device, scope):
                raise AuthorizationError(f"Not authorized for '{tool}' on device '{device}' (needs {scope} there).")
        router.check(device, tool, needs)
    except AuthorizationError as exc:
        _quiet(audit, "denied", **common, reason=str(exc))
        raise CallFailed(str(exc), "denied") from exc
    except _device_errors() as exc:
        _quiet(audit, "failed", **common, reason=str(exc))
        raise CallFailed(str(exc), "unavailable") from exc
    call = CallAudit(audit, request_id, tool, caller.client, device=device, scopes=tuple(needs),
                     transfer_owner=upload_owner or transfer_owner_key(caller.listener, caller.client))
    binding = bind_call(call)
    try:
        result = await _invoke(router, device, tool, args)
    except ToolError as exc:
        cause = exc.__cause__ or exc
        denied = isinstance(cause, PolicyViolation)
        event = "completed" if call.started else ("denied" if denied else "failed")
        with contextlib.suppress(AuditError):
            call.emit(
                event, success=False if event == "completed" else None, detail=type(cause).__name__,
                reason=str(exc)[:500], elapsed_ms=_elapsed_ms(started), **context,
            )
        kind = "denied" if denied else ("unavailable" if isinstance(cause, _device_errors()) else "failed")
        raise CallFailed(str(exc), kind) from exc
    finally:
        unbind_call(binding)
    with contextlib.suppress(AuditError):
        call.emit("completed", success=True, elapsed_ms=_elapsed_ms(started), **context, **outcome_fields(result))
    return result


# ------------------------------------------------------------------ jobs


@dataclass
class FileItem:
    """One file of a copy: where it comes from, where it goes, and how far it got."""

    source: str
    destination: str
    rel: str = ""
    size: int | None = None
    sha256: str | None = None
    modified_ns: int | None = None
    transfer_id: str | None = None
    bytes_done: int = 0
    state: str = "pending"  # pending, done, skipped, failed
    error: str = ""
    restarted: bool = False
    replaced: bool = False


@dataclass
class CopyJob:
    job_id: str
    client: str
    source_device: str
    source_path: str
    destination_device: str
    destination_path: str
    overwrite: bool
    recursive: bool = False
    listener: str = "gateway"
    kind: str = ""  # "file" or "directory", once the source has been looked at
    state: str = "queued"  # queued, scanning, running, verifying, completed, failed, cancelled
    items: list[FileItem] = field(default_factory=list, repr=False)
    folders: list[str] = field(default_factory=list, repr=False)  # destination folders to create
    current: str = ""
    started_bytes: int = 0
    error: str = ""
    resumable: bool = False
    created: float = field(default_factory=time.time)
    started: float | None = None
    finished: float | None = None
    cancel_requested: bool = False
    task: asyncio.Task | None = field(default=None, repr=False)
    done: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    source: CallerSource | None = field(default=None, repr=False)

    @property
    def size(self) -> int | None:
        """Bytes to copy: unknown until the source has been looked at; skipped files do not count."""
        if not self.items or (self.kind == "file" and self.items[0].size is None):
            return None
        return sum(i.size or 0 for i in self.items if i.state != "skipped")

    @property
    def bytes_done(self) -> int:
        return sum(i.bytes_done for i in self.items)

    def _count(self, state: str) -> int:
        return sum(1 for i in self.items if i.state == state)

    def public(self) -> dict[str, Any]:
        elapsed = ((self.finished or time.time()) - self.started) if self.started else 0.0
        done, size = self.bytes_done, self.size
        moved = done - self.started_bytes
        rate = moved / elapsed if elapsed > 0 and moved > 0 else 0.0
        out: dict[str, Any] = {
            "job_id": self.job_id,
            "state": self.state,
            "kind": self.kind or ("directory" if self.recursive else "file"),
            "source_device": self.source_device,
            "source_path": self.source_path,
            "destination_device": self.destination_device,
            "destination_path": self.destination_path,
            "overwrite": self.overwrite,
            "size": size,
            "bytes_done": done,
            "percent": round(100 * done / size, 1) if size else (100.0 if self.state == "completed" else 0.0),
            "bytes_per_second": round(rate),
            "resumable": self.resumable,
            "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.created)),
        }
        running = self.state in ("running", "verifying") and rate > 0 and size
        out["eta_seconds"] = round((size - done) / rate) if running else None
        if self.kind == "directory":
            out["files"] = {
                "total": len(self.items), "done": self._count("done"), "skipped": self._count("skipped"),
                "failed": self._count("failed"),
            }
            out["current"] = self.current or None
            out["problems"] = [
                {"path": i.rel, "state": i.state, "error": i.error}
                for i in self.items if i.state in ("failed", "skipped")
            ][:MAX_PROBLEMS_SHOWN]
        else:
            item = self.items[0] if self.items else FileItem("", "")
            out.update({"sha256": item.sha256, "restarted": item.restarted, "replaced": item.replaced})
        if self.error:
            out["error"] = self.error
        return out


class CopyError(Exception):
    """A copy request that cannot be started, found or changed; the message says why."""


def _sep(path: str) -> str:
    return "\\" if "\\" in path or (len(path) >= 2 and path[1] == ":" and "/" not in path) else "/"


def _join(base: str, parts: list[str]) -> str:
    sep = _sep(base)
    out = base.rstrip("/\\") or base
    for part in parts:
        out = out + part if out.endswith(sep) else out + sep + part
    return out


def _within(path: str, root: str) -> bool:
    """Whether resolved ``path`` is ``root`` or below it (case-insensitive for Windows paths)."""
    sep = _sep(root)
    a, b = (path.casefold(), root.casefold()) if sep == "\\" else (path, root)
    b = b.rstrip(sep)
    return a == b or a.startswith(b + sep)


class CopyJobs:
    """The gateway's device-to-device copy jobs."""

    def __init__(self, router: Any, audit: ComputerAuditLog) -> None:
        self.router = router
        self.audit = audit
        self._jobs: dict[str, CopyJob] = {}
        self._slots: asyncio.Semaphore | None = None

    # ---------------------------------------------------------- queries

    def _prune(self) -> None:
        now = time.time()
        for job_id, job in list(self._jobs.items()):
            if job.finished and job.state in ("completed", "cancelled") and now - job.finished > KEEP_FINISHED_SECONDS:
                del self._jobs[job_id]

    def get(self, caller: Caller, job_id: str) -> CopyJob:
        job = self._jobs.get(str(job_id))
        if job is None or not (caller.sees_all_jobs or (job.client, job.listener) == (caller.client, caller.listener)):
            raise CopyError(f"No copy {job_id!r}; copy_file returns the job id.")
        return job

    def list(self, caller: Caller) -> list[CopyJob]:
        self._prune()
        jobs = [j for j in self._jobs.values() if caller.sees_all_jobs or (j.client, j.listener) == (caller.client, caller.listener)]
        return sorted(jobs, key=lambda j: j.created, reverse=True)

    # ---------------------------------------------------------- changes

    def start(
        self,
        caller: Caller,
        source: CallerSource,
        *,
        source_device: str,
        source_path: str,
        destination_device: str,
        destination_path: str,
        overwrite: bool = False,
        recursive: bool = False,
    ) -> CopyJob:
        if not source_path or not destination_path:
            raise CopyError("Both source_path and destination_path are required.")
        if source_device == destination_device and source_path == destination_path:
            raise CopyError("The source and the destination are the same file.")
        if not caller.allows(source_device, SCOPE_READ):
            raise CopyError(f"Not authorized to read files on device '{source_device}'.")
        if not caller.allows(destination_device, SCOPE_WRITE):
            raise CopyError(f"Not authorized to write files on device '{destination_device}'.")
        self._prune()
        if len(self._jobs) >= MAX_JOBS:
            finished = sorted((j for j in self._jobs.values() if j.finished), key=lambda j: j.finished or 0)
            if not finished:
                raise CopyError("Too many copies are running; wait for some to finish.")
            del self._jobs[finished[0].job_id]
        job = CopyJob(
            job_id=secrets.token_hex(8), client=caller.client, source_device=source_device, source_path=source_path,
            destination_device=destination_device, destination_path=destination_path, overwrite=bool(overwrite),
            recursive=bool(recursive), source=source, listener=caller.listener,
        )
        self._jobs[job.job_id] = job
        _quiet(
            self.audit, "copy_started", job=job.job_id, client=caller.client, listener=caller.listener,
            source_device=source_device, source_path=source_path, destination_device=destination_device,
            destination_path=destination_path, overwrite=job.overwrite, recursive=job.recursive,
        )
        self._launch(job)
        return job

    def resume(self, caller: Caller, source: CallerSource, job_id: str) -> CopyJob:
        job = self.get(caller, job_id)
        if job.state == "completed":
            raise CopyError("That copy already finished.")
        if job.state == "cancelled":
            raise CopyError("That copy was cancelled; start a new one.")
        if not job.finished:
            return job  # still running
        for item in job.items:
            if item.state == "failed":  # try those again
                item.state, item.error = "pending", ""
        job.source = source  # continue with the caller's current credential
        job.state, job.error, job.finished, job.cancel_requested = "queued", "", None, False
        job.done = asyncio.Event()
        _quiet(self.audit, "copy_resumed", job=job.job_id, client=caller.client, listener=caller.listener)
        self._launch(job)
        return job

    async def cancel(self, caller: Caller, job_id: str) -> CopyJob:
        job = self.get(caller, job_id)
        if job.state in ("completed", "cancelled"):
            return job
        job.cancel_requested = True
        if not job.finished and job.task is not None:
            await job.done.wait()
            return job
        await self._discard_all(job, caller)
        self._finish(job, "cancelled")
        return job

    async def wait(self, job: CopyJob, seconds: float) -> CopyJob:
        if seconds > 0 and not job.finished:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(job.done.wait()), timeout=min(seconds, 120))
        return job

    # ---------------------------------------------------------- running

    def _launch(self, job: CopyJob) -> None:
        if self._slots is None:
            self._slots = asyncio.Semaphore(MAX_RUNNING)
        job.task = asyncio.get_running_loop().create_task(self._run(job))

    def _finish(self, job: CopyJob, state: str, error: str = "") -> None:
        job.state, job.error, job.finished, job.current = state, error, time.time(), ""
        event = {"completed": "copy_completed", "cancelled": "copy_cancelled"}.get(state, "copy_failed")
        single = job.items[0] if job.kind == "file" and job.items else None
        files = (
            {"files": len(job.items), "files_done": job._count("done"), "files_skipped": job._count("skipped"),
             "files_failed": job._count("failed")} if job.kind == "directory" else {}
        )
        _quiet(
            self.audit, event, job=job.job_id, client=job.client, bytes=job.bytes_done, size=job.size,
            sha256=single.sha256 if single and state == "completed" else None, reason=error[:300] or None,
            resumable=job.resumable if state == "failed" else None, **files,
        )
        job.done.set()

    async def _caller(self, job: CopyJob) -> Caller:
        caller = await job.source() if job.source is not None else None
        if caller is None:
            raise CallFailed("The credential that started this copy expired or was revoked; resume it to continue.", "unavailable")
        return caller

    async def _call(self, job: CopyJob, device: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        caller = await self._caller(job)
        return await authorized_call(self.router, self.audit, caller, device, tool, args, job=job.job_id,
                                     upload_owner=transfer_owner_key(job.listener, job.client, job.job_id))

    async def _discard(self, job: CopyJob, item: FileItem, caller: Caller | None = None, *, reset: bool = False) -> None:
        """Delete the destination's staging file of ``item``, if it has one (``reset``: and count it as unsent)."""
        if not item.transfer_id:
            return
        tid, item.transfer_id = item.transfer_id, None
        if reset:
            item.bytes_done = 0
        with contextlib.suppress(CallFailed):
            who = caller or await self._caller(job)
            await authorized_call(
                self.router, self.audit, who, job.destination_device, "upload_cancel", {"transfer_id": tid}, job=job.job_id,
                upload_owner=transfer_owner_key(job.listener, job.client, job.job_id),
            )

    async def _discard_all(self, job: CopyJob, caller: Caller | None = None) -> None:
        for item in job.items:
            if item.state == "pending":
                await self._discard(job, item, caller)

    async def _run(self, job: CopyJob) -> None:
        assert self._slots is not None
        try:
            async with self._slots:
                job.state, job.started = "running", time.time()
                await self._copy(job)
        except asyncio.CancelledError:
            await self._discard_all(job)
            self._finish(job, "cancelled", "The gateway stopped the copy.")
            raise
        except CallFailed as exc:
            if job.cancel_requested:
                await self._discard_all(job)
                self._finish(job, "cancelled")
                return
            # Worth resuming when the destination still holds what arrived, or a device or credential was the problem.
            pending = any(i.transfer_id for i in job.items)
            job.resumable = exc.kind == "unavailable" or (exc.kind == "failed" and pending)
            self._finish(job, "failed", str(exc))
        except _Cancelled:
            await self._discard_all(job)
            self._finish(job, "cancelled")

    async def _copy(self, job: CopyJob) -> None:
        if job.cancel_requested:
            raise _Cancelled
        if not job.kind:
            info = await self._call(job, job.source_device, "get_file_info", {"path": job.source_path})
            kind = info.get("type")
            if kind == "directory":
                if not job.recursive:
                    raise CallFailed(f"{job.source_path} is a folder; copy it with recursive=true.", "denied")
                job.kind = "directory"
            elif kind == "file":
                job.kind = "file"
                job.items = [FileItem(job.source_path, job.destination_path)]
            else:
                raise CallFailed(f"{job.source_path} is a {kind}; only files and folders are copied.", "denied")
        if job.kind == "file":
            await self._copy_item(job, job.items[0], skip_existing=False)
            job.resumable = False
            self._finish(job, "completed")
            return
        if not job.items and not job.folders:
            await self._scan(job)
        await self._make_folders(job)
        for item in job.items:
            if item.state != "pending":
                continue
            if job.cancel_requested:
                raise _Cancelled
            job.current = item.rel
            try:
                await self._copy_item(job, item, skip_existing=not job.overwrite)
            except CallFailed as exc:
                if exc.kind == "unavailable":
                    raise  # a device or the credential is gone: stop here, resumable
                item.state, item.error = "failed", str(exc)
        failed = job._count("failed")
        if failed:
            job.resumable = True
            self._finish(job, "failed", f"{failed} file{'s' if failed != 1 else ''} could not be copied; resume to try again.")
        else:
            job.resumable = False
            self._finish(job, "completed")

    async def _scan(self, job: CopyJob) -> None:
        """List the source folder, level by level, into the files and folders to copy."""
        job.state = "scanning"
        root = await self._call(job, job.source_device, "list_directory", {"path": job.source_path, "depth": 1})
        queue: list[tuple[str, list[str], dict[str, Any]]] = [(str(root["path"]), [], root)]
        items: list[FileItem] = []
        folders: list[str] = [job.destination_path]
        while queue:
            folder, rel, listed = queue.pop(0)
            if listed.get("truncated"):
                raise CallFailed(
                    f"{folder} holds more entries than {job.source_device} lists at once; copy its subfolders separately.",
                    "denied",
                )
            for entry in sorted(listed.get("entries", []), key=lambda e: str(e.get("path", ""))):
                name = str(entry.get("path", ""))
                if not name or "/" in name or "\\" in name:
                    continue
                parts = [*rel, name]
                src = _join(folder, [name])
                dst = _join(job.destination_path, parts)
                shown = "/".join(parts)
                kind = entry.get("type")
                if kind == "directory":
                    folders.append(dst)
                    queue.append((src, parts, await self._call(job, job.source_device, "list_directory", {"path": src, "depth": 1})))
                elif kind == "file":
                    items.append(FileItem(src, dst, shown, size=entry.get("size")))
                else:
                    items.append(FileItem(src, dst, shown, state="skipped", error=f"{kind}: not copied"))
                if len(items) + len(folders) > MAX_FILES:
                    raise CallFailed(f"{job.source_path} holds more than {MAX_FILES} files and folders; copy it in parts.", "denied")
            if job.cancel_requested:
                raise _Cancelled
        job.items, job.folders = items, folders
        job.state = "running"

    async def _make_folders(self, job: CopyJob) -> None:
        made = await self._call(job, job.destination_device, "create_directory", {"path": job.folders[0]})
        if job.source_device == job.destination_device:
            src = await self._call(job, job.source_device, "get_file_info", {"path": job.source_path})
            if _within(str(made.get("path", "")), str(src.get("path", ""))):
                raise CallFailed("A folder cannot be copied into itself.", "denied")
        for folder in job.folders[1:]:
            await self._call(job, job.destination_device, "create_directory", {"path": folder})

    async def _copy_item(self, job: CopyJob, item: FileItem, *, skip_existing: bool) -> None:
        src, dst = job.source_device, job.destination_device
        info = await self._call(job, src, "file_checksum", {"path": item.source})
        changed = item.sha256 is not None and (info["sha256"], info["modified_ns"]) != (item.sha256, item.modified_ns)
        if changed:
            await self._discard(job, item, reset=True)  # the source changed: start over with the new version
            item.restarted = True
        item.size, item.sha256, item.modified_ns = int(info["size"]), str(info["sha256"]), int(info["modified_ns"])
        received, chunk = 0, 0
        if item.transfer_id:
            try:
                status = await self._call(job, dst, "upload_status", {"transfer_id": item.transfer_id})
                received, chunk = int(status["received"]), int(status["chunk_size"])
            except CallFailed as exc:
                if exc.kind == "unavailable":
                    raise
                item.transfer_id = None  # the session expired or was removed: begin again
        if not item.transfer_id:
            try:
                begun = await self._call(
                    job, dst, "upload_begin",
                    {"path": item.destination, "size": item.size, "overwrite": job.overwrite, "sha256": item.sha256},
                )
            except CallFailed as exc:
                if skip_existing and "already exists" in str(exc):
                    item.state, item.error = "skipped", "already exists"
                    return
                raise
            item.transfer_id, received, chunk = str(begun["transfer_id"]), 0, int(begun["chunk_size"])
        item.bytes_done = received
        job.started_bytes = job.bytes_done if job.started_bytes == 0 or job.kind == "file" else job.started_bytes
        while received < item.size:
            if job.cancel_requested:
                raise _Cancelled
            got = await self._call(
                job, src, "read_file_bytes",
                {"path": item.source, "offset": received, "length": chunk, "expect_modified_ns": item.modified_ns},
            )
            if not got.get("bytes_read"):
                raise CallFailed(f"{item.source} ended early on {src}.", "failed")
            sent = await self._call(
                job, dst, "upload_chunk",
                {"transfer_id": item.transfer_id, "offset": received, "data": got["data"], "sha256": got["sha256"]},
            )
            received = int(sent["received"])
            item.bytes_done = received
        if job.cancel_requested:
            raise _Cancelled
        if job.kind == "file":
            job.state = "verifying"
        done = await self._call(job, dst, "upload_commit", {"transfer_id": item.transfer_id, "sha256": item.sha256})
        if done.get("sha256") != item.sha256:
            raise CallFailed("The destination's checksum does not match the source's.", "failed")
        item.transfer_id = None
        item.replaced = bool(done.get("replaced"))
        item.bytes_done = item.size
        item.state = "done"


class _Cancelled(Exception):
    pass
