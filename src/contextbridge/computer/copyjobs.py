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
)
from .authz import required_scopes
from .policy import PolicyViolation
from .scopes import SCOPE_READ, SCOPE_WRITE

COPY_TOOLS = ("copy_file", "copy_status", "copy_cancel", "copy_resume")
MAX_RUNNING = 4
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
    call = CallAudit(audit, request_id, tool, caller.client, device=device, scopes=tuple(needs))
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
class CopyJob:
    job_id: str
    client: str
    source_device: str
    source_path: str
    destination_device: str
    destination_path: str
    overwrite: bool
    state: str = "queued"  # queued, running, verifying, completed, failed, cancelled
    size: int | None = None
    sha256: str | None = None
    modified_ns: int | None = None
    transfer_id: str | None = None
    bytes_done: int = 0
    started_bytes: int = 0
    error: str = ""
    resumable: bool = False
    restarted: bool = False
    replaced: bool = False
    created: float = field(default_factory=time.time)
    started: float | None = None
    finished: float | None = None
    cancel_requested: bool = False
    task: asyncio.Task | None = field(default=None, repr=False)
    done: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    source: CallerSource | None = field(default=None, repr=False)

    def public(self) -> dict[str, Any]:
        elapsed = ((self.finished or time.time()) - self.started) if self.started else 0.0
        moved = self.bytes_done - self.started_bytes
        rate = moved / elapsed if elapsed > 0 and moved > 0 else 0.0
        out: dict[str, Any] = {
            "job_id": self.job_id,
            "state": self.state,
            "source_device": self.source_device,
            "source_path": self.source_path,
            "destination_device": self.destination_device,
            "destination_path": self.destination_path,
            "overwrite": self.overwrite,
            "size": self.size,
            "bytes_done": self.bytes_done,
            "percent": round(100 * self.bytes_done / self.size, 1) if self.size else (100.0 if self.state == "completed" else 0.0),
            "bytes_per_second": round(rate),
            "sha256": self.sha256,
            "resumable": self.resumable,
            "restarted": self.restarted,
            "replaced": self.replaced,
            "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.created)),
        }
        running = self.state in ("running", "verifying") and rate > 0 and self.size
        out["eta_seconds"] = round((self.size - self.bytes_done) / rate) if running else None
        if self.error:
            out["error"] = self.error
        return out


class CopyError(Exception):
    """A copy request that cannot be started, found or changed; the message says why."""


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
        if job is None or not (caller.sees_all_jobs or job.client == caller.client):
            raise CopyError(f"No copy {job_id!r}; copy_file returns the job id.")
        return job

    def list(self, caller: Caller) -> list[CopyJob]:
        self._prune()
        jobs = [j for j in self._jobs.values() if caller.sees_all_jobs or j.client == caller.client]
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
            source=source,
        )
        self._jobs[job.job_id] = job
        _quiet(
            self.audit, "copy_started", job=job.job_id, client=caller.client, listener=caller.listener,
            source_device=source_device, source_path=source_path, destination_device=destination_device,
            destination_path=destination_path, overwrite=job.overwrite,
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
        await self._discard(job, caller)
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
        job.state, job.error, job.finished = state, error, time.time()
        event = {"completed": "copy_completed", "cancelled": "copy_cancelled"}.get(state, "copy_failed")
        _quiet(
            self.audit, event, job=job.job_id, client=job.client, bytes=job.bytes_done, size=job.size,
            sha256=job.sha256 if state == "completed" else None, reason=error[:300] or None,
            resumable=job.resumable if state == "failed" else None,
        )
        job.done.set()

    async def _caller(self, job: CopyJob) -> Caller:
        caller = await job.source() if job.source is not None else None
        if caller is None:
            raise CallFailed("The credential that started this copy expired or was revoked; resume it to continue.", "unavailable")
        return caller

    async def _call(self, job: CopyJob, device: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        caller = await self._caller(job)
        return await authorized_call(self.router, self.audit, caller, device, tool, args, job=job.job_id)

    async def _discard(self, job: CopyJob, caller: Caller | None = None) -> None:
        """Delete the destination's staging file, if this job has one."""
        if not job.transfer_id:
            return
        tid, job.transfer_id = job.transfer_id, None
        with contextlib.suppress(CallFailed):
            who = caller or await self._caller(job)
            await authorized_call(
                self.router, self.audit, who, job.destination_device, "upload_cancel", {"transfer_id": tid}, job=job.job_id,
            )

    async def _run(self, job: CopyJob) -> None:
        assert self._slots is not None
        try:
            async with self._slots:
                job.state, job.started = "running", time.time()
                await self._copy(job)
        except asyncio.CancelledError:
            await self._discard(job)
            self._finish(job, "cancelled", "The gateway stopped the copy.")
            raise
        except CallFailed as exc:
            if job.cancel_requested:
                await self._discard(job)
                self._finish(job, "cancelled")
                return
            # Worth resuming when the destination still holds what arrived, or nothing was sent yet.
            job.resumable = exc.kind == "unavailable" or (exc.kind == "failed" and job.transfer_id is not None)
            self._finish(job, "failed", str(exc))
        except _Cancelled:
            await self._discard(job)
            self._finish(job, "cancelled")

    async def _copy(self, job: CopyJob) -> None:
        if job.cancel_requested:
            raise _Cancelled
        src, dst = job.source_device, job.destination_device
        info = await self._call(job, src, "file_checksum", {"path": job.source_path})
        changed = job.sha256 is not None and (info["sha256"], info["modified_ns"]) != (job.sha256, job.modified_ns)
        if changed:
            await self._discard(job)  # the source changed since this copy began: start over with the new version
            job.restarted = True
        job.size, job.sha256, job.modified_ns = int(info["size"]), str(info["sha256"]), int(info["modified_ns"])
        received, chunk = 0, 0
        if job.transfer_id:
            try:
                status = await self._call(job, dst, "upload_status", {"transfer_id": job.transfer_id})
                received, chunk = int(status["received"]), int(status["chunk_size"])
            except CallFailed as exc:
                if exc.kind == "unavailable":
                    raise
                job.transfer_id = None  # the session expired or was removed: begin again
        if not job.transfer_id:
            begun = await self._call(
                job, dst, "upload_begin",
                {"path": job.destination_path, "size": job.size, "overwrite": job.overwrite, "sha256": job.sha256},
            )
            job.transfer_id, received, chunk = str(begun["transfer_id"]), 0, int(begun["chunk_size"])
        job.bytes_done = job.started_bytes = received
        job.started = time.time()
        while received < job.size:
            if job.cancel_requested:
                raise _Cancelled
            got = await self._call(
                job, src, "read_file_bytes",
                {"path": job.source_path, "offset": received, "length": chunk, "expect_modified_ns": job.modified_ns},
            )
            if not got.get("bytes_read"):
                raise CallFailed(f"{job.source_path} ended early on {src}.", "failed")
            sent = await self._call(
                job, dst, "upload_chunk",
                {"transfer_id": job.transfer_id, "offset": received, "data": got["data"], "sha256": got["sha256"]},
            )
            received = int(sent["received"])
            job.bytes_done = received
        if job.cancel_requested:
            raise _Cancelled
        job.state = "verifying"
        done = await self._call(job, dst, "upload_commit", {"transfer_id": job.transfer_id, "sha256": job.sha256})
        if done.get("sha256") != job.sha256:
            raise CallFailed("The destination's checksum does not match the source's.", "failed")
        job.transfer_id = None
        job.replaced = bool(done.get("replaced"))
        job.bytes_done = job.size
        job.resumable = False
        self._finish(job, "completed")


class _Cancelled(Exception):
    pass
