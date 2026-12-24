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
import hashlib
import secrets
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from ..ownership import ADMIN
from .audit import (
    AuditError,
    CallAudit,
    ComputerAuditLog,
    bind_call,
    outcome_fields,
    summarize_args,
    transfer_owner_key,
    unbind_call,
)
from .authz import required_scopes
from .policy import PolicyViolation
from .scopes import SCOPE_READ, SCOPE_WRITE
from .sync_state import SyncStates, signature

COPY_TOOLS = ("copy_file", "copy_status", "copy_cancel", "copy_resume")
MAX_RUNNING = 4
MAX_FILES = 20000
"""The most files and folders one folder copy may hold."""
MAX_PROBLEMS_SHOWN = 20
DIRECT_POLL_SECONDS = 1.0  # how often the gateway follows (and re-authorizes) a direct transfer
DIRECT_STALL_SECONDS = 15.0  # no progress for this long: fall back to the relay
GATEWAY_ONLY_TOOLS = frozenset({"direct_abort"})  # calls the gateway makes on its own authority (CopyJobs._gateway_call)
MAX_CHANGES_SHOWN = 200
CONFLICT_POLICIES = ("skip", "newer", "source", "destination", "both")
KEEP_FINISHED_SECONDS = 3600
MAX_JOBS = 500


# ------------------------------------------------------------------ callers and authorized calls


@dataclass(frozen=True)
class Caller:
    """Who a call is for, and what they may do: ``allows(device, scope)``."""

    client: str
    allows: Callable[[str, str], bool]
    listener: str = "gateway"
    sees_all_jobs: bool = False  # every copy of its own account, whichever client started it
    account: str = ADMIN  # device names are this account's (ownership.py)
    context: Mapping[str, Any] = field(default_factory=dict)  # added to every audit event of its calls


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

    context = {**caller.context, **context}
    started = time.monotonic()
    request_id = uuid.uuid4().hex[:16]
    common = {"request_id": request_id, "tool": tool, "device": device, "client": caller.client,
              "account": caller.account, **context}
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
        router.check(device, tool, needs, account=caller.account)
    except AuthorizationError as exc:
        _quiet(audit, "denied", **common, reason=str(exc))
        raise CallFailed(str(exc), "denied") from exc
    except _device_errors() as exc:
        _quiet(audit, "failed", **common, reason=str(exc))
        raise CallFailed(str(exc), "unavailable") from exc
    call = CallAudit(audit, request_id, tool, caller.client, device=device, scopes=tuple(needs),
                     transfer_owner=upload_owner or transfer_owner_key(caller.listener, caller.client),
                     account=caller.account)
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
    action: str = "copy"  # copy, update, delete or rename (sync); skipped entries keep the reason in error
    is_dir: bool = False
    transport: str | None = None  # direct_lan, direct_tailscale or relay, once bytes moved
    fallback: str = ""  # why a direct attempt fell back to the relay
    from_device: str | None = None  # two-way sync: per item; otherwise the job's source and destination
    to_device: str | None = None
    group: int = 0  # steps of one conflict resolution: a failed step stops the ones after it


SYNC_ACTIONS = ("copy", "update", "delete")
_IGNORED = (".contextbridge-trash",)  # the device's own trash, never copied, compared or deleted


def _ignored(name: str) -> bool:
    return name in _IGNORED or name.endswith(".cbpart")


@dataclass
class CopyJob:
    job_id: str
    client: str
    account: str  # both devices are this account's: a copy between two accounts cannot be expressed
    source_device: str
    source_path: str
    destination_device: str
    destination_path: str
    overwrite: bool
    recursive: bool = False
    mode: str = "copy"  # copy, or sync (make the destination folder match the source folder)
    delete_extra: bool = False
    overwrite_newer: bool = False
    dry_run: bool = False
    verify: bool = False
    direction: str = "one_way"  # sync: one_way, or two_way (changes go both ways)
    on_conflict: str = "skip"  # two-way: skip, newer, source, destination or both (keep both versions)
    propagate_deletes: bool = False  # two-way: a file deleted on one side since the last sync is deleted on the other
    source_folders: list[str] = field(default_factory=list, repr=False)  # two-way: folders to create at the source
    plan: dict[str, int] = field(default_factory=dict)
    planned: bool = False
    incremental: bool = False  # the plan used the record of the last sync of this pair
    sync_key: str | None = field(default=None, repr=False)
    source_root: str = field(default="", repr=False)
    source_signatures: dict[str, Any] = field(default_factory=dict, repr=False)
    known: dict[str, Any] = field(default_factory=dict, repr=False)  # unchanged files: their SHA-256, if known
    previous: dict[str, Any] = field(default_factory=dict, repr=False)
    listener: str = "gateway"
    kind: str = ""  # "file", "directory" or "sync", once the source has been looked at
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
        if self.mode == "sync":
            out.update({
                "delete_extra": self.delete_extra, "overwrite_newer": self.overwrite_newer, "dry_run": self.dry_run,
                "verify": self.verify, "incremental": self.incremental, "direction": self.direction,
                **({"on_conflict": self.on_conflict, "propagate_deletes": self.propagate_deletes}
                   if self.direction == "two_way" else {}),
                "plan": dict(self.plan) if self.planned else None,
            })
            if self.dry_run and self.planned:
                out["changes"] = [
                    {"path": i.rel, "action": i.action if i.state != "skipped" else "skip", "reason": i.error or None}
                    for i in self.items
                ][:MAX_CHANGES_SHOWN]
        if self.kind in ("directory", "sync"):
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
            out.update({"sha256": item.sha256, "restarted": item.restarted, "replaced": item.replaced,
                        "transport": item.transport, **({"fallback": item.fallback} if item.fallback else {})})
        if self.kind in ("directory", "sync"):
            used: dict[str, int] = {}
            for i in self.items:
                if i.transport:
                    used[i.transport] = used.get(i.transport, 0) + 1
            out["transports"] = used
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

    def __init__(self, router: Any, audit: ComputerAuditLog, sync_states: SyncStates | None = None) -> None:
        self.router = router
        self.audit = audit
        self.sync_states = sync_states if sync_states is not None else SyncStates()
        self._jobs: dict[str, CopyJob] = {}
        self._slots: dict[str, asyncio.Semaphore] = {}  # each account runs MAX_RUNNING copies of its own

    # ---------------------------------------------------------- queries

    def _prune(self) -> None:
        now = time.time()
        for job_id, job in list(self._jobs.items()):
            if job.finished and job.state in ("completed", "cancelled") and now - job.finished > KEEP_FINISHED_SECONDS:
                del self._jobs[job_id]

    @staticmethod
    def _sees(caller: Caller, job: CopyJob) -> bool:
        return job.account == caller.account and (
            caller.sees_all_jobs or (job.client, job.listener) == (caller.client, caller.listener)
        )

    def get(self, caller: Caller, job_id: str) -> CopyJob:
        job = self._jobs.get(str(job_id))
        if job is None or not self._sees(caller, job):
            raise CopyError(f"No copy {job_id!r}; copy_file returns the job id.")
        return job

    def list(self, caller: Caller) -> list[CopyJob]:
        self._prune()
        jobs = [j for j in self._jobs.values() if self._sees(caller, j)]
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
        mode: str = "copy",
        delete_extra: bool = False,
        overwrite_newer: bool = False,
        dry_run: bool = False,
        verify: bool = False,
        direction: str = "one_way",
        on_conflict: str = "skip",
        propagate_deletes: bool = False,
    ) -> CopyJob:
        if mode not in ("copy", "sync"):
            raise CopyError("mode must be 'copy' or 'sync'.")
        if direction not in ("one_way", "two_way"):
            raise CopyError("direction must be 'one_way' or 'two_way'.")
        if on_conflict not in CONFLICT_POLICIES:
            raise CopyError(f"on_conflict must be one of {', '.join(CONFLICT_POLICIES)}.")
        if direction == "two_way":
            if delete_extra or overwrite_newer:
                raise CopyError(
                    "Two-way sync uses propagate_deletes and on_conflict instead of delete_extra and overwrite_newer."
                )
            for device in {source_device, destination_device}:
                if not (caller.allows(device, SCOPE_READ) and caller.allows(device, SCOPE_WRITE)):
                    raise CopyError(f"Two-way sync reads and writes both sides: not authorized for both on '{device}'.")
        if not source_path or not destination_path:
            raise CopyError("Both source_path and destination_path are required.")
        if source_device == destination_device and source_path == destination_path:
            raise CopyError("The source and the destination are the same file.")
        if not caller.allows(source_device, SCOPE_READ):
            raise CopyError(f"Not authorized to read files on device '{source_device}'.")
        if not caller.allows(destination_device, SCOPE_WRITE):
            raise CopyError(f"Not authorized to write files on device '{destination_device}'.")
        if mode == "sync" and not caller.allows(destination_device, SCOPE_READ):
            raise CopyError(f"Syncing needs to read the destination too: not authorized to read on '{destination_device}'.")
        self._prune()
        mine = [j for j in self._jobs.values() if j.account == caller.account]
        if len(mine) >= MAX_JOBS:
            finished = sorted((j for j in mine if j.finished), key=lambda j: j.finished or 0)
            if not finished:
                raise CopyError("Too many copies are running; wait for some to finish.")
            del self._jobs[finished[0].job_id]
        job = CopyJob(
            job_id=secrets.token_hex(8), client=caller.client, account=caller.account, source_device=source_device, source_path=source_path,
            destination_device=destination_device, destination_path=destination_path, overwrite=bool(overwrite),
            recursive=bool(recursive) or mode == "sync", mode=mode, delete_extra=bool(delete_extra),
            overwrite_newer=bool(overwrite_newer), dry_run=bool(dry_run), verify=bool(verify), source=source,
            direction=direction, on_conflict=on_conflict, propagate_deletes=bool(propagate_deletes), listener=caller.listener,
        )
        self._jobs[job.job_id] = job
        _quiet(
            self.audit, "sync_started" if mode == "sync" else "copy_started", job=job.job_id, client=caller.client,
            listener=caller.listener, source_device=source_device, source_path=source_path,
            destination_device=destination_device, destination_path=destination_path, overwrite=job.overwrite,
            recursive=job.recursive, delete_extra=job.delete_extra if mode == "sync" else None,
            overwrite_newer=job.overwrite_newer if mode == "sync" else None, dry_run=job.dry_run if mode == "sync" else None,
            direction=direction if mode == "sync" else None,
            on_conflict=on_conflict if direction == "two_way" else None,
            propagate_deletes=job.propagate_deletes if direction == "two_way" else None,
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

    def stop_device(self, device: str, account: str) -> None:
        """End every copy and sync of ``account`` that involves ``device``, for good: it is leaving that account."""
        for job in self._jobs.values():
            if job.account != account or device not in (job.source_device, job.destination_device):
                continue
            if job.state in ("completed", "cancelled"):
                continue
            job.cancel_requested = True  # a running one stops at its next step; every call to the device is refused
            if job.finished:
                self._finish(job, "cancelled", f"{device} no longer belongs to this account.")

    async def wait(self, job: CopyJob, seconds: float) -> CopyJob:
        if seconds > 0 and not job.finished:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(job.done.wait()), timeout=min(seconds, 120))
        return job

    # ---------------------------------------------------------- running

    def _launch(self, job: CopyJob) -> None:
        self._slots.setdefault(job.account, asyncio.Semaphore(MAX_RUNNING))
        job.task = asyncio.get_running_loop().create_task(self._run(job))

    def _finish(self, job: CopyJob, state: str, error: str = "") -> None:
        job.state, job.error, job.finished, job.current = state, error, time.time(), ""
        prefix = "sync" if job.mode == "sync" else "copy"
        event = f"{prefix}_" + {"completed": "completed", "cancelled": "cancelled"}.get(state, "failed")
        single = job.items[0] if job.kind == "file" and job.items else None
        files = (
            {"files": len(job.items), "files_done": job._count("done"), "files_skipped": job._count("skipped"),
             "files_failed": job._count("failed")} if job.kind in ("directory", "sync") else {}
        )
        if job.mode == "sync" and job.planned:
            files.update({f"plan_{k}": v for k, v in job.plan.items()})
            files["dry_run"] = job.dry_run
        _quiet(
            self.audit, event, job=job.job_id, client=job.client, bytes=job.bytes_done, size=job.size,
            sha256=single.sha256 if single and state == "completed" else None, reason=error[:300] or None,
            resumable=job.resumable if state == "failed" else None, **files,
        )
        job.done.set()

    async def _caller(self, job: CopyJob) -> Caller:
        caller = await job.source() if job.source is not None else None
        if caller is None or caller.account != job.account:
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
                self.router, self.audit, who, item.to_device or job.destination_device, "upload_cancel",
                {"transfer_id": tid}, job=job.job_id, upload_owner=transfer_owner_key(job.listener, job.client, job.job_id),
            )

    async def _discard_all(self, job: CopyJob, caller: Caller | None = None) -> None:
        for item in job.items:
            if item.state == "pending":
                await self._discard(job, item, caller)

    async def _run(self, job: CopyJob) -> None:
        try:
            async with self._slots[job.account]:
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
        if job.mode == "sync":
            await self._sync(job)
            return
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

    async def _walk(self, job: CopyJob, device: str, path: str) -> tuple[str, dict, dict, dict]:
        """A folder's contents, listed level by level: (resolved root, files, folders, others), keyed by name parts.

        The device's policy decides what is listed: hidden and denied entries never appear. The device's
        trash and upload staging files are left out.
        """
        root = await self._call(job, device, "list_directory", {"path": path, "depth": 1})
        top = str(root["path"])
        queue: list[tuple[str, tuple[str, ...], dict[str, Any]]] = [(top, (), root)]
        files: dict[tuple[str, ...], dict[str, Any]] = {}
        folders: dict[tuple[str, ...], dict[str, Any]] = {}
        others: dict[tuple[str, ...], dict[str, Any]] = {}
        while queue:
            folder, rel, listed = queue.pop(0)
            if listed.get("truncated"):
                raise CallFailed(
                    f"{folder} holds more entries than {device} lists at once; work on its subfolders separately.",
                    "denied",
                )
            for entry in sorted(listed.get("entries", []), key=lambda e: str(e.get("path", ""))):
                name = str(entry.get("path", ""))
                if not name or "/" in name or "\\" in name or _ignored(name):
                    continue
                parts = (*rel, name)
                full = _join(folder, [name])
                record = {"path": full, "size": entry.get("size"), "modified": entry.get("modified"), "type": entry.get("type")}
                if entry.get("type") == "directory":
                    folders[parts] = record
                    queue.append((full, parts, await self._call(job, device, "list_directory", {"path": full, "depth": 1})))
                elif entry.get("type") == "file":
                    files[parts] = record
                else:
                    others[parts] = record
                if len(files) + len(folders) + len(others) > MAX_FILES:
                    raise CallFailed(f"{path} holds more than {MAX_FILES} files and folders; work on it in parts.", "denied")
            if job.cancel_requested:
                raise _Cancelled
        return top, files, folders, others

    async def _scan(self, job: CopyJob) -> None:
        """List the source folder into the files and folders to copy."""
        job.state = "scanning"
        _, files, folders, others = await self._walk(job, job.source_device, job.source_path)
        items = [
            FileItem(rec["path"], _join(job.destination_path, list(parts)), "/".join(parts), size=rec["size"])
            for parts, rec in files.items()
        ] + [
            FileItem(rec["path"], _join(job.destination_path, list(parts)), "/".join(parts), state="skipped",
                     error=f"{rec['type']}: not copied")
            for parts, rec in others.items()
        ]
        if len(items) + len(folders) > MAX_FILES:
            raise CallFailed(f"{job.source_path} holds more than {MAX_FILES} files and folders; copy it in parts.", "denied")
        job.items = sorted(items, key=lambda i: i.rel)
        job.folders = [job.destination_path, *(_join(job.destination_path, list(p)) for p in sorted(folders))]
        job.state = "running"

    # ---------------------------------------------------------- sync

    def _sync_key(self, job: CopyJob, source_root: str, destination_root: str) -> str:
        """The record of this pair of folders, by the devices' permanent ids rather than their names."""
        key = getattr(self.router, "device_key", lambda device, account: device)
        # A user's record is also theirs alone: a device they pass on takes no sync history with it.
        whose = "" if job.account == ADMIN else f"{job.account}/"
        return SyncStates.key(
            whose + key(job.source_device, job.account), source_root,
            whose + key(job.destination_device, job.account), destination_root,
        )

    async def _plan(self, job: CopyJob) -> None:
        """Compare the two folders and decide, file by file, what a sync does."""
        job.state = "scanning"
        src_info = await self._call(job, job.source_device, "get_file_info", {"path": job.source_path})
        if src_info.get("type") != "directory":
            raise CallFailed(f"{job.source_path} is not a folder; sync works on folders (use copy_file for a file).", "denied")
        src_root, src_files, src_dirs, src_others = await self._walk(job, job.source_device, job.source_path)
        dst_files: dict = {}
        dst_dirs: dict = {}
        dst_others: dict = {}
        try:
            dst_info = await self._call(job, job.destination_device, "get_file_info", {"path": job.destination_path})
        except CallFailed as exc:
            if "No such file" not in str(exc):  # a remote device's own error also counts as "unavailable"
                raise
            dst_info = None
        previous: dict[str, Any] = {}
        job.source_root = src_root
        if dst_info is not None:
            if dst_info.get("type") != "directory":
                raise CallFailed(f"{job.destination_path} exists and is not a folder.", "denied")
            dst_root = str(dst_info.get("path", ""))
            job.sync_key = self._sync_key(job, src_root, dst_root)
            if not job.verify:
                previous = self.sync_states.load(job.sync_key)
            if job.source_device == job.destination_device and (
                _within(dst_root, src_root) or _within(src_root, dst_root)
            ):
                raise CallFailed("The source and destination folders overlap; sync needs two separate folders.", "denied")
            _, dst_files, dst_dirs, dst_others = await self._walk(job, job.destination_device, job.destination_path)
        counts = dict.fromkeys(
            ("new", "changed", "unchanged", "newer_kept", "conflicts", "extra", "extra_kept", "quick", "hashed"), 0,
        )
        items: list[FileItem] = []
        job.previous, job.incremental = previous, bool(previous)
        job.source_signatures = {"/".join(parts): list(signature(rec)) for parts, rec in src_files.items()}
        job.known = {}

        async def same_contents(rec: dict[str, Any], there: dict[str, Any], rel: str) -> bool:
            if rec["size"] != there["size"]:
                return False
            counts["hashed"] += 1
            a = await self._call(job, job.source_device, "file_checksum", {"path": rec["path"]})
            b = await self._call(job, job.destination_device, "file_checksum", {"path": there["path"]})
            if a["sha256"] == b["sha256"]:
                job.known[rel] = a["sha256"]
                return True
            return False

        def dest(parts: tuple[str, ...]) -> str:
            return _join(job.destination_path, list(parts))

        for parts, rec in sorted(src_files.items()):
            shown = "/".join(parts)
            if parts in dst_dirs or parts in dst_others:
                counts["conflicts"] += 1
                items.append(FileItem(rec["path"], dest(parts), shown, state="skipped",
                                      error="a folder or link with this name is at the destination"))
                continue
            if parts not in dst_files:
                counts["new"] += 1
                items.append(FileItem(rec["path"], dest(parts), shown, size=rec["size"], action="copy"))
                continue
            there = dst_files[parts]
            last = previous.get(shown)
            if last is not None:  # incremental: what changed since the last sync, side by side
                src_moved = list(signature(rec)) != list(last["src"])
                dst_moved = list(signature(there)) != list(last["dst"])
                if not src_moved and not dst_moved:
                    counts["unchanged"] += 1
                    counts["quick"] += 1
                    job.known[shown] = last.get("sha256")
                    continue
                if await same_contents(rec, there, shown):  # touched, but the same bytes on both sides
                    counts["unchanged"] += 1
                    continue
                if dst_moved and not job.overwrite_newer:
                    if src_moved:
                        counts["conflicts"] += 1
                        reason = "changed on both sides since the last sync; not replaced"
                    else:
                        counts["newer_kept"] += 1
                        reason = "changed at the destination since the last sync; not replaced"
                    items.append(FileItem(rec["path"], dest(parts), shown, state="skipped", error=reason))
                    continue
                counts["changed"] += 1
                items.append(FileItem(rec["path"], dest(parts), shown, size=rec["size"], action="update"))
                continue
            if await same_contents(rec, there, shown):
                counts["unchanged"] += 1
                continue
            newer = str(there.get("modified") or "") > str(rec.get("modified") or "")
            if newer and not job.overwrite_newer:
                counts["newer_kept"] += 1
                items.append(FileItem(rec["path"], dest(parts), shown, state="skipped",
                                      error="changed at the destination more recently; not replaced"))
                continue
            counts["changed"] += 1
            items.append(FileItem(rec["path"], dest(parts), shown, size=rec["size"], action="update"))
        for parts, rec in sorted(src_others.items()):
            items.append(FileItem(rec["path"], dest(parts), "/".join(parts), state="skipped", error=f"{rec['type']}: not synced"))
        # What is at the destination but not in the source.
        extra_dirs = [p for p in sorted(dst_dirs) if p not in src_dirs and not (p in src_files or p in src_others)]
        top_extra = [p for p in extra_dirs if not any(p[: len(q)] == q for q in extra_dirs if len(q) < len(p))]

        def inside_extra(p: tuple[str, ...]) -> bool:
            return any(p[: len(q)] == q for q in top_extra)

        extra_files = [p for p in sorted(dst_files) if p not in src_files and not inside_extra(p)]
        extra_links = [p for p in sorted(dst_others) if p not in src_files and p not in src_others and not inside_extra(p)]
        for parts in [*top_extra, *extra_files]:
            counts["extra"] += 1
            target = (dst_dirs if parts in dst_dirs else dst_files)[parts]["path"]
            if job.delete_extra:
                items.append(FileItem("", target, "/".join(parts), action="delete", is_dir=parts in dst_dirs))
            else:
                counts["extra_kept"] += 1
        counts["extra_kept"] += len(extra_links)  # links at the destination are never deleted
        job.items = items
        job.folders = [job.destination_path, *(dest(p) for p in sorted(src_dirs))]
        job.plan, job.planned = counts, True
        job.state = "running"

    async def _sync(self, job: CopyJob) -> None:
        job.kind = "sync"
        two_way = job.direction == "two_way"
        if not job.planned:
            await (self._plan_two_way(job) if two_way else self._plan(job))
        if job.dry_run:
            job.resumable = False
            self._finish(job, "completed")
            return
        await self._make_folders(job)
        for folder in job.source_folders:
            await self._call(job, job.source_device, "create_directory", {"path": folder})
        stopped: set[int] = set()  # conflict resolutions with a step that did not happen
        for item in job.items:
            if item.state != "pending" or item.action == "delete":
                continue
            if job.cancel_requested:
                raise _Cancelled
            if item.group and item.group in stopped:
                item.state, item.error = "failed", "not done: an earlier step for this file did not happen"
                continue
            job.current = item.rel
            try:
                if item.action == "rename":
                    await self._call(
                        job, item.to_device or job.destination_device, "move_file",
                        {"source": item.source, "destination": item.destination},
                    )
                    item.state = "done"
                else:
                    await self._copy_item(job, item, skip_existing=item.action == "copy", overwrite=item.action == "update")
            except CallFailed as exc:
                if exc.kind == "unavailable":
                    raise
                item.state, item.error = "failed", str(exc)
            if item.group and item.state != "done":
                stopped.add(item.group)
        if not job._count("failed"):  # delete only once everything else is in place
            for item in job.items:
                if item.state != "pending" or item.action != "delete":
                    continue
                if job.cancel_requested:
                    raise _Cancelled
                job.current = item.rel
                try:
                    done = await self._call(
                        job, item.to_device or job.destination_device, "delete_file",
                        {"path": item.destination, "recursive": item.is_dir},
                    )
                    item.state = "done"
                    item.error = "moved to the trash" if done.get("restorable") else "deleted permanently"
                except CallFailed as exc:
                    if exc.kind == "unavailable":
                        raise
                    item.state, item.error = "failed", str(exc)
        failed = job._count("failed")
        if not failed:
            await (self._remember_two_way(job) if two_way else self._remember(job))
        if failed:
            job.resumable = True
            waiting = any(i.action == "delete" and i.state == "pending" for i in job.items)
            note = " Nothing was deleted yet." if waiting else ""
            self._finish(job, "failed", f"{failed} item{'s' if failed != 1 else ''} could not be synced; resume to try again.{note}")
        else:
            job.resumable = False
            self._finish(job, "completed")

    async def _remember(self, job: CopyJob) -> None:
        """Record what this sync left identical on both sides, for the next sync of the same pair."""
        dst_root, dst_files, _, _ = await self._walk(job, job.destination_device, job.destination_path)
        key = self._sync_key(job, job.source_root, dst_root)
        landed = {"/".join(parts): rec for parts, rec in dst_files.items()}
        copied = {i.rel: i.sha256 for i in job.items if i.state == "done" and i.action in ("copy", "update")}
        kept = {i.rel for i in job.items if i.state == "skipped"}
        files: dict[str, Any] = {}
        for rel, src_sig in job.source_signatures.items():
            if rel in kept:
                if rel in job.previous:  # a conflict stays a conflict until it is resolved
                    files[rel] = job.previous[rel]
                continue
            there = landed.get(rel)
            if there is None or (rel not in copied and rel not in job.known):
                continue
            sha = copied.get(rel) or job.known.get(rel)
            files[rel] = {"src": src_sig, "dst": list(signature(there)), "sha256": sha}
        meta = {
            "source": {"device": job.source_device, "path": job.source_root},
            "destination": {"device": job.destination_device, "path": dst_root},
            **({} if job.account == ADMIN else {"account": job.account}),
        }
        self.sync_states.save(key, meta, files)

    # ---------------------------------------------------------- two-way sync

    async def _plan_two_way(self, job: CopyJob) -> None:
        """Compare both folders with each other and with the record of their last sync, file by file.

        The record says what both sides held when they last agreed, so each side's changes since then
        are known: a change on one side goes to the other, a change on both is a conflict (resolved by
        ``on_conflict``), and a deletion on one side is passed on only with ``propagate_deletes``, and
        never over an edit made since.
        """
        job.state = "scanning"
        A, B = job.source_device, job.destination_device
        info = await self._call(job, A, "get_file_info", {"path": job.source_path})
        if info.get("type") != "directory":
            raise CallFailed(f"{job.source_path} is not a folder; sync works on folders.", "denied")
        a_root, a_files, a_dirs, a_others = await self._walk(job, A, job.source_path)
        job.source_root = a_root
        b_files: dict = {}
        b_dirs: dict = {}
        b_others: dict = {}
        previous: dict[str, Any] = {}
        previous_folders: set[str] = set()
        try:
            b_info = await self._call(job, B, "get_file_info", {"path": job.destination_path})
        except CallFailed as exc:
            if "No such file" not in str(exc):  # a remote device's own error also counts as "unavailable"
                raise
            b_info = None
        if b_info is not None:
            if b_info.get("type") != "directory":
                raise CallFailed(f"{job.destination_path} exists and is not a folder.", "denied")
            b_root = str(b_info.get("path", ""))
            if A == B and (_within(b_root, a_root) or _within(a_root, b_root)):
                raise CallFailed("The two folders overlap; sync needs two separate folders.", "denied")
            job.sync_key = self._sync_key(job, a_root, b_root)
            # Two ways, the record is what tells an edit from a deletion and a change on one side from a
            # conflict, so it is always used; verify only makes every file be compared by its contents.
            previous = self.sync_states.load(job.sync_key)
            previous_folders = self.sync_states.load_folders(job.sync_key)
            _, b_files, b_dirs, b_others = await self._walk(job, B, job.destination_path)
        counts = dict.fromkeys((
            "to_destination", "to_source", "unchanged", "quick", "hashed", "conflicts", "resolved",
            "delete_at_source", "delete_at_destination", "edits_kept", "clashes",
            "folders_deleted_at_source", "folders_deleted_at_destination", "folders_kept",
        ), 0)
        items: list[FileItem] = []
        job.previous, job.incremental, job.known = previous, bool(previous), {}
        stamp = time.strftime("%Y-%m-%d %H%M", time.gmtime())
        groups = iter(range(1, 10**9))

        def path_a(parts: tuple[str, ...]) -> str:
            return _join(job.source_path, list(parts))

        def path_b(parts: tuple[str, ...]) -> str:
            return _join(job.destination_path, list(parts))

        # Sides are "a" (the source folder) and "b" (the destination folder), never told apart by device
        # name: both folders may be on the same device.
        device_of = {"a": A, "b": B}
        path_on = {"a": path_a, "b": path_b}
        other = {"a": "b", "b": "a"}

        def copy(frm: str, parts: tuple[str, ...], rec: dict[str, Any], *, update: bool, group: int = 0,
                 source: str | None = None, target: tuple[str, ...] | None = None) -> FileItem:
            to = other[frm]
            target = target or parts
            return FileItem(
                source or rec["path"], path_on[to](target), "/".join(target), size=rec["size"],
                action="update" if update else "copy", from_device=device_of[frm], to_device=device_of[to], group=group,
            )

        async def same_contents(ra: dict[str, Any], rb: dict[str, Any], rel: str) -> bool:
            if ra["size"] != rb["size"]:
                return False
            counts["hashed"] += 1
            a = await self._call(job, A, "file_checksum", {"path": ra["path"]})
            b = await self._call(job, B, "file_checksum", {"path": rb["path"]})
            if a["sha256"] == b["sha256"]:
                job.known[rel] = a["sha256"]
                return True
            return False

        def resolve(parts: tuple[str, ...], ra: dict[str, Any], rb: dict[str, Any], why: str) -> None:
            shown = "/".join(parts)
            policy = job.on_conflict
            if policy == "skip":
                counts["conflicts"] += 1
                items.append(FileItem(ra["path"], rb["path"], shown, state="skipped", error=f"{why}; not changed"))
                return
            counts["resolved"] += 1
            if policy == "source":
                winner = "a"
            elif policy == "destination":
                winner = "b"
            else:  # newer, both: the more recently modified side (the source on a tie)
                winner = "b" if str(rb.get("modified") or "") > str(ra.get("modified") or "") else "a"
            loser = other[winner]
            win_rec, lose_rec = (ra, rb) if winner == "a" else (rb, ra)
            if policy != "both":
                items.append(copy(winner, parts, win_rec, update=True))
                return
            # Keep both: the winner keeps the name on both sides; the other version is kept, on both
            # sides, as "name (conflict from DEVICE date).ext".
            name = parts[-1]
            stem, dot, ext = name.rpartition(".") if "." in name.lstrip(".") else (name, "", "")
            conflict_name = f"{stem} (conflict from {device_of[loser]} {stamp}){dot}{ext}"
            conflict = (*parts[:-1], conflict_name)
            group = next(groups)
            items.append(FileItem(
                lose_rec["path"], path_on[loser](conflict), "/".join(conflict), action="rename",
                to_device=device_of[loser], group=group,
            ))
            items.append(copy(winner, parts, win_rec, update=False, group=group))
            items.append(copy(loser, parts, lose_rec, update=False, group=group,
                              source=path_on[loser](conflict), target=conflict))

        for parts in sorted(set(a_files) | set(b_files)):
            shown = "/".join(parts)
            ra, rb = a_files.get(parts), b_files.get(parts)
            if (ra and (parts in b_dirs or parts in b_others)) or (rb and (parts in a_dirs or parts in a_others)):
                counts["clashes"] += 1
                items.append(FileItem((ra or rb)["path"], "", shown, state="skipped",
                                      error="a file on one side and a folder or link on the other"))
                continue
            last = previous.get(shown)
            if ra and rb:
                a_moved = last is None or list(signature(ra)) != list(last["src"])
                b_moved = last is None or list(signature(rb)) != list(last["dst"])
                if last is not None and not a_moved and not b_moved and not job.verify:
                    counts["unchanged"] += 1
                    counts["quick"] += 1
                    job.known[shown] = last.get("sha256")
                    continue
                if await same_contents(ra, rb, shown):
                    counts["unchanged"] += 1
                    continue
                if last is not None and not a_moved and not b_moved:  # verify: same signatures, other bytes
                    resolve(parts, ra, rb, "differs on both sides although neither looked changed")
                    continue
                if last is not None and a_moved and not b_moved:
                    counts["to_destination"] += 1
                    items.append(copy("a", parts, ra, update=True))
                elif last is not None and b_moved and not a_moved:
                    counts["to_source"] += 1
                    items.append(copy("b", parts, rb, update=True))
                else:
                    why = "changed on both sides since the last sync" if last else "differs on both sides and was never synced"
                    resolve(parts, ra, rb, why)
                continue
            here, rec, side_sig = ("a", ra, "src") if ra else ("b", rb, "dst")
            towards = "to_destination" if here == "a" else "to_source"
            if last is None:  # new on one side
                counts[towards] += 1
                items.append(copy(here, parts, rec, update=False))
            elif list(signature(rec)) != list(last[side_sig]):  # edited here, deleted there: the edit wins
                counts["edits_kept"] += 1
                items.append(copy(here, parts, rec, update=False))
            elif job.propagate_deletes:  # unchanged here, deleted there: delete here too
                counts["delete_at_source" if here == "a" else "delete_at_destination"] += 1
                items.append(FileItem("", rec["path"], shown, action="delete", to_device=device_of[here]))
            else:  # unchanged here, deleted there, deletions not passed on: put it back
                counts[towards] += 1
                items.append(copy(here, parts, rec, update=False))
        for parts, rec in sorted({**a_others, **b_others}.items()):
            items.append(FileItem(rec["path"], "", "/".join(parts), state="skipped", error=f"{rec['type']}: not synced"))
        # Folders on one side only: deleted on the other side since the last sync (the record lists them),
        # or new. A deleted folder is deleted here too only with propagate_deletes, and only if nothing in
        # it here is new or edited since the last sync; otherwise it is kept and made again over there.
        deleted_here: dict[str, list[tuple[str, ...]]] = {"a": [], "b": []}
        for here, dirs, there_dirs, files_here, others_here in (
            ("a", a_dirs, b_dirs, a_files, a_others), ("b", b_dirs, a_dirs, b_files, b_others),
        ):
            gone = sorted((p for p in dirs if p not in there_dirs and "/".join(p) in previous_folders), key=len)
            for parts in gone:
                if any(parts[: len(q)] == q for q in deleted_here[here]):
                    continue  # inside a folder already being deleted
                if not job.propagate_deletes:
                    continue
                inside = [i for i in items if i.rel.split("/")[: len(parts)] == list(parts) and len(i.rel.split("/")) > len(parts)]
                files_inside = [p for p in files_here if p[: len(parts)] == parts and len(p) > len(parts)]
                planned_deletes = {i.rel for i in inside if i.action == "delete" and i.to_device == device_of[here]
                                   and i.state == "pending"}
                safe = (
                    all("/".join(p) in planned_deletes for p in files_inside)  # every file unchanged since the sync
                    and not any(p[: len(parts)] == parts for p in others_here)  # no links in it
                    and all("/".join(d) in previous_folders for d in dirs if d[: len(parts)] == parts)  # no new folders
                    and not any(i.state != "pending" or i.action != "delete" for i in inside)  # nothing kept or copied
                )
                if not safe:
                    counts["folders_kept"] += 1
                    continue
                deleted_here[here].append(parts)
                # One recursive delete for the folder replaces the deletes of the files in it.
                for i in inside:
                    items.remove(i)
                    counts["delete_at_source" if here == "a" else "delete_at_destination"] -= 1
                counts["folders_deleted_at_source" if here == "a" else "folders_deleted_at_destination"] += 1
                items.append(FileItem("", (path_a if here == "a" else path_b)(parts), "/".join(parts), action="delete",
                                      is_dir=True, to_device=device_of[here]))

        def under_deleted(parts: tuple[str, ...], side: str) -> bool:
            return any(parts[: len(q)] == q for q in deleted_here[side])

        job.items = items
        job.folders = [job.destination_path, *(path_b(p) for p in sorted(a_dirs)
                                               if p not in b_dirs and not under_deleted(p, "a"))]
        job.source_folders = [path_a(p) for p in sorted(b_dirs) if p not in a_dirs and not under_deleted(p, "b")]
        job.plan, job.planned = counts, True
        job.state = "running"

    async def _remember_two_way(self, job: CopyJob) -> None:
        """Record what both sides now agree on, for the next sync of the pair."""
        A, B = job.source_device, job.destination_device
        a_root, a_files, a_dirs, _ = await self._walk(job, A, job.source_path)
        b_root, b_files, b_dirs, _ = await self._walk(job, B, job.destination_path)
        key = self._sync_key(job, a_root, b_root)
        a = {"/".join(p): r for p, r in a_files.items()}
        b = {"/".join(p): r for p, r in b_files.items()}
        copied = {i.rel: i.sha256 for i in job.items if i.state == "done" and i.action in ("copy", "update")}
        kept = {i.rel for i in job.items if i.state == "skipped"}
        files: dict[str, Any] = {}
        for rel in set(a) & set(b):
            if rel in kept:
                if rel in job.previous:  # an unresolved conflict stays one
                    files[rel] = job.previous[rel]
                continue
            if rel in copied or rel in job.known:
                files[rel] = {"src": list(signature(a[rel])), "dst": list(signature(b[rel])),
                              "sha256": copied.get(rel) or job.known.get(rel)}
        meta = {"source": {"device": A, "path": a_root}, "destination": {"device": B, "path": b_root}, "direction": "two_way",
                **({} if job.account == ADMIN else {"account": job.account})}
        folders = {"/".join(p) for p in a_dirs} & {"/".join(p) for p in b_dirs}
        self.sync_states.save(key, meta, files, folders=sorted(folders))

    # ---------------------------------------------------------- direct transfers (docs/p2p-transfers.md)

    def _direct_possible(self, src: str, dst: str, account: str) -> bool:
        """Two different enrolled devices that both offer their side of a direct transfer."""
        identity = getattr(self.router, "device_identity", None)
        offers = getattr(self.router, "offers", None)
        if src == dst or identity is None or offers is None:
            return False
        if identity(src, account) is None or identity(dst, account) is None:
            return False
        # The renewal tools came with leases: an agent without them predates the hardening and is not used.
        return (all(offers(src, t, account) for t in ("direct_prepare", "direct_send", "direct_renew_source"))
                and all(offers(dst, t, account) for t in ("direct_listen", "direct_renew_receiver")))

    async def _gateway_call(self, job: CopyJob, device: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        """A call the gateway makes on its own authority, not the caller's: only ``direct_abort``.

        Stopping a transfer must work after the caller's credential is revoked (that is when it matters
        most), and it only ever reduces what happens, so it needs no caller. It is audited as the gateway's.
        """
        from fastmcp.exceptions import ToolError

        from .server import _device_errors, _invoke

        if tool not in GATEWAY_ONLY_TOOLS:
            raise CallFailed(f"'{tool}' is not a gateway operation.", "denied")
        request_id = uuid.uuid4().hex[:16]
        common = {"request_id": request_id, "tool": tool, "device": device, "client": "gateway", "job": job.job_id,
                  "on_behalf_of": job.client}
        _quiet(self.audit, "requested", listener="gateway", **common, **summarize_args(args))
        call = CallAudit(self.audit, request_id, tool, "gateway", device=device, scopes=required_scopes(tool, args),
                         account=job.account)
        binding = bind_call(call)
        try:
            result = await _invoke(self.router, device, tool, args)
        except ToolError as exc:
            _quiet(self.audit, "failed", **common, reason=str(exc)[:500])
            cause = exc.__cause__ or exc
            raise CallFailed(str(exc), "unavailable" if isinstance(cause, _device_errors()) else "failed") from exc
        finally:
            unbind_call(binding)
        _quiet(self.audit, "completed", **common, success=True)
        return result

    async def _direct_fence(self, job: CopyJob, src: str, dst: str, ticket_id: str) -> bool:
        """Stop both sides with the gateway's own authority; True only if the receiver confirms it is fenced.

        The relay may write to the upload only after this returns True. The source is stopped too, but the
        receiver's confirmation is what matters: it refuses direct writes once fenced, and relay writes
        until then.
        """
        fenced = False
        for device in (dst, src):
            try:
                result = await self._gateway_call(job, device, "direct_abort", {"ticket_id": ticket_id})
            except CallFailed:
                continue
            if device == dst:
                fenced = result.get("fenced") is True
        return fenced

    async def _try_direct(self, job: CopyJob, item: FileItem, src: str, dst: str, received: int) -> int:
        """Move the rest of ``item`` straight from ``src`` to ``dst``; returns what the receiver now holds.

        The upload session stays the one the gateway began and only the gateway commits. Each poll
        re-authorizes the caller and renews both devices' leases; without renewals they stop on their own.
        Only a connectivity failure falls back to the relay, and only after the receiver confirms it is
        fenced. Authentication, integrity and authorization failures stop the file (no relay retry); a
        revoked caller or a device that went away stops the job, as on the relay.
        """
        from .direct import OPERATION, TICKET_SECONDS, owner_digest

        s_id, s_key = self.router.device_identity(src, job.account)
        r_id, r_key = self.router.device_identity(dst, job.account)
        owner = transfer_owner_key(job.listener, job.client, job.job_id)
        ticket = {
            "ticket_id": secrets.token_hex(16), "operation": OPERATION, "expires_at": time.time() + TICKET_SECONDS - 5,
            "source": {"device_id": s_id, "public_key": s_key, "path": item.source, "size": item.size,
                       "modified_ns": item.modified_ns, "sha256": item.sha256},
            "receiver": {"device_id": r_id, "public_key": r_key, "transfer_id": item.transfer_id,
                         "owner": owner_digest(owner)},
        }
        tid = ticket["ticket_id"]
        digest = hashlib.sha256(tid.encode()).hexdigest()[:16]
        common = {"job": job.job_id, "ticket": digest, "source_device": src, "destination_device": dst, "path": item.rel or item.source}
        _quiet(self.audit, "direct_ticket_issued", **common)

        async def stop(reason: str, kind: str) -> None:
            """Fence both sides; raise unless the receiver confirmed it (then nothing may write the upload)."""
            fenced = await self._direct_fence(job, src, dst, tid)
            _quiet(self.audit, "direct_stopped", **common, reason=reason[:300], failure=kind, fenced=fenced)
            if not fenced:
                raise CallFailed(
                    f"A direct transfer to {dst} could not be confirmed stopped ({reason}); resume once it is reachable.",
                    "unavailable",
                )

        async def fall_back(reason: str) -> int:
            await stop(reason, "connectivity")
            item.fallback = reason[:300]
            _quiet(self.audit, "direct_fallback", **common, reason=item.fallback)
            status = await self._call(job, dst, "upload_status", {"transfer_id": item.transfer_id})
            return int(status["received"])

        async def refuse(reason: str, kind: str) -> int:
            await stop(reason, kind)
            _quiet(self.audit, "direct_security_failure", **common, reason=reason[:300], failure=kind)
            raise CallFailed(f"Direct transfer stopped ({kind} failure: {reason}); not retried over the relay.", "failed")

        try:
            prepared = await self._call(job, src, "direct_prepare", {"ticket": ticket})
            listening = await self._call(
                job, dst, "direct_listen", {"ticket": ticket, "source_certificate": prepared["certificate"]},
            )
            if not listening.get("endpoints"):
                return await fall_back(str(listening.get("reason") or "the receiver has no allowed address"))
            started = await self._call(job, src, "direct_send", {
                "ticket_id": tid, "endpoints": listening["endpoints"], "receiver_certificate": listening["certificate"],
            })
            if started.get("started") is not True:
                return await fall_back(str(started.get("reason") or "the source could not use the receiver's addresses"))
        except CallFailed as exc:
            await stop(f"setup: {exc}", exc.kind)
            if exc.kind in ("denied", "unavailable"):
                raise
            return await refuse(f"setup: {exc}", "authorization")
        last, moved_at = received, time.monotonic()
        while True:
            if job.cancel_requested:
                await self._direct_fence(job, src, dst, tid)
                raise _Cancelled
            await asyncio.sleep(DIRECT_POLL_SECONDS)
            try:
                # Each call re-checks the caller; the renewals are what keep both devices going.
                status = await self._call(job, dst, "upload_status", {"transfer_id": item.transfer_id})
                receiver = await self._call(job, dst, "direct_renew_receiver", {"ticket_id": tid})
                sender = await self._call(job, src, "direct_renew_source", {"ticket_id": tid})
            except CallFailed as exc:
                _quiet(self.audit, "direct_aborted", **common, reason=str(exc)[:300])
                await stop(f"progress: {exc}", exc.kind)
                if exc.kind in ("denied", "unavailable"):
                    raise
                return await fall_back(f"progress: {exc}")
            received = int(status["received"])
            item.bytes_done = received
            if received > last:
                last, moved_at = received, time.monotonic()
            if sender.get("transport"):
                item.transport = sender["transport"]  # shown while it runs; a fallback sets "relay"
            if sender.get("state") == "done" and receiver.get("state") == "done" and received >= item.size:
                item.transport = sender.get("transport") or "direct_lan"
                _quiet(self.audit, "direct_completed", **common, transport=item.transport, bytes=received)
                return received
            ended = [side for side in (receiver, sender) if side.get("state") in ("failed", "aborted", "unknown")]
            if ended:
                # The receiver's account comes first: it is the side that verifies what arrives.
                kinds = [side.get("failure") or "connectivity" for side in ended]
                reason = "; ".join(f"{side.get('role', '?')}: {side.get('error') or side.get('state')}" for side in ended)
                serious = [k for k in kinds if k != "connectivity"]
                if serious:
                    return await refuse(reason, serious[0])
                return await fall_back(reason)
            if time.monotonic() - moved_at > DIRECT_STALL_SECONDS:
                return await fall_back("no progress")

    async def _make_folders(self, job: CopyJob) -> None:
        made = await self._call(job, job.destination_device, "create_directory", {"path": job.folders[0]})
        if job.source_device == job.destination_device:
            src = await self._call(job, job.source_device, "get_file_info", {"path": job.source_path})
            if _within(str(made.get("path", "")), str(src.get("path", ""))):
                raise CallFailed("A folder cannot be copied into itself.", "denied")
        for folder in job.folders[1:]:
            await self._call(job, job.destination_device, "create_directory", {"path": folder})

    async def _copy_item(
        self, job: CopyJob, item: FileItem, *, skip_existing: bool, overwrite: bool | None = None
    ) -> None:
        src, dst = item.from_device or job.source_device, item.to_device or job.destination_device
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
                    {"path": item.destination, "size": item.size, "sha256": item.sha256,
                     "overwrite": job.overwrite if overwrite is None else overwrite},
                )
            except CallFailed as exc:
                if skip_existing and "already exists" in str(exc):
                    item.state, item.error = "skipped", "already exists"
                    return
                raise
            item.transfer_id, received, chunk = str(begun["transfer_id"]), 0, int(begun["chunk_size"])
        item.bytes_done = received
        job.started_bytes = job.bytes_done if job.started_bytes == 0 or job.kind == "file" else job.started_bytes
        if received < item.size and self._direct_possible(src, dst, job.account):
            received = await self._try_direct(job, item, src, dst, received)
        if received < item.size:
            item.transport = "relay"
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
