"""Stops a backup when the assistant that started it loses its access (docs/disk-backup-design.md, D5).

A backup runs on the device and needs no gateway, so revoking an assistant does not reach it by itself. The
gateway therefore notes who started each job, before asking the device to start it, and looks every few
seconds whether that client may still make backups there. If not, it cancels the job on its own authority,
and keeps trying until the device says the job has ended: at the next connection, when the device is offline
now, and after a restart of the gateway, since the notes are kept in a private file.

What counts is whether the client still holds ``backup:create`` on the device through any sign-in, not
whether the token that started the job is still valid: tokens last an hour and a backup can take longer.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .audit import CallAudit
from .backup_jobs import FINISHED, job_for_plan
from .copyjobs import CallFailed, gateway_call
from .policy import PolicyViolation
from .scopes import SCOPE_BACKUP_CREATE

POLL_SECONDS = 5.0
STATUS_SECONDS = 300.0  # how often a job that may go on is looked up, to note how it ended
RETRY_SECONDS = 60.0  # how often a job that must stop is cancelled again
UNKNOWN_SECONDS = 900.0  # a job the device has no record of after this long never started
KEEP_SECONDS = 26 * 3600.0  # the helper ends every job after 24 hours

Holds = Callable[[str, str, str], bool]
"""``holds(client, device, scope)``: whether the client may still use the scope on the device."""


class BackupWatch:
    def __init__(self, router: Any, audit: Any, path: str | Path | None = None) -> None:
        self.router = router
        self.audit = audit
        self.path = Path(path) if path else None
        # Per listener whose clients can lose access. The local listener's token cannot, while the gateway runs.
        self.holds: dict[str, Holds] = {}
        self._next: dict[str, float] = {}
        self._problem: str | None = None
        self.jobs: dict[str, dict[str, Any]] = self._load()

    def _load(self) -> dict[str, dict[str, Any]]:
        if self.path is None:
            return {}
        try:
            jobs = json.loads(self.path.read_text(encoding="utf-8"))["jobs"]
            return {k: v for k, v in jobs.items() if isinstance(v["at"], (int, float))
                    and all(isinstance(v[f], str) for f in ("device", "client", "listener"))}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            print(f"[computer] WARNING: unreadable {self.path}; backups already running will not stop when their "
                  f"assistant is revoked: {exc}", file=sys.stderr, flush=True)
            return {}

    def _save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "jobs": self.jobs}, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    def begin(self, device: str, args: dict[str, Any], call: CallAudit | None) -> None:
        """Note a job before the device is asked to start it. A backup nobody could stop is refused."""
        job_id = job_for_plan(args.get("plan_id"))
        if job_id is None:
            return  # the device refuses it
        if call is None or not call.client or not call.listener:
            raise PolicyViolation("a backup needs an authenticated caller")
        if job_id in self.jobs:
            return  # a plan works once; the first caller stays the one that counts
        self.jobs[job_id] = {"device": device, "client": call.client, "listener": call.listener, "at": time.time()}
        try:
            self._save()
        except OSError:
            del self.jobs[job_id]
            raise

    def _forget(self, job_id: str) -> None:
        self.jobs.pop(job_id, None)
        self._next.pop(job_id, None)
        self._save()

    def _allowed(self, job: dict[str, Any]) -> bool:
        if not self.router.device_allows(job["device"], SCOPE_BACKUP_CREATE):
            return False
        if job["listener"] == "local":
            return True
        holds = self.holds.get(job["listener"])  # none: remote access was turned off
        return holds is not None and holds(job["client"], job["device"], SCOPE_BACKUP_CREATE)

    async def sweep(self) -> None:
        """Look at every job once."""
        now = time.time()
        for job_id, job in list(self.jobs.items()):
            age = now - job["at"]
            if age > KEEP_SECONDS:
                self._forget(job_id)
                continue
            allowed = self._allowed(job)
            due = self._next.get(job_id, job["at"] + STATUS_SECONDS if allowed else 0)
            # A job that was allowed until now is stopped at once, not at its next look.
            if now < due and (allowed or job.get("stopping")):
                continue
            tool = "backup_status" if allowed else "backup_cancel"
            if not self.router.offers(job["device"], tool):
                continue
            if not allowed:
                job["stopping"] = True
            self._next[job_id] = now + (STATUS_SECONDS if allowed else RETRY_SECONDS)
            try:
                result = await gateway_call(self.router, self.audit, job["device"], tool, {"job_id": job_id},
                                            on_behalf_of=job["client"], job=job_id)
            except CallFailed as exc:
                if exc.kind == "failed" and age > UNKNOWN_SECONDS:
                    self._forget(job_id)
                continue
            found = result["jobs"][0] if allowed else result
            if found["state"] in FINISHED or found["state"] == "unknown":
                self.audit.record(
                    "backup_finished", device=job["device"], client=job["client"], job=job_id, state=found["state"],
                    source=found["source"], repository=found["repository"], reason=found["error_code"],
                )
                self._forget(job_id)

    async def run(self) -> None:
        while True:
            await asyncio.sleep(POLL_SECONDS)
            try:
                await self.sweep()
            except Exception as exc:  # noqa: BLE001 -- the watch must outlive any one bad pass
                if str(exc) != self._problem:
                    self._problem = str(exc)
                    print(f"[computer] backup watch: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            else:
                self._problem = None
