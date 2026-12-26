"""Starting, watching, cancelling and verifying a disk backup (docs/disk-backup-design.md, milestone S3; Windows).

The agent has no administrator rights and makes no backup itself. ``backup_create`` hands one word to the
privileged helper's scheduled task (``scripts/backup-helper.ps1``, D8), which checks everything again against
a policy only an administrator can change, and runs ``wbadmin``. The job belongs to the device: it goes on
when the gateway or the agent restarts, and the helper's records say how it ended.

``backup_plan`` offers a ``plan_id`` when nothing stands in the way. It can be used once, within ten minutes,
and only while a new plan finds the same disks laid out the same way. The job has the plan's ID, so the
gateway knows which job to stop before the device has answered (:mod:`.backup_watch`).
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import backup, hardware
from .audit import mark_started
from .backup import BackupError
from .policy import ComputerPolicy, PolicyViolation, backup_helper_path

TASK_NAME = "ContextBridge Backup Helper"
PLAN_SECONDS = 600
MAX_PLANS = 20
MAX_JOBS = 20
START_WAIT_SECONDS = 20.0
CANCEL_WAIT_SECONDS = 10.0
POLL_SECONDS = 0.5
# The helper writes to a running job's record every few seconds, except for up to about seven minutes while
# it waits for Windows to stop one.
STALE_SECONDS = 900
FINISHED = frozenset({"succeeded", "failed", "cancelled"})
_ID = re.compile(r"(?:plan|job)_([0-9a-f]{32})")
_RECORD = re.compile(r"([0-9a-f]{32})\.json")
_FIELDS = ("kind", "state", "phase", "volume_percent", "percent", "source", "repository", "started_at", "updated_at", "finished_at",
           "error_code", "error", "exit_code")

_RUN_TASK = (
    "$service = New-Object -ComObject Schedule.Service; $service.Connect(); "
    f"[void]$service.GetFolder('\\').GetTask('{TASK_NAME}').Run($env:CB_BACKUP_REQUEST); 'true'"
)


def job_for_plan(plan_id: Any) -> str | None:
    """The ID of the job a plan becomes, or None if ``plan_id`` is not one."""
    match = _ID.fullmatch(plan_id) if isinstance(plan_id, str) else None
    return f"job_{match.group(1)}" if match and plan_id.startswith("plan_") else None


def _hex(job_id: str) -> str:
    match = _ID.fullmatch(job_id) if job_id.startswith("job_") else None
    if match is None:
        raise BackupError("job_id must be one that backup_create returned")
    return match.group(1)


def _read(path: Path) -> dict[str, Any] | None:
    """One job's record. The helper writes it in place, so a half-written one is read again."""
    for _ in range(3):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            time.sleep(0.1)
            continue
        return record if isinstance(record, dict) else None
    return None


def _public(job: str, record: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {"job_id": f"job_{job}", **{k: record.get(k) for k in _FIELDS}}
    result["note"] = None
    if result["state"] == "running":
        try:
            written = datetime.strptime(str(result["updated_at"]), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            silent = (datetime.now(timezone.utc) - written).total_seconds()
        except ValueError:
            silent = STALE_SECONDS + 1
        if silent > STALE_SECONDS:
            result["state"] = "unknown"
            result["note"] = "The helper stopped reporting, so the job was probably cut off. Do not count on it."
    elif result["state"] == "succeeded":
        result["note"] = (
            "The image is what it was when the backup was made. Only a restore shows that it works."
            if result["kind"] == "verify" else "Windows finished the image. Only a restore shows that it works.")
    return result


class BackupJobs:
    """The plans one agent offered, and the helper's jobs."""

    def __init__(self, policy: ComputerPolicy, folder: Path | None = None) -> None:
        self.policy = policy
        self.state = (folder or backup_helper_path()) / "state"
        self._plans: dict[str, tuple[float, str, str, str]] = {}
        self._lock = threading.Lock()

    def plan(self, source: str, repository: str) -> dict[str, Any]:
        result, fingerprint = backup.examine(self.policy, source, repository)
        plan_id = None
        if result["ready"] and self.policy.backup.create:
            plan = secrets.token_hex(16)
            plan_id = f"plan_{plan}"
            now = time.monotonic()
            with self._lock:
                self._plans = {k: v for k, v in self._plans.items() if v[0] > now}
                while len(self._plans) >= MAX_PLANS:
                    self._plans.pop(next(iter(self._plans)))
                self._plans[plan] = (now + PLAN_SECONDS, source, result["repository"], fingerprint)
        return {**result, "plan_id": plan_id}

    def create(self, plan_id: str) -> dict[str, Any]:
        job_id = job_for_plan(plan_id)
        if not self.policy.backup.create:
            raise PolicyViolation("backup.create is off on this computer")
        with self._lock:
            offered = self._plans.pop(_hex(job_id), None) if job_id else None
        if offered is None or offered[0] <= time.monotonic():
            raise BackupError("no such plan: it expired or was used already. Run backup_plan again")
        _, source, repository, fingerprint = offered
        result, now = backup.examine(self.policy, source, repository)
        if not result["ready"]:
            raise BackupError("nothing was started: " + " ".join(b["detail"] for b in result["blockers"]))
        if now != fingerprint:
            raise BackupError("nothing was started: the disks changed since the plan was made. Run backup_plan again")
        job = _hex(job_id)
        mark_started(job_id=job_id, source=source, repository=repository)
        # Checked above: the repository is WindowsImageBackup at the top of a drive.
        return self._start(job, "backup", f"start.{job}.{source}.{repository[0].upper()}", source, repository)

    def verify(self, repository: str) -> dict[str, Any]:
        if not self.policy.backup.create:
            raise PolicyViolation("backup.create is off on this computer")
        wanted = repository.strip().casefold()
        target = next((str(r) for r in self.policy.backup.repositories if str(r).casefold() == wanted), None)
        if target is None:
            raise PolicyViolation("that repository is not listed in backup.repositories on this computer")
        job = secrets.token_hex(16)
        mark_started(job_id=f"job_{job}", repository=target)
        return self._start(job, "verify", f"verify.{job}.{target[0].upper()}", None, target)

    def _start(self, job: str, kind: str, word: str, source: str | None, repository: str) -> dict[str, Any]:
        self._request(word)
        found = self._wait(job, START_WAIT_SECONDS, lambda record: True)
        if found is None:
            return {
                "job_id": f"job_{job}", **dict.fromkeys(_FIELDS), "kind": kind, "state": "starting", "source": source,
                "repository": repository, "note": "The helper has not reported yet. Check backup_status in a minute.",
            }
        return _public(job, found)

    def status(self, job_id: str | None = None) -> dict[str, Any]:
        mark_started()
        if job_id is not None:
            job = _hex(job_id)
            found = _read(self.state / f"{job}.json")
            if found is None:
                raise BackupError("there is no record of that job. If it was started a moment ago, try again shortly")
            return {"jobs": [_public(job, found)], "count": 1}
        jobs = []
        try:
            names = [m.group(1) for p in self.state.iterdir() if (m := _RECORD.fullmatch(p.name))]
        except FileNotFoundError:
            names = []
        except OSError as exc:
            raise BackupError(f"could not read the backup helper's records: {exc.strerror or exc}") from exc
        for name in names:
            found = _read(self.state / f"{name}.json")
            if found is not None:
                jobs.append(_public(name, found))
        jobs.sort(key=lambda j: str(j["started_at"]), reverse=True)
        return {"jobs": jobs[:MAX_JOBS], "count": len(jobs)}

    def cancel(self, job_id: str) -> dict[str, Any]:
        job = _hex(job_id)
        found = _read(self.state / f"{job}.json")
        if found is None:
            raise BackupError("there is no record of that job. If it was started a moment ago, try again shortly")
        mark_started(job_id=job_id)
        if found.get("state") in FINISHED:
            return _public(job, found)
        self._request(f"cancel.{job}")
        found = self._wait(job, CANCEL_WAIT_SECONDS, lambda record: record.get("state") in FINISHED) or found
        result = _public(job, found)
        if result["state"] not in FINISHED:
            result["note"] = "Asked to stop. Windows can take a few minutes; check backup_status."
        return result

    def _request(self, word: str) -> None:
        try:
            hardware._powershell(self.policy, _RUN_TASK, {"CB_BACKUP_REQUEST": word})
        except hardware.HardwareError as exc:
            raise BackupError(f"could not start the backup helper: {exc}") from exc

    def _wait(self, job: str, seconds: float, done: Any) -> dict[str, Any] | None:
        """The job's record once ``done`` accepts it, or whatever it is after ``seconds``."""
        deadline = time.monotonic() + seconds
        while True:
            found = _read(self.state / f"{job}.json")
            if (found is not None and done(found)) or time.monotonic() >= deadline:
                return found
            time.sleep(POLL_SECONDS)
