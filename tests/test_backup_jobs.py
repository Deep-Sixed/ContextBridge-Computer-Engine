"""``backup_create``, ``backup_status``, ``backup_cancel``, and stopping a revoked assistant's backup.

The privileged helper is a stand-in here: it writes the records the real one writes (test_backup_helper.py).
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import replace
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from test_computer_server import allow_scopes

from contextbridge.computer import backup, backup_jobs, backup_watch, hardware
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.authz import HostScopeDenied, host_authorize, load_host_scopes, tool_scopes
from contextbridge.computer.backup import BackupError
from contextbridge.computer.backup_jobs import BackupJobs, job_for_plan
from contextbridge.computer.backup_watch import BackupWatch
from contextbridge.computer.dispatch import BACKUP_CREATE_TOOLS, BACKUP_STATUS_TOOLS, available_tools
from contextbridge.computer.policy import BackupPolicy, PolicyError, PolicyViolation, _load_backup
from contextbridge.computer.scopes import ALL_SCOPES, LEGACY_SCOPES, SCOPE_BACKUP_CREATE, SCOPE_BACKUP_READ
from contextbridge.computer.server import build_router, create_computer_server
from contextbridge.oauth.dashboard import SCOPE_LABELS
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS, RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import OAuthStore

SOURCE = "disk_" + "1" * 24
REPOSITORY = "D:\\WindowsImageBackup"
HEX = "a" * 32
JOB = f"job_{HEX}"


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Helper:
    """What the scheduled task would do with a request."""

    def __init__(self, folder: Path) -> None:
        self.state = folder / "state"
        self.state.mkdir(parents=True)
        self.requests: list[str] = []
        self.answers = True

    def write(self, job: str, **fields) -> None:
        record = {"version": 1, "job_id": job, "state": "running", "phase": "copying", "volume_percent": 7,
                  "source": SOURCE, "repository": REPOSITORY, "started_at": now(), "updated_at": now(),
                  "finished_at": None, "error_code": None, "error": None, "exit_code": None, "process_id": 1234}
        (self.state / f"{job}.json").write_text(json.dumps({**record, **fields}))

    def run(self, policy, script, extra_env=None):
        assert "ContextBridge Backup Helper" in script
        word = extra_env["CB_BACKUP_REQUEST"]
        self.requests.append(word)
        if self.answers:
            verb, job = word.split(".")[:2]
            if verb == "start":
                self.write(job)
            elif verb == "verify":
                self.write(job, kind="verify", phase="verifying", percent=3)
            else:
                self.write(job, state="cancelled", error_code="cancelled", finished_at=now())
        return True


@pytest.fixture
def helper(tmp_path, monkeypatch):
    found = Helper(tmp_path / "helper")
    monkeypatch.setattr(hardware, "_powershell", found.run)
    monkeypatch.setattr(backup_jobs, "backup_helper_path", lambda: tmp_path / "helper")
    monkeypatch.setattr(backup_jobs, "START_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(backup_jobs, "CANCEL_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(backup_jobs, "POLL_SECONDS", 0.02)
    return found


@pytest.fixture
def disks(monkeypatch):
    """The outcome of examining the disks, which a test can change between plan and create."""
    state = {"blockers": [], "layout": "one"}

    def examine(policy, source, repository):
        return {"ready": not state["blockers"], "blockers": state["blockers"], "warnings": [],
                "repository": repository}, state["layout"]

    monkeypatch.setattr(backup, "examine", examine)
    return state


@pytest.fixture
def allowed(policy):
    return replace(policy, backup=BackupPolicy(sources=(SOURCE,), repositories=(Path(REPOSITORY),), create=True))


# -------------------------------------------------------------------------------- off unless asked for


def test_backup_create_is_a_new_scope_no_existing_grant_gains():
    assert SCOPE_BACKUP_CREATE == "backup:create" and SCOPE_BACKUP_CREATE in ALL_SCOPES
    assert SCOPE_BACKUP_CREATE not in LEGACY_SCOPES and SCOPE_BACKUP_CREATE not in load_host_scopes(None)
    said = "Copy everything on approved disks, including files hidden from assistants"
    assert SCOPE_DESCRIPTIONS[SCOPE_BACKUP_CREATE].startswith(said) and SCOPE_LABELS[SCOPE_BACKUP_CREATE][1] == said
    assert {tool_scopes(t) for t in BACKUP_STATUS_TOOLS} == {(SCOPE_BACKUP_READ,)}
    others = tuple(s for s in ALL_SCOPES if s != SCOPE_BACKUP_CREATE)
    for tool in BACKUP_CREATE_TOOLS:
        assert tool_scopes(tool) == (SCOPE_BACKUP_CREATE,)
        with pytest.raises(HostScopeDenied):
            host_authorize(tool, {}, ceiling=frozenset(ALL_SCOPES), authorized=others)
        with pytest.raises(HostScopeDenied):
            host_authorize(tool, {}, ceiling=frozenset(others), authorized=ALL_SCOPES)


def test_offered_only_where_the_owner_turned_it_on(policy, allowed, helper, disks):
    tools = BACKUP_CREATE_TOOLS | BACKUP_STATUS_TOOLS
    reading = replace(allowed, backup=replace(allowed.backup, create=False))
    assert not tools & available_tools(policy) and not tools & available_tools(reading)
    assert tools <= available_tools(allowed)
    jobs = BackupJobs(reading)
    assert jobs.plan(SOURCE, REPOSITORY)["plan_id"] is None
    with pytest.raises(PolicyViolation, match="is off"):
        jobs.create(f"plan_{HEX}")


def test_the_setting(tmp_path):
    section = {"create": True, "sources": [SOURCE], "repositories": [str(tmp_path / "images")]}
    with pytest.raises(PolicyError, match="Windows only"):
        _load_backup({"backup": section}, (), False)
    with pytest.raises(PolicyError, match="needs backup.sources"):
        _load_backup({"backup": {"create": True}}, (), True)


# ------------------------------------------------------------------------------- planning and starting


def test_a_plan_becomes_a_job_once(allowed, helper, disks):
    jobs = BackupJobs(allowed)
    plan = jobs.plan(SOURCE, REPOSITORY)["plan_id"]
    started = jobs.create(plan)
    assert started["job_id"] == job_for_plan(plan) and started["state"] == "running"
    assert helper.requests == [f"start.{plan[5:]}.{SOURCE}.D"]
    assert "process_id" not in started
    with pytest.raises(BackupError, match="used already"):
        jobs.create(plan)
    assert len(helper.requests) == 1


@pytest.mark.parametrize("plan_id", ["", "plan_x", f"job_{HEX}", f"plan_{HEX}", f"plan_{HEX}\n", f"plan_{HEX}.C"])
def test_a_plan_that_was_not_offered_starts_nothing(allowed, helper, disks, plan_id):
    with pytest.raises(BackupError, match="no such plan"):
        BackupJobs(allowed).create(plan_id)
    assert helper.requests == []


@pytest.mark.parametrize("change, message", [
    ({"layout": "two"}, "disks changed"),
    ({"blockers": [{"code": "source_missing", "detail": "It is gone."}]}, "It is gone"),
])
def test_what_changed_since_the_plan_ends_it_before_anything_is_written(allowed, helper, disks, change, message):
    jobs = BackupJobs(allowed)
    plan = jobs.plan(SOURCE, REPOSITORY)["plan_id"]
    disks.update(change)
    with pytest.raises(BackupError, match=message):
        jobs.create(plan)
    assert helper.requests == []


def test_a_plan_expires_and_a_blocked_one_has_no_id(allowed, helper, disks, monkeypatch):
    jobs = BackupJobs(allowed)
    monkeypatch.setattr(backup_jobs, "PLAN_SECONDS", -1)
    with pytest.raises(BackupError, match="expired"):
        jobs.create(jobs.plan(SOURCE, REPOSITORY)["plan_id"])
    disks["blockers"] = [{"code": "same_disk", "detail": "x"}]
    assert jobs.plan(SOURCE, REPOSITORY)["plan_id"] is None


def test_a_helper_that_does_not_answer(allowed, helper, disks, monkeypatch):
    jobs = BackupJobs(allowed)
    helper.answers = False
    assert jobs.create(jobs.plan(SOURCE, REPOSITORY)["plan_id"])["state"] == "starting"

    def fail(*args):
        raise hardware.HardwareError("The system cannot find the file specified.")

    monkeypatch.setattr(hardware, "_powershell", fail)
    with pytest.raises(BackupError, match="could not start the backup helper: The system cannot find"):
        jobs.create(jobs.plan(SOURCE, REPOSITORY)["plan_id"])


@pytest.mark.parametrize("content, code", [
    (None, "helper_missing"),
    ("{", "helper_unreadable"),
    (json.dumps({"sources": []}), "helper_unreadable"),
    (json.dumps({"sources": [], "repositories": [{"path": REPOSITORY}]}), "helper_not_approved"),
    (json.dumps({"sources": [SOURCE], "repositories": [{"path": "E:\\WindowsImageBackup"}]}), "helper_not_approved"),
    (json.dumps({"sources": [SOURCE], "repositories": [{"path": REPOSITORY}]}), None),
])
def test_a_plan_says_when_the_helper_would_refuse(tmp_path, monkeypatch, content, code):
    monkeypatch.setattr(backup, "backup_helper_path", lambda: tmp_path)
    if content is not None:
        (tmp_path / "policy.json").write_text(content)
    out = backup._Findings()
    backup._check_helper(SOURCE, Path(REPOSITORY), out)
    assert [b["code"] for b in out.blockers] == ([code] if code else [])


# --------------------------------------------------------------------------------- status and cancel


def test_status_tells_a_finished_job_from_one_that_was_cut_off(allowed, helper):
    jobs = BackupJobs(allowed)
    helper.write("1" * 32, state="succeeded", started_at="2026-12-26T01:00:00Z")
    helper.write("2" * 32, started_at="2026-12-26T02:00:00Z", updated_at="2026-12-26T02:10:00Z")
    helper.write("3" * 32, started_at="2026-12-26T03:00:00Z")
    (helper.state / "lock").touch()
    (helper.state / f"{'4' * 32}.json").write_text('{"state": "succ')  # caught halfway
    found = jobs.status()
    assert [(j["job_id"][4], j["state"]) for j in found["jobs"]] == [("3", "running"), ("2", "unknown"), ("1", "succeeded")]
    assert "restore" in found["jobs"][2]["note"] and "cut off" in found["jobs"][1]["note"]
    assert jobs.status(f"job_{'1' * 32}")["jobs"][0]["state"] == "succeeded"


@pytest.mark.parametrize("job_id", ["", "..", f"job_{HEX}/x", f"plan_{HEX}", JOB])
def test_jobs_that_are_none(allowed, helper, job_id):
    for call in (BackupJobs(allowed).status, BackupJobs(allowed).cancel):
        with pytest.raises(BackupError, match="job_id must be|no record"):
            call(job_id)
    assert helper.requests == []


def test_cancel(allowed, helper):
    jobs = BackupJobs(allowed)
    helper.write(HEX)
    assert jobs.cancel(JOB)["state"] == "cancelled"
    assert jobs.cancel(JOB)["state"] == "cancelled" and helper.requests == [f"cancel.{HEX}"]
    helper.write(HEX)
    helper.answers = False
    slow = jobs.cancel(JOB)
    assert slow["state"] == "running" and "Asked to stop" in slow["note"]


def test_verify(allowed, helper):
    jobs = BackupJobs(allowed)
    started = jobs.verify(REPOSITORY.lower())
    assert (started["kind"], started["state"], started["percent"]) == ("verify", "running", 3)
    job = started["job_id"]
    assert helper.requests == [f"verify.{job[4:]}.D"]
    helper.write(job[4:], kind="verify", state="succeeded")
    assert "what it was when" in jobs.status(job)["jobs"][0]["note"]
    helper.answers = False
    late = jobs.verify(REPOSITORY)
    assert (late["kind"], late["state"]) == ("verify", "starting")
    with pytest.raises(PolicyViolation, match="not listed"):
        jobs.verify("E:\\WindowsImageBackup")
    with pytest.raises(PolicyViolation, match="is off"):
        BackupJobs(replace(allowed, backup=replace(allowed.backup, create=False))).verify(REPOSITORY)
    assert len(helper.requests) == 2


def test_what_the_helper_recorded_of_an_image(allowed, tmp_path, monkeypatch):
    monkeypatch.setattr(backup, "backup_helper_path", lambda: tmp_path)
    (tmp_path / "state").mkdir()
    path = tmp_path / "state" / "manifest-D.json"
    repository = Path(REPOSITORY)
    assert backup._manifest(repository) is None
    found = {"version": 1, "job_id": HEX, "source": SOURCE, "repository": REPOSITORY, "computer": "PC",
             "folder": "Backup 2026-12-26 101112", "files": [{"name": "a.vhdx", "size": 5, "sha256": "x"},
             {"name": "b.vhdx", "size": 6, "sha256": "y"}], "last_verified": "2026-12-27T00:00:00Z", "problem": None}
    path.write_text(json.dumps(found))
    assert backup._manifest(repository) == {
        "job_id": JOB, "source": SOURCE, "computer": "PC", "created_at": "2026-12-26T10:11:12Z", "size_bytes": 11,
        "last_verified": "2026-12-27T00:00:00Z", "problem": None}
    assert backup._manifest(Path("D:\\Other")) is None
    folder = tmp_path / "images" / "PC" / "Backup 2026-12-26 101112"
    folder.mkdir(parents=True)
    for name in ("a.vhdx", "BackupSpecs.xml"):
        (folder / name).write_text("x")
    made = backup.datetime(2026, 12, 26, 10, 11, 12, tzinfo=backup.timezone.utc)
    assert backup._summary(repository, "PC", folder, made)[0]["last_verified"] == "2026-12-27T00:00:00Z"
    assert backup._summary(repository, "Pc", folder, made)[0]["last_verified"] == "2026-12-27T00:00:00Z"
    assert backup._summary(repository, "OTHER", folder, made)[0]["last_verified"] is None
    path.write_text(json.dumps({**found, "last_verified": None, "problem": "image_changed"}))
    assert backup._summary(repository, "PC", folder, made)[0]["status"] == "damaged"
    # Windows names the folder after the computer in another case than the name it gives the helper.
    assert backup._summary(repository, "Pc", folder, made)[0]["status"] == "damaged"
    for text in ("{", "[]", json.dumps({**found, "files": None})):
        path.write_text(text)
        assert backup._manifest(repository) is None


def test_without_a_helper_there_are_no_jobs(allowed, tmp_path):
    assert BackupJobs(allowed, tmp_path / "none").status() == {"jobs": [], "count": 0}


# ------------------------------------------------------------------------------------ on the gateway


@pytest.fixture
def gateway(allowed, helper, disks, tmp_path):
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    router = build_router(allowed, audit=audit, backup_jobs=tmp_path / "backup-jobs.json")
    return router, audit


def events(tmp_path):
    return [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]


def begin(router, audit, listener="remote"):
    """Start a backup through the MCP server; returns the job's ID."""
    async def go():
        server = create_computer_server(
            None, router=router, audit=audit, authorize=allow_scopes(SCOPE_BACKUP_READ, SCOPE_BACKUP_CREATE),
            listener=listener)
        async with Client(server) as client:
            plan = await client.call_tool("backup_plan", {"source": SOURCE, "repository": REPOSITORY})
            started = await client.call_tool("backup_create", {"plan_id": plan.structured_content["plan_id"]})
            return started.structured_content["job_id"]

    return asyncio.run(go())


def test_a_revoked_assistants_backup_is_cancelled(gateway, helper, tmp_path):
    router, audit = gateway
    may = {"use": True}
    router.backups.holds["remote"] = lambda client, device, scope: (
        may["use"] and (client, device, scope) == ("test-client", "local", SCOPE_BACKUP_CREATE))
    job = begin(router, audit)
    asyncio.run(router.backups.sweep())
    assert len(helper.requests) == 1 and job in router.backups.jobs
    may["use"] = False
    asyncio.run(router.backups.sweep())
    assert helper.requests[1:] == [f"cancel.{job[4:]}"] and router.backups.jobs == {}
    cancelled = [e for e in events(tmp_path) if e.get("tool") == "backup_cancel" and e["event"] == "requested"]
    assert cancelled[0]["client"] == "gateway" and cancelled[0]["on_behalf_of"] == "test-client"
    assert [e["state"] for e in events(tmp_path) if e["event"] == "backup_finished"] == ["cancelled"]


def test_it_is_cancelled_when_the_device_returns_even_after_a_gateway_restart(gateway, helper, tmp_path, monkeypatch):
    router, audit = gateway
    job = begin(router, audit)
    online = {"now": False}
    # A new gateway process: nothing in memory, and remote access may be off altogether.
    router.backups = BackupWatch(router, audit, tmp_path / "backup-jobs.json")
    monkeypatch.setattr(router, "offers", lambda device, tool: online["now"])
    asyncio.run(router.backups.sweep())
    assert list(router.backups.jobs) == [job] and len(helper.requests) == 1
    online["now"] = True
    asyncio.run(router.backups.sweep())
    assert helper.requests[-1] == f"cancel.{job[4:]}" and router.backups.jobs == {}


def test_a_job_that_does_not_stop_is_asked_again(gateway, helper, monkeypatch):
    router, audit = gateway
    begin(router, audit)
    helper.answers = False
    for _ in range(3):
        asyncio.run(router.backups.sweep())
    assert len(helper.requests) == 2  # not every few seconds
    monkeypatch.setattr(backup_watch, "RETRY_SECONDS", 0)
    router.backups._next.clear()
    helper.answers = True
    asyncio.run(router.backups.sweep())
    assert len(helper.requests) == 3 and router.backups.jobs == {}


def test_a_job_noted_before_the_device_recorded_it_is_not_forgotten(gateway, helper):
    """The answer can be lost, or the assistant revoked, while the helper is still starting."""
    router, audit = gateway
    helper.answers = False
    job = begin(router, audit)
    asyncio.run(router.backups.sweep())  # revoked at once; the device knows no such job yet
    assert list(router.backups.jobs) == [job]
    helper.answers = True
    helper.write(job[4:])
    router.backups._next.clear()
    asyncio.run(router.backups.sweep())
    assert helper.requests[-1].startswith("cancel.") and router.backups.jobs == {}


def test_a_job_that_ended_or_never_started_is_forgotten(gateway, helper, monkeypatch):
    router, audit = gateway
    router.backups.holds["remote"] = lambda *a: True
    job = begin(router, audit)
    helper.write(job[4:], state="succeeded")
    monkeypatch.setattr(backup_watch, "STATUS_SECONDS", 0)
    asyncio.run(router.backups.sweep())
    assert router.backups.jobs == {}
    job = begin(router, audit)
    (helper.state / f"{job[4:]}.json").unlink()
    router.backups.jobs[job]["at"] -= backup_watch.UNKNOWN_SECONDS + 1
    asyncio.run(router.backups.sweep())
    assert router.backups.jobs == {} and not [r for r in helper.requests if r.startswith("cancel")]


def test_taking_the_scope_from_the_device_stops_it_too_but_the_local_token_cannot_be_revoked(gateway, helper, monkeypatch):
    router, audit = gateway
    begin(router, audit, listener="local")
    asyncio.run(router.backups.sweep())
    assert len(router.backups.jobs) == 1
    monkeypatch.setattr(router, "device_allows", lambda device, scope: False)
    asyncio.run(router.backups.sweep())
    assert router.backups.jobs == {}


def test_nothing_starts_that_could_not_be_stopped(gateway, helper, monkeypatch):
    router, audit = gateway

    def full(self):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(BackupWatch, "_save", full)
    with pytest.raises(ToolError, match="No space left"):
        begin(router, audit)
    assert helper.requests == [] and router.backups.jobs == {}
    router.backups = None
    with pytest.raises(ToolError, match="could not stop"):
        begin(router, audit)
    assert helper.requests == []


def test_what_counts_is_whether_the_client_still_holds_the_scope(gateway, tmp_path):
    router, audit = gateway
    store = OAuthStore(tmp_path / "oauth.json")
    settings = RemoteSettings(public_url="https://mcp.example.com", allow_scopes=(SCOPE_BACKUP_CREATE, SCOPE_BACKUP_READ),
                              allow_devices=("pc", "tv"), allowed_redirect_hosts=("chatgpt.com",))
    create_remote_server(router, audit=audit, settings=settings, store=store)
    holds = router.backups.holds["remote"]

    def grant(client, label, scopes=(SCOPE_BACKUP_CREATE,), devices=("pc", "other")):
        store.save_client({"client_id": client, "client_name": client, "redirect_uris": []})
        store.save_code("code", {"client_id": client, "expires_at": time.time() + 60})
        return store.create_grant(client_id=client, scopes=list(scopes), devices=list(devices), resource=None, code="code",
                                  access_seconds=1, refresh_seconds=3600, label=label)[0]

    first, second = grant("a", "one"), grant("a", "two")
    grant("b", "three", scopes=(SCOPE_BACKUP_READ,))
    assert holds("a", "pc", SCOPE_BACKUP_CREATE)
    # Not for another device, another client, or beyond what the gateway allows.
    assert not holds("a", "tv", SCOPE_BACKUP_CREATE) and not holds("a", "other", SCOPE_BACKUP_CREATE)
    assert not holds("b", "pc", SCOPE_BACKUP_CREATE) and not holds("c", "pc", SCOPE_BACKUP_CREATE)
    store.revoke_grant(first, by="owner")
    assert holds("a", "pc", SCOPE_BACKUP_CREATE)  # it still has another sign-in that may
    store.set_device_scopes(second, {"pc": [SCOPE_BACKUP_READ]}, changes=["narrowed"])
    assert not holds("a", "pc", SCOPE_BACKUP_CREATE)


def test_an_unreadable_note_file_does_not_stop_the_gateway(tmp_path, capsys):
    path = tmp_path / "backup-jobs.json"
    for text in ("{", "[]", '{"jobs": {"job_1": {}}}'):
        path.write_text(text)
        assert BackupWatch(None, None, path).jobs == {}
    assert "WARNING" in capsys.readouterr().err
