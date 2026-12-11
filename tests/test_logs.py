"""Milestone 1.3: system and security logs (docs/phase-1-system-admin-design.md, "Logs")."""

from __future__ import annotations

import ast
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer import logs
from contextbridge.computer.audit import (
    CallAudit,
    ComputerAuditLog,
    bind_call,
    unbind_call,
)
from contextbridge.computer.authz import (
    ARGUMENT_SCOPES,
    TOOL_SCOPES,
    HostScopeDenied,
    host_authorize,
    load_host_scopes,
    needs_explicit_authorization,
    required_scopes,
    resolve_call,
)
from contextbridge.computer.dispatch import READ_LOGS_TOOL, Engine, available_tools
from contextbridge.computer.logs import (
    Classifier,
    LogCancelled,
    LogDenied,
    LogError,
    OperatingSystemDenied,
    build_filters,
    event_fields,
    journal_argv,
    normalize_log,
    windows_query,
)
from contextbridge.computer.policy import PolicyError, PolicyViolation, load_policy
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_LOGS_READ,
    SCOPE_LOGS_SECURITY,
    SCOPE_READ,
)
from contextbridge.computer.server import (
    AuthorizationError,
    as_scopes,
    create_computer_server,
    tool_scopes,
)
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS

posix_only = pytest.mark.skipif(os.name == "nt", reason="drives a fake journalctl script")
windows_only = pytest.mark.skipif(os.name != "nt", reason="reads the Windows Event Log")

EVERY = frozenset(ALL_SCOPES)
SECRET = "hunter2-tok3n"
SPELLINGS = ["security", "Security", "SECURITY", " security ", "\tSeCuRiTy\n"]


def policy_with(workspace: Path, logs_cfg: dict[str, Any] | None, *, windows: bool = False, **extra: Any):
    cfg: dict[str, Any] = {"filesystem": {"roots": [str(workspace)]}, **extra}
    if logs_cfg is not None:
        cfg["admin"] = {"logs": logs_cfg}
    return load_policy(cfg, windows=windows)


# ------------------------------------------------------------------ scopes and authorization


def test_log_scopes_are_new_and_never_granted_by_default():
    for scope in (SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY):
        assert scope in ALL_SCOPES and scope not in LEGACY_SCOPES
        assert scope not in load_host_scopes(None)
    assert SCOPE_DESCRIPTIONS[SCOPE_LOGS_READ] == (
        "Read system and application logs (not security or sign-in records, but they can still contain "
        "sensitive details)"
    )
    assert SCOPE_DESCRIPTIONS[SCOPE_LOGS_SECURITY] == "Read security and sign-in logs"


def test_read_logs_needs_logs_read_plus_logs_security_for_every_spelling_of_security():
    assert TOOL_SCOPES[READ_LOGS_TOOL] == (SCOPE_LOGS_READ,)
    assert needs_explicit_authorization(READ_LOGS_TOOL)
    assert required_scopes(READ_LOGS_TOOL, {}) == (SCOPE_LOGS_READ,)
    for log in ("system", "System", " application "):
        assert required_scopes(READ_LOGS_TOOL, {"log": log}) == (SCOPE_LOGS_READ,)
    for log in SPELLINGS:
        scopes, updates = resolve_call(READ_LOGS_TOOL, {"log": log})
        assert scopes == (SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY), log
        assert updates == {"log": "security"}  # authorized and run as the same canonical value


@pytest.mark.parametrize("log", ["securit", "secur1ty", "ѕecurity", "security\x00", "Security/Operational", 7, ["security"], ""])
def test_anything_that_is_not_a_known_log_is_never_authorized(log):
    assert required_scopes(READ_LOGS_TOOL, {"log": log}) == ()
    with pytest.raises(HostScopeDenied):
        host_authorize(READ_LOGS_TOOL, {"log": log}, ceiling=EVERY, authorized=EVERY)


@pytest.mark.parametrize("log", SPELLINGS)
def test_host_denies_security_with_logs_read_alone(log):
    with pytest.raises(HostScopeDenied, match="missing logs:security"):
        host_authorize(READ_LOGS_TOOL, {"log": log}, ceiling=EVERY, authorized=(SCOPE_LOGS_READ,))
    with pytest.raises(HostScopeDenied, match=r"own scope policy.*logs:security"):
        host_authorize(READ_LOGS_TOOL, {"log": log}, ceiling={SCOPE_LOGS_READ}, authorized=EVERY)
    assert host_authorize(
        READ_LOGS_TOOL, {"log": log}, ceiling=EVERY, authorized=(SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY)
    ) == {"log": "security"}


def test_host_general_read_needs_logs_read_in_the_ceiling():
    assert host_authorize(READ_LOGS_TOOL, {"log": "system"}, ceiling=EVERY, authorized=(SCOPE_LOGS_READ,)) == {
        "log": "system"
    }
    with pytest.raises(HostScopeDenied, match="own scope policy"):
        host_authorize(READ_LOGS_TOOL, {}, ceiling=frozenset(LEGACY_SCOPES), authorized=EVERY)
    with pytest.raises(HostScopeDenied, match="explicit authorization"):
        host_authorize(READ_LOGS_TOOL, {}, ceiling=EVERY, authorized=None)


def test_normalize_log():
    assert normalize_log(None) == "system"
    assert normalize_log(" Application ") == "application"
    assert ARGUMENT_SCOPES[READ_LOGS_TOOL].default == "system"


# ------------------------------------------------------------------ host policy


@pytest.fixture
def supported(monkeypatch):
    monkeypatch.setattr(logs, "supported", lambda policy: True)


def test_logs_are_off_until_the_owner_opts_in(workspace, supported):
    for windows in (False, True):
        policy = policy_with(workspace, None, windows=windows)
        assert READ_LOGS_TOOL not in available_tools(policy)
        assert policy.summary()["logs"] == {"read": False, "security": False, "max_entries": 200}
    assert READ_LOGS_TOOL in available_tools(policy_with(workspace, {"read": True}))
    # security alone enables nothing
    assert READ_LOGS_TOOL not in available_tools(policy_with(workspace, {"security": True}))


def test_no_log_tool_on_a_platform_that_does_not_implement_it(workspace, monkeypatch):
    monkeypatch.setattr(logs, "supported", lambda policy: False)
    assert READ_LOGS_TOOL not in available_tools(policy_with(workspace, {"read": True, "security": True}))


def test_log_settings_are_validated(workspace):
    for bad in (
        {"read": "yes"}, {"security": 1}, {"max_entries": 0}, {"max_entries": 1001}, {"max_entries": True},
        {"security_identifiers_additional": ["bad name;"]}, {"security_units_additional": "x"},
        {"security_identifiers": []},  # no setting replaces the built-in list
        {"security_identifiers_remove": ["sshd"]},
    ):
        with pytest.raises(PolicyError):
            policy_with(workspace, {"read": True, **bad})
    with pytest.raises(PolicyError, match="channels is not supported yet"):
        policy_with(workspace, {"read": True, "channels": {"Microsoft-Windows-PowerShell/Operational": "security"}})
    assert policy_with(workspace, {"read": True, "max_entries": 1000}).logs.max_entries == 1000


def test_reads_need_the_policy_switches(workspace, supported):
    with pytest.raises(LogDenied, match="admin.logs.read"):
        logs.read_logs(policy_with(workspace, None))
    for log in SPELLINGS:
        with pytest.raises(LogDenied, match="admin.logs.security"):
            logs.read_logs(policy_with(workspace, {"read": True}), log=log)


# ------------------------------------------------------------------ filters


def test_filters_are_typed_and_validated(workspace):
    policy = policy_with(workspace, {"read": True, "max_entries": 50})
    f = build_filters(policy, log="System", since="2026-12-01T08:00:00Z", until="2026-12-01T10:00:00+02:00",
                      min_level="Warning", max_entries=500, source="NetworkManager")
    assert (f.log, f.level, f.limit, f.source) == ("system", "warning", 50, "NetworkManager")  # limit capped by policy
    assert f.since.isoformat() == "2026-12-01T08:00:00+00:00" and f.until.isoformat() == "2026-12-01T08:00:00+00:00"
    assert build_filters(policy, log=None, since=None, until=None, min_level=None, max_entries=None,
                         source=None).limit == 50
    bad = [
        {"since": "yesterday"}, {"until": "2026-13-01"}, {"since": "2026-12-02", "until": "2026-12-01"},
        {"min_level": "loud"}, {"max_entries": 0}, {"max_entries": -5}, {"max_entries": True},
        {"source": "x'; drop"}, {"source": "a]|*[b"}, {"source": "-x"}, {"source": "a" * 200}, {"source": "s\nshd"},
    ]
    for kw in bad:
        args = {"log": "system", "since": None, "until": None, "min_level": "info", "max_entries": None, "source": None}
        args.update(kw)
        with pytest.raises(LogError):
            build_filters(policy, **args)
    with pytest.raises(PolicyViolation):
        build_filters(policy, log="kernel", since=None, until=None, min_level="info", max_entries=None, source=None)


def test_windows_query_is_built_only_from_typed_filters(workspace):
    policy = policy_with(workspace, {"read": True}, windows=True)
    f = build_filters(policy, log="application", since="2026-12-01T08:00:00Z", until=None, min_level="error",
                      max_entries=None, source="Application Error")
    assert windows_query(f) == (
        "*[System[(Level=1 or Level=2) and TimeCreated[@SystemTime>='2026-12-01T08:00:00.000Z'] and "
        "Provider[@Name='Application Error']]]"
    )
    f = build_filters(policy, log="system", since=None, until=None, min_level="debug", max_entries=None, source=None)
    assert windows_query(f) == "*[System[(Level=0 or Level=1 or Level=2 or Level=3 or Level=4 or Level=5)]]"
    assert logs.WINDOWS_CHANNELS == {"system": "System", "application": "Application", "security": "Security"}


def test_windows_event_fields_take_only_the_fixed_fields():
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        '<Provider Name="Service Control Manager"/><EventID>7036</EventID><Level>2</Level>'
        '<TimeCreated SystemTime="2026-12-11T10:00:00.1Z"/><EventRecordID>9</EventRecordID>'
        '<Execution ProcessID="700"/><Security UserID="S-1-5-21-1-2-3-1001"/></System>'
        f'<EventData><Data Name="password">{SECRET}</Data></EventData></Event>'
    )
    fields = event_fields(xml)
    assert fields == {"time": "2026-12-11T10:00:00.1Z", "level": "error", "source": "Service Control Manager",
                      "event_id": 7036, "pid": 700, "record_id": 9}
    assert SECRET not in json.dumps(fields) and "S-1-5-21" not in json.dumps(fields)
    with pytest.raises(Exception):  # noqa: B017 - defusedxml refuses entity expansion
        event_fields('<!DOCTYPE x [<!ENTITY a "aaaa">]><Event>&a;</Event>')


# ------------------------------------------------------------------ Linux security classification


def classifier(workspace, **extra) -> Classifier:
    return Classifier.for_policy(policy_with(workspace, {"read": True, **extra}))


@pytest.mark.parametrize(
    "entry",
    [
        {"SYSLOG_FACILITY": "4"}, {"SYSLOG_FACILITY": "10"}, {"SYSLOG_FACILITY": ["3", "10"]},
        {"_TRANSPORT": "audit"},
        {"SYSLOG_IDENTIFIER": "sudo"}, {"SYSLOG_IDENTIFIER": "SSHD"}, {"_COMM": "sshd-session"},
        {"_COMM": "polkitd"}, {"SYSLOG_IDENTIFIER": "gdm-password"}, {"_COMM": "chpasswd"},
        {"SYSLOG_IDENTIFIER": [115, 117, 100, 111]},  # "sudo" as a journal byte array
        {"_SYSTEMD_UNIT": "ssh.service"}, {"_SYSTEMD_UNIT": "sshd@3-10.0.0.1:22-10.0.0.2:5000.service"},
        {"_SYSTEMD_UNIT": "systemd-logind.service"}, {"_SYSTEMD_UNIT": "tailscaled.service"},
        {"_SYSTEMD_UNIT": "polkit.service"}, {"_SYSTEMD_UNIT": "auditd.service"},
    ],
)
def test_security_records_are_classified(workspace, entry):
    assert classifier(workspace).is_security({"MESSAGE": "x", **entry})


@pytest.mark.parametrize(
    "entry",
    [
        {"SYSLOG_FACILITY": "3", "SYSLOG_IDENTIFIER": "kernel"}, {"_TRANSPORT": "journal", "_COMM": "nginx"},
        {"_SYSTEMD_UNIT": "cron.service"}, {"SYSLOG_IDENTIFIER": "sudoers-sync"}, {},
    ],
)
def test_general_records_are_not(workspace, entry):
    assert not classifier(workspace).is_security(entry)


def test_owner_additions_extend_the_classification(workspace):
    c = classifier(workspace, security_identifiers_additional=["contextbridge"],
                   security_units_additional=["cloudflared.service"])
    assert c.is_security({"SYSLOG_IDENTIFIER": "ContextBridge"})
    assert c.is_security({"_SYSTEMD_UNIT": "cloudflared.service"})
    assert c.is_security({"SYSLOG_IDENTIFIER": "sshd"})  # built-ins remain


# ------------------------------------------------------------------ a fake journalctl

FAKE_JOURNALCTL = r'''#!{python}
import json, os, subprocess, sys, time
STATE = {state!r}
LOG = {log!r}
with open(STATE) as fh:
    state = json.load(fh)
with open(LOG, "a") as fh:
    fh.write(json.dumps({{"argv": sys.argv[1:], "path": os.environ.get("PATH"), "env": sorted(os.environ)}}) + "\n")
behavior = state.get("behavior")
if behavior == "deny":
    print("Failed to open journal: Permission denied", file=sys.stderr)
    sys.exit(1)
if behavior == "hang":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    with open(state["pidfile"], "w") as fh:
        fh.write(f"{{os.getpid()}} {{child.pid}}")
    time.sleep(60)
ident = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--identifier=")), None)
count = state.get("repeat", 1)
for _ in range(count):
    for entry in state["entries"]:
        if ident is not None and entry.get("SYSLOG_IDENTIFIER") != ident:
            continue
        sys.stdout.write(json.dumps(entry) + "\n")
sys.stdout.flush()
'''


def _entry(n: int, ident: str, message: str, **fields: Any) -> dict[str, Any]:
    return {"__REALTIME_TIMESTAMP": str(1_796_000_000_000_000 - n * 1_000_000), "PRIORITY": "6",
            "SYSLOG_IDENTIFIER": ident, "_PID": str(100 + n), "MESSAGE": message, **fields}


JOURNAL = [
    _entry(1, "sshd", "Accepted publickey for alice from 10.0.0.9", SYSLOG_FACILITY="4", _COMM="sshd"),
    _entry(2, "myapp", "started worker 1", _SYSTEMD_UNIT="myapp.service"),
    _entry(3, "sudo", "alice : COMMAND=/usr/bin/id", SYSLOG_FACILITY="10"),
    _entry(4, "kernel", "eth0: link up", PRIORITY="4", _TRANSPORT="kernel"),
    _entry(5, "audit", "type=USER_LOGIN acct=alice", _TRANSPORT="audit"),
    _entry(6, "sshd", "session opened", _SYSTEMD_UNIT="sshd@7-10.0.0.1:22.service"),
    _entry(7, "myapp", "a" * 6000),
    _entry(8, "cloudflared", "tunnel connected", _SYSTEMD_UNIT="cloudflared.service"),
    _entry(9, "sshd-session", "pam_unix(sshd:session): session opened for user alice", _COMM="sshd-session"),
    _entry(10, "nginx", "GET /", PRIORITY="3"),
]
SECURITY_PIDS = {101, 103, 105, 106, 109}


class FakeJournal:
    def __init__(self, root: Path) -> None:
        root.mkdir(parents=True, exist_ok=True)
        self.state_path, self.log_path, self.pidfile = root / "state.json", root / "calls.jsonl", root / "pids"
        self.exe = root / "journalctl"
        self.set(entries=JOURNAL)
        self.exe.write_text(
            FAKE_JOURNALCTL.format(python=sys.executable, state=str(self.state_path), log=str(self.log_path)),
            encoding="utf-8",
        )
        self.exe.chmod(0o755)

    def set(self, **state: Any) -> None:
        state.setdefault("pidfile", str(self.pidfile))
        if self.state_path.exists():
            current = json.loads(self.state_path.read_text())
            current.update(state)
            state = current
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def calls(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.log_path.read_text().splitlines()] if self.log_path.exists() else []


@pytest.fixture
def journal(tmp_path, monkeypatch):
    fake = FakeJournal(tmp_path / "journal")
    monkeypatch.setattr(logs, "JOURNALCTL_CANDIDATES", (str(fake.exe),))
    monkeypatch.setattr(logs.sys, "platform", "linux")
    return fake


def linux(workspace, **cfg):
    return policy_with(workspace, {"read": True, "security": True, **cfg})


@posix_only
@pytest.mark.parametrize("log", ["system", "application"])
def test_general_reads_never_return_security_records(workspace, journal, log):
    result = logs.read_logs(linux(workspace), log=log)
    pids = {e["pid"] for e in result["entries"]}
    assert pids == {102, 104, 107, 108, 110}
    assert not pids & SECURITY_PIDS
    assert "security" in result["excludes"]


@posix_only
@pytest.mark.parametrize("source", ["sshd", "sudo", "sshd-session", "audit", "myapp", None])
def test_a_source_filter_cannot_select_security_records_from_a_general_read(workspace, journal, source):
    result = logs.read_logs(linux(workspace), log="system", source=source)
    assert not {e["pid"] for e in result["entries"]} & SECURITY_PIDS


@posix_only
def test_security_reads_return_only_security_records(workspace, journal):
    result = logs.read_logs(linux(workspace), log=" Security ")
    assert result["log"] == "security"
    assert {e["pid"] for e in result["entries"]} == SECURITY_PIDS


@posix_only
def test_owner_additions_move_entries_from_general_to_security(workspace, journal):
    policy = linux(workspace, security_units_additional=["cloudflared"], security_identifiers_additional=["nginx"])
    general = {e["pid"] for e in logs.read_logs(policy, log="system")["entries"]}
    security = {e["pid"] for e in logs.read_logs(policy, log="security")["entries"]}
    assert 108 not in general and 110 not in general
    assert {108, 110} <= security


@posix_only
def test_entries_have_fixed_fields_and_bounded_messages(workspace, journal):
    entries = {e["pid"]: e for e in logs.read_logs(linux(workspace), log="system")["entries"]}
    assert entries[102] == {
        "time": "2026-11-30T00:53:18Z", "level": "info", "source": "myapp", "unit": "myapp.service", "pid": 102,
        "message": "started worker 1",
    }
    assert len(entries[107]["message"].encode()) == logs.MESSAGE_LIMIT and entries[107]["message_truncated"]
    assert entries[104]["level"] == "warning" and entries[110]["level"] == "error"


@posix_only
def test_journalctl_gets_only_fixed_flags_and_validated_filters(workspace, journal):
    logs.read_logs(linux(workspace), log="system", since="2026-12-01T00:00:00Z", until="2026-12-02T00:00:00Z",
                   min_level="warning", source="myapp")
    (call,) = journal.calls()
    argv = call["argv"]
    assert argv == [
        "--no-pager", "--quiet", "--reverse", "--output=json",
        "--output-fields=" + ",".join(logs.JOURNAL_FIELDS), "--priority=4",
        "--since=@1796083200", "--until=@1796169601", "--identifier=myapp",
    ]
    for forbidden in ("--file", "--directory", "--root", "--merge", "-D", "-M", "--machine"):
        assert not any(a.startswith(forbidden) for a in argv)
    assert not any("=" in a and not a.startswith("--") for a in argv)  # no raw FIELD=value matches
    assert call["path"] == logs._CHILD_ENV["PATH"]


@posix_only
def test_journalctl_comes_from_a_fixed_directory_never_path(workspace, journal, tmp_path, monkeypatch):
    hostile = tmp_path / "hostile"
    hostile.mkdir()
    (hostile / "journalctl").write_text(f"#!/bin/sh\ntouch {tmp_path / 'ran'}\n")
    (hostile / "journalctl").chmod(0o755)
    monkeypatch.setenv("PATH", f"{hostile}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(logs, "JOURNALCTL_CANDIDATES", ("/nonexistent/journalctl",))
    assert logs.journalctl_path() is None
    monkeypatch.setattr(logs, "JOURNALCTL_CANDIDATES", (str(journal.exe),))
    logs.read_logs(linux(workspace))
    assert not (tmp_path / "ran").exists()


@posix_only
def test_limits_apply_after_classification(workspace, journal):
    policy = linux(workspace, max_entries=3)
    result = logs.read_logs(policy, log="system", max_entries=100)
    assert result["returned"] == 3 and result["truncated"]
    assert {e["pid"] for e in result["entries"]} == {102, 104, 107}  # the newest three general entries
    exact = logs.read_logs(linux(workspace), log="security", max_entries=5)
    assert exact["returned"] == 5 and not exact["truncated"]


@posix_only
def test_response_size_and_scan_limits(workspace, journal, monkeypatch):
    monkeypatch.setattr(logs, "RESPONSE_LIMIT", 2000)
    result = logs.read_logs(linux(workspace), log="system")
    assert result["truncated"] and len(json.dumps(result["entries"])) <= 2000
    monkeypatch.setattr(logs, "RESPONSE_LIMIT", 1024 * 1024)
    monkeypatch.setattr(logs, "MAX_SCANNED", 25)
    journal.set(repeat=50)
    result = logs.read_logs(linux(workspace), log="security", max_entries=1000)
    assert result["truncated"] and "Stopped after looking at 25" in result["note"]


@posix_only
def test_a_read_past_its_deadline_is_cancelled_and_its_tree_ended(workspace, journal, monkeypatch):
    from test_services import _dead

    monkeypatch.setattr(logs, "DEADLINE_SECONDS", 1.0)
    journal.set(behavior="hang")
    started = time.monotonic()
    with pytest.raises(LogCancelled, match="cancelled"):
        logs.read_logs(linux(workspace))
    assert time.monotonic() - started < 15  # ended at the deadline, not when journalctl gave up on its own
    pids = [int(p) for p in journal.pidfile.read_text().split()]
    deadline = time.monotonic() + 5
    while not all(_dead(p) for p in pids) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert all(_dead(p) for p in pids)


@posix_only
def test_the_operating_system_refusing_is_reported_distinctly(workspace, journal):
    journal.set(behavior="deny")
    with pytest.raises(OperatingSystemDenied, match="Denied by the operating system.*Permission denied"):
        logs.read_logs(linux(workspace))


@posix_only
def test_audit_records_the_log_name_and_never_contents(workspace, journal, tmp_path):
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    token = bind_call(CallAudit(audit, "r1", READ_LOGS_TOOL, "test"))
    try:
        logs.read_logs(linux(workspace), log="security")
    finally:
        unbind_call(token)
        audit.close()
    text = (tmp_path / "audit.jsonl").read_text()
    assert json.loads(text.splitlines()[0])["target"] == "security"
    assert "alice" not in text and "Accepted" not in text


def test_journal_argv_never_includes_caller_text_beyond_validated_filters(workspace):
    f = build_filters(policy_with(workspace, {"read": True}), log="security", since=None, until=None,
                      min_level="critical", max_entries=None, source=None)
    assert journal_argv("/usr/bin/journalctl", f)[-1] == "--priority=2"


# ------------------------------------------------------------------ gateway and device


def naming_authorizer(*held: str):
    """Like token_authorizer: names the scopes a call is missing."""

    def authorize(tool: str, scope=None) -> str:
        needs = as_scopes(scope) or tool_scopes(tool)
        missing = [s for s in needs if s not in held]
        if not needs or missing:
            raise AuthorizationError(f"Token is not authorized for '{tool}' (needs {', '.join(missing)}).")
        return "test-client"

    return authorize


@pytest.fixture
def device_calls(monkeypatch) -> list[dict]:
    """Every read that reached the device's engine."""
    calls: list[dict] = []
    monkeypatch.setattr(logs, "supported", lambda policy: True)
    fake_read = lambda policy, f, d: calls.append(f.__dict__) or {"log": f.log, "entries": []}
    monkeypatch.setattr(logs, "read_journal", fake_read)
    monkeypatch.setattr(logs, "read_windows", fake_read)  # the device's own platform reader
    return calls


def _server(workspace, tmp_path, scopes):
    policy = policy_with(workspace, {"read": True, "security": True})
    audit = ComputerAuditLog(tmp_path / "gw.jsonl", echo=False)
    return create_computer_server(policy, audit=audit, authorize=naming_authorizer(*scopes))


def _run(server, fn):
    import anyio

    async def go():
        async with Client(server) as client:
            return await fn(client)

    return anyio.run(go)


def test_catalogue_shows_one_schema_and_the_gateway_names_the_missing_scope(workspace, tmp_path, device_calls):
    """Acceptance 13."""
    general = _server(workspace, tmp_path, (SCOPE_LOGS_READ,))
    full = _server(workspace, tmp_path, (SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY))
    none = _server(workspace, tmp_path, (SCOPE_READ,))

    async def schema(client):
        return {t.name: t.inputSchema for t in await client.list_tools()}

    general_tools, full_tools, none_tools = _run(general, schema), _run(full, schema), _run(none, schema)
    assert READ_LOGS_TOOL in general_tools and READ_LOGS_TOOL not in none_tools
    assert general_tools[READ_LOGS_TOOL] == full_tools[READ_LOGS_TOOL]
    assert general_tools[READ_LOGS_TOOL]["properties"]["log"]["enum"] == ["system", "application", "security"]

    async def security(client):
        await client.call_tool(READ_LOGS_TOOL, {"log": "system"})
        with pytest.raises(ToolError, match="needs logs:security"):
            await client.call_tool(READ_LOGS_TOOL, {"log": "security"})

    _run(general, security)
    assert [c["log"] for c in device_calls] == ["system"]  # nothing reached the device for the denied call


def test_agent_refuses_a_security_read_the_gateway_should_have_refused(tmp_path, workspace, monkeypatch):
    """Acceptance 1: the device denies it again when it arrives without the gateway's check."""
    import asyncio

    from test_host_authorization import raw_call
    from test_remote import DEVICE, connected_agent, gateway

    monkeypatch.setattr(logs, "supported", lambda policy: True)
    seen: list[str] = []
    fake_read = lambda policy, f, d: seen.append(f.log) or {"log": f.log, "entries": []}
    monkeypatch.setattr(logs, "read_journal", fake_read)
    monkeypatch.setattr(logs, "read_windows", fake_read)  # the device's own platform reader
    admin = {"logs": {"read": True, "security": True}}

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=list(ALL_SCOPES), admin=admin
        ):
            assert READ_LOGS_TOOL in gw.hub.connection(DEVICE).tools
            replies = [
                await raw_call(gw, READ_LOGS_TOOL, {"log": spelling}, scopes=[SCOPE_LOGS_READ]) for spelling in SPELLINGS
            ]
            ok = await raw_call(gw, READ_LOGS_TOOL, {"log": "SYSTEM"}, scopes=[SCOPE_LOGS_READ])
            return replies, ok

    replies, ok = asyncio.run(scenario())
    for reply in replies:
        assert reply["ok"] is False and "logs:security" in reply["error"]["message"]
    assert ok["ok"] is True and seen == ["system"]


def test_agent_with_the_default_ceiling_never_offers_read_logs(tmp_path, workspace, monkeypatch):
    import asyncio

    from test_remote import DEVICE, connected_agent, gateway

    monkeypatch.setattr(logs, "supported", lambda policy: True)

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, admin={"logs": {"read": True, "security": True}}
        ):
            return gw.hub.connection(DEVICE).tools

    assert READ_LOGS_TOOL not in asyncio.run(scenario())


def test_engine_routes_read_logs(workspace, monkeypatch, supported):
    fake_read = lambda policy, f, d: {"log": f.log, "entries": []}
    monkeypatch.setattr(logs, "read_journal", fake_read)
    monkeypatch.setattr(logs, "read_windows", fake_read)  # the device's own platform reader
    engine = Engine(policy_with(workspace, {"read": True}))
    assert engine.execute(READ_LOGS_TOOL, {"log": "application"})["log"] == "application"
    with pytest.raises(LogDenied):
        engine.execute(READ_LOGS_TOOL, {"log": "security"})


# ------------------------------------------------------------------ no direct subprocess use


def test_log_modules_never_call_subprocess_or_a_shell():
    src = Path(logs.__file__).parent
    for module in ("logs.py", "_evt.py"):
        tree = ast.parse((src / module).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "subprocess":
                assert node.attr in {"DEVNULL", "PIPE", "TimeoutExpired"}, (module, node.attr)
            if isinstance(node, ast.keyword) and node.arg == "shell":
                pytest.fail(f"{module} passes shell=")


@windows_only
def test_windows_reads_the_real_system_log(workspace):  # pragma: no cover - Windows
    policy = policy_with(workspace, {"read": True, "max_entries": 20}, windows=True)
    result = logs.read_logs(policy, log="system", min_level="debug")
    assert 0 < result["returned"] <= 20
    entry = result["entries"][0]
    assert set(entry) <= {"time", "level", "source", "event_id", "pid", "record_id", "message", "message_truncated"}
    assert entry["time"] and entry["source"] and isinstance(entry["event_id"], int)
    times = [e["time"] for e in result["entries"]]
    assert times == sorted(times, reverse=True)  # newest first
    narrowed = logs.read_logs(policy, log="system", source="Service Control Manager", min_level="debug")
    assert all(e["source"] == "Service Control Manager" for e in narrowed["entries"])
    with pytest.raises(LogDenied):
        logs.read_logs(policy, log="security")
