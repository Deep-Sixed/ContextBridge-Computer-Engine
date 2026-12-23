"""read_logs (milestone 1.3; docs/phase-1-system-admin-design.md, "Logs" and acceptance criteria 4, 12, 13)."""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer import logs
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.authz import (
    HostScopeDenied,
    host_authorize,
    load_host_scopes,
    required_scopes,
    resolve_call,
    tool_scopes,
)
from contextbridge.computer.dispatch import LOG_TOOL, Engine, available_tools
from contextbridge.computer.logs import (
    Classification,
    LogCancelled,
    LogDenied,
    LogError,
    LogOperatingSystemDenied,
    Query,
    is_security_entry,
    journal_argv,
    journal_entry,
    windows_entry,
    windows_xpath,
)
from contextbridge.computer.policy import PolicyError, load_policy
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_LOGS_READ,
    SCOPE_LOGS_SECURITY,
    SCOPE_READ,
)
from contextbridge.computer.server import create_computer_server, token_authorizer
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS

posix_only = pytest.mark.skipif(os.name == "nt", reason="drives a fake journalctl script")
windows_only = pytest.mark.skipif(os.name != "nt", reason="reads the real Windows Event Log")

EVERY = frozenset(ALL_SCOPES)
SECRET = "hunter2-s3cret"


def policy_with(workspace: Path, logs_cfg: dict[str, Any] | None, *, windows: bool = False):
    cfg: dict[str, Any] = {"filesystem": {"roots": [str(workspace)]}}
    if logs_cfg is not None:
        cfg["admin"] = {"logs": logs_cfg}
    return load_policy(cfg, windows=windows)


def entry(message: str, **fields: Any) -> dict[str, Any]:
    """A journal entry as journalctl -o json prints it (every value a string)."""
    base = {"__REALTIME_TIMESTAMP": "1765461600000000", "PRIORITY": "6", "MESSAGE": message,
            "_CMDLINE": f"/usr/bin/app --password={SECRET}", "_UID": "1000", "_BOOT_ID": "b" * 32}
    base.update(fields)
    return base


# Security entries, one per classification rule, then general ones.
SECURITY = [
    entry("auth facility", SYSLOG_FACILITY="4", SYSLOG_IDENTIFIER="custom"),
    entry("authpriv facility", SYSLOG_FACILITY="10", SYSLOG_IDENTIFIER="custom"),
    entry("audit transport", _TRANSPORT="audit"),
    entry("sudo identifier", SYSLOG_IDENTIFIER="sudo"),
    entry("sshd by comm only", _COMM="sshd"),
    entry("identifier repeated", SYSLOG_IDENTIFIER=["app", "sudo"]),
    entry("binary identifier", SYSLOG_IDENTIFIER=list(b"sudo")),
    entry("sshd instance unit", _SYSTEMD_UNIT="sshd@3-10.0.0.2:22-10.0.0.9:51234.service"),
    entry("unit in another case", _SYSTEMD_UNIT="SSH.service"),
    entry("logind", SYSLOG_IDENTIFIER="systemd-logind", _SYSTEMD_UNIT="systemd-logind.service"),
]
GENERAL = [
    entry("disk is fine", SYSLOG_IDENTIFIER="kernel", SYSLOG_FACILITY="0", _TRANSPORT="kernel"),
    entry("app started", SYSLOG_IDENTIFIER="myapp", _SYSTEMD_UNIT="myapp.service", _PID="42", PRIORITY="5"),
    entry("cron ran", SYSLOG_IDENTIFIER="CRON", SYSLOG_FACILITY="9"),
]


# ------------------------------------------------------------------ scopes and authorization


def test_two_new_scopes_never_granted_by_default():
    assert {SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY} <= set(ALL_SCOPES)
    assert not {SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY} & set(LEGACY_SCOPES)
    assert not {SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY} & load_host_scopes(None)
    assert SCOPE_DESCRIPTIONS[SCOPE_LOGS_READ] == (
        "Read system and application logs (not security or sign-in records, but they can still contain "
        "sensitive details)"
    )
    assert SCOPE_DESCRIPTIONS[SCOPE_LOGS_SECURITY] == "Read security and sign-in logs"
    assert tool_scopes(LOG_TOOL) == (SCOPE_LOGS_READ,)


@pytest.mark.parametrize("spelling", ["security", "Security", "SECURITY", " security ", "sEcUrItY\t", "ſecurity"])
def test_every_spelling_of_security_needs_logs_security(spelling):
    """Acceptance 4: never the security log on logs:read alone, however it is spelled."""
    needs, updates = resolve_call(LOG_TOOL, {"log": spelling})
    assert needs == (SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY) and updates == {"log": "security"}
    with pytest.raises(HostScopeDenied, match=SCOPE_LOGS_SECURITY):
        host_authorize(LOG_TOOL, {"log": spelling}, ceiling=EVERY, authorized=(SCOPE_LOGS_READ,))
    assert host_authorize(LOG_TOOL, {"log": spelling}, ceiling=EVERY,
                          authorized=(SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY)) == {"log": "security"}


@pytest.mark.parametrize("value", ["SECURİTY", "sec urity", "security;system", "", None, 3, ["security"], "audit"])
def test_anything_else_is_denied(value):
    assert required_scopes(LOG_TOOL, {"log": value}) == ()
    with pytest.raises(HostScopeDenied):
        host_authorize(LOG_TOOL, {"log": value}, ceiling=EVERY, authorized=EVERY)


def test_general_logs_need_logs_read_only_and_absent_means_system():
    assert resolve_call(LOG_TOOL, {"log": "Application"}) == ((SCOPE_LOGS_READ,), {"log": "application"})
    assert resolve_call(LOG_TOOL, {}) == ((SCOPE_LOGS_READ,), {"log": "system"})
    with pytest.raises(HostScopeDenied):  # the device's own ceiling must list logs:read
        host_authorize(LOG_TOOL, {"log": "system"}, ceiling=frozenset(LEGACY_SCOPES), authorized=EVERY)
    with pytest.raises(HostScopeDenied):  # a gateway that sends no authorization never runs it
        host_authorize(LOG_TOOL, {"log": "system"}, ceiling=EVERY, authorized=None)


# ------------------------------------------------------------------ host policy


def test_logs_are_off_by_default_and_security_is_separate(workspace, monkeypatch):
    monkeypatch.setattr(logs, "supported", lambda policy: True)
    assert LOG_TOOL not in available_tools(policy_with(workspace, None))
    assert LOG_TOOL not in available_tools(policy_with(workspace, {"read": False}))
    on = policy_with(workspace, {"read": True})
    assert LOG_TOOL in available_tools(on) and on.logs.security is False and on.logs.max_entries == 200
    with pytest.raises(LogDenied, match="admin.logs.security"):
        logs.read_logs(on, "security")
    with pytest.raises(LogDenied, match="admin.logs.read"):
        logs.read_logs(policy_with(workspace, None), "system")


def test_unsupported_platforms_offer_nothing(workspace, monkeypatch):
    monkeypatch.setattr(logs, "journalctl_path", lambda: None)
    monkeypatch.setattr(logs.sys, "platform", "linux")
    assert LOG_TOOL not in available_tools(policy_with(workspace, {"read": True}))


@pytest.mark.parametrize("cfg, message", [
    ({"security": True}, "needs admin.logs.read"),
    ({"read": "yes"}, "true or false"),
    ({"read": True, "max_entries": 0}, "1 to 1000"),
    ({"read": True, "max_entries": 5000}, "1 to 1000"),
    ({"read": True, "max_entries": True}, "1 to 1000"),
    ({"read": True, "channels": ["Microsoft-Windows-Sysmon/Operational"]}, "unknown setting"),
    ({"read": True, "security_identifiers_additional": ["-x"]}, "plain identifier"),
    ({"read": True, "security_units_additional": ["a b.service"]}, "plain identifier"),
    ({"read": True, "security_identifiers_remove": ["sudo"]}, "unknown setting"),
])
def test_bad_log_settings_fail_to_load(workspace, cfg, message):
    with pytest.raises(PolicyError, match=message):
        policy_with(workspace, cfg)


# ------------------------------------------------------------------ Linux classification


def test_every_built_in_rule_classifies_security_entries(workspace):
    classification = Classification.for_policy(policy_with(workspace, {"read": True}))
    for item in SECURITY:
        assert is_security_entry(item, classification), item["MESSAGE"]
    for item in GENERAL:
        assert not is_security_entry(item, classification), item["MESSAGE"]


def test_additions_extend_the_classification_and_nothing_removes_it(workspace):
    policy = policy_with(workspace, {"read": True, "security_identifiers_additional": ["myapp"],
                                     "security_units_additional": ["cloudflared"]})
    classification = Classification.for_policy(policy)
    assert is_security_entry(entry("x", SYSLOG_IDENTIFIER="MyApp"), classification)
    assert is_security_entry(entry("x", _SYSTEMD_UNIT="cloudflared.service"), classification)
    assert all(is_security_entry(item, classification) for item in SECURITY)


def test_only_fixed_fields_are_returned():
    shown = journal_entry(entry("hello", SYSLOG_IDENTIFIER="myapp", _SYSTEMD_UNIT="myapp.service", _PID="42",
                                PRIORITY="3"))
    assert shown == {"time": "2025-12-11T14:00:00Z", "level": "error", "source": "myapp", "unit": "myapp.service",
                     "pid": 42, "message": "hello"}
    assert SECRET not in json.dumps(shown)
    assert journal_entry(entry([104, 105], PRIORITY="x"))["message"] == "hi"  # a binary message


def test_journalctl_arguments_are_fixed_flags_and_validated_values(workspace):
    since = logs._when("2025-12-11T10:00:00+02:00", "since")
    until = logs._when("2025-12-11T09:00:00Z", "until")
    argv = journal_argv("/usr/bin/journalctl", Query("system", since, until, "warning", "myapp", 10))
    assert argv == ["/usr/bin/journalctl", "--no-pager", "--output=json", "--output-fields=" + ",".join(logs.JOURNAL_FIELDS), "--reverse",
                    f"--since=@{int(since.timestamp())}", f"--until=@{int(until.timestamp())}",
                    "--priority=4", "--identifier=myapp"]
    assert int(since.timestamp()) == 1765440000  # the zone was honored
    for forbidden in ("--file", "--directory", "--root", "--merge", "--lines", "--user", "-u", "-D"):
        assert not any(a.startswith(forbidden) for a in argv)
    for bad in ("-x", "--file=/etc/shadow", "a'b", 'a"b', "a]b", "a[b", "*", "x=y", "a\nb", "_COMM=sshd", "x" * 200):
        with pytest.raises(LogDenied):
            logs._source(bad)
    for bad in ("yesterday", "2025-13-01", "x" * 100, 5):
        with pytest.raises(LogDenied):
            logs._when(bad, "since")


# ------------------------------------------------------------------ a fake journalctl

FAKE_JOURNALCTL = r'''#!{python}
import json, os, subprocess, sys, time
STATE = {state!r}
with open(STATE) as fh:
    state = json.load(fh)
with open(state["log"], "a") as fh:
    fh.write(json.dumps({{"argv": sys.argv[1:], "path": os.environ.get("PATH")}}) + "\n")
behavior = state.get("behavior")
if behavior == "hang":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    with open(state["pidfile"], "w") as fh:
        fh.write(f"{{os.getpid()}} {{child.pid}}")
    time.sleep(60)
if state.get("stderr"):
    sys.stderr.write(state["stderr"])
for item in state.get("entries", []):
    sys.stdout.write(json.dumps(item) + "\n")
    sys.stdout.flush()
if behavior == "endless":
    n = 0
    while True:
        n += 1
        sys.stdout.write(json.dumps({{"MESSAGE": f"line {{n}}", "SYSLOG_IDENTIFIER": "spam"}}) + "\n")
        sys.stdout.flush()
sys.exit(state.get("exit", 0))
'''


class FakeJournal:
    def __init__(self, path: Path) -> None:
        self.state_path = path.with_suffix(".json")
        self.log = path.with_suffix(".log")
        self.pidfile = path.with_suffix(".pid")
        self.exe = path
        path.write_text(FAKE_JOURNALCTL.format(python=sys.executable, state=str(self.state_path)), encoding="utf-8")
        path.chmod(0o755)
        self.set()

    def set(self, entries: list[dict[str, Any]] | None = None, **state: Any) -> None:
        state.update({"entries": entries or [], "log": str(self.log), "pidfile": str(self.pidfile)})
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def calls(self) -> list[dict[str, Any]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def fake(tmp_path, monkeypatch):
    fake = FakeJournal(tmp_path / "journalctl")
    monkeypatch.setattr(logs, "JOURNALCTL_CANDIDATES", (str(fake.exe),))
    monkeypatch.setattr(logs.sys, "platform", "linux")
    monkeypatch.setattr(logs, "POLL_SECONDS", 0.02)
    return fake


def linux(workspace, **cfg):
    settings = {"read": True, "security": True, "max_entries": 1000}
    settings.update(cfg)
    return policy_with(workspace, settings)


@posix_only
@pytest.mark.parametrize("source", [None, "sshd", "sudo", "custom"])
def test_general_reads_never_return_a_security_entry_whatever_the_filter(workspace, fake, source):
    """Acceptance 4: system/application drop every security entry, including with source=sshd."""
    fake.set(SECURITY + GENERAL + SECURITY)
    for log in ("system", "application"):
        result = logs.read_logs(linux(workspace), log, source=source, limit=1000)
        assert [e["message"] for e in result["entries"]] == [e["MESSAGE"] for e in GENERAL]
        assert SECRET not in json.dumps(result)


@posix_only
def test_the_security_log_returns_only_security_entries(workspace, fake):
    fake.set(GENERAL + SECURITY)
    result = logs.read_logs(linux(workspace), "Security", limit=1000)
    assert result["log"] == "security"
    assert [e["message"] for e in result["entries"]] == [e["MESSAGE"] for e in SECURITY]


@posix_only
def test_the_limit_applies_after_classification(workspace, fake):
    fake.set(SECURITY + GENERAL)
    result = logs.read_logs(linux(workspace), "system", limit=2)
    assert [e["message"] for e in result["entries"]] == ["disk is fine", "app started"]
    assert result["truncated"] is True


@posix_only
def test_added_identifiers_move_entries_from_general_to_security(workspace, fake):
    fake.set(GENERAL)
    policy = linux(workspace, security_identifiers_additional=["myapp"], security_units_additional=["CRON"])
    general = logs.read_logs(policy, "system")
    security = logs.read_logs(policy, "security")
    assert [e["message"] for e in general["entries"]] == ["disk is fine", "cron ran"]
    assert [e["message"] for e in security["entries"]] == ["app started"]


@posix_only
def test_journalctl_runs_from_its_fixed_path_with_a_fixed_environment(workspace, fake, monkeypatch):
    monkeypatch.setenv("PATH", "/tmp/evil:" + os.environ.get("PATH", ""))
    fake.set(GENERAL)
    logs.read_logs(linux(workspace), "system", since="2025-12-11T00:00:00Z", min_level="error", source="myapp", limit=5)
    call = fake.calls()[-1]
    assert call["path"] == "/usr/sbin:/usr/bin:/sbin:/bin"
    assert call["argv"] == ["--no-pager", "--output=json", "--output-fields=" + ",".join(logs.JOURNAL_FIELDS), "--reverse", "--since=@1765411200", "--priority=3",
                            "--identifier=myapp"]


@posix_only
def test_the_device_caps_the_limit(workspace, fake):
    fake.set(GENERAL * 10)
    result = logs.read_logs(linux(workspace, max_entries=4), "system", limit=500)
    assert result["count"] == 4 and result["truncated"] is True


@posix_only
def test_an_endless_journal_stops_at_the_limit(workspace, fake):
    fake.set([], behavior="endless")
    started = time.monotonic()
    result = logs.read_logs(linux(workspace), "system", limit=3)
    assert result["count"] == 3 and result["truncated"] is True
    assert time.monotonic() - started < 10


@posix_only
def test_messages_and_the_response_are_bounded(workspace, fake, monkeypatch):
    fake.set([entry("x" * 10_000, SYSLOG_IDENTIFIER="big")] * 5)
    result = logs.read_logs(linux(workspace), "system", limit=5)
    assert all(len(e["message"]) == 4096 and e["message_truncated"] for e in result["entries"])
    assert result["messages_truncated"] == 5
    monkeypatch.setattr(logs, "MAX_RESPONSE_BYTES", 9000)
    result = logs.read_logs(linux(workspace), "system", limit=5)
    assert result["count"] == 2 and result["truncated"] is True


@posix_only
def test_a_read_past_its_deadline_is_ended_with_its_children(workspace, fake, monkeypatch):
    """Acceptance 11: a cancelled read leaves no process behind and reports cancelled."""
    import psutil

    monkeypatch.setattr(logs, "DEADLINE_SECONDS", 1.0)
    fake.set([], behavior="hang")
    started = time.monotonic()
    with pytest.raises(LogCancelled, match="cancelled"):
        logs.read_logs(linux(workspace), "system")
    assert time.monotonic() - started < 15  # ended at the deadline, not when journalctl gave up on its own
    parent, child = (int(p) for p in fake.pidfile.read_text().split())

    def running(pid):
        # A process can exit between any two psutil calls, so "gone" is any NoSuchProcess.
        try:
            return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return False

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and any(running(p) for p in (parent, child)):
        time.sleep(0.05)
    for pid in (parent, child):
        assert not running(pid)


@posix_only
def test_operating_system_refusals_are_named_as_such(workspace, fake):
    fake.set([], stderr="No journal files were opened due to insufficient permissions.\n", exit=1)
    with pytest.raises(LogOperatingSystemDenied, match="Denied by the operating system.*systemd-journal"):
        logs.read_logs(linux(workspace), "system")
    fake.set(GENERAL, stderr="Hint: You are currently not seeing messages from other users and the system.\n")
    result = logs.read_logs(linux(workspace), "system")
    assert result["count"] == 3 and "systemd-journal" in result["note"]


# ------------------------------------------------------------------ Windows query building


def test_windows_queries_are_built_from_validated_values():
    since = logs._when("2025-12-11T10:00:00Z", "since")
    assert windows_xpath(Query("system")) == "*"
    xpath = windows_xpath(Query("application", since, None, "error", "Service Control Manager", 10))
    assert xpath == ("*[System[(Level=1 or Level=2) and TimeCreated[@SystemTime>='2025-12-11T10:00:00.000Z'] and "
                     "Provider[@Name='Service Control Manager']]]")
    assert windows_xpath(Query("system", min_level="verbose")) == "*"
    assert logs.WINDOWS_CHANNELS == {"system": "System", "application": "Application", "security": "Security"}


def test_windows_entries_carry_fixed_fields_only():
    shown = windows_entry({"provider": "App", "event_id": 7036, "level": 2, "time": "2025-12-11T10:00:00.1Z",
                           "pid": 4, "message": "stopped", "event_data": SECRET})
    assert shown == {"time": "2025-12-11T10:00:00.1Z", "level": "error", "source": "App", "event_id": 7036,
                     "pid": 4, "message": "stopped"}
    assert windows_entry({"provider": "App", "level": 4})["message_unavailable"] is True


@windows_only
@pytest.mark.parametrize("log", ["application", "system"])
def test_windows_reads_the_real_event_log(workspace, log):
    policy = policy_with(workspace, {"read": True}, windows=True)
    result = logs.read_logs(policy, log, limit=5)
    assert result["log"] == log and result["count"] <= 5
    allowed = {"time", "level", "source", "event_id", "pid", "message", "message_unavailable", "message_truncated"}
    for item in result["entries"]:
        assert set(item) <= allowed and item["level"] in logs.LEVELS
    newer = logs.read_logs(policy, log, limit=5, min_level="error", since="2000-01-01T00:00:00Z")
    assert all(e["level"] in ("critical", "error") for e in newer["entries"])


# ------------------------------------------------------------------ the gateway (acceptance 13)


def _server(workspace, tmp_path, monkeypatch, scopes):
    monkeypatch.setattr(logs, "supported", lambda policy: True)
    monkeypatch.setattr(logs, "read_journal", lambda policy, query, deadline: {
        "entries": [{"time": "t", "level": "info", "source": "x", "message": f"{query.log} {SECRET}"}],
        "truncated": False,
    })
    import fastmcp.server.dependencies as deps

    monkeypatch.setattr(deps, "get_access_token", lambda: SimpleNamespace(scopes=list(scopes), client_id="test-client"))
    policy = policy_with(workspace, {"read": True, "security": True})
    audit = ComputerAuditLog(tmp_path / "gw.jsonl", echo=False)
    return create_computer_server(policy, audit=audit, authorize=token_authorizer), tmp_path / "gw.jsonl"


def _run(server, fn):
    import anyio

    async def go():
        async with Client(server) as client:
            return await fn(client)

    return anyio.run(go)


def _schema(client_tools):
    tool = next(t for t in client_tools if t.name == LOG_TOOL)
    return tool.inputSchema


def test_logs_read_alone_lists_the_tool_but_cannot_read_security(workspace, tmp_path, monkeypatch):
    server, audit_path = _server(workspace, tmp_path, monkeypatch, (SCOPE_LOGS_READ,))

    async def scenario(client):
        tools = await client.list_tools()
        general = (await client.call_tool(LOG_TOOL, {"log": "application"})).structured_content
        with pytest.raises(ToolError, match=f"needs {SCOPE_LOGS_SECURITY}"):
            await client.call_tool(LOG_TOOL, {"log": "security"})
        return _schema(tools), general

    schema, general = _run(server, scenario)
    assert general["entries"][0]["message"].startswith("application")
    assert schema["properties"]["log"]["enum"] == ["system", "application", "security"]
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert any(r.get("target") == "log:application" for r in records)
    assert SECRET not in audit_path.read_text(encoding="utf-8")  # log contents are never audited
    assert any(r.get("event") == "denied" and SCOPE_LOGS_SECURITY in r.get("reason", "") for r in records)


def test_every_caller_sees_the_same_schema_and_security_works_with_both(workspace, tmp_path, monkeypatch):
    server, _ = _server(workspace, tmp_path, monkeypatch, (SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY))

    async def scenario(client):
        tools = await client.list_tools()
        result = (await client.call_tool(LOG_TOOL, {"log": "security"})).structured_content
        return _schema(tools), result

    schema, result = _run(server, scenario)
    assert result["log"] == "security"
    (tmp_path / "other").mkdir()
    other, _ = _server(workspace, tmp_path / "other", monkeypatch, (SCOPE_LOGS_READ,))  # a narrower caller
    assert _schema(_run(other, lambda c: c.list_tools())) == schema


def test_without_logs_read_the_tool_is_not_listed(workspace, tmp_path, monkeypatch):
    server, _ = _server(workspace, tmp_path, monkeypatch, (SCOPE_READ, SCOPE_LOGS_SECURITY))
    names = {t.name for t in _run(server, lambda c: c.list_tools())}
    assert LOG_TOOL not in names and "list_directory" in names


def test_the_engine_runs_read_logs_with_the_normalized_log(workspace, monkeypatch):
    monkeypatch.setattr(logs, "supported", lambda policy: True)
    seen = []
    monkeypatch.setattr(logs, "read_journal", lambda policy, query, deadline: seen.append(query) or
                        {"entries": [], "truncated": False})
    engine = Engine(policy_with(workspace, {"read": True, "security": True}))
    assert engine.execute(LOG_TOOL, {"log": "security", "limit": 7})["log"] == "security"
    assert seen[-1].log == "security" and seen[-1].limit == 7


# ------------------------------------------------------------------ no direct subprocess use


def test_journalctl_prints_every_field_classification_and_entries_read_and_no_other():
    """A field read but not requested would be missing from every entry: a classification rule on it would never
    match, and its security records would reach general reads."""
    import inspect
    import textwrap

    field = re.compile(r"^_{0,2}[A-Z][A-Z0-9_]*$")
    read: set[str] = set()
    for fn in (logs.is_security_entry, logs.journal_entry):
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        read |= {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                 and field.match(n.value)}
    assert read == set(logs.JOURNAL_FIELDS)
    assert {"_CMDLINE", "_EXE", "_HOSTNAME", "_MACHINE_ID", "_BOOT_ID"}.isdisjoint(logs.JOURNAL_FIELDS)


@posix_only
def test_a_journalctl_found_through_path_is_never_run(workspace, fake, tmp_path, monkeypatch):
    hostile = tmp_path / "hostile"
    hostile.mkdir()
    marker = tmp_path / "hostile-ran"
    trap = hostile / "journalctl"
    trap.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    trap.chmod(0o755)
    monkeypatch.setenv("PATH", f"{hostile}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setattr(logs, "JOURNALCTL_CANDIDATES", ("/nonexistent/journalctl",))
    assert logs.journalctl_path() is None  # not installed in the fixed places: no fallback to PATH
    with pytest.raises(LogError):
        logs.read_logs(linux(workspace), "system")
    assert not marker.exists()


def test_the_device_refuses_a_security_read_the_gateway_should_have_refused(tmp_path, workspace, monkeypatch):
    """Acceptance 1: sent straight to the agent with logs:read only, every spelling of security is refused there."""
    import asyncio

    from test_host_authorization import raw_call
    from test_remote import DEVICE, connected_agent, gateway

    seen: list[str] = []

    def fake_read(*args):
        seen.append(args[-2].log)  # (policy, query, deadline) on Linux, (query, deadline) on Windows
        return {"entries": [], "truncated": False}

    monkeypatch.setattr(logs, "supported", lambda policy: True)
    monkeypatch.setattr(logs, "read_journal", fake_read)
    monkeypatch.setattr(logs, "read_windows", fake_read)
    admin = {"logs": {"read": True, "security": True}}

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=list(ALL_SCOPES), admin=admin
        ):
            assert "read_logs" in gw.hub.connection(DEVICE).tools
            denied = [await raw_call(gw, "read_logs", {"log": s}, scopes=[SCOPE_LOGS_READ])
                      for s in ("security", "Security", " SECURITY ")]
            allowed = await raw_call(gw, "read_logs", {"log": "System"}, scopes=[SCOPE_LOGS_READ])
            return denied, allowed

    denied, allowed = asyncio.run(scenario())
    for reply in denied:
        assert reply["ok"] is False and "logs:security" in reply["error"]["message"]
    assert allowed["ok"] is True and seen == ["system"]


def test_log_modules_never_call_subprocess_or_a_shell():
    """Acceptance 12: every child process goes through proctree, with an argument list and no shell."""
    src = Path(logs.__file__).parent
    for module in ("logs.py", "_evt.py"):
        tree = ast.parse((src / module).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "subprocess":
                assert node.attr in {"DEVNULL", "PIPE", "TimeoutExpired"}, (module, node.attr)
            if isinstance(node, ast.Attribute) and node.attr in {"system", "popen", "spawnl", "execv"}:
                pytest.fail(f"{module} uses os.{node.attr}")
            if isinstance(node, ast.keyword) and node.arg == "shell":
                pytest.fail(f"{module} passes shell=")
