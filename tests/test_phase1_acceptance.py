"""Milestone 1.6: phase 1 acceptance across the whole stack (docs/phase-1-acceptance.md).

The milestone tests (test_services, test_logs, test_windows_registry, test_tasks) check each tool's own
rules on one machine. This file checks the cross-cutting acceptance criteria of
docs/phase-1-system-admin-design.md through a real gateway and a real enrolled agent connected over
websockets, for every phase 1 call at once:

1. unauthorized calls are denied at the gateway, and again by the device with the gateway bypassed;
2. every required scope, missing at each layer (token, per-device grant, registry record, the device's
   own ceiling), denies the call, and the denied call never reaches the device;
7. secrets are absent from every output and both audit logs with every scope held;
8. pre-phase-1 configs keep exactly their tools and scopes;
10. no phase 1 tool is advertised until its host policy opts in, or on a platform without it;
12. every phase 1 module starts child processes only through proctree, with no shell;
13. argument scopes do not change the catalogue and are named when missing;
14. filesystem roots, secret paths and the credential-stripped environment are unchanged.

Tool implementations are replaced by stubs here (they are platform-specific and tested in their own
files): what is checked is who may reach them. Runs on Ubuntu and Windows CI alike (criterion 15).
"""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from test_host_authorization import raw_call
from test_remote import DEVICE, connected_agent, events, gateway

from contextbridge.computer import crash, dispatch, logs, registry, services, tasks
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.authz import required_scopes
from contextbridge.computer.dispatch import available_tools
from contextbridge.computer.policy import load_policy
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_ADMIN_WRITE,
    SCOPE_EXECUTE,
    SCOPE_LOGS_READ,
    SCOPE_LOGS_SECURITY,
    SCOPE_READ,
    SCOPE_REGISTRY_READ,
)
from contextbridge.computer.server import create_computer_server

SECRET = "hunter2-phase1-secret"

# Every phase 1 call, with arguments valid at the MCP layer and the scopes the design's matrix requires.
CALLS: list[tuple[str, dict[str, Any], tuple[str, ...]]] = [
    ("list_services", {}, (SCOPE_READ,)),
    ("get_service", {"name": "svc"}, (SCOPE_READ,)),
    ("stop_service", {"name": "svc"}, (SCOPE_ADMIN_WRITE,)),
    ("start_service", {"name": "svc"}, (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)),
    ("restart_service", {"name": "svc"}, (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)),
    ("set_service_start_type", {"name": "svc", "start_type": "manual"}, (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)),
    ("read_logs", {"log": "system"}, (SCOPE_LOGS_READ,)),
    ("read_logs", {"log": "security"}, (SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY)),
    ("read_registry", {"key": "HKCU\\Software\\App"}, (SCOPE_REGISTRY_READ,)),
    ("write_registry", {"key": "HKCU\\Software\\App", "value": "v", "data": "d", "type": "REG_SZ"},
     (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)),
    ("list_scheduled_tasks", {}, (SCOPE_READ,)),
    ("create_scheduled_task", {"name": "t", "executable": "C:\\x.exe", "trigger": {"type": "logon"}},
     (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)),
    ("delete_scheduled_task", {"name": "t"}, (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)),
    ("get_reboot_history", {}, (SCOPE_READ,)),
    ("list_system_crashes", {}, (SCOPE_LOGS_READ,)),
    ("get_crash_details", {"id": "w-1"}, (SCOPE_LOGS_READ,)),
    ("get_system_reliability", {}, (SCOPE_LOGS_READ,)),
]
PHASE1_TOOLS = frozenset(tool for tool, _, _ in CALLS)
PHASE1_SCOPES = (SCOPE_ADMIN_WRITE, SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY, SCOPE_REGISTRY_READ)
INVOLVED = sorted({s for _, _, needs in CALLS for s in needs})
CALL_IDS = [f"{tool}:{args.get('log', '')}".rstrip(":") for tool, args, _ in CALLS]


def test_the_matrix_here_is_the_designs_and_the_codes():
    """This file's table, the design's authorization matrix and the code's resolver all agree."""
    for tool, args, needs in CALLS:
        assert set(required_scopes(tool, args)) == set(needs), tool
    assert PHASE1_TOOLS <= dispatch.ENGINE_TOOLS


@pytest.fixture
def stubbed(monkeypatch):
    """Every phase 1 tool offered by any engine, with a stub implementation that records it ran."""
    ran: list[tuple[str, dict[str, Any]]] = []
    original = dispatch.available_tools
    monkeypatch.setattr(dispatch, "available_tools", lambda policy: original(policy) | PHASE1_TOOLS)

    def stub(name):
        def run(engine, **kwargs):
            ran.append((name, kwargs))
            return {"stub": name, "outcome": "completed", "succeeded": True}
        return run

    for tool in PHASE1_TOOLS:
        monkeypatch.setitem(dispatch._HANDLERS, tool, stub(tool))
    return ran


def client(gw, *, token=ALL_SCOPES, grant=None):
    """An MCP client of the gateway: the token holds ``token``; ``grant`` maps a scope to its devices."""

    def devices(scope=None):
        if grant is None or scope is None:
            return None
        return grant(scope)

    def authorize(tool, scope=None):
        from contextbridge.computer.authz import as_scopes, tool_scopes
        from contextbridge.computer.server import AuthorizationError

        needs = as_scopes(scope) or tool_scopes(tool)
        missing = [s for s in needs if s not in token]
        if not needs or missing:
            raise AuthorizationError(f"Token is not authorized for '{tool}' (needs {', '.join(missing)}).")
        return "acceptance"

    server = create_computer_server(None, audit=ComputerAuditLog(gw.audit_path, echo=False), hub=gw.hub,
                                    authorize=authorize, devices=devices)
    return Client(server)


def reached(tmp_path: Path) -> list[str]:
    return [e["tool"] for e in events(tmp_path / "agent-audit.jsonl") if e["event"] == "requested"]


# ------------------------------------------------------------------ criterion 2: every scope, every layer


def test_with_every_scope_every_call_reaches_the_device(tmp_path, workspace, stubbed):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES):
            async with client(gw) as c:
                listed = {t.name for t in await c.list_tools()}
                for tool, args, _ in CALLS:
                    await c.call_tool(tool, {**args, "device": DEVICE})
                return listed

    listed = asyncio.run(scenario())
    assert PHASE1_TOOLS <= listed
    assert [tool for tool, _ in stubbed] == [tool for tool, _, _ in CALLS]
    assert [kw.get("log") for tool, kw in stubbed if tool == "read_logs"] == ["system", "security"]


@pytest.mark.parametrize("scope", INVOLVED)
def test_a_scope_missing_from_the_token_stops_every_call_that_needs_it_at_the_gateway(tmp_path, workspace, stubbed, scope):
    token = tuple(s for s in ALL_SCOPES if s != scope)

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES):
            async with client(gw, token=token) as c:
                for tool, args, needs in CALLS:
                    if scope in needs:
                        with pytest.raises(ToolError, match=scope):
                            await c.call_tool(tool, {**args, "device": DEVICE})
                    else:
                        await c.call_tool(tool, {**args, "device": DEVICE})

    asyncio.run(scenario())
    assert sorted(reached(tmp_path)) == sorted(tool for tool, _, needs in CALLS if scope not in needs)


@pytest.mark.parametrize("scope", INVOLVED)
def test_a_scope_missing_from_the_device_grant_stops_every_call_that_needs_it(tmp_path, workspace, stubbed, scope):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES):
            async with client(gw, grant=lambda s: frozenset() if s == scope else frozenset({DEVICE})) as c:
                for tool, args, needs in CALLS:
                    if scope in needs:
                        with pytest.raises(ToolError, match=f"needs {scope} there"):
                            await c.call_tool(tool, {**args, "device": DEVICE})

    asyncio.run(scenario())
    assert not reached(tmp_path)


@pytest.mark.parametrize("scope", INVOLVED)
def test_a_scope_missing_from_the_registry_record_stops_every_call_that_needs_it(tmp_path, workspace, stubbed, scope):
    record = [s for s in ALL_SCOPES if s != scope]

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, scopes=record, host_scopes=ALL_SCOPES):
            async with client(gw) as c:
                for tool, args, needs in CALLS:
                    if scope in needs:
                        with pytest.raises(ToolError):
                            await c.call_tool(tool, {**args, "device": DEVICE})

    asyncio.run(scenario())
    assert not reached(tmp_path)


@pytest.mark.parametrize("scope", INVOLVED)
def test_a_scope_missing_from_the_devices_own_ceiling_stops_every_call_that_needs_it(tmp_path, workspace, stubbed, scope):
    ceiling = [s for s in ALL_SCOPES if s != scope]

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=ceiling):
            offered = set(gw.hub.connection(DEVICE).tools)
            async with client(gw) as c:
                for tool, args, needs in CALLS:
                    if scope in needs:
                        with pytest.raises(ToolError):
                            await c.call_tool(tool, {**args, "device": DEVICE})
            return offered

    offered = asyncio.run(scenario())
    base_needs = {tool: set(required_scopes(tool, {})) for tool in PHASE1_TOOLS}
    for tool, needs in base_needs.items():
        assert (tool in offered) == (scope not in needs), tool  # a base scope outside the ceiling: not offered
    assert not [t for t, _ in stubbed]  # nothing needing the scope ran
    if scope == SCOPE_LOGS_SECURITY:  # an argument scope: offered, reached, and refused by the device
        assert reached(tmp_path) == ["read_logs"]
        denied = [e for e in events(tmp_path / "agent-audit.jsonl") if e["event"] == "denied"]
        assert denied and SCOPE_LOGS_SECURITY in denied[0]["reason"]


# ------------------------------------------------------------------ criterion 1: the gateway bypassed


@pytest.mark.parametrize("tool, args, needs", CALLS, ids=CALL_IDS)
def test_the_device_refuses_every_call_the_gateway_did_not_fully_authorize(tmp_path, workspace, stubbed, tool, args, needs):
    """A frame that reaches the agent without every required scope is refused there, for each scope."""

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES):
            replies = [await raw_call(gw, tool, args, scopes=[s for s in ALL_SCOPES if s != missing]) for missing in needs]
            replies.append(await raw_call(gw, tool, args))  # no authorization at all
            return replies

    for reply in asyncio.run(scenario()):
        assert reply["ok"] is False and reply["error"]["kind"] == "denied", reply
    assert not stubbed
    assert not [e for e in events(tmp_path / "agent-audit.jsonl") if e["event"] == "started"]


# ------------------------------------------------------------------ criteria 8 and 10: compatibility, opt-in


def test_an_upgraded_device_without_admin_settings_offers_nothing_new(workspace, monkeypatch):
    for module in (services, logs, registry, tasks, crash):
        monkeypatch.setattr(module, "supported", lambda policy: True)
    monkeypatch.setattr(tasks, "manage_supported", lambda policy: True)
    for windows in (False, True):
        policy = load_policy({"filesystem": {"roots": [str(workspace)], "writable_roots": [str(workspace / "work")]},
                              "commands": {"mode": "unrestricted"}}, windows=windows)
        assert not available_tools(policy) & PHASE1_TOOLS


def test_no_phase1_tool_appears_where_the_platform_lacks_it(workspace, monkeypatch):
    for module in (services, logs, registry, tasks, crash):
        monkeypatch.setattr(module, "supported", lambda policy: False)
    monkeypatch.setattr(tasks, "manage_supported", lambda policy: False)
    policy = load_policy({"filesystem": {"roots": [str(workspace)]}, "admin": {
        "services": {"read": True, "control": ["myapp"], "configure": True},
        "logs": {"read": True, "security": True},
        "registry": {"read": True, "read_paths": ["HKCU\\Software\\App"], "write": True,
                     "write_paths": ["HKCU\\Software\\App"]},
        "scheduled_tasks": "manage",
    }, "diagnostics": {"crash": {"enabled": True}}}, windows=True)
    assert not available_tools(policy) & PHASE1_TOOLS


def test_a_pre_phase1_device_keeps_exactly_its_scopes_and_tools(tmp_path, workspace):
    """An agent.yaml without `scopes`, enrolled with the default scopes, gains nothing."""
    assert LEGACY_SCOPES == ("computer:read", "computer:write", "computer:execute", "computer:process",
                             "desktop:observe", "media:discover")
    assert not set(PHASE1_SCOPES) & set(LEGACY_SCOPES)

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, scopes=LEGACY_SCOPES):
            conn = gw.hub.connection(DEVICE)
            async with client(gw) as c:
                listed = {t.name for t in await c.list_tools()}
            return set(conn.tools), listed

    offered, listed = asyncio.run(scenario())
    assert not offered & PHASE1_TOOLS and not listed & PHASE1_TOOLS


# ------------------------------------------------------------------ criterion 13: the catalogue


def test_argument_scopes_do_not_change_the_catalogue_and_are_named_when_missing(tmp_path, workspace, stubbed):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES):
            async with client(gw, token=(SCOPE_LOGS_READ,)) as narrow, client(gw) as wide, \
                    client(gw, token=(SCOPE_READ,)) as without:
                schemas = []
                for c in (narrow, wide):
                    tool = next(t for t in await c.list_tools() if t.name == "read_logs")
                    schemas.append(tool.inputSchema)
                with pytest.raises(ToolError, match=f"needs {SCOPE_LOGS_SECURITY}"):
                    await narrow.call_tool("read_logs", {"log": "security", "device": DEVICE})
                await narrow.call_tool("read_logs", {"log": "application", "device": DEVICE})
                hidden = "read_logs" not in {t.name for t in await without.list_tools()}
                return schemas, hidden

    (narrow_schema, wide_schema), hidden = asyncio.run(scenario())
    assert narrow_schema == wide_schema and narrow_schema["properties"]["log"]["enum"] == ["system", "application", "security"]
    assert hidden
    assert [kw["log"] for _, kw in stubbed] == ["application"]  # the security call never reached the device


# ------------------------------------------------------------------ criterion 7: secrets never come back


def test_secrets_never_reach_outputs_or_either_audit_log_with_every_scope(tmp_path, workspace, monkeypatch):
    """Real tool code on fake platforms, every scope held: arguments, environment and log contents stay out."""
    from test_logs import FakeJournal, entry
    from test_tasks import SID as TASK_SID
    from test_tasks import FakeSchtasks
    from test_windows_registry import FakeRegistry

    class ServiceListing:
        """A Windows-like service whose command line carries a secret, described by the real view code."""

        windows = True

        def unit(self, name):
            return name.strip()

        def list_names(self, deadline):
            return [("myapp", "My App")]

        def describe(self, units, deadline):
            return [services._service_view(
                name=u, display_name="My App", state="running", platform_state="RUNNING", start_type="automatic",
                pid=4, account="LocalSystem",
                split=services.split_windows_command(f'"C:\\App\\myapp.exe" --password {SECRET}'),
            ) for u in units]

    backend = ServiceListing()
    monkeypatch.setattr(services, "supported", lambda p: True)
    monkeypatch.setattr(services, "backend_for", lambda p: backend)
    journal = FakeJournal(tmp_path / "journalctl")
    journal.set([entry("an app line", SYSLOG_IDENTIFIER="app"), entry(f"sudo {SECRET}", SYSLOG_IDENTIFIER="sudo")])
    monkeypatch.setattr(logs, "JOURNALCTL_CANDIDATES", (str(journal.exe),))
    monkeypatch.setattr(logs.sys, "platform", "linux")
    monkeypatch.setattr(logs, "supported", lambda p: True)
    fake_registry = FakeRegistry()
    fake_registry.put("HKLM\\SYSTEM\\ControlSet001\\Services\\Foo\\Parameters", "ApiToken", 1, SECRET)
    fake_registry.make_link("HKLM\\SYSTEM\\CurrentControlSet", "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001")
    monkeypatch.setattr(registry, "supported", lambda p: True)
    monkeypatch.setattr(registry, "backend_for", lambda p: fake_registry)
    schtasks = FakeSchtasks()
    monkeypatch.setattr(tasks, "_runner", lambda: schtasks)
    monkeypatch.setattr(tasks, "_sid", lambda: TASK_SID)
    monkeypatch.setattr(tasks, "supported", lambda p: True)
    monkeypatch.setattr(tasks, "manage_supported", lambda p: True)
    original = dispatch.available_tools
    monkeypatch.setattr(dispatch, "available_tools", lambda policy: original(policy) | PHASE1_TOOLS)
    admin = {
        "services": {"read": True, "control": ["myapp"], "configure": True},
        "logs": {"read": True, "security": False},
        "registry": {"read": True, "read_paths": ["HKLM\\SYSTEM\\CurrentControlSet\\Services"]},
        "scheduled_tasks": "read",
    }

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES, admin=admin):
            remote = gw.hub.connection(DEVICE)
            assert remote is not None
            async with client(gw) as c:
                outputs = []
                for tool, args in (
                    ("list_services", {}), ("get_service", {"name": "myapp"}),
                    ("read_logs", {"log": "system"}),
                    ("read_registry", {"key": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Foo\\Parameters"}),
                ):
                    outputs.append((await c.call_tool(tool, {**args, "device": DEVICE})).structured_content)
                return outputs

    if dispatch.logs.IS_WINDOWS:
        pytest.skip("the fake journalctl is a POSIX script")
    outputs = asyncio.run(scenario())
    assert outputs[0]["services"] and outputs[1]["has_arguments"] is True
    assert outputs[3]["withheld"] == 1
    for blob in (json.dumps(outputs), (tmp_path / "gateway-audit.jsonl").read_text(encoding="utf-8"),
                 (tmp_path / "agent-audit.jsonl").read_text(encoding="utf-8")):
        assert SECRET not in blob
    assert "sudo" not in json.dumps(outputs[2])  # a security entry never in a general read
    assert outputs[1]["executable_path"] == "C:\\App\\myapp.exe" and outputs[1]["argument_count"] == 2


# ------------------------------------------------------------------ criterion 12: no subprocess, no shell


PHASE1_MODULES = ("services.py", "_scm.py", "logs.py", "_evt.py", "registry.py", "_winreg.py", "tasks.py", "crash.py")


@pytest.mark.parametrize("module", PHASE1_MODULES)
def test_phase1_modules_start_processes_only_through_proctree(module):
    source = Path(services.__file__).parent / module
    tree = ast.parse(source.read_text(encoding="utf-8"))
    popen_like = {"Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "subprocess":
            assert node.attr not in popen_like, f"{module} calls subprocess.{node.attr}"
            assert node.attr in {"DEVNULL", "PIPE", "TimeoutExpired", "list2cmdline"}, (module, node.attr)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
            assert node.attr not in {"system", "popen", "spawnl", "spawnv", "execv", "execl", "startfile"}, module
        if isinstance(node, ast.keyword) and node.arg == "shell":
            pytest.fail(f"{module} passes shell=")
        if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            pytest.fail(f"{module} imports names from subprocess")
    text = source.read_text(encoding="utf-8")
    if "subprocess" in text and "ProcessTree(" not in text and module != "registry.py":
        pytest.fail(f"{module} uses subprocess constants without starting processes through proctree")


def test_no_runtime_dependency_was_added_for_phase1():
    import tomllib

    project = tomllib.loads((Path(services.__file__).parents[3] / "pyproject.toml").read_text(encoding="utf-8"))
    names = {d.split(">")[0].split("=")[0].split("[")[0].strip().lower() for d in project["project"]["dependencies"]}
    assert not names & {"pywin32", "dbus-python", "pydbus", "python-systemd", "systemd-python", "lxml"}


# ------------------------------------------------------------------ criterion 14: existing boundaries hold


def test_existing_boundaries_hold_with_every_admin_setting_on(tmp_path, workspace, stubbed):
    (workspace / ".ssh").mkdir(exist_ok=True)
    (workspace / ".ssh" / "id_ed25519").write_text(SECRET, encoding="utf-8")
    admin = {"services": {"read": True}, "logs": {"read": True, "security": True}, "scheduled_tasks": "read"}

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES, admin=admin):
            async with client(gw) as c:
                for args in ({"path": "../outside.txt"}, {"path": ".ssh/id_ed25519"}):
                    with pytest.raises(ToolError, match="Denied by policy"):
                        await c.call_tool("read_file", {**args, "device": DEVICE})
                return (await c.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})).structured_content

    assert asyncio.run(scenario())["content"].startswith("alpha")
