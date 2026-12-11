"""Milestone 1.2: native service inspection and control (docs/phase-1-system-admin-design.md, "Services")."""

from __future__ import annotations

import ast
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer import services
from contextbridge.computer.audit import (
    CallAudit,
    ComputerAuditLog,
    bind_call,
    bounded_target,
    unbind_call,
)
from contextbridge.computer.authz import (
    TOOL_SCOPES,
    HostScopeDenied,
    host_authorize,
    load_host_scopes,
    needs_explicit_authorization,
    required_scopes,
)
from contextbridge.computer.dispatch import (
    SERVICE_CONFIGURE_TOOL,
    SERVICE_CONTROL_TOOLS,
    SERVICE_READ_TOOLS,
    SERVICE_TOOLS,
    Engine,
    available_tools,
    call_succeeded,
)
from contextbridge.computer.policy import (
    BUILTIN_PROTECTED_SERVICES,
    PolicyError,
    PolicyViolation,
    load_policy,
    service_key,
)
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_ADMIN_WRITE,
    SCOPE_EXECUTE,
    SCOPE_READ,
)
from contextbridge.computer.server import create_computer_server
from contextbridge.computer.services import (
    OperatingSystemDenied,
    ServiceCancelled,
    ServiceDenied,
    split_exec_start,
    split_windows_command,
)
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS

posix_only = pytest.mark.skipif(os.name == "nt", reason="drives a fake systemctl script")
windows_only = pytest.mark.skipif(os.name != "nt", reason="uses the Windows Service Control Manager")

EVERY = frozenset(ALL_SCOPES)
SECRET = "hunter2-s3cret"


def policy_with(workspace: Path, services_cfg: dict[str, Any] | None, *, windows: bool = False, **extra: Any):
    cfg: dict[str, Any] = {"filesystem": {"roots": [str(workspace)]}, **extra}
    if services_cfg is not None:
        cfg["admin"] = {"services": services_cfg}
    return load_policy(cfg, windows=windows)


@pytest.fixture
def supported(monkeypatch):
    monkeypatch.setattr(services, "supported", lambda policy: True)


# ------------------------------------------------------------------ scope and catalogue


def test_admin_write_is_a_new_scope_never_granted_by_default():
    assert SCOPE_ADMIN_WRITE in ALL_SCOPES
    assert SCOPE_ADMIN_WRITE not in LEGACY_SCOPES
    assert LEGACY_SCOPES == (
        "computer:read", "computer:write", "computer:execute", "computer:process", "desktop:observe", "media:discover",
    )
    assert SCOPE_ADMIN_WRITE not in load_host_scopes(None)  # an upgraded agent's ceiling does not gain it
    assert SCOPE_DESCRIPTIONS[SCOPE_ADMIN_WRITE] == (
        'Stop approved services. Starting services and changing configuration also need "Run commands"'
    )


def test_authorization_matrix_for_service_tools():
    assert TOOL_SCOPES["list_services"] == (SCOPE_READ,)
    assert TOOL_SCOPES["get_service"] == (SCOPE_READ,)
    assert TOOL_SCOPES["stop_service"] == (SCOPE_ADMIN_WRITE,)
    for tool in ("start_service", "restart_service", "set_service_start_type"):
        assert TOOL_SCOPES[tool] == (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)
        assert required_scopes(tool, {"name": "x"}) == (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)
    # Anything needing admin:write is never sent to, or run by, an agent that does not check scopes itself.
    for tool in SERVICE_CONTROL_TOOLS | {SERVICE_CONFIGURE_TOOL}:
        assert needs_explicit_authorization(tool)


@pytest.mark.parametrize("tool", ["start_service", "restart_service", "set_service_start_type"])
def test_host_refuses_admin_write_without_execute(tool):
    """admin:write alone never starts or restarts a service or changes a start type, at the device too."""
    with pytest.raises(HostScopeDenied, match="missing computer:execute"):
        host_authorize(tool, {"name": "x"}, ceiling=EVERY, authorized=(SCOPE_ADMIN_WRITE,))
    with pytest.raises(HostScopeDenied, match="missing admin:write"):
        host_authorize(tool, {"name": "x"}, ceiling=EVERY, authorized=(SCOPE_EXECUTE,))
    with pytest.raises(HostScopeDenied, match="own scope policy"):
        host_authorize(tool, {"name": "x"}, ceiling=frozenset(LEGACY_SCOPES), authorized=EVERY)
    assert host_authorize(tool, {"name": "x"}, ceiling=EVERY, authorized=(SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)) == {}


def test_host_stop_needs_admin_write_only_and_within_the_ceiling():
    assert host_authorize("stop_service", {"name": "x"}, ceiling=EVERY, authorized=(SCOPE_ADMIN_WRITE,)) == {}
    with pytest.raises(HostScopeDenied, match="own scope policy"):
        host_authorize("stop_service", {"name": "x"}, ceiling=frozenset(LEGACY_SCOPES), authorized=EVERY)
    with pytest.raises(HostScopeDenied, match="explicit authorization"):
        host_authorize("stop_service", {"name": "x"}, ceiling=EVERY, authorized=None)


# ------------------------------------------------------------------ host policy


def test_everything_is_off_until_the_owner_opts_in(workspace, supported):
    for windows in (False, True):
        policy = policy_with(workspace, None, windows=windows)
        assert not SERVICE_TOOLS & available_tools(policy)
        assert policy.summary()["services"] == {"read": False, "control": [], "configure": False}


def test_each_setting_enables_only_its_tools(workspace, supported):
    read = policy_with(workspace, {"read": True})
    assert SERVICE_TOOLS & available_tools(read) == SERVICE_READ_TOOLS
    control = policy_with(workspace, {"control": ["myapp"]})
    assert SERVICE_TOOLS & available_tools(control) == SERVICE_CONTROL_TOOLS
    configure = policy_with(workspace, {"control": ["myapp"], "configure": True})
    assert SERVICE_TOOLS & available_tools(configure) == SERVICE_CONTROL_TOOLS | {SERVICE_CONFIGURE_TOOL}
    nothing_to_configure = policy_with(workspace, {"configure": True})
    assert not SERVICE_TOOLS & available_tools(nothing_to_configure)


def test_no_service_tool_on_a_platform_that_does_not_implement_them(workspace, monkeypatch):
    monkeypatch.setattr(services, "supported", lambda policy: False)
    policy = policy_with(workspace, {"read": True, "control": ["myapp"], "configure": True})
    assert not SERVICE_TOOLS & available_tools(policy)


def test_supported_needs_the_real_platform(workspace, monkeypatch):
    windows = policy_with(workspace, {"read": True}, windows=True)
    assert services.supported(windows) == (os.name == "nt")
    monkeypatch.setattr(services, "SYSTEMCTL_CANDIDATES", ())
    assert not services.supported(policy_with(workspace, {"read": True}))


@pytest.mark.parametrize("windows", [False, True])
@pytest.mark.parametrize("name", BUILTIN_PROTECTED_SERVICES)
def test_a_config_controlling_a_protected_service_fails_to_load(workspace, windows, name):
    for spelling in (name, name.upper(), name.lower()):
        with pytest.raises(PolicyError, match="protected service"):
            policy_with(workspace, {"control": ["myapp", spelling]}, windows=windows)


def test_protection_covers_linux_suffixes_contextbridge_and_added_entries(workspace):
    for name in ("sshd.service", "SSH.SERVICE", "systemd-journald.service", "contextbridge-agent.service",
                 "ContextBridge-Gateway", "contextbridge"):
        with pytest.raises(PolicyError, match="protected"):
            policy_with(workspace, {"control": [name]})
    for name in ("ContextBridge Agent", "CONTEXTBRIDGE"):
        with pytest.raises(PolicyError, match="protected"):
            policy_with(workspace, {"control": [name]}, windows=True)
    # An added entry is protected exactly like a built-in one, by any spelling.
    with pytest.raises(PolicyError, match="protected"):
        policy_with(workspace, {"control": ["Cloudflared.service"], "protected_additional": ["cloudflared"]})


def test_no_setting_removes_a_builtin_protection(workspace):
    with pytest.raises(PolicyError, match="unknown setting"):
        policy_with(workspace, {"protected": [], "control": ["sshd"]})
    with pytest.raises(PolicyError, match="unknown setting"):
        policy_with(workspace, {"protected_remove": ["sshd"]})
    policy = policy_with(workspace, {"protected_additional": []})
    assert "sshd.service" in policy.services.protected_keys(windows=False)
    assert "termservice" in policy.services.protected_keys(windows=True)


def test_linux_control_is_limited_to_plain_service_units(workspace):
    for name in ("multi-user.target", "ssh.socket", "logrotate.timer", "getty@tty1.service", "-x", "a/b"):
        with pytest.raises(PolicyError, match="admin.services.control"):
            policy_with(workspace, {"control": [name]})
    assert service_key("org.cups.cupsd", windows=False) == "org.cups.cupsd.service"


def test_invalid_admin_settings_are_errors(workspace):
    with pytest.raises(PolicyError):
        policy_with(workspace, {"read": "yes"})
    with pytest.raises(PolicyError):
        policy_with(workspace, {"control": "myapp"})
    with pytest.raises(PolicyError):
        load_policy({"filesystem": {"roots": [str(workspace)]}, "admin": ["services"]})


# ------------------------------------------------------------------ withheld configuration


@pytest.mark.parametrize(
    ("command", "path", "count"),
    [
        (r'"C:\Program Files\App\app.exe" --token hunter2 -v', r"C:\Program Files\App\app.exe", 3),
        (r"C:\Windows\system32\svchost.exe -k netsvcs -p", r"C:\Windows\system32\svchost.exe", 3),
        (r"C:\Windows\System32\spoolsv.exe", r"C:\Windows\System32\spoolsv.exe", 0),
        (r'"C:\a b\x.exe"', r"C:\a b\x.exe", 0),
        (r'"C:\a b\x.exe" "one arg" two', r"C:\a b\x.exe", 2),
        (r'"C:\x.exe" a\"b c', r"C:\x.exe", 2),
        (r'"C:\x.exe" "a""b" c', r"C:\x.exe", 1),  # a"b c: "" ends the quoted part (shell32)
        (r'"C:\x.exe" "a""b"" c', r"C:\x.exe", 2),
        (r'"C:\x.exe" a\\\\"b c"', r"C:\x.exe", 1),
    ],
)
def test_windows_path_is_split_from_its_arguments(command, path, count):
    assert split_windows_command(command) == (path, count, None)


@pytest.mark.parametrize(
    "command",
    [
        r"C:\Program Files\App\app.exe --password hunter2",  # unquoted path with a space: ambiguous
        r'"C:\Program Files\App\app.exe --password hunter2',  # no closing quote
        r'"C:\a.exe"--password',  # nothing separates the path from what follows
    ],
)
def test_ambiguous_windows_paths_are_withheld_too(command):
    path, count, reason = split_windows_command(command)
    assert path is None and count is None and "could not be separated" in reason


def test_linux_exec_start_gives_path_and_count_only():
    line = "{ path=/usr/bin/app ; argv[]=/usr/bin/app --token hunter2 -v ; ignore_errors=no ; start_time=[n/a] }"
    assert split_exec_start([line]) == ("/usr/bin/app", 3, None)
    assert split_exec_start([]) == (None, None, "the unit has no start command")
    assert split_exec_start([line, line])[0] is None
    weird = "{ path=/usr/bin/a ; argv[]=x ; argv[]=y ; ignore_errors=no }"
    assert split_exec_start([weird])[0] is None


@windows_only
def test_argument_count_matches_command_line_to_argv():  # pragma: no cover - Windows
    import ctypes
    from ctypes import wintypes

    shell32 = ctypes.WinDLL("shell32")
    shell32.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
    kernel32 = ctypes.WinDLL("kernel32")
    for command in (
        r'"C:\x.exe" a\"b c', r'"C:\x.exe" "a""b" c', r'"C:\x.exe" "a""b"" c', r'"C:\x.exe" a\\\\"b c"',
        r'"C:\x.exe" "" x',
        r"C:\Windows\system32\svchost.exe -k netsvcs -p", r'"C:\x.exe"    a   "b c" d\\',
    ):
        argc = ctypes.c_int(0)
        argv = shell32.CommandLineToArgvW(command, ctypes.byref(argc))
        expected_path = argv[0]
        kernel32.LocalFree(argv)
        assert split_windows_command(command) == (expected_path, argc.value - 1, None), command


# ------------------------------------------------------------------ a fake systemctl

FAKE_SYSTEMCTL = r'''#!{python}
import json, os, subprocess, sys, time
STATE = {state!r}
LOG = {log!r}
with open(STATE) as fh:
    state = json.load(fh)
args = sys.argv[1:]
with open(LOG, "a") as fh:
    fh.write(json.dumps({{"argv": args, "path": os.environ.get("PATH"), "env": sorted(os.environ)}}) + "\n")
opts = [a for a in args if a.startswith("--") and a != "--"]
rest = [a for a in args if not (a.startswith("--") and a != "--")]
verb = rest[0]
units = rest[2:] if len(rest) > 1 and rest[1] == "--" else rest[1:]
behavior = state.get("behavior", {{}})

def hang():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    with open(state["pidfile"], "w") as fh:
        fh.write(f"{{os.getpid()}} {{child.pid}}")
    time.sleep(60)

def unit_of(name):
    for unit, props in state["units"].items():
        if name == unit or name in props.get("Names", "").split():
            return unit, props
    return name, None

if verb == "list-units":
    if behavior.get("list") == "hang":
        hang()
    for unit, props in state["units"].items():
        print(f"{{unit}} loaded {{props['ActiveState']}} {{props.get('SubState', 'dead')}} {{props.get('Description', '')}}")
elif verb == "show":
    wanted = [p for o in opts if o.startswith("--property=") for p in o[len("--property="):].split(",")]
    blocks = []
    for name in units:
        unit, props = unit_of(name)
        lines = []
        for prop in wanted:
            if props is None:
                value = {{"Id": name, "Names": name, "LoadState": "not-found"}}.get(prop, "")
            elif prop == "Id":
                value = unit
            elif prop == "Names":
                value = props.get("Names", unit)
            elif prop == "LoadState":
                value = "loaded"
            else:
                value = props.get(prop, "")
            for item in (value if isinstance(value, list) else [value]):
                lines.append(f"{{prop}}={{item}}")
        blocks.append("\n".join(lines))
    print("\n\n".join(blocks))
elif verb in ("start", "stop", "restart", "enable", "disable"):
    how = behavior.get(verb)
    if how == "deny":
        print(f"Failed to {{verb}} {{units[0]}}: Access denied", file=sys.stderr)
        sys.exit(1)
    if how == "hang":
        hang()
    unit, props = unit_of(units[0])
    if props is None:
        print(f"Failed to {{verb}} {{units[0]}}: Unit {{units[0]}} not found.", file=sys.stderr)
        sys.exit(5)
    if how == "pending":
        props["Job"] = "42"
    elif verb == "stop":
        props["ActiveState"] = "inactive"
    elif verb in ("start", "restart"):
        props["ActiveState"] = "active"
    elif verb == "enable":
        props["UnitFileState"] = "enabled"
    else:
        props["UnitFileState"] = "disabled"
    with open(STATE, "w") as fh:
        json.dump(state, fh)
'''

UNITS: dict[str, dict[str, Any]] = {
    "myapp.service": {
        "Description": "My app", "ActiveState": "active", "SubState": "running", "UnitFileState": "enabled",
        "MainPID": "4242", "User": "app", "Names": "myapp.service myapp-alias.service",
        "ExecStart": f"{{ path=/opt/myapp/bin/myapp ; argv[]=/opt/myapp/bin/myapp --password={SECRET} -v ; "
                     "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }",
        "Environment": f"API_TOKEN={SECRET}",
        "EnvironmentFile": "/etc/myapp/secrets.env (ignore_errors=no)",
    },
    "worker.service": {
        "Description": "Worker", "ActiveState": "inactive", "SubState": "dead", "UnitFileState": "disabled",
        "MainPID": "0", "ExecStart": "{ path=/usr/bin/worker ; argv[]=/usr/bin/worker ; ignore_errors=no }",
    },
    "sshd.service": {
        "Description": "OpenSSH", "ActiveState": "active", "SubState": "running", "UnitFileState": "enabled",
        "MainPID": "100", "Names": "sshd.service ssh.service",
        "ExecStart": "{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }",
    },
    # Looks harmless by name, but is the protected journald under another name.
    "logsink.service": {
        "Description": "Log sink", "ActiveState": "active", "Names": "logsink.service systemd-journald.service",
    },
    # Stopping it would stop sshd (sshd requires it).
    "netbase.service": {"Description": "Base", "ActiveState": "active", "RequiredBy": "middle.service"},
    "middle.service": {"Description": "Middle", "ActiveState": "active", "RequiredBy": "ssh.service"},
    # Starting it would stop sshd through a conflict.
    "rival.service": {"Description": "Rival", "ActiveState": "inactive", "Wants": "helper.service"},
    "helper.service": {"Description": "Helper", "ActiveState": "inactive", "Conflicts": "ssh.service"},
}


class FakeSystemctl:
    def __init__(self, root: Path) -> None:
        root.mkdir(parents=True, exist_ok=True)
        self.state_path = root / "state.json"
        self.log_path = root / "calls.jsonl"
        self.pidfile = root / "pids"
        self.exe = root / "systemctl"
        self.write({"units": json.loads(json.dumps(UNITS)), "pidfile": str(self.pidfile)})
        self.exe.write_text(
            FAKE_SYSTEMCTL.format(python=sys.executable, state=str(self.state_path), log=str(self.log_path)),
            encoding="utf-8",
        )
        self.exe.chmod(0o755)

    def write(self, state: dict[str, Any]) -> None:
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def state(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def behave(self, **behavior: str) -> None:
        state = self.state()
        state["behavior"] = behavior
        self.write(state)

    def calls(self) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        return [json.loads(line) for line in self.log_path.read_text(encoding="utf-8").splitlines()]

    def verbs(self) -> list[str]:
        out = []
        for call in self.calls():
            rest = [a for a in call["argv"] if not (a.startswith("--") and a != "--")]
            out.append(rest[0])
        return out


@pytest.fixture
def fake(tmp_path, monkeypatch):
    fake = FakeSystemctl(tmp_path / "systemctl")
    monkeypatch.setattr(services, "SYSTEMCTL_CANDIDATES", (str(fake.exe),))
    monkeypatch.setattr(services.sys, "platform", "linux")
    monkeypatch.setattr(services, "POLL_SECONDS", 0.02)
    return fake


def linux(workspace, **services_cfg):
    cfg = {"read": True, "control": ["myapp", "worker", "netbase", "rival", "logsink-ok"], "configure": True}
    cfg.update(services_cfg)
    return policy_with(workspace, cfg)


def _no_secret(value: Any) -> None:
    text = json.dumps(value)
    assert SECRET not in text and "secrets.env" not in text and "API_TOKEN" not in text


@posix_only
def test_list_and_get_return_only_the_fixed_fields(workspace, fake):
    policy = linux(workspace)
    listing = services.list_services(policy)
    assert listing["total"] == len(UNITS)
    by_name = {s["name"]: s for s in listing["services"]}
    myapp = by_name["myapp.service"]
    assert myapp == {
        "name": "myapp.service", "display_name": "My app", "state": "running", "platform_state": "active (running)",
        "start_type": "enabled", "pid": 4242, "account": "app", "executable_path": "/opt/myapp/bin/myapp",
        "has_arguments": True, "argument_count": 2,
    }
    assert by_name["worker.service"]["has_arguments"] is False and by_name["worker.service"]["pid"] is None
    assert services.get_service(policy, "myapp") == myapp
    _no_secret(listing)
    # Only an explicit property list is ever requested, and never the environment.
    for call in fake.calls():
        props = [a for a in call["argv"] if a.startswith("--property=")]
        if "show" in call["argv"]:
            assert len(props) == 1
            for prop in props[0][len("--property="):].split(","):
                assert prop in set(services.SHOW_PROPERTIES) | {"Job", *services.STOP_PROPAGATION,
                                                               *services.START_PULLS, *services.START_STOPS}
                assert not prop.startswith("Environment")


@posix_only
def test_list_filters_and_pages(workspace, fake):
    policy = linux(workspace)
    page = services.list_services(policy, filter="SERVICE", offset=1, limit=2)
    assert [s["name"] for s in page["services"]] == ["logsink.service", "middle.service"]
    assert page["truncated"] and page["next_offset"] == 3
    assert services.list_services(policy, filter="my app")["total"] == 1
    assert services.list_services(policy, limit=100000)["total"] == len(UNITS)  # capped, not refused


@posix_only
def test_reads_need_the_read_setting(workspace, fake):
    policy = linux(workspace, read=False)
    with pytest.raises(ServiceDenied, match="admin.services.read"):
        services.list_services(policy)
    with pytest.raises(ServiceDenied):
        services.get_service(policy, "myapp")
    assert fake.calls() == []


@posix_only
def test_systemctl_comes_from_a_fixed_directory_never_path(workspace, fake, tmp_path, monkeypatch):
    hostile = tmp_path / "hostile"
    hostile.mkdir()
    marker = tmp_path / "hostile-ran"
    trap = hostile / "systemctl"
    trap.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    trap.chmod(0o755)
    monkeypatch.setenv("PATH", f"{hostile}{os.pathsep}{os.environ.get('PATH', '')}")
    # With the real candidate list, PATH is never consulted.
    monkeypatch.setattr(services, "SYSTEMCTL_CANDIDATES", ("/nonexistent/systemctl",))
    assert services.systemctl_path() is None
    monkeypatch.setattr(services, "SYSTEMCTL_CANDIDATES", (str(fake.exe),))
    services.list_services(linux(workspace))
    assert not marker.exists()
    # The child gets a fixed PATH and environment, not the agent's.
    assert {c["path"] for c in fake.calls()} == {services._CHILD_ENV["PATH"]}
    assert all(not {"PATH_HOSTILE", "API_TOKEN"} & set(c["env"]) for c in fake.calls())


@posix_only
def test_stop_submits_without_force_and_reports_completion(workspace, fake):
    result = services.control_service(linux(workspace), "myapp", "stop")
    assert result["outcome"] == "completed" and result["succeeded"]
    assert result["state_before"] == "running" and result["state"] == "stopped"
    assert call_succeeded("stop_service", result)
    (stop,) = [c["argv"] for c in fake.calls() if "stop" in c["argv"]]
    assert stop[-3:] == ["stop", "--", "myapp.service"]
    assert "--no-block" in stop and "--force" not in stop and "-f" not in stop
    assert "--no-ask-password" in stop and "--system" in stop


@posix_only
def test_start_restart_and_start_type(workspace, fake):
    policy = linux(workspace)
    assert services.control_service(policy, "worker", "start")["state"] == "running"
    assert services.control_service(policy, "worker", "restart")["outcome"] == "completed"
    changed = services.set_start_type(policy, "worker", "automatic")
    assert changed["outcome"] == "completed" and changed["succeeded"] and changed["state"] == "enabled"
    assert services.set_start_type(policy, "worker", "disabled")["state"] == "disabled"
    assert "enable" in fake.verbs() and "disable" in fake.verbs()
    with pytest.raises(PolicyViolation, match="start_type"):
        services.set_start_type(policy, "worker", "boot")


@posix_only
def test_a_service_outside_the_allowlist_cannot_be_controlled(workspace, fake):
    policy = linux(workspace)
    for operation in ("stop", "start", "restart"):
        with pytest.raises(ServiceDenied, match="admin.services.control"):
            services.control_service(policy, "sshd", operation)
    with pytest.raises(ServiceDenied, match="admin.services.control"):
        services.set_start_type(policy, "middle", "disabled")
    assert not {"stop", "start", "restart", "enable", "disable"} & set(fake.verbs())


@posix_only
def test_an_alias_cannot_reach_a_protected_unit(workspace, fake):
    """logsink.service is allowed by name, but systemd also knows it as systemd-journald.service."""
    policy = linux(workspace, control=["logsink"])
    for operation in ("stop", "restart", "start"):
        with pytest.raises(ServiceDenied, match="protected"):
            services.control_service(policy, "logsink.service", operation)
    with pytest.raises(ServiceDenied, match="protected"):
        services.set_start_type(policy, "logsink", "disabled")
    assert not {"stop", "start", "restart", "disable"} & set(fake.verbs())


@posix_only
def test_a_stop_that_would_stop_a_protected_unit_is_refused(workspace, fake):
    """netbase is required (through middle) by ssh, an alias of protected sshd."""
    for operation in ("stop", "restart"):
        with pytest.raises(ServiceDenied, match=r"would also stop protected.*ssh"):
            services.control_service(linux(workspace), "netbase", operation)
    assert "stop" not in fake.verbs() and "restart" not in fake.verbs()


@posix_only
def test_a_start_that_would_stop_a_protected_unit_is_refused(workspace, fake):
    """rival wants helper, which conflicts with ssh."""
    with pytest.raises(ServiceDenied, match=r"conflicts with"):
        services.control_service(linux(workspace), "rival", "start")
    assert "start" not in fake.verbs()


@posix_only
def test_an_added_protected_service_is_protected_like_a_builtin(workspace, fake):
    # Refused at load time when listed directly ...
    with pytest.raises(PolicyError):
        linux(workspace, control=["worker"], protected_additional=["Worker"])
    # ... and at run time through an alias that resolves to it.
    policy = linux(workspace, control=["myapp-alias"], protected_additional=["myapp"])
    with pytest.raises(ServiceDenied, match="protected"):
        services.control_service(policy, "myapp-alias", "stop")


@posix_only
def test_the_operating_system_refusing_is_reported_distinctly(workspace, fake):
    fake.behave(stop="deny")
    with pytest.raises(OperatingSystemDenied, match="Denied by the operating system.*Access denied.*polkit"):
        services.control_service(linux(workspace), "myapp", "stop")


# ------------------------------------------------------------------ deadlines and outcomes


def _record(tmp_path: Path):
    log = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    call = CallAudit(log, "r1", "stop_service", "test")
    return call, log


def _audit(tmp_path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]


def _dead(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    try:  # a zombie is dead too
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().split(")")[1].split()[0] == "Z"
    except OSError:
        return True
    return False


@posix_only
def test_a_read_that_runs_out_of_time_is_ended_with_its_whole_tree(workspace, fake, monkeypatch):
    monkeypatch.setattr(services, "DEADLINE_SECONDS", 1.0)
    fake.behave(list="hang")
    started = time.monotonic()
    with pytest.raises(ServiceCancelled, match="cancelled.*nothing was changed"):
        services.list_services(linux(workspace))
    assert time.monotonic() - started < 10
    pids = [int(p) for p in fake.pidfile.read_text().split()]
    deadline = time.monotonic() + 5
    while not all(_dead(p) for p in pids) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert all(_dead(p) for p in pids), pids  # the systemctl process and its child


@posix_only
def test_a_write_ended_mid_run_is_indeterminate_never_cancelled(workspace, fake, monkeypatch, tmp_path):
    monkeypatch.setattr(services, "DEADLINE_SECONDS", 1.5)
    fake.behave(stop="hang")
    call, log = _record(tmp_path)
    token = bind_call(call)
    try:
        result = services.control_service(linux(workspace), "myapp", "stop")
    finally:
        unbind_call(token)
        log.close()
    assert result["outcome"] == "indeterminate" and result["step"] == "stop"
    assert result["check_with"] == "get_service" and not call_succeeded("stop_service", result)
    events = _audit(tmp_path)
    assert [e["event"] for e in events] == ["started", "cancelled_indeterminate"]
    assert events[0]["target"] == "myapp.service" and events[1]["target"] == "myapp.service"
    pids = [int(p) for p in fake.pidfile.read_text().split()]
    assert all(_dead(p) for p in pids)


@posix_only
def test_a_write_accepted_but_unfinished_is_submitted(workspace, fake, monkeypatch, tmp_path):
    monkeypatch.setattr(services, "DEADLINE_SECONDS", 1.0)
    fake.behave(stop="pending")  # systemd accepted the job; it never finishes
    call, log = _record(tmp_path)
    token = bind_call(call)
    try:
        result = services.control_service(linux(workspace), "myapp", "stop")
    finally:
        unbind_call(token)
        log.close()
    assert result["outcome"] == "submitted" and "may still change" in result["note"]
    assert result["state"] == "running"  # the last state observed
    assert [e["event"] for e in _audit(tmp_path)] == ["started", "cancelled_after_submit"]


@posix_only
def test_a_write_cancelled_before_submission_is_cancelled(workspace, fake, tmp_path):
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ServiceCancelled, match="nothing was submitted"):
        services.control_service(linux(workspace), "myapp", "stop", cancel=cancel)
    assert "stop" not in fake.verbs()


class Backend:
    """An in-memory backend for the orchestration rules, on either platform's rules."""

    def __init__(self, *, windows: bool, block_submit: float = 0.0) -> None:
        self.windows = windows
        self.states = {"myapp": "running", "spooler": "running"}
        self.submitted: list[tuple[str, str]] = []
        self.block_submit = block_submit
        self.cancel_after_check: threading.Event | None = None

    def unit(self, name):
        return name.strip()

    def protected_identities(self, keys, deadline):
        return set(keys)

    def identities(self, unit, deadline):
        return {unit.casefold()}

    def stop_impact(self, unit, deadline):
        return set()

    def start_impact(self, unit, deadline):
        return set()

    def state(self, unit, deadline, step):
        if self.cancel_after_check is not None:
            self.cancel_after_check.set()
        return self.states[unit.casefold()]

    def poll(self, unit, deadline, step):
        state = self.state(unit, deadline, step)
        return state, False

    def submit(self, unit, operation, deadline):
        if self.block_submit:
            services.run_with_deadline(lambda: time.sleep(self.block_submit), deadline, operation)
        self.submitted.append((unit, operation))
        self.states[unit.casefold()] = "stopped" if operation == "stop" else "running"


def test_a_native_call_that_has_not_returned_is_indeterminate(workspace, monkeypatch, supported):
    monkeypatch.setattr(services, "DEADLINE_SECONDS", 0.5)
    backend = Backend(windows=True, block_submit=5)
    monkeypatch.setattr(services, "backend_for", lambda policy: backend)
    policy = policy_with(workspace, {"control": ["MyApp"]}, windows=True)
    result = services.control_service(policy, "myapp", "stop")  # case-insensitive allowlist on Windows
    assert result["outcome"] == "indeterminate" and backend.submitted == []


def test_a_cancel_after_the_checks_but_before_submission_is_cancelled(workspace, monkeypatch, supported):
    backend = Backend(windows=True)
    backend.cancel_after_check = threading.Event()
    monkeypatch.setattr(services, "backend_for", lambda policy: backend)
    policy = policy_with(workspace, {"control": ["myapp"]}, windows=True)
    result = services.control_service(policy, "myapp", "stop", cancel=backend.cancel_after_check)
    assert result["outcome"] == "cancelled" and backend.submitted == []


def test_windows_restart_is_stop_then_start(workspace, monkeypatch, supported):
    backend = Backend(windows=True)
    monkeypatch.setattr(services, "backend_for", lambda policy: backend)
    policy = policy_with(workspace, {"control": ["myapp"]}, windows=True)
    result = services.control_service(policy, "MYAPP", "restart")
    assert result["outcome"] == "completed" and result["succeeded"]
    assert backend.submitted == [("MYAPP", "stop"), ("MYAPP", "start")]


def test_windows_protected_names_are_refused_in_any_case_and_by_dependents(workspace, monkeypatch, supported):
    backend = Backend(windows=True)
    monkeypatch.setattr(services, "backend_for", lambda policy: backend)
    backend.stop_impact = lambda unit, deadline: {"termservice"}
    policy = policy_with(workspace, {"control": ["spooler"]}, windows=True)
    with pytest.raises(ServiceDenied, match=r"would also stop protected.*termservice"):
        services.control_service(policy, "Spooler", "stop")
    # A name the SCM resolves to a protected service is refused too.
    backend.stop_impact = lambda unit, deadline: set()
    backend.identities = lambda unit, deadline: {"spooler", "eventlog"}
    with pytest.raises(ServiceDenied, match="protected"):
        services.control_service(policy, "spooler", "stop")
    assert backend.submitted == []


# ------------------------------------------------------------------ audit target


def test_audit_target_is_bounded_escaped_and_hashed():
    assert bounded_target("Spooler") == "Spooler"
    assert bounded_target("a\nb\rc\x1bd") == "abc\\x1bd"
    long = "x" * 300
    bounded = bounded_target(long)
    assert bounded.startswith("x" * 256 + "...(sha256:") and len(bounded) < 340


# ------------------------------------------------------------------ the gateway


def _server(workspace, tmp_path, monkeypatch, scopes, backend):
    monkeypatch.setattr(services, "supported", lambda policy: True)
    monkeypatch.setattr(services, "backend_for", lambda policy: backend)
    from test_remote import allow_scopes

    policy = policy_with(workspace, {"read": False, "control": ["myapp"], "configure": True}, windows=True)
    audit = ComputerAuditLog(tmp_path / "gw.jsonl", echo=False)
    return create_computer_server(policy, audit=audit, authorize=allow_scopes(*scopes))


def _run(server, fn):
    import anyio

    async def go():
        async with Client(server) as client:
            return await fn(client)

    return anyio.run(go)


def test_gateway_lists_and_runs_stop_with_admin_write_alone(workspace, tmp_path, monkeypatch):
    backend = Backend(windows=True)
    server = _server(workspace, tmp_path, monkeypatch, (SCOPE_ADMIN_WRITE,), backend)

    async def scenario(client):
        names = {t.name for t in await client.list_tools()}
        result = (await client.call_tool("stop_service", {"name": "myapp"})).structured_content
        with pytest.raises(ToolError, match="not authorized for 'start_service'"):
            await client.call_tool("start_service", {"name": "myapp"})
        return names, result

    names, result = _run(server, scenario)
    assert "stop_service" in names
    assert not {"start_service", "restart_service", "set_service_start_type"} & names
    assert result["outcome"] == "completed"
    assert backend.submitted == [("myapp", "stop")]


def test_gateway_needs_both_scopes_to_start(workspace, tmp_path, monkeypatch):
    backend = Backend(windows=True)
    backend.states["myapp"] = "stopped"
    server = _server(workspace, tmp_path, monkeypatch, (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE), backend)

    async def scenario(client):
        names = {t.name for t in await client.list_tools()}
        await client.call_tool("start_service", {"name": "myapp"})
        return names

    assert SERVICE_CONTROL_TOOLS | {SERVICE_CONFIGURE_TOOL} <= _run(server, scenario)
    assert backend.submitted == [("myapp", "start")]


def test_gateway_without_admin_write_cannot_stop(workspace, tmp_path, monkeypatch):
    backend = Backend(windows=True)
    server = _server(workspace, tmp_path, monkeypatch, tuple(LEGACY_SCOPES), backend)

    async def scenario(client):
        names = {t.name for t in await client.list_tools()}
        with pytest.raises(ToolError):
            await client.call_tool("stop_service", {"name": "myapp"})
        return names

    assert not SERVICE_CONTROL_TOOLS & _run(server, scenario)
    assert backend.submitted == []


# ------------------------------------------------------------------ the device, with the gateway bypassed


def test_agent_refuses_service_writes_the_gateway_should_have_refused(tmp_path, workspace, monkeypatch):
    """Acceptance 1: the host denies an unauthorized call even when it arrives without the gateway's check."""
    import asyncio

    from test_host_authorization import agent_events, raw_call
    from test_remote import DEVICE, connected_agent, gateway

    backend = Backend(windows=False)
    monkeypatch.setattr(services, "supported", lambda policy: True)
    monkeypatch.setattr(services, "backend_for", lambda policy: backend)
    admin = {"services": {"control": ["myapp"]}}

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=list(ALL_SCOPES), admin=admin
        ):
            assert "stop_service" in gw.hub.connection(DEVICE).tools
            denied = await raw_call(gw, "start_service", {"name": "myapp"}, scopes=[SCOPE_ADMIN_WRITE])
            allowed = await raw_call(gw, "stop_service", {"name": "myapp"}, scopes=[SCOPE_ADMIN_WRITE])
            return denied, allowed

    denied, allowed = asyncio.run(scenario())
    assert denied["ok"] is False and "computer:execute" in denied["error"]["message"]
    assert allowed["ok"] is True and allowed["result"]["outcome"] == "completed"
    assert backend.submitted == [("myapp", "stop")]
    assert agent_events(tmp_path, "denied")


def test_agent_with_the_default_ceiling_never_offers_service_writes(tmp_path, workspace, monkeypatch):
    import asyncio

    from test_remote import DEVICE, connected_agent, gateway

    monkeypatch.setattr(services, "supported", lambda policy: True)
    admin = {"services": {"read": True, "control": ["myapp"], "configure": True}}

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, admin=admin):
            return gw.hub.connection(DEVICE).tools

    tools = asyncio.run(scenario())
    assert SERVICE_READ_TOOLS <= tools  # computer:read is in the default ceiling
    assert not (SERVICE_CONTROL_TOOLS | {SERVICE_CONFIGURE_TOOL}) & tools


# ------------------------------------------------------------------ no direct subprocess use


def test_service_modules_never_call_subprocess_or_a_shell():
    """Acceptance 12: every child process goes through proctree, with an argument list and no shell."""
    src = Path(services.__file__).parent
    for module in ("services.py", "_scm.py"):
        tree = ast.parse((src / module).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "subprocess":
                assert node.attr in {"DEVNULL", "PIPE", "TimeoutExpired"}, (module, node.attr)
            if isinstance(node, ast.Attribute) and node.attr in {"system", "popen", "spawnl", "execv"}:
                pytest.fail(f"{module} uses os.{node.attr}")
            if isinstance(node, ast.keyword) and node.arg == "shell":
                pytest.fail(f"{module} passes shell=")


def test_engine_routes_service_tools(workspace, monkeypatch, supported):
    backend = Backend(windows=True)
    monkeypatch.setattr(services, "backend_for", lambda policy: backend)
    engine = Engine(policy_with(workspace, {"control": ["myapp"]}, windows=True))
    assert engine.execute("stop_service", {"name": "myapp"})["outcome"] == "completed"
    with pytest.raises(PolicyViolation):
        engine.execute("list_services", {})  # read is off
    with pytest.raises(Exception, match="name"):
        engine.execute("stop_service", {})


@windows_only
def test_windows_scm_reads_real_services(workspace):  # pragma: no cover - Windows
    policy = policy_with(workspace, {"read": True}, windows=True)
    listing = services.list_services(policy, filter="EventLog")
    names = {s["name"].casefold() for s in listing["services"]}
    assert "eventlog" in names
    event_log = services.get_service(policy, "eventlog")
    assert event_log["state"] == "running" and event_log["start_type"] == "automatic"
    assert event_log["executable_path"].casefold().endswith("svchost.exe")
    assert event_log["has_arguments"] is True and event_log["argument_count"] >= 2
    assert set(event_log) <= {
        "name", "display_name", "state", "platform_state", "start_type", "pid", "account", "executable_path",
        "has_arguments", "argument_count", "executable_path_withheld",
    }
    with pytest.raises(services.ServiceNotFound):
        services.get_service(policy, "contextbridge-no-such-service")
    full = services.list_services(policy, limit=1000)
    assert full["total"] >= 50 and len(full["services"]) == min(full["total"], 1000)



