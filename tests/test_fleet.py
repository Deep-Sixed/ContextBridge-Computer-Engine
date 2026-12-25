"""contextbridge-update-fleet: config, change classification, and each device's update path against a fake gateway."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any

import anyio
import pytest

from contextbridge import fleet
from contextbridge.fleet import (
    Change,
    Device,
    DeviceUpdate,
    Fleet,
    FleetError,
    Gateway,
    LocalAgent,
    OtherAgent,
    dependency_spec,
    device_command,
    load_fleet,
    read_token,
)

GW = Gateway("/opt/contextbridge/app", "/opt/contextbridge/venv", "contextbridge", "contextbridge")
OLD, NEW = "a" * 40, "b" * 40


def test_load_fleet(tmp_path):
    path = tmp_path / "fleet.yaml"
    path.write_text(
        "gateway: {checkout: /opt/app, venv: /opt/venv, service: cb, user: cb,"
        " local_agents: [{venv: /opt/agent/venv, service: cb-agent}]}\n"
        "devices:\n"
        "  friday: {checkout: /home/j/cb, python: /home/j/cb/.venv/bin/python, systemd_user_unit: cb.service}\n"
        "  p70: {checkout: 'C:/ContextBridge', python: 'C:/ContextBridge/.venv/Scripts/python.exe',"
        " windows_task: ContextBridge Agent}\n",
        encoding="utf-8",
    )
    f = load_fleet(path)
    assert f.gateway.local_agents[0].service == "cb-agent"
    assert [d.name for d in f.devices] == ["friday", "p70"]  # file order is update order
    assert f.devices[1].windows_task == "ContextBridge Agent"


@pytest.mark.parametrize(
    "devices, message",
    [
        ("friday: {checkout: /x, python: /x/py}", "exactly one of"),
        ("friday: {checkout: /x, python: /x/py, systemd_user_unit: a, windows_task: b}", "exactly one of"),
        ("friday: {python: /x/py, systemd_user_unit: a}", "'checkout' is required"),
    ],
)
def test_load_fleet_rejects_bad_devices(tmp_path, devices, message):
    path = tmp_path / "fleet.yaml"
    path.write_text(f"gateway: {{checkout: /a, venv: /v, service: s, user: u}}\ndevices:\n  {devices}\n", encoding="utf-8")
    with pytest.raises(FleetError, match=message):
        load_fleet(path)


def test_read_token_from_env_file(tmp_path, monkeypatch):
    monkeypatch.delenv(fleet.TOKEN_ENV, raising=False)
    env = tmp_path / "gateway.env"
    env.write_text(f"OTHER=1\n{fleet.TOKEN_ENV}=\"abc123\"\n", encoding="utf-8")
    assert read_token(str(env)) == "abc123"
    monkeypatch.setenv(fleet.TOKEN_ENV, "from-env")
    assert read_token(str(env)) == "from-env"


def test_change_classification():
    assert not Change(["README.md", "scripts/bootstrap-agent.ps1", "tests/test_x.py"]).code
    assert Change(["src/contextbridge/remote/agent.py"]).code
    deps = Change(["pyproject.toml"])
    assert deps.code and deps.deps  # not compared: assume the worst
    scripts_only = Change(["pyproject.toml"], dependencies_changed=False)
    assert scripts_only.code and not scripts_only.deps
    assert "dependencies unchanged" in scripts_only.describe()


PYPROJECT = """[build-system]
requires = ["setuptools>=68"]

[project]
name = "contextbridge"
requires-python = ">=3.11"
dependencies = ["fastmcp>=3,<4", "pyyaml"]

[project.scripts]
contextbridge = "contextbridge.cli:main"
"""


def test_dependency_spec_ignores_everything_but_what_pip_installs():
    base = dependency_spec(PYPROJECT)
    new_command = PYPROJECT + 'contextbridge-update-fleet = "contextbridge.fleet:main"\n'
    assert dependency_spec(new_command) == base
    assert dependency_spec(PYPROJECT + "\n# a comment\n") == base
    assert dependency_spec(PYPROJECT.replace('"pyyaml"', '"pyyaml", "httpx"')) != base
    assert dependency_spec(PYPROJECT.replace(">=3.11", ">=3.12")) != base
    assert dependency_spec(PYPROJECT.replace("setuptools>=68", "setuptools>=70")) != base
    # The update installs no extras, so adding or changing one must not stop it at the Windows agents.
    extra = PYPROJECT + '[project.optional-dependencies]\nbrowser = ["playwright>=1.50,<2"]\n'
    assert dependency_spec(extra) == base
    assert dependency_spec(extra.replace('"pyyaml"', '"pyyaml", "httpx"')) != base
    assert dependency_spec(None) != dependency_spec(None)  # missing on one side: a change
    assert dependency_spec("not = [toml") != base


def test_device_command_quotes_for_each_shell():
    steps = [["git", "-C", "C:/it's here", "rev-parse", "HEAD"], ["py", "-c", "print(1)"]]
    windows = device_command(True, steps)
    assert "& 'git' '-C' 'C:/it''s here' 'rev-parse' 'HEAD'; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }" in windows
    assert device_command(False, steps) == "git -C 'C:/it'\"'\"'s here' rev-parse HEAD && py -c 'print(1)'"


def exec_start(program: str) -> str:
    """What `systemctl show --value -p ExecStart` prints; nothing for a unit that does not exist."""
    return f"{{ path={program} ; argv[]={program} run --config /x ; ignore_errors=no ; pid=1 ; status=0/0 }}" if program else ""


class FakeGateway:
    """Answers run_command and list_devices the way the gateway does, and records every command."""

    def __init__(self, device: Device, *, windows: bool, location: str, program: str | None = None):
        self.device, self.windows, self.location = device, windows, location
        # What the service or task starts: by default a program next to the device's Python, as installed.
        folder = device.python.rpartition("/")[0]
        default = f"{folder}/pythonw.exe".replace("/", "\\") if windows else f"{folder}/contextbridge-agent"
        self.program = default if program is None else program
        self.real_folders: str | None = None  # None: that Python does not exist
        self.head = OLD
        self.commands: list[str] = []
        self.reconnected = False

    def row(self) -> dict[str, Any]:
        since = datetime.now(timezone.utc) + (timedelta(seconds=30) if self.reconnected else -timedelta(hours=1))
        return {
            "device": self.device.name,
            "online": True,
            "connected_since": since.isoformat().replace("+00:00", "Z"),
            "info": {"platform": "Windows 11" if self.windows else "Linux 7.0"},
        }

    async def __call__(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool == fleet.LIST_DEVICES_TOOL:
            return {"devices": [self.row()]}
        command = args["command"]
        self.commands.append(command)
        out = ""
        if "ExecStart" in command:
            out = exec_start(self.program)
        elif "$_.Execute" in command:
            out = self.program + "\r\n"
        elif "realpath" in command:
            if self.real_folders is None:
                return {"exit_code": 127, "stdout": "", "stderr": "No such file or directory"}
            out = self.real_folders
        elif "rev-parse" in command:
            out = self.head
        elif "merge" in command:
            self.head = NEW
        elif "contextbridge.__file__" in command:
            out = self.location
        elif "systemd-run" in command:
            self.reconnected = True
        elif command.startswith("Stop-ScheduledTask"):
            self.reconnected = True
            raise RuntimeError("connection lost")  # the agent that ran it is gone
        return {"exit_code": 0, "stdout": out, "stderr": ""}


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(fleet, "POLL_SECONDS", 0)


def run_update(fake: FakeGateway, files: list[str], monkeypatch, dry_run: bool = False, deps: bool | None = None) -> None:
    monkeypatch.setattr(fleet, "diff_files", lambda gw, old, new: Change(files if old != new else [], deps))

    async def go() -> None:
        await DeviceUpdate(fake, fake.device, fake.row(), GW, NEW, dry_run=dry_run).run()

    anyio.run(go)


FRIDAY = Device("friday", "/home/j/cb", "/home/j/cb/.venv/bin/python", systemd_user_unit="cb.service")
P70 = Device("p70", "C:/ContextBridge", "C:/ContextBridge/.venv/Scripts/python.exe", windows_task="ContextBridge Agent")
THANATOS = Device("thanatos", "C:/cb", "C:/cb/.venv-std/Scripts/python.exe", windows_task="ContextBridge Agent Omnilink")


def test_linux_code_change_reinstalls_and_hands_the_restart_to_systemd(monkeypatch):
    fake = FakeGateway(FRIDAY, windows=False, location="/home/j/cb/.venv/lib/python3.14/site-packages/contextbridge/__init__.py")
    run_update(fake, ["src/contextbridge/remote/agent.py"], monkeypatch)
    joined = "\n".join(fake.commands)
    assert "merge --ff-only --quiet " + NEW in joined
    assert "-m pip install --quiet --disable-pip-version-check --no-deps /home/j/cb" in joined
    assert "systemd-run --user --collect --quiet --on-active=3 systemctl --user restart cb.service" in joined
    assert fake.head == NEW


def test_docs_only_change_moves_the_checkout_without_a_restart(monkeypatch):
    fake = FakeGateway(P70, windows=True, location="C:\\ContextBridge\\src\\contextbridge\\__init__.py")
    run_update(fake, ["README.md", "scripts/bootstrap-agent.ps1"], monkeypatch)
    assert fake.head == NEW
    assert not any("pip" in c or "Stop-ScheduledTask" in c for c in fake.commands)


def test_windows_editable_install_restarts_through_its_task_without_reinstalling(monkeypatch):
    fake = FakeGateway(P70, windows=True, location="C:\\ContextBridge\\src\\contextbridge\\__init__.py")
    run_update(fake, ["src/contextbridge/computer/files.py"], monkeypatch)
    assert not any("pip" in c for c in fake.commands)
    assert any(c.startswith("Stop-ScheduledTask -TaskName 'ContextBridge Agent'") for c in fake.commands)
    assert fake.head == NEW


def test_venv_inside_the_checkout_is_not_mistaken_for_an_editable_install(monkeypatch):
    fake = FakeGateway(THANATOS, windows=True, location="C:\\cb\\.venv-std\\Lib\\site-packages\\contextbridge\\__init__.py")
    run_update(fake, ["src/contextbridge/computer/files.py"], monkeypatch)
    assert any("'pip' 'install'" in c and "'--no-deps'" in c for c in fake.commands)


def test_dependency_change_on_windows_stops_before_touching_the_device(monkeypatch):
    fake = FakeGateway(P70, windows=True, location="C:\\ContextBridge\\src\\contextbridge\\__init__.py")
    with pytest.raises(FleetError, match="upgrade it by hand"):
        run_update(fake, ["pyproject.toml"], monkeypatch)
    assert fake.head == OLD and not any("merge" in c for c in fake.commands)


def test_pyproject_change_without_new_dependencies_updates_windows_like_code(monkeypatch):
    fake = FakeGateway(THANATOS, windows=True, location="C:\\cb\\.venv-std\\Lib\\site-packages\\contextbridge\\__init__.py")
    run_update(fake, ["pyproject.toml", "src/contextbridge/fleet.py"], monkeypatch, deps=False)
    assert fake.head == NEW
    assert any("'pip' 'install'" in c and "'--no-deps'" in c for c in fake.commands)
    assert any(c.startswith("Stop-ScheduledTask") for c in fake.commands)


def test_dry_run_changes_nothing(monkeypatch):
    fake = FakeGateway(FRIDAY, windows=False, location="")
    run_update(fake, ["src/contextbridge/remote/agent.py"], monkeypatch, dry_run=True)
    assert fake.head == OLD
    assert all("rev-parse" in c or c.startswith("systemctl --user show") for c in fake.commands)  # reads only


def test_local_edits_to_tracked_files_stop_the_update(monkeypatch):
    fake = FakeGateway(FRIDAY, windows=False, location="")
    original = fake.__call__

    async def dirty(tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool == "run_command" and "status --porcelain" in args["command"]:
            return {"exit_code": 0, "stdout": " M configs/agent.yaml", "stderr": ""}
        return await original(tool, args)

    monkeypatch.setattr(fleet, "diff_files", lambda gw, old, new: Change(["src/x.py"]))
    with pytest.raises(FleetError, match="local changes"):
        anyio.run(lambda: DeviceUpdate(dirty, FRIDAY, fake.row(), GW, NEW, dry_run=False).run())
    assert fake.head == OLD


def test_offline_device_is_refused():
    row = {"device": "friday", "online": False, "info": {"platform": "Linux"}}
    with pytest.raises(FleetError, match="offline"):
        anyio.run(lambda: DeviceUpdate(None, FRIDAY, row, GW, NEW, dry_run=False).run())  # type: ignore[arg-type]


FRIDAY_EDITABLE = "/home/j/cb/src/contextbridge/__init__.py"


def test_editable_install_stays_editable_when_pyproject_changes(monkeypatch):
    # A new command in pyproject.toml only exists after a reinstall, and that reinstall must keep it editable.
    fake = FakeGateway(FRIDAY, windows=False, location=FRIDAY_EDITABLE)
    run_update(fake, ["pyproject.toml", "src/contextbridge/fleet.py"], monkeypatch, deps=False)
    (pip,) = [c for c in fake.commands if "pip install" in c]
    assert pip.endswith("--no-deps -e /home/j/cb")


def test_editable_install_stays_editable_when_dependencies_change(monkeypatch):
    fake = FakeGateway(FRIDAY, windows=False, location=FRIDAY_EDITABLE)
    run_update(fake, ["pyproject.toml"], monkeypatch, deps=True)
    (pip,) = [c for c in fake.commands if "pip install" in c]
    assert pip.endswith("--disable-pip-version-check -e /home/j/cb")  # with dependencies, and still -e


def test_editable_install_without_pyproject_change_is_not_reinstalled(monkeypatch):
    fake = FakeGateway(FRIDAY, windows=False, location=FRIDAY_EDITABLE)
    run_update(fake, ["src/contextbridge/fleet.py"], monkeypatch)
    assert not any("pip" in c for c in fake.commands)
    assert any("systemd-run" in c for c in fake.commands)


def test_gateway_reinstalls_local_agents_as_their_venv_owner(monkeypatch, tmp_path):
    ran: list[tuple[list[str], str | None]] = []

    def fake_run(argv, *, user=None, cwd=None, check=True):
        ran.append((argv, user))
        if "ExecStart" in argv:
            return exec_start({"cb": "/opt/venv/bin/contextbridge-computer", "cb-agent": f"{tmp_path}/bin/contextbridge-agent"}[argv[-1]])
        return OLD if "rev-parse" in argv else ""

    monkeypatch.setattr(fleet, "_run", fake_run)
    monkeypatch.setattr(fleet, "diff_files", lambda gw, old, new: Change(["src/x.py"]))
    monkeypatch.setattr(fleet.time, "sleep", lambda s: None)
    monkeypatch.setattr(fleet.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    gw = Gateway("/opt/app", "/opt/venv", "cb", "cb", [LocalAgent(str(tmp_path), "cb-agent", "cbagent")])
    assert fleet.update_gateway(gw, NEW, dry_run=False)
    pips = [(argv[0], user) for argv, user in ran if "install" in argv]
    assert pips == [("/opt/venv/bin/pip", "cb"), (f"{tmp_path}/bin/pip", "cbagent")]


def test_local_agent_user_defaults_to_the_venv_owner(tmp_path):
    import getpass

    owner = getpass.getuser()
    # The gateway host is Linux; without pwd (Windows) pip keeps the current account.
    expected = None if os.name == "nt" or owner == "root" else owner
    assert LocalAgent(str(tmp_path), "s").install_user() == expected
    assert LocalAgent(str(tmp_path), "s", "svc").install_user() == "svc"
    assert LocalAgent(str(tmp_path / "missing"), "s").install_user() is None


def test_gateway_restart_counts_a_reconnect_within_the_same_second():
    # The gateway reports whole seconds; after its own restart any connection it lists is new.
    restarted = datetime(2026, 1, 1, 12, 0, 5, tzinfo=timezone.utc)

    async def call(tool, args):
        return {"devices": [{"device": "friday", "online": True, "connected_since": "2026-01-01T12:00:05Z"}]}

    anyio.run(lambda: fleet.wait_for_reconnect(call, "friday", after=restarted, inclusive=True, seconds=1))
    with pytest.raises(FleetError, match="did not reconnect"):  # a device restart still needs a newer connection
        anyio.run(lambda: fleet.wait_for_reconnect(call, "friday", after=restarted, seconds=1))


# ------------------------------------------------------------------ the installation that actually runs


def test_a_service_running_from_another_folder_stops_before_anything_changes(monkeypatch):
    # Friday, 2026-12-23: the fleet file still named the old version folder, so that was updated, the service
    # (which runs from the new one) was restarted, and the unchanged agent was reported as updated.
    old = Device("friday", "/home/j/v/accd8d7", "/home/j/v/accd8d7/.venv/bin/python", systemd_user_unit="cb.service")
    fake = FakeGateway(old, windows=False, location="", program="/home/j/v/a722cc4/.venv/bin/contextbridge-agent")
    fake.real_folders = "/home/j/v/a722cc4/.venv/bin\n/home/j/v/accd8d7/.venv/bin"
    with pytest.raises(FleetError, match="friday: service 'cb.service' runs /home/j/v/a722cc4/.* not in /home/j/v/accd8d7/"):
        run_update(fake, ["src/x.py"], monkeypatch)
    assert fake.head == OLD
    assert not any("merge" in c or "pip" in c or "systemd-run" in c for c in fake.commands)


@pytest.mark.parametrize("head, dry_run", [(OLD, True), (NEW, False)], ids=["dry run", "checkout already at the target"])
def test_the_running_install_is_checked_even_when_nothing_would_change(monkeypatch, head, dry_run):
    fake = FakeGateway(FRIDAY, windows=False, location="", program="/elsewhere/.venv/bin/contextbridge-agent")
    fake.head = head
    with pytest.raises(FleetError, match="correct the fleet file"):
        run_update(fake, ["src/x.py"], monkeypatch, dry_run=dry_run)


def test_a_moved_windows_install_names_the_task_instead_of_failing_in_git(monkeypatch):
    # The fleet file's folder is gone, Python included.
    fake = FakeGateway(THANATOS, windows=True, location="", program="C:\\ContextBridge\\.venv\\Scripts\\pythonw.exe")
    with pytest.raises(FleetError, match="task 'ContextBridge Agent Omnilink' runs"):
        run_update(fake, ["src/x.py"], monkeypatch)
    assert not any("'git'" in c for c in fake.commands)


@pytest.mark.parametrize("device, windows", [(FRIDAY, False), (P70, True)], ids=["linux", "windows"])
def test_a_missing_service_or_task_is_reported_as_such(monkeypatch, device, windows):
    fake = FakeGateway(device, windows=windows, location="", program="")
    with pytest.raises(FleetError, match="does not exist or starts no program"):
        run_update(fake, ["src/x.py"], monkeypatch)


def test_windows_paths_match_whatever_their_case_slashes_or_quotes(monkeypatch):
    fake = FakeGateway(P70, windows=True, location="", program='"c:\\contextbridge\\.VENV\\Scripts\\pythonw.exe"')
    run_update(fake, ["README.md"], monkeypatch)
    assert fake.head == NEW
    assert not any("realpath" in c for c in fake.commands)


def test_a_link_to_the_same_folder_is_accepted(monkeypatch):
    fake = FakeGateway(FRIDAY, windows=False, location="", program="/home/j/current/.venv/bin/contextbridge-agent")
    fake.real_folders = "/home/j/cb/.venv/bin\n/home/j/cb/.venv/bin"
    run_update(fake, ["README.md"], monkeypatch)
    assert fake.head == NEW


@pytest.mark.parametrize("wrong", ["cb", "cb-agent"])
def test_gateway_host_services_are_checked_before_anything_changes(monkeypatch, wrong):
    ran: list[list[str]] = []
    programs = {"cb": "/opt/venv/bin/contextbridge-computer", "cb-agent": "/opt/agent/venv/bin/contextbridge-agent"}
    programs[wrong] = "/opt/other/venv/bin/x"

    def fake_run(argv, *, user=None, cwd=None, check=True):
        ran.append(argv)
        return exec_start(programs[argv[-1]])

    monkeypatch.setattr(fleet, "_run", fake_run)
    gw = Gateway("/opt/app", "/opt/venv", "cb", "cb", [LocalAgent("/opt/agent/venv", "cb-agent")])
    with pytest.raises(FleetError, match=f"gateway: service '{wrong}' runs /opt/other/venv/bin/x"):
        fleet.update_gateway(gw, NEW, dry_run=True)
    assert all(argv[0] == "systemctl" for argv in ran)


# ------------------------------------------------------------------------- a second agent on one machine

DESKTOP = OtherAgent("p70-desktop", windows_task="ContextBridge Desktop Agent")
P70_TWO = Device("p70", P70.checkout, P70.python, windows_task="ContextBridge Agent", other_agents=[DESKTOP])
FRIDAY_TWO = Device("friday", FRIDAY.checkout, FRIDAY.python, systemd_user_unit="cb.service",
                    other_agents=[OtherAgent("friday-2", systemd_user_unit="cb2.service")])


class TwoAgents(FakeGateway):
    """A machine with a second agent, which has no run_command: every command must go to the machine's own agent."""

    def __init__(self, device: Device, *, windows: bool, online: bool = True, other_program: str | None = None) -> None:
        super().__init__(device, windows=windows, location="C:\\ContextBridge\\src\\x.py" if windows else FRIDAY_EDITABLE)
        self.other = device.other_agents[0]
        self.other_online, self.other_program = online, other_program or self.program
        self.other_restarted = False
        self.stop_error = ""

    async def __call__(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool == fleet.LIST_DEVICES_TOOL:
            since = datetime.now(timezone.utc) + (timedelta(seconds=30) if self.other_restarted else -timedelta(hours=1))
            return {"devices": [self.row(), {"device": self.other.name, "online": self.other_online,
                                             "connected_since": since.isoformat().replace("+00:00", "Z")}]}
        assert args["device"] == self.device.name
        command, starter = args["command"], self.other.windows_task or self.other.systemd_user_unit
        if starter in command:
            self.commands.append(command)
            if "ExecStart" in command:
                return {"exit_code": 0, "stdout": exec_start(self.other_program), "stderr": ""}
            if "$_.Execute" in command:
                return {"exit_code": 0, "stdout": self.other_program, "stderr": ""}
            if "Stop-ScheduledTask" in command or "restart" in command:
                assert self.reconnected and self.head == NEW, "the machine's own agent must be back on the new code first"
                if self.stop_error:
                    return {"exit_code": 1, "stdout": "", "stderr": self.stop_error}
                self.other_restarted = True
            return {"exit_code": 0, "stdout": "", "stderr": ""}
        return await super().__call__(tool, args)


@pytest.mark.parametrize("device, windows, restart", [
    (P70_TWO, True, "Stop-ScheduledTask -TaskName 'ContextBridge Desktop Agent'"),
    (FRIDAY_TWO, False, "systemctl --user restart cb2.service"),
], ids=["windows", "linux"])
def test_a_second_agent_is_restarted_through_the_first(monkeypatch, capsys, device, windows, restart):
    fake = TwoAgents(device, windows=windows)
    run_update(fake, ["src/contextbridge/computer/capture.py"], monkeypatch)
    assert fake.other_restarted and any(c.startswith(restart) for c in fake.commands)
    assert f"{fake.other.name} is back" in capsys.readouterr().out


def test_a_second_agent_is_left_alone_when_no_code_changes(monkeypatch):
    fake = TwoAgents(P70_TWO, windows=True)
    run_update(fake, ["README.md"], monkeypatch)
    assert fake.head == NEW and not fake.other_restarted


def test_a_disconnected_second_agent_is_restarted_but_not_waited_for(monkeypatch, capsys):
    fake = TwoAgents(P70_TWO, windows=True, online=False)
    run_update(fake, ["src/x.py"], monkeypatch)
    assert fake.other_restarted
    assert "was not connected, so its return was not checked" in capsys.readouterr().out


def test_a_second_agent_from_another_installation_stops_before_anything_changes(monkeypatch):
    fake = TwoAgents(P70_TWO, windows=True, other_program="C:\\Other\\.venv\\Scripts\\pythonw.exe")
    with pytest.raises(FleetError, match="task 'ContextBridge Desktop Agent' runs"):
        run_update(fake, ["src/x.py"], monkeypatch)
    assert fake.head == OLD and not fake.reconnected


def test_a_second_agent_that_cannot_be_restarted_says_it_may_run_old_code(monkeypatch):
    # The checkout has already moved, so a second run would find nothing to do and never restart it.
    fake = TwoAgents(P70_TWO, windows=True)
    fake.stop_error = "Access is denied."
    with pytest.raises(FleetError, match="(?s)Access is denied.*p70-desktop may still run the old code"):
        run_update(fake, ["src/x.py"], monkeypatch)


def _load_devices(tmp_path, devices):
    path = tmp_path / "fleet.yaml"
    path.write_text(f"gateway: {{checkout: /a, venv: /v, service: s, user: u}}\ndevices: {devices}\n", encoding="utf-8")
    return load_fleet(path).devices


def test_load_fleet_reads_other_agents(tmp_path):
    (p70,) = _load_devices(tmp_path, "{p70: {checkout: /x, python: /p, windows_task: A, other_agents: {d: {windows_task: B}}}}")
    assert p70.other_agents == [OtherAgent("d", None, "B")]


@pytest.mark.parametrize("others, message", [
    ("[d]", "must be a mapping of gateway names"),
    ("{d: B}", "other_agents.d must be a mapping"),
    ("{d: {}}", "other_agents.d: set exactly one of"),
    ("{d: {systemd_user_unit: b}}", "started the same way"),
    ("{d: {windows_task: A}}", "already starts another agent"),
    ("{d: {windows_task: B}, e: {windows_task: B}}", "already starts another agent"),
    ("{p70: {windows_task: B}}", "p70 is listed more than once"),
])
def test_load_fleet_rejects_bad_other_agents(tmp_path, others, message):
    with pytest.raises(FleetError, match=message):
        _load_devices(tmp_path, f"{{p70: {{checkout: /x, python: /p, windows_task: A, other_agents: {others}}}}}")


# --------------------------------------------------------------------------------------------- users' devices


def gateway_state(tmp_path):
    """A gateway config and its state files: the admin has friday, raven has raven and friday, a removed user has old."""
    raven, gone = "acct_00000000000000aa", "acct_00000000000000bb"
    rows = [("friday", "admin", "9.9"), ("raven", raven, "0.4.0"), ("friday", raven, ""), ("old", gone, "0.3.0")]
    devices = {f"dev_{i}": {"name": n, "owner": o, "revoked_at": None, "info": {"agent_version": v} if v else {}}
               for i, (n, o, v) in enumerate(rows)}
    devices["dev_x"] = {"name": "sold", "owner": raven, "revoked_at": "2026-01-01T00:00:00Z", "info": {}}
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "devices.json").write_text(json.dumps({"version": 2, "devices": devices}))
    (tmp_path / "state" / "oauth.json").write_text(json.dumps({"accounts": {raven: {"email": "raven@example.com"}}}))
    config = tmp_path / "computer.yaml"
    config.write_text("agents: {registry: state/devices.json}\nremote: {state: state/oauth.json}\n")
    return str(config)


def fleet_of(*names, others=()):
    return Fleet(GW, [Device(n, "/x", "/x/py", "u.service", None, [OtherAgent(o, "u2", None) for o in others]) for n in names])


def test_users_devices_are_listed_as_skipped_with_their_versions(tmp_path, monkeypatch, capsys):
    config = gateway_state(tmp_path)
    updated = []

    async def update(url, token, fleet_, revision, *, dry_run, only):
        updated.extend(d.name for d in fleet_.devices)

    monkeypatch.setattr(fleet, "update_fleet", update)
    monkeypatch.setattr(fleet, "load_fleet", lambda path: fleet_of("friday"))
    monkeypatch.setattr(fleet, "_url_from_config", lambda path: "http://x")
    monkeypatch.setenv(fleet.TOKEN_ENV, "t")
    before = (tmp_path / "state" / "devices.json").read_text()
    with pytest.raises(SystemExit) as done:
        fleet.main(["--fleet", "f", "--config", config, "--dry-run"])
    out = capsys.readouterr().out
    assert done.value.code == 0 and updated == ["friday"]  # the admin's, although raven has one of that name
    assert "raven: skipped, belongs to raven@example.com (acct_00000000000000aa); agent 0.4.0" in out
    assert "friday: skipped, belongs to raven@example.com" in out and "version unknown" in out
    assert "old: skipped, belongs to a removed account" in out and "sold" not in out and "9.9" not in out
    assert (tmp_path / "state" / "devices.json").read_text() == before


def test_a_transferred_device_in_the_fleet_file_stops_before_anything_changes(tmp_path):
    theirs, ours = fleet.user_devices(gateway_state(tmp_path))
    for found in (fleet_of("friday", "raven"), fleet_of("friday", others=("raven",))):
        with pytest.raises(FleetError, match="raven: belongs to a user account"):
            fleet.check_still_ours(found, theirs, ours, None)
    fleet.check_still_ours(fleet_of("friday", "raven"), theirs, ours, ["friday"])  # not asked for
    fleet.check_still_ours(fleet_of("friday"), theirs, ours, None)
    assert fleet.user_devices(None) == ([], set())
