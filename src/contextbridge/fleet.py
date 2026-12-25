"""Update the gateway and every agent to one git revision, in order, stopping at the first failure.

Run it on the gateway host as root. It updates the gateway (and any agents on the same host) directly, then
reaches each remote agent through the gateway's own local MCP endpoint, the same way the failover drill does:

    contextbridge-update-fleet --config /opt/contextbridge/config/computer.yaml \\
        --fleet /opt/contextbridge/config/fleet.yaml --env-file /etc/contextbridge/gateway.env
    contextbridge-update-fleet ... --dry-run        # show what would change, change nothing

For each machine it first checks that the service or scheduled task starts its program from the same folder as the
Python named in the fleet file, and stops if not: the update would otherwise go to an installation nothing runs, and
be reported as done. Then it moves the checkout forward to the target commit (fast-forward only) and then does only what
the change needs:

- no change under ``src/`` or to ``pyproject.toml``: nothing else; the running code is already identical;
- a code change: reinstall the package (skipped for editable installs, which run from the checkout), then restart
  the agent or gateway and wait until it is back;
- a dependency change (``requires-python``, ``dependencies`` or the build requirements in ``pyproject.toml``; other
  edits there, such as a new command or optional extra, are ordinary code changes) on a Windows agent:
  stop and say so, because new dependencies cannot be installed under a running agent there; upgrade that
  machine by hand (``scripts/bootstrap-agent.ps1``).

Only the admin's devices are updated. Users' devices, which the gateway's local token cannot reach, are listed as
skipped with the version each agent last reported (this needs ``--config``); their owners update them by running
the installer again.

A remote agent cannot restart itself from a command it is running, because its commands die with it. On Linux the
restart is handed to the user's systemd (``systemd-run``); on Windows the agent's scheduled task is stopped and its
every-minute trigger, which ``install-agent.ps1`` registers, starts it again. The fleet file names each machine's
checkout, Python, and service, because every machine here was installed a little differently:

    gateway:
      checkout: /opt/contextbridge/app        # git checkout the gateway is installed from
      venv: /opt/contextbridge/venv
      service: contextbridge                  # systemd unit
      user: contextbridge                     # owner of the checkout and venv
      local_agents:                           # agents on the gateway host, installed from the same checkout
        - {venv: /opt/omnilink-agent/venv, service: contextbridge-agent-omnilink}
    devices:                                  # updated in this order; devices not listed are left alone
      friday:
        checkout: /home/jarvis/contextbridge-agent
        python: /home/jarvis/contextbridge-agent/.venv/bin/python
        systemd_user_unit: contextbridge-agent.service
      p70:
        checkout: C:/ContextBridge
        python: C:/ContextBridge/.venv/Scripts/python.exe
        windows_task: ContextBridge Agent
        other_agents:                         # more agents run from the same checkout, by their gateway names
          p70-desktop: {windows_task: ContextBridge Desktop Agent}

A second agent on a machine may not be able to run commands at all, so the machine's own agent restarts it, after
coming back on the new code itself.

Exit status: 0 all up to date, 1 a step failed (later machines were not touched), 2 could not start.
"""

from __future__ import annotations

import argparse
import json
import ntpath
import os
import posixpath
import re
import shlex
import subprocess
import sys
import time
import tomllib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import anyio
import yaml

from .computer.server import LIST_DEVICES_TOOL, TOKEN_ENV
from .failover import DEFAULT_URL, _url_from_config
from .ownership import ADMIN

CALL_TIMEOUT_SECONDS = 660
RECONNECT_SECONDS = 180
POLL_SECONDS = 5


class FleetError(Exception):
    """A step failed; the message says which machine and what to do."""


# ----------------------------------------------------------------------------------------------------- config


@dataclass
class LocalAgent:
    venv: str
    service: str
    user: str | None = None  # who owns the venv and runs pip in it; None: whoever owns the venv directory

    def install_user(self) -> str | None:
        """The account pip runs as for this agent, so its build hooks never run as root unless the venv is root's."""
        if self.user:
            return self.user
        try:
            import pwd

            owner = pwd.getpwuid(os.stat(self.venv).st_uid).pw_name
        except (ImportError, KeyError, OSError):
            return None
        return None if owner == "root" else owner


@dataclass
class Gateway:
    checkout: str
    venv: str
    service: str
    user: str
    local_agents: list[LocalAgent] = field(default_factory=list)


@dataclass
class OtherAgent:
    """Another agent on a device, run from the same installation and restarted by the device's own agent."""

    name: str
    systemd_user_unit: str | None = None
    windows_task: str | None = None


@dataclass
class Device:
    name: str
    checkout: str
    python: str
    systemd_user_unit: str | None = None
    windows_task: str | None = None
    other_agents: list[OtherAgent] = field(default_factory=list)


@dataclass
class Fleet:
    gateway: Gateway
    devices: list[Device]


def _need(section: dict[str, Any], key: str, where: str) -> str:
    value = section.get(key)
    if not isinstance(value, str) or not value.strip():
        raise FleetError(f"{where}: '{key}' is required")
    return value.strip()


def _starter(entry: dict[str, Any], where: str) -> tuple[str | None, str | None]:
    """The systemd user unit or the scheduled task that starts an agent: exactly one of them."""
    unit, task = entry.get("systemd_user_unit"), entry.get("windows_task")
    if bool(unit) == bool(task):
        raise FleetError(f"{where}: set exactly one of 'systemd_user_unit' or 'windows_task'")
    return unit or None, task or None


def _other_agents(entry: dict[str, Any], main: tuple[str | None, str | None], where: str) -> list[OtherAgent]:
    others = entry.get("other_agents") or {}
    if not isinstance(others, dict):
        raise FleetError(f"{where}.other_agents must be a mapping of gateway names")
    agents = []
    for name, other in others.items():
        at = f"{where}.other_agents.{name}"
        if not isinstance(other, dict):
            raise FleetError(f"{at} must be a mapping")
        unit, task = _starter(other, at)
        if bool(unit) != bool(main[0]):
            raise FleetError(f"{at}: must be started the same way as the device's own agent")
        if (unit, task) in [main, *((a.systemd_user_unit, a.windows_task) for a in agents)]:
            raise FleetError(f"{at}: '{unit or task}' already starts another agent here")
        agents.append(OtherAgent(str(name), unit, task))
    return agents


def load_fleet(path: str | Path) -> Fleet:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    gw = data.get("gateway")
    if not isinstance(gw, dict):
        raise FleetError(f"{path}: a 'gateway' section is required")
    local = []
    for i, entry in enumerate(gw.get("local_agents") or []):
        where = f"{path}: gateway.local_agents[{i}]"
        if not isinstance(entry, dict):
            raise FleetError(f"{where} must be a mapping")
        user = entry.get("user")
        if user is not None and not (isinstance(user, str) and user):
            raise FleetError(f"{where}: 'user' must be an account name")
        local.append(LocalAgent(_need(entry, "venv", where), _need(entry, "service", where), user))
    gateway = Gateway(
        _need(gw, "checkout", f"{path}: gateway"),
        _need(gw, "venv", f"{path}: gateway"),
        _need(gw, "service", f"{path}: gateway"),
        _need(gw, "user", f"{path}: gateway"),
        local,
    )
    devices = []
    for name, entry in (data.get("devices") or {}).items():
        where = f"{path}: devices.{name}"
        if not isinstance(entry, dict):
            raise FleetError(f"{where} must be a mapping")
        unit, task = _starter(entry, where)
        devices.append(
            Device(str(name), _need(entry, "checkout", where), _need(entry, "python", where), unit, task,
                   _other_agents(entry, (unit, task), where))
        )
    names = [n for d in devices for n in (d.name, *(o.name for o in d.other_agents))]
    twice = sorted({n for n in names if names.count(n) > 1})
    if twice:
        raise FleetError(f"{path}: {', '.join(twice)} is listed more than once")
    return Fleet(gateway, devices)


def read_token(env_file: str | None) -> str:
    token = os.environ.get(TOKEN_ENV, "")
    if token or not env_file:
        return token
    for line in Path(env_file).read_text(encoding="utf-8").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key.strip() == TOKEN_ENV:
            return value.strip().strip('"').strip("'")
    return ""


# ---------------------------------------------------------------------------------------------------- changes


@dataclass
class Change:
    files: list[str]
    # Whether the dependencies themselves changed; None means "assume they did if pyproject.toml changed".
    dependencies_changed: bool | None = None

    @property
    def code(self) -> bool:
        return any(f.startswith("src/") for f in self.files) or "pyproject.toml" in self.files

    @property
    def deps(self) -> bool:
        if "pyproject.toml" not in self.files:
            return False
        return True if self.dependencies_changed is None else self.dependencies_changed

    def describe(self) -> str:
        if not self.files:
            return "no changes"
        if self.deps:
            return f"{len(self.files)} file(s), including dependency changes in pyproject.toml"
        if "pyproject.toml" in self.files:
            return f"{len(self.files)} file(s), including pyproject.toml (dependencies unchanged)"
        if self.code:
            return f"{len(self.files)} file(s), including the package code"
        return f"{len(self.files)} file(s), none of them package code (no restart needed)"


def exec_start_program(value: str) -> str:
    """The program in ``systemctl show -p ExecStart`` output, or "" when the unit is missing or starts nothing."""
    match = re.search(r"\bpath=(.*?) ;", value)
    return match.group(1).strip() if match else ""


def _wrong_install(where: str, starter: str, program: str, expected: str) -> FleetError:
    if not program:
        return FleetError(f"{where}: {starter} does not exist or starts no program; correct its name in the fleet file")
    return FleetError(
        f"{where}: {starter} runs {program}, which is not in {expected}, the installation the fleet file names, so "
        "updating that would not change what runs; correct the fleet file (or the service), then run this again"
    )


def say(message: str) -> None:
    print(message, flush=True)


# ------------------------------------------------------------------------------------------- gateway (local)


def _run(argv: list[str], *, user: str | None = None, cwd: str | None = None, check: bool = True) -> str:
    if user:
        argv = ["runuser", "-u", user, "--", *argv]
    proc = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise FleetError(f"`{shlex.join(argv)}` failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()[:500]}")
    return proc.stdout.strip()


def resolve_target(gw: Gateway, revision: str) -> str:
    _run(["git", "-C", gw.checkout, "fetch", "--quiet", "--tags", "origin"], user=gw.user)
    for ref in (f"origin/{revision}", revision):
        proc = subprocess.run(
            ["runuser", "-u", gw.user, "--", "git", "-C", gw.checkout, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    raise FleetError(f"revision '{revision}' not found in {gw.checkout}")


def diff_files(gw: Gateway, old: str, new: str) -> Change:
    if old == new:
        return Change([])
    ancestor = subprocess.run(
        ["runuser", "-u", gw.user, "--", "git", "-C", gw.checkout, "merge-base", "--is-ancestor", old, new],
        capture_output=True, check=False,
    )
    if ancestor.returncode != 0:
        raise FleetError(f"{old[:7]} is not an ancestor of {new[:7]}: that checkout has diverged; update it by hand")
    out = _run(["git", "-C", gw.checkout, "diff", "--name-only", old, new], user=gw.user)
    files = [line for line in out.splitlines() if line]
    deps = None
    if "pyproject.toml" in files:
        deps = dependency_spec(_show(gw, old, "pyproject.toml")) != dependency_spec(_show(gw, new, "pyproject.toml"))
    return Change(files, deps)


def _show(gw: Gateway, commit: str, path: str) -> str | None:
    proc = subprocess.run(
        ["runuser", "-u", gw.user, "--", "git", "-C", gw.checkout, "show", f"{commit}:{path}"],
        capture_output=True, text=True, check=False,
    )
    return proc.stdout if proc.returncode == 0 else None


def dependency_spec(pyproject: str | None) -> object:
    """The parts of pyproject.toml that decide what pip installs besides this package itself.

    Optional extras are left out: the update never installs any, so a change to one changes nothing it installs.
    A file that is missing or does not parse gets a value equal to nothing, so it counts as a dependency change.
    """
    if pyproject is None:
        return object()
    try:
        data = tomllib.loads(pyproject)
    except tomllib.TOMLDecodeError:
        return object()
    project = data.get("project", {})
    return (
        project.get("requires-python"),
        project.get("dependencies"),
        data.get("build-system", {}).get("requires"),
    )


def check_local_service(venv: str, service: str) -> None:
    """Refuse to go on unless ``service`` runs from ``venv``, the one about to be updated."""
    program = exec_start_program(_run(["systemctl", "show", "--value", "-p", "ExecStart", service]))
    expected = f"{venv.rstrip('/')}/bin"
    if not program or os.path.realpath(posixpath.dirname(program)) != os.path.realpath(expected):
        raise _wrong_install("gateway", f"service '{service}'", program, expected)


def update_gateway(gw: Gateway, target: str, *, dry_run: bool) -> bool:
    """Bring the gateway host to ``target``. Returns True when the gateway was restarted."""
    check_local_service(gw.venv, gw.service)
    for agent in gw.local_agents:
        check_local_service(agent.venv, agent.service)
    old = _run(["git", "-C", gw.checkout, "rev-parse", "HEAD"], user=gw.user)
    change = diff_files(gw, old, target)
    say(f"==> gateway: {old[:7]} -> {target[:7]}: {change.describe()}")
    if dry_run or not change.files:
        return False
    dirty = _run(["git", "-C", gw.checkout, "status", "--porcelain", "--untracked-files=no"], user=gw.user)
    if dirty:
        raise FleetError(f"gateway: {gw.checkout} has local changes to tracked files; commit or discard them first")
    _run(["git", "-C", gw.checkout, "merge", "--ff-only", "--quiet", target], user=gw.user)
    if not change.code:
        return False
    say("    reinstalling the gateway package")
    _run([f"{gw.venv}/bin/pip", "install", "--quiet", "--disable-pip-version-check", gw.checkout], user=gw.user)
    for agent in gw.local_agents:
        say(f"    reinstalling {agent.service}")
        _run([f"{agent.venv}/bin/pip", "install", "--quiet", "--disable-pip-version-check", gw.checkout],
             user=agent.install_user())
    say(f"    restarting {gw.service} (every agent reconnects within a minute)")
    _run(["systemctl", "restart", gw.service])
    for agent in gw.local_agents:
        _run(["systemctl", "restart", agent.service])
    time.sleep(3)
    for unit in [gw.service, *(a.service for a in gw.local_agents)]:
        if subprocess.run(["systemctl", "is-active", "--quiet", unit], check=False).returncode != 0:
            raise FleetError(f"gateway: {unit} did not stay up after the restart; see `journalctl -u {unit} -n 50`")
    return True


# ------------------------------------------------------------------------------------------ devices (remote)

Call = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def device_command(windows: bool, steps: list[list[str]]) -> str:
    """One command line running ``steps`` in order and stopping at the first failure."""
    if windows:
        parts = []
        for argv in steps:
            exe, *args = argv
            parts.append("& " + " ".join(_ps_quote(a) for a in [exe, *args]) + "; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }")
        return " ".join(parts)
    return " && ".join(shlex.join(argv) for argv in steps)


# Run on the device: the real folder of each path given. No double quotes: PowerShell 5 drops them from arguments.
_REAL_FOLDERS = "import os,sys; [print(os.path.normcase(os.path.realpath(os.path.dirname(p)))) for p in sys.argv[1:]]"


def _folder(paths: Any, program: str) -> str:
    return paths.normcase(paths.normpath(paths.dirname(program)))


def _connected_since(row: dict[str, Any]) -> datetime | None:
    value = row.get("connected_since")
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


class DeviceUpdate:
    def __init__(self, call: Call, device: Device, row: dict[str, Any], gw: Gateway, target: str, *, dry_run: bool):
        self.call, self.device, self.row, self.gw, self.target, self.dry_run = call, device, row, gw, target, dry_run
        self.windows = str((row.get("info") or {}).get("platform", "")).lower().startswith("windows")

    async def run_command(self, steps: list[list[str]], *, timeout: int = 600) -> str:
        result = await self.call(
            "run_command",
            {"device": self.device.name, "command": device_command(self.windows, steps), "timeout_seconds": timeout},
        )
        if result.get("exit_code") != 0:
            detail = (result.get("stderr") or result.get("stdout") or "").strip()[:500]
            raise FleetError(f"{self.device.name}: command failed ({result.get('exit_code')}): {detail}")
        return str(result.get("stdout") or "").strip()

    async def check_running_install(self, agent: Device | OtherAgent) -> None:
        """Refuse to go on unless ``agent``'s service or task runs from the installation about to be updated."""
        d = self.device
        if agent.systemd_user_unit:
            starter = f"service '{agent.systemd_user_unit}'"
            out = await self.run_command(
                [["systemctl", "--user", "show", "--value", "-p", "ExecStart", agent.systemd_user_unit]], timeout=60
            )
            program = exec_start_program(out)
        else:
            starter = f"task '{agent.windows_task}'"
            command = (
                f"Get-ScheduledTask -TaskName {_ps_quote(agent.windows_task or '')} -ErrorAction SilentlyContinue | "
                "ForEach-Object { $_.Actions } | Where-Object { $_.Execute } | Select-Object -First 1 | "
                "ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Execute) }; exit 0"
            )
            result = await self.call("run_command", {"device": d.name, "command": command, "timeout_seconds": 60})
            if result.get("exit_code") != 0:
                raise FleetError(f"{d.name}: could not read {starter}: {str(result.get('stderr') or '').strip()[:500]}")
            program = str(result.get("stdout") or "").strip().strip('"')
        paths = ntpath if self.windows else posixpath
        expected = paths.dirname(d.python)
        if program and _folder(paths, program) == _folder(paths, d.python):
            return
        if program:  # the names differ, but one may be a link to the other: only the device can tell
            try:
                out = await self.run_command([[d.python, "-c", _REAL_FOLDERS, program, d.python]], timeout=60)
            except FleetError:  # that Python is gone, which is no match either
                out = ""
            folders = out.splitlines()
            if len(folders) == 2 and folders[0].strip() == folders[1].strip():
                return
        raise _wrong_install(d.name, starter, program, expected)

    async def run(self) -> None:
        d = self.device
        if not self.row.get("online"):
            raise FleetError(f"{d.name}: offline; start its agent and run this again")
        for agent in (d, *d.other_agents):
            await self.check_running_install(agent)
        git = ["git", "-C", d.checkout]
        head = await self.run_command([[*git, "rev-parse", "HEAD"]])
        head = head.splitlines()[-1].strip()
        change = diff_files(self.gw, head, self.target)
        say(f"==> {d.name}: {head[:7]} -> {self.target[:7]}: {change.describe()}")
        if change.deps and self.windows:
            raise FleetError(
                f"{d.name}: the dependencies in pyproject.toml changed, and they cannot be installed under a running Windows "
                "agent; upgrade it by hand with scripts/bootstrap-agent.ps1"
            )
        if self.dry_run or not change.files:
            return
        if await self.run_command([[*git, "status", "--porcelain", "--untracked-files=no"]]):
            raise FleetError(f"{d.name}: {d.checkout} has local changes to tracked files; commit or discard them first")
        await self.run_command([[*git, "fetch", "--quiet", "origin"], [*git, "merge", "--ff-only", "--quiet", self.target]])
        if not change.code:
            return
        location = await self.run_command([[d.python, "-c", "import contextbridge; print(contextbridge.__file__)"]])
        # Editable installs import from <checkout>/src; a venv inside the checkout must not count as one.
        editable = (Path(d.checkout).as_posix().rstrip("/") + "/src/").lower() in location.replace("\\", "/").lower()
        pip = [d.python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *([] if change.deps else ["--no-deps"])]
        if editable and "pyproject.toml" not in change.files:
            say("    editable install: the checkout is the code, nothing to reinstall")
        elif editable:
            # Still editable afterwards; reinstalling refreshes its metadata and creates any new commands.
            say("    editable install: refreshing it for the pyproject.toml change")
            await self.run_command([[*pip, "-e", d.checkout]])
        else:
            say("    reinstalling the package")
            await self.run_command([[*pip, d.checkout]])
        await self.restart()
        for other in d.other_agents:
            await self.restart_other(other)

    async def restart(self) -> None:
        d = self.device
        before = _connected_since(self.row) or datetime.now(timezone.utc).replace(microsecond=0)
        if d.systemd_user_unit:
            say(f"    restarting {d.systemd_user_unit}")
            await self.run_command(
                [["systemd-run", "--user", "--collect", "--quiet", "--on-active=3", "systemctl", "--user", "restart",
                  d.systemd_user_unit]]
            )
        else:
            task = d.windows_task or ""
            await self.check_relaunch(task)
            say(f"    restarting task '{task}' (its every-minute trigger starts it again)")
            try:  # This call ends the agent that runs it, so its reply never arrives.
                await self.call(
                    "run_command",
                    {"device": d.name, "command": f"Stop-ScheduledTask -TaskName {_ps_quote(task)}", "timeout_seconds": 30},
                )
            except Exception:  # noqa: BLE001 -- the expected way for this call to end
                pass
        await wait_for_reconnect(self.call, d.name, after=before)
        head = (await self.run_command([["git", "-C", d.checkout, "rev-parse", "HEAD"]])).splitlines()[-1].strip()
        if head != self.target:
            raise FleetError(f"{d.name}: back online but at {head[:7]}, not {self.target[:7]}")

    async def check_relaunch(self, task: str) -> None:
        """Refuse to stop a scheduled task that nothing would start again."""
        check = (
            f"$t = Get-ScheduledTask -TaskName {_ps_quote(task)}; "
            "if (-not ($t.Triggers | Where-Object { $_.Repetition.Interval })) { exit 3 }"
        )
        result = await self.call("run_command", {"device": self.device.name, "command": check, "timeout_seconds": 60})
        if result.get("exit_code") != 0:
            raise FleetError(
                f"{self.device.name}: task '{task}' has no repeating trigger to start the agent again after a stop; "
                "reinstall it with scripts/install-agent.ps1 or restart it by hand"
            )

    async def restart_other(self, other: OtherAgent) -> None:
        """Restart another agent on this machine through the machine's own agent, which is already back.

        One that is not connected is restarted all the same, since it may be running the old code, but nothing can
        confirm that it came back."""
        d = self.device
        starter = other.systemd_user_unit or other.windows_task or ""
        row = (await list_devices(self.call)).get(other.name) or {}
        before = _connected_since(row) if row.get("online") else None
        say(f"    restarting {other.name} ('{starter}') through {d.name}")
        try:
            if other.systemd_user_unit:
                await self.run_command([["systemctl", "--user", "restart", starter]], timeout=60)
            else:
                await self.check_relaunch(starter)
                stop = f"Stop-ScheduledTask -TaskName {_ps_quote(starter)} -ErrorAction Stop"
                result = await self.call("run_command", {"device": d.name, "command": stop, "timeout_seconds": 60})
                if result.get("exit_code") != 0:
                    detail = str(result.get("stderr") or "").strip()[:500]
                    raise FleetError(f"{d.name}: could not stop task '{starter}': {detail}")
            if before is None:
                say(f"    {other.name} was not connected, so its return was not checked")
                return
            await wait_for_reconnect(self.call, other.name, after=before)
        except FleetError as exc:
            # The checkout is already at the target, so running the update again would not restart it.
            raise FleetError(
                f"{exc}\n{d.name} is updated, but {other.name} may still run the old code: restart '{starter}' by hand"
            ) from exc


async def list_devices(call: Call) -> dict[str, dict[str, Any]]:
    return {row["device"]: row for row in (await call(LIST_DEVICES_TOOL, {}))["devices"]}


async def wait_for_reconnect(
    call: Call, name: str, *, after: datetime, inclusive: bool = False, seconds: int = RECONNECT_SECONDS
) -> None:
    """Wait until ``name`` is online on a connection newer than ``after`` (or as new, with ``inclusive``).

    The gateway reports connection times to the whole second, so ``after`` must be whole seconds too.
    """
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        await anyio.sleep(POLL_SECONDS)
        try:
            row = (await list_devices(call)).get(name) or {}
        except Exception:  # noqa: BLE001 -- the gateway may be mid-restart
            continue
        since = _connected_since(row)
        if row.get("online") and since and (since >= after if inclusive else since > after):
            say(f"    {name} is back (connected {since.strftime('%H:%M:%S')} UTC)")
            return
    raise FleetError(f"{name}: did not reconnect within {seconds} seconds")


# --------------------------------------------------------------------------------------------- users' devices


@dataclass(frozen=True)
class UserDevice:
    name: str
    owner: str  # an account id
    email: str  # empty once the account was removed
    version: str

    def describe(self) -> str:
        whose = f"{self.email} ({self.owner})" if self.email else f"a removed account ({self.owner})"
        return f"{self.name}: skipped, belongs to {whose}; agent {self.version or 'version unknown'}"


def user_devices(config: str | None) -> tuple[list[UserDevice], set[str]]:
    """(users' active devices, the names of the admin's), read from the gateway's state files."""
    if not config:
        return [], set()
    path = Path(config).expanduser().resolve()
    cfg = yaml.safe_load(path.read_text(encoding="utf-8")) or {}

    def stored(section: str, key: str) -> dict[str, Any]:
        value = (cfg.get(section) or {}).get(key)
        file = path.parent / Path(str(value)).expanduser() if value else None
        return json.loads(file.read_text(encoding="utf-8")) if file is not None and file.is_file() else {}

    try:
        devices = [d for d in stored("agents", "registry").get("devices", {}).values() if d.get("revoked_at") is None]
        accounts = stored("remote", "state").get("accounts", {})
    except (OSError, ValueError, AttributeError) as exc:
        raise FleetError(f"gateway: cannot read its device list: {exc}") from None
    theirs = [
        UserDevice(d["name"], d["owner"], str((accounts.get(d["owner"]) or {}).get("email") or ""),
                   str((d.get("info") or {}).get("agent_version") or ""))
        for d in devices if d.get("owner", ADMIN) != ADMIN
    ]
    return sorted(theirs, key=lambda d: (d.email, d.owner, d.name)), {d["name"] for d in devices if d.get("owner", ADMIN) == ADMIN}


def check_still_ours(fleet: Fleet, theirs: list[UserDevice], ours: set[str], only: list[str] | None) -> None:
    """Refuse a fleet file that names a device since transferred to a user, before anything changes."""
    for device in fleet.devices:
        if only and device.name not in only:
            continue
        for name in (device.name, *(o.name for o in device.other_agents)):
            if name not in ours and any(d.name == name for d in theirs):
                raise FleetError(f"{name}: belongs to a user account now; take it out of the fleet file")


# ------------------------------------------------------------------------------------------------------ main


async def update_fleet(url: str, token: str, fleet: Fleet, revision: str, *, dry_run: bool, only: list[str] | None) -> None:
    from fastmcp import Client
    from fastmcp.client.auth import BearerAuth

    target = resolve_target(fleet.gateway, revision)
    say(f"Target: {revision} = {target[:7]}{' (dry run: nothing will change)' if dry_run else ''}")
    restarted_at = datetime.now(timezone.utc)
    restarted = update_gateway(fleet.gateway, target, dry_run=dry_run)
    devices = [d for d in fleet.devices if not only or d.name in only]

    async def open_client() -> Any:
        client = Client(url, auth=BearerAuth(token), timeout=CALL_TIMEOUT_SECONDS)
        await client.__aenter__()
        return client

    client = None
    deadline = time.monotonic() + RECONNECT_SECONDS
    while client is None:  # after a gateway restart, wait for it to answer again
        try:
            client = await open_client()
        except Exception as exc:  # noqa: BLE001
            if time.monotonic() > deadline:
                raise FleetError(f"gateway: not answering at {url}: {exc}") from exc
            await anyio.sleep(POLL_SECONDS)
    try:

        async def call(tool: str, args: dict[str, Any]) -> dict[str, Any]:
            try:
                return (await client.call_tool(tool, args)).structured_content or {}
            except Exception as exc:  # noqa: BLE001 -- refusals and dropped calls become a reported failure
                where = args.get("device", "gateway")
                raise FleetError(f"{where}: {tool} failed: {type(exc).__name__}: {exc}"[:600]) from exc

        if restarted:
            for d in devices:
                # A restarted gateway only knows connections made to it, so one that began in the very second
                # it was restarted already counts.
                await wait_for_reconnect(call, d.name, after=restarted_at.replace(microsecond=0), inclusive=True)
        rows = await list_devices(call)
        for d in devices:
            for name in (d.name, *(o.name for o in d.other_agents)):
                if name not in rows:
                    raise FleetError(f"{name}: not enrolled on this gateway")
            await DeviceUpdate(call, d, rows[d.name], fleet.gateway, target, dry_run=dry_run).run()
    finally:
        await client.__aexit__(None, None, None)
    say("Dry run complete: nothing was changed." if dry_run else f"Done: every machine in the fleet file is at {target[:7]}.")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Update the ContextBridge gateway and its agents to one git revision.")
    ap.add_argument("--fleet", required=True, help="fleet file naming each machine's checkout, Python and service")
    target = ap.add_mutually_exclusive_group()
    target.add_argument("--config", help="gateway config (reads serve.host and serve.port)")
    target.add_argument("--url", help=f"computer MCP endpoint (default {DEFAULT_URL})")
    ap.add_argument("--env-file", help=f"file holding {TOKEN_ENV}=... when it is not in the environment")
    ap.add_argument("--revision", default="main", help="branch, tag, or commit to update to (default: main)")
    ap.add_argument("--device", action="append", help="update only this remote device (repeatable); the gateway always")
    ap.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")
    args = ap.parse_args(argv)

    try:
        fleet = load_fleet(args.fleet)
        token = read_token(args.env_file)
    except (OSError, FleetError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    if not token:
        print(f"error: {TOKEN_ENV} is not set; pass --env-file with the gateway's environment file", file=sys.stderr)
        sys.exit(2)
    url = _url_from_config(args.config) if args.config else (args.url or DEFAULT_URL)
    try:
        theirs, ours = user_devices(args.config)
        check_still_ours(fleet, theirs, ours, args.device)
        anyio.run(lambda: update_fleet(url, token, fleet, args.revision, dry_run=args.dry_run, only=args.device))
        for device in theirs:
            say(device.describe())
    except FleetError as exc:
        print(f"FAILED: {exc}\nMachines after this one were not touched.", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
