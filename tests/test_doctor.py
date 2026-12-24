"""contextbridge-doctor: each check against real configs, identities and audit logs, and canned task/unit data."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contextbridge import doctor as D
from contextbridge.doctor import Doctor, Startup, clock_finding, connection_findings, read_audit, task_findings
from contextbridge.remote.agent import Identity, single_agent_instance

NOW = datetime(2026, 11, 18, 15, 0, tzinfo=timezone.utc)


def make_agent(tmp_path: Path, *, name: str = "box", enrolled: bool = True) -> Path:
    (tmp_path / "ws").mkdir(exist_ok=True)
    cfg = {
        "name": name,
        "gateway": {"url": "wss://agents.example.test"},
        "identity": "state/identity.json",
        "audit_log": "audit.jsonl",
        "filesystem": {"roots": [str(tmp_path / "ws")]},
        "commands": {"mode": "allowlist", "allow": ["date"]},
    }
    path = tmp_path / "agent.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    if enrolled:
        Identity("dev_1", name, "gw_1", Ed25519PrivateKey.generate()).save(tmp_path / "state" / "identity.json")
    return path


def audit(tmp_path: Path, *events: tuple[int, str, str | None]) -> None:
    """events: (minutes before NOW, event, reason)"""
    with (tmp_path / "audit.jsonl").open("a", encoding="utf-8") as fh:
        for minutes, event, reason in events:
            entry = {"ts": (NOW - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ"), "route": "agent", "event": event}
            if reason:
                entry["reason"] = reason
            fh.write(json.dumps(entry) + "\n")


def run_doctor(config: Path | None, startups: list[Startup] | None = None) -> Doctor:
    d = Doctor(str(config) if config else None, offline=True, startups=startups or [], now=lambda: NOW)
    d.examine()
    return d


def by_check(d: Doctor, check: str) -> list[D.Finding]:
    return [f for f in d.findings if f.check == check]


def test_healthy_running_agent(tmp_path):
    config = make_agent(tmp_path)
    audit(tmp_path, (90, "agent_started", None), (89, "gateway_connected", None))
    with single_agent_instance(tmp_path / "state" / "identity.json"):  # stands in for the running agent
        d = run_doctor(config)
    assert [f.status for f in by_check(d, "identity")] == ["ok"]
    assert by_check(d, "process")[0].status == "ok"
    assert by_check(d, "connection")[0].summary.startswith("connected to the gateway since")
    assert d.status == "warn"  # only: no startup task or unit in this test


def test_lock_probe_releases_the_lock(tmp_path):
    config = make_agent(tmp_path)
    d = run_doctor(config)
    assert by_check(d, "process")[0].status == "fail"
    with single_agent_instance(tmp_path / "state" / "identity.json"):  # the doctor let go of it
        pass


def test_broken_config_stops_with_its_error(tmp_path):
    config = make_agent(tmp_path)
    config.write_text("name: box\ngateway: {url: 'ws://192.0.2.1:8792'}\nidentity: x\naudit_log: y\n", encoding="utf-8")
    d = run_doctor(config)
    (finding,) = by_check(d, "config")
    assert finding.status == "fail" and "wss://" in finding.summary
    assert not by_check(d, "identity")


def test_missing_config(tmp_path):
    d = run_doctor(tmp_path / "nope.yaml")
    assert by_check(d, "config")[0].summary.endswith("does not exist")


@pytest.mark.parametrize("enrolled, renamed, message", [(False, False, "enroll this device"), (True, True, "belongs to 'box'")])
def test_identity_problems(tmp_path, enrolled, renamed, message):
    config = make_agent(tmp_path, enrolled=enrolled)
    if renamed:
        config.write_text(config.read_text(encoding="utf-8").replace("name: box", "name: other"), encoding="utf-8")
    d = run_doctor(config)
    assert any(f.status == "fail" and message in (f.summary + (f.fix or "")) for f in by_check(d, "identity"))


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_identity_readable_by_others_warns(tmp_path):
    config = make_agent(tmp_path)
    (tmp_path / "state" / "identity.json").chmod(0o644)
    assert any(f.status == "warn" for f in by_check(run_doctor(config), "identity"))


def test_config_is_found_through_the_startup_definition(tmp_path):
    config = make_agent(tmp_path)
    unit = Startup("systemd-user", "cb.service", [sys.executable, "-m", "contextbridge.remote.agent", "run", "--config", str(config)],
                   {"ActiveState": "active", "UnitFileState": "enabled", "Restart": "always", "NRestarts": "0"})
    d = run_doctor(None, [unit])
    assert by_check(d, "config")[0].status == "ok"


def test_two_agents_need_config(tmp_path):
    a = Startup("windows-task", "A", ["py", "run", "--config", "C:/a.yaml"])
    b = Startup("windows-task", "B", ["py", "run", "--config", "C:/b.yaml"])
    d = run_doctor(None, [a, b])
    assert "pass --config" in (by_check(d, "config")[0].fix or "")


# ------------------------------------------------------------------------------------- connection history


def test_currently_disconnected_is_a_failure(tmp_path):
    make_agent(tmp_path)
    audit(tmp_path, (60, "gateway_connected", None), (5, "gateway_disconnected", None), (4, "gateway_unreachable", "OSError: [Errno 101] Network is unreachable"))
    events = read_audit(tmp_path / "audit.jsonl", NOW - timedelta(hours=24))
    (now_state, _history) = connection_findings(events, True, NOW)
    assert now_state.status == "fail" and "Network is unreachable" in now_state.summary


def test_frequent_reconnects_are_unstable(tmp_path):
    make_agent(tmp_path)
    audit(tmp_path, (600, "agent_started", None), *[(500 - 20 * i, e, r) for i in range(12) for e, r in
          (("gateway_unreachable", "ConnectionClosedError: no close frame"), ("gateway_connected", None))])
    findings = connection_findings(read_audit(tmp_path / "audit.jsonl", NOW - timedelta(hours=24)), True, NOW)
    unstable = findings[-1]
    assert unstable.status == "warn" and "11 reconnects" in unstable.summary and "ConnectionClosedError x12" in unstable.summary


def test_old_events_and_garbage_are_ignored(tmp_path):
    make_agent(tmp_path)
    audit(tmp_path, (60 * 30, "gateway_connected", None))
    with (tmp_path / "audit.jsonl").open("a", encoding="utf-8") as fh:
        fh.write("not json\n{\"ts\": \"bad\"}\n")
    assert read_audit(tmp_path / "audit.jsonl", NOW - timedelta(hours=24)) == []


# --------------------------------------------------------------------------------------- startup definitions


def good_task(exe: str, **overrides) -> Startup:
    details = {
        "state": "Running", "logon": "Interactive", "runlevel": "Limited", "multiple": "IgnoreNew", "limit": "PT0S",
        "no_start_on_battery": False, "stop_on_battery": False,
        "triggers": [{"kind": "MSFT_TaskLogonTrigger", "enabled": True, "repeat": ""},
                     {"kind": "MSFT_TaskTimeTrigger", "enabled": True, "repeat": "PT1M"}],
    }
    details.update(overrides)
    return Startup("windows-task", "ContextBridge Agent",
                   [exe, *D.split_windows_command('-m contextbridge.remote.agent run --config "C:\\x y\\agent.yaml" --log-file "C:\\l.log"')], details)


def test_task_installed_by_the_installer_passes():
    task = good_task(sys.executable)
    assert task.config == "C:\\x y\\agent.yaml" and task.log_file == "C:\\l.log"
    (finding,) = task_findings(task, None)
    assert finding.status == "ok" and "TaskLogon, TaskTime" not in finding.summary and "Logon, Time" in finding.summary


@pytest.mark.parametrize(
    "overrides, status, words",
    [
        ({"state": "Disabled"}, "fail", "disabled"),
        ({"limit": "PT72H"}, "fail", "run-time limit"),
        ({"multiple": "Parallel"}, "warn", "multiple instances"),
        ({"stop_on_battery": True}, "warn", "battery"),
        ({"triggers": [{"kind": "MSFT_TaskLogonTrigger", "enabled": True, "repeat": ""}]}, "warn", "no repeating trigger"),
        ({"triggers": [{"kind": "MSFT_TaskTimeTrigger", "enabled": True, "repeat": "PT1M"}]}, "warn", "no sign-in or boot trigger"),
    ],
)
def test_task_problems(overrides, status, words):
    findings = task_findings(good_task(sys.executable, **overrides), None)
    assert any(f.status == status and words in f.summary for f in findings)


def test_task_pointing_at_a_missing_python():
    assert any("does not exist" in f.summary for f in task_findings(good_task("C:/gone/pythonw.exe"), None))


def test_exec_start_parsing():
    show = "{ path=/v/bin/contextbridge-agent ; argv[]=/v/bin/contextbridge-agent run --config /c/agent.yaml ; ignore_errors=no ; pid=7 }"
    assert D.parse_exec_start(show) == ["/v/bin/contextbridge-agent", "run", "--config", "/c/agent.yaml"]


def test_unit_problems(monkeypatch):
    monkeypatch.setenv("USER", "jarvis")
    lingers = lambda *a, **k: subprocess.CompletedProcess(a, 0, "Linger=no\n", "")  # noqa: E731
    unit = Startup("systemd-user", "cb.service", ["/gone/contextbridge-agent", "run", "--config", "/c.yaml"],
                   {"ActiveState": "failed", "SubState": "failed", "UnitFileState": "disabled", "Restart": "no"})
    summaries = " | ".join(f.summary for f in D.unit_findings(unit, None, lingers))
    for words in ("is disabled", "is failed", "Restart=no", "does not exist", "lingering is off"):
        assert words in summaries


def test_systemd_discovery_reads_unit_files(tmp_path, monkeypatch):
    units = tmp_path / "systemd" / "user"
    units.mkdir(parents=True)
    (units / "cb.service").write_text("[Service]\nExecStart=/v/bin/contextbridge-agent run --config /c/a.yaml\n", encoding="utf-8")
    (units / "other.service").write_text("[Service]\nExecStart=/usr/bin/true\n", encoding="utf-8")
    monkeypatch.setattr(D, "_unit_dirs", lambda user: [units] if user else [])
    show = "ExecStart={ path=/v/bin/contextbridge-agent ; argv[]=/v/bin/contextbridge-agent run --config /c/a.yaml ; }\nActiveState=active\n"
    (found,) = D.systemd_units(lambda *a, **k: subprocess.CompletedProcess(a, 0, show, ""))
    assert found.name == "cb.service" and found.config == "/c/a.yaml" and found.details["ActiveState"] == "active"


# --------------------------------------------------------------------------------------------------- other


def test_clock_skew():
    assert clock_finding(NOW - timedelta(seconds=3), NOW).status == "ok"
    assert clock_finding(NOW - timedelta(minutes=5), NOW).status == "warn"
    assert clock_finding(None, NOW).status == "info"


def test_last_error_from_the_log_file():
    lines = ["[agent] box connecting to wss://x", '[agent audit] {"event":"gateway_connected"}',
             "Traceback (most recent call last):", '  File "x.py", line 1', "ValueError: bad thing", "[agent] box connecting to wss://x"]
    assert D.last_error(lines) == "ValueError: bad thing"
    assert D.last_error([*lines, "[agent] stopped: device revoked"]) == "[agent] stopped: device revoked"


def test_cli_json(tmp_path, capsys, monkeypatch):
    config = make_agent(tmp_path)
    monkeypatch.setattr(D, "discover", lambda run: [])
    with pytest.raises(SystemExit) as exit_info:
        D.main(["--config", str(config), "--offline", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert exit_info.value.code == 1  # no agent running
    assert report["device"] == "box" and report["status"] == "fail"
    assert {f["check"] for f in report["findings"]} >= {"install", "config", "identity", "process", "network"}
    assert "private_key" not in json.dumps(report)


# ------------------------------------------------------------------------------------------ desktop readiness

def _win_session(**changes):
    from contextbridge.computer.desktop import describe_windows_session

    values = dict(session_id=1, console_session_id=1, window_station="WinSta0", interactive=True,
                  connect_state="active", protocol="console", locked=False, input_desktop="Default",
                  monitors=[{"left": 0, "top": 0, "width": 2560, "height": 1440, "primary": True, "dpi": 144}],
                  dpi_aware=False, build=22631, ui_automation=False, ocr=False)
    values.update(changes)
    return describe_windows_session(**values)


def _task(logon="Interactive", kinds=("MSFT_TaskLogonTrigger",)):
    return Startup("windows-task", "ContextBridge Agent", ["python.exe", "-m", "contextbridge.remote.agent"],
                   {"logon": logon, "triggers": [{"kind": k, "enabled": True} for k in kinds]})


def _desktop_doctor(session, startups, config=None):
    doctor = D.DesktopDoctor(str(config) if config else None, startups=startups, describe=lambda: session)
    doctor.examine()
    return doctor


def _by(doctor, check):
    return [f for f in doctor.findings if f.check == check]


def test_desktop_doctor_ready_windows_console(tmp_path):
    config = make_agent(tmp_path)
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    data["desktop"] = {"observe": True}
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    doctor = _desktop_doctor(_win_session(), [_task()], config)
    assert doctor.status == D.OK
    assert _by(doctor, "session")[0].status == D.OK
    assert "1 monitor(s): 2560x1440 @144dpi" in _by(doctor, "monitors")[0].summary
    assert _by(doctor, "startup")[0].status == D.OK
    assert "desktop.observe is on" in _by(doctor, "policy")[0].summary
    capture = next(f for f in _by(doctor, "backend") if f.summary.startswith("capture"))
    assert capture.status == D.OK and "not enabled in this release" in capture.summary


def test_desktop_doctor_session_zero_and_service_task_fail():
    session = _win_session(session_id=0, console_session_id=1, window_station="Service-0x0-3e7$", interactive=False,
                           protocol=None, input_desktop=None, monitors=[])
    doctor = _desktop_doctor(session, [_task(logon="ServiceAccount", kinds=("MSFT_TaskBootTrigger",))])
    assert doctor.status == D.FAIL
    assert _by(doctor, "session")[0].status == D.FAIL and "session 0" in _by(doctor, "session")[0].summary
    startup = _by(doctor, "startup")[0]
    assert startup.status == D.FAIL and "-AtLogOn" in startup.fix
    assert not _by(doctor, "monitors")


def test_desktop_doctor_locked_and_remote():
    doctor = _desktop_doctor(_win_session(locked=True, input_desktop=None, protocol="rdp"), [_task(kinds=("MSFT_TaskBootTrigger",))])
    session = _by(doctor, "session")
    assert session[0].status == D.INFO and "locked" in session[0].summary
    assert session[1].status == D.WARN and "remote desktop" in session[1].summary
    assert _by(doctor, "startup")[0].status == D.WARN
    assert "desktop policy was not checked" in _by(doctor, "policy")[0].summary


def test_desktop_doctor_linux_units_and_wayland():
    from contextbridge.computer.desktop import describe_linux_session

    wayland = describe_linux_session({"WAYLAND_DISPLAY": "wayland-0", "XDG_SESSION_TYPE": "wayland",
                                      "XDG_CURRENT_DESKTOP": "GNOME"}, {}, modules=set(), tools=set())
    system = Startup("systemd-system", "contextbridge-agent.service", ["contextbridge-agent"], {})
    user = Startup("systemd-user", "contextbridge-agent.service", ["contextbridge-agent"], {})
    doctor = _desktop_doctor(wayland, [system, user])
    session = _by(doctor, "session")[0]
    assert session.status == D.WARN and "GNOME" in session.summary and "open question 4" in session.fix
    statuses = [f.status for f in _by(doctor, "startup")]
    assert statuses == [D.FAIL, D.INFO]


def test_desktop_doctor_reports_unavailable_desktop():
    from contextbridge.computer.desktop import DesktopUnavailable

    def fail():
        raise DesktopUnavailable("cannot tell which session this agent runs in")

    doctor = D.DesktopDoctor(None, startups=[], describe=fail)
    doctor.examine()
    assert _by(doctor, "session")[0].status == D.FAIL


def test_desktop_doctor_bad_config_is_a_finding(tmp_path):
    bad = tmp_path / "agent.yaml"
    bad.write_text("name: [", encoding="utf-8")
    doctor = _desktop_doctor(_win_session(), [_task()], bad)
    assert _by(doctor, "policy")[0].status == D.FAIL


def test_desktop_doctor_main_json(monkeypatch, capsys):
    from contextbridge.computer import desktop

    monkeypatch.setattr(desktop, "get_desktop_session", lambda **_: _win_session())
    monkeypatch.setattr(D, "discover", lambda run=None: [_task()])
    with pytest.raises(SystemExit) as stop:
        D.main(["desktop", "--json"])
    assert stop.value.code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "ok"
    assert {f["check"] for f in report["findings"]} >= {"desktop", "session", "backend", "startup", "policy"}


def test_desktop_doctor_never_locks_or_captures(monkeypatch):
    from contextbridge.computer import desktop

    for name in ("lock_screen", "_lock_workstation", "_windows_lock", "list_windows"):
        monkeypatch.setattr(desktop, name, lambda *a, **k: pytest.fail(f"doctor called {name}"))
    monkeypatch.setattr(desktop, "get_desktop_session", lambda **_: _win_session())
    D.DesktopDoctor(None, startups=[]).examine()



# ------------------------------------------------------------- can list_windows find a desktop for this user?

def _with_observe(config: Path) -> Path:
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    data["desktop"] = {"observe": True}
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    return config


def _which(found):
    return lambda name: f"/usr/bin/{name}" if found else None


XRDP = {"display": ":10", "source": "session c2", "session": "c2", "service": "xrdp-sesman", "remote": True}


def test_list_windows_findings_for_fridays_xrdp_session():
    [finding] = D.list_windows_findings(XRDP, {"x11"}, which=_which(True))
    assert finding.status == D.OK
    assert finding.summary == ("list_windows will use display :10 of session c2 (xrdp-sesman, remote), "
                               "even for an agent started before sign-in")


def test_list_windows_findings_nobody_signed_in_wayland_and_missing_wmctrl():
    [nobody] = D.list_windows_findings(None, set(), which=_which(True), severity=D.FAIL, environ={})
    assert nobody.status == D.WARN and "unconfirmed" in nobody.summary  # never a failure: see the startx test
    assert "logind lists no X11 desktop session" in nobody.summary and "sign in to the desktop" in nobody.fix
    [wayland] = D.list_windows_findings(None, {"wayland"}, which=_which(True), severity=D.FAIL, environ={})
    assert wayland.status == D.FAIL and "Wayland" in wayland.summary and "Xorg" in wayland.fix
    [missing] = D.list_windows_findings(XRDP, {"x11"}, which=_which(False), environ={})
    assert missing.status == D.WARN and "apt install wmctrl" in missing.fix


def test_list_windows_findings_does_not_fail_an_x_server_logind_does_not_record():
    """startx from a tty, Xvfb or ssh -X: logind has no X11 session with a Display, yet the agent can use its own."""
    for kinds in (set(), {"wayland"}):
        [startx] = D.list_windows_findings(None, kinds, which=_which(True), severity=D.FAIL, environ={"DISPLAY": ":0"})
        assert startx.status == D.INFO and "DISPLAY=:0" in startx.summary
        assert "started at boot would not find it" in startx.summary


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the list_windows check is Linux-only")
def test_agent_doctor_warns_but_does_not_fail_when_nobody_is_signed_in(tmp_path, monkeypatch):
    """A missing desktop is a capability warning, not an unhealthy agent."""
    config = _with_observe(make_agent(tmp_path))
    for name in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(D, "agent_running", lambda path: True)
    monkeypatch.setattr(D.shutil, "which", lambda name: "/usr/bin/wmctrl")
    doctor = Doctor(str(config), offline=True, startups=[], display_probe=lambda: (None, set()))
    doctor.examine()
    [finding] = [f for f in doctor.findings if f.check == "desktop"]
    assert finding.status == D.WARN and "unconfirmed" in finding.summary


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the list_windows check is Linux-only")
def test_agent_doctor_skips_list_windows_when_observe_is_off(tmp_path, monkeypatch):
    config = make_agent(tmp_path)
    monkeypatch.setattr(D, "agent_running", lambda path: True)
    doctor = Doctor(str(config), offline=True, startups=[],
                    display_probe=lambda: pytest.fail("looked for a desktop with desktop.observe off"))
    doctor.examine()
    assert not [f for f in doctor.findings if f.check == "desktop"]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the list_windows check is Linux-only")
def test_desktop_doctor_reports_the_session_a_boot_started_agent_will_use(tmp_path, monkeypatch):
    """Friday: the agent is a user unit started at boot; jarvis is signed in over xrdp."""
    from contextbridge.computer.desktop import describe_linux_session

    config = _with_observe(make_agent(tmp_path))
    monkeypatch.setattr(D.shutil, "which", lambda name: "/usr/bin/wmctrl")
    session = describe_linux_session({"DISPLAY": ":10", "XDG_SESSION_TYPE": "x11"}, {"Remote": "yes"},
                                     modules=set(), tools={"wmctrl"})
    unit = Startup("systemd-user", "contextbridge-agent-omnilink.service", ["contextbridge-agent"], {})
    doctor = D.DesktopDoctor(str(config), startups=[unit], describe=lambda: session,
                             display_probe=lambda: (XRDP, {"x11"}))
    doctor.examine()
    [desktop] = _by(doctor, "desktop")[1:]
    assert desktop.status == D.OK and ":10" in desktop.summary
    assert "logind" in _by(doctor, "startup")[0].summary
    assert doctor.status == D.OK


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the list_windows check is Linux-only")
def test_desktop_doctor_passes_a_startx_session_logind_does_not_record(tmp_path, monkeypatch):
    """The review's case: X started with startx (logind Type=tty, no Display), the doctor run in it."""
    from contextbridge.computer.desktop import describe_linux_session

    config = _with_observe(make_agent(tmp_path))
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setattr(D.shutil, "which", lambda name: "/usr/bin/wmctrl")
    session = describe_linux_session({"DISPLAY": ":0"}, {"Type": "tty"}, modules=set(), tools={"wmctrl"})
    doctor = D.DesktopDoctor(str(config), startups=[], describe=lambda: session, display_probe=lambda: (None, set()))
    doctor.examine()
    [desktop] = _by(doctor, "desktop")[1:]
    assert desktop.status == D.INFO and "DISPLAY=:0" in desktop.summary
    assert doctor.status != D.FAIL


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the list_windows check is Linux-only")
def test_desktop_doctor_warns_when_nobody_is_signed_in_and_fails_wayland_only(tmp_path, monkeypatch):
    config = _with_observe(make_agent(tmp_path))
    for name in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(D.shutil, "which", lambda name: "/usr/bin/wmctrl")
    headless = {"platform": "linux", "graphical": False}
    nobody = D.DesktopDoctor(str(config), startups=[], describe=lambda: headless, display_probe=lambda: (None, set()))
    nobody.examine()
    assert [f.status for f in _by(nobody, "desktop")[1:]] == [D.WARN]
    assert _by(nobody, "session")[0].status == D.WARN
    assert nobody.status == D.WARN  # the whole report, not just the desktop finding: exit status 0
    wayland = D.DesktopDoctor(str(config), startups=[], describe=lambda: headless,
                              display_probe=lambda: (None, {"wayland"}))
    wayland.examine()
    assert [f.status for f in _by(wayland, "desktop")[1:]] == [D.FAIL]
    assert wayland.status == D.FAIL  # a confirmed unsupported desktop still fails
