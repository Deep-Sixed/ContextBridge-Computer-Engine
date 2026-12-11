"""Scheduled tasks (milestone 1.5; docs/phase-1-system-admin-design.md, "Scheduled tasks", acceptance 6 and 7)."""

from __future__ import annotations

import ast
import os
import re
import uuid
from pathlib import Path
from typing import Any

import pytest

from contextbridge.computer import tasks
from contextbridge.computer.authz import HostScopeDenied, host_authorize, tool_scopes
from contextbridge.computer.dispatch import (
    TASK_READ_TOOL,
    TASK_WRITE_TOOLS,
    Engine,
    available_tools,
)
from contextbridge.computer.policy import PolicyError, load_policy
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    SCOPE_ADMIN_WRITE,
    SCOPE_EXECUTE,
    SCOPE_READ,
)
from contextbridge.computer.tasks import (
    FOLDER,
    TaskDenied,
    TaskError,
    build_xml,
    check_task,
    parse_crontab,
    parse_definition,
    parse_task_xml,
    task_enabled,
    task_view,
)

windows_only = pytest.mark.skipif(os.name != "nt", reason="uses the real Windows Task Scheduler")

SID = "S-1-5-21-1111-2222-3333-1001"
SECRET = "--token=hunter2"
EVERY = frozenset(ALL_SCOPES)
ONCE = {"type": "once", "start": "2099-01-01T09:00:00Z"}


def definition(**kw: Any):
    args = {"name": "Backup", "executable": r"C:\Tools\backup.exe", "arguments": ["--quiet", SECRET],
            "trigger": ONCE}
    args.update(kw)
    return parse_definition(args["name"], args["executable"], args["arguments"], args["trigger"],
                            args.get("working_directory"), args.get("time_limit_hours", 72))


def policy(mode="manage", *, windows=True):
    return load_policy({"filesystem": {"roots": [str(Path.cwd())]}, "admin": {"scheduled_tasks": mode}},
                       windows=windows)


# ------------------------------------------------------------------ a fake schtasks


def _set_enabled(xml: str, on: bool) -> str:
    return re.sub(r"(<Settings>.*?<Enabled>)(true|false)(</Enabled>)", rf"\g<1>{'true' if on else 'false'}\g<3>",
                  xml, count=1, flags=re.DOTALL)


class FakeSchtasks:
    """A task store answering schtasks' argument lists the way schtasks.exe does."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.calls: list[list[str]] = []
        self.created: list[str] = []  # the XML of every /Create, as submitted
        self.mutate = None  # applied to XML as it is stored (Windows changing a definition)
        self.fail: set[str] = set()  # verbs that fail: create, enable, disable, delete, restore

    def __call__(self, args: list[str], deadline) -> tuple[int, str, str]:
        self.calls.append(list(args))
        verb = args[0]
        if args[:3] == ["/Query", "/XML", "ONE"]:
            body = "".join(f"<!-- {p} -->" + re.sub(r"^<\?xml[^>]*\?>\s*", "", x) for p, x in self.store.items())
            return 0, f'<?xml version="1.0" encoding="UTF-16"?><Tasks>{body}</Tasks>', ""
        path = args[2]
        if verb == "/Query":
            if path not in self.store:
                return 1, "", "ERROR: The system cannot find the file specified."
            return 0, self.store[path], ""
        if verb == "/Create":
            xml = Path(args[4]).read_bytes().decode("utf-16")
            restoring = path in self.store and self.created and "restore" in self.fail and xml != self.created[-1]
            if ("create" in self.fail and not restoring) or (restoring and "restore" in self.fail):
                return 1, "", "ERROR: The task XML is malformed."
            if path in self.store and "/F" not in args:
                return 1, "", "ERROR: Cannot create a file when that file already exists."
            self.created.append(xml)
            self.store[path] = self.mutate(xml) if self.mutate else xml
            return 0, "SUCCESS: The scheduled task was successfully created.", ""
        if verb == "/Change":
            on = args[3] == "/ENABLE"
            if ("enable" if on else "disable") in self.fail:
                return 1, "", "ERROR: Access is denied."
            if path not in self.store:
                return 1, "", "ERROR: The system cannot find the file specified."
            self.store[path] = _set_enabled(self.store[path], on)
            return 0, "SUCCESS", ""
        if verb == "/Delete":
            if "delete" in self.fail:
                return 1, "", "ERROR: Access is denied."
            self.store.pop(path, None)
            return 0, "SUCCESS", ""
        raise AssertionError(args)

    def verbs(self) -> list[str]:
        return [c[0] + (" " + c[3] if c[0] == "/Change" else "") for c in self.calls]


@pytest.fixture
def fake(monkeypatch):
    fake = FakeSchtasks()
    monkeypatch.setattr(tasks, "_runner", lambda: fake)
    monkeypatch.setattr(tasks, "_sid", lambda: SID)
    monkeypatch.setattr(tasks, "manage_supported", lambda policy: True)
    monkeypatch.setattr(tasks, "supported", lambda policy: True)
    return fake


def create(fake, **kw):
    args = {"name": "Backup", "executable": r"C:\Tools\backup.exe", "trigger": ONCE, "arguments": ["--quiet", SECRET]}
    args.update(kw)
    name, exe, trigger = args.pop("name"), args.pop("executable"), args.pop("trigger")
    return tasks.create_scheduled_task(policy(), name, exe, trigger, **args)


# ------------------------------------------------------------------ scopes, policy, catalogue


def test_scopes_match_the_authorization_matrix():
    assert tool_scopes(TASK_READ_TOOL) == (SCOPE_READ,)
    for tool in TASK_WRITE_TOOLS:
        assert tool_scopes(tool) == (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)
        with pytest.raises(HostScopeDenied):
            host_authorize(tool, {"name": "x"}, ceiling=EVERY, authorized=(SCOPE_ADMIN_WRITE,))


def test_host_policy_is_off_read_or_manage(monkeypatch):
    monkeypatch.setattr(tasks, "supported", lambda p: True)
    monkeypatch.setattr(tasks, "manage_supported", lambda p: p.windows)
    assert not (TASK_WRITE_TOOLS | {TASK_READ_TOOL}) & available_tools(policy("off"))
    assert available_tools(policy("read")) & (TASK_WRITE_TOOLS | {TASK_READ_TOOL}) == {TASK_READ_TOOL}
    assert TASK_WRITE_TOOLS | {TASK_READ_TOOL} <= available_tools(policy("manage"))
    assert TASK_READ_TOOL in available_tools(policy("read", windows=False))
    assert load_policy({"filesystem": {"roots": [str(Path.cwd())]}}).scheduled_tasks == "off"
    for bad in ("on", True, "Manage", 1):
        with pytest.raises(PolicyError, match="off, read or manage"):
            policy(bad)
    with pytest.raises(PolicyError, match="only on Windows"):
        policy("manage", windows=False)


def test_management_needs_manage(fake):
    with pytest.raises(TaskDenied, match="manage"):
        tasks.create_scheduled_task(policy("read"), "Backup", r"C:\x.exe", ONCE)
    with pytest.raises(TaskDenied, match="manage"):
        tasks.delete_scheduled_task(policy("read"), "Backup")
    with pytest.raises(TaskDenied, match="not enabled"):
        tasks.list_scheduled_tasks(policy("off"))


# ------------------------------------------------------------------ typed definitions


@pytest.mark.parametrize("kw, message", [
    ({"name": "..\\Microsoft\\Evil"}, "name"),
    ({"name": "a/b"}, "name"),
    ({"name": ""}, "name"),
    ({"name": "x" * 65}, "name"),
    ({"executable": "backup.exe"}, "absolute"),
    ({"executable": r"\\server\share\x.exe"}, "absolute"),
    ({"executable": r'C:\Tools\"x.exe'}, "absolute"),
    ({"executable": r"C:\Tools\..\Windows\x.exe"}, "absolute"),
    ({"arguments": "--all"}, "list"),
    ({"arguments": ["a\nb"]}, "single-line"),
    ({"trigger": {"type": "boot"}}, "trigger.type"),
    ({"trigger": {"type": "once"}}, "ISO 8601"),
    ({"trigger": {"type": "once", "start": "2099-01-01T09:00:00"}}, "time zone"),
    ({"trigger": {"type": "once", "start": "2099-01-01T09:00:00Z", "every": 2}}, "does not take"),
    ({"trigger": {"type": "daily", "start": "2099-01-01T09:00:00Z", "every": 0}}, "every"),
    ({"trigger": {"type": "weekly", "start": "2099-01-01T09:00:00Z"}}, "days"),
    ({"trigger": {"type": "weekly", "start": "2099-01-01T09:00:00Z", "days": ["funday"]}}, "days must be"),
    ({"trigger": {"type": "logon", "user": "Administrator"}}, "does not take"),
    ({"time_limit_hours": 0}, "time_limit_hours"),
    ({"time_limit_hours": 73}, "time_limit_hours"),
    ({"working_directory": "relative"}, "absolute"),
])
def test_bad_definitions_are_refused(kw, message):
    with pytest.raises(TaskDenied, match=message):
        definition(**kw)


@pytest.mark.parametrize("trigger, element", [
    (ONCE, "TimeTrigger"),
    ({"type": "daily", "start": "2099-01-01T09:00:00+02:00", "every": 2}, "CalendarTrigger"),
    ({"type": "weekly", "start": "2099-01-01T09:00:00Z", "days": ["Friday", "monday"]}, "CalendarTrigger"),
    ({"type": "logon"}, "LogonTrigger"),
    ({"type": "idle"}, "IdleTrigger"),
])
def test_built_tasks_pass_every_rule_and_start_disabled(trigger, element):
    built = definition(trigger=trigger, working_directory=r"C:\Tools")
    root = parse_task_xml(build_xml(built, SID))
    assert check_task(root, SID, built) == []
    assert task_enabled(root) is False
    assert task_view("\\ContextBridge\\Backup", root)["triggers"] == [element]


def test_values_are_escaped_into_the_xml():
    built = definition(executable=r"C:\Tools & Co\run.exe", arguments=['<a b="c">', "x&y", "it's"])
    xml = build_xml(built, SID)
    root = parse_task_xml(xml)
    assert check_task(root, SID, built) == []
    assert "<a b=" not in xml.split("<Arguments>")[1].split("</Arguments>")[0]


# ------------------------------------------------------------------ the rules (acceptance 6)


def _swap(xml: str, old: str, new: str) -> str:
    assert old in xml, old
    return xml.replace(old, new, 1)


@pytest.mark.parametrize("old, new, problem", [
    (f"<UserId>{SID}</UserId><LogonType>", "<UserId>S-1-5-18</UserId><LogonType>", "agent's own account"),
    (f"<UserId>{SID}</UserId><LogonType>", "<UserId>S-1-5-21-9-9-9-500</UserId><LogonType>", "agent's own account"),
    (f"<UserId>{SID}</UserId><LogonType>", f"<GroupId>S-1-5-32-544</GroupId><UserId>{SID}</UserId><LogonType>", "group"),
    ("<RunLevel>LeastPrivilege</RunLevel>", "<RunLevel>HighestAvailable</RunLevel>", "LeastPrivilege"),
    ("<LogonType>InteractiveToken</LogonType>", "<LogonType>Password</LogonType>", "InteractiveToken"),
    ("<LogonType>InteractiveToken</LogonType>", "<LogonType>S4U</LogonType>", "InteractiveToken"),
    ("<Exec>", "<ComHandler><ClassId>{x}</ClassId></ComHandler><Exec>", "only Exec"),
    ("<Exec>", "<SendEmail><Server>x</Server></SendEmail><Exec>", "only Exec"),
    ("<Exec>", "<ShowMessage><Title>x</Title></ShowMessage><Exec>", "only Exec"),
    ("<AllowHardTerminate>true", "<AllowHardTerminate>false", "AllowHardTerminate"),
    ("<ExecutionTimeLimit>PT72H", "<ExecutionTimeLimit>PT0S", "time limit"),
    ("<ExecutionTimeLimit>PT72H", "<ExecutionTimeLimit>PT73H", "time limit"),
    ("<ExecutionTimeLimit>PT72H", "<ExecutionTimeLimit>P4D", "time limit"),
])
def test_every_prohibited_setting_is_rejected(old, new, problem):
    built = definition()
    bad = parse_task_xml(_swap(build_xml(built, SID), old, new))
    assert any(problem in p for p in check_task(bad, SID)), check_task(bad, SID)


def test_a_different_action_or_trigger_is_a_difference():
    built = definition()
    xml = build_xml(built, SID)
    assert check_task(parse_task_xml(_swap(xml, r"C:\Tools\backup.exe", r"C:\Windows\evil.exe")), SID, built)
    assert check_task(parse_task_xml(_swap(xml, "2099-01-01T09:00:00Z", "2098-01-01T09:00:00Z")), SID, built)
    assert check_task(parse_task_xml(_swap(xml, "TimeTrigger>", "BootTrigger>").replace("<BootTrigger>", "<BootTrigger>", 1)
                                     .replace("</TimeTrigger>", "</BootTrigger>")), SID, built)


# ------------------------------------------------------------------ register disabled, verify, enable


def test_a_task_is_registered_disabled_verified_and_only_then_enabled(fake):
    result = create(fake)
    assert result == {"path": FOLDER + "Backup", "outcome": "completed", "enabled": True, "replaced": False}
    assert fake.verbs() == ["/Query", "/Create", "/Query", "/Change /ENABLE", "/Query"]
    assert "<Enabled>false</Enabled>" in fake.created[0].split("<Settings>")[1]  # cannot run before it is checked
    assert task_enabled(parse_task_xml(fake.store[FOLDER + "Backup"]))
    assert all("/RU" not in c and "/RP" not in c for c in fake.calls)


def test_a_task_whose_read_back_differs_is_deleted_and_never_enabled(fake):
    fake.mutate = lambda xml: xml.replace(f"<UserId>{SID}</UserId>", "<UserId>S-1-5-18</UserId>")
    with pytest.raises(TaskError, match="did not verify.*own account.*was deleted"):
        create(fake)
    assert FOLDER + "Backup" not in fake.store
    assert "/Change /ENABLE" not in fake.verbs()


def test_a_failed_delete_is_reported_never_success(fake):
    fake.mutate = lambda xml: xml.replace("PT72H", "PT0S")
    fake.fail.add("delete")
    with pytest.raises(TaskError, match="present but disabled"):
        create(fake)
    assert not task_enabled(parse_task_xml(fake.store[FOLDER + "Backup"]))


def test_a_failed_enable_removes_the_task(fake):
    fake.fail.add("enable")
    with pytest.raises(TaskError, match="was deleted"):
        create(fake)
    assert not fake.store


def test_an_existing_task_is_kept_unless_replace(fake):
    create(fake)
    before = dict(fake.store)
    with pytest.raises(TaskDenied, match="already exists"):
        create(fake, arguments=["--other"])
    assert fake.store == before


def test_replace_disables_the_old_task_first_and_keeps_it_until_the_new_one_verifies(fake):
    create(fake)
    fake.calls.clear()
    result = create(fake, arguments=["--new"], replace=True)
    assert result["replaced"] is True
    assert fake.verbs() == ["/Query", "/Change /DISABLE", "/Create", "/Query", "/Change /ENABLE", "/Query"]
    assert "--new" in fake.store[FOLDER + "Backup"]


def test_a_failed_replacement_restores_the_old_definition(fake):
    create(fake)
    old = fake.store[FOLDER + "Backup"]
    fake.mutate = lambda xml: xml.replace("<RunLevel>LeastPrivilege", "<RunLevel>HighestAvailable") if "--new" in xml else xml
    with pytest.raises(TaskError, match="previous definition .* was restored"):
        create(fake, arguments=["--new"], replace=True)
    assert fake.store[FOLDER + "Backup"] == old and task_enabled(parse_task_xml(old))


def test_a_replacement_that_cannot_be_restored_is_left_disabled_and_reported(fake):
    create(fake)
    fake.mutate = lambda xml: xml.replace("<RunLevel>LeastPrivilege", "<RunLevel>HighestAvailable")
    fake.fail.add("restore")
    with pytest.raises(TaskError, match="could not be restored.*present but disabled"):
        create(fake, arguments=["--new"], replace=True)
    assert not task_enabled(parse_task_xml(fake.store[FOLDER + "Backup"]))


def test_deletes_only_touch_the_contextbridge_folder(fake):
    create(fake)
    assert tasks.delete_scheduled_task(policy(), "Backup") == {"path": FOLDER + "Backup", "outcome": "completed"}
    assert not fake.store
    with pytest.raises(TaskError, match="No scheduled task"):
        tasks.delete_scheduled_task(policy(), "Backup")
    for name in (r"..\Microsoft\Windows\Defrag", r"\Microsoft\x", "*"):
        with pytest.raises(TaskDenied):
            tasks.delete_scheduled_task(policy(), name)
    assert all(c[2].startswith(FOLDER) for c in fake.calls if len(c) > 2 and c[1] == "/TN")


# ------------------------------------------------------------------ listing (acceptance 7: arguments withheld)


def test_listing_shows_executables_and_counts_never_arguments(fake):
    create(fake)
    other = build_xml(definition(name="Other", arguments=["a", "b c", SECRET]), SID)
    fake.store["\\Microsoft\\Windows\\Other"] = other
    result = tasks.list_scheduled_tasks(policy("read"))
    assert result["total"] == 2
    views = {t["path"]: t for t in result["tasks"]}
    assert views[FOLDER + "Backup"]["actions"] == [{"type": "Exec", "executable": r"C:\Tools\backup.exe",
                                                    "argument_count": 2}]
    assert views["\\Microsoft\\Windows\\Other"]["actions"][0]["argument_count"] == 3
    assert "hunter2" not in repr(result)
    assert tasks.list_scheduled_tasks(policy("read"), filter="microsoft")["total"] == 1


def test_cron_entries_show_commands_without_arguments():
    text = "\n".join([
        "SHELL=/bin/sh", "# comment", "",
        f"17 * * * * root /usr/local/bin/backup --quiet {SECRET}",
        "@reboot root /usr/bin/startup",
        "*/5 * * * * www-data cd /srv && ./run.sh",
        "0 3 * * 0 root echo $HOME > /tmp/x",
        "broken line",
    ])
    entries = parse_crontab(text, "/etc/crontab", system=True)
    assert [(e["schedule"], e["user"]) for e in entries] == [
        ("17 * * * *", "root"), ("@reboot", "root"), ("*/5 * * * *", "www-data"), ("0 3 * * 0", "root")]
    assert entries[0]["actions"] == [{"type": "command", "executable": "/usr/local/bin/backup", "argument_count": 2}]
    assert entries[2]["actions"][0]["executable_path_withheld"] == "the command uses shell syntax"
    assert entries[3]["actions"][0]["executable"] is None
    assert "hunter2" not in repr(entries)
    user = parse_crontab(f"0 * * * * /home/me/bin/sync {SECRET}", "user crontab", system=False)
    assert user[0]["actions"][0]["argument_count"] == 1 and "user" not in user[0]


def test_linux_lists_cron_tables_without_systemd(tmp_path, monkeypatch):
    crontab = tmp_path / "crontab"
    crontab.write_text("0 1 * * * root /usr/bin/a\n", encoding="utf-8")
    cron_d = tmp_path / "cron.d"
    cron_d.mkdir()
    (cron_d / "job").write_text(f"0 2 * * * root /usr/bin/b {SECRET}\n", encoding="utf-8")
    (cron_d / "job.dpkg-old").write_text("0 2 * * * root /usr/bin/ignored\n", encoding="utf-8")
    monkeypatch.setattr(tasks, "CRON_FILES", (crontab,))
    monkeypatch.setattr(tasks, "CRON_DIRS", (cron_d,))
    monkeypatch.setattr(tasks, "CRONTAB_CANDIDATES", ())

    class NoSystemd:
        def __init__(self, *a, **k):
            raise RuntimeError("no systemctl")

    monkeypatch.setattr(tasks, "SystemctlBackend", NoSystemd)
    monkeypatch.setattr(tasks, "supported", lambda p: True)
    result = tasks.list_scheduled_tasks(policy("read", windows=False))
    assert [t["actions"][0]["executable"] for t in result["tasks"]] == ["/usr/bin/a", "/usr/bin/b"]
    assert "hunter2" not in repr(result)


def test_the_engine_routes_task_tools(fake):
    engine = Engine(policy())
    out = engine.execute("create_scheduled_task", {"name": "Backup", "executable": r"C:\Tools\backup.exe",
                                                   "trigger": ONCE})
    assert out["outcome"] == "completed"
    assert engine.execute("list_scheduled_tasks", {})["total"] == 1
    assert engine.execute("delete_scheduled_task", {"name": "Backup"})["outcome"] == "completed"


def test_task_module_never_calls_subprocess_directly_or_a_shell():
    tree = ast.parse(Path(tasks.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "subprocess":
            assert node.attr in {"DEVNULL", "PIPE", "TimeoutExpired", "list2cmdline"}, node.attr
        if isinstance(node, ast.keyword) and node.arg == "shell":
            pytest.fail("tasks.py passes shell=")


# ------------------------------------------------------------------ the real Task Scheduler (Windows CI)


@windows_only
def test_the_real_task_scheduler_creates_verifies_lists_and_deletes():  # pragma: no cover - Windows
    name = f"CBTest-{uuid.uuid4().hex[:8]}"
    cmd = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    managed = policy()
    try:
        made = tasks.create_scheduled_task(managed, name, cmd, {"type": "once", "start": "2099-01-01T09:00:00Z"},
                                           arguments=["/c", "exit", "0"])
        assert made["outcome"] == "completed" and made["enabled"] is True
        listed = tasks.list_scheduled_tasks(managed, filter=name)
        assert listed["total"] == 1
        view = listed["tasks"][0]
        assert view["path"] == FOLDER + name and view["enabled"] is True and view["run_level"] == "LeastPrivilege"
        assert view["actions"] == [{"type": "Exec", "executable": cmd, "argument_count": 3}]
        again = tasks.create_scheduled_task(managed, name, cmd, {"type": "daily", "start": "2099-01-01T09:00:00Z"},
                                            arguments=["/c", "exit", "1"], replace=True)
        assert again["replaced"] is True
        with pytest.raises(TaskDenied, match="already exists"):
            tasks.create_scheduled_task(managed, name, cmd, ONCE)
    finally:
        try:
            tasks.delete_scheduled_task(managed, name)
        except TaskError:
            pass
    assert tasks.list_scheduled_tasks(managed, filter=name)["total"] == 0
