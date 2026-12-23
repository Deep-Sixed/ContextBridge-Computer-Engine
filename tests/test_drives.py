"""Plug-and-play drives (``filesystem.drives``): drives come and go without a config change or a restart."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pytest
from helpers import symlink_or_skip
from test_remote import DEVICE, connected_agent, gateway, wait_for

import contextbridge.remote.agent as agent_mod
import contextbridge.remote.hub as hub_mod
from contextbridge.computer import drives, files, trash
from contextbridge.computer.dispatch import available_tools
from contextbridge.computer.hardware import readable_mounts
from contextbridge.computer.policy import PolicyError, PolicyViolation


class Plugs:
    """Stand-in for the OS's list of connected drives: folders under ``base`` that are plugged in."""

    def __init__(self, base: Path) -> None:
        self.base = base
        self.mounts: list[str] = []

    def plug(self, name: str) -> Path:
        path = self.base / name
        path.mkdir(parents=True, exist_ok=True)
        self.mounts.append(str(path))
        return path

    def unplug(self, path: Path) -> None:
        self.mounts.remove(str(path))


@pytest.fixture
def plugs(tmp_path, monkeypatch):
    p = Plugs(Path(os.path.realpath(tmp_path)) / "media")
    monkeypatch.setattr(drives, "CACHE_SECONDS", 0.0)
    monkeypatch.setattr(drives, "_cached", None)
    monkeypatch.setattr(drives, "candidate", lambda mount, opts, *, windows: True)
    # Test folders share the system drive on Windows, where these "drives" could never be separate letters.
    monkeypatch.setattr(drives, "usable", lambda found, **kw: _usable(found, **{**kw, "windows": False}))
    monkeypatch.setattr(
        drives.psutil, "disk_partitions",
        lambda all=False: [SimpleNamespace(mountpoint=m, opts="rw,fixed", device="x", fstype="NTFS") for m in p.mounts],
    )
    return p


_usable = drives.usable


# ------------------------------------------------------------------ which drives count


@pytest.mark.parametrize(
    ("mount", "opts", "expected"),
    [
        ("E:\\", "rw,fixed", True),  # an external hard disk
        ("F:\\", "rw,removable", True),  # a thumb drive
        ("Z:\\", "rw,remote", False),
        ("G:\\", "cdrom", False),
        ("C:\\mnt\\disk\\", "rw,fixed", False),  # mounted in a folder: that folder's root decides
        ("\\\\server\\share\\", "rw,fixed", False),
    ],
)
def test_windows_candidates(mount, opts, expected):
    assert drives.candidate(mount, opts, windows=True) is expected


@pytest.mark.parametrize(
    ("mount", "expected"),
    [("/media/me/USB", True), ("/run/media/me/USB", True), ("/Volumes/USB", True), ("/", False), ("/home", False),
     ("/mnt/data", False), ("/media", False), ("/mediaX/a", False)],
)
def test_posix_candidates(mount, expected):
    assert drives.candidate(mount, "rw", windows=False) is expected


def test_windows_drives_the_config_or_agent_already_decides_about_are_left_out():
    w = PureWindowsPath
    found = [w("C:\\"), w("D:\\"), w("E:\\"), w("F:\\")]
    kept = drives.usable(
        found, configured=[w("d:\\Projects")], private=[w("F:\\agent\\state\\agent-identity.json")],
        windows=True, system_drive="C:",
    )
    assert kept == (w("E:\\"),)
    # Without the system drive's name, C: is assumed.
    assert w("C:\\") not in drives.usable(found, configured=[], private=[], windows=True)


def test_a_letter_that_names_a_folder_elsewhere_is_not_a_drive(plugs, make_policy, tmp_path):
    plugs.base.mkdir()
    secret = tmp_path / "secret"
    secret.mkdir()
    link = symlink_or_skip(plugs.base / "subst", secret)  # as subst does: resolves to another place
    plugs.mounts.append(str(link))
    policy = make_policy(filesystem={"drives": "write"})
    assert policy.drive_roots() == ()
    with pytest.raises(PolicyViolation):
        policy.resolve(str(secret))


# ------------------------------------------------------------------------------ access


def test_drive_works_when_plugged_in_and_stops_when_removed(plugs, make_policy):
    policy = make_policy(filesystem={"drives": "write"})
    tools = available_tools(policy)
    target = plugs.base / "USB" / "a.txt"
    with pytest.raises(PolicyViolation, match="check that the drive is connected"):
        policy.resolve(str(target))

    usb = plugs.plug("USB")
    files.write_file(policy, str(target), "hello")
    assert target.read_text(encoding="utf-8") == "hello"
    assert policy.summary()["connected_drives"] == [str(usb)]
    assert str(usb) in policy.summary()["writable_roots"]
    assert readable_mounts(policy, [str(usb)]) == {str(usb): [str(usb)]}
    with pytest.raises(PolicyViolation, match="root"):
        policy.guard_move(usb)
    assert available_tools(policy) == tools  # tools do not come and go with a drive

    plugs.unplug(usb)
    with pytest.raises(PolicyViolation):
        policy.resolve(str(target))
    assert policy.summary()["connected_drives"] == []


def test_read_mode_does_not_write(plugs, make_policy):
    usb = plugs.plug("USB")
    policy = make_policy(filesystem={"drives": "read"})
    assert policy.resolve(str(usb)) == usb
    with pytest.raises(PolicyViolation, match="writable"):
        policy.resolve(str(usb / "a.txt"), write=True)
    assert str(usb) not in policy.summary()["writable_roots"]


@pytest.mark.parametrize("value", [{}, {"drives": False}, {"drives": "off"}])
def test_off_by_default(plugs, make_policy, value):
    usb = plugs.plug("USB")
    with pytest.raises(PolicyViolation):
        make_policy(filesystem=value).resolve(str(usb))


def test_write_mode_alone_offers_the_write_tools(plugs, make_policy):
    assert "write_file" in available_tools(make_policy(filesystem={"writable_roots": [], "drives": "write"}))
    assert "write_file" not in available_tools(make_policy(filesystem={"writable_roots": [], "drives": "read"}))


def test_deny_patterns_and_links_are_still_checked_on_a_drive(plugs, make_policy, tmp_path):
    usb = plugs.plug("USB")
    policy = make_policy(filesystem={"drives": "write"})
    with pytest.raises(PolicyViolation, match="denied"):
        policy.resolve(str(usb / ".ssh" / "id"))
    link = symlink_or_skip(usb / "out", tmp_path / "outside.txt")
    with pytest.raises(PolicyViolation, match="outside"):
        policy.resolve(str(link))


def test_a_configured_folder_on_a_drive_keeps_only_its_own_access(plugs, make_policy, workspace):
    usb = plugs.plug("USB")
    (usb / "shared").mkdir()
    policy = make_policy(filesystem={"roots": [str(workspace), str(usb / "shared")], "drives": "write"})
    policy.resolve(str(usb / "shared"))
    with pytest.raises(PolicyViolation):
        policy.resolve(str(usb))
    with pytest.raises(PolicyViolation):
        policy.resolve(str(usb / "shared" / "a"), write=True)


def test_configured_paths_never_look_at_drives(make_policy, workspace, monkeypatch):
    policy = make_policy(filesystem={"drives": "write"})
    monkeypatch.setattr(drives, "connected", lambda: pytest.fail("probed the drives"))
    policy.resolve(str(workspace / "docs"))
    policy.resolve(str(workspace / "work" / "x"), write=True)


def test_config_errors(make_policy, workspace):
    with pytest.raises(PolicyError, match="filesystem.drives must be one of"):
        make_policy(filesystem={"drives": "all"})
    with pytest.raises(PolicyError, match="use filesystem.drives"):
        make_policy(filesystem={"roots": [str(workspace), str(workspace / "missing")]})


# ------------------------------------------------------------------------------- trash


def test_restore_goes_to_the_same_drive_after_its_letter_changes(plugs, make_policy):
    policy = make_policy(filesystem={"drives": "write"})
    first = plugs.plug("E")
    (first / "a.txt").write_text("mine", encoding="utf-8")
    trash_id = trash.delete_file(policy, str(first / "a.txt"))["trash_id"]

    plugs.unplug(first)
    assert trash.list_deleted(policy)["items"] == []
    moved = plugs.base / "F"
    first.rename(moved)  # the same drive, back under another name...
    plugs.plug("F")
    plugs.plug("E")  # ...while a different drive has taken the old one
    assert trash.list_deleted(policy)["items"][0]["original_path"] == str(moved / "a.txt")
    assert trash.restore_deleted(policy, trash_id)["path"] == str(moved / "a.txt")
    assert (moved / "a.txt").read_text(encoding="utf-8") == "mine"
    assert not (first / "a.txt").exists()


# ----------------------------------------------------------------------------- gateway


def _drives(gw) -> list[str]:
    return gw.hub.describe()[0]["policy"]["connected_drives"]


def test_gateway_learns_of_drives_during_a_session(plugs, tmp_path, workspace, monkeypatch):
    monkeypatch.setattr(agent_mod, "DRIVE_POLL_SECONDS", 0.05)

    async def scenario():
        fs = {"roots": [str(workspace)], "drives": "read"}
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, filesystem=fs):
            conn = gw.hub.connection(DEVICE)
            assert _drives(gw) == []
            usb = plugs.plug("USB")
            await wait_for(lambda: _drives(gw) == [str(usb)])
            assert gw.hub.describe()[0]["policy"]["scopes"]
            plugs.unplug(usb)
            await wait_for(lambda: _drives(gw) == [])
            assert gw.hub.connection(DEVICE) is conn  # one session throughout

    asyncio.run(scenario())


def test_older_gateway_is_never_sent_the_new_message(plugs, tmp_path, workspace, monkeypatch):
    monkeypatch.setattr(agent_mod, "DRIVE_POLL_SECONDS", 0.05)
    monkeypatch.setattr(hub_mod, "GATEWAY_FEATURES", ())

    async def scenario():
        fs = {"roots": [str(workspace)], "drives": "read"}
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, filesystem=fs):
            conn = gw.hub.connection(DEVICE)
            plugs.plug("USB")
            await asyncio.sleep(0.4)
            assert gw.hub.connection(DEVICE) is conn and _drives(gw) == []

    asyncio.run(scenario())
