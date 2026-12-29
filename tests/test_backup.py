"""``backup_plan``, ``backup_list``, ``backup_get``: scopes, policy, hidden repositories, and what blocks a backup."""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastmcp import Client
from test_disk_identity import GIB, KEY, dev, win_disk

from contextbridge.computer import backup, files, hardware, trash
from contextbridge.computer.audit import ComputerAuditLog, summarize_args
from contextbridge.computer.authz import HostScopeDenied, host_authorize, load_host_scopes, tool_scopes
from contextbridge.computer.dispatch import BACKUP_READ_TOOLS, Engine, available_tools
from contextbridge.computer.policy import (
    DEFAULT_DENY,
    WINDOWS_DEFAULT_DENY,
    BackupPolicy,
    PolicyError,
    PolicyViolation,
    load_policy,
)
from contextbridge.computer.scopes import ALL_SCOPES, LEGACY_SCOPES, SCOPE_BACKUP_READ
from contextbridge.computer.server import create_computer_server
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS

SPECS = (
    '<BackupSpecs Version="1"><FileSpecs>'
    '<Volume Name="\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\" AccessPath="" OriginalAccessPath="" Label="" ></Volume>'
    '<Volume Name="\\\\?\\Volume{26f12307-f4d1-41a2-9ec3-b633ac8a9abe}\\" AccessPath="C:" OriginalAccessPath="C:" Label="" >'
    '<FileSpec FilePath="C:\\" FileName="*" IsRecursive="true" IsInclude="true" /></Volume>'
    '<Volume Name="\\\\?\\Volume{31bf4202-6ce3-4f13-b40f-5ea707b56d3d}\\" AccessPath="" OriginalAccessPath="" ></Volume>'
    '</FileSpecs><SystemState IsPresent="false" /><AllCritical IsPresent="true" /></BackupSpecs>'
)


def write_image(repository: Path, computer: str = "PC", stamp: str = "2026-12-24 071617", specs: str | None = SPECS) -> Path:
    """A folder laid out as ``wbadmin`` on Windows 11 left one (seen in the S2 evaluation)."""
    folder = repository / computer / f"Backup {stamp}"
    folder.mkdir(parents=True)
    (repository / computer / "Catalog").mkdir(exist_ok=True)
    (folder / "Esp.vhdx").write_bytes(b"e" * 10)
    (folder / "26f12307-f4d1-41a2-9ec3-b633ac8a9abe.vhdx").write_bytes(b"PRIVATE" * 100)
    (folder / "31bf4202-6ce3-4f13-b40f-5ea707b56d3d.vhdx").write_bytes(b"r" * 20)
    (folder / "93643d80_Components.xml").write_text("<x/>")
    if specs is not None:
        (folder / "BackupSpecs.xml").write_bytes(specs.encode("utf-16-le") + b"\0\0")
    return folder


@pytest.fixture
def repository(workspace) -> Path:
    """A repository inside the writable root: the hardest place to hide one."""
    path = Path(os.path.realpath(workspace)) / "work" / "WindowsImageBackup"
    write_image(path)
    return path


@pytest.fixture
def held(make_policy, repository):
    return make_policy(backup={"repositories": [str(repository)]})


# ------------------------------------------------------------------ scope, catalogue, settings


def test_backup_read_is_a_new_scope_no_existing_grant_gains():
    assert SCOPE_BACKUP_READ == "backup:read" and SCOPE_BACKUP_READ in ALL_SCOPES
    assert SCOPE_BACKUP_READ not in LEGACY_SCOPES and SCOPE_BACKUP_READ not in load_host_scopes(None)
    assert "never their contents" in SCOPE_DESCRIPTIONS[SCOPE_BACKUP_READ]
    others = tuple(s for s in ALL_SCOPES if s != SCOPE_BACKUP_READ)
    for tool in BACKUP_READ_TOOLS:
        assert tool_scopes(tool) == (SCOPE_BACKUP_READ,)
        with pytest.raises(HostScopeDenied):  # the gateway did not authorize it
            host_authorize(tool, {}, ceiling=frozenset(ALL_SCOPES), authorized=others)
        with pytest.raises(HostScopeDenied):  # the device's owner did not allow it
            host_authorize(tool, {}, ceiling=frozenset(others), authorized=ALL_SCOPES)
        assert host_authorize(tool, {}, ceiling=frozenset(ALL_SCOPES), authorized=(SCOPE_BACKUP_READ,)) == {}


def test_offered_only_with_a_repository(policy, held):
    assert not BACKUP_READ_TOOLS & available_tools(policy)
    assert BACKUP_READ_TOOLS <= available_tools(held)
    assert policy.summary()["backup"] is False and held.summary()["backup"] is True
    with pytest.raises(PolicyViolation, match="not enabled"):
        Engine(policy).execute("backup_list", {})
    assert not [t for t in available_tools(held) if t.startswith("backup_") and t not in BACKUP_READ_TOOLS]


def test_calls_are_audited_with_what_they_named():
    args = {"source": "disk_1", "repository": "/r", "backup_id": "backup_1"}
    assert summarize_args(args) == args


@pytest.mark.parametrize("section, message", [
    ("yes", "must be a mapping"),
    ({"repository": []}, "unknown setting"),
    ({"create": "yes"}, "true or false"),
    ({"create": True}, "Windows only" if os.name != "nt" else "needs backup.sources"),
    ({"sources": ["disk_" + "a" * 24]}, "needs backup.repositories"),
    ({"sources": ["Disk 1"]}, "not a disk_id"),
    ({"repositories": ["images"]}, "full path"),
    ({"min_free_bytes": 0}, "positive"),
])
def test_bad_backup_settings_fail_to_load(workspace, section, message):
    with pytest.raises(PolicyError, match=message):
        load_policy({"filesystem": {"roots": [str(workspace)]}, "backup": section})


def test_a_repository_may_not_be_a_drive_hide_a_root_or_lead_through_a_link(make_policy, workspace, tmp_path):
    root = Path(os.path.realpath(workspace))
    with pytest.raises(PolicyError, match="whole drive"):
        make_policy(backup={"repositories": [root.anchor]})
    for hides in (root, root.parent, root / "work"):
        with pytest.raises(PolicyError, match="would hide"):
            make_policy(backup={"repositories": [str(hides)]})
    make_link(tmp_path / "link", root / "docs")
    with pytest.raises(PolicyError, match="link or short name"):
        make_policy(backup={"repositories": [str(Path(os.path.realpath(tmp_path)) / "link" / "images")]})
    with pytest.raises(PolicyError, match="hardware.discover"):
        make_policy(backup={"repositories": [str(root / "images")]}, hardware={"discover": False})
    if os.name == "nt":
        for bad in (r"\\server\share\images", r"C:\nowhere\WINDOW~1"):
            with pytest.raises(PolicyError):
                make_policy(backup={"repositories": [bad]})


def make_link(link: Path, target: Path) -> None:
    """A directory link the test user may make: a junction on Windows, a symlink elsewhere."""
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
    else:
        link.symlink_to(target, target_is_directory=True)


# --------------------------------------------------------------------------------- deny_extra


def test_deny_extra_adds_to_the_built_in_list(make_policy, workspace):
    (workspace / "Private.bak").write_text("x")
    policy = make_policy(filesystem={"deny_extra": ["*.BAK", ".env"]})
    assert set(DEFAULT_DENY) < set(policy.deny) and policy.deny.count(".env") == 1
    assert ".env" not in str(files.list_directory(policy, "."))
    for path in ("Private.bak", ".ssh/id_ed25519"):
        with pytest.raises(PolicyViolation, match="denied"):
            policy.resolve(path)
    windows = load_policy({"filesystem": {"roots": [str(workspace)], "deny_extra": ["x"]}}, windows=True)
    assert set(WINDOWS_DEFAULT_DENY) < set(windows.deny) and "x" in windows.deny


def test_deny_extra_also_adds_to_a_list_that_replaces_the_built_in_one(make_policy):
    assert make_policy(filesystem={"deny": ["a"], "deny_extra": ["b"]}).deny == ("a", "b")
    assert make_policy(filesystem={"deny": ["a"]}).deny == ("a",)


@pytest.mark.parametrize("pattern", ["", "D:\\WindowsImageBackup", "a/b"])
def test_a_deny_extra_pattern_that_could_never_match_is_refused(make_policy, pattern):
    with pytest.raises(PolicyError, match="deny_extra"):
        make_policy(filesystem={"deny_extra": [pattern]})


# ----------------------------------------------------------- repositories hidden from file tools


def test_no_file_tool_reaches_into_a_repository(held, repository, workspace, tmp_path):
    engine = Engine(held, transfer_dir=tmp_path / "state")
    image = str(repository / "PC" / "Backup 2026-12-24 071617" / "BackupSpecs.xml")
    (workspace / "work" / "a.txt").write_text("a")
    paths = [image, str(repository), str(repository.parent / repository.name.upper())]
    make_link(workspace / "docs" / "way-in", repository)  # a link a person made, not a client
    paths.append(str(workspace / "docs" / "way-in" / "PC"))
    if os.name == "nt":
        import ctypes

        short = ctypes.create_unicode_buffer(1024)
        if ctypes.windll.kernel32.GetShortPathNameW(str(repository), short, 1024) and "~" in short.value:
            paths.append(short.value + "\\PC")
    for path in paths:
        for tool, args in (
            ("read_file", {"path": path}), ("read_file_bytes", {"path": path}), ("file_checksum", {"path": path}),
            ("get_file_info", {"path": path}), ("list_directory", {"path": path}),
            ("search_files", {"pattern": "*", "path": path}), ("search_code", {"pattern": "Backup", "path": path}),
            ("write_file", {"path": path, "content": "x"}), ("create_directory", {"path": path + "/new"}),
            ("move_file", {"source": path, "destination": str(workspace / "work" / "stolen")}),
            ("move_file", {"source": str(workspace / "work" / "a.txt"), "destination": path + "/a.txt"}),
            ("delete_file", {"path": path, "recursive": True}),
            ("upload_begin", {"path": path + "/x", "size": 1}),
        ):
            with pytest.raises(PolicyViolation):
                engine.execute(tool, args)
    assert Path(image).is_file()


def test_a_repository_does_not_show_up_and_its_parent_cannot_be_moved_or_deleted(make_policy, workspace):
    root = Path(os.path.realpath(workspace))
    repository = root / "work" / "drive" / "images"
    write_image(repository)
    policy = make_policy(backup={"repositories": [str(repository)]})
    assert "images" not in str(files.list_directory(policy, str(root / "work"), depth=5))
    assert "Backup" not in str(files.search_files(policy, str(root / "work"), "*"))
    with pytest.raises(PolicyViolation):
        files.move_file(policy, str(root / "work" / "drive"), str(root / "work" / "elsewhere"))
    with pytest.raises(PolicyViolation):
        trash.delete_file(policy, str(root / "work" / "drive"), recursive=True)
    assert (repository / "PC").is_dir()


def test_a_repository_not_made_yet_is_hidden_too(make_policy, workspace):
    later = Path(os.path.realpath(workspace)) / "work" / "later"
    policy = make_policy(backup={"repositories": [str(later)]})
    with pytest.raises(PolicyViolation):
        policy.resolve(str(later), write=True)
    assert backup.backup_list(policy)["repositories"][0]["state"] == "missing"


# ---------------------------------------------------------------------------- list and get


def test_list_and_get_a_windows_image(held, repository):
    write_image(repository, stamp="2026-12-25 010203", specs=None)
    listed = backup.backup_list(held)
    assert listed["count"] == 2 and not listed["truncated"] and listed["repositories"][0]["state"] == "available"
    newest, older = listed["backups"]
    assert (newest["created_at"], newest["status"]) == ("2026-12-25T01:02:03Z", "incomplete")
    assert (older["created_at"], older["status"]) == ("2026-12-24T07:16:17Z", "unverified")
    assert older["computer"] == "PC" and older["size_bytes"] == 730 and older["last_verified"] is None
    got = backup.backup_get(held, older["backup_id"])
    assert {k: got[k] for k in older} == older
    assert sorted((v["name"] or "", v["size_bytes"]) for v in got["volumes"]) == [("", 20), ("C:", 700), ("EFI", 10)]
    assert got["includes_system"] is True
    assert backup.backup_get(held, newest["backup_id"])["includes_system"] is None
    text = json.dumps([listed, got])
    assert "PRIVATE" not in text and "26f12307" not in text


def test_an_unknown_backup_id_or_a_path_is_not_found(held, repository):
    for wrong in ("backup_" + "0" * 24, str(repository / "PC"), "", "../.."):
        with pytest.raises(backup.BackupError, match="backup_list"):
            backup.backup_get(held, wrong)


def test_links_in_a_repository_are_not_followed(held, repository, tmp_path):
    outside = tmp_path / "outside"
    write_image(outside)
    make_link(repository / "other-pc", outside / "PC")
    make_link(repository / "PC" / "Backup 2026-12-26 000000", outside / "PC" / "Backup 2026-12-24 071617")
    assert backup.backup_list(held)["count"] == 1


@pytest.mark.parametrize("specs", ["<BackupSpecs", '<!DOCTYPE x [<!ENTITY a "b">]><BackupSpecs/>', "x" * 1024 * 1024])
def test_an_unusable_record_leaves_the_drive_unnamed(make_policy, workspace, specs):
    repository = Path(os.path.realpath(workspace)) / "images"
    write_image(repository, specs=specs)
    policy = make_policy(backup={"repositories": [str(repository)]})
    got = backup.backup_get(policy, backup.backup_list(policy)["backups"][0]["backup_id"])
    assert got["includes_system"] is None and {v["name"] for v in got["volumes"]} == {None, "EFI"}


def test_a_repository_the_agent_may_not_read_or_that_moved_says_so(held, repository, monkeypatch, workspace):
    def refuse(folder):
        raise PermissionError(13, "denied")

    with monkeypatch.context() as patched:
        patched.setattr(backup, "_entries", refuse)
        listed = backup.backup_list(held)
        assert listed["repositories"][0]["state"] == "access_denied" and listed["backups"] == []
    repository.rename(workspace / "moved")
    make_link(repository, workspace / "moved")
    listed = backup.backup_list(held)
    assert listed["repositories"][0]["state"] == "redirected" and listed["backups"] == []


# ------------------------------------------------------------------------------------- plan


@pytest.fixture
def plan(policy, monkeypatch):
    """Plan a backup of the first disk to a repository on ``mount``, through the real list_disks."""

    def run(disks, mount, *, windows, free=400 * GIB, used=100 * GIB, state="missing", elevated=True, wbadmin=True,
            repository=None, source=None, fingerprint=False, skipped=0):
        monkeypatch.setattr(hardware, "_machine_key", lambda: KEY)
        monkeypatch.setattr(hardware, "IS_WINDOWS", windows)
        if windows:
            rows = json.loads(json.dumps(disks))
            monkeypatch.setattr(hardware, "_powershell", lambda policy, script, extra_env=None: json.loads(json.dumps(rows)))
        else:
            out = json.dumps({"blockdevices": disks})
            monkeypatch.setattr(hardware.shutil, "which", lambda name: "/usr/bin/" + name)
            monkeypatch.setattr(hardware.subprocess, "run",
                                lambda *a, **k: SimpleNamespace(returncode=0, stdout=out, stderr=""))
        monkeypatch.setattr(backup, "_state", lambda path: state)
        monkeypatch.setattr(backup, "_mount_point", lambda path: mount)
        monkeypatch.setattr(backup, "_free_bytes", lambda path: free)
        monkeypatch.setattr(backup, "_elevated", lambda: elevated)
        monkeypatch.setattr(backup, "_wbadmin", lambda: Path(__file__ if wbadmin else __file__ + ".none"))
        monkeypatch.setattr(backup.shutil, "disk_usage", lambda path: SimpleNamespace(used=used))
        monkeypatch.setattr(backup, "_skipped_bytes", lambda root: skipped)
        target = Path(repository or ("D:\\WindowsImageBackup" if windows else "/mnt/usb/images"))
        ids = [d["disk_id"] for d in hardware.list_disks(policy)["disks"]]
        chosen = source or ids[0] or "disk_" + "0" * 24
        allowed = replace(policy, backup=BackupPolicy(sources=(chosen,), repositories=(target,)))
        # The repository's parent folder, which a test cannot have on both systems.
        monkeypatch.setattr(type(target), "is_dir", lambda self: True)
        if fingerprint:
            return backup.examine(allowed, chosen, str(target))[1]
        return backup.backup_plan(allowed, chosen, str(target))

    return run


def codes(result, kind="blockers"):
    return sorted(f["code"] for f in result[kind])


def part(number, mount, fs="NTFS", kind="Basic", size=200 * GIB, bitlocker=2):
    return {"number": number, "mount": mount, "type": kind, "filesystem": fs, "size_bytes": size, "bitlocker": bitlocker}


def system_disk(*extra, c=None, **changes):
    """The evaluation machine's layout: EFI, reserved, C: and recovery."""
    parts = [part(1, None, "FAT32", "System", GIB, None), part(2, None, "", "Reserved", 0, None),
             c or part(3, "C:"), part(4, None, "NTFS", "Recovery", GIB, None), *extra]
    return win_disk(0, "SERIAL-AAA1", is_boot=True, is_system=True, partitions=parts, **changes)


def target_disk(**changes):
    return win_disk(1, "SERIAL-BBB2", partitions=[part(1, "D:")], **changes)


def test_windows_ready(plan):
    result = plan([system_disk(), target_disk()], "D:\\", windows=True)
    assert result["ready"] is True and result["blockers"] == [] and result["warnings"] == []
    assert result["backend"] == "wbadmin" and result["repository_disk"] == "Disk 1"
    assert result["estimated_bytes"] == 102 * GIB * 21 // 20  # C:'s used space; whole partitions where that is unknown
    assert result["source"]["name"] == "Disk 0" and result["source"]["system_disk"] is True
    assert "SERIAL" not in json.dumps(result)


def test_paging_and_hibernation_files_are_not_counted(plan):
    """With the numbers of the S3 trial (in GiB): Windows left these files out, and the image fitted."""
    disks = [system_disk(), target_disk()]
    assert codes(plan(disks, "D:\\", windows=True, used=221 * GIB, free=223 * GIB)) == ["not_enough_space"]
    result = plan(disks, "D:\\", windows=True, used=221 * GIB, free=223 * GIB, skipped=24 * GIB)
    assert result["ready"] is True and result["estimated_bytes"] == (221 - 24 + 2) * GIB * 21 // 20
    assert plan(disks, "D:\\", windows=True, used=GIB, skipped=5 * GIB)["estimated_bytes"] == 2 * GIB * 21 // 20


def test_only_real_paging_and_hibernation_files_are_skipped(tmp_path):
    (tmp_path / "pagefile.sys").write_bytes(b"p" * 300)
    (tmp_path / "hiberfil.sys").mkdir()
    (tmp_path / "swapfile.sys").write_bytes(b"s" * 50)  # not on Windows' own list of files to leave out
    assert backup._skipped_bytes(str(tmp_path)) == 300


@pytest.mark.skipif(os.name != "nt", reason="Windows' own files")
def test_locked_system_files_can_be_measured():
    root = os.environ["SYSTEMDRIVE"] + "\\"
    here = [n for n in os.listdir(root) if n.lower() in ("pagefile.sys", "hiberfil.sys")]
    assert (backup._skipped_bytes(root) > 0) == bool(here)


def test_a_plan_is_tied_to_the_layout_of_both_disks(plan):
    def of(*disks):
        return plan(list(disks), "D:\\", windows=True, fingerprint=True)

    same = of(system_disk(), target_disk())
    other = win_disk(2, "SERIAL-CCC3", partitions=[part(1, "E:")])
    assert of(system_disk(), target_disk()) == same == of(system_disk(), target_disk(), other)
    assert of(system_disk(c=part(3, "C:", size=100 * GIB)), target_disk()) != same
    assert of(system_disk(part(5, "F:")), target_disk()) != same
    assert of(system_disk(), win_disk(1, "SERIAL-DDD4", partitions=[part(1, "D:")])) != same  # another drive, same letter


@pytest.mark.parametrize("disks, options, code", [
    ([system_disk(part(5, "D:"))], {}, "same_disk"),
    ([system_disk()], {}, "repository_disk_unknown"),
    ([system_disk(), target_disk(bus="File Backed Virtual")], {}, "repository_disk_unknown"),
    ([system_disk(), target_disk(raw_serial="")], {}, "repository_disk_unidentified"),
    ([system_disk(), target_disk(is_read_only=True)], {}, "repository_read_only"),
    ([system_disk(), win_disk(1, "SERIAL-BBB2", partitions=[part(1, "D:", "exFAT")])], {}, "repository_filesystem"),
    ([system_disk(), target_disk()], {"repository": "D:\\backups\\WindowsImageBackup"}, "repository_layout"),
    ([system_disk(), target_disk()], {"state": "redirected"}, "repository_redirected"),
    ([system_disk(), target_disk()], {"free": 111 * GIB}, "not_enough_space"),
    ([system_disk(), target_disk()], {"free": None}, "space_unknown"),
    ([system_disk(), target_disk()], {"elevated": False}, "needs_elevation"),
    ([system_disk(), target_disk()], {"wbadmin": False}, "no_backend"),
    ([system_disk(), target_disk()], {"source": "disk_" + "0" * 24}, "source_missing"),
    ([system_disk(is_offline=True), target_disk()], {}, "source_offline"),
    ([win_disk(0, "SERIAL-AAA1"), target_disk()], {}, "source_empty"),
    ([system_disk(vss="Disabled"), target_disk()], {}, "no_snapshot"),
    ([system_disk(vss=None), target_disk()], {}, "snapshot_unknown"),
    ([system_disk(part(5, "E:", "exFAT")), target_disk()], {}, "no_snapshot"),
    ([system_disk(part(5, None, "")), target_disk()], {}, "unsupported_partition"),
    ([system_disk(c=part(3, "C:", bitlocker=3)), target_disk()], {}, "encryption_changing"),
    ([system_disk(part(5, "E:", "", bitlocker=6)), target_disk()], {}, "volume_locked"),
])
def test_windows_blockers(plan, disks, options, code):
    result = plan(disks, "D:\\", windows=True, **options)
    assert result["ready"] is False and codes(result) == [code]


def test_two_disks_with_one_serial_are_never_a_source(plan):
    result = plan([system_disk(), win_disk(1, "SERIAL-AAA1", partitions=[part(1, "D:")])], "D:\\", windows=True)
    assert result["source"] is None and "source_missing" in codes(result)


def test_an_unlocked_encrypted_source_is_warned_about(plan):
    result = plan([system_disk(c=part(3, "C:", bitlocker=1)), target_disk()], "D:\\", windows=True)
    assert result["ready"] is True and codes(result, "warnings") == ["decrypted_image", "not_evaluated"]
    result = plan([system_disk(c=part(3, "C:", bitlocker=None), partition_style="MBR"), target_disk()], "D:\\", windows=True)
    assert codes(result, "warnings") == ["encryption_unknown", "not_evaluated"]


def usb(**changes):
    return dev("sdb", "disk", dev("sdb1", "part", fstype="ext4", mounts=["/mnt/usb"]), serial="SERIALBBB2", **changes)


@pytest.mark.parametrize("child, extra", [
    (dev("sda1", "part", fstype="btrfs", mounts=["/"]), []),
    (dev("sda1", "part", fstype="ext4", mounts=["/"]), ["no_snapshot"]),
    (dev("sda1", "part", fstype="ext4"), []),  # not mounted, so nothing changes it
    (dev("sda1", "part", dev("vg-root", "lvm", fstype="ext4", mounts=["/"]), fstype="LVM2_member"), ["snapshot_unknown"]),
    (dev("sda1", "part", fstype="crypto_LUKS"), ["volume_locked"]),
    (dev("sda1", "part", fstype="swap", mounts=["[SWAP]"]), []),
])
def test_linux_source(plan, child, extra):
    """No Linux backend exists yet, so nothing is ready; the plan still says what else would stand in the way."""
    result = plan([dev("sda", "disk", child, serial="SERIALAAA1"), usb()], "/mnt/usb", windows=False)
    assert result["ready"] is False and result["backend"] is None
    assert codes(result) == sorted(["no_backend", *extra])


def test_linux_warns_that_an_unlocked_luks_volume_is_imaged_decrypted(plan):
    luks = dev("sda1", "part", dev("root", "crypt", fstype="btrfs", mounts=["/"]), fstype="crypto_LUKS")
    result = plan([dev("sda", "disk", luks, serial="SERIALAAA1"), usb()], "/mnt/usb", windows=False)
    assert codes(result, "warnings") == ["decrypted_image"]


def test_linux_finds_the_source_under_the_repository_through_any_nesting(plan):
    array = dev("md0", "raid1", fstype="ext4", mounts=["/mnt/usb"])
    disks = [dev("sda", "disk", dev("sda1", "part", array, fstype="linux_raid_member"), serial="SERIALAAA1"),
             dev("sdb", "disk", dev("sdb1", "part", array, fstype="linux_raid_member"), serial="SERIALBBB2")]
    result = plan(disks, "/mnt/usb", windows=False)
    assert "same_disk" in codes(result) and result["repository_disk"] == "sda, sdb"
    # lsblk shows where a multi-disk Btrfs is mounted on one member only.
    disks = [dev("sda", "disk", dev("sda1", "part", fstype="btrfs", uuid="u"), serial="SERIALAAA1"),
             dev("sdb", "disk", dev("sdb1", "part", fstype="btrfs", uuid="u", mounts=["/mnt/usb"]), serial="SERIALBBB2")]
    assert "repository_disk_unknown" in codes(plan(disks, "/mnt/usb", windows=False))
    assert "repository_disk_unknown" in codes(plan(disks, "/mnt/network", windows=False))


def test_only_listed_disks_and_repositories(held, repository, monkeypatch):
    monkeypatch.setattr(hardware, "list_disks", lambda policy: pytest.fail("refused before looking at any disk"))
    listed = "disk_" + "a" * 24
    policy = replace(held, backup=replace(held.backup, sources=(listed,)))
    with pytest.raises(PolicyViolation, match="backup.sources"):
        backup.backup_plan(policy, "disk_" + "b" * 24, str(repository))
    for elsewhere in (str(repository.parent), str(repository / "PC"), ""):
        with pytest.raises(PolicyViolation, match="backup.repositories"):
            backup.backup_plan(policy, listed, elsewhere)


def test_mount_point_of_a_folder_that_does_not_exist(tmp_path):
    assert os.path.ismount(backup._mount_point(tmp_path / "not" / "there"))
    assert isinstance(backup._elevated(), bool)


# ----------------------------------------------------------------------------- through the gateway


def test_descriptions_name_only_real_fields_and_calls_need_the_scope(held, plan, tmp_path):
    import anyio
    from test_computer_server import allow_scopes

    audit = ComputerAuditLog(tmp_path / "audit.jsonl")

    async def explore(client):
        tools = {t.name: t for t in await client.list_tools()}
        listed = (await client.call_tool("backup_list", {})).structured_content
        got = await client.call_tool("backup_get", {"backup_id": listed["backups"][0]["backup_id"]})
        return tools, listed, got.structured_content

    async def names(client):
        return {t.name for t in await client.list_tools()}

    async def connect(scopes, fn):
        async with Client(create_computer_server(held, audit=audit, authorize=allow_scopes(*scopes))) as client:
            return await fn(client)

    assert not BACKUP_READ_TOOLS & anyio.run(connect, LEGACY_SCOPES, names)
    tools, listed, got = anyio.run(connect, (SCOPE_BACKUP_READ,), explore)
    planned = plan([system_disk(), target_disk()], "D:\\", windows=True)
    known = {*listed, *listed["backups"][0], *listed["repositories"][0], *got, *planned, *planned["source"], *tools}
    known |= {"plan_id", "backup_create", "backup_verify"}  # only where backups may be made (test_backup_jobs.py)
    known |= set(re.findall(r'out\.block\("(\w+)"', Path(backup.__file__).read_text(encoding="utf-8")))
    for name in BACKUP_READ_TOOLS:
        assert tools[name].annotations.readOnlyHint is True
        named = set(re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", tools[name].description))
        assert named <= known, name
