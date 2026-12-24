"""``list_disks``: which disk is which, what depends on it, encryption and snapshot support."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from contextbridge.computer import hardware

KEY = b"0123456789abcdef0123456789abcdef"
GIB = 1024**3


@pytest.fixture(autouse=True)
def machine_key(monkeypatch):
    monkeypatch.setattr(hardware, "_machine_key", lambda: KEY)


@pytest.fixture
def windows(policy, monkeypatch):
    def report(*rows):
        monkeypatch.setattr(hardware, "IS_WINDOWS", True)
        rows = json.loads(json.dumps(rows))
        monkeypatch.setattr(hardware, "_powershell", lambda policy, script, extra_env=None: rows)
        return hardware.list_disks(policy)

    return report


@pytest.fixture
def linux(policy, monkeypatch, tmp_path):
    def report(*roots, holders=None, partitions=None):
        monkeypatch.setattr(hardware, "IS_WINDOWS", False)
        monkeypatch.setattr(hardware, "SYS", tmp_path)
        monkeypatch.setattr(hardware.shutil, "which", lambda name: "/usr/bin/" + name)
        for name, values in (holders or {}).items():
            for value in values:
                (tmp_path / "class" / "block" / name / "holders" / value).mkdir(parents=True)
        for name, number in (partitions or {}).items():
            path = tmp_path / "class" / "block" / name
            path.mkdir(parents=True, exist_ok=True)
            (path / "partition").write_text(f"{number}\n")
        out = json.dumps({"blockdevices": roots})
        monkeypatch.setattr(hardware.subprocess, "run",
                            lambda *a, **k: SimpleNamespace(returncode=0, stdout=out, stderr=""))
        return hardware.list_disks(policy)

    return report


def win_disk(number, serial, **changes):
    return {"number": number, "model": "SanDisk SD6SB2M-512G-1006", "size_bytes": 512110190592,
            "partition_style": "GPT", "is_boot": False, "is_system": False, "partitions": [], "raw_serial": serial,
            "raw_unique_id": "", "raw_unique_id_format": "Vendor Specific", "raw_guid": "", "raw_signature": "",
            "vss": "Manual", **changes}


def dev(name, kind, *children, mounts=(), **changes):
    return {"name": name, "kname": name, "path": f"/dev/{name}", "type": kind, "size": GIB,
            "mountpoints": list(mounts) or [None], "children": list(children), **changes}


# --------------------------------------------------------------- identity


def test_windows_tells_same_model_disks_apart_whatever_their_numbers(windows):
    first = windows(win_disk(1, "  SERIAL-AAA1"), win_disk(2, "SERIAL-BBB2"))
    a, b = (d["disk_id"] for d in first["disks"])
    assert a and b and a != b and first["disks_without_safe_identity"] == []
    assert {d["identity"] for d in first["disks"]} == {"unique"}
    swapped = windows(win_disk(1, "SERIAL-BBB2"), win_disk(2, "SERIAL-AAA1"))
    assert [d["disk_id"] for d in swapped["disks"]] == [b, a]


def test_linux_tells_same_model_disks_apart_whatever_their_names(linux):
    first = linux(dev("sda", "disk", serial="SERIALAAA1"), dev("sdb", "disk", serial="SERIALBBB2"))
    a, b = (d["disk_id"] for d in first["disks"])
    assert a and b and a != b
    swapped = linux(dev("sda", "disk", serial="SERIALBBB2"), dev("sdb", "disk", serial="SERIALAAA1"))
    assert [d["disk_id"] for d in swapped["disks"]] == [b, a]


def test_raw_identifiers_are_never_returned(windows, linux):
    secrets = ("SERIALAAA1", "EUI999888777", "aabbccdd-1111", "987654321", "fs-uuid-1")
    report = linux(dev("sda", "disk", serial=secrets[0], wwn=secrets[1], ptuuid=secrets[2], uuid=secrets[4]))
    win = windows(win_disk(0, secrets[0], raw_unique_id=secrets[1], raw_guid="{" + secrets[2] + "}",
                           raw_signature=secrets[3]))
    for text in (json.dumps(report).lower(), json.dumps(win).lower()):
        assert not [s for s in secrets if s.lower() in text]
        assert "raw_" not in text and '"vss":' not in text


def test_ids_depend_on_the_machine(linux, monkeypatch):
    disk = dev("sda", "disk", serial="SERIALAAA1", ptuuid="t")
    here = linux(disk)["disks"][0]
    monkeypatch.setattr(hardware, "_machine_key", lambda: KEY[::-1])
    there = linux(disk)["disks"][0]
    assert here["disk_id"] != there["disk_id"] and here["table_id"] != there["table_id"]
    monkeypatch.setattr(hardware, "_machine_key", lambda: None)
    none = linux(disk)
    assert none["disks"][0]["disk_id"] is None and none["disks"][0]["table_id"] is None
    assert none["disks"][0]["identity_reason"] == "no_machine_key"
    assert none["disks_without_safe_identity"] == ["sda"]


def test_duplicate_serials_give_neither_disk_an_id(windows, linux):
    report = windows(win_disk(1, "SAME-SERIAL"), win_disk(2, "same serial"), win_disk(3, "OTHER-SERIAL"))
    assert [d["disk_id"] is None for d in report["disks"]] == [True, True, False]
    assert report["disks"][0]["identity"] == "ambiguous"
    assert report["disks"][0]["identity_reason"] == "duplicate_hardware_id"
    assert report["disks_without_safe_identity"] == ["Disk 1", "Disk 2"]
    report = linux(dev("sda", "disk", serial="SAMESERIAL"), dev("sdb", "disk", serial="SAMESERIAL"))
    assert report["disks_without_safe_identity"] == ["sda", "sdb"]


@pytest.mark.parametrize("serial", [None, "", "   ", "0000000000", "FFFF-FFFF", "0123456789ABCDEF", "123456789012", "A1"])
def test_a_blank_or_placeholder_serial_is_unavailable(windows, serial):
    report = windows(win_disk(0, serial))
    assert report["disks"][0]["identity"] == "unavailable" and report["disks"][0]["disk_id"] is None
    assert report["disks_without_safe_identity"] == ["Disk 0"]


def test_worldwide_names_stand_in_for_a_missing_serial(windows, linux):
    for fmt, usable in (("EUI64", True), ("FCPH Name", True), ("Vendor Specific", False)):
        disk = windows(win_disk(0, "", raw_unique_id="5000C500A1B2C3D4", raw_unique_id_format=fmt))["disks"][0]
        assert (disk["disk_id"] is not None) is usable, fmt
    assert linux(dev("sda", "disk", wwn="0x5000c500a1b2c3d4"))["disks"][0]["identity"] == "unique"


def test_repartitioning_changes_the_table_id_only(windows):
    before = windows(win_disk(0, "SERIAL-AAA1", raw_guid="{one}"))["disks"][0]
    after = windows(win_disk(0, "SERIAL-AAA1", raw_guid="{two}"))["disks"][0]
    mbr = windows(win_disk(0, "SERIAL-AAA1", raw_signature="12345"))["disks"][0]
    blank = windows(win_disk(0, "SERIAL-AAA1", raw_signature="0"))["disks"][0]
    assert before["disk_id"] == after["disk_id"] == mbr["disk_id"] == blank["disk_id"]
    assert len({before["table_id"], after["table_id"], mbr["table_id"]}) == 3 and blank["table_id"] is None


# --------------------------------------------------------- Linux topology


def test_lvm_inside_luks_is_the_system_disk(linux):
    root = dev("dm-1", "lvm", mounts=["/"], fstype="ext4")
    swap = dev("dm-2", "lvm", mounts=["[SWAP]"], fstype="swap")
    crypt = dev("dm-0", "crypt", root, swap, fstype="LVM2_member")
    report = linux(dev("nvme0n1", "disk",
                       dev("nvme0n1p1", "part", mounts=["/boot/efi"], fstype="vfat"),
                       dev("nvme0n1p3", "part", crypt, fstype="crypto_LUKS")),
                   partitions={"nvme0n1p1": 1, "nvme0n1p3": 3})
    (disk,) = report["disks"]
    efi, luks = disk["partitions"]
    assert disk["system_disk"] is True and disk["in_use_by"] == ["efi", "lvm", "root", "swap"]
    assert [p["number"] for p in disk["partitions"]] == [1, 3]
    assert luks["mount"] == "/" and (luks["encryption"], luks["encryption_state"]) == ("luks", "unlocked")
    assert luks["snapshot_support"] is None
    inner = luks["volumes"][0]["volumes"][0]
    assert inner["mount"] == "/" and inner["encryption"] == "luks"
    assert (inner["snapshot_support"], inner["snapshot_method"]) == ("conditional", "lvm")
    assert efi["encryption"] == "none" and efi["snapshot_support"] == "no"
    assert report["disks_without_mounted_volume"] == []


def test_a_raid_printed_once_still_belongs_to_both_disks(linux):
    md = dev("md0", "raid1", mounts=["/"], fstype="ext4")
    member = {"fstype": "linux_raid_member"}
    report = linux(dev("sda", "disk", dev("sda1", "part", md, **member)),
                   dev("sdb", "disk", dev("sdb1", "part", **member)),
                   dev("sdc", "disk", dev("sdc1", "part", **member)),
                   holders={"sda1": ["md0"], "sdb1": ["md0"]})
    a, b, c = report["disks"]
    assert a["system_disk"] is b["system_disk"] is True
    assert b["in_use_by"] == ["raid", "root"] and b["partitions"][0]["volumes"][0]["name"] == "md0"
    # An array that is not running: what it holds cannot be seen, so it is not called free.
    assert c["system_disk"] is None and c["in_use_by"] == ["raid"]


def test_second_member_of_a_btrfs_root_is_in_use(linux):
    fs = {"fstype": "btrfs", "uuid": "u1"}
    a, b = linux(dev("sda", "disk", mounts=["/"], **fs), dev("sdb", "disk", **fs))["disks"]
    assert b["mount"] is None and b["system_disk"] is True
    assert (a["snapshot_support"], a["snapshot_method"]) == ("yes", "btrfs")


def test_zfs_members_are_not_called_free(linux):
    (disk,) = linux(dev("sda", "disk", dev("sda1", "part", fstype="zfs_member")))["disks"]
    assert disk["system_disk"] is None and disk["in_use_by"] == ["zfs"]


def test_plain_ext4_data_and_empty_disks(linux):
    data, empty = linux(dev("sda", "disk", dev("sda2", "part", mounts=["/mnt/data"], fstype="ext4")),
                        dev("sdb", "disk"))["disks"]
    part = data["partitions"][0]
    assert data["system_disk"] is False and data["in_use_by"] == ["mounted"]
    assert part["number"] == 2 and part["snapshot_support"] == "no" and part["volumes"] == []
    assert empty["system_disk"] is False and empty["in_use_by"] == []


def test_locked_and_plain_encryption(linux):
    disk = linux(dev("sda", "disk", dev("sda1", "part", fstype="crypto_LUKS"), dev("sda5", "part"),
                     dev("dm-3", "crypt", fstype="ext4")))["disks"][0]
    locked, unknown, plain = disk["partitions"]
    assert (locked["encryption"], locked["encryption_state"], locked["snapshot_support"]) == ("luks", "locked", None)
    assert (unknown["encryption"], unknown["snapshot_support"]) == ("unknown", "unknown")
    assert (plain["number"], plain["encryption"]) == (None, "dm-crypt")


def test_very_old_lsblk_still_lists_disks(policy, linux, monkeypatch):
    linux(dev("sda", "disk"))
    out = json.dumps({"blockdevices": [{"name": "sda", "type": "disk", "size": 1, "children": [
        {"name": "sda3", "type": "part", "size": 1, "mountpoint": "/"}]}]})

    def run(args, **kwargs):
        old = "SERIAL" not in args[-1]
        return SimpleNamespace(returncode=0 if old else 1, stdout=out if old else "", stderr="unknown column")

    monkeypatch.setattr(hardware.subprocess, "run", run)
    (disk,) = hardware.list_disks(policy)["disks"]
    assert disk["system_disk"] is True and disk["identity"] == "unavailable" and disk["partitions"][0]["number"] == 3


# ---------------------------------------------------------------- Windows


def test_windows_encryption_and_snapshots(windows):
    def part(n, fs, bitlocker=None):
        return {"number": n, "mount": None, "filesystem": fs, "bitlocker": bitlocker}

    parts = [part(1, "NTFS", 1), part(2, "NTFS", 2), part(3, "exFAT", 6), part(4, None), part(5, "Unknown", 99)]
    boot = windows(win_disk(0, "SERIAL-AAA1", is_boot=True, is_system=True, partitions=parts))["disks"][0]
    seen = [(p["encryption"], p["encryption_state"], p["snapshot_support"], p["snapshot_method"])
            for p in boot["partitions"]]
    assert seen == [("bitlocker", "unlocked", "yes", "vss"), ("none", None, "yes", "vss"),
                    ("bitlocker", "locked", "no", None), ("unknown", None, "unknown", None),
                    ("unknown", None, "unknown", None)]
    assert boot["system_disk"] is True and boot["in_use_by"] == ["boot", "system"]
    off = windows(win_disk(0, "SERIAL-AAA1", vss="Disabled", partitions=[part(1, "NTFS")]))["disks"][0]
    assert off["partitions"][0]["snapshot_support"] == "no" and off["system_disk"] is False


# -------------------------------------------------------------- this host


def test_machine_key_is_read_from_this_host(monkeypatch):
    monkeypatch.undo()
    key = hardware._machine_key()
    if os.name == "nt":
        assert key is not None
    assert key is None or len(key) == 32


@pytest.mark.skipif(os.name != "nt", reason="runs the real Windows query")
def test_real_windows_disks(policy):
    raw = hardware._powershell(policy, hardware._WIN_DISKS)
    serials = [str(d.get("raw_serial") or "").strip() for d in hardware._as_list(raw)]
    report = hardware.list_disks(policy)
    text = json.dumps(report)
    assert report["count"] >= 1 and "raw_" not in text
    assert not [s for s in serials if len(s) >= 8 and s in text]
    system = [d for d in report["disks"] if d["system_disk"]]
    assert system
    drive = os.environ.get("SYSTEMDRIVE", "C:")
    (boot,) = [p for d in system for p in d["partitions"] if p["mount"] == drive]
    assert boot["filesystem"] == "NTFS" and boot["snapshot_support"] == "yes"


@pytest.mark.skipif(os.name == "nt" or not Path("/usr/bin/lsblk").exists(), reason="runs the real lsblk")
def test_real_linux_disks(policy):
    report = hardware.list_disks(policy)
    for disk in report["disks"]:
        assert (disk["disk_id"] is None) == (disk["name"] in report["disks_without_safe_identity"])
