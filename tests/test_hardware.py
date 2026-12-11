"""Hardware and storage discovery, and Windows device control."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pytest

from contextbridge.computer import hardware, system
from contextbridge.computer.dispatch import (
    HARDWARE_CONTROL_TOOLS,
    HARDWARE_READ_TOOLS,
    available_tools,
)
from contextbridge.computer.hardware import HardwareError
from contextbridge.computer.policy import PolicyViolation


@pytest.fixture
def on_windows(monkeypatch):
    monkeypatch.setattr(hardware, "IS_WINDOWS", True)


@pytest.fixture
def on_linux(monkeypatch):
    monkeypatch.setattr(hardware, "IS_WINDOWS", False)


def fake_powershell(monkeypatch, result):
    calls = []

    def run(policy, script, extra_env=None):
        calls.append({"script": script, "env": dict(extra_env or {})})
        return result

    monkeypatch.setattr(hardware, "_powershell", run)
    return calls


# ----------------------------------------------------------------- policy


def test_discovery_is_on_and_control_off_by_default(policy):
    assert policy.hardware_discover is True and policy.hardware_control is False
    tools = available_tools(policy)
    assert HARDWARE_READ_TOOLS <= tools
    assert not HARDWARE_CONTROL_TOOLS & tools
    assert policy.summary()["hardware_discover"] is True


def test_discovery_can_be_turned_off(make_policy):
    policy = make_policy(hardware={"discover": False})
    assert not HARDWARE_READ_TOOLS & available_tools(policy)
    with pytest.raises(PolicyViolation):
        hardware.list_hardware(policy)
    with pytest.raises(PolicyViolation):
        hardware.list_disks(policy)
    with pytest.raises(PolicyViolation):
        hardware.list_volumes(policy)


def test_control_tools_are_offered_only_on_windows(make_policy):
    policy = make_policy(hardware={"control": True})
    assert policy.hardware_control is True
    assert HARDWARE_CONTROL_TOOLS <= available_tools(_with(policy, windows=True))
    assert not HARDWARE_CONTROL_TOOLS & available_tools(_with(policy, windows=False))


def _with(policy, **changes):
    from dataclasses import replace

    return replace(policy, **changes)


# --------------------------------------------------------- list_hardware


THANATOS_DEVICES = [
    {"class": "DiskDrive", "name": "WDC WD1000DHTZ-04N21V0", "status": "OK", "problem": "CM_PROB_NONE",
     "present": True, "manufacturer": "(Standard disk drives)", "instance_id": "SCSI\\DISK&VEN_WDC\\1"},
    {"class": "Net", "name": "Intel(R) Dual Band Wireless-AC 3160", "status": "Error",
     "problem": "CM_PROB_DISABLED", "present": True, "manufacturer": "Intel", "instance_id": "PCI\\VEN_8086\\2"},
    {"class": "Net", "name": "TP-Link Wi-Fi 7 Wireless USB Adapter", "status": "OK", "problem": "",
     "present": True, "manufacturer": "TP-Link", "instance_id": "USB\\VID_2357\\3"},
    {"class": "", "name": "", "status": "Error", "problem": "CM_PROB_FAILED_INSTALL",
     "present": True, "manufacturer": "", "instance_id": "ACPI\\UNKNOWN\\4"},
]


def test_windows_hardware_uses_device_manager_categories(policy, on_windows, monkeypatch):
    calls = fake_powershell(monkeypatch, THANATOS_DEVICES)
    report = hardware.list_hardware(policy)
    groups = {g["category"]: g for g in report["categories"]}
    assert set(groups) == {"Disk drives", "Network adapters", "Other devices"}
    assert groups["Network adapters"]["count"] == 2
    assert report["total_devices"] == 4
    assert [d["name"] for d in report["problem_devices"]] == ["Intel(R) Dual Band Wireless-AC 3160", "ACPI\\UNKNOWN\\4"]
    disk = groups["Disk drives"]["devices"][0]
    assert disk["problem"] is None and disk["instance_id"] == "SCSI\\DISK&VEN_WDC\\1"
    assert calls[0]["env"] == {"CB_HW_ABSENT": "0"}


def test_windows_hardware_filters(policy, on_windows, monkeypatch):
    fake_powershell(monkeypatch, THANATOS_DEVICES)
    nets = hardware.list_hardware(policy, category="Net")
    assert nets["count"] == 2 and nets["categories"][0]["category"] == "Network adapters"
    assert hardware.list_hardware(policy, category="network adapters")["count"] == 2
    problems = hardware.list_hardware(policy, problems_only=True)
    assert {d["problem"] for g in problems["categories"] for d in g["devices"]} == {
        "CM_PROB_DISABLED", "CM_PROB_FAILED_INSTALL"
    }


def test_windows_single_device_is_not_a_list(policy, on_windows, monkeypatch):
    fake_powershell(monkeypatch, THANATOS_DEVICES[0])  # ConvertTo-Json of one object
    assert hardware.list_hardware(policy)["count"] == 1


def _sysfs(root: Path) -> None:
    def write(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")

    drivers = root / "bus" / "pci" / "drivers"
    (drivers / "igb").mkdir(parents=True)
    nic = root / "bus" / "pci" / "devices" / "0000:03:00.0"
    write(nic / "class", "0x020000")
    write(nic / "vendor", "0x8086")
    write(nic / "device", "0x1539")
    (nic / "driver").symlink_to(drivers / "igb")
    gpu = root / "bus" / "pci" / "devices" / "0000:01:00.0"
    write(gpu / "class", "0x030000")
    write(gpu / "vendor", "0x10de")
    write(gpu / "device", "0x1c82")
    usb = root / "bus" / "usb" / "devices"
    write(usb / "1-2" / "idVendor", "2357")
    write(usb / "1-2" / "idProduct", "0138")
    write(usb / "1-2" / "product", "Wi-Fi 7 USB Adapter")
    write(usb / "1-2:1.0" / "idVendor", "2357")  # an interface: skipped
    write(root / "block" / "sda" / "device" / "model", "WDC WD1000DHTZ")
    (root / "block" / "loop0").mkdir(parents=True)
    (root / "class" / "net" / "tailscale0").mkdir(parents=True)
    (root / "class" / "net" / "lo").mkdir(parents=True)
    (root / "class" / "net" / "eth0" / "device").mkdir(parents=True)


@pytest.mark.skipif(os.name == "nt", reason="sysfs names contain ':' and the fixture needs symlinks")
def test_linux_hardware_from_sysfs(policy, on_linux, monkeypatch, tmp_path):
    _sysfs(tmp_path / "sys")
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc" / "cpuinfo").write_text("model name\t: Test CPU\nmodel name\t: Test CPU\n")
    monkeypatch.setattr(hardware, "SYS", tmp_path / "sys")
    monkeypatch.setattr(hardware, "PROC", tmp_path / "proc")
    monkeypatch.setattr(hardware, "_lspci_names", dict)
    report = hardware.list_hardware(policy)
    groups = {g["category"]: [d["name"] for d in g["devices"]] for g in report["categories"]}
    assert groups["Network adapters"] == ["PCI device 8086:1539", "tailscale0"]
    assert groups["Display adapters"] == ["PCI device 10de:1c82"]
    assert groups["Universal Serial Bus devices"] == ["Wi-Fi 7 USB Adapter"]
    assert groups["Disk drives"] == ["WDC WD1000DHTZ"]
    assert groups["Processors"] == ["Test CPU", "Test CPU"]
    # A display adapter with no driver bound is a problem; the NIC has one.
    assert [d["name"] for d in report["problem_devices"]] == ["PCI device 10de:1c82"]


# ------------------------------------------------------------ list_disks


def test_windows_disks_report_a_blank_disk(policy, on_windows, monkeypatch):
    fake_powershell(monkeypatch, [
        {"number": 0, "model": "WDC WD1000DHTZ-04N21V0", "bus": "SATA", "media_type": "HDD",
         "size_bytes": 1000204886016, "partition_style": "GPT", "status": "Online", "health": "Healthy",
         "partitions": [{"number": 1, "mount": None, "type": "Reserved", "size_bytes": 134217728},
                        {"number": 2, "mount": "D:", "type": "Basic", "size_bytes": 1000067825664}]},
        {"number": 2, "model": "SanDisk SD6SB2M-512G-1006", "bus": "SATA", "media_type": "Unspecified",
         "size_bytes": 512110190592, "partition_style": "RAW", "status": "Online", "health": "Healthy",
         "partitions": None},
    ])
    report = hardware.list_disks(policy)
    assert [d["name"] for d in report["disks"]] == ["Disk 0", "Disk 2"]
    assert report["disks"][1]["partitions"] == [] and report["disks"][1]["media_type"] is None
    assert report["disks_without_mounted_volume"] == ["Disk 2"]
    assert report["total_bytes"] == 1000204886016 + 512110190592


def test_linux_disks_from_lsblk(policy, on_linux, monkeypatch):
    tree = {"blockdevices": [
        {"name": "loop0", "type": "loop", "size": 1},
        {"name": "sda", "path": "/dev/sda", "type": "disk", "size": 1000204886016, "model": "WDC  ",
         "tran": "sata", "rota": True, "rm": False, "ro": False, "pttype": "gpt", "children": [
             {"name": "sda1", "type": "part", "size": 1000, "fstype": "ext4", "mountpoint": "/mnt/data"}]},
        {"name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 512, "rota": "0", "rm": "0", "ro": "0",
         "pttype": None},
    ]}
    monkeypatch.setattr(hardware.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(
        hardware.subprocess, "run",
        lambda *a, **k: SimpleNamespace(returncode=0, stdout=json.dumps(tree), stderr=""),
    )
    report = hardware.list_disks(policy)
    sda, sdb = report["disks"]
    assert (sda["model"], sda["media_type"], sda["partition_style"]) == ("WDC", "HDD", "GPT")
    assert sda["partitions"][0]["mount"] == "/mnt/data"
    assert (sdb["media_type"], sdb["partition_style"]) == ("SSD", "RAW")
    assert report["disks_without_mounted_volume"] == ["sdb"]


def test_linux_disks_need_lsblk(policy, on_linux, monkeypatch):
    monkeypatch.setattr(hardware.shutil, "which", lambda name: None)
    with pytest.raises(HardwareError, match="lsblk"):
        hardware.list_disks(policy)


# ----------------------------------------------------------- list_volumes


def _two_mounts(policy) -> tuple[str, str]:
    """The mount holding the readable root (C:\\ or /) and one that holds none."""
    other = "Q:\\" if os.name == "nt" else "/mnt/backup"
    return Path(policy.roots[0]).anchor, other


def test_volumes_say_which_are_readable(policy, on_linux, monkeypatch, workspace):
    home, other = _two_mounts(policy)
    volumes = [
        {"mount": home, "device": "/dev/sda1", "filesystem": "ext4", "size_bytes": 10, "free_bytes": 5},
        {"mount": other, "device": "/dev/sdb1", "filesystem": "ext4", "size_bytes": 10, "free_bytes": 5},
    ]
    monkeypatch.setattr(hardware, "mounted_volumes", lambda: [dict(v) for v in volumes])
    report = hardware.list_volumes(policy)
    by_mount = {v["mount"]: v for v in report["volumes"]}
    assert by_mount[home]["readable"] is True and by_mount[home]["readable_roots"] == [str(r) for r in policy.roots]
    assert by_mount[other]["readable"] is False


def test_windows_mounts_match_case_insensitively():
    mounts = ["C:\\", "D:\\", "D:\\Mounted\\"]
    assert hardware._mount_of(PureWindowsPath("c:\\Users\\me"), mounts, True) == "C:\\"
    assert hardware._mount_of(PureWindowsPath("D:\\"), mounts, True) == "D:\\"
    assert hardware._mount_of(PureWindowsPath("D:\\mounted\\x"), mounts, True) == "D:\\Mounted\\"
    assert hardware._mount_of(PureWindowsPath("E:\\x"), mounts, True) is None


def test_system_info_lists_every_volume(policy, monkeypatch, workspace):
    home, other = _two_mounts(policy)
    volumes = [
        {"mount": home, "device": "/dev/sda1", "filesystem": "ext4", "size_bytes": 10, "free_bytes": 5},
        {"mount": other, "device": "/dev/sdb1", "filesystem": "ext4", "size_bytes": 20, "free_bytes": 7},
    ]
    monkeypatch.setattr(system, "mounted_volumes", lambda: volumes)
    disks = system.system_info(policy)["disks"]
    assert [(d["root"], d["readable"]) for d in disks] == [(home, True), (other, False)]
    assert disks[1]["total_bytes"] == 20


def test_system_info_keeps_a_root_on_an_unlisted_volume(policy, monkeypatch, workspace):
    monkeypatch.setattr(system, "mounted_volumes", list)
    disks = system.system_info(policy)["disks"]
    assert [(d["root"], d["readable"]) for d in disks] == [(str(workspace), True)]


# --------------------------------------------------------- device control


def test_control_is_off_by_default(policy, on_windows):
    with pytest.raises(PolicyViolation, match="hardware.control"):
        hardware.set_device_enabled(policy, "PCI\\VEN_8086\\2", True)


@pytest.mark.parametrize("bad", ["", "PCI\\*", "PCI\\VEN?", "a[b]", "x\ny", "a`b", "x" * 401])
def test_control_refuses_anything_but_one_exact_id(make_policy, on_windows, monkeypatch, bad):
    calls = fake_powershell(monkeypatch, {})
    with pytest.raises(HardwareError, match="exact"):
        hardware.set_device_enabled(make_policy(hardware={"control": True}), bad, False)
    assert calls == []


def test_control_is_windows_only(make_policy, on_linux):
    with pytest.raises(HardwareError, match="Windows"):
        hardware.set_device_enabled(make_policy(hardware={"control": True}), "pci/0000:03:00.0", True)


def test_enable_passes_the_id_outside_the_script(make_policy, on_windows, monkeypatch):
    device_id = "PCI\\VEN_8086&DEV_08B3\\4&1234'; Remove-Item C:\\ -Recurse; '"
    calls = fake_powershell(monkeypatch, {
        "class": "Net", "name": "Intel(R) Dual Band Wireless-AC 3160", "status": "OK",
        "problem": "CM_PROB_NONE", "before": "Error", "instance_id": device_id,
    })
    result = hardware.set_device_enabled(make_policy(hardware={"control": True}), device_id, True)
    assert result == {
        "instance_id": device_id, "name": "Intel(R) Dual Band Wireless-AC 3160", "category": "Network adapters",
        "status_before": "Error", "status": "OK", "problem": None, "enabled": True,
    }
    assert device_id not in calls[0]["script"]
    assert calls[0]["env"]["CB_HW_INSTANCE_ID"] == device_id
    assert calls[0]["env"]["CB_HW_ACTION"] == "enable"
    assert "System" in calls[0]["env"]["CB_HW_PROTECTED"].split(",")


def test_powershell_errors_become_hardware_errors(policy, monkeypatch):
    def fail(*args, **kwargs):
        return SimpleNamespace(returncode=1, stdout=b"", stderr=b"Get-PnpDevice : No matching devices found.\r\n"
                               b"At line:1 char:1\r\n+ Get-PnpDevice\r\n")

    monkeypatch.setattr(hardware.subprocess, "run", fail)
    with pytest.raises(HardwareError, match="No matching devices found"):
        hardware._powershell(policy, "Get-PnpDevice")


def test_powershell_is_found_under_systemroot_not_on_path(monkeypatch, tmp_path):
    exe = tmp_path / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    monkeypatch.setenv("SYSTEMROOT", str(tmp_path))
    monkeypatch.setattr(hardware.shutil, "which", lambda name: "/elsewhere/" + name)
    assert hardware._powershell_exe() == str(exe)
    exe.unlink()  # not installed there: fall back to PATH
    assert hardware._powershell_exe() == "/elsewhere/powershell.exe"


def test_powershell_timeout(policy, monkeypatch):
    seen = {}

    def slow(*args, **kwargs):
        seen["timeout"] = kwargs["timeout"]
        raise subprocess.TimeoutExpired("powershell", kwargs["timeout"])

    monkeypatch.setattr(hardware.subprocess, "run", slow)
    with pytest.raises(HardwareError, match="did not finish within 120 seconds"):
        hardware._powershell(policy, "Get-Disk")
    # A cold CIM query can take over a minute (it did on Windows CI runners); still well inside the
    # gateway's per-call timeout, so the caller gets the device's own answer.
    assert seen["timeout"] == hardware.POWERSHELL_TIMEOUT_SECONDS == 120
    import inspect

    from contextbridge.remote.hub import AgentHub

    assert hardware.POWERSHELL_TIMEOUT_SECONDS < inspect.signature(AgentHub).parameters["call_timeout_seconds"].default
