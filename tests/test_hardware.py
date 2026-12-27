"""Hardware and storage discovery, and Windows device control."""

from __future__ import annotations

import json
import os
import subprocess
import sys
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
    monkeypatch.setattr(hardware, "IS_MAC", False)
    monkeypatch.setattr(hardware, "_windows_smartctl", lambda: None)  # not whatever the test machine has


@pytest.fixture
def on_linux(monkeypatch):
    monkeypatch.setattr(hardware, "IS_WINDOWS", False)
    monkeypatch.setattr(hardware, "IS_MAC", False)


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


def test_control_tools_are_offered_on_windows_and_on_linux_with_sysfs(make_policy, monkeypatch, tmp_path):
    policy = make_policy(hardware={"control": True})
    assert policy.hardware_control is True
    assert HARDWARE_CONTROL_TOOLS <= available_tools(_with(policy, windows=True))
    monkeypatch.setattr(hardware, "SYS", tmp_path / "no-sysfs")
    assert not HARDWARE_CONTROL_TOOLS & available_tools(_with(policy, windows=False))
    (tmp_path / "sys" / "bus").mkdir(parents=True)
    monkeypatch.setattr(hardware, "SYS", tmp_path / "sys")
    assert HARDWARE_CONTROL_TOOLS <= available_tools(_with(policy, windows=False))
    assert not HARDWARE_CONTROL_TOOLS & available_tools(make_policy())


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
    assert sda["partitions"][0]["mount"] == "/mnt/data" and sda["virtual"] is False and "note" not in sda
    assert (sdb["media_type"], sdb["partition_style"]) == ("SSD", "RAW")
    assert report["disks_without_mounted_volume"] == ["sdb"]


def test_linux_disks_list_every_mount_and_prefer_root(policy, on_linux, monkeypatch):
    # A WSL root disk: mounted at / and again at /mnt/wslg/distro. MOUNTPOINT alone shows only one.
    tree = {"blockdevices": [
        {"name": "sde", "path": "/dev/sde", "type": "disk", "size": 1099511627776, "model": "Virtual Disk",
         "rota": True, "rm": False, "ro": False, "pttype": None, "fstype": "ext4",
         "mountpoints": ["/mnt/wslg/distro", "/"]},
        {"name": "sdd", "path": "/dev/sdd", "type": "disk", "size": 1024, "model": "Virtual Disk",
         "rota": True, "rm": False, "ro": False, "fstype": "ext4", "mountpoints": [None]},
    ]}
    calls = []
    monkeypatch.setattr(hardware.shutil, "which", lambda name: "/usr/bin/" + name)

    def run(args, **kwargs):
        calls.append(args[-1])
        return SimpleNamespace(returncode=0, stdout=json.dumps(tree), stderr="")

    monkeypatch.setattr(hardware.subprocess, "run", run)
    report = hardware.list_disks(policy)
    sde, sdd = report["disks"]
    assert calls[0].endswith(",MOUNTPOINTS")
    assert sde["mount"] == "/" and sde["mounts"] == ["/mnt/wslg/distro", "/"]
    assert sde["virtual"] is True and sde["media_type"] == "HDD" and "Virtual disk" in sde["note"]
    assert sdd["mount"] is None and sdd["mounts"] == []
    assert report["disks_without_mounted_volume"] == ["sdd"]


def test_linux_disks_fall_back_to_mountpoint_on_old_lsblk(policy, on_linux, monkeypatch):
    tree = {"blockdevices": [
        {"name": "vda", "path": "/dev/vda", "type": "disk", "size": 64, "rota": "1", "children": [
            {"name": "vda2", "type": "part", "size": 60, "fstype": "ext4", "mountpoint": "/"}]},
    ]}
    calls = []
    monkeypatch.setattr(hardware.shutil, "which", lambda name: "/usr/bin/" + name)

    def run(args, **kwargs):
        calls.append(args[-1])
        if args[-1].endswith("MOUNTPOINTS"):
            return SimpleNamespace(returncode=1, stdout="", stderr="lsblk: unknown column: MOUNTPOINTS")
        return SimpleNamespace(returncode=0, stdout=json.dumps(tree), stderr="")

    monkeypatch.setattr(hardware.subprocess, "run", run)
    (vda,) = hardware.list_disks(policy)["disks"]
    assert [c.rsplit(",", 1)[1] for c in calls] == ["MOUNTPOINTS", "MOUNTPOINT"]
    assert vda["partitions"][0]["mount"] == "/" and vda["partitions"][0]["mounts"] == ["/"]
    assert vda["virtual"] is True


def test_linux_disks_report_lsblk_failure(policy, on_linux, monkeypatch):
    monkeypatch.setattr(hardware.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(
        hardware.subprocess, "run",
        lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="boom"),
    )
    with pytest.raises(HardwareError, match="boom"):
        hardware.list_disks(policy)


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


def _control_sysfs(root: Path) -> None:
    """PCI: a NIC (bound, carrying eth0), a GPU (bound), a SATA controller, a bridge; USB: a keyboard, a hub."""
    pci = root / "bus" / "pci" / "devices"
    drivers = root / "bus" / "pci" / "drivers"
    for slot, cls, driver, iface in (("0000:00:1f.6", "0x020000", "e1000e", "eth0"), ("0000:01:00.0", "0x030000", "nvidia", None),
                                     ("0000:00:17.0", "0x010601", "ahci", None), ("0000:00:1c.0", "0x060400", "pcieport", None)):
        dev = pci / slot
        dev.mkdir(parents=True)
        (dev / "class").write_text(cls + "\n")
        (drivers / driver).mkdir(parents=True, exist_ok=True)
        (drivers / driver / "unbind").write_text("")
        (dev / "driver").symlink_to(drivers / driver)
        if iface:
            (dev / "net" / iface).mkdir(parents=True)
    (root / "bus" / "pci" / "drivers_probe").write_text("")
    usb = root / "bus" / "usb" / "devices"
    for port, cls, product in (("1-2", "00", "USB Keyboard"), ("1-1", "09", "USB2.0 Hub")):
        dev = usb / port
        dev.mkdir(parents=True)
        (dev / "authorized").write_text("1\n")
        (dev / "bDeviceClass").write_text(cls + "\n")
        (dev / "product").write_text(product + "\n")


@pytest.fixture
def linux_control(make_policy, on_linux, monkeypatch, tmp_path):
    """A fake sysfs whose 'kernel' applies writes the way Linux does."""
    root, proc = tmp_path / "sys", tmp_path / "proc"
    _control_sysfs(root)
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "route").write_text("Iface\tDestination\tGateway\neth0\t00000000\t0101A8C0\n")
    monkeypatch.setattr(hardware, "SYS", root)
    monkeypatch.setattr(hardware, "PROC", proc)
    writes = []

    def kernel(path, value):
        writes.append((str(path.relative_to(root)), value))
        if path.name == "authorized":
            path.write_text(value + "\n")
        elif path.name == "unbind":
            (root / "bus" / "pci" / "devices" / value / "driver").unlink()
        elif path.name == "drivers_probe":
            dev = root / "bus" / "pci" / "devices" / value
            (dev / "driver").symlink_to(root / "bus" / "pci" / "drivers" / "nvidia")

    monkeypatch.setattr(hardware, "_sysfs_write", kernel)
    return make_policy(hardware={"control": True}), writes


@pytest.mark.skipif(os.name == "nt", reason="builds a fake sysfs with symlinks")
def test_linux_usb_devices_are_deauthorized_and_reauthorized(linux_control):
    policy, writes = linux_control
    off = hardware.set_device_enabled(policy, "usb/1-2", False)
    assert off == {"instance_id": "usb/1-2", "name": "USB Keyboard", "category": "Universal Serial Bus devices",
                   "status_before": "OK", "status": "Disabled", "problem": None, "enabled": False}
    assert hardware.set_device_enabled(policy, "usb/1-2", True)["status"] == "OK"
    assert writes == [("bus/usb/devices/1-2/authorized", "0"), ("bus/usb/devices/1-2/authorized", "1")]


@pytest.mark.skipif(os.name == "nt", reason="builds a fake sysfs with symlinks")
def test_linux_pci_devices_are_unbound_and_probed(linux_control):
    policy, writes = linux_control
    off = hardware.set_device_enabled(policy, "pci/0000:01:00.0", False)
    assert off["status_before"] == "OK" and off["status"] == "Disabled" and off["category"] == "Display adapters"
    on = hardware.set_device_enabled(policy, "pci/0000:01:00.0", True)
    assert on["status"] == "OK" and on["problem"] is None
    assert writes == [("bus/pci/devices/0000:01:00.0/driver/unbind", "0000:01:00.0"), ("bus/pci/drivers_probe", "0000:01:00.0")]


@pytest.mark.skipif(os.name == "nt", reason="builds a fake sysfs with symlinks")
@pytest.mark.parametrize("instance_id, message", [
    ("pci/0000:00:17.0", "storage controller"), ("pci/0000:00:1c.0", "bridge"), ("usb/1-1", "USB hub"),
    ("pci/0000:00:1f.6", "default route"), ("block/sda", "only PCI and USB"), ("net/eth0", "only PCI and USB"),
    ("cpu/0", "only PCI and USB"), ("usb/usb1", "only PCI and USB"), ("pci/../../../etc", "only PCI and USB"),
    ("pci/0000:09:00.0", "no PCI device"), ("usb/3-9", "no USB device"),
])
def test_linux_refuses_devices_that_must_not_change(linux_control, instance_id, message):
    policy, writes = linux_control
    with pytest.raises(HardwareError, match=message):
        hardware.set_device_enabled(policy, instance_id, False)
    assert writes == []


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX permissions")
def test_sysfs_writes_report_the_operating_system_refusing(tmp_path):
    target = tmp_path / "authorized"
    target.write_text("1")
    hardware._sysfs_write(target, "0")
    assert target.read_text() == "0"
    target.chmod(0o444)
    if os.geteuid() != 0:
        with pytest.raises(HardwareError, match="Denied by the operating system"):
            hardware._sysfs_write(target, "1")


@pytest.mark.skipif(sys.platform != "win32", reason="runs Windows PowerShell")
def test_an_unknown_device_is_named_in_full(make_policy):
    """Found on live devices: the message stopped at "equal to", before the ID."""
    device_id = "USB\\VID_0000&PID_0000\\" + "NO-SUCH-DEVICE-" * 8
    with pytest.raises(HardwareError) as raised:
        hardware.set_device_enabled(make_policy(hardware={"control": True}), device_id, True)
    assert str(raised.value) == f"no single device has instance ID {device_id} (see list_hardware)"


@pytest.mark.skipif(sys.platform != "win32", reason="runs Windows PowerShell")
def test_a_long_powershell_error_is_not_cut_at_the_console_width(policy):
    with pytest.raises(HardwareError) as raised:
        hardware._powershell(policy, "throw ('long ' * 40 + 'end')")
    assert str(raised.value) == "long " * 40 + "end"
    assert hardware._powershell(policy, "try { throw 'a' } catch { ConvertTo-Json 'caught' }") == "caught"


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


# ------------------------------------------------------------ drivers, memory and GPUs

SERIAL = "SN-SECRET-12345"


def smbios_17(*, size_mb=16384, mem_type=0x22, form=0x09, speed=4800, configured=4400, strings=None) -> bytes:
    """A synthetic SMBIOS type 17 structure (length 0x28) with its string table."""
    body = bytearray(0x28)
    body[0], body[1] = 17, 0x28
    body[0x0C:0x0E] = (min(32767, size_mb)).to_bytes(2, "little")
    body[0x0E] = form
    body[0x10], body[0x11] = 1, 2  # device locator, bank locator
    body[0x12] = mem_type
    body[0x15:0x17] = speed.to_bytes(2, "little")
    body[0x17], body[0x18], body[0x1A] = 3, 4, 5  # manufacturer, serial number, part number
    if size_mb >= 0x7FFF:
        body[0x1C:0x20] = size_mb.to_bytes(4, "little")
    body[0x20:0x22] = configured.to_bytes(2, "little")
    table = strings or ["DIMM_A1", "BANK 0", "Samsung", SERIAL, "M425R2GA3BB0-CQKOD"]
    return bytes(body) + b"\0".join(s.encode() for s in table) + b"\0\0"


def test_smbios_memory_devices_are_parsed_without_serial_numbers():
    module = hardware.parse_smbios_memory_device(smbios_17())
    assert module == {"slot": "DIMM_A1", "bank": "BANK 0", "size_bytes": 16 * 1024 ** 3, "type": "DDR5",
                      "form_factor": "DIMM", "speed_mts": 4800, "configured_speed_mts": 4400,
                      "manufacturer": "Samsung", "part_number": "M425R2GA3BB0-CQKOD"}
    assert SERIAL not in json.dumps(module)
    big = hardware.parse_smbios_memory_device(smbios_17(size_mb=65536, mem_type=0x1A, form=0x0D))
    assert big["size_bytes"] == 64 * 1024 ** 3 and big["type"] == "DDR4" and big["form_factor"] == "SODIMM"
    assert hardware.parse_smbios_memory_device(smbios_17(size_mb=0))["size_bytes"] is None  # an empty slot
    assert hardware.parse_smbios_memory_device(b"\x10\x04") is None
    odd = bytearray(smbios_17())
    odd[0x17] = 99  # a string index past the table
    assert hardware.parse_smbios_memory_device(bytes(odd))["manufacturer"] is None


@pytest.mark.skipif(os.name == "nt", reason="builds a fake sysfs")
def test_linux_memory_from_dmi_edac_or_meminfo(policy, on_linux, monkeypatch, tmp_path):
    sys_root, proc = tmp_path / "sys", tmp_path / "proc"
    proc.mkdir()
    (proc / "meminfo").write_text("MemTotal:       32768000 kB\nMemFree: 1 kB\n")
    monkeypatch.setattr(hardware, "SYS", sys_root)
    monkeypatch.setattr(hardware, "PROC", proc)
    bare = hardware.list_memory(policy)
    assert bare["total_bytes"] == 32768000 * 1024 and bare["modules"] == [] and "root" in bare["note"]
    dimm = sys_root / "devices" / "system" / "edac" / "mc" / "mc0" / "dimm0"
    dimm.mkdir(parents=True)
    (dimm / "size").write_text("16384\n")
    (dimm / "dimm_label").write_text("CPU_SrcID#0_Channel#0_DIMM#0\n")
    (dimm / "dimm_mem_type").write_text("Unbuffered-DDR4\n")
    edac = hardware.list_memory(policy)
    assert edac["source"] == "edac" and edac["modules"][0]["size_bytes"] == 16 * 1024 ** 3
    for i, raw in enumerate((smbios_17(), smbios_17(size_mb=0))):
        entry = sys_root / "firmware" / "dmi" / "entries" / f"17-{i}"
        entry.mkdir(parents=True)
        (entry / "raw").write_bytes(raw)
    dmi = hardware.list_memory(policy)
    assert dmi["source"] == "smbios" and dmi["slots"] == 2 and len(dmi["modules"]) == 1
    assert SERIAL not in json.dumps(dmi)


@pytest.mark.skipif(os.name == "nt", reason="builds a fake sysfs")
def test_linux_drivers_are_loaded_modules_with_signing_and_taints(policy, on_linux, monkeypatch, tmp_path):
    sys_root, proc = tmp_path / "sys", tmp_path / "proc"
    (proc / "sys" / "kernel").mkdir(parents=True)
    (proc / "modules").write_text(
        "nvidia 56827904 1 nvidia_modeset, Live 0x0000000000000000 (POE)\n"
        "e1000e 352256 0 - Live 0x0000000000000000\n"
        "snd_hda_intel 61440 3 - Live 0x0000000000000000\n"
    )
    (proc / "sys" / "kernel" / "tainted").write_text(str((1 << 0) | (1 << 12) | (1 << 13)))
    for name, taint, version in (("nvidia", "POE", "550.54"), ("e1000e", "", "3.2.6-k"), ("snd_hda_intel", "", None)):
        module = sys_root / "module" / name
        module.mkdir(parents=True)
        (module / "taint").write_text(taint + "\n")
        if version:
            (module / "version").write_text(version + "\n")
    monkeypatch.setattr(hardware, "SYS", sys_root)
    monkeypatch.setattr(hardware, "PROC", proc)
    report = hardware.list_drivers(policy)
    by = {d["module"]: d for d in report["drivers"]}
    assert by["nvidia"] == {"module": "nvidia", "version": "550.54", "size_bytes": 56827904,
                            "used_by": ["nvidia_modeset"], "state": "live", "signed": False,
                            "out_of_tree": True, "proprietary": True}
    assert by["e1000e"]["signed"] is True and by["e1000e"]["used_by"] == []
    assert report["kernel_taints"] == ["proprietary_module", "out_of_tree_module", "unsigned_module"]
    assert report["unsigned_or_third_party"] == 1
    assert [d["module"] for d in hardware.list_drivers(policy, problems_only=True)["drivers"]] == ["nvidia"]
    assert [d["module"] for d in hardware.list_drivers(policy, filter="E1000")["drivers"]] == ["e1000e"]


@pytest.mark.skipif(os.name == "nt", reason="sysfs names contain ':' and the fixture needs symlinks")
def test_linux_gpus_from_sysfs(policy, on_linux, monkeypatch, tmp_path):
    _sysfs(tmp_path / "sys")
    sys_root = tmp_path / "sys"
    monkeypatch.setattr(hardware, "SYS", sys_root)
    monkeypatch.setattr(hardware, "_lspci_names", lambda: {"0000:01:00.0": ("NVIDIA Corporation", "GP107 [GeForce GTX 1050 Ti]")})
    gpus = hardware.list_gpus(policy)["gpus"]
    assert [g["name"] for g in gpus] == ["GP107 [GeForce GTX 1050 Ti]"]
    assert gpus[0]["vendor"] == "NVIDIA Corporation" and gpus[0]["problem"] == "no driver bound"


def test_windows_drivers_memory_and_gpus(policy, on_windows, monkeypatch):
    fake_powershell(monkeypatch, [
        {"device": "Intel(R) Ethernet", "class": "Net", "version": "12.19.2.45", "date": "2024-03-01",
         "provider": "Intel", "signed": True, "signer": "Microsoft Windows Hardware Compatibility Publisher",
         "inf": "oem12.inf"},
        {"device": "Old Gadget", "class": "", "version": "1.0", "date": None, "provider": "Acme", "signed": False,
         "signer": "", "inf": "oem3.inf"},
    ])
    drivers = hardware.list_drivers(policy)
    assert drivers["drivers"][0]["category"] == "Network adapters" and drivers["unsigned_or_third_party"] == 1
    assert "kernel_taints" not in drivers
    assert [d["device"] for d in hardware.list_drivers(policy, problems_only=True)["drivers"]] == ["Old Gadget"]
    fake_powershell(monkeypatch, {"total_bytes": 34359738368, "slots": 4, "max_bytes": 137438953472, "modules": [
        {"slot": "DIMM 1", "bank": "BANK 0", "size_bytes": 17179869184, "speed_mts": 5600, "configured_speed_mts": 4800,
         "type_code": 34, "form_factor_code": 8, "manufacturer": "Kingston ", "part_number": "KF556C40-16 "}]})
    memory = hardware.list_memory(policy)
    assert memory["modules"][0]["type"] == "DDR5" and memory["modules"][0]["manufacturer"] == "Kingston"
    assert memory["slots"] == 4 and memory["total_bytes"] == 34359738368
    fake_powershell(monkeypatch, {"name": "NVIDIA GeForce RTX 4070", "vendor": "NVIDIA", "driver_version": "32.0.15.6094",
                                  "driver_date": "2024-09-01", "memory_bytes": 4293918720, "status": "OK", "problem": 0,
                                  "width": 2560, "height": 1440, "refresh_hz": 144, "instance_id": "PCI\\VEN_10DE"})
    gpu = hardware.list_gpus(policy)["gpus"][0]
    assert gpu["resolution"] == "2560x1440" and gpu["memory_at_least"] is True and gpu["problem"] is None


def test_new_discovery_follows_hardware_discover(make_policy, policy):
    assert {"list_drivers", "list_memory", "list_gpus"} <= HARDWARE_READ_TOOLS <= available_tools(policy)
    off = make_policy(hardware={"discover": False})
    assert not {"list_drivers", "list_memory", "list_gpus"} & available_tools(off)
    for fn in (hardware.list_drivers, hardware.list_memory, hardware.list_gpus):
        with pytest.raises(PolicyViolation, match="hardware.discover"):
            fn(off)


# ------------------------------------------------------------ disk health (SMART)

DISK_SERIAL = "WD-SERIAL-0099"


def ata(**attrs) -> dict:
    table = [{"id": i, "name": n, "value": 100, "worst": 100, "thresh": 10, "when_failed": attrs.pop(f"fail_{i}", ""),
              "raw": {"value": attrs.get(n, 0)}}
             for i, n in ((5, "Reallocated_Sector_Ct"), (9, "Power_On_Hours"), (12, "Power_Cycle_Count"),
                          (194, "Temperature_Celsius"), (197, "Current_Pending_Sector"), (198, "Offline_Uncorrectable"),
                          (199, "UDMA_CRC_Error_Count"))]
    return {"smartctl": {"exit_status": attrs.get("exit", 0)}, "model_name": "WDC WD10EZEX", "serial_number": DISK_SERIAL,
            "firmware_version": "01.01A01", "smart_status": {"passed": attrs.get("passed", True)},
            "temperature": {"current": 34}, "power_on_time": {"hours": 12000}, "power_cycle_count": 900,
            "ata_smart_attributes": {"table": table}}


def test_smart_reports_are_assessed_without_serial_numbers():
    healthy = hardware.smart_report(ata(Power_On_Hours=12000, Temperature_Celsius=0x2A0022), "sda")
    assert healthy["assessment"] == "ok" and healthy["reasons"] == []
    assert healthy["attributes"]["temperature_c"] == 0x22 and healthy["attributes"]["reallocated_sectors"] == 0
    assert DISK_SERIAL not in json.dumps(healthy)
    aging = hardware.smart_report(ata(Reallocated_Sector_Ct=8, Current_Pending_Sector=2), "sda")
    assert aging["assessment"] == "warning" and aging["reasons"] == ["pending_sectors", "reallocated_sectors"]
    failing = hardware.smart_report(ata(passed=False, exit=0x08), "sda")
    assert failing["assessment"] == "failing" and failing["reasons"] == ["smart_overall_failed"]
    nvme = hardware.smart_report({"smartctl": {"exit_status": 0}, "model_name": "Samsung SSD 980", "serial_number": DISK_SERIAL,
                                  "smart_status": {"passed": True}, "nvme_smart_health_information_log": {
                                      "critical_warning": 0, "available_spare": 4, "available_spare_threshold": 10,
                                      "percentage_used": 93, "media_errors": 1, "unsafe_shutdowns": 7}}, "nvme0n1")
    assert nvme["assessment"] == "failing" and nvme["bus"] == "NVMe"
    assert nvme["reasons"] == ["spare_below_threshold", "media_errors", "worn_out"]
    assert hardware.smart_report({}, "sdb")["assessment"] == "unknown"


@pytest.mark.skipif(os.name == "nt", reason="builds a fake sysfs and a fake smartctl")
def test_linux_disk_health_runs_smartctl_from_its_fixed_path(policy, on_linux, monkeypatch, tmp_path):
    import sys as _sys

    sys_root = tmp_path / "sys"
    for name in ("sda", "nvme0n1", "loop0", "zram0", "dm-0"):
        (sys_root / "block" / name).mkdir(parents=True)
    sensor = sys_root / "class" / "nvme" / "nvme0" / "hwmon3"
    sensor.mkdir(parents=True)
    (sensor / "temp1_input").write_text("41850\n")
    monkeypatch.setattr(hardware, "SYS", sys_root)
    log = tmp_path / "argv.json"
    fake = tmp_path / "smartctl"
    fake.write_text(
        f"#!{_sys.executable}\nimport json, os, sys\n"
        f"open({str(log)!r}, 'a').write(json.dumps([sys.argv[1:], os.environ.get('PATH')]) + '\\n')\n"
        f"if sys.argv[-1] == '/dev/sda':\n    print({json.dumps(json.dumps(ata(Reallocated_Sector_Ct=3)))})\n"
        "else:\n    print(json.dumps({'smartctl': {'exit_status': 2, 'messages': [{'string': "
        "'Smartctl open device: /dev/nvme0n1 failed: Permission denied'}]}}))\n    sys.exit(2)\n",
        encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setattr(hardware, "SMARTCTL_CANDIDATES", (str(fake),))
    monkeypatch.setenv("PATH", "/tmp/evil:" + os.environ.get("PATH", ""))
    report = hardware.get_disk_health(policy)
    by = {d["disk"]: d for d in report["disks"]}
    assert set(by) == {"sda", "nvme0n1"}  # loop, zram and device-mapper are not disks
    assert by["sda"]["assessment"] == "warning" and by["sda"]["reasons"] == ["reallocated_sectors"]
    assert by["nvme0n1"]["assessment"] == "unknown" and "root" in by["nvme0n1"]["note"]
    assert by["nvme0n1"]["temperature_c"] == 41  # from the hwmon sensor, without root
    assert report["worst"] == "warning" and DISK_SERIAL not in json.dumps(report)
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert calls[0][0] == ["-j", "-a", "--", "/dev/nvme0n1"] and calls[0][1] == "/usr/sbin:/usr/bin:/sbin:/bin"
    assert hardware.get_disk_health(policy, disk="sda")["count"] == 1
    for bad in ("../sda", "/dev/sda", "sda; reboot", "loop0", "-a"):
        with pytest.raises(PolicyViolation, match="disk name"):
            hardware.get_disk_health(policy, disk=bad)
    monkeypatch.setattr(hardware, "SMARTCTL_CANDIDATES", (str(tmp_path / "missing"),))
    assert "not installed" in hardware.get_disk_health(policy, disk="sda")["disks"][0]["note"]


def test_windows_disk_health(policy, on_windows, monkeypatch):
    fake_powershell(monkeypatch, [
        {"number": "0", "model": "Samsung SSD 980 PRO", "media_type": "SSD", "bus": "NVMe", "health": "Healthy",
         "status": ["OK"], "counters_unavailable": False, "temperature_c": 38, "temperature_max_c": 70,
         "wear_percent": 3, "power_on_hours": 5000, "read_errors_uncorrected": 0, "write_errors_uncorrected": 0},
        {"number": "1", "model": "ST2000DM008", "media_type": "HDD", "bus": "SATA", "health": "Warning",
         "status": ["Predictive Failure"], "counters_unavailable": True},
    ])
    report = hardware.get_disk_health(policy)
    first, second = report["disks"]
    assert first["assessment"] == "ok" and first["temperature_c"] == 38 and "note" not in first
    assert second["assessment"] == "failing" and second["reasons"] == ["predictive_failure", "os_reports_warning"]
    assert "administrator" in second["note"] and report["worst"] == "failing"
    assert hardware.get_disk_health(policy, disk="disk 1")["count"] == 1


def test_windows_disk_health_treats_zero_temperature_as_unreported(policy, on_windows, monkeypatch):
    fake_powershell(monkeypatch, [
        {"number": "0", "model": "SAMSUNG MZ7TD512", "media_type": "SSD", "bus": "SATA", "health": "Healthy",
         "status": ["OK"], "counters_unavailable": False, "temperature_c": 0, "wear_percent": 0,
         "power_on_hours": 59210, "read_errors_uncorrected": 0, "write_errors_uncorrected": 0},
    ])
    (disk,) = hardware.get_disk_health(policy)["disks"]
    assert disk["temperature_c"] is None and disk["assessment"] == "ok" and disk["power_on_hours"] == 59210


def _win_health_row(**counters):
    return {"number": "0", "model": "WDC WD1000DHTZ", "media_type": "HDD", "bus": "SATA", "health": "Healthy",
            "status": ["OK"], "counters_unavailable": False, "temperature_c": 0, "wear_percent": 0,
            "power_on_hours": None, "read_errors_uncorrected": None, "write_errors_uncorrected": None, **counters}


@pytest.mark.parametrize(("counters", "assessment", "errors", "note"), [
    # The same drive, seconds apart: a blank read must not pass for a healthy one.
    ({}, "unknown", None, "no reliability counters"),
    ({"temperature_c": 34, "power_on_hours": 105185, "read_errors_uncorrected": 7}, "warning", 7, None),
    # SSDs that give hours or a temperature but never an error count.
    ({"power_on_hours": 5550}, "ok", None, "no error counts"),
    ({"temperature_c": 44}, "ok", None, "no error counts"),
    ({"read_errors_uncorrected": 0}, "ok", 0, None),
    ({"counters_unavailable": True}, "unknown", None, "administrator"),
    ({"health": "Unhealthy"}, "failing", None, "no reliability counters"),
    ({"health": "Warning"}, "warning", None, "no reliability counters"),
])
def test_windows_disk_health_does_not_call_missing_counters_healthy(
    policy, on_windows, monkeypatch, counters, assessment, errors, note,
):
    fake_powershell(monkeypatch, [_win_health_row(**counters)])
    report = hardware.get_disk_health(policy)
    (disk,) = report["disks"]
    assert disk["assessment"] == report["worst"] == assessment
    assert disk["uncorrected_errors"] == errors
    assert note in disk["note"] if note else "note" not in disk


def test_windows_disk_health_reads_blank_counters_again(policy, on_windows, monkeypatch):
    calls = fake_powershell(monkeypatch, [])
    hardware.get_disk_health(policy)
    script = calls[0]["script"]
    assert "if (Test-Blank $c)" in script and script.count("Get-StorageReliabilityCounter") == 2


def _smart_sector(entries):
    """A 512-byte SMART sector: {id: (value, worst, raw)} for data, {id: threshold} for thresholds."""
    import base64

    sector = bytearray(512)
    for i, (aid, entry) in enumerate(entries.items()):
        at = 2 + 12 * i
        sector[at] = aid
        if isinstance(entry, int):
            sector[at + 1] = entry
        else:
            sector[at + 3], sector[at + 4] = entry[:2]
            sector[at + 5:at + 11] = entry[2].to_bytes(6, "little")
    return base64.b64encode(bytes(sector)).decode()


def _smart_row(data, thresholds=None, predict=False, **row):
    return _win_health_row(smart_data=_smart_sector(data), smart_thresholds=_smart_sector(thresholds or {}),
                           smart_predict_failure=predict, **row)


def test_windows_smart_table_fills_in_what_the_counters_leave_out(policy, on_windows, monkeypatch):
    # Values read from real drives: an SSD that gives Windows no error count, and an old hard disk.
    fake_powershell(monkeypatch, [
        _smart_row({5: (100, 100, 0), 9: (86, 86, 6478), 187: (100, 100, 0), 188: (2, 2, 22578), 190: (57, 42, 43),
                    199: (100, 100, 0)}, {5: 5, 190: 14}, model="SanDisk SD6SB2M-512G-1006", power_on_hours=6478),
        _smart_row({5: (200, 200, 0), 9: (1, 1, 105268), 194: (113, 103, 37), 197: (200, 200, 7)}, {5: 140},
                   number="1", power_on_hours=105268, temperature_c=37, read_errors_uncorrected=7),
    ])
    ssd, hdd = hardware.get_disk_health(policy)["disks"]
    assert ssd["source"] == "windows_smart" and ssd["assessment"] == "ok" and "note" not in ssd
    assert ssd["temperature_c"] == 43 and ssd["bus"] == "SATA"
    assert ssd["attributes"] == {"reallocated_sectors": 0, "power_on_hours": 6478, "reported_uncorrectable": 0,
                                 "command_timeouts": 22578, "interface_crc_errors": 0}
    assert hdd["assessment"] == "warning" and hdd["reasons"] == ["uncorrected_errors", "pending_sectors"]
    assert hdd["attributes"]["pending_sectors"] == 7 and hdd["uncorrected_errors"] == 7


@pytest.mark.parametrize(("data", "thresholds", "predict", "assessment", "reasons"), [
    ({5: (4, 4, 900)}, {5: 5}, False, "failing",
     ["attribute_below_threshold", "attribute_failing_now", "reallocated_sectors"]),
    ({190: (65, 39, 35)}, {190: 45}, False, "warning", ["attribute_below_threshold_in_the_past"]),
    ({9: (0, 0, 10), 5: (100, 100, 0)}, {9: 0}, False, "ok", []),  # a zero threshold never trips
    ({5: (100, 100, 0)}, {5: 5}, True, "failing", ["smart_overall_failed"]),
])
def test_windows_smart_thresholds(policy, on_windows, monkeypatch, data, thresholds, predict, assessment, reasons):
    fake_powershell(monkeypatch, [_smart_row(data, thresholds, predict)])
    (disk,) = hardware.get_disk_health(policy)["disks"]
    assert disk["assessment"] == assessment and disk["reasons"] == reasons


@pytest.mark.parametrize("bad", [None, "", "!!", "AAAA", 7])
def test_unreadable_windows_smart_data_is_ignored(bad):
    assert hardware.parse_windows_smart({"smart_data": bad}) is None


def test_seagate_command_timeouts_are_unpacked():
    table = {"ata_smart_attributes": {"table": [{"id": 188, "raw": {"value": 0x0001_0002_0005}}]}}
    assert hardware.smart_report({**table, "model_name": "ST2000DM008"}, "sda")["attributes"]["command_timeouts"] == 5
    other = hardware.smart_report({**table, "model_name": "SanDisk SD7SB2Q"}, "sda")
    assert other["attributes"]["command_timeouts"] == 0x0001_0002_0005


def test_windows_prefers_smartctl_and_falls_back(policy, on_windows, monkeypatch):
    nvme = {"smartctl": {"exit_status": 0}, "serial_number": DISK_SERIAL, "smart_status": {"passed": True},
            "temperature": {"current": 46}, "nvme_smart_health_information_log": {
                "critical_warning": 0, "available_spare": 100, "available_spare_threshold": 10,
                "percentage_used": 12, "media_errors": 0, "unsafe_shutdowns": 40}}
    denied = {"smartctl": {"exit_status": 2, "messages": [{"string": "open device failed: Permission denied"}]}}
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        if argv[-1] == "/dev/pd2":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return SimpleNamespace(stdout=json.dumps(nvme if argv[-1] == "/dev/pd0" else denied))

    exe = r"C:\Program Files\smartmontools\bin\smartctl.exe"
    monkeypatch.setattr(hardware, "_windows_smartctl", lambda: exe)
    monkeypatch.setattr(hardware.subprocess, "run", run)
    fake_powershell(monkeypatch, [
        _win_health_row(model="INTEL SSDPEKNW020T8", bus="NVMe", temperature_c=43),
        _win_health_row(number="1", bus="USB", power_on_hours=539),
        _smart_row({5: (200, 200, 0)}, number="2"),
        _win_health_row(number="7; calc"),
    ])
    report = hardware.get_disk_health(policy)
    first, second, third, _ = report["disks"]
    assert first["source"] == "smartctl" and first["assessment"] == "ok" and first["model"] == "INTEL SSDPEKNW020T8"
    assert (first["wear_percent"], first["media_errors"], first["temperature_c"]) == (12, 0, 46)
    assert second["source"] == "windows" and "administrator" in second["note"]
    assert third["source"] == "windows_smart" and third["assessment"] == "ok"
    assert [argv for argv, _ in calls] == [[exe, "-j", "-a", "--", f"/dev/pd{n}"] for n in (0, 1, 2)]
    assert "System32" in calls[0][1]["env"]["PATH"] and DISK_SERIAL not in json.dumps(report)
    calls.clear()
    assert hardware.get_disk_health(policy, disk="disk 1")["count"] == 1 and len(calls) == 1


def test_windows_smartctl_comes_only_from_program_files(monkeypatch, tmp_path):
    monkeypatch.setenv("PROGRAMFILES", str(tmp_path))
    assert hardware._windows_smartctl() is None
    exe = tmp_path / "smartmontools" / "bin" / "smartctl.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    assert hardware._windows_smartctl() == str(exe)


def _fake_linux_smartctl(monkeypatch, tmp_path, *, sudo_answers):
    """sda, whose smartctl is refused unless it is run through sudo."""
    (tmp_path / "sys" / "block" / "sda").mkdir(parents=True)
    monkeypatch.setattr(hardware, "SYS", tmp_path / "sys")
    for name in ("smartctl", "sudo"):
        (tmp_path / name).write_text("")
        (tmp_path / name).chmod(0o755)
    monkeypatch.setattr(hardware, "SMARTCTL_CANDIDATES", (str(tmp_path / "smartctl"),))
    monkeypatch.setattr(hardware, "SUDO_CANDIDATES", (str(tmp_path / "sudo"),))
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[0].endswith("sudo"):
            return SimpleNamespace(stdout=json.dumps(ata(Current_Pending_Sector=7)) if sudo_answers else "")
        return SimpleNamespace(stdout=json.dumps(
            {"smartctl": {"exit_status": 2, "messages": [{"string": "open device: /dev/sda failed: Permission denied"}]}}))

    monkeypatch.setattr(hardware.subprocess, "run", run)
    return calls


@pytest.mark.skipif(os.name == "nt", reason="Linux paths")
def test_linux_disk_health_uses_sudo_only_when_the_owner_allows_it(make_policy, on_linux, monkeypatch, tmp_path):
    calls = _fake_linux_smartctl(monkeypatch, tmp_path, sudo_answers=True)
    (disk,) = hardware.get_disk_health(make_policy())["disks"]
    assert disk["assessment"] == "unknown" and "root" in disk["note"] and len(calls) == 1
    policy = make_policy(hardware={"smart_sudo": True})
    assert policy.summary()["hardware_smart_sudo"] is True
    (disk,) = hardware.get_disk_health(policy)["disks"]
    assert disk["assessment"] == "warning" and disk["reasons"] == ["pending_sectors"]
    assert calls[-1] == [str(tmp_path / "sudo"), "-n", "/usr/bin/timeout", "-k", "5", "60", str(tmp_path / "smartctl"),
                         "-j", "-a", "--", "/dev/sda"]


@pytest.mark.skipif(os.name == "nt", reason="Linux paths")
def test_linux_disk_health_says_when_the_sudo_rule_is_missing(make_policy, on_linux, monkeypatch, tmp_path):
    _fake_linux_smartctl(monkeypatch, tmp_path, sudo_answers=False)
    (disk,) = hardware.get_disk_health(make_policy(hardware={"smart_sudo": True}))["disks"]
    assert disk["assessment"] == "unknown" and "sudo rule" in disk["note"]


@pytest.fixture
def on_mac(monkeypatch):
    import plistlib

    monkeypatch.setattr(hardware, "IS_WINDOWS", False)
    monkeypatch.setattr(hardware, "IS_MAC", True)
    monkeypatch.setattr(hardware, "_mac_smartctl", lambda: None)
    info = {
        "disk0": {"MediaName": "APPLE SSD AP0512Z", "BusProtocol": "Apple Fabric", "SolidState": True, "SMARTStatus": "Verified"},
        "disk4": {"MediaName": "My Passport", "BusProtocol": "USB", "SolidState": False, "SMARTStatus": "Not Supported"},
        "disk10": {"MediaName": "Old", "BusProtocol": "SATA", "SMARTStatus": "Failing"},
    }
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[0] != hardware.DISKUTIL:
            return SimpleNamespace(stdout=json.dumps({
                "smartctl": {"exit_status": 0}, "serial_number": DISK_SERIAL, "smart_status": {"passed": True},
                "temperature": {"current": 33},
                "nvme_smart_health_information_log": {"critical_warning": 0, "percentage_used": 4, "media_errors": 0}}
                if argv[-1] == "/dev/disk0" else {"smartctl": {"exit_status": 1}}))
        data = {"WholeDisks": ["disk10", "disk0", "disk4", "../x"]} if argv[1] == "list" else info[argv[-1]]
        return SimpleNamespace(stdout=plistlib.dumps(data))

    monkeypatch.setattr(hardware.subprocess, "run", run)
    return calls


def test_mac_disk_health_without_smartmontools(policy, on_mac):
    report = hardware.get_disk_health(policy)
    assert [(d["disk"], d["assessment"]) for d in report["disks"]] == [
        ("disk0", "ok"), ("disk4", "unknown"), ("disk10", "failing")]
    assert {d["source"] for d in report["disks"]} == {"diskutil"} and report["worst"] == "failing"
    assert "smartmontools" in report["disks"][0]["note"]
    assert hardware.get_disk_health(policy, disk="disk4")["count"] == 1
    with pytest.raises(PolicyViolation, match="disk name"):
        hardware.get_disk_health(policy, disk="disk4; reboot")


def test_mac_disk_health_with_smartctl(policy, on_mac, monkeypatch):
    exe = "/opt/homebrew/sbin/smartctl"
    monkeypatch.setattr(hardware, "_mac_smartctl", lambda: exe)
    report = hardware.get_disk_health(policy)
    first, usb, _ = report["disks"]
    assert first["source"] == "smartctl" and first["model"] == "APPLE SSD AP0512Z" and first["bus"] == "Apple Fabric"
    assert (first["temperature_c"], first["wear_percent"]) == (33, 4) and DISK_SERIAL not in json.dumps(report)
    assert usb["source"] == "diskutil" and "could not read" in usb["note"]
    assert [exe, "-j", "-a", "--", "/dev/disk0"] in on_mac


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership")
def test_a_root_agent_does_not_run_a_smartctl_others_can_replace(monkeypatch, tmp_path):
    exe = tmp_path / "smartctl"
    exe.write_text("")
    exe.chmod(0o777)
    monkeypatch.setattr(hardware, "MAC_SMARTCTL_CANDIDATES", (str(exe),))
    monkeypatch.setattr(hardware.os, "geteuid", lambda: 501)
    assert hardware._mac_smartctl() == str(exe)
    monkeypatch.setattr(hardware.os, "geteuid", lambda: 0)
    assert hardware._mac_smartctl() is None


@pytest.mark.skipif(sys.platform != "darwin", reason="reads this Mac's own disks")
def test_mac_disk_health_on_a_real_mac(policy):
    report = hardware.get_disk_health(policy)
    print("smartctl:", hardware._mac_smartctl(), json.dumps(report, indent=1))
    assert hardware._mac_smartctl() and report["count"] >= 1
    assert all(d["source"] in ("smartctl", "diskutil") and d["model"] for d in report["disks"])
