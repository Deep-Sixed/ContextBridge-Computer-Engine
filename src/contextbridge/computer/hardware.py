"""Hardware and storage discovery, and opt-in device control.

Discovery (``list_hardware``, ``list_disks``, ``list_volumes``) reports what a machine has,
the way Device Manager and Disk Management do, without opening any file: a drive appears
here whether or not the file tools may read it. Whether files on it can be read is still
decided by ``filesystem.roots``; each volume says so in ``readable``.

Device control (``enable_device``, ``disable_device``) is Windows-only, off unless the
policy sets ``hardware.control: true``, and needs the ``computer:execute`` scope, because a
client that can run commands can already do the same with PowerShell.

Windows data comes from the PnP and Storage PowerShell modules, run with a fixed script and
no caller text in it (a device instance ID is passed through the environment). Linux data
comes from sysfs and ``lsblk``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path, PurePath, PureWindowsPath
from typing import Any

import psutil

from .audit import mark_started
from .policy import ComputerPolicy, PolicyViolation

IS_WINDOWS = os.name == "nt"
SYS = Path("/sys")
PROC = Path("/proc")
QUERY_TIMEOUT_SECONDS = 60
# Windows PnP and Storage queries go through CIM. The first one on a machine whose WMI providers are
# cold (a fresh CI runner, or a computer just started) can take well over a minute, so PowerShell
# queries get longer. It is still far inside the gateway's per-call timeout.
POWERSHELL_TIMEOUT_SECONDS = 120
MAX_DEVICES = 2000
MAX_VOLUMES = 128
# Linux pseudo filesystems and image mounts that are not storage the owner thinks of as a drive.
_SKIP_FSTYPES = frozenset({"squashfs", "overlay", "tmpfs", "devtmpfs", "ramfs", "nsfs", "fuse.snapfuse"})

# Device Manager's names for the setup classes Get-PnpDevice reports.
CLASS_LABELS = {
    "AudioEndpoint": "Audio inputs and outputs",
    "AudioProcessingObject": "Audio Processing Objects (APOs)",
    "Battery": "Batteries",
    "Biometric": "Biometric devices",
    "Bluetooth": "Bluetooth",
    "Camera": "Cameras",
    "CDROM": "DVD/CD-ROM drives",
    "Computer": "Computer",
    "DiskDrive": "Disk drives",
    "Display": "Display adapters",
    "Extension": "Extensions",
    "Firmware": "Firmware",
    "FloppyDisk": "Floppy disk drives",
    "HDC": "IDE ATA/ATAPI controllers",
    "HIDClass": "Human Interface Devices",
    "Image": "Imaging devices",
    "Keyboard": "Keyboards",
    "MEDIA": "Sound, video and game controllers",
    "Modem": "Modems",
    "Monitor": "Monitors",
    "Mouse": "Mice and other pointing devices",
    "MTD": "Memory technology devices",
    "Net": "Network adapters",
    "Ports": "Ports (COM & LPT)",
    "Printer": "Printers",
    "PrintQueue": "Print queues",
    "Processor": "Processors",
    "SCSIAdapter": "Storage controllers",
    "SecurityDevices": "Security devices",
    "Sensor": "Sensors",
    "SmartCardReader": "Smart card readers",
    "SoftwareComponent": "Software components",
    "SoftwareDevice": "Software devices",
    "System": "System devices",
    "USB": "Universal Serial Bus controllers",
    "USBDevice": "Universal Serial Bus devices",
    "Volume": "Storage volumes",
    "VolumeSnapshot": "Storage volume shadow copies",
    "WPD": "Portable Devices",
}
OTHER_DEVICES = "Other devices"

# Classes whose devices the machine cannot run without; disabling one is refused.
PROTECTED_CLASSES = frozenset({"Computer", "Processor", "System", "Volume", "VolumeSnapshot"})
_INSTANCE_ID = re.compile(r"^[^\x00-\x1f*?\[\]`]{1,400}$")

# PCI base class -> Device Manager category, for Linux.
_PCI_CATEGORIES = {
    0x01: "Storage controllers",
    0x02: "Network adapters",
    0x03: "Display adapters",
    0x04: "Sound, video and game controllers",
    0x05: "System devices",
    0x06: "System devices",
    0x07: "Ports (COM & LPT)",
    0x08: "System devices",
    0x09: "Human Interface Devices",
    0x0B: "Processors",
    0x0C: "System devices",
    0x0D: "Network adapters",
    0x10: "Security devices",
    0x11: "System devices",
    0x12: "System devices",
    0x13: "System devices",
}
# PCI classes that should have a driver; one without is reported as a problem.
_PCI_NEEDS_DRIVER = frozenset({0x01, 0x02, 0x03, 0x04, 0x0C, 0x0D})


class HardwareError(RuntimeError):
    """The hardware query or change could not be done; the message says why."""


# --------------------------------------------------------------------------------------- PowerShell


_PS_PRELUDE = (
    "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; "
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
)


def _powershell_exe() -> str:
    """Windows PowerShell at its fixed place under %SystemRoot%, not whatever PATH finds first.

    The agent may run with a minimal PATH (a service account, a scheduled task), and a
    ``powershell.exe`` earlier on PATH must not be run in its place.
    """
    root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
    exe = Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if exe.is_file():
        return str(exe)
    return shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"


def _powershell(policy: ComputerPolicy, script: str, extra_env: dict[str, str] | None = None) -> Any:
    """Run a fixed PowerShell script and parse the JSON it prints."""
    exe = _powershell_exe()
    env = policy.child_env()
    env.update(extra_env or {})
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _PS_PRELUDE + script],
            capture_output=True, timeout=POWERSHELL_TIMEOUT_SECONDS, env=env, creationflags=flags, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise HardwareError(f"the hardware query did not finish within {POWERSHELL_TIMEOUT_SECONDS} seconds") from exc
    except OSError as exc:
        raise HardwareError(f"could not start PowerShell: {exc}") from exc
    out = proc.stdout.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip() or out
        raise HardwareError(_first_error_line(err) or f"PowerShell exited with {proc.returncode}")
    if not out:
        return []
    try:
        return json.loads(out)
    except ValueError as exc:
        raise HardwareError("PowerShell returned output that is not JSON") from exc


def _first_error_line(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith(("At line:", "+ ", "At ")):
            return line[:500]
    return ""


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# ------------------------------------------------------------------------------------- list_hardware


_WIN_HARDWARE = r"""
$devs = if ($env:CB_HW_ABSENT -eq '1') { Get-PnpDevice } else { Get-PnpDevice -PresentOnly }
$out = foreach ($d in $devs) {
  [pscustomobject]@{
    class = [string]$d.Class; name = [string]$d.FriendlyName; status = [string]$d.Status;
    problem = [string]$d.Problem; present = [bool]$d.Present; manufacturer = [string]$d.Manufacturer;
    instance_id = [string]$d.InstanceId
  }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""


def _windows_devices(policy: ComputerPolicy, include_absent: bool) -> list[dict[str, Any]]:
    rows = _as_list(_powershell(policy, _WIN_HARDWARE, {"CB_HW_ABSENT": "1" if include_absent else "0"}))
    devices = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        cls = row.get("class") or ""
        problem = row.get("problem") or ""
        status = row.get("status") or "Unknown"
        devices.append({
            "category": CLASS_LABELS.get(cls, OTHER_DEVICES if not cls else cls),
            "class": cls or None,
            "name": row.get("name") or row.get("instance_id") or "Unknown device",
            "status": status,
            "problem": None if problem in ("", "CM_PROB_NONE", "0") else problem,
            "present": row.get("present", True),
            "manufacturer": row.get("manufacturer") or None,
            "instance_id": row.get("instance_id"),
        })
    return devices


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _driver(dev: Path) -> str | None:
    link = dev / "driver"
    try:
        return os.readlink(link).rsplit("/", 1)[-1] if link.is_symlink() else None
    except OSError:
        return None


def _lspci_names() -> dict[str, tuple[str, str]]:
    """slot -> (vendor, device) names from ``lspci -Dmm``, when lspci is installed."""
    exe = shutil.which("lspci")
    if not exe:
        return {}
    try:
        out = subprocess.run([exe, "-Dmm"], capture_output=True, text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    names: dict[str, tuple[str, str]] = {}
    for line in out.splitlines():
        fields = re.findall(r'"([^"]*)"|(\S+)', line)
        values = [a or b for a, b in fields]
        if len(values) >= 4:
            names[values[0]] = (values[2], values[3])
    return names


def _linux_devices() -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    names = _lspci_names()
    pci = SYS / "bus" / "pci" / "devices"
    for dev in sorted(pci.iterdir()) if pci.is_dir() else []:
        try:
            code = int(_read(dev / "class") or "0", 16)
        except ValueError:
            code = 0
        base, sub = code >> 16, (code >> 8) & 0xFF
        category = _PCI_CATEGORIES.get(base, OTHER_DEVICES)
        if base == 0x0C and sub == 0x03:
            category = "Universal Serial Bus controllers"
        driver = _driver(dev)
        vendor, model = names.get(dev.name, (None, None))
        ids = f"{(_read(dev / 'vendor') or '')[2:]}:{(_read(dev / 'device') or '')[2:]}"
        missing = driver is None and base in _PCI_NEEDS_DRIVER
        devices.append({
            "category": category, "class": f"pci:{code:06x}",
            "name": model or f"PCI device {ids}", "status": "Error" if missing else "OK",
            "problem": "no driver bound" if missing else None, "present": True,
            "manufacturer": vendor, "instance_id": f"pci/{dev.name}", "driver": driver,
        })
    usb = SYS / "bus" / "usb" / "devices"
    for dev in sorted(usb.iterdir()) if usb.is_dir() else []:
        vid = _read(dev / "idVendor")
        if not vid or ":" in dev.name:
            continue  # interfaces, not devices
        pid = _read(dev / "idProduct") or "????"
        hub = (_read(dev / "bDeviceClass") or "") == "09"
        devices.append({
            "category": "Universal Serial Bus controllers" if hub else "Universal Serial Bus devices",
            "class": "usb", "name": _read(dev / "product") or f"USB device {vid}:{pid}", "status": "OK",
            "problem": None, "present": True, "manufacturer": _read(dev / "manufacturer"),
            "instance_id": f"usb/{dev.name}", "driver": _driver(dev),
        })
    block = SYS / "block"
    for dev in sorted(block.iterdir()) if block.is_dir() else []:
        if dev.name.startswith(("loop", "ram", "zram", "dm-", "md", "sr")):
            continue
        model = _read(dev / "device" / "model")
        devices.append({
            "category": "Disk drives", "class": "block", "name": model or dev.name, "status": "OK",
            "problem": None, "present": True, "manufacturer": _read(dev / "device" / "vendor"),
            "instance_id": f"block/{dev.name}", "driver": None,
        })
    net = SYS / "class" / "net"
    for dev in sorted(net.iterdir()) if net.is_dir() else []:
        if dev.name == "lo" or (dev / "device").exists():
            continue  # physical adapters are already listed by their bus
        devices.append({
            "category": "Network adapters", "class": "net", "name": dev.name, "status": "OK",
            "problem": None, "present": True, "manufacturer": None,
            "instance_id": f"net/{dev.name}", "driver": None,
        })
    cpus = [line.split(":", 1)[1].strip() for line in (_read(PROC / "cpuinfo") or "").splitlines()
            if line.startswith("model name")]
    for i, model in enumerate(cpus):
        devices.append({
            "category": "Processors", "class": "cpu", "name": model, "status": "OK", "problem": None,
            "present": True, "manufacturer": None, "instance_id": f"cpu/{i}", "driver": None,
        })
    return devices


def list_hardware(
    policy: ComputerPolicy, category: str | None = None, problems_only: bool = False, include_absent: bool = False,
) -> dict[str, Any]:
    """Every device the OS knows, grouped into Device Manager's categories."""
    if not policy.hardware_discover:
        raise PolicyViolation("hardware discovery is disabled on this computer (hardware.discover)")
    mark_started()
    devices = _windows_devices(policy, include_absent) if IS_WINDOWS else _linux_devices()
    total = len(devices)
    problems = [d for d in devices if d["problem"]]
    if category:
        wanted = category.strip().lower()
        devices = [d for d in devices if wanted in (d["category"].lower(), (d["class"] or "").lower())]
    if problems_only:
        devices = [d for d in devices if d["problem"]]
    truncated = len(devices) > MAX_DEVICES
    devices = devices[:MAX_DEVICES]
    groups: dict[str, list[dict[str, Any]]] = {}
    for d in sorted(devices, key=lambda d: (d["category"].lower(), d["name"].lower())):
        groups.setdefault(d["category"], []).append(d)
    return {
        "categories": [{"category": name, "count": len(items), "devices": items} for name, items in groups.items()],
        "count": len(devices),
        "total_devices": total,
        "problem_devices": [
            {k: d[k] for k in ("category", "name", "status", "problem", "instance_id")} for d in problems
        ],
        "truncated": truncated,
    }


# ----------------------------------------------------------------------------------------- list_disks


_WIN_DISKS = r"""
$media = @{}
try { Get-PhysicalDisk | ForEach-Object { $media[[string]$_.DeviceId] = [string]$_.MediaType } } catch {}
$parts = @(Get-Partition -ErrorAction SilentlyContinue)
$out = foreach ($d in (Get-Disk | Sort-Object Number)) {
  $p = foreach ($x in ($parts | Where-Object DiskNumber -eq $d.Number | Sort-Object PartitionNumber)) {
    $letter = if ([string]$x.DriveLetter -match '^[A-Za-z]$') { [string]$x.DriveLetter + ':' } else { $null }
    [pscustomobject]@{ number = [int]$x.PartitionNumber; mount = $letter; type = [string]$x.Type;
      size_bytes = [int64]$x.Size; is_boot = [bool]$x.IsBoot; is_system = [bool]$x.IsSystem }
  }
  [pscustomobject]@{
    number = [int]$d.Number; model = [string]$d.FriendlyName; bus = [string]$d.BusType;
    media_type = $media[[string]$d.Number]; size_bytes = [int64]$d.Size;
    partition_style = [string]$d.PartitionStyle; status = [string]$d.OperationalStatus;
    health = [string]$d.HealthStatus; is_offline = [bool]$d.IsOffline; is_read_only = [bool]$d.IsReadOnly;
    is_boot = [bool]$d.IsBoot; is_system = [bool]$d.IsSystem; partitions = @($p)
  }
}
ConvertTo-Json -InputObject @($out) -Depth 5 -Compress
"""


def _windows_disks(policy: ComputerPolicy) -> list[dict[str, Any]]:
    disks = []
    for row in _as_list(_powershell(policy, _WIN_DISKS)):
        if not isinstance(row, dict):
            continue
        row["name"] = f"Disk {row.get('number')}"
        row["partitions"] = [p for p in _as_list(row.get("partitions")) if isinstance(p, dict)]
        if row.get("media_type") in ("", "Unspecified"):
            row["media_type"] = None
        disks.append(row)
    return disks


def _linux_disks() -> list[dict[str, Any]]:
    exe = shutil.which("lsblk")
    if not exe:
        raise HardwareError("lsblk is not installed")
    cols = "NAME,PATH,TYPE,SIZE,MODEL,TRAN,ROTA,RM,RO,PTTYPE,FSTYPE,LABEL,MOUNTPOINT"
    try:
        proc = subprocess.run([exe, "-J", "-b", "-o", cols], capture_output=True, text=True,
                              timeout=QUERY_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise HardwareError(f"lsblk failed: {exc}") from exc
    if proc.returncode != 0:
        raise HardwareError(f"lsblk failed: {proc.stderr.strip()[:300]}")
    try:
        tree = json.loads(proc.stdout).get("blockdevices") or []
    except (ValueError, AttributeError) as exc:
        raise HardwareError("lsblk returned output that is not JSON") from exc
    return [_linux_disk(d) for d in tree if isinstance(d, dict) and d.get("type") == "disk"]


def _flag(value: Any) -> bool:
    return value in (True, 1, "1", "true")


def _linux_disk(d: dict[str, Any]) -> dict[str, Any]:
    parts = []
    for i, p in enumerate(d.get("children") or [], start=1):
        mounts = [p.get("mountpoint")] + [c.get("mountpoint") for c in p.get("children") or []]
        parts.append({
            "number": i, "name": p.get("name"), "mount": next((m for m in mounts if m), None),
            "type": p.get("type"), "filesystem": p.get("fstype"), "label": p.get("label"),
            "size_bytes": int(p.get("size") or 0),
        })
    rota = d.get("rota")
    return {
        "name": d.get("name"), "path": d.get("path"), "model": (d.get("model") or "").strip() or None,
        "bus": (d.get("tran") or None), "media_type": None if rota is None else ("HDD" if _flag(rota) else "SSD"),
        "size_bytes": int(d.get("size") or 0), "partition_style": (d.get("pttype") or "RAW").upper(),
        "status": "Online", "health": None, "removable": _flag(d.get("rm")), "is_read_only": _flag(d.get("ro")),
        "filesystem": d.get("fstype"), "mount": d.get("mountpoint"), "partitions": parts,
    }


def list_disks(policy: ComputerPolicy) -> dict[str, Any]:
    """Physical disks with their partitions, including disks with no drive letter or mount."""
    if not policy.hardware_discover:
        raise PolicyViolation("hardware discovery is disabled on this computer (hardware.discover)")
    mark_started()
    disks = _windows_disks(policy) if IS_WINDOWS else _linux_disks()
    unmounted = [
        d["name"] for d in disks
        if not d.get("mount") and not any(p.get("mount") for p in d["partitions"])
    ]
    return {
        "disks": disks,
        "count": len(disks),
        "total_bytes": sum(int(d.get("size_bytes") or 0) for d in disks),
        "disks_without_mounted_volume": unmounted,
    }


# --------------------------------------------------------------------------------------- list_volumes


_WIN_VOLUMES = r"""
$out = foreach ($v in (Get-Volume | Sort-Object DriveLetter)) {
  $letter = if ([string]$v.DriveLetter -match '^[A-Za-z]$') { [string]$v.DriveLetter + ':\' } else { $null }
  [pscustomobject]@{
    mount = $letter; label = [string]$v.FileSystemLabel; filesystem = [string]$v.FileSystemType;
    drive_type = [string]$v.DriveType; health = [string]$v.HealthStatus; status = [string]$v.OperationalStatus;
    size_bytes = [int64]$v.Size; free_bytes = [int64]$v.SizeRemaining
  }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""


def _mount_of(path: PurePath, mounts: list[str], windows: bool) -> str | None:
    """The longest mount point containing ``path``."""
    text = str(path)
    if windows:
        text = text.lower()
    best = None
    for m in mounts:
        key = m.lower() if windows else m
        sep = "\\" if windows else "/"
        contains = text == key.rstrip(sep) or text.startswith(key if key.endswith(sep) else key + sep)
        if contains and (best is None or len(m) > len(best)):
            best = m
    return best


def readable_mounts(policy: ComputerPolicy, mounts: list[str]) -> dict[str, list[str]]:
    """mount point -> the policy's readable roots that lie on it."""
    result: dict[str, list[str]] = {}
    for root in policy.roots:
        path = PureWindowsPath(root) if policy.windows else root
        mount = _mount_of(path, mounts, policy.windows)
        if mount is not None:
            result.setdefault(mount, []).append(str(root))
    return result


def mounted_volumes() -> list[dict[str, Any]]:
    """Mounted storage volumes, cross-platform, from psutil (no PowerShell)."""
    volumes = []
    try:
        parts = psutil.disk_partitions(all=False)
    except OSError:
        parts = []
    for p in parts:
        if p.fstype in _SKIP_FSTYPES or p.device.startswith("/dev/loop"):
            continue
        try:
            usage = shutil.disk_usage(p.mountpoint)
        except OSError:
            continue  # an empty card reader or optical drive
        volumes.append({
            "mount": p.mountpoint, "device": p.device, "filesystem": p.fstype or None,
            "size_bytes": usage.total, "free_bytes": usage.free,
        })
        if len(volumes) >= MAX_VOLUMES:
            break
    return volumes


def list_volumes(policy: ComputerPolicy) -> dict[str, Any]:
    """Mounted volumes with capacity, and whether the file tools may read anything on each."""
    if not policy.hardware_discover:
        raise PolicyViolation("hardware discovery is disabled on this computer (hardware.discover)")
    mark_started()
    if IS_WINDOWS:
        volumes = [v for v in _as_list(_powershell(policy, _WIN_VOLUMES)) if isinstance(v, dict)]
        for v in volumes:
            for key in ("label", "filesystem"):
                v[key] = v.get(key) or None
    else:
        volumes = mounted_volumes()
    readable = readable_mounts(policy, [v["mount"] for v in volumes if v.get("mount")])
    for v in volumes:
        roots = readable.get(v.get("mount") or "", [])
        v["readable"] = bool(roots)
        v["readable_roots"] = roots
    return {"volumes": volumes[:MAX_VOLUMES], "count": len(volumes)}


# ------------------------------------------------------------------------------------ device control


_WIN_SET_DEVICE = r"""
$id = $env:CB_HW_INSTANCE_ID
$d = Get-PnpDevice -InstanceId $id
if (@($d).Count -ne 1) { throw "no single device has instance ID $id" }
if ((($env:CB_HW_PROTECTED -split ',') -contains [string]$d.Class)) { throw "refusing to change a $($d.Class) device" }
if ($env:CB_HW_ACTION -eq 'enable') { Enable-PnpDevice -InstanceId $id -Confirm:$false }
else { Disable-PnpDevice -InstanceId $id -Confirm:$false }
$a = Get-PnpDevice -InstanceId $id
ConvertTo-Json -Compress -InputObject ([pscustomobject]@{
  class = [string]$a.Class; name = [string]$a.FriendlyName; status = [string]$a.Status;
  problem = [string]$a.Problem; before = [string]$d.Status; instance_id = [string]$a.InstanceId })
"""


def set_device_enabled(policy: ComputerPolicy, instance_id: str, enabled: bool) -> dict[str, Any]:
    """Enable or disable one device by its exact instance ID (from list_hardware)."""
    if not policy.hardware_control:
        raise PolicyViolation("hardware control is disabled on this computer (hardware.control)")
    if not _INSTANCE_ID.match(instance_id or ""):
        raise HardwareError("instance_id must be one exact device instance ID from list_hardware (no wildcards)")
    if not IS_WINDOWS:
        raise HardwareError("enabling and disabling devices is implemented on Windows only")
    mark_started()
    result = _powershell(policy, _WIN_SET_DEVICE, {
        "CB_HW_INSTANCE_ID": instance_id,
        "CB_HW_ACTION": "enable" if enabled else "disable",
        "CB_HW_PROTECTED": ",".join(sorted(PROTECTED_CLASSES)),
    })
    if not isinstance(result, dict):
        raise HardwareError("PowerShell did not report the device's new state")
    problem = result.get("problem") or ""
    cls = result.get("class") or ""
    return {
        "instance_id": result.get("instance_id") or instance_id,
        "name": result.get("name"),
        "category": CLASS_LABELS.get(cls, OTHER_DEVICES if not cls else cls),
        "status_before": result.get("before"),
        "status": result.get("status"),
        "problem": None if problem in ("", "CM_PROB_NONE", "0") else problem,
        "enabled": enabled,
    }
