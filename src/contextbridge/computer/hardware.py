"""Hardware and storage discovery, and opt-in device control.

Discovery (``list_hardware``, ``list_disks``, ``list_volumes``) reports what a machine has,
the way Device Manager and Disk Management do, without opening any file: a drive appears
here whether or not the file tools may read it. Whether files on it can be read is still
decided by ``filesystem.roots``; each volume says so in ``readable``.

Device control (``enable_device``, ``disable_device``) is Windows and Linux (PCI and USB), off unless the
policy sets ``hardware.control: true``, and needs the ``computer:execute`` scope, because a
client that can run commands can already do the same with PowerShell.

Windows data comes from the PnP and Storage PowerShell modules, run with a fixed script and
no caller text in it (a device instance ID is passed through the environment). Linux data
comes from sysfs and ``lsblk``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePath, PureWindowsPath
from typing import Any
from xml.parsers.expat import ExpatError

import psutil

from .audit import mark_started
from .policy import ComputerPolicy, PolicyViolation

IS_WINDOWS = os.name == "nt"
IS_MAC = sys.platform == "darwin"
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


# The trap prints an error's own text. Left to itself, Windows PowerShell wraps it at the console's
# width, and the first line alone loses the rest, such as the ID a message is about.
_PS_PRELUDE = (
    "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; "
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "trap { [Console]::Error.WriteLine($_.Exception.Message); exit 1 } "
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
$vols = @{}
try { Get-Volume | ForEach-Object { $vols[[string]$_.Path] = [string]$_.FileSystemType } } catch {}
$vss = $null
try { $vss = [string](Get-Service -Name VSS).StartType } catch {}
$shell = $null
try { $shell = New-Object -ComObject Shell.Application } catch {}
$out = foreach ($d in (Get-Disk | Sort-Object Number)) {
  $p = foreach ($x in ($parts | Where-Object DiskNumber -eq $d.Number | Sort-Object PartitionNumber)) {
    $letter = if ([string]$x.DriveLetter -match '^[A-Za-z]$') { [string]$x.DriveLetter + ':' } else { $null }
    $fs = $null
    foreach ($a in @($x.AccessPaths)) { if ($a -and $vols.ContainsKey([string]$a)) { $fs = $vols[[string]$a] } }
    $bl = $null
    if ($letter -and $shell) {
      try { $bl = $shell.NameSpace($letter).Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}
    }
    [pscustomobject]@{ filesystem = $fs; bitlocker = $bl; number = [int]$x.PartitionNumber; mount = $letter; type = [string]$x.Type;
      size_bytes = [int64]$x.Size; is_boot = [bool]$x.IsBoot; is_system = [bool]$x.IsSystem }
  }
  [pscustomobject]@{
    number = [int]$d.Number; model = [string]$d.FriendlyName; bus = [string]$d.BusType;
    media_type = $media[[string]$d.Number]; size_bytes = [int64]$d.Size;
    partition_style = [string]$d.PartitionStyle; status = [string]$d.OperationalStatus;
    health = [string]$d.HealthStatus; is_offline = [bool]$d.IsOffline; is_read_only = [bool]$d.IsReadOnly;
    is_boot = [bool]$d.IsBoot; is_system = [bool]$d.IsSystem; partitions = @($p);
    raw_serial = [string]$d.SerialNumber; raw_unique_id = [string]$d.UniqueId;
    raw_unique_id_format = [string]$d.UniqueIdFormat; raw_guid = [string]$d.Guid;
    raw_signature = [string]$d.Signature; vss = $vss
  }
}
ConvertTo-Json -InputObject @($out) -Depth 5 -Compress
"""


# A disk's identity. The raw serial number, WWN and partition-table ID never leave this module: they are
# hashed with a key that belongs to this OS installation (as machine-id(5) asks of anything derived from it),
# so an ID is stable here, cannot be matched against another machine, and is not a serial number to look up.

IDENTITY_UNIQUE = "unique"
IDENTITY_AMBIGUOUS = "ambiguous"
IDENTITY_UNAVAILABLE = "unavailable"
_PLACEHOLDER_SERIALS = ("0123456789abcdefghij", "1234567890abcdefghij", "12345678901234567890")
_WIN_GLOBAL_ID_FORMATS = frozenset({"eui64", "fcph name", "2", "3"})


def _machine_key() -> bytes | None:
    """The secret disk IDs are keyed with, or None when this installation has none."""
    if IS_WINDOWS:
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                value = str(winreg.QueryValueEx(key, "MachineGuid")[0])
        except (ImportError, OSError):
            return None
        value = value.strip().strip("{}").replace("-", "").lower()
    else:
        value = (_read(Path("/etc/machine-id")) or _read(Path("/var/lib/dbus/machine-id")) or "").strip().lower()
    return value.encode() if re.fullmatch(r"[0-9a-f]{32}", value) and value.strip("0") else None


def _usable_serial(value: Any) -> str | None:
    """A serial number or WWN in compared form, or None for a blank or placeholder one."""
    text = re.sub(r"[^0-9a-z]", "", str(value or "").lower())
    if len(text) < 4 or len(set(text)) == 1 or any(p.startswith(text) for p in _PLACEHOLDER_SERIALS):
        return None
    return text


def _opaque(key: bytes, kind: str, value: str) -> str:
    digest = hmac.new(key, f"contextbridge {kind} v1\0{value}".encode(), hashlib.sha256).hexdigest()
    return f"{kind}_{digest[:24]}"


def _identify(disks: list[tuple[dict[str, Any], str | None, str | None]]) -> list[str]:
    """Set ``disk_id``, ``identity``, ``identity_reason`` and ``table_id`` on each ``(disk, hardware ID,
    partition-table ID)``, and return the names of the disks that cannot be told apart safely.

    Two disks with one hardware ID (cloned USB adapters, a disk seen over two paths) both get no ID.
    """
    key = _machine_key()
    ids = [hardware_id for _, hardware_id, _ in disks]
    unsafe = []
    for disk, hardware_id, table in disks:
        reason = None
        if hardware_id is None:
            identity, reason = IDENTITY_UNAVAILABLE, "no_hardware_id"
        elif ids.count(hardware_id) > 1:
            identity, reason = IDENTITY_AMBIGUOUS, "duplicate_hardware_id"
        elif key is None:
            identity, reason = IDENTITY_UNAVAILABLE, "no_machine_key"
        else:
            identity = IDENTITY_UNIQUE
        disk["disk_id"] = _opaque(key, "disk", hardware_id) if identity == IDENTITY_UNIQUE else None
        disk["identity"] = identity
        disk["identity_reason"] = reason
        disk["table_id"] = _opaque(key, "table", table) if key and table else None
        if reason:
            unsafe.append(disk["name"])
    return unsafe


# System.Volume.BitLockerProtection, which the shell answers without administrator rights.
_BITLOCKER = {
    1: ("bitlocker", "unlocked"), 2: ("none", None), 3: ("bitlocker", "encrypting"), 4: ("bitlocker", "decrypting"),
    5: ("bitlocker", "suspended"), 6: ("bitlocker", "locked"),
}


def _windows_partition(p: dict[str, Any], vss: str | None) -> dict[str, Any]:
    fs = p.get("filesystem") or None
    p["filesystem"] = None if fs == "Unknown" else fs
    p["encryption"], p["encryption_state"] = _BITLOCKER.get(p.pop("bitlocker", None), ("unknown", None))
    support, method = "unknown", None
    if p["filesystem"] in ("NTFS", "ReFS"):
        # Demand start is normal: Windows starts VSS when a snapshot is asked for.
        if vss == "Disabled":
            support = "no"
        elif vss:
            support, method = "yes", "vss"
    elif p["filesystem"]:
        support = "no"
    p["snapshot_support"], p["snapshot_method"] = support, method
    return p


def _windows_disks(policy: ComputerPolicy) -> tuple[list[dict[str, Any]], list[str]]:
    found = []
    for row in _as_list(_powershell(policy, _WIN_DISKS)):
        if not isinstance(row, dict):
            continue
        row["name"] = f"Disk {row.get('number')}"
        vss = row.pop("vss", None)
        row["partitions"] = [_windows_partition(p, vss) for p in _as_list(row.get("partitions")) if isinstance(p, dict)]
        if row.get("media_type") in ("", "Unspecified"):
            row["media_type"] = None
        roles = [role for role in ("boot", "system") if row.get(f"is_{role}")]
        row["in_use_by"] = roles
        row["system_disk"] = bool(roles)
        raw = {k: row.pop(k, None) for k in
               ("raw_serial", "raw_unique_id", "raw_unique_id_format", "raw_guid", "raw_signature")}
        hardware_id = _usable_serial(raw["raw_serial"])
        # Other formats are made up by the driver, often from the port the disk is plugged into.
        if hardware_id is None and str(raw["raw_unique_id_format"]).lower() in _WIN_GLOBAL_ID_FORMATS:
            hardware_id = _usable_serial(raw["raw_unique_id"])
        table = str(raw["raw_guid"] or "").strip("{}").lower()
        if not table and str(raw["raw_signature"] or "0") != "0":
            table = str(raw["raw_signature"])
        found.append((row, hardware_id, table or None))
    return [row for row, _, _ in found], _identify(found)


_LSBLK_COLUMNS = "NAME,PATH,TYPE,SIZE,MODEL,TRAN,ROTA,RM,RO,PTTYPE,FSTYPE,LABEL,"
_LSBLK_IDENTITY = "KNAME,UUID,PTUUID,WWN,SERIAL,"
MAX_STORAGE_DEPTH = 8


def _linux_disks() -> tuple[list[dict[str, Any]], list[str]]:
    exe = shutil.which("lsblk")
    if not exe:
        raise HardwareError("lsblk is not installed")
    # MOUNTPOINTS (util-linux 2.37+) lists every place a device is mounted; MOUNTPOINT shows only one,
    # which hides "/" on a WSL root disk that is also mounted at /mnt/wslg/distro. Older lsblk refuses
    # the column, so fall back to MOUNTPOINT there, and then to the columns every lsblk has.
    for columns in (_LSBLK_COLUMNS + _LSBLK_IDENTITY + "MOUNTPOINTS", _LSBLK_COLUMNS + _LSBLK_IDENTITY + "MOUNTPOINT",
                    _LSBLK_COLUMNS + "MOUNTPOINT"):
        try:
            proc = subprocess.run([exe, "-J", "-b", "-o", columns], capture_output=True, text=True,
                                  timeout=QUERY_TIMEOUT_SECONDS, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise HardwareError(f"lsblk failed: {exc}") from exc
        if proc.returncode == 0:
            break
    else:
        raise HardwareError(f"lsblk failed: {proc.stderr.strip()[:300]}")
    try:
        tree = json.loads(proc.stdout).get("blockdevices") or []
    except (ValueError, AttributeError) as exc:
        raise HardwareError("lsblk returned output that is not JSON") from exc
    storage = _Storage([d for d in tree if isinstance(d, dict)])
    found = []
    for d in storage.roots:
        if d.get("type") == "disk":
            hardware_id = _usable_serial(d.get("serial")) or _usable_serial(d.get("wwn"))
            found.append((_linux_disk(d, storage), hardware_id, str(d.get("ptuuid") or "").lower() or None))
    return [disk for disk, _, _ in found], _identify(found)


def _flag(value: Any) -> bool:
    return value in (True, 1, "1", "true")


def _mounts(d: dict[str, Any]) -> list[str]:
    """Every mount point lsblk gave for one device, from MOUNTPOINTS or the older MOUNTPOINT."""
    raw = d.get("mountpoints")
    if raw is None:
        raw = [d.get("mountpoint")]
    found = []
    for m in raw if isinstance(raw, list) else [raw]:
        if isinstance(m, str) and m and m not in found:
            found.append(m)
    return found


def _primary_mount(mounts: list[str]) -> str | None:
    """The mount to show first: the root when the device holds it, else the first one listed."""
    if "/" in mounts:
        return "/"
    return mounts[0] if mounts else None


# Models and kernel names of disks a hypervisor provides. The kernel marks most of them rotational,
# so media_type says HDD; the disk is flagged virtual so that is not read as a spinning drive.
_VIRTUAL_MODELS = ("virtual disk", "qemu harddisk", "vbox harddisk", "vmware virtual", "virtual hd")
_VIRTUAL_NAME_PREFIXES = ("vd", "xvd")


def _is_virtual_disk(name: str | None, model: str | None) -> bool:
    if (model or "").strip().lower().startswith(_VIRTUAL_MODELS):
        return True
    return bool(name) and name.startswith(_VIRTUAL_NAME_PREFIXES)


class _Storage:
    """What lsblk reported, as a graph: an array or a volume group sits on several disks, and lsblk may
    print it under only one of them, so each device's children are completed from sysfs ``holders``."""

    def __init__(self, roots: list[dict[str, Any]]) -> None:
        self.roots = roots
        self._by_name: dict[str, dict[str, Any]] = {}
        self._btrfs: dict[str, list[str]] = {}
        stack = list(roots)
        while stack:
            d = stack.pop()
            name = self.kname(d)
            children = [c for c in d.get("children") or [] if isinstance(c, dict)]
            if name not in self._by_name or children:
                self._by_name[name] = d
            if d.get("fstype") == "btrfs" and d.get("uuid"):
                self._btrfs.setdefault(d["uuid"], []).extend(_mounts(d))
            stack.extend(children)

    @staticmethod
    def kname(d: dict[str, Any]) -> str:
        return str(d.get("kname") or d.get("name") or "")

    def children(self, d: dict[str, Any]) -> list[dict[str, Any]]:
        d = self._by_name.get(self.kname(d), d)
        found = [c for c in d.get("children") or [] if isinstance(c, dict)]
        names = {self.kname(c) for c in found}
        try:
            holders = sorted(p.name for p in (SYS / "class" / "block" / self.kname(d) / "holders").iterdir())
        except OSError:
            holders = []
        return found + [self._by_name[h] for h in holders if h in self._by_name and h not in names]

    def below(self, d: dict[str, Any], depth: int = 0) -> list[dict[str, Any]]:
        """``d`` and everything built on it, each device once."""
        found = {self.kname(d): d}
        if depth < MAX_STORAGE_DEPTH:
            for child in self.children(d):
                for x in self.below(child, depth + 1):
                    found.setdefault(self.kname(x), x)
        return list(found.values())

    def mounts(self, d: dict[str, Any]) -> list[str]:
        return list(dict.fromkeys(m for x in self.below(d) for m in _mounts(x)))

    def use(self, d: dict[str, Any]) -> tuple[list[str], bool | None]:
        """What depends on this disk, and whether the running system does (None: cannot tell)."""
        roles, unresolved = set(), False
        for x in self.below(d):
            kind, fs = str(x.get("type") or ""), str(x.get("fstype") or "")
            mounts = _mounts(x)
            if fs == "btrfs":  # each member of a multi-device file system holds part of it
                mounts = mounts + self._btrfs.get(x.get("uuid") or "", [])
            for m in mounts:
                roles.add(_MOUNT_ROLES.get(m, "mounted"))
            for role, matches in (("raid", kind.startswith("raid") or fs.endswith("_raid_member")),
                                  ("lvm", kind == "lvm" or fs == "LVM2_member"), ("zfs", fs == "zfs_member")):
                if matches:
                    roles.add(role)
            if fs == "zfs_member" or (fs in _CONTAINER_FSTYPES and fs != "crypto_LUKS" and not self.children(x)):
                unresolved = True  # what is on the pool, group or array is not visible from here
        system = True if roles & _SYSTEM_ROLES else (None if unresolved else False)
        return sorted(roles), system


_MOUNT_ROLES = {"/": "root", "/usr": "root", "/var": "root", "/boot": "boot", "/boot/efi": "efi", "/efi": "efi",
                "[SWAP]": "swap"}
_SYSTEM_ROLES = frozenset({"root", "boot", "efi", "swap"})
_CONTAINER_FSTYPES = frozenset({"LVM2_member", "crypto_LUKS", "linux_raid_member", "isw_raid_member", "ddf_raid_member"})


def _linux_encryption(d: dict[str, Any], storage: _Storage, outer: str | None) -> tuple[str, str | None]:
    """Encryption of one device. ``outer`` is the encryption it sits inside, if any."""
    fs = d.get("fstype")
    if fs in ("crypto_LUKS", "BitLocker"):
        opened = any(c.get("type") == "crypt" for c in storage.children(d))
        return ("luks" if fs == "crypto_LUKS" else "bitlocker"), ("unlocked" if opened else "locked")
    if outer or d.get("type") == "crypt":
        return outer or "dm-crypt", "unlocked"
    return ("none" if fs else "unknown"), None


def _linux_snapshot(d: dict[str, Any], on_lvm: bool) -> tuple[str | None, str | None]:
    """Whether a mounted file system can be frozen in a snapshot; None for a device that holds none."""
    fs = d.get("fstype")
    if not fs:
        return "unknown", None
    if fs in _CONTAINER_FSTYPES or fs in ("swap", "BitLocker"):
        return None, None
    if fs in ("btrfs", "zfs_member"):
        return "yes", "zfs" if fs == "zfs_member" else "btrfs"
    # LVM needs free space in the volume group (or a thin pool), which only root can read.
    return ("conditional", "lvm") if on_lvm else ("no", None)


def _partition_number(d: dict[str, Any]) -> int | None:
    """The number in the partition table; None for a device that is not a partition."""
    if d.get("type") != "part":
        return None
    name = _Storage.kname(d)
    raw = _read(SYS / "class" / "block" / name / "partition") or ""
    if not raw.isdigit():
        match = re.search(r"(?:\dp|[a-z])(\d+)$", name)
        raw = match.group(1) if match else ""
    return int(raw) if raw else None


def _linux_volume(d: dict[str, Any], storage: _Storage, outer: str | None = None, on_lvm: bool = False,
                  depth: int = 0) -> dict[str, Any]:
    """One partition, or one device built on it, with whatever is built on that in ``volumes``."""
    mounts = storage.mounts(d)
    on_lvm = on_lvm or d.get("type") == "lvm"
    encryption, state = _linux_encryption(d, storage, outer)
    support, method = _linux_snapshot(d, on_lvm)
    inside = encryption if encryption not in ("none", "unknown") else None
    children = storage.children(d) if depth < MAX_STORAGE_DEPTH else []
    return {
        "name": d.get("name"), "mount": _primary_mount(mounts), "mounts": mounts,
        "type": d.get("type"), "filesystem": d.get("fstype"), "label": d.get("label"),
        "size_bytes": int(d.get("size") or 0), "encryption": encryption, "encryption_state": state,
        "snapshot_support": support, "snapshot_method": method,
        "volumes": [_linux_volume(c, storage, inside, on_lvm, depth + 1) for c in children],
    }


def _linux_disk(d: dict[str, Any], storage: _Storage) -> dict[str, Any]:
    children = storage.children(d)
    parts = [{"number": _partition_number(p), **_linux_volume(p, storage)} for p in children]
    rota = d.get("rota")
    model = (d.get("model") or "").strip() or None
    mounts = _mounts(d)
    disk = {
        "name": d.get("name"), "path": d.get("path"), "model": model,
        "bus": (d.get("tran") or None), "media_type": None if rota is None else ("HDD" if _flag(rota) else "SSD"),
        "size_bytes": int(d.get("size") or 0), "partition_style": (d.get("pttype") or "RAW").upper(),
        "status": "Online", "health": None, "removable": _flag(d.get("rm")), "is_read_only": _flag(d.get("ro")),
        "filesystem": d.get("fstype"), "mount": _primary_mount(mounts), "mounts": mounts, "partitions": parts,
        "virtual": _is_virtual_disk(d.get("name"), model),
    }
    disk["in_use_by"], disk["system_disk"] = storage.use(d)
    # A file system on the whole disk, with no partition table. Otherwise each partition says for itself.
    whole = bool(d.get("fstype"))
    disk["encryption"], disk["encryption_state"] = _linux_encryption(d, storage, None) if whole else (None, None)
    disk["snapshot_support"], disk["snapshot_method"] = _linux_snapshot(d, False) if whole else (None, None)
    if disk["virtual"]:
        disk["note"] = "Virtual disk: media_type is what the kernel reports, not the physical drive behind it."
    return disk


def list_disks(policy: ComputerPolicy) -> dict[str, Any]:
    """Physical disks with their partitions, including disks with no drive letter or mount."""
    if not policy.hardware_discover:
        raise PolicyViolation("hardware discovery is disabled on this computer (hardware.discover)")
    mark_started()
    disks, unsafe = _windows_disks(policy) if IS_WINDOWS else _linux_disks()
    unmounted = [
        d["name"] for d in disks
        if not d.get("mount") and not any(p.get("mount") for p in d["partitions"])
    ]
    return {
        "disks": disks,
        "count": len(disks),
        "total_bytes": sum(int(d.get("size_bytes") or 0) for d in disks),
        "disks_without_mounted_volume": unmounted,
        "disks_without_safe_identity": unsafe,
    }


# ---------------------------------------------------------------------------------------- list_drivers


MAX_DRIVERS = 2000
_WIN_DRIVERS = r"""
$out = foreach ($d in (Get-CimInstance Win32_PnPSignedDriver)) {
  [pscustomobject]@{
    device = [string]$d.DeviceName; class = [string]$d.DeviceClass; version = [string]$d.DriverVersion;
    date = if ($d.DriverDate) { $d.DriverDate.ToString('yyyy-MM-dd') } else { $null };
    provider = [string]$d.DriverProviderName; manufacturer = [string]$d.Manufacturer;
    signed = [bool]$d.IsSigned; signer = [string]$d.Signer; inf = [string]$d.InfName
  }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""
# Kernel taint flags (Documentation/admin-guide/tainted-kernels.rst) worth naming.
_TAINT_FLAGS = {0: "proprietary_module", 12: "out_of_tree_module", 13: "unsigned_module", 9: "kernel_warning",
                7: "kernel_died", 5: "bad_page", 4: "machine_check"}


def _windows_drivers(policy: ComputerPolicy) -> list[dict[str, Any]]:
    drivers = []
    for row in _as_list(_powershell(policy, _WIN_DRIVERS)):
        if not isinstance(row, dict) or not (row.get("device") or row.get("inf")):
            continue
        drivers.append({
            "device": row.get("device") or None, "category": CLASS_LABELS.get(row.get("class") or "", row.get("class") or None),
            "version": row.get("version") or None, "date": row.get("date") or None,
            "provider": row.get("provider") or None, "signed": bool(row.get("signed")),
            "signer": row.get("signer") or None, "inf": row.get("inf") or None,
        })
    return drivers


def _linux_drivers() -> tuple[list[dict[str, Any]], list[str]]:
    """Loaded kernel modules, and the kernel's taint flags."""
    drivers = []
    for line in (_read(PROC / "modules") or "").splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        name = fields[0]
        module = SYS / "module" / name
        taint = _read(module / "taint") or ""
        users = [u for u in fields[3].split(",") if u and u != "-"]
        drivers.append({
            "module": name, "version": _read(module / "version"), "size_bytes": int(fields[1]) if fields[1].isdigit() else None,
            "used_by": users, "state": fields[4].lower(),
            "signed": None if not (module / "taint").exists() else "E" not in taint,
            "out_of_tree": "O" in taint, "proprietary": "P" in taint,
        })
    raw = _read(PROC / "sys" / "kernel" / "tainted") or "0"
    mask = int(raw) if raw.isdigit() else 0
    taints = [label for bit, label in sorted(_TAINT_FLAGS.items()) if mask & (1 << bit)]
    return drivers, taints


def list_drivers(policy: ComputerPolicy, problems_only: bool = False, filter: str | None = None) -> dict[str, Any]:
    """Installed device drivers (Windows) or loaded kernel modules (Linux), with version and signing."""
    if not policy.hardware_discover:
        raise PolicyViolation("hardware discovery is disabled on this computer (hardware.discover)")
    mark_started()
    if IS_WINDOWS:
        drivers, taints = _windows_drivers(policy), None
        unsigned = [d for d in drivers if not d["signed"]]
    else:
        drivers, taints = _linux_drivers()
        unsigned = [d for d in drivers if d["signed"] is False or d["out_of_tree"] or d["proprietary"]]
    if problems_only:
        drivers = unsigned
    if filter:
        needle = filter.casefold()
        drivers = [d for d in drivers if any(needle in str(d.get(k) or "").casefold()
                                             for k in ("device", "module", "provider", "category"))]
    result: dict[str, Any] = {"drivers": drivers[:MAX_DRIVERS], "count": min(len(drivers), MAX_DRIVERS),
                              "unsigned_or_third_party": len(unsigned), "truncated": len(drivers) > MAX_DRIVERS}
    if taints is not None:
        result["kernel_taints"] = taints
    return result


# ----------------------------------------------------------------------------------------- list_memory


_WIN_MEMORY = r"""
$cs = Get-CimInstance Win32_ComputerSystem
$arrays = @(Get-CimInstance Win32_PhysicalMemoryArray)
$out = [pscustomobject]@{
  total_bytes = [int64]$cs.TotalPhysicalMemory;
  slots = ($arrays | Measure-Object -Property MemoryDevices -Sum).Sum;
  max_bytes = ($arrays | Measure-Object -Property MaxCapacityEx -Sum).Sum * 1024;
  modules = @(foreach ($m in (Get-CimInstance Win32_PhysicalMemory)) {
    [pscustomobject]@{
      slot = [string]$m.DeviceLocator; bank = [string]$m.BankLabel; size_bytes = [int64]$m.Capacity;
      speed_mts = [int]$m.Speed; configured_speed_mts = [int]$m.ConfiguredClockSpeed;
      type_code = [int]$m.SMBIOSMemoryType; form_factor_code = [int]$m.FormFactor;
      manufacturer = [string]$m.Manufacturer; part_number = [string]$m.PartNumber
    }
  })
}
ConvertTo-Json -InputObject $out -Depth 4 -Compress
"""
# SMBIOS type 17 memory type and form factor codes.
MEMORY_TYPES = {0x12: "DDR", 0x13: "DDR2", 0x14: "DDR2 FB-DIMM", 0x18: "DDR3", 0x1A: "DDR4", 0x1B: "LPDDR",
                0x1C: "LPDDR2", 0x1D: "LPDDR3", 0x1E: "LPDDR4", 0x20: "HBM", 0x21: "HBM2", 0x22: "DDR5",
                0x23: "LPDDR5", 0x24: "HBM3"}
FORM_FACTORS = {0x09: "DIMM", 0x0D: "SODIMM", 0x0F: "FB-DIMM", 0x10: "Die"}


def _smbios_strings(raw: bytes, length: int) -> list[str]:
    tail = raw[length:].split(b"\0\0", 1)[0]
    return [s.decode("ascii", "replace").strip() for s in tail.split(b"\0")]


def parse_smbios_memory_device(raw: bytes) -> dict[str, Any] | None:
    """An SMBIOS type 17 (Memory Device) structure as shown: never the serial number or asset tag."""
    if len(raw) < 0x15 or raw[0] != 17:
        return None
    length = raw[1]
    strings = _smbios_strings(raw, length)

    def text(index_offset: int) -> str | None:
        if index_offset >= length:
            return None
        index = raw[index_offset]
        if not 0 < index <= len(strings):
            return None
        return strings[index - 1] or None

    def word(offset: int) -> int | None:
        return int.from_bytes(raw[offset:offset + 2], "little") if offset + 2 <= length else None

    size = word(0x0C)
    if size in (None, 0, 0xFFFF):
        size_bytes = None  # empty slot or unknown
    elif size == 0x7FFF and length >= 0x20:
        size_bytes = int.from_bytes(raw[0x1C:0x20], "little") * 1024 * 1024
    else:
        size_bytes = (size & 0x7FFF) * (1024 if size & 0x8000 else 1024 * 1024)
    speed = word(0x15)
    configured = word(0x20)
    return {
        "slot": text(0x10), "bank": text(0x11), "size_bytes": size_bytes,
        "type": MEMORY_TYPES.get(raw[0x12]) if length > 0x12 else None,
        "form_factor": FORM_FACTORS.get(raw[0x0E]) if length > 0x0E else None,
        "speed_mts": speed or None, "configured_speed_mts": configured or None,
        "manufacturer": text(0x17), "part_number": text(0x1A),
    }


def _linux_memory() -> dict[str, Any]:
    total = None
    for line in (_read(PROC / "meminfo") or "").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            total = int(parts[1]) * 1024 if len(parts) > 1 and parts[1].isdigit() else None
    modules: list[dict[str, Any]] = []
    source = None
    entries = SYS / "firmware" / "dmi" / "entries"
    slots = 0
    for entry in sorted(entries.glob("17-*")) if entries.is_dir() else []:
        try:
            raw = (entry / "raw").read_bytes()
        except OSError:
            continue  # the DMI tables are readable by root only on most systems
        parsed = parse_smbios_memory_device(raw)
        if parsed is None:
            continue
        slots += 1
        source = "smbios"
        if parsed["size_bytes"]:
            modules.append(parsed)
    if source is None:  # EDAC exposes installed modules without root
        for dimm in sorted((SYS / "devices" / "system" / "edac" / "mc").glob("mc*/dimm*")):
            size_mb = _read(dimm / "size")
            if not size_mb or not size_mb.isdigit() or int(size_mb) == 0:
                continue
            source = "edac"
            modules.append({"slot": _read(dimm / "dimm_label") or dimm.name, "bank": None,
                            "size_bytes": int(size_mb) * 1024 * 1024, "type": _read(dimm / "dimm_mem_type"),
                            "form_factor": None, "speed_mts": None, "configured_speed_mts": None,
                            "manufacturer": None, "part_number": None})
    result: dict[str, Any] = {"total_bytes": total, "modules": modules, "slots": slots or None, "source": source}
    if source is None:
        result["note"] = ("Module details need the DMI tables, which only root can read here, or EDAC; "
                          "the total comes from /proc/meminfo. The agent does not elevate.")
    return result


def list_memory(policy: ComputerPolicy) -> dict[str, Any]:
    """Installed memory: total, slots, and each module's size, type, speed, maker and part number."""
    if not policy.hardware_discover:
        raise PolicyViolation("hardware discovery is disabled on this computer (hardware.discover)")
    mark_started()
    if not IS_WINDOWS:
        return _linux_memory()
    row = _powershell(policy, _WIN_MEMORY)
    row = row if isinstance(row, dict) else {}
    modules = []
    for m in _as_list(row.get("modules")):
        if not isinstance(m, dict):
            continue
        modules.append({
            "slot": m.get("slot") or None, "bank": m.get("bank") or None, "size_bytes": m.get("size_bytes") or None,
            "type": MEMORY_TYPES.get(m.get("type_code") or 0), "form_factor": FORM_FACTORS.get(m.get("form_factor_code") or 0),
            "speed_mts": m.get("speed_mts") or None, "configured_speed_mts": m.get("configured_speed_mts") or None,
            "manufacturer": (m.get("manufacturer") or "").strip() or None,
            "part_number": (m.get("part_number") or "").strip() or None,
        })
    return {"total_bytes": row.get("total_bytes"), "modules": modules, "slots": row.get("slots") or None,
            "max_bytes": row.get("max_bytes") or None, "source": "smbios"}


# ------------------------------------------------------------------------------------------- list_gpus


_WIN_GPUS = r"""
$out = foreach ($g in (Get-CimInstance Win32_VideoController)) {
  [pscustomobject]@{
    name = [string]$g.Name; vendor = [string]$g.AdapterCompatibility; driver_version = [string]$g.DriverVersion;
    driver_date = if ($g.DriverDate) { $g.DriverDate.ToString('yyyy-MM-dd') } else { $null };
    memory_bytes = [int64]$g.AdapterRAM; status = [string]$g.Status; problem = [int]$g.ConfigManagerErrorCode;
    width = [int]$g.CurrentHorizontalResolution; height = [int]$g.CurrentVerticalResolution;
    refresh_hz = [int]$g.CurrentRefreshRate; instance_id = [string]$g.PNPDeviceID
  }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""


def _linux_gpus() -> list[dict[str, Any]]:
    names = _lspci_names()
    gpus = []
    pci = SYS / "bus" / "pci" / "devices"
    for dev in sorted(pci.iterdir()) if pci.is_dir() else []:
        try:
            code = int(_read(dev / "class") or "0", 16)
        except ValueError:
            continue
        if code >> 16 != 0x03:  # display controllers
            continue
        vendor, device = names.get(dev.name, (None, None))
        vram = None
        displays = 0
        for card in (dev / "drm").glob("card*") if (dev / "drm").is_dir() else []:
            total = _read(dev / "mem_info_vram_total")
            vram = int(total) if total and total.isdigit() else vram
            for connector in (SYS / "class" / "drm").glob(f"{card.name}-*"):
                if _read(connector / "status") == "connected":
                    displays += 1
        gpus.append({
            "name": device or f"PCI device {_read(dev / 'vendor')}:{_read(dev / 'device')}", "vendor": vendor,
            "driver": _driver(dev), "driver_version": _read(SYS / "module" / (_driver(dev) or "-") / "version"),
            "memory_bytes": vram, "boot_display": _read(dev / "boot_vga") == "1", "displays_connected": displays,
            "slot": dev.name, "problem": None if _driver(dev) else "no driver bound",
        })
    return gpus


def list_gpus(policy: ComputerPolicy) -> dict[str, Any]:
    """Graphics adapters: name, vendor, driver and its version, memory, displays and any problem."""
    if not policy.hardware_discover:
        raise PolicyViolation("hardware discovery is disabled on this computer (hardware.discover)")
    mark_started()
    if not IS_WINDOWS:
        gpus = _linux_gpus()
    else:
        gpus = []
        for row in _as_list(_powershell(policy, _WIN_GPUS)):
            if not isinstance(row, dict):
                continue
            memory = row.get("memory_bytes") or None
            gpus.append({
                "name": row.get("name") or "Unknown display adapter", "vendor": row.get("vendor") or None,
                "driver": None, "driver_version": row.get("driver_version") or None,
                "driver_date": row.get("driver_date") or None,
                # Win32_VideoController reports memory as a 32-bit value: 4 GB or more reads as at most 4 GB.
                "memory_bytes": memory, "memory_at_least": bool(memory and memory >= 0xFFF00000),
                "resolution": f"{row['width']}x{row['height']}" if row.get("width") and row.get("height") else None,
                "refresh_hz": row.get("refresh_hz") or None, "status": row.get("status") or None,
                "problem": None if not row.get("problem") else f"Device Manager code {row['problem']}",
                "instance_id": row.get("instance_id") or None,
            })
    return {"gpus": gpus, "count": len(gpus)}


# ------------------------------------------------------------------------------------- get_disk_health


# Fixed places smartctl (smartmontools) is run from; PATH is never searched.
SMARTCTL_CANDIDATES: tuple[str, ...] = ("/usr/sbin/smartctl", "/usr/bin/smartctl", "/sbin/smartctl")
# macOS has no smartctl of its own: Homebrew (Apple silicon, then Intel), the smartmontools package, MacPorts.
MAC_SMARTCTL_CANDIDATES: tuple[str, ...] = (
    "/opt/homebrew/sbin/smartctl", "/opt/homebrew/bin/smartctl", "/usr/local/sbin/smartctl",
    "/usr/local/bin/smartctl", "/opt/local/sbin/smartctl",
)
DISKUTIL = "/usr/sbin/diskutil"
_MAC_DISK_NAME = re.compile(r"^disk\d{1,3}$")
# The command the owner's sudo rule allows, disk by disk, word for word as remote-linux.sh writes it. The agent
# cannot end a program sudo started, so ``timeout`` runs as root with it.
SUDO_CANDIDATES: tuple[str, ...] = ("/usr/bin/sudo", "/bin/sudo")
SMART_SUDO_TIMEOUT = ("/usr/bin/timeout", "-k", "5", str(QUERY_TIMEOUT_SECONDS))
# A disk is given this long on Windows, where all of them are read one after another in a single call and
# a sleeping USB drive can stall; what Windows itself reports is used for one that does not answer.
WINDOWS_SMARTCTL_TIMEOUT_SECONDS = 20
_DISK_NAME = re.compile(r"^(sd[a-z]{1,3}|nvme\d{1,3}n\d{1,3}|vd[a-z]{1,3}|hd[a-z]{1,3}|mmcblk\d{1,3})$")
# ATA attributes that matter for health, by id: a non-zero raw value of the first group is a warning.
_ATA_BAD = {5: "reallocated_sectors", 187: "reported_uncorrectable", 196: "reallocation_events",
            197: "pending_sectors", 198: "offline_uncorrectable"}
_ATA_INFO = {9: "power_on_hours", 12: "power_cycles", 188: "command_timeouts", 194: "temperature_c",
             199: "interface_crc_errors"}
WEAR_WARNING_PERCENT = 90

# A drive's counters can come back blank on one read and filled in on the next, so a blank read is
# tried once more. The raw SMART tables come from the disk driver through WMI: ATA disks only (not NVMe, and
# not most USB adapters), and only for an administrator.
_WIN_DISK_HEALTH = r"""
$smart = @{}; $limits = @{}; $predict = @{}; $names = @{}
try {
  Get-CimInstance Win32_DiskDrive | ForEach-Object { $names[[string]$_.Index] = [string]$_.PNPDeviceID + '_0' }
  Get-CimInstance -Namespace root/wmi -ClassName MSStorageDriver_ATAPISmartData |
    ForEach-Object { $smart[$_.InstanceName] = [Convert]::ToBase64String([byte[]]$_.VendorSpecific) }
  Get-CimInstance -Namespace root/wmi -ClassName MSStorageDriver_FailurePredictThresholds |
    ForEach-Object { $limits[$_.InstanceName] = [Convert]::ToBase64String([byte[]]$_.VendorSpecific) }
  Get-CimInstance -Namespace root/wmi -ClassName MSStorageDriver_FailurePredictStatus |
    ForEach-Object { $predict[$_.InstanceName] = [bool]$_.PredictFailure }
} catch { }
function Test-Blank($c) {
  -not $c -or ($null -eq $c.PowerOnHours -and $null -eq $c.ReadErrorsUncorrected -and
    $null -eq $c.WriteErrorsUncorrected -and -not $c.Temperature -and -not $c.Wear)
}
$out = foreach ($d in (Get-PhysicalDisk | Sort-Object DeviceId)) {
  $c = $null; $denied = $false; $name = [string]$names[[string]$d.DeviceId]
  try {
    $c = $d | Get-StorageReliabilityCounter -ErrorAction Stop
    if (Test-Blank $c) {
      Start-Sleep -Milliseconds 500
      $c = $d | Get-StorageReliabilityCounter -ErrorAction Stop
    }
  } catch { $denied = $true }
  [pscustomobject]@{
    number = [string]$d.DeviceId; model = [string]$d.FriendlyName; media_type = [string]$d.MediaType;
    bus = [string]$d.BusType; health = [string]$d.HealthStatus; status = @($d.OperationalStatus | ForEach-Object { [string]$_ });
    counters_unavailable = $denied;
    temperature_c = if ($c) { $c.Temperature } else { $null }; temperature_max_c = if ($c) { $c.TemperatureMax } else { $null };
    wear_percent = if ($c) { $c.Wear } else { $null }; power_on_hours = if ($c) { $c.PowerOnHours } else { $null };
    read_errors_uncorrected = if ($c) { $c.ReadErrorsUncorrected } else { $null };
    write_errors_uncorrected = if ($c) { $c.WriteErrorsUncorrected } else { $null };
    start_stop_cycles = if ($c) { $c.StartStopCycleCount } else { $null };
    smart_data = $smart[$name]; smart_thresholds = $limits[$name]; smart_predict_failure = $predict[$name]
  }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""


def _int(value: Any) -> int | None:
    try:
        return None if value is None or value == "" else int(value)
    except (TypeError, ValueError):
        return None


def _assess(failing: list[str], warnings: list[str], known: bool) -> str:
    if failing:
        return "failing"
    if warnings:
        return "warning"
    return "ok" if known else "unknown"


def windows_disk_health(row: dict[str, Any]) -> dict[str, Any]:
    failing, warnings = [], []
    health = (row.get("health") or "").strip()
    if health == "Unhealthy":
        failing.append("os_reports_unhealthy")
    elif health == "Warning":
        warnings.append("os_reports_warning")
    status = [s for s in _as_list(row.get("status")) if s]
    if any(s in ("Predictive Failure", "Failed Media", "Stopping", "Lost Communication") for s in status):
        failing.append("predictive_failure")
    wear = _int(row.get("wear_percent"))
    if wear is not None and wear >= WEAR_WARNING_PERCENT:
        warnings.append("worn_out")
    counts = [_int(row.get(k)) for k in ("read_errors_uncorrected", "write_errors_uncorrected")]
    reported = [n for n in counts if n is not None]
    # Many SSDs never give Windows an error count: that is None, not 0.
    errors = sum(reported) if reported else None
    if errors:
        warnings.append("uncorrected_errors")
    # Windows gives 0 when a drive does not report its temperature; no running drive is at 0 °C.
    temperature = _int(row.get("temperature_c")) or None
    hours = _int(row.get("power_on_hours"))
    # Wear 0 is also what a blank read gives, so on its own it is not evidence of a reading.
    has_counters = errors is not None or temperature is not None or hours is not None or bool(wear)
    if not has_counters:
        wear = None
    result: dict[str, Any] = {
        "disk": f"Disk {row.get('number')}", "model": row.get("model") or None, "media_type": row.get("media_type") or None,
        "bus": row.get("bus") or None, "os_health": health or None,
        "temperature_c": temperature, "wear_percent": wear, "power_on_hours": hours,
        "uncorrected_errors": errors,
    }
    if row.get("counters_unavailable"):
        result["note"] = "Reliability counters need administrator rights; the agent does not elevate."
    elif not has_counters:
        result["note"] = "Windows returned no reliability counters for this disk; run the check again."
    elif errors is None:
        result["note"] = "This disk reports no error counts to Windows."
    # "Healthy" from Windows alone is not enough for ok: it says so of drives with uncorrected errors.
    result["assessment"] = _assess(failing, sorted(set(warnings)), bool(health) and has_counters)
    result["reasons"] = failing + sorted(set(warnings))
    return result


def _smart_entries(encoded: Any) -> dict[int, bytes]:
    """The 12-byte entries of a 512-byte ATA SMART data or threshold sector, by attribute id."""
    try:
        sector = base64.b64decode(encoded or "", validate=True)
    except (TypeError, ValueError, binascii.Error):
        return {}
    entries = (sector[i:i + 12] for i in range(2, 362, 12))
    return {e[0]: e for e in entries if len(e) == 12 and e[0]}


def parse_windows_smart(row: dict[str, Any]) -> dict[str, Any] | None:
    """The raw ATA SMART table Windows holds for a disk, in the shape of ``smartctl -j -a`` output."""
    data = _smart_entries(row.get("smart_data"))
    if not data:
        return None
    limits = _smart_entries(row.get("smart_thresholds"))
    table: list[dict[str, Any]] = []
    raws: dict[int, int] = {}
    exit_status = 0
    for aid, entry in data.items():
        value, worst = entry[3], entry[4]
        threshold = limits[aid][1] if aid in limits else 0
        raw = int.from_bytes(entry[5:11], "little")
        if aid == 9:
            raw &= 0xFFFFFF  # some drives keep minutes in the upper bytes
        # A normalized value is 1 to 253, and a threshold of 0 never trips.
        failed = ""
        if threshold and 1 <= value <= 253 and value <= threshold:
            failed = "now"
            exit_status |= 0x10
        elif threshold and 1 <= worst <= 253 and worst <= threshold:
            failed = "past"
            exit_status |= 0x20
        raws[aid] = raw
        table.append({"id": aid, "value": value, "worst": worst, "thresh": threshold, "when_failed": failed,
                      "raw": {"value": raw}})
    predict = row.get("smart_predict_failure")
    temperature = raws.get(194, raws.get(190))
    return {
        "smartctl": {"exit_status": exit_status}, "model_name": row.get("model"),
        "smart_status": {"passed": not predict} if isinstance(predict, bool) else {},
        "temperature": {"current": (temperature & 0xFF) or None if temperature is not None else None},
        "power_on_time": {"hours": raws.get(9)}, "power_cycle_count": raws.get(12),
        "ata_smart_attributes": {"table": table},
    }


def smart_report(data: dict[str, Any], disk: str) -> dict[str, Any]:
    """A disk's health from ``smartctl -j -a`` output: fixed fields only, never the serial number."""
    failing: list[str] = []
    warnings: list[str] = []
    status = data.get("smart_status") if isinstance(data.get("smart_status"), dict) else {}
    passed = status.get("passed")
    if passed is False:
        failing.append("smart_overall_failed")
    exit_status = _int((data.get("smartctl") or {}).get("exit_status")) or 0
    if exit_status & 0x08:
        failing.append("smart_overall_failed")
    if exit_status & 0x10:
        failing.append("attribute_below_threshold")
    if exit_status & 0x20:
        warnings.append("attribute_below_threshold_in_the_past")
    report: dict[str, Any] = {
        "disk": disk, "model": data.get("model_name") or data.get("model_family") or None,
        "firmware": data.get("firmware_version") or None,
        "temperature_c": _int((data.get("temperature") or {}).get("current")),
        "power_on_hours": _int((data.get("power_on_time") or {}).get("hours")),
        "power_cycles": _int(data.get("power_cycle_count")),
    }
    nvme = data.get("nvme_smart_health_information_log")
    if isinstance(nvme, dict):
        report["bus"] = "NVMe"
        if (_int(nvme.get("critical_warning")) or 0) != 0:
            failing.append("nvme_critical_warning")
        spare, spare_threshold = _int(nvme.get("available_spare")), _int(nvme.get("available_spare_threshold"))
        if spare is not None and spare_threshold is not None and spare < spare_threshold:
            failing.append("spare_below_threshold")
        used = _int(nvme.get("percentage_used"))
        if used is not None and used >= WEAR_WARNING_PERCENT:
            warnings.append("worn_out")
        if (_int(nvme.get("media_errors")) or 0) > 0:
            warnings.append("media_errors")
        report.update(wear_percent=used, available_spare_percent=spare, media_errors=_int(nvme.get("media_errors")),
                      unsafe_shutdowns=_int(nvme.get("unsafe_shutdowns")))
    table = ((data.get("ata_smart_attributes") or {}).get("table")) if isinstance(data.get("ata_smart_attributes"), dict) else None
    if isinstance(table, list):
        report["bus"] = report.get("bus") or "ATA"
        attributes: dict[str, Any] = {}
        for attr in table:
            if not isinstance(attr, dict):
                continue
            aid = _int(attr.get("id"))
            raw = _int((attr.get("raw") or {}).get("value"))
            if attr.get("when_failed") in ("now", "FAILING_NOW"):
                failing.append("attribute_failing_now")
            if aid in _ATA_BAD:
                attributes[_ATA_BAD[aid]] = raw
                if raw:
                    warnings.append(_ATA_BAD[aid])
            elif aid == 188 and raw is not None and re.match(r"(?i)(seagate\s+)?ST\d", str(report["model"] or "")):
                attributes[_ATA_INFO[aid]] = raw & 0xFFFF  # Seagate packs three counters into this one
            elif aid in _ATA_INFO:
                attributes[_ATA_INFO[aid]] = raw if aid != 194 else (raw & 0xFF if raw is not None else None)
        report["attributes"] = attributes
    report["assessment"] = _assess(sorted(set(failing)), sorted(set(warnings)), passed is not None or isinstance(nvme, dict))
    report["reasons"] = sorted(set(failing)) + sorted(set(warnings))
    return report


def _linux_disk_names() -> list[str]:
    block = SYS / "block"
    return sorted(p.name for p in block.iterdir() if _DISK_NAME.match(p.name)) if block.is_dir() else []


def _nvme_temperature(disk: str) -> int | None:
    """An NVMe drive's temperature from its hwmon sensor, readable without root."""
    controller = re.sub(r"n\d+$", "", disk)
    for sensor in sorted((SYS / "class" / "nvme" / controller).glob("hwmon*/temp1_input")):
        value = _read(sensor)
        if value and value.lstrip("-").isdigit():
            return int(value) // 1000
    return None


SMARTCTL_FAILED = "smartctl could not read this disk."


def _smart_denied() -> str:
    return f"Reading SMART data needs {'administrator rights' if IS_WINDOWS else 'root'} here; the agent does not elevate."


def _run_smartctl(command: list[str], device: str, timeout: float, env: dict[str, str]) -> tuple[dict[str, Any] | None, str]:
    """``smartctl -j -a`` for one device: its output, or None and why the disk could not be read."""
    failed = SMARTCTL_FAILED
    try:
        proc = subprocess.run([*command, "-j", "-a", "--", device], capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False, env=env,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        data = json.loads(proc.stdout) if proc.stdout.strip() else None
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return None, failed
    if not isinstance(data, dict):
        return None, failed
    info = data.get("smartctl") if isinstance(data.get("smartctl"), dict) else {}
    if (_int(info.get("exit_status")) or 0) & 0x03:
        messages = " ".join(str(m.get("string", "")) for m in _as_list(info.get("messages")) if isinstance(m, dict))
        if re.search(r"permission denied|operation not permitted|requires root|access is denied", messages, re.IGNORECASE):
            return None, _smart_denied()
        return None, failed
    return data, ""


def _linux_disk_health(disk: str, smart_sudo: bool = False) -> dict[str, Any]:
    exe = next((c for c in SMARTCTL_CANDIDATES if os.path.isfile(c) and os.access(c, os.X_OK)), None)
    if exe is None:
        data, note = None, "smartctl (smartmontools) is not installed."
    else:
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
        data, note = _run_smartctl([exe], f"/dev/{disk}", QUERY_TIMEOUT_SECONDS, env)
        sudo = next((c for c in SUDO_CANDIDATES if os.path.isfile(c)), None)
        if note == _smart_denied() and smart_sudo and sudo:
            # -n: never ask for a password. Without the owner's rule for this exact command, sudo refuses.
            data, note = _run_smartctl([sudo, "-n", *SMART_SUDO_TIMEOUT, exe], f"/dev/{disk}",
                                       QUERY_TIMEOUT_SECONDS + 10, env)
            if data is None:
                note = "smartctl could not read this disk through sudo; check the sudo rule for it."
    report: dict[str, Any] = (smart_report(data, disk) if data is not None
                              else {"disk": disk, "assessment": "unknown", "reasons": [], "note": note})
    if report.get("temperature_c") is None and disk.startswith("nvme"):
        report["temperature_c"] = _nvme_temperature(disk)
    return report


def _diskutil(*args: str) -> dict[str, Any]:
    """A ``diskutil ... -plist`` answer (macOS). It reads without root."""
    try:
        proc = subprocess.run([DISKUTIL, *args], capture_output=True, timeout=QUERY_TIMEOUT_SECONDS, check=False,
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        data = plistlib.loads(proc.stdout)
    except (subprocess.TimeoutExpired, OSError, ValueError, plistlib.InvalidFileException, ExpatError) as exc:
        raise HardwareError("diskutil did not return a usable answer") from exc
    return data if isinstance(data, dict) else {}


def _mac_disk_names() -> list[str]:
    names = [n for n in _as_list(_diskutil("list", "-plist", "physical").get("WholeDisks"))
             if isinstance(n, str) and _MAC_DISK_NAME.match(n)]
    return sorted(names, key=lambda n: int(n[4:]))


def _only_root_can_change(path: str) -> bool:
    """Whether a program and every folder above it belong to root and nobody else may write to them."""
    real = Path(os.path.realpath(path))
    try:
        found = [p.stat() for p in (real, *real.parents)]
    except OSError:
        return False
    return all(st.st_uid == 0 and not st.st_mode & 0o022 for st in found)


def _mac_smartctl() -> str | None:
    """smartctl where Homebrew, MacPorts or its own package puts it. Homebrew's belongs to the user who
    installed it, so an agent running as root does not run it."""
    for exe in MAC_SMARTCTL_CANDIDATES:
        if os.path.isfile(exe) and os.access(exe, os.X_OK) and (os.geteuid() != 0 or _only_root_can_change(exe)):
            return exe
    return None


def _mac_disk_health(disk: str, smartctl: str | None) -> dict[str, Any]:
    """One disk from smartctl if it is installed and can read it, else the overall status macOS keeps."""
    try:
        info = _diskutil("info", "-plist", disk)
    except HardwareError:
        info = {}
    status = str(info.get("SMARTStatus") or "")
    failing = ["predictive_failure"] if "fail" in status.lower() else []
    solid = info.get("SolidState")
    result: dict[str, Any] = {
        "disk": disk, "model": info.get("MediaName") or None, "bus": info.get("BusProtocol") or None,
        "media_type": ("SSD" if solid else "HDD") if isinstance(solid, bool) else None,
        "os_health": status or None, "assessment": _assess(failing, [], status == "Verified"), "reasons": failing,
        "source": "diskutil",
    }
    why = "Installing smartmontools on this computer adds temperature, wear and error counts."
    if smartctl:
        data, why = _run_smartctl([smartctl], f"/dev/{disk}", QUERY_TIMEOUT_SECONDS,
                                  {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        if data is not None:
            smart = smart_report(data, disk)
            if smart["assessment"] != "unknown" or smart.get("attributes"):
                return _with_smart(result, smart, "smartctl")
            why = "smartctl found no SMART data on this disk."
    result["note"] = f"macOS reports only an overall SMART status, and not for every disk. {why}"
    return result


def _windows_smartctl() -> str | None:
    """smartctl.exe where the smartmontools installer puts it, which only an administrator can write to."""
    root = os.environ.get("PROGRAMFILES") or r"C:\Program Files"
    exe = Path(root) / "smartmontools" / "bin" / "smartctl.exe"
    return str(exe) if exe.is_file() else None


_ASSESSMENTS = ("failing", "warning", "ok", "unknown")  # worst first; unknown gives way to any reading


def _with_smart(result: dict[str, Any], smart: dict[str, Any], source: str) -> dict[str, Any]:
    """The operating system's own report on a disk, completed with what its SMART data says."""
    merged = {**result, "source": source}
    for key, value in smart.items():
        # The system names the disk and its bus; everything else SMART gives is the better reading.
        if key not in ("disk", "model", "bus", "assessment", "reasons") and value is not None:
            merged[key] = value
    merged["assessment"] = min(result["assessment"], smart["assessment"], key=_ASSESSMENTS.index)
    merged["reasons"] = list(dict.fromkeys(result["reasons"] + smart["reasons"]))
    merged.pop("note", None)
    return merged


def _windows_disk_report(row: dict[str, Any], smartctl: str | None) -> dict[str, Any]:
    """One disk from smartctl if it is installed and can read it, else the SMART table Windows holds, else
    Windows' reliability counters alone. ``source`` says which."""
    result = {**windows_disk_health(row), "source": "windows"}
    number = str(row.get("number"))
    why = ""
    if smartctl and re.fullmatch(r"[0-9]{1,3}", number):
        root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
        data, why = _run_smartctl([smartctl], f"/dev/pd{number}", WINDOWS_SMARTCTL_TIMEOUT_SECONDS,
                                  {"SYSTEMROOT": root, "PATH": rf"{root}\System32"})
        if data is not None:
            smart = smart_report(data, result["disk"])
            if smart["assessment"] != "unknown" or smart.get("attributes"):
                return _with_smart(result, smart, "smartctl")
            why = "smartctl found no SMART data on this disk."
    data = parse_windows_smart(row)
    if data is not None:
        return _with_smart(result, smart_report(data, result["disk"]), "windows_smart")
    if "note" in result and not row.get("counters_unavailable"):
        result["note"] += " " + (why or "Installing smartmontools on this computer may let its SMART data be read.")
    return result


def get_disk_health(policy: ComputerPolicy, disk: str | None = None) -> dict[str, Any]:
    """Each physical disk's health: an assessment with reasons, temperature, wear, errors and hours."""
    if not policy.hardware_discover:
        raise PolicyViolation("hardware discovery is disabled on this computer (hardware.discover)")
    if disk is not None and (not isinstance(disk, str) or len(disk) > 32):
        raise PolicyViolation("disk must be a disk name from list_disks")
    mark_started()
    if IS_WINDOWS:
        rows = [r for r in _as_list(_powershell(policy, _WIN_DISK_HEALTH)) if isinstance(r, dict)]
        if disk is not None:
            rows = [r for r in rows if f"Disk {r.get('number')}".casefold() == disk.casefold()]
        smartctl = _windows_smartctl()
        disks = [_windows_disk_report(r, smartctl) for r in rows]
    else:
        names = _mac_disk_names() if IS_MAC else _linux_disk_names()
        if disk is not None:
            if disk not in names:
                raise PolicyViolation("disk must be a disk name this tool reports (disk0, disk4...)" if IS_MAC else
                                      "disk must be a disk name from list_disks (sda, nvme0n1...)")
            names = [disk]
        if IS_MAC:
            smartctl = _mac_smartctl()
            disks = [_mac_disk_health(name, smartctl) for name in names]
        else:
            disks = [_linux_disk_health(name, policy.hardware_smart_sudo) for name in names]
    worst = next((a for a in ("failing", "warning", "unknown", "ok") if any(d["assessment"] == a for d in disks)), None)
    return {"disks": disks, "count": len(disks), "worst": worst}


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
    for root in policy.all_roots():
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
$d = Get-PnpDevice -InstanceId $id -ErrorAction SilentlyContinue
if (@($d | Where-Object { $_ }).Count -ne 1) { throw "no single device has instance ID $id (see list_hardware)" }
if ((($env:CB_HW_PROTECTED -split ',') -contains [string]$d.Class)) { throw "refusing to change a $($d.Class) device" }
if ($env:CB_HW_ACTION -eq 'enable') { Enable-PnpDevice -InstanceId $id -Confirm:$false }
else { Disable-PnpDevice -InstanceId $id -Confirm:$false }
$a = Get-PnpDevice -InstanceId $id
ConvertTo-Json -Compress -InputObject ([pscustomobject]@{
  class = [string]$a.Class; name = [string]$a.FriendlyName; status = [string]$a.Status;
  problem = [string]$a.Problem; before = [string]$d.Status; instance_id = [string]$a.InstanceId })
"""


# ------------------------------------------------------------------------------ Linux device control


_LINUX_PCI_ID = re.compile(r"^pci/([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7])$")
_LINUX_USB_ID = re.compile(r"^usb/(\d{1,3}-\d{1,3}(?:\.\d{1,3}){0,6})$")
# PCI classes never changed: storage, bridges, memory and system controllers, processors, and the
# ones whose loss stops the machine or its disks.
_LINUX_PROTECTED_PCI = {0x01: "a storage controller", 0x05: "a memory controller", 0x06: "a bridge",
                        0x08: "a system peripheral", 0x0B: "a processor"}


def _sysfs_write(path: Path, value: str) -> None:
    """Write one value to a sysfs attribute (the kernel acts on the write)."""
    try:
        with open(path, "w", encoding="ascii") as fh:
            fh.write(value)
    except PermissionError:
        raise HardwareError(f"Denied by the operating system: writing {path.name} needs root; the agent does not "
                            "elevate.") from None
    except OSError as exc:
        raise HardwareError(f"the kernel refused the change ({exc.strerror or exc})") from None


def _default_route_interfaces() -> set[str]:
    """Interfaces that carry a default route (IPv4 and IPv6): turning their device off disconnects this computer."""
    found = set()
    for line in (_read(PROC / "net" / "route") or "").splitlines()[1:]:
        fields = line.split()
        if len(fields) > 2 and fields[1] == "00000000":
            found.add(fields[0])
    for line in (_read(PROC / "net" / "ipv6_route") or "").splitlines():
        fields = line.split()
        if len(fields) >= 10 and fields[0] == "0" * 32 and fields[1] == "00":
            found.add(fields[9])
    return found


def _interfaces_under(dev: Path) -> set[str]:
    names = set()
    for net in [dev / "net", *dev.glob("*/net")]:
        if net.is_dir():
            names.update(p.name for p in net.iterdir())
    return names


def _linux_set_device(instance_id: str, enabled: bool) -> dict[str, Any]:
    pci, usb = _LINUX_PCI_ID.match(instance_id), _LINUX_USB_ID.match(instance_id)
    if not pci and not usb:
        raise HardwareError("on Linux only PCI and USB devices from list_hardware can be enabled or disabled "
                            "(instance_id pci/<slot> or usb/<port>)")
    if pci:
        dev = SYS / "bus" / "pci" / "devices" / pci.group(1)
        if not dev.is_dir():
            raise HardwareError(f"no PCI device {pci.group(1)}")
        try:
            base = int(_read(dev / "class") or "0", 16) >> 16
        except ValueError:
            base = -1
        if base in _LINUX_PROTECTED_PCI:
            raise HardwareError(f"refusing to change {_LINUX_PROTECTED_PCI[base]}")
    else:
        dev = SYS / "bus" / "usb" / "devices" / usb.group(1)  # type: ignore[union-attr]
        if not dev.is_dir() or not (dev / "authorized").exists():
            raise HardwareError(f"no USB device {usb.group(1)}")  # type: ignore[union-attr]
        if (_read(dev / "bDeviceClass") or "") == "09":
            raise HardwareError("refusing to change a USB hub: everything connected through it would go too")
    carrying = _interfaces_under(dev) & _default_route_interfaces()
    if not enabled and carrying:
        raise HardwareError(f"refusing to disable the network adapter for {', '.join(sorted(carrying))}: it carries "
                            "this computer's default route, so the agent would lose its connection")

    def state() -> str:
        if usb:
            return "OK" if _read(dev / "authorized") == "1" else "Disabled"
        return "OK" if _driver(dev) else "Disabled"

    before = state()
    if usb:
        _sysfs_write(dev / "authorized", "1" if enabled else "0")
    elif enabled:
        if not _driver(dev):
            _sysfs_write(SYS / "bus" / "pci" / "drivers_probe", pci.group(1))  # type: ignore[union-attr]
    elif _driver(dev):
        _sysfs_write(dev / "driver" / "unbind", pci.group(1))  # type: ignore[union-attr]
    after = state()
    return {
        "instance_id": instance_id, "name": _read(dev / "product") if usb else None,
        "category": "Universal Serial Bus devices" if usb else _PCI_CATEGORIES.get(base, OTHER_DEVICES),
        "status_before": before, "status": after,
        "problem": None if (after == "OK") == enabled else "the device did not change state",
        "enabled": enabled,
    }


def device_control_supported(policy: ComputerPolicy) -> bool:
    """Windows always; Linux where sysfs is present."""
    if policy.windows:
        return True
    return (SYS / "bus").is_dir()


def set_device_enabled(policy: ComputerPolicy, instance_id: str, enabled: bool) -> dict[str, Any]:
    """Enable or disable one device by its exact instance ID (from list_hardware)."""
    if not policy.hardware_control:
        raise PolicyViolation("hardware control is disabled on this computer (hardware.control)")
    if not _INSTANCE_ID.match(instance_id or ""):
        raise HardwareError("instance_id must be one exact device instance ID from list_hardware (no wildcards)")
    if not IS_WINDOWS:
        mark_started()
        return _linux_set_device(instance_id, enabled)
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
