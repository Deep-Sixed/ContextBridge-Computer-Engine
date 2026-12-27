"""Disk backups, the part that only looks (docs/disk-backup-design.md, milestone S2).

``backup_plan`` checks whether one disk could be backed up to one of the owner's repositories.
``backup_list`` and ``backup_get`` report the backups those repositories hold. Nothing here creates,
restores, mounts, changes or deletes a backup; :mod:`.backup_jobs` has the tools that start one.

``backup.repositories`` in the device's config names the only folders these tools look in. A disk image holds
every file of the disk, so :meth:`ComputerPolicy._is_denied` hides those folders from every file tool, and
these tools return facts about a backup, never its contents.

The format recognized is the one ``wbadmin`` writes: ``WindowsImageBackup/<computer>/Backup <date> <time>``,
with one VHDX per volume. Whether an image is sound can only be told by restoring it, so no backup is called
complete. ``last_verified`` is when the backup helper last found an image unchanged since it was made.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import shutil
import stat
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

from . import hardware, markers
from .audit import mark_started
from .policy import ComputerPolicy, PolicyViolation, _is_plain_entry, backup_helper_path

FORMAT_WINDOWS_IMAGE = "windows_image"
WINDOWS_IMAGE_DIR = "WindowsImageBackup"
MAX_BACKUPS = 500
MAX_ENTRIES = 5000
MAX_SPEC_BYTES = 1024 * 1024
_BACKUP_DIR = re.compile(r"Backup (\d{4}-\d{2}-\d{2} \d{6})")
_IMAGE_SUFFIXES = (".vhdx", ".vhd")
_SPEC_FILE = "BackupSpecs.xml"
_VOLUME_GUID = re.compile(r"\{([0-9a-f-]{36})\}", re.IGNORECASE)
VERSIONS_NOTE = (
    "Windows keeps older versions of an image in snapshots of the drive that holds it, which are not listed here."
)

# Windows partitions wbadmin images its own way (the EFI partition is FAT32, so it has no snapshot) or skips.
_WINDOWS_SYSTEM_PARTITIONS = frozenset({"System", "Reserved", "Recovery"})
# Disks whose storage lies on other disks, possibly the very one being backed up.
_INDIRECT_BUSES = frozenset({"file backed virtual", "virtual", "spaces", "storage spaces"})


class BackupError(RuntimeError):
    """The backup query could not be done; the message says why."""


# ------------------------------------------------------------------------------------- repositories


def _state(repository: Path) -> str:
    """available, missing, access_denied, or redirected (it now leads somewhere the config did not name)."""
    if os.path.realpath(repository).casefold() != str(repository).casefold():
        return "redirected"
    try:
        with os.scandir(repository):
            return "available"
    except PermissionError:
        return "access_denied"
    except OSError:
        return "missing"


def _marked(repository: Path) -> bool | None:
    """Whether the repository holds its marker file (markers.py); None if this agent cannot tell."""
    try:
        os.lstat(repository / markers.MARKER)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return None


def _free_bytes(path: Path) -> int | None:
    try:
        return shutil.disk_usage(path).free
    except OSError:
        return None


def _manifest(repository: Path) -> dict[str, Any] | None:
    """What the backup helper recorded of the image it made in ``repository`` (scripts/backup-helper.ps1)."""
    try:
        path = backup_helper_path() / "state" / f"manifest-{str(repository)[0].upper()}.json"
        found = json.loads(path.read_text(encoding="utf-8"))
        if found["repository"].casefold() != str(repository).casefold():
            return None
        made = datetime.strptime(found["folder"], "Backup %Y-%m-%d %H%M%S")
        return {
            "job_id": f"job_{found['job_id']}", "source": found["source"], "computer": str(found["computer"]),
            "created_at": made.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "size_bytes": sum(f["size"] for f in found["files"]),
            "last_verified": found["last_verified"], "problem": found["problem"],
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def _entries(folder: Path) -> list[Path]:
    """What ``folder`` holds, without links and junctions, which could lead out of the repository."""
    with os.scandir(folder) as found:
        names = [entry.name for _, entry in zip(range(MAX_ENTRIES), found)]
    return [p for p in (folder / name for name in sorted(names)) if _is_plain_entry(p)]


def _found(repository: Path) -> Iterator[tuple[str, Path, datetime]]:
    """Each backup in ``repository``: the computer it is of, its folder, and when it was made."""
    for computer in _entries(repository):
        if not computer.is_dir():
            continue
        for folder in _entries(computer):
            match = _BACKUP_DIR.fullmatch(folder.name)
            if not match or not folder.is_dir():
                continue
            try:
                made = datetime.strptime(match.group(1), "%Y-%m-%d %H%M%S").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            yield computer.name, folder, made


def _backup_id(folder: Path) -> str:
    return "backup_" + hashlib.sha256(str(folder).casefold().encode("utf-8", "surrogatepass")).hexdigest()[:24]


def _summary(repository: Path, computer: str, folder: Path, made: datetime) -> tuple[dict[str, Any], list[Path]]:
    files = _entries(folder)
    images = [p for p in files if p.suffix.lower() in _IMAGE_SUFFIXES]
    complete = bool(images) and any(p.name == _SPEC_FILE for p in files)
    created = made.isoformat().replace("+00:00", "Z")
    recorded = _manifest(repository)
    # Windows may write the computer's name in another case in the folder than in what the helper recorded.
    if recorded is not None and (recorded["computer"].casefold(), recorded["created_at"]) != (
            computer.casefold(), created):
        recorded = None
    damaged = recorded is not None and recorded["problem"] is not None
    return {
        "backup_id": _backup_id(folder), "repository": str(repository), "computer": computer,
        "created_at": created, "format": FORMAT_WINDOWS_IMAGE,
        "size_bytes": sum(p.stat().st_size for p in images),
        # Not "complete": files being present does not show that the backup finished or can be restored.
        "status": "damaged" if damaged else "unverified" if complete else "incomplete",
        "last_verified": recorded["last_verified"] if recorded else None,
    }, images


def _specs(folder: Path) -> ElementTree.Element | None:
    """BackupSpecs.xml, which wbadmin writes as UTF-16 with no byte order mark and a trailing NUL."""
    path = folder / _SPEC_FILE
    try:
        if not _is_plain_entry(path):
            return None
        with path.open("rb") as f:
            raw = f.read(MAX_SPEC_BYTES + 1)
        if len(raw) > MAX_SPEC_BYTES:
            return None
        text = raw.decode("utf-16-le" if raw[1:2] == b"\0" else "utf-16" if raw[:2] == b"\xff\xfe" else "utf-8-sig")
        if "<!" in text:  # no document type or entity declarations
            return None
        return ElementTree.fromstring(text.strip("\0\ufeff \r\n"))
    except (OSError, ValueError, ElementTree.ParseError):
        return None


def _volume_name(image: Path, drives: dict[str, str]) -> str | None:
    if image.stem.casefold() == "esp":
        return "EFI"
    guid = image.stem.strip("{}").lower()
    return drives.get(guid)


def backup_list(policy: ComputerPolicy) -> dict[str, Any]:
    """The owner's repositories, the backups in them, and the disks that may be backed up."""
    mark_started()
    repositories, backups = [], []
    for repository in policy.backup.repositories:
        state = _state(repository)
        if state == "available":
            try:
                backups += [_summary(repository, *found)[0] for found in _found(repository)]
            except PermissionError:
                state = "access_denied"  # wbadmin lets only administrators read what it writes
            except OSError as exc:
                raise BackupError(f"could not read the repository {repository}: {exc.strerror or exc}") from exc
        repositories.append({
            "path": str(repository), "state": state,
            "free_bytes": _free_bytes(repository) if state in ("available", "access_denied") else None,
            # Whether other computers, and this one if the drive returns under another letter, hide it too.
            "marked": _marked(repository) if state in ("available", "access_denied") else None,
            # The image backup_create made there, which this agent usually has no right to look at itself.
            "recorded": _manifest(repository),
        })
    backups.sort(key=lambda b: b["created_at"], reverse=True)
    return {
        "repositories": repositories, "sources": list(policy.backup.sources),
        "backups": backups[:MAX_BACKUPS], "count": len(backups), "truncated": len(backups) > MAX_BACKUPS,
        "note": VERSIONS_NOTE if backups else None,
    }


def backup_get(policy: ComputerPolicy, backup_id: str) -> dict[str, Any]:
    """One backup from ``backup_list``: which volumes it holds and how large each image is."""
    mark_started()
    for repository in policy.backup.repositories:
        if _state(repository) != "available":
            continue
        try:
            for computer, folder, made in _found(repository):
                if _backup_id(folder) != backup_id:
                    continue
                result, images = _summary(repository, computer, folder, made)
                specs = _specs(folder)
                drives = {}
                for volume in specs.iter("Volume") if specs is not None else ():
                    guid = _VOLUME_GUID.search(volume.get("Name") or "")
                    drive = volume.get("OriginalAccessPath") or volume.get("AccessPath") or ""
                    if guid and re.fullmatch(r"[A-Za-z]:\\?", drive):
                        drives[guid.group(1).lower()] = drive[:2].upper()
                critical = specs.find("AllCritical") if specs is not None else None
                return {
                    **result,
                    "volumes": [{"name": _volume_name(p, drives), "size_bytes": p.stat().st_size} for p in images],
                    # Whether Windows was asked for everything it needs to start; null when the record is unreadable.
                    "includes_system": None if critical is None else critical.get("IsPresent") == "true",
                    "note": VERSIONS_NOTE,
                }
        except PermissionError:
            continue
        except OSError as exc:
            raise BackupError(f"could not read the repository {repository}: {exc.strerror or exc}") from exc
    raise BackupError("no readable repository holds a backup with that ID; see backup_list")


# --------------------------------------------------------------------------------------------- plan


def _elevated() -> bool:
    if hardware.IS_WINDOWS:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def _wbadmin() -> Path:
    return Path(os.environ.get("SYSTEMROOT") or r"C:\Windows") / "System32" / "wbadmin.exe"


def _mount_point(path: Path) -> str:
    """Where the file system holding ``path`` (which need not exist) is mounted."""
    while not os.path.ismount(path) and path != path.parent:
        path = path.parent
    return str(path)


def _same_mount(a: str | None, b: str) -> bool:
    if a is None:
        return False
    return a.rstrip("\\").casefold() == b.rstrip("\\").casefold() if hardware.IS_WINDOWS else a == b


def _leaves(disk: dict[str, Any]) -> list[dict[str, Any]]:
    """The file systems and other contents of a disk, inside any encryption, LVM or RAID."""
    if not disk["partitions"]:
        return [disk] if disk.get("filesystem") else []
    leaves, stack = [], list(disk["partitions"])
    while stack:
        volume = stack.pop(0)
        inner = volume.get("volumes") or []
        stack = [*inner, *stack]
        if not inner:
            leaves.append(volume)
    return leaves


def _mounts(volume: dict[str, Any]) -> list[str]:
    return [m for m in volume.get("mounts") or [volume.get("mount")] if m and m != "[SWAP]"]


def _label(volume: dict[str, Any]) -> str:
    return volume.get("mount") or volume.get("name") or f"partition {volume.get('number')}"


class _Findings:
    def __init__(self) -> None:
        self.blockers: list[dict[str, str]] = []
        self.warnings: list[dict[str, str]] = []

    def block(self, code: str, detail: str) -> None:
        self.blockers.append({"code": code, "detail": detail})

    def warn(self, code: str, detail: str) -> None:
        self.warnings.append({"code": code, "detail": detail})


def _check_source(disk: dict[str, Any], out: _Findings) -> None:
    if disk.get("is_offline"):
        out.block("source_offline", f"{disk['name']} is offline.")
    leaves = _leaves(disk)
    if not leaves:
        out.block("source_empty", f"{disk['name']} has no partitions or file system to back up.")
    windows = hardware.IS_WINDOWS
    encrypted = False
    for volume in leaves:
        name, state = _label(volume), volume.get("encryption_state")
        if windows and volume.get("type") in _WINDOWS_SYSTEM_PARTITIONS:
            continue
        if volume.get("filesystem") == "swap":
            continue
        if state == "locked":
            out.block("volume_locked", f"{name} is encrypted and locked. Unlock it first.")
            continue
        if state in ("encrypting", "decrypting"):
            out.block("encryption_changing", f"{name} is still {state}. Wait until that finishes.")
        elif state:
            encrypted = True
            out.warn("decrypted_image", f"{name} is encrypted, but an image made while it is unlocked holds its files "
                                        "unencrypted. Encrypt the repository's drive.")
        elif windows and volume.get("encryption") == "unknown":
            out.warn("encryption_unknown", f"Whether {name} is encrypted cannot be told. If it is, the image would "
                                           "hold its files unencrypted.")
        if windows and not volume.get("filesystem"):
            out.block("unsupported_partition", f"{name} has no file system Windows can read, so it cannot be backed up.")
        elif (windows or _mounts(volume)) and volume.get("snapshot_support") != "yes":
            if volume.get("snapshot_support") == "no":
                out.block("no_snapshot", f"{name} ({volume.get('filesystem')}) is in use and cannot be frozen in a "
                                         "snapshot. Back this disk up from recovery media instead.")
            else:
                out.block("snapshot_unknown", f"Whether {name} can be frozen in a snapshot cannot be told.")
    if windows and disk.get("partition_style") != "GPT":
        out.warn("not_evaluated", f"{disk['name']} uses {disk.get('partition_style')} partitioning. Restoring an image "
                                  "of such a disk has not been tested.")
    if windows and encrypted:
        out.warn("not_evaluated", "Restoring an image of a BitLocker disk has not been tested.")


def _skipped_bytes(root: str) -> int:
    """What a volume holds that Windows leaves out of an image: its paging and hibernation files."""
    total = 0
    for name in ("pagefile.sys", "hiberfil.sys"):
        try:
            found = os.lstat(os.path.join(root, name))
        except OSError:
            continue
        if stat.S_ISREG(found.st_mode):
            total += found.st_size
    return total


def _estimate(disk: dict[str, Any]) -> int:
    """At most this much data: used space where it can be read, else the whole partition, and a twentieth more.

    An image is a little larger than what it holds. The backup helper counts the same way.
    """
    total = 0
    for volume in _leaves(disk):
        size = int(volume.get("size_bytes") or 0)
        mounts = _mounts(volume)
        if mounts:
            try:
                root = mounts[0] + ("\\" if hardware.IS_WINDOWS else "")
                size = shutil.disk_usage(root).used
                if hardware.IS_WINDOWS:
                    size = max(0, size - _skipped_bytes(root))
            except OSError:
                pass
        total += size
    return total + total // 20


def _check_repository(
    repository: Path, source: dict[str, Any] | None, disks: list[dict[str, Any]], out: _Findings
) -> str | None:
    """Check where the repository is, and return the name of the disk it is on."""
    windows = hardware.IS_WINDOWS
    state = _state(repository)
    if state == "redirected":
        out.block("repository_redirected", "The repository is now a link to another place.")
        return None
    if state == "missing" and not repository.parent.is_dir():
        out.block("repository_missing", "The repository's drive or parent folder is not there. Is the drive connected?")
        return None
    if windows:
        path = PureWindowsPath(repository)
        if len(path.parts) != 2 or path.name.casefold() != WINDOWS_IMAGE_DIR.casefold():
            out.block("repository_layout", f"Windows writes images only to {WINDOWS_IMAGE_DIR} at the top of a drive, "
                                           f"such as D:\\{WINDOWS_IMAGE_DIR}.")
    mount = _mount_point(repository)
    holding = [(d, v) for d in disks for v in _leaves(d) if any(_same_mount(m, mount) for m in _mounts(v))]
    names = sorted({d["name"] for d, _ in holding})
    if not holding or any(str(d.get("bus") or "").lower() in _INDIRECT_BUSES for d, _ in holding):
        out.block("repository_disk_unknown", "Which physical disk holds the repository cannot be told, so it might be "
                                             "the source.")
        return None
    if source is not None:
        # Only one member of a Btrfs file system that spans disks shows where it is mounted.
        hidden_member = any(v.get("filesystem") == "btrfs" for _, v in holding) and any(
            v.get("filesystem") == "btrfs" and not _mounts(v) for v in _leaves(source))
        if source["name"] in names:
            out.block("same_disk", f"The repository is on {source['name']}, the disk being backed up. One failure "
                                   "would lose both.")
        elif hidden_member:
            out.block("repository_disk_unknown", "The repository's file system may include the source disk.")
    if any(d.get("identity") != hardware.IDENTITY_UNIQUE for d, _ in holding):
        out.block("repository_disk_unidentified", f"{', '.join(names)} has no unique hardware ID, so it could be "
                                                  "mistaken for another disk.")
    if any(d.get("is_read_only") for d, _ in holding):
        out.block("repository_read_only", f"{', '.join(names)} is read-only.")
    if windows and any(v.get("filesystem") not in ("NTFS", "ReFS") for _, v in holding):
        out.block("repository_filesystem", "Windows writes images only to an NTFS or ReFS drive.")
    return ", ".join(names)


def _check_helper(source: str, repository: Path, out: _Findings) -> None:
    """Whether the privileged helper (D8) is installed and its own policy allows this backup. It checks again."""
    try:
        policy = json.loads((backup_helper_path() / "policy.json").read_text(encoding="utf-8"))
        sources, repositories = policy["sources"], [r["path"].casefold() for r in policy["repositories"]]
    except FileNotFoundError:
        out.block("helper_missing", "The backup helper is not installed. The owner installs it as administrator with "
                                    "scripts/install-backup-helper.ps1.")
        return
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        out.block("helper_unreadable", "The backup helper's policy cannot be read by this agent. It may have been "
                                       "installed for another user.")
        return
    if source not in sources or str(repository).casefold() not in repositories:
        out.block("helper_not_approved", "The backup helper's own policy does not allow this disk or repository. The "
                                         "owner changes it by installing the helper again.")


def backup_plan(policy: ComputerPolicy, source: str, repository: str) -> dict[str, Any]:
    """Whether the disk with ID ``source`` could be backed up to ``repository`` now. Changes nothing."""
    return examine(policy, source, repository)[0]


def _layout(disk: dict[str, Any]) -> list[Any]:
    return [disk["disk_id"], disk.get("table_id"), disk.get("size_bytes"),
            [[v.get(k) for k in ("number", "type", "size_bytes", "filesystem", "mount")] for v in _leaves(disk)]]


def examine(policy: ComputerPolicy, source: str, repository: str) -> tuple[dict[str, Any], str]:
    """The plan, and a fingerprint of the disks it is about, which changes when their layout does."""
    if source not in policy.backup.sources:
        raise PolicyViolation("that disk is not listed in backup.sources on this computer")
    target = next((r for r in policy.backup.repositories if str(r).casefold() == repository.strip().casefold()), None)
    if target is None:
        raise PolicyViolation("that repository is not listed in backup.repositories on this computer")
    disks = hardware.list_disks(policy)["disks"]
    out = _Findings()
    disk = next((d for d in disks if d["disk_id"] == source), None)
    estimate = None
    if disk is None:
        out.block("source_missing", "No connected disk has this ID. It may be unplugged, or its hardware ID may no "
                                    "longer be unique.")
    else:
        _check_source(disk, out)
        estimate = _estimate(disk)
    where = _check_repository(target, disk, disks, out)
    free = None
    if where is not None:
        free = _free_bytes(target if target.is_dir() else target.parent)
        if free is None:
            out.block("space_unknown", "The repository's free space cannot be read.")
        elif estimate is not None and free - estimate < policy.backup.min_free_bytes:
            out.block("not_enough_space", f"Up to {estimate} bytes are needed and {policy.backup.min_free_bytes} must "
                                          f"stay free, but the repository has {free} free. Space that an existing "
                                          "image there would reuse is not counted.")
    backend = "wbadmin" if hardware.IS_WINDOWS and _wbadmin().is_file() else None
    if backend is None:
        out.block("no_backend", "This computer has no wbadmin." if hardware.IS_WINDOWS else
                  "Backing up a running Linux system is not supported yet. Use Rescuezilla or Clonezilla media.")
    if policy.backup.create:
        _check_helper(source, target, out)
    elif not _elevated():
        out.block("needs_elevation", "Imaging a disk needs administrator rights, which this agent does not have.")
    involved = [d for d in disks if d is disk or d["name"] in (where or "").split(", ")]
    fingerprint = json.dumps([_layout(d) for d in involved], sort_keys=True, default=str)
    return {
        "ready": not out.blockers, "blockers": out.blockers, "warnings": out.warnings,
        "source": None if disk is None else {
            k: disk.get(k) for k in ("disk_id", "name", "model", "size_bytes", "partition_style", "system_disk")},
        "repository": str(target), "repository_disk": where, "backend": backend,
        "estimated_bytes": estimate, "free_bytes": free, "min_free_bytes": policy.backup.min_free_bytes,
    }, fingerprint
