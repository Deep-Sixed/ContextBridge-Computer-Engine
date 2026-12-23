# Disk backup and recovery (design)

Status: **design for review, revision 1 (milestone S0)**. This document sets the design and acceptance criteria only. Nothing in it is implemented. Implementation, permission changes, agent upgrades and deployment each need separate approval, milestone by milestone.

## Goal

Let an AI client make, check and track full disk backups on Windows and Linux when the device's owner allows it, and make sure those backups can be restored. ContextBridge orchestrates and governs; it does not contain an imaging engine of its own.

Not goals: file-level sync (`sync_folders` exists), a general backup product, or a ContextBridge-branded recovery system.

## Principles

Phase 1's principles hold (`phase-1-system-admin-design.md`): AND-combined scopes, nothing gained by default, no shell, no elevation by the agent, fail closed. In addition:

1. **A backup counts only after a restore.** A matching checksum proves the file is unchanged, not that the machine boots from it. No backend is accepted until an image it made has been restored to a spare disk or a VM and started.
2. **An image is every file on the disk.** It contains what `denied_patterns` hides (SSH keys, browser credentials, password databases) and files outside `filesystem.roots`. Holding an image is equivalent to unrestricted read access.
3. **Restoring never depends on ContextBridge.** Images use a format that existing recovery media can restore, with no gateway, agent or network.
4. **Overwriting a disk is never remote by default.** It is the last milestone, may never be needed, and is never offered for a disk the running system uses.

## What exists already

| Need | Today |
|---|---|
| Disks and partitions | `list_disks` returns both, so no `list_partitions` tool is needed |
| Volumes and free space | `list_volumes` |
| Whether a disk is failing | `get_disk_health` |
| Long jobs with progress, cancel and re-authorization | The pattern in `copyjobs.py`. Its jobs live in the **gateway's** memory, which does not suit a backup (see [Jobs](#jobs)) |
| Administrator token on Windows | `install-agent.ps1 -Elevated`, chosen by the owner; off by default |

Gaps in `list_disks` to close first (S1):

- **No stable identity.** It returns names (`Disk 1`, `sda`), which can change between boots, plus model and size. Model and size are not enough: a machine can hold two disks of the same model and size, one full and one empty. S1 adds a `disk_id` made from the hardware unique ID or serial number, and the partition-table GUID or MBR signature. A disk with no usable or a duplicated ID is reported as unidentifiable and refused by later tools.
- **Nested Linux storage is missed.** `_linux_disk` reads mounts one level below a partition. With LUKS holding LVM, `/` is two levels down, so the system disk can be listed as having no mounted volume. S1 walks the whole tree and marks each disk that backs `/`, `/boot`, swap, an array or a volume group.
- **Linux partition numbers are positions in the list**, not the numbers in the partition table. S1 reports the real number.
- **Encryption and snapshot support are not shown.** S1 adds BitLocker or LUKS state where the account can read it (`unknown` otherwise), and whether each volume can be snapshotted.

## Backends

### Windows, live

| Candidate | For | Against |
|---|---|---|
| **`wbadmin`** | Part of Windows; uses VSS; restored by Windows' own recovery environment; nothing to install or license | System Image Backup has been deprecated since Windows 10 1709 and could be removed; no compression; needs administrator rights |
| **`wimlib` or DISM** | Compressed; `wimlib` can take its own VSS snapshot | Captures files, not a disk: partitions and boot files must be rebuilt on restore |
| **Disk2vhd** | Produces a mountable VHDX using VSS | Cannot convert BitLocker volumes; command-line VSS behaviour is unclear; redistribution terms unchecked |
| **Own block-level imager on VSS** | Full control | Largest cost and risk; we would also have to write the restore side |

Recommendation: evaluate `wbadmin` first and `wimlib` as the fallback. Do not write an imager.

### Linux, live

Partclone copies the used blocks of a filesystem, but not consistently while that filesystem is mounted and changing. A live backup therefore needs a snapshot below or inside the filesystem: LVM, Btrfs or ZFS.

**Plain ext4 on a partition, a common Ubuntu layout, has no snapshot, so it cannot be imaged live.** The tool must refuse it and say so, never fall back to copying a mounted filesystem. Those machines are imaged offline.

### Offline, both systems

Use existing Rescuezilla or Clonezilla media. Rescuezilla reads Clonezilla images. This works today with no ContextBridge code. Building our own recovery environment would mean owning drivers, Secure Boot signing and updates for a tool used only in emergencies, and is dropped.

## Tools

Seven tools in one `backup_*` family. Partitions are already in `list_disks`, size estimation belongs in the plan, and mounting and cloning are left out.

| Tool | Purpose | Required scopes (all) | Milestone |
|---|---|---|---|
| `backup_plan` | Check source, destination, space, snapshot support, encryption and rights. Changes nothing; returns a `plan_id` | `backup:read` | S2 |
| `backup_list` | Backups in the owner's repositories | `backup:read` | S2 |
| `backup_get` | One backup's manifest: disk, partitions, time, tool version, last verification | `backup:read` | S2 |
| `backup_create` | Run a plan | `backup:create` | S3 |
| `backup_status` | Phase, bytes, rate, result | `backup:read` | S3 |
| `backup_cancel` | Stop a job, remove its snapshot and its partial output | `backup:create` | S3 |
| `backup_verify` | Re-read the image against its manifest | `backup:read` | S3 |

`backup:read` and `backup:create` are new scopes, each added with the first tool that uses it and never added to `LEGACY_SCOPES`.

- `backup_create` takes only a `plan_id`. A plan expires after 10 minutes, and the device repeats every check at the start of the job. A changed disk, destination or layout ends it before anything is written.
- **No mount tool.** Mounting an image would expose files past `filesystem.roots` and `denied_patterns`. If it is ever proposed, it needs its own design.
- **No delete tool.** Backups are removed by the owner.

## Host policy

Off unless the owner opts in on the device:

```yaml
backup:
  create: false
  sources: []            # disk_id values that may be backed up
  repositories: []       # local folders; the only places a backup may be written
  min_free_bytes: 10737418240
```

- A repository on the same **physical** disk as the source is refused, since one failure would lose both. Another partition of that disk does not count as separate.
- **Repositories are hidden from every file tool automatically**, reads included (`read_file`, `read_file_bytes`, `copy_file`, search), even inside a readable root. Otherwise an assistant holding only `computer:read` could download an image and read every denied file from it.
- `run_command` is not contained by this. On an unrestricted, elevated agent a caller with `computer:execute` can already read raw disks. The consent screen describes `backup:create` as "Copy everything on approved disks, including files hidden from assistants".
- Images of BitLocker or LUKS volumes made while unlocked can hold **decrypted** data. The plan says so, and the owner is responsible for encrypting the repository.
- Recovery keys are never read, returned or logged.

## Elevation

Imaging needs administrator or root rights, and the agent normally has neither. Options:

| Option | Effect |
|---|---|
| **A. Elevate the whole agent** | Exists on Windows (`-Elevated`). Every other tool, including `run_command`, gains the same rights |
| **B. A separate privileged helper** | Runs only backup jobs, accepts only a plan from the local agent, and re-checks the policy file, which only an administrator can write. The agent stays unprivileged |

Recommendation: **B** before general use; A is acceptable for the S2 evaluation on one machine. Without rights, `backup_plan` reports `needs_elevation` and nothing starts.

## Jobs

A full image takes much longer than the hub's 660-second call limit, and must survive a gateway restart. So, unlike `copy_file`, the job runs on and belongs to the **device**:

- `backup_create` returns a job ID at once; its state is on the device's disk.
- A dropped gateway connection does not stop the job. Revoking the caller's access stops new calls; whether it should also stop a running backup is an open decision (D5).
- One backup at a time per device. A job stops when free space falls below `min_free_bytes`.
- Output is written under a temporary name and renamed after verification, so a partial image is never listed as a backup.
- Snapshots are removed on success, failure and cancellation, and orphans are removed when the agent starts. Only snapshots recorded as made by ContextBridge are ever removed.
- Start, finish, cancel and verification are audited with the job, source and repository IDs.

## Milestones

Each is a separate PR needing its own authorization.

| | Scope | Done when |
|---|---|---|
| **S0** | This design | Decisions below are made |
| **S1** | `list_disks`: stable IDs, full Linux tree, encryption and snapshot support. Read-only | Two same-model disks are told apart; LVM inside LUKS is recognized as the system disk |
| **S2** | Manual `wbadmin` / `wimlib` evaluation on one Windows machine, then `backup_plan`, `backup_list`, `backup_get` | An evaluation image has **booted** on a spare disk or VM |
| **S3** | Windows `backup_create`, `status`, `cancel`, `verify`, and the privileged helper | Acceptance criteria below |
| **S4** | Linux live backup for LVM, Btrfs and ZFS | Same, on Linux; plain ext4 is refused |
| **S5** | Schedules, retention, copies to another device | Separate design |
| **S6** | Restore or clone to a non-system disk | Separate design, only if offline recovery proves insufficient |

A disk the running system uses is always restored offline, from recovery media.

## Acceptance criteria (S1 to S4)

1. With no `backup` section in its config, a device offers no `backup_*` tool, and no existing grant gains a scope.
2. Each scope missing at each layer (token, grant, device registry, host) denies the call.
3. A source not in `sources`, a repository not listed, and a repository on the source's physical disk are each refused.
4. Swapping or renumbering disks between plan and create ends the job before any write.
5. No file tool can list, read, hash, search, copy, move or delete anything in a repository inside a readable root, including through a symlink, junction or short name.
6. Killing the agent mid-job leaves no backup listed as complete, and the snapshot is gone after the next start.
7. A full destination, an unplugged destination and a cancellation each end with a clear outcome and no partial backup.
8. One flipped byte in an image fails `backup_verify`.
9. A mounted filesystem with no snapshot support is refused.
10. A restored image boots, and a sample of its files matches the source.

## Decisions requested

| | Decision | Recommendation |
|---|---|---|
| D1 | Orchestrate existing tools, or build an imager? | Orchestrate |
| D2 | First Windows backend to evaluate | `wbadmin`, then `wimlib` |
| D3 | Elevated agent or separate helper | Helper; elevated agent for the S2 evaluation only |
| D4 | Remote restore and clone | Leave out; revisit at S6 |
| D5 | Does revoking an assistant stop its running backup? | Yes, matching `copy_file` |
| D6 | Is S1 authorized? | Yes: read-only and useful by itself |

## To verify before S2

- `wbadmin start backup` on the current Windows 10 and 11 releases in use, and whether it handles MBR system disks and BitLocker as expected.
- How to create a VSS snapshot on client Windows if `wimlib` is chosen: Microsoft's page for the `Win32_ShadowCopy.Create` WMI method lists no supported client.
- License terms of anything we would ship rather than call. Partclone is GPL, so it is run as a separate installed program and not bundled.

## Sources

[wbadmin start backup](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-start-backup) ·
[system image deprecation (Microsoft Q&A)](https://learn.microsoft.com/en-us/answers/questions/3860983/disk-image-backup-windows-11) ·
[Win32_ShadowCopy.Create](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/vsswmi/create-method-in-class-win32-shadowcopy) ·
[Disk2vhd](https://learn.microsoft.com/en-us/sysinternals/downloads/disk2vhd) ·
[wimcapture](https://man.archlinux.org/man/wimcapture.1.en) ·
[Partclone](https://github.com/Thomas-Tsai/partclone/wiki)
