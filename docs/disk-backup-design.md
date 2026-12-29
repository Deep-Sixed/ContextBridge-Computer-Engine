# Disk backup and recovery (design)

Status: **revision 7**. Decisions D1 to D8 are accepted by the owner. Milestone S1 is merged (Deep-Sixed/ContextBridge-Computer-Engine#173). S2 is authorized: its evaluation passed (see [S2 evaluation](#s2-evaluation)) and its read-only tools are implemented. S3 is authorized as draft pull requests; the marker file of D7 and the privileged helper of D8 are merged along with `backup_create`, `backup_status` and `backup_cancel`, and `backup_verify` is implemented. S4 and later are not authorized. Implementation, permission changes, agent upgrades and deployment each need separate approval, milestone by milestone.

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

S1 closed these gaps in `list_disks` (fields are described in the README):

- **Stable identity.** Names (`Disk 1`, `sda`) can change between boots, and a machine can hold two disks of the same model and size, one full and one empty. `disk_id` is a keyed hash of the serial number or WWN; raw identifiers are never returned. The partition table has its own `table_id`, so repartitioning does not change a disk's identity. A disk with a missing, placeholder or duplicated hardware ID has a null `disk_id` and must be refused by every later tool.
- **Nested Linux storage.** LUKS, LVM and RAID are followed to whatever is mounted. `system_disk` is null when a disk's use cannot be seen; later tools treat null as true.
- **Partition numbers** on Linux are the ones in the partition table.
- **Encryption and snapshot support** are reported per volume.

`disk_id` changes when the OS is reinstalled or the disk moves to another computer. An entry in `backup.sources` then matches nothing and the backup is refused until the owner updates it. Restoring must therefore never depend on a `disk_id`; the manifest is for finding a backup, and the person restoring confirms the disk.

## Backends

### Windows, live

| Candidate | For | Against |
|---|---|---|
| **`wbadmin`** | Part of Windows; uses VSS; restored by Windows' own recovery environment; nothing to install or license | System Image Backup has been deprecated since Windows 10 1709 and could be removed; no compression; needs administrator rights |
| **`wimlib` or DISM** | Compressed; `wimlib` can take its own VSS snapshot | Captures files, not a disk: partitions and boot files must be rebuilt on restore |
| **Disk2vhd** | Produces a mountable VHDX using VSS | Cannot convert BitLocker volumes; command-line VSS behaviour is unclear; redistribution terms unchecked |
| **Own block-level imager on VSS** | Full control | Largest cost and risk; we would also have to write the restore side |

Decided (D1, D2): evaluate `wbadmin` first and `wimlib` as the fallback. No imager of our own.

### Linux, live

Partclone copies the used blocks of a filesystem, but not consistently while that filesystem is mounted and changing. A live backup therefore needs a snapshot below or inside the filesystem: LVM, Btrfs or ZFS.

**Plain ext4 on a partition, a common Ubuntu layout, has no snapshot, so it cannot be imaged live.** The tool must refuse it and say so, never fall back to copying a mounted filesystem. Those machines are imaged offline.

### Offline, both systems

Use existing Rescuezilla or Clonezilla media. Rescuezilla reads Clonezilla images. This works today with no ContextBridge code. Building our own recovery environment would mean owning drivers, Secure Boot signing and updates for a tool used only in emergencies, and is dropped.

## Tools

Seven tools in one `backup_*` family. Partitions are already in `list_disks`, size estimation belongs in the plan, and mounting and cloning are left out.

| Tool | Purpose | Required scopes (all) | Milestone |
|---|---|---|---|
| `backup_plan` | Check source, destination, space, snapshot support, encryption and rights. Changes nothing. Returns a `plan_id` when ready and `create` is on | `backup:read` | S2 |
| `backup_list` | Backups in the owner's repositories | `backup:read` | S2 |
| `backup_get` | One backup's manifest: disk, partitions, time, tool version, last verification | `backup:read` | S2 |
| `backup_create` | Run a plan | `backup:create` | S3 |
| `backup_status` | Phase, bytes, rate, result | `backup:read` | S3 |
| `backup_cancel` | Stop a job. Windows removes its snapshot; what it wrote is never listed as a finished backup | `backup:create` | S3 |
| `backup_verify` | Re-read the image against its manifest | `backup:read` | S3 |

`backup:read` and `backup:create` are new scopes, each added with the first tool that uses it and never added to `LEGACY_SCOPES`.

- `backup_create` takes only a `plan_id`. A plan works once and expires after 10 minutes, and the device repeats every check at the start of the job. A changed disk, destination or layout ends it before anything is written.
- **No mount tool.** Mounting an image would expose files past `filesystem.roots` and `denied_patterns`. If it is ever proposed, it needs its own design.
- **No delete tool.** Backups are removed by the owner.

## Host policy

Off unless the owner opts in on the device:

```yaml
backup:
  create: false          # Windows only; also needs the helper (D8)
  sources: []            # disk_id values that may be backed up
  repositories: []       # local folders; the only places a backup may be written
  min_free_bytes: 10737418240
```

- A repository on the same **physical** disk as the source is refused, since one failure would lose both. Another partition of that disk does not count as separate.
- **Repositories are hidden from every file tool automatically**, reads included (`read_file`, `read_file_bytes`, `copy_file`, search), even inside a readable root. Otherwise an assistant holding only `computer:read` could download an image and read every denied file from it.
- The path of a repository must be its real one, with no link or short name in it, so that it can be hidden before its drive is connected or its folder made. A Linux bind mount of the folder elsewhere is not detected.
- **A repository is recognized by what it is, not only by its path** (D7). `filesystem.drives` opens whatever drive is plugged in, and a path is not enough to keep a repository closed: with `E:\Backups` hidden, the same drive returning as `F:` is opened, and another computer with `drives` on never had it in its config. So:
  - Creating a repository puts a marker file, `.contextbridge-repository`, in its folder (the helper does). Every agent hides a folder holding the marker, and everything below it, under any letter or mount point and whether or not its own config lists the folder.
  - File tools cannot create, change, move or remove a marker, nor move or delete a folder above one.
  - If a drive cannot be checked for markers, `filesystem.drives` does not open it.
  - The owner can also place a marker by hand, to protect images made with Clonezilla or Rescuezilla.
  - A folder that cannot be checked counts as marked. One that the agent's user may not enter (POSIX) still shows by name, but cannot be moved or deleted.
  - The marker's name is all that counts, and a new one is honored within a second. The separate filesystem route does not honor it.
  - An agent from before the marker hides a repository **by path only**. The images `wbadmin` makes are always in a folder named `WindowsImageBackup`, so `filesystem.deny_extra: [WindowsImageBackup]` hides those under any letter.
- `run_command` is not contained by this. On an unrestricted, elevated agent a caller with `computer:execute` can already read raw disks. The consent screen describes `backup:create` as "Copy everything on approved disks, including files hidden from assistants".
- Images of BitLocker or LUKS volumes made while unlocked can hold **decrypted** data. The plan says so, and the owner is responsible for encrypting the repository.
- Recovery keys are never read, returned or logged.

## Elevation

Imaging needs administrator or root rights, and the agent normally has neither. Options:

| Option | Effect |
|---|---|
| **A. Elevate the whole agent** | Exists on Windows (`-Elevated`). Every other tool, including `run_command`, gains the same rights |
| **B. A separate privileged helper** | Runs only backup jobs, accepts only a plan from the local agent, and re-checks the policy file, which only an administrator can write. The agent stays unprivileged |

Decided (D3): **B** before general use; A only for the S2 evaluation, on one machine. Without rights, `backup_plan` reports `needs_elevation` and nothing starts.

### The helper (D8, Windows)

The agent's code and its Python are in folders its own user can change, so nothing there may run with full rights. The helper is one PowerShell script, `scripts/backup-helper.ps1`, that uses only what comes with Windows. An administrator installs it with `scripts/install-backup-helper.ps1`:

- **Files** go in `C:\Program Files\ContextBridge Backup Helper`, which only administrators can change: the script, `policy.json`, and `state` with a record per job. The agent's user can read them. At each start the helper checks owner and rights of all of them and refuses to run if anyone else could change one. The file tools hide the folder, so an elevated agent's file tools cannot change the policy either.
- **The task** `ContextBridge Backup Helper` runs as SYSTEM and has no schedule. The agent's user may read and run it, not change it.
- **A request** is one word handed over when the task is started, so there is no folder that both sides write to: `start.<job>.<disk_id>.<letter>`, `verify.<job>.<letter>` or `cancel.<job>`. Anything else ends with no effect. A job ID works once.
- **`policy.json`** is the only source of what is allowed: disk IDs, repositories, and the space to keep free. Each repository is recorded with the disk it is on, so another drive that gets the same letter is refused. The agent's config cannot widen it.
- **Checks.** The helper finds the disks itself and repeats the checks of `backup_plan` that protect data. It also refuses a repository that others than administrators and Backup Operators can open, or that is a link. It marks the repository (D7) before the backup and checks the marker while it runs.
- **One program.** It runs `wbadmin start backup` with arguments it builds: every readable partition of the approved disk, and `-allCritical` only for the disk Windows starts from.
- **Only the approved disk.** `-allCritical` lets Windows add volumes, on other disks too. `wbadmin` lists the volumes before it copies; one that is not on the approved disk, or no such list, stops the job.
- **Stopping.** Cancelling, too little free space, a lost drive or 24 hours end the job through `wbadmin stop job`. Windows ignores that until it has begun the backup, so it is repeated. If `wbadmin` has not ended in five minutes it is killed, and the request is sent once more, since a Windows service does the copying and goes on without it. A job cut off by a crash is recorded as `interrupted` when the helper next runs.
- **Verifying.** After `wbadmin` succeeds, the helper reads the image back and writes the size and SHA-256 of each file to `state\manifest-<letter>.json`, where whoever can change the drive cannot change it. If reading back fails, so does the job. A verification reads the image again and compares; the outcome is kept in the manifest. The manifest is removed before the next backup starts, since Windows updates images in place. It covers the image's own folder, not Windows' catalog beside it. A verification only reads, so revoking the caller does not stop it.
- **It never deletes anything in a repository**, not even a partial image, because Windows updates images in place and an earlier backup could be lost with it. Windows settles its own image, and the job's record says that it did not finish.

## Jobs

A full image takes much longer than the hub's 660-second call limit, and must survive a gateway restart. So, unlike `copy_file`, the job runs on and belongs to the **device**:

- `backup_create` returns a job ID at once; its state is on the device's disk.
- A dropped gateway connection does not stop the job. Revoking the caller's access does (D5): the gateway cancels the job as `backup_cancel` would. If the device is offline at that moment, the gateway cancels it when the device reconnects. The gateway notes who starts a job before it asks the device to, in a file, so a restart or a lost answer does not lose track of it; the job's ID is the plan's, so it is known beforehand. What counts is whether the client still holds `backup:create` on the device through any sign-in, not whether the one token is still valid. A device removed from the gateway cannot be reached, so its backup goes on.
- Any client with `backup:create` on the device can cancel any job there, and one with `backup:read` can see it.
- One backup at a time per device. A job stops when free space falls below `min_free_bytes`.
- `wbadmin` chooses its own folder names, so output cannot be written under a temporary name. A partial image is told apart by the job's record, and is never listed as finished.
- Snapshots are removed on success, failure and cancellation, and orphans are removed when the agent starts. Only snapshots recorded as made by ContextBridge are ever removed.
- Start, finish, cancel and verification are audited with the job, source and repository IDs.

## Milestones

Each is a separate PR needing its own authorization.

| | Scope | Done when |
|---|---|---|
| **S0** | This design | Done: D1 to D7 accepted |
| **S1** | `list_disks`: stable IDs, full Linux tree, encryption and snapshot support. Read-only | Done: merged in Deep-Sixed/ContextBridge-Computer-Engine#173. Nested storage was tested with constructed `lsblk` output, and BitLocker state not on a protected volume |
| **S2** | Manual `wbadmin` / `wimlib` evaluation on one Windows machine, then `backup_plan`, `backup_list`, `backup_get`, and `filesystem.deny_extra` | Evaluation done: the `wbadmin` image **booted** in a VM. Tools implemented |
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
5. No file tool can list, read, hash, search, copy, move or delete anything in a repository inside a readable root, including through a symlink, junction or short name. The same holds when the repository's drive returns under another letter or mount point, and when it is plugged into another device with `filesystem.drives` on.
6. Killing the agent mid-job leaves no backup listed as complete, and the snapshot is gone after the next start.
7. A full destination, an unplugged destination and a cancellation each end with a clear outcome, and no partial backup is listed as finished.
8. One flipped byte in an image fails `backup_verify`.
9. A mounted filesystem with no snapshot support is refused.
10. Revoking the caller's access stops its running backup, which is never listed as finished, including when the device was offline at the time.
11. A restored image boots, and a sample of its files matches the source.

## Decisions

D1 to D6 were accepted by the owner on 2026-12-23. D7 was accepted on 2026-12-24 and D8 on 2026-12-26. Accepting them did not authorize S2, which was authorized separately, and does not authorize building the marker.

| | Question | Decision |
|---|---|---|
| D1 | Orchestrate existing tools, or build an imager? | Orchestrate |
| D2 | First Windows backend to evaluate | `wbadmin`, then `wimlib` |
| D3 | Elevated agent or separate helper | Helper; elevated agent for the S2 evaluation only |
| D4 | Remote restore and clone | Left out; revisit at S6 |
| D5 | Does revoking an assistant stop its running backup? | Yes, matching `copy_file` |
| D6 | Is S1 authorized? | Yes; implemented and accepted |
| D7 | How are repositories on external drives kept hidden? | A marker file every agent honors, built before `backup_create` is offered (S3) |
| D8 | How is the privileged helper built? | One PowerShell script in an administrators-only folder, with its own policy file, run on demand by a SYSTEM task |

## S2 evaluation

Done on 2026-12-24 with `wbadmin` on one Windows 11 Pro machine (build 26300, UEFI, GPT, no BitLocker), run by hand with the owner's approval.

| Question | Result |
|---|---|
| Does `wbadmin` image a running system disk? | Yes: `wbadmin start backup -backupTarget:D: -include:C: -allCritical -vssCopy` imaged the EFI, `C:` and Recovery partitions in about 13 minutes, without formatting the target |
| Is the content right? | Five Windows files read from the image matched the originals, and its registry hives opened |
| Does it survive a copy? | The 182 GiB main image had the same SHA-256 on both computers |
| Does it boot? | **Yes.** Restored to a blank disk in a UEFI VM with networking off, Windows started and reached the desktop |
| Can it be restored without recovery media? | No: client Windows does not support `wbadmin start recovery`. Restoring goes through Windows' recovery environment, as principle 3 wants |

`wbadmin` is therefore the Windows backend, and `wimlib` was not evaluated.

What the evaluation showed for the tools:

- The image is written to `WindowsImageBackup\<computer>\Backup <date> <time>` at the top of the target drive, so a Windows repository must be that folder. Only the newest version has such a folder; `wbadmin` appears to keep older ones in snapshots of the target drive.
- The folder is readable by administrators only, but the file tools of an **elevated** agent could read it until its name was denied by hand. Hiding repositories automatically is needed, not a precaution.
- `filesystem.deny` replaces the built-in list, so denying one more name meant copying the whole list into the config, where it no longer follows updates. `filesystem.deny_extra` adds to the built-in list instead.

## S3 trial

Begun on 2026-12-26 with the installed helper on the machine of the S2 evaluation, with the owner's approval, to an empty 240 GB disk. It found faults that made-up disks and small files had hidden; each is fixed, with a test.

| Question | Result |
|---|---|
| Can the helper make an image as SYSTEM, in a folder it made? | Yes: `wbadmin` ended with code 0 after about 16 minutes, for an image of 200 GB |
| Does `wbadmin` leave the marker alone? | Yes, also in a folder that held only the marker |
| Does stopping work before Windows has begun? | Yes, in 39 seconds, leaving nothing. The first version asked only once, too early, and Windows ignored it |
| Does stopping work during the copy? | Yes, in 11 seconds. The unfinished image stays, and nothing more is written |
| Does killing `wbadmin` end a backup? | No: a Windows service went on copying until it was asked to stop |

The trial then ended with one complete run by the installed helper: image, read-back and check, without a fault.

| Step | Result |
|---|---|
| Image and read-back | 205 GB, in 18 and 21 minutes |
| `verify` | No difference, in 21 minutes |

**Space.** The image was about 32 GB smaller than what the disk held. Windows leaves its paging and hibernation files out of a backup (`FilesNotToBackup` in the registry), and its snapshots. `backup_plan` and the helper now leave out those two files and add 5%. They still count the snapshots, whose size only an administrator can read. A second full image does not fit beside the first on a disk of about the source's size, so `backup_plan` refuses it.

## Still to verify

- Restoring to a physical disk, and to a different computer.
- A system disk with BitLocker, and one with MBR partitioning. `backup_plan` warns about both.
- Whether a second backup to the same target needs much less space. `backup_plan` assumes it does not.
- Whether anything but a backup changes an image's files.
- License terms of anything we would ship rather than call. Partclone is GPL, so it is run as a separate installed program and not bundled.

## Sources

[wbadmin start backup](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-start-backup) ·
[system image deprecation (Microsoft Q&A)](https://learn.microsoft.com/en-us/answers/questions/3860983/disk-image-backup-windows-11) ·
[Win32_ShadowCopy.Create](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/vsswmi/create-method-in-class-win32-shadowcopy) ·
[Disk2vhd](https://learn.microsoft.com/en-us/sysinternals/downloads/disk2vhd) ·
[wimcapture](https://man.archlinux.org/man/wimcapture.1.en) ·
[Partclone](https://github.com/Thomas-Tsai/partclone/wiki)
