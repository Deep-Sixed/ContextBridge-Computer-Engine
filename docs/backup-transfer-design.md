# Moving protected disk images

Status: **proposal, on hold. Nothing is implemented or authorized.** It extends
[disk-backup-design.md](disk-backup-design.md). Implementation, permission changes and deployment each need the
owner's approval. The owner has decided E1 to E4 (see [Decisions](#decisions)).

## Problem

`backup_create` writes an image into a repository that no file tool can open. That is intended (D7). But the
owner then cannot have an assistant keep a second copy on another drive: the only way is an outside program
with administrator rights, which ContextBridge neither authorizes nor audits.

It came up when an image of about 200 GB had to move to another drive, and an assistant used `robocopy`.

## Development rule

> Use ContextBridge's native tools when they can do the job. If they cannot, record what failed and why, and get
> the owner's approval before using an outside tool. Never weaken a protection to make a native tool work.

## Why `copy_file` is not the answer

A marked folder is hidden from the file tools (`markers.py`), so `copy_file` can neither read nor write a
protected image. That is intended.

`copy_file` also has limits with any very large file, protected or not. They are a separate matter, recorded in
[large-file-copies.md](large-file-copies.md), and this design does not depend on fixing them.

## Design

The copy runs **on the computer**, in the backup helper (D8), as `backup_create` and `backup_verify` already do.
The gateway authorizes, starts and follows it. No image byte leaves the computer or reaches an assistant.

Reused: the helper's job records, heartbeat, cancel file and stopping on revocation; its checks of a repository
and of the drive's identity; the manifest of SHA-256 hashes; and the transfer engine's idea of a staging file
that is verified and then renamed into place. Not reused: the relay through the gateway, and hashing inside a
call.

### Two kinds of source

| Source | Checked against | What a match shows |
|---|---|---|
| An image `backup_create` made | The manifest recorded when it was made | The copy is what Windows wrote |
| An existing image the owner approved, such as a restored virtual disk | A baseline: every file hashed before the copy starts | The copy is what the source held at that moment. **Not** that the source was undamaged before it |

- The owner approves an existing image by listing its folder in the helper's `policy.json`. An assistant names
  the entry; it cannot give a path.
- The source must pass the checks a repository passes: marked, and open to administrators only. The owner sets
  that up. The helper changes nothing in a source.
- The baseline is kept in the helper's protected state, written before the first byte is copied, and never taken
  again on resume. A source file that changes afterwards stops the job as `source_changed`.
- Status and verify always say which of the two a copy was checked against, and when a baseline was taken. A
  baseline match is never reported as a verified backup.

### Tools and permissions

| Tool | Does | Scope |
|---|---|---|
| `backup_copy` (new) | Starts a copy of an approved image to an approved destination. Returns a job | `backup:copy` |
| `backup_resume` (new) | Continues a copy that stopped | `backup:copy` |
| `backup_status` | Also shows copy jobs: phase, progress, speed, estimated time | `backup:read` |
| `backup_cancel` | Also stops a copy, removing only its own unfinished files | By job: `backup:copy` for a copy, `backup:create` for a backup |
| `backup_verify` | Also re-reads a copy and compares it with its manifest or baseline | `backup:read` |

`backup:copy` is a new scope, never added to `LEGACY_SCOPES`. Neither it nor `backup:create` includes the other:

- An assistant with `backup:copy` cannot start or cancel a backup.
- An assistant with `backup:create` cannot start, resume or cancel a copy.
- Because `backup_cancel` is shared, it must choose the scope from the job it is given.
- Revoking `backup:copy` stops that client's copies, as revoking `backup:create` stops its backups (D5). The
  watch in `backup_watch.py` follows `backup:create` only today.
- The consent screen describes it as: "Make copies of protected disk images on approved drives".

### Rules

1. **Owner-approved ends.** Sources and destinations are listed in `policy.json`, each with its `disk_id`.
2. **Protected from the first byte.** The destination is marked and limited to administrators before any image
   data is written, and checked again before the copy is declared complete.
3. **The drive is the one approved.** `disk_id` is checked at start, at every resume and before the final rename.
   If the drive is gone or another one answers, the job stops as `destination_lost` or `source_lost`.
4. **Verified.** The copy is read back and compared with the manifest or the baseline.
5. **Not complete until verified.** Files are written under temporary names and renamed after verification.
6. **Never deletes a source.** No tool here deletes an image. Replacing an existing image at the destination is
   refused.
7. **Resume at a safe point.** Finished files are kept. The unfinished file continues from the last position
   recorded as flushed to disk; the final hash catches anything wrong.
8. **A drive that dropped is checked.** After a lost drive, resume is refused while Windows reports the volume as
   dirty, and the job says so.
9. **A job outlives interruptions.** Its record is on the computer, so a gateway restart, an agent restart or a
   reboot leaves it there to resume.
10. **Audited** like a backup: who started it, which source and destination, and how it ended.

### Changes to the helper's policy

Today the helper accepts only a version 1 policy, and only repositories of the form `X:\WindowsImageBackup`. It
keeps one manifest per drive letter. Copying needs:

- a new policy version that lists copy sources and destinations separately from backup repositories, so a
  destination can be a folder such as `H:\Backups\P70` without becoming a place `backup_create` writes to;
- a manifest or baseline kept for each copy, not one per drive letter.

A version 1 policy keeps working and allows no copies.

### Order of work

| Step | Content | Accepted when |
|---|---|---|
| T1, first release | One Windows computer. Both kinds of source; copy, resume, status, cancel, verify; `backup:copy` | A large image of each kind is copied and verifies. The drive is unplugged mid-copy and plugged back: the copy resumes and verifies. Another drive under the same letter is refused. The computer is rebooted mid-copy and the copy resumes. No file tool can read either end |
| T2 | Between two computers | Needs its own design. It builds on direct transfers, which are not yet independently reviewed |

Interrupted-transfer recovery is part of T1: nothing is released without it.

## Decisions

| | Question | Decided by the owner |
|---|---|---|
| E1 | Reuse `backup_status`, `backup_cancel` and `backup_verify`? | Yes. Only copy and resume are new tools |
| E2 | A separate permission for copying? | Yes, `backup:copy`, from the start |
| E3 | Images without a manifest? | Supported when the owner approves them, against a baseline taken before the copy |
| E4 | May an assistant delete old copies? | No, until retention (S5) is designed |

## Out of scope

Restore, cloning, deleting images, encryption of copies, and copying to cloud storage.
