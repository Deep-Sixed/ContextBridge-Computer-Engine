# Moving protected disk images

Status: **proposal, nothing implemented or authorized.** It extends [disk-backup-design.md](disk-backup-design.md).
Implementation, permission changes and deployment each need the owner's approval.

## Problem

`backup_create` writes an image into a repository that no file tool can open. That is intended (D7). But the
owner then cannot have an assistant keep a second copy on another drive: the only way is an outside program
with administrator rights, which ContextBridge neither authorizes nor audits.

It came up when an image of about 200 GB had to move to another drive, and an assistant used `robocopy`.

## Development rule

> Use ContextBridge's native tools when they can do the job. If they cannot, record what failed and why, and get
> the owner's approval before using an outside tool. Never weaken a protection to make a native tool work.

## What `copy_file` cannot do here

Read from the code, not tested against a large file. The protection is only the first obstacle.

| Obstacle | Where | Effect on a 200 GB image |
|---|---|---|
| A marked folder is hidden from the file tools | `markers.py` | `copy_file` can neither read nor write it. Intended |
| `file_checksum` and `upload_commit` hash a whole file inside one call, and the gateway waits 660 s for a call by default | `transfer.py`, `remote/hub.py` | Needs over 300 MB/s sustained. A hard disk or USB drive cannot, so the copy would fail even without a marker |
| Bytes pass through the gateway as base64 in chunks of 1 MiB, also between two folders of one computer. Direct transfer needs two different devices and is off by default | `copyjobs.py` | A local copy crosses the network twice |
| Jobs are kept in the gateway's memory | `copyjobs.py` | A gateway restart forgets the job |
| A destination is known by its path only | `copyjobs.py`, `transfer.py` | After a reconnect, another drive under the same letter is accepted |

The second and third are limitations of `copy_file` for any very large file, and are worth fixing separately.

## Design

The copy runs **on the computer**, in the backup helper (D8), as `backup_create` and `backup_verify` already do.
The gateway authorizes, starts and follows it. No image byte leaves the computer or reaches an assistant.

Reused: the helper's job records, heartbeat, cancel file and stopping on revocation; its repository checks and
disk identity; the image's manifest of SHA-256 hashes; and the transfer engine's idea of a staging file that is
verified and then renamed into place. Not reused: the relay through the gateway, and hashing inside a call.

### Tools

| Tool | Does | Scope |
|---|---|---|
| `backup_copy` | Starts a copy of a repository's image to another approved repository. Returns a job | `backup:create` |
| `backup_transfer_status` | Progress, speed and estimated time | `backup:read` |
| `backup_transfer_resume` | Continues a copy that stopped | `backup:create` |
| `backup_transfer_cancel` | Stops it and removes only its own unfinished files | `backup:create` |
| `backup_transfer_verify` | Hashes the copy again and compares it with the manifest | `backup:read` |

### Rules

1. **Owner-approved ends.** Both repositories are in the helper's `policy.json`, each with its `disk_id`. The
   assistant names them; it cannot give a free path.
2. **Protected from the first byte.** The destination is marked and limited to administrators before any image
   data is written, and checked again before the copy is declared complete.
3. **The drive is the one approved.** `disk_id` is checked at start, at every resume and before the final rename.
   If the drive is gone or another one answers, the job stops as `destination_lost`.
4. **Verified against the backup, not just the source.** The copy is read back and compared with the hashes
   recorded when the image was made, so damage in the source is found too.
5. **Not complete until verified.** Files are written under temporary names and renamed after verification.
6. **Never deletes a source.** No tool here deletes an image. Replacing an existing image at the destination is
   refused.
7. **Resume at a safe point.** Finished files are kept. The unfinished file continues from the last position
   recorded as flushed to disk; the final hash catches anything wrong.
8. **A drive that dropped is checked.** After `destination_lost`, resume is refused while Windows reports the
   volume as dirty, and the job says so.
9. **Audited** like a backup: who started it, which repositories, and how it ended. Revoking access stops it.

### Order of work

| Step | Content | Accepted when |
|---|---|---|
| T1 | Copy between two repositories of one Windows computer; status, cancel | A large image is copied and matches its manifest; no file tool can read either end |
| T2 | Resume and verify | The drive is unplugged mid-copy and plugged back: the copy continues and verifies. Another drive under the same letter is refused |
| T3 | Between two computers | Needs its own design. It builds on direct transfers, which are not yet independently reviewed |

## Open decisions

- **E1. Fewer tools?** `backup_status`, `backup_cancel` and `backup_verify` could cover copy jobs, leaving
  `backup_copy` and `backup_resume` as the only new tools. Recommended: every new tool needs a grant for every
  assistant.
- **E2. A scope of its own?** `backup:copy` would let an assistant keep copies without being able to start
  backups. Recommended: not in T1.
- **E3. Images without a manifest** (made by hand, or a restored virtual disk) have nothing to verify against.
  Recommended: out of scope in T1; the owner moves them.
- **E4. One-way rotation.** Whether an assistant may ever remove an old copy. Recommended: no, until retention
  (S5) is designed.

## Out of scope

Restore, cloning, deleting images, encryption of copies, and copying to cloud storage.
