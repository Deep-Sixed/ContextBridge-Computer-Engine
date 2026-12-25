# Binary transfer

ContextBridge moves files of any type (images, video, PDFs, archives, executables, documents) between
a client and a device in chunks. Every byte is checked with SHA-256, and memory use stays bounded however large the
file is. This is a Computer Engine capability (`src/contextbridge/computer/transfer.py`). It is offered over
MCP like every other device tool, and the dashboard's Files page is one client of it.

## Tools

| Tool | Scope | What it does |
|---|---|---|
| `file_checksum(path, expect_modified_ns?)` | read | Size, `modified_ns` and SHA-256 of the whole file, read in 1 MiB blocks |
| `read_file_bytes(path, offset, length?, expect_modified_ns?)` | read | One chunk (at most `filesystem.max_read_bytes`) as base64, with its own `sha256`, `size`, `modified_ns` and `eof` |
| `upload_begin(path, size, overwrite?, sha256?)` | write | Checks the destination and free space, creates a staging file, and returns `transfer_id` and `chunk_size` |
| `upload_chunk(transfer_id, offset, data, sha256?)` | write | Appends one chunk (at most `filesystem.max_write_bytes`) at exactly `offset` |
| `upload_status(transfer_id)` | write | `received` of `size`: where to resume |
| `upload_commit(transfer_id, sha256?)` | write | Verifies all bytes and the SHA-256, then places the file atomically |
| `upload_cancel(transfer_id)` | write | Deletes the staging file and nothing else |

## Guarantees

- **Policy first.** Every path goes through the device policy, the same as for every other file tool:
  readable or writable roots, symlinks resolved before the check, deny patterns, and protected paths. The
  destination is checked again at every chunk and at commit. The staging file is re-checked to be the plain
  file the session created, so a staging file replaced by a symlink is refused.
- **Nothing partial is visible.** Bytes go to `.<name>.<transfer_id>.cbpart` beside the destination. The
  destination appears only at commit, after the size and SHA-256 match, in one rename on the same
  filesystem. It is flushed to disk first.
- **Overwriting is explicit.** `upload_begin` refuses an existing file unless `overwrite=true`. Without
  it, commit never replaces a file that appeared during the upload: it uses `link()` on POSIX and
  `rename()` on Windows, and both fail if the destination exists. A replaced file keeps its permissions.
- **Integrity.** Each chunk may carry its own SHA-256 and is refused before writing if it does not match.
  The whole file's SHA-256, given at begin or at commit, must match what arrived. On a mismatch the
  staging file is deleted and the destination is left as it was. Downloads pin `expect_modified_ns`, so a
  file that changes during a transfer fails instead of mixing versions. `modified_ns` has 19 digits, more
  than a double holds, so the value is also accepted as a JavaScript client rounds it (by at most a few
  hundred nanoseconds); any other difference is a change.
- **Owned by whoever began them.** A device can't tell callers apart: the gateway sends it only the tool,
  its arguments and the authorized scopes. So the gateway records which client ran `upload_begin` and
  refuses `upload_chunk`, `upload_status`, `upload_commit` and `upload_cancel` from any other client. This
  applies on every path: MCP, the dashboard and copy jobs. The refusal is audited as `denied`, and nothing
  reaches the device. The record (`transfer-owners.json`, 0600, written atomically) sits beside the device
  registry, or the OAuth state if there is no agent listener, so uploads can resume after a gateway
  restart. A gateway with neither keeps it in memory. A session the gateway has no record of is refused,
  and the upload must start over. Records end when the upload is committed or cancelled, or after 25 hours.
- **Resumable.** Session records live in a private per-user directory
  (`$XDG_STATE_HOME/contextbridge/transfers` or `%LOCALAPPDATA%\ContextBridge\transfers`), so an upload
  survives an agent restart. Resume from `upload_status().received`. A chunk the device already has is
  acknowledged without being written again, so retries are safe. Downloads are stateless: read from any
  offset. Abandoned uploads are removed after 24 hours.
- **Bounded memory.** One chunk at a time on the device, the gateway and the dashboard. A 32 MiB copy
  peaks under 6 MiB in the tests, whatever the file size.
- **Audited without contents.** Transfer calls are logged like every tool call: path, offset, size,
  transfer id and SHA-256. Chunk data is recorded only as `data_bytes` and `data_sha256`.
- **Older agents.** An agent from before this protocol does not list these tools. The gateway never sends
  them to it, and the dashboard says the device needs upgrading. Results carry `protocol: 1` for
  future revisions.

## Dashboard

The Files page (`/devices/files`) uses the same tools through the gateway's router, under
`remote.allow_scopes`, `remote.allow_devices` and each device's grant. Calls are audited as
`client=owner_dashboard`.

- **Download** streams the file as `application/octet-stream`, `attachment`, with `nosniff` and a sandbox
  CSP, so it is never rendered. A whole download is hashed as it streams and compared with
  `file_checksum`; on a mismatch the connection is cut and the browser marks the download failed. The
  response carries `Repr-Digest`, an `ETag` derived from the SHA-256, and `Accept-Ranges`. Range requests
  (with `If-Range`) let a browser resume.
- **Upload** is driven by `oauth/static/transfer.js`, the only script the dashboard runs (`script-src
  'self'`, Files pages only). It hashes the file incrementally in the browser, sends one chunk per request
  with retries, shows progress and speed, and offers Pause and Cancel. It asks before replacing a file.
  Unfinished uploads are remembered in `localStorage` (names and ids, never contents); choosing the same
  file again in the same folder resumes it. JSON requests carry the CSRF token in a header.

## Device-to-device copies

By default devices only talk to their gateway, so a copy between two devices is a gateway job
(`src/contextbridge/computer/copyjobs.py`) that chains the tools above. When both devices opted in to
direct transfers, the job first tries to move each file's bytes straight between them over the LAN or
Tailscale, writing into the same upload session, and falls back to the steps below if that fails; the
gateway still authorizes, commits and audits. See [p2p-transfers.md](p2p-transfers.md). The relay:

1. `file_checksum` on the source gives the size, version (`modified_ns`) and SHA-256.
2. `upload_begin` on the destination with that SHA-256, so the destination itself refuses any other bytes.
3. `read_file_bytes` on the source, pinned to that version, then `upload_chunk` on the destination with the
   chunk's SHA-256. The gateway holds one chunk at a time.
4. `upload_commit` on the destination verifies the whole file and places it atomically.

| Tool | Scope | What it does |
|---|---|---|
| `copy_file(source_path, destination_path, source_device, destination_device, overwrite?, recursive?, wait_seconds?)` | read on the source, write on the destination | Starts a background copy of a file, or with `recursive=true` a folder, and returns its progress after up to `wait_seconds` |
| `copy_status(job_id?, wait_seconds?)` | read | One job's state and progress (`bytes_done`, `percent`, `bytes_per_second`, `eta_seconds`), or your recent jobs |
| `copy_cancel(job_id)` | write | Stops the copy and deletes the destination's staging file |
| `copy_resume(job_id, wait_seconds?)` | read and write | Continues a stopped copy from the bytes the destination already has |

- **Authorization per call.** Every device call a job makes is authorized like an assistant's own:
  read on the source and write on the destination in the caller's grant, `remote.allow_scopes`,
  `remote.allow_devices`, each device's registry grant, and then each device's own policy and scope
  ceiling. Before each call the caller's OAuth token is looked up again. A revoked grant, an expired token
  or a narrowed grant stops the copy at the next chunk, and `copy_resume` continues it with the caller's
  new token.
- **Interruptions.** A device going offline stops the copy and leaves it resumable, because the
  destination keeps its upload session. If the source changed in the meantime, resuming discards the old
  partial copy and starts over with the new version (`restarted: true`). A source that changes *during*
  a copy fails it; versions are never mixed.
- **Privacy.** A client sees and controls only its own jobs. The dashboard, acting as the owner, sees all
  of them.
- **Audit.** `copy_started`, `copy_completed`, `copy_failed`, `copy_cancelled` and `copy_resumed` events,
  plus every underlying device call with the job id. No file contents.
- **Limits.** Four copies run at once and the rest wait. Jobs live in the gateway's memory: a gateway
  restart forgets them, and destination staging files then expire after 24 hours.

### Folders

`copy_file(..., recursive=true)` copies a folder and everything in it. `destination_path` is the new
folder; if it already exists, the copy goes into it.

1. The gateway lists the source folder one level at a time with `list_directory`, so the device's
   policy decides what is visible: hidden and denied entries are never listed. A folder holding more
   entries than the device lists at once fails with a clear message instead of copying part of it. One
   job copies at most 20,000 files and folders.
2. It creates the same folder tree on the destination, empty folders included. Copying a folder into
   itself is refused.
3. It copies each file exactly as above, so each one is verified and placed atomically. The folder as a
   whole is not atomic.

- **Existing files** are skipped and reported unless `overwrite=true` replaces them.
- **Per-file failures** (a file the destination's policy refuses, a source file that changes mid-copy)
  are recorded, the other files carry on, and the job ends `failed` and resumable.
- **A device going offline or a revoked credential** stops the whole job. Resuming retries only the
  files that did not finish and continues the one in progress. Finished files aren't copied again, and
  the folder isn't listed again.
- **Symlinks** are neither followed nor copied; they are reported as skipped.
- **Cancel** removes the partial copy of the file in progress. Files already copied stay.
- **Progress** reports `files` (total, done, skipped, failed), the `current` file, and up to 20
  `problems`.

### Folder sync

`sync_folders(source_path, destination_path, source_device, destination_device, delete_extra?, overwrite_newer?, dry_run?)`
makes the destination folder match the source, in one direction. It needs read on the source, and read
and write on the destination. It runs as a copy job, so `copy_status`, `copy_cancel` and `copy_resume`
apply.

1. **Plan.** Both folders are listed as for a folder copy. A destination folder that does not exist yet
   counts as empty, and the run creates it. Each source file is then:
   - *new*, if it isn't at the destination;
   - *unchanged*, if the sizes match and the SHA-256 on both sides matches;
   - *changed* otherwise.

   A changed file that was modified more recently at the destination is **kept** (`newer_kept`) unless
   `overwrite_newer=true`. A file whose name is used by a folder or link at the destination is reported
   as a clash and left alone. Files only at the destination are **kept** unless `delete_extra=true`.
2. **Preview.** With `dry_run=true` the job stops after planning and changes nothing. It returns `plan`
   (the counts) and `changes` (up to 200 entries: path and action). The dashboard's **Preview** button
   and **Run this sync** use this. Running makes a fresh plan.
3. **Run.** New and changed files are copied exactly as in a folder copy: verified, and placed atomically.
   Extra files are deleted with the destination's `delete_file`, so they go to its trash where it keeps
   one. Deletions happen **only after every copy succeeded**; otherwise nothing is deleted and the job can
   be resumed.

Safety:
- **Overlapping folders are refused.** For example, syncing a folder into its own parent with
  `delete_extra` would otherwise delete the source.
- Entries the destination's policy hides or denies are never listed, so they are never deleted. Neither
  are its `.contextbridge-trash` and upload staging files, or links.
- The plan compares contents, not timestamps alone, so unchanged files are never sent again.

### Incremental sync

After each successful sync, the gateway records, per folder pair (devices and resolved folders), every file
the sync left identical on both sides: the source's and the destination's size and modification time as
their folders listed them, and the SHA-256. The record is a private JSON file (0600, in a 0700
`sync-state` folder beside the device registry or OAuth state), written atomically. A gateway without a
state folder keeps it in memory. The next sync of the same pair uses it:

| Since the last sync | Plan |
|---|---|
| Neither side changed | `unchanged`, counted in `quick`. **Nothing is read** on either device |
| Touched, but both sides still have the same bytes | `unchanged`, after one hash on each side; the record is refreshed |
| Only the source changed | `changed`: the destination is updated, whatever the timestamps say |
| Only the destination changed | `newer_kept`: an edit made there, kept unless `overwrite_newer=true` |
| Both changed | `conflicts`: kept and reported, and it stays a conflict on later syncs until resolved, for example with `overwrite_newer=true` |
| Deleted at the destination | `new`: copied again |
| No record for the file | The full comparison: sizes, then SHA-256 on both sides; `newer_kept` falls back to timestamps |

- `verify=true` ignores the record and compares every same-size file by SHA-256 (`hashed` counts them).
- `incremental` in the result says whether a record was used.
- Previews and failed syncs don't change the record. An unreadable record means a full comparison.
- Change detection relies on each side's reported size and modification time, like rsync's quick check.
  A tool that rewrites a file and then restores its old modification time and size goes unnoticed;
  `verify=true` catches that.

### Two-way sync

`sync_folders(..., two_way=true, on_conflict?, propagate_deletes?)` sends changes in both directions.
The record of the pair's last sync is the state both folders last agreed on, so each side's changes since
then are known:

| Source since last sync | Destination since last sync | Action |
|---|---|---|
| changed | unchanged | copied to the destination (`to_destination`) |
| unchanged | changed | copied to the source (`to_source`) |
| changed | changed | **conflict**: unchanged if both now hold the same bytes, otherwise settled by `on_conflict` |
| new | absent | copied over; the same applies the other way |
| unchanged | deleted | deleted at the source with `propagate_deletes=true`, otherwise copied back |
| changed | deleted | **the edit wins**: copied back, never deleted (`edits_kept`) |

`on_conflict`:
- `skip` (default): both versions are left alone and reported, and the file stays a conflict on later
  syncs until it is resolved.
- `newer`: the more recently modified version wins on both sides.
- `source` or `destination`: that side's version wins.
- `both`: nothing is lost. The newer version keeps the name on both sides, and the other is kept on both
  sides as `name (conflict from DEVICE YYYY-MM-DD HHMM).ext`. This takes three steps (rename the losing
  copy, copy the winner over, copy the renamed copy across). If one step fails, the steps after it don't
  run, and the job stops resumable.

Two-way sync:
- Needs read and write on **both** devices.
- Refuses overlapping folders.
- Creates folders that exist on either side, on the other.
- Deletes only after every copy succeeded, through `delete_file`, so a device that keeps a trash keeps the
  deleted files.
- Doesn't take `delete_extra` or `overwrite_newer`; `propagate_deletes` and `on_conflict` replace them.
- Files that differ on both sides with no record (never synced) are treated as conflicts.
- Passes on **folder deletions** with `propagate_deletes=true` (see below).

#### Folder deletions

The sync record also lists the folders both sides held after the last sync. So a folder that exists on
one side only is either **deleted on the other side since then** (it is in the record) or **new** (it is
not). A record written before folders were kept lists none, so every folder counts as new and nothing is
deleted.

- **New folder:** created on the other side.
- **Deleted folder, without `propagate_deletes`:** put back, like a deleted file.
- **Deleted folder, with `propagate_deletes`:** deleted on the other side **as one recoverable delete**
  (to the trash where the device keeps one), only if nothing in it there changed since the last sync.
  That means every file in it is unchanged, there is no new subfolder and no link, and nothing in it is a
  conflict. Then `folders_deleted_at_source` or `folders_deleted_at_destination` is counted.
- **Deleted folder that changed inside on the other side:** the folder is **kept** (`folders_kept`). The
  new or edited files in it are copied back and recreate the folder where it was deleted. Unchanged files
  in it follow the deletion one by one.
- As with files, folders are deleted only after every copy succeeded and while both devices are
  reachable. A device going offline stops the job before any deletion.

With `verify=true` a two-way sync still uses the record to tell which side changed; it only compares
every file by SHA-256 instead of trusting unchanged sizes and times.

The two sides are told apart by folder, never by device name, so two folders on one device sync the same
way as two devices.

The dashboard's sync picker offers **One way** or **Both ways**, the conflict choice, and passing on
deletions. Transfers shows what went each way, conflicts settled or left alone, and edits kept over
deletions.

The copy tools are listed only when the caller can read from some device that offers downloads and write
to some device that offers uploads.

In the dashboard, select files or folders and choose **Copy selected to…**. Then pick the destination device and
folder, and tick **Replace files with the same name** if needed. **Transfers** shows progress (refreshing
while copies run), with Cancel and Resume.

## Upload ownership

Ownership is enforced twice, independently:

1. **On the gateway** (PR #109): `transfer-owners.json` records which client began each upload, and the
   gateway refuses the other session tools from any other client before anything reaches the device. See
   *Owned by whoever began them* above.
2. **On the device** (PR #110, below): the device's own upload record stores a namespaced owner, and the
   agent refuses calls from any other owner itself. This also holds against a second gateway, or a
   gateway that lost its record. For copy jobs, the device's owner is bound to the job as well as the
   client, so two copy jobs of one client can't touch each other's uploads.

A call must pass both. The rest of this section describes the device side.

The gateway derives a stable, namespaced owner from the authenticated client identity and listener, never from tool arguments. Internal copy jobs use their own job-bound owner. The authenticated gateway sends that identity in the agent call envelope; the agent namespaces it by gateway and enrolled-device identity and persists it in the existing private upload record. Every chunk, status, commit and cancel checks that owner before accessing the staging file. OAuth refresh for the same client does not change ownership. The ordinary scope, device and filesystem policy checks still apply.

Both peers negotiate `transfer_owner_v1`. A new gateway will not send upload calls to an older agent; a new agent refuses uploads from a gateway that does not supply trusted ownership metadata. Downloads and non-upload tools remain compatible. Ownerless records from earlier releases cannot be claimed; abandoned staging files remain subject to existing expiration cleanup. This does not persist gateway copy-job state across a gateway restart.

The upload state directory (including descendants) and reserved `*.cbpart` staging files are inaccessible through ordinary computer file tools, including search, move and recursive delete. The transfer engine alone can use its staging paths. Unrestricted command execution or an OS administrator remains outside this filesystem-policy boundary.
