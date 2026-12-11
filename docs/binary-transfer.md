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
  file that changes during a transfer fails instead of mixing versions.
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

Devices only talk to their gateway, so a copy between two devices is a gateway job
(`src/contextbridge/computer/copyjobs.py`) that chains the tools above:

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

Incremental synchronization and conflict handling are planned on top of these jobs.

The copy tools are listed only when the caller can read from some device that offers downloads and write
to some device that offers uploads.

In the dashboard, select files or folders and choose **Copy selected to…**. Then pick the destination device and
folder, and tick **Replace files with the same name** if needed. **Transfers** shows progress (refreshing
while copies run), with Cancel and Resume.

## Upload ownership

The gateway derives a stable, namespaced owner from the authenticated client identity and listener, never from tool arguments. Internal copy jobs use their own job-bound owner. The authenticated gateway sends that identity in the agent call envelope; the agent namespaces it by gateway and enrolled-device identity and persists it in the existing private upload record. Every chunk, status, commit and cancel checks that owner before accessing the staging file. OAuth refresh for the same client does not change ownership. The ordinary scope, device and filesystem policy checks still apply.

Both peers negotiate `transfer_owner_v1`. A new gateway will not send upload calls to an older agent; a new agent refuses uploads from a gateway that does not supply trusted ownership metadata. Downloads and non-upload tools remain compatible. Ownerless records from earlier releases cannot be claimed; abandoned staging files remain subject to existing expiration cleanup. This does not persist gateway copy-job state across a gateway restart.

The upload state directory (including descendants) and reserved `*.cbpart` staging files are inaccessible through ordinary computer file tools, including search, move and recursive delete. The transfer engine alone can use its staging paths. Unrestricted command execution or an OS administrator remains outside this filesystem-policy boundary.
