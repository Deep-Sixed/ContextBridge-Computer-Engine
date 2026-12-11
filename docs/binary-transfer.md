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

## Device-to-device (planned)

The tools are the primitives for gateway-mediated copies and synchronization. Read chunks from device A
with `read_file_bytes` (pinning `modified_ns`) and feed each one to `upload_chunk` on device B with its
`sha256`. Commit on B with `file_checksum` from A. B then holds exactly A's bytes, or nothing. Directory
transfers, synchronization and conflict handling build on the same calls.
