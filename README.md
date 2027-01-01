# ContextBridge

A self-hosted MCP gateway that gives AI assistants authenticated, policy-controlled access to your own computers. ContextBridge has no runtime dependency on any hosted relay: its own gateway, agents, and transport do the work.

It has two routes, each with its own server, port, and credential:

| Route | Module | Tools | Credential |
|---|---|---|---|
| Filesystem | `contextbridge.filesystem.gateway` | file tools inside configured directories (see [Filesystem route](#filesystem-route)) | `CONTEXTBRIDGE_FS_AUTH_TOKEN` |
| Computer | `contextbridge.computer` | files, search, documents, commands, sessions, processes, devices; opt-in window and media inventory | `CONTEXTBRIDGE_COMPUTER_TOKEN` |

Each route accepts only its own token, and each refuses to start if its token matches the other route's, when both are set in its environment.

The computer route can also serve ChatGPT, Claude, and other remote MCP clients through a second, OAuth-protected endpoint. Each client gets only the permissions and devices you approve for it (see [Remote MCP clients](#remote-mcp-clients-chatgpt-claude)).

## Installation

```sh
python3 -m pip install -e '.[test]'
python3 -m pytest        # includes acceptance tests that launch the gateways and an agent as real processes
```

ContextBridge requires Python 3.11+ and FastMCP 3.x (`fastmcp>=3,<4`). It has no runtime dependency on Node or npx, and the acceptance tests run both gateways in an environment without them.

`tests/test_fs.py` covers the filesystem operations and path rules, and `tests/test_fs_gateway.py` pins the filesystem route's MCP contract (tool set, annotations, schemas, reported version, default-deny for every other method) and starts its entrypoint. CI runs the whole suite on Ubuntu and Windows, with Python 3.11 against the oldest supported FastMCP (3.0.0) and Python 3.13, 3.14 and 3.15 against the newest 3.x release.

## Filesystem route

`python -m contextbridge.filesystem.gateway` (or `./scripts/run-contextbridge-fs.sh`) is a separate MCP server on port 8794. It gives agents file access inside the directories listed under `filesystem.roots` in `configs/contextbridge-fs.yaml`. The shipped config lists none, so the route refuses to start until you add some.

```sh
export CONTEXTBRIDGE_FS_AUTH_TOKEN="<a different strong secret>"
./scripts/run-contextbridge-fs.sh
```

`CONTEXTBRIDGE_FS_AUTH_TOKEN` is required, must be at least 32 characters (for example `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`), and must differ from `CONTEXTBRIDGE_COMPUTER_TOKEN` when that is set. Set `CONTEXTBRIDGE_FS_CONFIG` to use another config file.

MCP clients connect over streamable HTTP to `http://127.0.0.1:8794/mcp` and send `Authorization: Bearer <CONTEXTBRIDGE_FS_AUTH_TOKEN>`. Every HTTP route requires the token, including `GET /`, which returns the service name, the MCP path, and the tool names. A request without a valid token gets `401` and is audited as `auth`.

| Setting | Default | Purpose |
| --- | --- | --- |
| `serve.host` | `127.0.0.1` | Listen address; keep it on loopback |
| `serve.port` | required | Listen port (`8794` in `configs/contextbridge-fs.yaml`) |
| `name` | `ContextBridge Files` | Server name reported in `serverInfo` and by `GET /` |
| `CONTEXTBRIDGE_FS_AUDIT_LOG` or `serve.audit_log` | unset | Audit log file (see **Audit** below) |
| `serve.forwarded_allow_ips` | unset | Proxy addresses whose `X-Forwarded-For` is trusted for the audited `peer` |
| `CONTEXTBRIDGE_MCP_TOOL_TIMEOUT_SECONDS` | `10` | Timeout for a tool call |
| `CONTEXTBRIDGE_MCP_METADATA_TIMEOUT_SECONDS` | `5` | Timeout for `initialize` and `tools/list` |
| `filesystem` | required | Roots and limits (below) |

Where a setting has both an environment variable and a config key, the environment variable wins. An unset, unparsable, or non-positive timeout falls back to the default. Relative paths in the config are resolved against the config file's directory.

Other MCP methods are default-deny: `resources/list`, `resources/templates/list` and `prompts/list` return empty lists, `ping` is answered, and every other request (for example `resources/read`, `prompts/get`, `logging/setLevel`) is rejected and audited. Error details are masked from clients.

**Path rules:** every path must be absolute or start with `~` (the server user's home directory). It is resolved with symlinks followed and must land inside a root, so `..` and symlinks cannot reach outside. Roots are read-only unless they set `writable: true`, must exist, and must not overlap. The server's MCP `instructions` list each root and whether it is writable. Write tools are only advertised when at least one root is writable, and calls to any tool outside the advertised set are denied and audited.

| Tool | Input | Notes |
| --- | --- | --- |
| `read_file` | `path`, `offset`, `length` | UTF-8 text by line; a negative `offset` reads the last lines; `length` defaults to 1000 |
| `read_multiple_files` | `paths` | Up to 50 files; one file's error does not fail the rest |
| `list_directory` | `path`, `depth` | `depth` 1–10, default 2; symlinks are listed, not followed |
| `get_file_info` | `path` | Size, timestamps, permissions, type, whether it is a symlink |
| `write_file` | `path`, `content`, `mode` | `rewrite` (replaces an existing file atomically, keeping its permissions) or `append`; the parent must exist |
| `edit_block` | `file_path`, `old_string`, `new_string`, `expected_replacements` | Exact text; fails unless the match count equals `expected_replacements` (default 1). When `old_string` is not found, the error shows the closest text (see **Near misses** below) |
| `create_directory` | `path` | Creates missing parents |
| `move_file` | `source`, `destination` | Moves or renames; refuses a destination that already exists |
| `delete_file` | `path`, `recursive` | Moves the item to `<root>/.contextbridge-trash/`; a non-empty directory needs `recursive` |
| `start_search` | `path`, `pattern`, `search_type`, `file_pattern`, `ignore_case`, `literal`, `include_hidden`, `context_lines`, `max_results`, `timeout_ms` | Starts a recursive search in the background and returns a `search_id`, its status, and the first 100 results |
| `get_more_search_results` | `search_id`, `offset`, `length` | A page of results (up to 500); a negative `offset` counts from the end |
| `stop_search` | `search_id` | Stops a running search; the results found so far stay available |
| `list_searches` | none | Recent searches with their status and result counts |

**Near misses:** when `edit_block` finds no copy of `old_string`, its error gives the line where the closest text starts, how similar it is, and the differences marked `{-in old_string-}{+in the file+}`, with tabs, `\r` and other invisible characters spelled out. It says when the texts differ only in whitespace or only in line endings. Text less than 70% similar is reported without a diff. The search takes at most one second and skips an `old_string` over 4,000 characters. The error goes to the client only; the audit log records the error type, never this text.

Read tools, including the four search tools, are annotated read-only and are offered even when every root is read-only. `write_file`, `edit_block` and `delete_file` are marked destructive.

**Search:** `search_type` is `files` (the default) or `content`.

- A `files` search matches file and directory names. The pattern is a glob if it contains `*`, `?` or `[`, and a substring otherwise.
- A `content` search matches each line of a text file against a regular expression (Python `re` syntax), or against a plain string with `literal: true`. Results have the `path`, the 1-based `line` number and the line's `text`, plus `before` and `after` lists when `context_lines` (0–10) is set.
- `ignore_case` defaults to true. `file_pattern` limits which files are searched, for example `*.py` or `*.{ts,tsx}|*.md`, and is matched against file names case-insensitively. With `file_pattern` set, a `files` search reports only files, not directories.
- Hidden entries (names starting with `.`) are skipped unless `include_hidden` is true.

The search starts at `path` (a directory, or a single file for a `content` search) and walks every level below it. Symlinks are reported by a `files` search but never followed, and the trash is never searched. A `content` search skips binary files (a NUL byte in the first 8 KiB) and files over `max_search_file_bytes`, and reports the counts in `skipped`. Lines longer than 500 characters are cut, and a match on a cut line is marked `truncated`.

`start_search` waits up to one second, so a quick search returns complete. A longer one keeps running, and `get_more_search_results` returns its results so far, with `status: "running"` and `has_more: true` until it finishes. The final status is `completed`, `cancelled`, `timed_out` or `failed`; `limit_reached` is true when `max_results` (default 500, at most 5000) or the 8 MiB per-search cap stopped it early.

Each search runs in its own worker process (`src/contextbridge/filesystem/search_worker.py`, started with `python -I`), so `stop_search` and `timeout_ms` (default 30000, at most 300000) stop it even inside a slow regular expression. On Linux and macOS the worker also sets an alarm a few seconds past its timeout, so it ends even if the server dies first. At most 4 searches run at once. The 10 most recent are kept in memory, and the oldest finished one is dropped to make room, so search ids are not kept across restarts. Searches are shared: every client with the route's token can list, page through and stop them.

**Deletion is recoverable:** each deleted item is kept under `.contextbridge-trash/<trash_id>/`, next to a `<trash_id>.json` file recording its original path. No tool can read, list, change or empty the trash; recover or purge items from the host.

**Limits:** `max_read_bytes` and `max_write_bytes` (1 MiB each by default) cap a response and a write, `max_list_entries` (1000) caps a listing, and `max_search_file_bytes` (10 MiB) is the largest file a content search reads. Text must be UTF-8; binary files are refused.

**Audit:** each MCP request except `ping`, and each HTTP request rejected by auth, is one JSON line with `route: "fs"`, written to stderr (prefixed `[fs audit] `) and, if set, to `CONTEXTBRIDGE_FS_AUDIT_LOG` (or `serve.audit_log`). The file is opened without following symlinks, must be a regular file, and is set to mode `0600`. Each line has a unique `request_id`. Denied tools and methods are logged with `detail: "policy_denied"` and without their arguments; requests rejected by bearer auth are logged as `tool: "auth"` with `missing_token`, `invalid_token`, or `forbidden`. Client-supplied strings are cut to 200 characters. The `peer` field is the TCP peer address; `X-Forwarded-For` is ignored unless `serve.forwarded_allow_ips` lists the proxy. Paths are logged as the client sent them, with byte counts for reads and writes and the trash location for deletes. Refused paths are logged with `detail: "path_denied"`. Search events include `search_id` and result counts; patterns are logged only by length and hash.

**Known limits:** checks run before each operation, so another local process that swaps a symlink in between can still redirect it; only the final component is opened with `O_NOFOLLOW`. Likewise, a destination created between `move_file`'s check and the rename is replaced. Hard links that already exist inside a root are not detected.

## Computer route

The computer route serves files, search, commands, processes, and documents on the gateway's own machine and on enrolled remote devices. Every tool takes a `device` argument: `local` (the gateway's own machine, the default) or the name of an enrolled remote device (see [Remote devices](#remote-devices)). Where the gateway has no local device, or the client's grant leaves it out, there is no default: the tools list `device` (or a copy's `source_device` and `destination_device`) as required. `list_devices` shows what is reachable. A tool is offered only when some device's policy enables it:

| Tool | Enabled on a device when |
|---|---|
| `list_directory`, `read_file`, `get_file_info`, `search_files`, `search_code`, `get_system_info` | always (read-only) |
| `file_checksum`, `read_file_bytes` | always (read-only): download any file type in chunks, with SHA-256 (see [Binary transfer](docs/binary-transfer.md)) |
| `get_duplicate_scan_status`, `get_duplicate_report` | always (read-only): follow and read scans for files that are identical in every byte (see [Duplicate files](#duplicate-files)) |
| `start_duplicate_scan`, `resume_duplicate_scan`, `stop_duplicate_scan` | `computer:duplicate_scan` in the device's `scopes` (not there by default) |
| `save_duplicate_report` | writable roots: writes a scan's report to a new CSV or JSON file |
| `write_file`, `edit_block`, `create_directory`, `move_file` | `filesystem.writable_roots` is non-empty, or `filesystem.drives: write` (the same goes for "writable roots" below) |
| `upload_begin`, `upload_chunk`, `upload_status`, `upload_commit`, `upload_cancel` | `filesystem.writable_roots` is non-empty: resumable uploads of any file type, verified with SHA-256 and placed atomically |
| `copy_file`, `sync_folders`, `copy_status`, `copy_cancel`, `copy_resume` | Gateway tools: copy a file, or a folder with `recursive=true`, between devices (or within one) in the background, or keep folders in sync, one way or both ways (incremental, with conflict handling and a dry-run preview), needing read on the source and write on the destination (see [Device-to-device copies](docs/binary-transfer.md#device-to-device-copies)) |
| `delete_file` | writable roots, and `filesystem.delete` is `trash` (default) or `permanent` |
| `list_deleted`, `restore_deleted` | writable roots, and `filesystem.delete: trash` |
| `empty_trash` | writable roots, `filesystem.delete: trash`, and `filesystem.empty_trash: true` (off by default): permanently removes one trash item, or all of them |
| `read_document` | always (read-only) |
| `write_document`, `edit_document`, `write_spreadsheet`, `edit_pdf` | `filesystem.writable_roots` is non-empty |
| `run_command`, `start_process`, `read_process_output`, `interact_with_process`, `force_terminate`, `list_sessions` | `commands.mode` is not `disabled` |
| `list_processes` | `processes.list: true`. It shows each process's program, not its arguments, unless `processes.command_lines: true`: arguments often carry tokens or passwords, and this tool needs only read access |
| `kill_process` | `processes.allow_kill: true` |
| `list_windows`, `get_desktop_session` | `desktop.observe: true` (see [Desktop and media inventory](#desktop-and-media-inventory)) |
| `lock_screen` | `desktop.observe: true`, on Windows, and `desktop:lock` in the device's `scopes` |
| `request_desktop_access`, `capture_screen`, `end_desktop_access` | `desktop.capture: application`, on Windows (see [Screen capture](#screen-capture)). `capture_screen` also needs the person at the computer to have allowed it |
| `live_view` | `desktop.live.enabled: true`, on Windows, with `contextbridge[live-view]` installed (see [Live view](#live-view)). The person at the computer must have allowed it |
| `live_act` | also `desktop.live.control: true` (see [Mouse and keyboard](#mouse-and-keyboard)). The person must have allowed control |
| `get_clipboard_info` | `clipboard.observe: true`, on Windows (see [Clipboard](#clipboard)) |
| `read_clipboard_image` | `clipboard.read_image: true`, on Windows (see [Clipboard](#clipboard)) |
| `read_clipboard_text` | `clipboard.read_text: true`, on Windows (see [Copied text](#copied-text)). It also needs the person at the computer to allow it |
| `media_inventory` | `media.discover: true` |
| `list_hardware`, `list_disks`, `list_volumes` | `hardware.discover` is not `false` (on by default; read-only) |
| `backup_plan`, `backup_list`, `backup_get` | `backup.repositories` is non-empty (off by default; read-only; see [Disk backups](#disk-backups)) |
| `backup_create`, `backup_status`, `backup_cancel`, `backup_verify` | `backup.create: true`, on Windows (see [Making a backup](#making-a-backup-windows)) |
| `enable_device`, `disable_device` | `hardware.control: true`, on Windows or Linux (see [Hardware and storage discovery](#hardware-and-storage-discovery)) |
| `wake_device` | Gateway tool: wakes an offline computer listed under `wake.targets` in the gateway's config, through a relay device on its network that set `wake.relay: true` (see [Wake-on-LAN](#wake-on-lan)) |
| `browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_press_key`, `browser_tabs`, `browser_take_screenshot`, `browser_close` | `browser.enabled: true` (off by default) with `playwright` installed (`pip install 'contextbridge[browser]'`) and explicit `browser.allowed_sites` (see [Managed browser](#managed-browser)). `browser_take_screenshot` also requires `browser.screenshots: true`. |
| `list_devices` | always |

### Running it

The computer route serves HTTP on a loopback address only. It will not start without its own token of at least 32 characters, a loopback `serve.host`, and a writable `serve.audit_log`.

```sh
export CONTEXTBRIDGE_COMPUTER_TOKEN="$(openssl rand -hex 32)"   # keep it in your secret manager
./scripts/run-computer.sh                                       # http://127.0.0.1:8791/mcp
```

Set `CONTEXTBRIDGE_COMPUTER_CONFIG` to use another config file.

Local MCP clients connect with the token as a bearer header. For example, in Claude Code:

```sh
claude mcp add --transport http contextbridge http://127.0.0.1:8791/mcp \
  --header "Authorization: Bearer $CONTEXTBRIDGE_COMPUTER_TOKEN"
```

There is no unauthenticated mode. Every MCP request is checked against the token.

### Authorization

These checks run on **every tool call**, at the moment it executes:

1. **Token scope.** The bearer token must carry the tool's scope: `computer:read` (file reading, search, duplicate reports, system info, hardware and storage discovery, process listing, `list_devices`), `computer:write` (file changes), `computer:execute` (commands and sessions, and `enable_device`/`disable_device`), `computer:process` (`kill_process`), `computer:duplicate_scan` (with `computer:read`, starting, resuming and stopping scans; see [Duplicate files](#duplicate-files)), `desktop:observe` (`list_windows`, `get_desktop_session`), `desktop:lock` (`lock_screen`), `desktop:app_capture` (`capture_screen`), `desktop:live` (with `desktop:app_capture` and `desktop:capture`, `live_view`; see [Live view](#live-view)), `desktop:act` (with those, `desktop:app_act` and `computer:execute`, `live_act`), `desktop:consent_request` (with `desktop:app_capture`, `request_desktop_access`; `end_desktop_access` needs only `desktop:consent_request`), `clipboard:observe` (`get_clipboard_info`), `clipboard:read_image` (`read_clipboard_image`), `clipboard:read_text` (`read_clipboard_text`; see [Clipboard](#clipboard)), `media:discover` (`media_inventory`), `admin:write` (`stop_service`; starting, restarting and reconfiguring services also need `computer:execute`; see [Services](#services)), `logs:read` (`read_logs`), `logs:security` (with `logs:read`, the security log; see [Logs](#logs)), `registry:read` (`read_registry`; `write_registry` needs `admin:write` and `computer:execute`; see [Registry](#registry)), `backup:read` (`backup_plan`, `backup_list`, `backup_get`, `backup_status`, `backup_verify`; see [Disk backups](#disk-backups)), `backup:create` (`backup_create`, `backup_cancel`), `browser:observe` (`browser_snapshot`, `browser_take_screenshot`, `browser_tabs` with `action: "list"`), or `browser:act` (`browser_navigate`, `browser_click`, `browser_type`, `browser_press_key`, `browser_close`, and `browser_tabs` with `new`/`select`/`close`; see [Managed browser](#managed-browser)). `auth.scopes` in the config sets what the token carries; without it the token carries the first six (the fixed `LEGACY_SCOPES` set: a scope added in a later release is never granted by default and must be listed), but the shipped `configs/computer.yaml` grants only the four `computer:*` scopes. When a tool needs more than one scope, the token must carry all of them. Tools outside those scopes are hidden from the tool list and refused if called anyway.
2. **Device.** A remote (OAuth) client may only use the devices its grant names. The local token reaches every device. The device must exist and be online. Its policy must enable the tool. A remote device must also have been granted the tool's scope when it was paired.
3. **Device's own scope check.** A remote device's agent checks every call's scopes again itself, independently of the gateway. It works out what the call needs from the tool and its arguments, and refuses it unless every scope is within the device's own `scopes` list in `agent.yaml` and was authorized by the gateway for that call. `scopes` is set only by the device's owner, never by the gateway; without it the device allows the six scopes above, and a scope added in a later release must be listed there. Tools needing a scope outside it are not offered. A gateway that skips a check, disagrees about what a call needs, or is compromised therefore cannot get more on a device than that device's owner allows. What the device does *not* do is authenticate the AI client or check its OAuth grant: it trusts the gateway's statement of which scopes it authorized, so a compromised gateway could claim any scope within the device's list. Keep each device's `scopes` as narrow as its use allows, and treat `computer:execute` as administrative access: commands can do much of what narrower tools do. Details: [trust boundary](docs/phase-1-system-admin-design.md#trust-boundary).
4. **Policy checks.** The device's engine re-validates every path, command, working directory, and limit before acting. For a remote device, that's the agent on that machine, under its own policy.

### Policy

- **Paths.** Every path resolves through symlinks before it is checked, so neither `..` nor a symlink can escape `filesystem.roots`. Writes are allowed only inside `filesystem.writable_roots`. Any path with a component matching a `deny` glob (`.ssh`, `.env*`, `*.pem`, `*.kdbx`, and so on), in any letter case, is hidden from listings and searches and refused for reads and writes. `filesystem.deny` replaces the built-in list, so later additions to that list no longer reach the device; `filesystem.deny_extra` adds names to it instead. The policy file and the audit log can never be written or moved through ContextBridge.
- **External drives.** `filesystem.roots` is read once, at startup, and every folder in it must exist then. For drives that come and go, set `filesystem.drives` instead of listing them:

  ```yaml
  filesystem:
    roots: ["C:/"]            # always present; the agent does not start without it
    writable_roots: ["C:/"]
    drives: write             # off (default) | read | write
  ```

  A drive then works within a second or so of being plugged in, under whatever letter it gets, and is refused again once removed. `list_devices` and the dashboard show it within about 5 seconds.
  - **Windows:** every local drive letter counts, internal data drives included, because Windows reports an external hard disk and an internal one alike. Network drives, optical drives and `subst` letters don't count.
  - **Linux and macOS:** local file systems mounted under `/media`, `/run/media` or `/Volumes`.
  - **Left to the config:** the Windows system drive, any drive holding a folder you list in `roots` or `writable_roots` (it keeps exactly the access you gave it), and any drive holding the agent's own code, config or state.
  - **Same rules otherwise.** Deny patterns apply, links can't lead off the drive to somewhere else that isn't allowed, and each drive has its own trash, which still restores correctly if the drive returns under another letter.
  - **Any drive means any drive.** Whatever someone plugs in is opened to clients allowed to use this device. Use `read` if they only need to read.
  - **Disk images are not hidden.** An image made with Clonezilla, Rescuezilla or similar holds every file of the disk, the ones deny patterns hide included, and any client that may read files here can read it. Leave `drives` off on a computer where you plug such a drive in.
- **Limits.** Reads, writes, search results, and search time all have caps. A `search_code` regular expression is matched in a separate worker process that is killed when `max_search_seconds` runs out, so a slow pattern cannot stall the gateway or an agent. Rewrites are atomic and preserve file mode. `edit_block` fails unless the match count is exactly what the caller expected; when `old_string` is not found, the error shows the closest text, as on the filesystem route (**Near misses** above).
- **Commands.** `allowlist` mode runs one program per call without a shell. The program must be on the allowlist, and pipes, redirects, `;` and `&&` are refused before anything runs. `unrestricted` mode runs through a shell: `bash -c` by default (PowerShell on Windows), or whatever `commands.shell` names (`bash`, `sh`, `powershell`, `pwsh`, `cmd`, or an argv list). The working directory must be inside a readable root. Every command has a hard timeout (`max_timeout_seconds` caps whatever the caller asks for), and a timed-out command is killed along with every process it started. Output is capped in memory, keeping the head and the tail. Variables that look like credentials (`*TOKEN*`, `*SECRET*`, `*PASSWORD*`, …) are removed from the child's environment, and both route tokens (`CONTEXTBRIDGE_FS_AUTH_TOKEN`, `CONTEXTBRIDGE_COMPUTER_TOKEN`) are always removed, whatever `env_strip` says, as is the retired `MCP_AUTH_TOKEN`. On Linux every ContextBridge server also marks itself non-dumpable at startup, so a command cannot read the tokens back out of the server's own `/proc/<pid>/environ` (`ps e` shows exactly that); as a side effect the servers write no core dumps and attaching a debugger to one needs root.
- **Sessions.** `start_process` runs long or interactive programs in the background. Concurrent sessions are capped (`max_sessions`) and each is killed when it reaches `max_session_seconds`.
  - **Long commands.** A `run_command` call returns only when the command ends, and MCP clients often stop waiting for a tool call after about a minute (Claude's does, for one). The command then keeps running to its own `timeout_seconds`, but its result is lost. So `run_command`'s description and the server's instructions tell clients to use `start_process` for anything that may take longer than about 45 seconds, then poll `read_process_output` (up to 30 s per call) until `running` is false.
  - **Background programs.** When a command or session's program exits, anything it left running in the background ends with it, so it neither lingers nor holds up the result. On Windows that is everything the program started. On Linux and macOS it is everything still in the program's process group; a program that detaches into a session of its own (`setsid`, a daemon) keeps running. To keep a server running, make it the session's own program with `start_process` (not `server &` in a shell that then exits) and leave the session open.
  - **Waiting for input.** Session results report `waiting_for_input` and the `prompt` shown. A program waiting for input leaves its last line unfinished, so only that line is examined. It counts as a prompt when it is an interpreter's prompt marks (`>>> `, `> `, `... `), a named prompt (`julia> `, `PS C:\Users\me> `), a shell prompt ending in `$ `, `# ` or `% ` after a name, path, shell version or `user@host` (not after a number, so `45 % ` and `30$ ` in progress output don't count), or a cmd.exe path ending in `>`. A line ending in a question or field label (`Password: `, `Continue? [y/N] `) counts once the output has paused for 0.3 s, since programs print such text while working too.
  - **When calls return.** `start_process` and `interact_with_process` return as soon as the program waits for input, or once its output pauses for 0.3 s, instead of at the first chunk of output. Input sent in several lines waits for the pause, since the program prompts after each line. Programs that print no prompt on a pipe (Ruby's `irb`, bash's `read -p`) are not detected; their calls return when the output pauses.
- **Deletes.** `delete_file` works only inside writable roots. It never deletes a root, a protected or hidden path, or a folder holding anything the file tools may not see (a `.ssh` or `.env` inside, say). A non-empty folder needs `recursive: true` and is capped at `max_delete_entries` (10,000).
  - **`delete: trash` (default):** the item moves to `.contextbridge-trash/<trash_id>/` in its writable root, beside a `<trash_id>.json` record of where it came from. `list_deleted` shows the trash and `restore_deleted` puts an item back, but no file tool can read or change the trash, so a client cannot make its own deletions permanent. Empty it on the host, or set `filesystem.empty_trash: true` to offer `empty_trash`, which permanently removes one item (`trash_id`) or every item (`all_items: true`) and reports `bytes_freed`. It needs `computer:write`, and only removes entries `list_deleted` shows, never following a link put in an entry's place. The layout is the [filesystem route](#filesystem-route)'s, so a folder both routes serve has one trash.
  - **`delete: permanent`:** removes the item outright.
  - **`delete: disabled`:** removes the tool.

### Documents

`read_document` reads PDF, Word (`.docx`), and Excel (`.xlsx`, `.xlsm`) files; `read_file` is for text and points to it.
- **PDF:** text per page, with `pages` like `1-3,7` (50 pages per call).
- **Word:** the document as Markdown (headings, lists, and tables) plus a heading outline.
- **Excel:** sheet names and cell values for a `sheet` and `cell_range` (10,000 cells per call). `formulas: true` shows formulas instead of the values Excel last calculated.
- **`find`:** searches inside any of them and returns the pages, blocks, or cells that match.

Writing needs a writable root:
- **`write_document`:** creates or replaces a `.docx` or `.pdf` from simple Markdown (`#` headings, `-` and `1.` lists, `| a | b |` tables, paragraphs). PDFs use a Unicode font when the machine has one (DejaVu, Segoe UI, or Arial).
- **`edit_document`:** replaces exact text in a `.docx` (body, tables, headers, and footers). Like `edit_block`, it fails unless the match count is exactly what the caller expected. Formatting is kept when a match sits inside one formatted run; a match spanning runs takes the paragraph's first run's formatting. Text inside hyperlinks and fields is not matched.
- **`write_spreadsheet`:** writes rows of values into a sheet starting at `start_cell`, creating the `.xlsx` or the sheet if needed and keeping everything else. A string starting with `=` is stored as a formula. New workbooks must be `.xlsx`; existing `.xlsm` files keep their macros.
- **`edit_pdf`:** deletes, rotates, or inserts pages (from another PDF), in place or into `output_path`.

Documents go through the same path policy as every file tool. Files over `max_document_bytes` (20 MiB) are not opened. Word and Excel files are checked for zip bombs before parsing, and XML is parsed without entity expansion. The libraries (pypdf, python-docx, openpyxl, reportlab, defusedxml) are dependencies. A device without them doesn't offer the document tools.

**Know the boundary.** The command allowlist controls *which programs* run, not *what they touch*. `git diff --no-index` can read any file the OS user can, for example. Allowing a program that can run other programs makes allowlist mode equivalent to unrestricted: a shell, an interpreter, or git, whose `-c` options and aliases run any command, so the example configs leave git out. They also leave out `ps`: `ps e` prints the environment of every process the OS user runs, and that is where other programs keep their tokens and API keys (`list_processes` shows processes without their environment). At startup the servers warn about any allowlisted program that reaches past the allowlist: one that runs other programs (a shell, an interpreter, `env`, `xargs`, `find`, `git`, `ssh`, ...), a coding agent (`claude`, `codex`), one that runs programs as another user (`sudo`, `su`, `doas`, `runas`, ...), one that changes the machine itself (disks, power, services, users, firewall, boot or scheduled tasks: `dd`, `mkfs`, `systemctl`, `reg`, `schtasks`, ...), and `ps`. A coding agent's caller writes its command line, so it also picks the agent's tools and permission mode: `claude --dangerously-skip-permissions` or `codex --dangerously-bypass-approvals-and-sandbox` runs anything. The warning only reports this; it does not restrict the agent. The filesystem deny list applies to the file tools, not to commands. For a hard boundary, run the computer route as a dedicated OS user that can only reach what you intend to share.

### Duplicate files

These tools find files that are identical in every byte, and report them. **They only read: no tool here deletes, moves or changes anything.**

Reading a scan's status and report needs `computer:read`. `save_duplicate_report` also needs `computer:write`, since it writes the report as a new file. **Starting, resuming and stopping a scan needs `computer:duplicate_scan` too**, because a scan can keep a disk busy for hours. No existing token, device or assistant has it. To allow it, add it to:

1. `auth.scopes` (the local token) or `remote.allow_scopes` (remote assistants) in the gateway's config;
2. the device's own `scopes` in `agent.yaml`, and its grant: `contextbridge-admin --config configs/computer.yaml add-scopes <device> computer:duplicate_scan`;
3. each assistant that may start scans, in the owner dashboard or when it is approved.

- **`start_duplicate_scan`** starts a scan of a folder or drive (`path`) in the background. It belongs to the computer, so it goes on when the client or the gateway disconnects. One runs at a time. `min_size` skips smaller files, `exclude` skips names or globs, and `max_mb_per_second` limits how fast it reads.
- **`get_duplicate_scan_status`** shows the phase, progress, reading speed, an estimate of the time left while files are being compared, and what was skipped. While the scanned folder cannot be read, because its drive is unplugged or the policy has closed it, only the state and times are shown.
- **`stop_duplicate_scan`** stops a scan and keeps its progress. **`resume_duplicate_scan`** continues one that was stopped, failed, or was interrupted by a restart. A scan does not resume by itself.
- **`get_duplicate_report`** returns the groups of a completed scan, the most recoverable space first. Files the policy hides now are left out of the groups, the totals and the numbering, whatever it allowed when the scan ran. **`save_duplicate_report`** writes all of it as CSV or JSON.

How a scan decides:

1. It lists the files and sets aside those whose size no other file has.
2. Files over 128 KB are told apart by a SHA-256 of their first and last 64 KB.
3. What still looks alike is read in full, side by side: every byte is compared, and the SHA-256 is computed in the same pass, so each file is normally read once. Groups of more than 32 files are read in batches, and one file per batch is read again to join them.
4. Before the report is written, each file is checked again. One that changed during the scan is left out and counted under `changed`.

What to know about the results:

- **Hard links** are names of one file, not copies. They share a `copy` number, and count for no recoverable space. `frees_space` is `false` for a copy that also has a name the scan did not see. Space shared in other ways (Windows deduplication, copy-on-write clones on btrfs or APFS) cannot be seen, so there the estimate can be too high.
- **Suggestions** (`keep`, `extra`) come from file and folder names alone: a copy in a trash, backup or downloads folder ranks lower. Groups with other than photos, videos, music, documents and archives are marked `review`, because programs can need their own copy. An export can also use the same photo in two albums.
- **Never read:** what the device's policy hides, the built-in credential names (even where `filesystem.deny` replaces that list), system folders, links, and online-only cloud files, which reading would download. Program folders (`Program Files`, `AppData`, `node_modules`, `.git` and similar) are skipped unless the scan starts inside one.
- **A failing disk:** a scan reads a lot, so scan a healthy copy of the drive instead. A scan stops itself after 50 read errors from the disk, or when its drive is unplugged.

The last five scans are kept in the agent's private state folder, which no file tool can read. The files are compared by a `ContentEngine` (`computer/duplicate_engine.py`), currently in Python, which can be replaced without changing the rest.

### Desktop and media inventory

These tools are off by default. None of them captures the screen, sends input, records, or plays anything; `lock_screen` is the only one that changes anything, and it can only take access away. Each needs the device policy switch and the token scope.

- **`list_windows`** (`desktop.observe: true`, scope `desktop:observe`) returns up to 200 visible windows, each with an `id` and a `title` cut to 256 characters. Window titles can reveal what you are working on. On Windows it lists visible top-level windows of the interactive desktop. On Linux it needs a graphical session (`DISPLAY` or `WAYLAND_DISPLAY`) and `wmctrl`; without them the call fails.
- **`get_desktop_session`** (`desktop.observe: true`, scope `desktop:observe`) describes the session the device's agent runs in, without reading the screen:
  - on Windows: the session number, whether it is interactive (not session 0), console or remote desktop, connected or disconnected, locked, and whether the secure desktop (sign-in, Ctrl+Alt+Del or a UAC prompt) is showing, plus the monitors' sizes, positions and DPI;
  - on Linux: X11 or Wayland, the desktop environment, and from `loginctl` whether the session is active, remote or locked;
  - `usable`, with a `reason` when it is false, and `backends`: whether screen capture, input, text recognition (OCR) and accessibility could work there. None of them is enabled yet (`enabled: false`); they come with the later phase 2 milestones.
- **`lock_screen`** (`desktop.observe: true`, scope `desktop:lock`, Windows only for now) locks the agent's session, as Windows+L does. Nothing in ContextBridge unlocks a session or types into the sign-in screen. A session that is already locked is left alone (`already_locked: true`). Locking is asynchronous: the lock screen appears a moment after the call returns. `desktop:lock` is separate from `desktop:observe` because locking interrupts the person at the computer: a client that can see window titles cannot lock the screen. No existing grant or device has it, so the device's `scopes` list in its agent config and the client's grant must both name it. A device runs these two tools only for a gateway that sends the scopes it authorized for each call.
- **`media_inventory`** (`media.discover: true`, scope `media:discover`) returns device-count hints, never opening a device: on Linux the number of `/dev/video*` nodes, on Windows the number of audio input and output devices. Counts it cannot get are `null`, and a count is not proof that a device works.

**Desktop readiness.** `contextbridge-doctor desktop` reports, changing nothing, whether desktop tools could work on a machine: the session (as `get_desktop_session` sees it), each backend, whether the agent's scheduled task or systemd unit puts it in the signed-in user's session (a Windows task must run with the Interactive logon type, as `install-agent.ps1 -AtLogOn` registers it), and whether `desktop.observe` is on. It describes the session it runs in, so run it in the desktop session the agent uses, as that user. `--config` and `--json` work as for the agent checks.

### Screen capture

`capture_screen` (Windows only for now) takes a screenshot that shows only the programs the device's owner chose. It is off unless the agent config turns it on, and it needs the `desktop:app_capture` scope, which no existing grant has: a client that can list windows (`desktop:observe`) still cannot see the screen.

```yaml
desktop:
  capture: application        # off (default) | application. The whole screen is not available yet.
  applications:               # the chosen programs, by full path
    - path: C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE
  sensitive_windows:          # never shown, even in a chosen program; adds to the built-in list
    - process: KeePassXC
    - title_contains: Online Banking
  max_capture_pixels: 3686400 # larger captures are scaled down (2560x1440 by default)
```

- **What is shown.** Only the visible parts of the chosen programs' windows. The device fills everything else before the image is encoded and before it leaves the device: the desktop, the taskbar, every other program's windows, and any window lying on top of a chosen one. Which program owns a window comes from Windows itself, not from the caller.
- **Sensitive windows** are blanked even in a chosen program: those matching `sensitive_windows`, plus a built-in list that settings can't remove: UAC prompts, Windows credential prompts, the sign-in and lock screens, ContextBridge's own windows, dashboard and consent pages, by their titles, and password managers: 1Password, Bitwarden (also its web vault), Dashlane, Enpass, iCloud Passwords, KeePass, KeePassXC, Keeper, LastPass, NordPass, Proton Pass and RoboForm, and the password pages of Chrome and Firefox and all of Edge's settings, which hold its passwords, while they are the open tab. A chat or an article about ContextBridge or passwords is not hidden. **Not recognized:** a browser in another language than English, a browser extension's pop-up, another manager's website, and a password shown in any other window. Add what you use to `sensitive_windows`, or pause first.
- **Programs that can't be chosen.** The desktop shell (`explorer.exe`), command lines and terminals (`cmd`, `powershell`, `pwsh`, Windows Terminal, `conhost`), `mmc`, `regedit`, Task Manager, Control Panel, `rundll32` and the script hosts are refused, because choosing them would amount to whole-desktop control or a command line. So is any program in a folder the agent's account can write to: a client with `computer:write` could otherwise replace it. Both are configuration errors, so the agent does not start with them. An agent running with administrator rights can write to Program Files, so it can't choose programs there.
- **The person at the computer decides.** `capture_screen` is refused with `consent_required` until someone there has allowed it; see [Asking the person at the computer](#asking-the-person-at-the-computer).
- **Arguments.** `monitor` is an index from `get_desktop_session`'s monitor list (default: the primary monitor). `window` is an id from `list_windows` and must belong to a chosen program.
- **Result.** The image (PNG, or JPEG if PNG would exceed 2 MB), plus a `capture_id` that is valid for 30 seconds, and `origin` and `scale`: a point in the image is at screen position `origin + point / scale`, in physical pixels. It also lists the chosen windows in view and how many sensitive windows were hidden.
- **When it refuses.** A capture is refused with `capture_unavailable` while the session is locked or the secure desktop is showing, when no chosen program is visible, when the result is entirely black (protected video, say), and when windows keep moving while the capture is taken (it retries twice first).
- **Audit.** The audit log records the target, the chosen programs shown and the number of sensitive windows hidden, never the image.
- **Known limits.** Windows that DWM doesn't draw (on another virtual desktop, or a suspended app) are ignored. A pop-up that appears in the instant between the window check and the pixel copy is caught by re-checking after the copy, and the capture is retried.

#### Asking the person at the computer

A client calls `request_desktop_access` with a `reason` (up to 200 characters) and `minutes` (15, 30 or 60). A prompt opens on the computer's screen. It always says that an AI, not a person, is asking to see the screen; which chosen programs it would see and for how long; what the client calls itself; and the client's reason, marked as written by the AI. The person can click **Deny**, **Don't ask again today** or **Allow viewing**.

- **The answer** comes back as `decision`: `granted` (with `access_id` and `expires_at`), `denied`, or `no_one_answered`. No answer in time, a locked or disconnected session, and a UAC prompt on the screen all count as no.
- **Allowing takes physical input.** **Allow viewing** only works with the computer's own mouse or keyboard. Remote-control programs such as Parsec send their clicks the way an AI could, so nobody can allow viewing through one; the prompt says so if someone tries. Refusing works from anywhere. Enter alone does nothing. Input in the first second is ignored, and **Allow viewing** stays grayed out for three seconds with a countdown, so a click meant for something else can't grant access.
- **While access is live,** a banner stays on the screen with the client's name, the time left and a **Stop** button; Ctrl+Alt+Shift+S also stops it. If another program already uses that key combination, the prompt doesn't mention it and only the button works.
- **What ends it:** Stop, the key combination, the time running out, locking, signing out or disconnecting, `end_desktop_access`, revoking the client's access or taking either scope away, losing the gateway connection, the agent stopping, or the banner disappearing for any reason. A capture under way when access ends is discarded.
- **An assistant can always leave.** `end_desktop_access` ends its own access at once, viewing and control alike, without asking anyone. It should do so when the task is done, when it no longer needs the desktop, when it comes across something sensitive, when it can't go on safely, or when you ask. The log records which. Coming back needs your permission again. An assistant can never end another one's access.
- **One client at a time.** Access belongs to the client that asked, in the desktop session where it was given. Another client has to wait. More time needs a new prompt once the first access ends.
- **Limits on asking.** After Deny or Stop, that client is refused with `prompt_limited` for 10 minutes, or until midnight after "Don't ask again today". It may show at most 6 prompts an hour, answered or not. The gateway's owner can choose 4, 6, 8 or the maximum of 60 for each connected device on the dashboard's **Devices** page, from the next request on. A `max_prompts_per_hour` in the device's own config wins over that. Restarting the agent doesn't reset the count.
- **Audit.** The device's log records each decision (signed-in user, button, programs, minutes, client) and why each access ended.

```yaml
scopes: [desktop:observe, desktop:app_capture, desktop:consent_request]   # with the others this device allows
desktop:
  capture: application
  consent:                        # the defaults; nothing here can turn the prompt off
    prompt_timeout_seconds: 60    # 10 to 300; many clients stop waiting after about a minute
    max_minutes: 60               # 15, 30 or 60
    prompt_cooldown_minutes: 10
    # max_prompts_per_hour: 6     # 1 to 60; setting it here means the dashboard can't change it
```

**What the prompt can't guarantee.** It tells the person what is happening and asks them, but it is not a security boundary. A client that can also run commands on the computer (`computer:execute`) runs programs as the same user as the prompt, and such a program could interfere with it. Don't give both to a client you wouldn't trust with the screen.

**Upgrading.** Before this, a client with `desktop:app_capture` could capture without asking. Now both the gateway and the agent need this version, the device's `scopes` and the client's grant need `desktop:consent_request`, and the client has to ask first. A newer gateway refuses `capture_screen` on an older agent, and a newer agent refuses it from an older gateway. `end_desktop_access` later moved from `desktop:observe` to `desktop:consent_request`, so upgrade the gateway and its agents together: between a newer and an older one it is refused, and access then ends with Stop or the time limit.

Reading on-screen text (`read_screen_text`) and accessibility trees (`get_ui_elements`) come next (milestone 2.3b), and input after that. `docs/phase-2-desktop-design.md` describes them.

### Live view

Lets an assistant such as Claude or ChatGPT watch a computer's **whole screen**, live, once the person there allows it, and use its mouse and keyboard if they allow that too. Windows only for now, and off by default.

```yaml
scopes: [desktop:app_capture, desktop:capture, desktop:live, desktop:consent_request, desktop:observe]   # with the others
desktop:
  live:
    enabled: true
    control: false            # true: may also ask for the mouse and keyboard
    max_fps: 5                # 1 to 15
    max_bitrate_mbit: 4       # 1 to 20
    # stun_servers: [stun:stun.example.com:3478]   # only if no direct route is found
```

Install the extra packages on the device **and** on the gateway: `pip install contextbridge[live-view]`.

- **Asking.** The assistant calls `request_desktop_access` with `level: desktop`. The prompt says it will watch everything on the screen, live, and for how long. All the rules of [Asking the person at the computer](#asking-the-person-at-the-computer) apply: Allow takes the computer's own mouse or keyboard, and Stop or Ctrl+Alt+Shift+S ends it at once. Instead of the banner, the bar of the owner's remote desktop stays at the top of the screen: who is watching or controlling, the connection, latency, bitrate, FPS, the AI's actions so far if it may act, the time left, **Pause** and **Stop**. Pause (or Ctrl+Alt+Shift+P) ends the capture at once: the AI gets no picture and can't act, and `live_view` answers `paused: true`. **Resume** takes a click with the computer's own mouse, like Allow. The time goes on running. Windows leaves the bar out of what the AI sees (from Windows 10 version 2004; before that it is blanked), and the AI's clicks go to what lies under it, so it can't press Stop.
- **Looking.** `live_view` returns the screen as it is now. With `after_frame` and `wait_seconds` it returns as soon as the screen visibly changes. The assistant gets single pictures, taken from the live connection when it asks.
- **How it travels.** WebRTC, encrypted, directly from the device to the gateway. The gateway decodes it, keeps only the newest picture, in memory, and passes on the ones the assistant asks for, through the same connection as every other tool result. No outside server is used unless you name one in `stun_servers`: the gateway tries the device's own addresses and the public address it connects from. If no route is found, the tool says so.
- **What is hidden.** Windows matching `sensitive_windows` and the built-in list, before the picture is encoded, and any window whose program Windows won't name. A window is matched by its program or title, so **a browser tab is hidden only once its title matches**: close what must stay private, or pause. While a password manager, a window matched by `sensitive_windows` or one of ContextBridge's own is open, even minimized, the taskbar is hidden too, with its previews, Alt+Tab and Task View, since they show its name or content. While windows move, open or close, a hidden window is blanked in full for half a second, even where another covers it.
- **What can't be seen.** The lock screen, and UAC prompts.
- **When capturing stops.** With the access, when the assistant hasn't looked for a minute, and when the connection is lost.

#### Mouse and keyboard

With `control: true` and the scopes `desktop:app_act`, `desktop:act` and `computer:execute` as well, an assistant can ask for `mode: control`. The prompt then says it will use the mouse and keyboard in any program, and the button reads **Allow control**. **This is as powerful as letting it run commands.**

- **One complete action a call.** `live_act` clicks, moves, drags, scrolls, types text or presses a key combination, and returns the picture that follows. Nothing stays held down between calls.
- **Tied to what it saw.** Each action names the picture it was decided on, and is refused if the screen has changed at that spot since, or, for keys, if another window is in front than in that picture: each picture carries which one it was.
- **Only where it began.** Before every step that sends input, it must still reach the window the action began with, and one the assistant may see: if another window comes in between, or a password page opens there, nothing more is sent. The window must be in the assistant's picture, and what has the keyboard focus or holds the mouse must be allowed too. After Enter and Tab, which can open or reach something else, the rest of the text waits for the next check. An action also stops when the live view it came through ends, or within a few seconds when the gateway no longer gets its pictures. Windows can't check and send in one go, so a change in that very moment can still get one step: one mouse event, one key or up to 10 characters.
- **You always go first.** The assistant's actions are refused while you use the computer's own mouse or keyboard, and for a second after; one that is running stops. The same goes for the owner's [remote desktop](#remote-desktop) with control.
- **Letting go.** Whatever stops an action, its keys and buttons are released, and a release that Windows refuses is tried again and reported. A drag that is stopped drops where the pointer is. If the agent itself crashes in the middle of an action, a key may stay down until someone presses it.
- **What it can't use.** Windows hidden from it, the key combinations for Stop and Pause, ContextBridge's own prompts and dashboard, programs running as administrator (Windows ignores the input), the lock screen and UAC prompts.
- **Outcomes.** `completed` comes with a picture. `refused` means nothing happened. `indeterminate` means it stopped part of the way.
- **Audit.** The device's log records each action, the program it went to and how it ended, before and after. Typed text is only counted, and a single character key isn't named. A call with wrong arguments is logged without them.
- **It can make mistakes, and text on the screen can mislead it.** Stay near, and use Stop.

### Clipboard

Press Windows+Shift+S on a computer, then ask an assistant "look at my clipboard on Thanatos, what's causing this error?". Windows only for now, off by default, and separate from screen capture: it needs no access session.

```yaml
scopes: [clipboard:observe, clipboard:read_image]   # with the others this device allows
clipboard:
  observe: true               # get_clipboard_info
  read_image: true            # read_clipboard_image
  max_image_pixels: 3686400   # larger images are scaled down (2560x1440 by default)
```

- **`get_clipboard_info`** (scope `clipboard:observe`) says what kind of content is there (`image`, `text`, `files`, `other`), an image's size, and whether text is `short`, `medium` or `long`, never the content.
- **`read_clipboard_image`** (scope `clipboard:read_image`) returns the image so the assistant can see it. It never returns text, and it doesn't open copied files.
- **Private content.** What a password manager marks as private is never read; `get_clipboard_info` then says only `sensitive: true` and which marks it carries (`private_marks`). Not every program marks what it copies, and some mark ordinary content: text copied inside a Remote Desktop window, for example.
- **No watching and no history.** Each call looks once at what is there now, and is refused while the session is locked. The audit log records the types and the image's size, never the content.
- **There is no prompt for images.** An assistant with `clipboard:read_image` can look whenever it chooses, so grant it only to ones you trust with whatever you may copy.
- **Setting it up.** The agent must run in the signed-in user's session (`install-agent.ps1 -AtLogOn`). The scopes must be in the agent's `scopes`, in the device's approved scopes on the gateway (for a device already enrolled, `contextbridge-admin add-scopes <device> clipboard:observe,clipboard:read_image`), in `remote.allow_scopes` on the gateway, and in the assistant's own grant.

#### Copied text

Copy some code and say "fix the code I just copied". `read_clipboard_text` (scope `clipboard:read_text`) hands over copied text only after someone at the computer allows it.

```yaml
scopes: [clipboard:read_text]      # with the others this device allows
clipboard:
  read_text: true
  # suspected_secrets: refuse      # refuse (default) | ask: text that looks like a password or key
  # max_prompts_per_hour: 30       # per client, counted apart from screen access
  # prompt_timeout_seconds: 45     # many clients stop waiting after about a minute
  # prompt_cooldown_minutes: 10    # after Deny or Stop
```

- **What is refused, whatever anyone allows.** Text a program marked as private (`clipboard_sensitive`): it is not even fetched, and nobody is asked. Text that looks like a password or key (`clipboard_suspected_secret`), unless the device's owner sets `suspected_secrets: ask`; then each one has its own prompt.
- **The prompt** names the assistant and gives its reason. **Allow once** covers the text that is on the clipboard at that moment; if it changes before you answer, nothing is handed over. Up to 100,000 characters are handed over, with Windows line ends as plain ones; text too long to check whole for secrets (over about 400,000 characters) is refused. **Allow for 15 minutes** also covers ordinary text you copy in that time, with a banner and a **Stop** button at the bottom of the screen. It ends on Stop, locking, signing out, losing the gateway, revoking the client or its scope, any change to the gateway's device registry (such as a device's scopes, or enrolling another device), a UAC prompt or Ctrl+Alt+Del, and restarting the agent. Anything Windows can't say for certain, such as whether the session is locked, counts as a no.
- **Only the computer's own mouse or keyboard can allow.** Clicks through Parsec or another remote-control program can refuse, not allow.
- **What it can't do.** Not every password is marked, and not every one looks like one, so an unmarked one can be read if you allow it. An assistant with `computer:execute` can read the clipboard with a command, and one with live control can paste it: this controls the clipboard tools, not everything that can reach the clipboard.
- **Text copied in a Remote Desktop window** carries the same marks as a password copied in Chrome, so it is refused.
- **Nothing is kept.** Logs hold the decision and `short`, `medium` or `long`, never the text, its exact length or a hash.

Writing text, copying between devices, and Linux are planned: see [`docs/clipboard-design.md`](docs/clipboard-design.md).

### Remote desktop

The device's **owner** can watch a Windows device's whole screen, live, from the dashboard. With `mode: control` they can also use its mouse and keyboard. It is off by default. It is not a tool and has no scope: **no AI client can open, watch, control or see it.**

The picture goes straight from the device to the owner's browser over Tailscale (direct where possible, else Tailscale's encrypted relays), never through the gateway or Cloudflare. If Tailscale can't connect the two computers, connecting fails; there is no other route.

**Set up each device once:**

1. In the agent's environment: `pip install "contextbridge[remote-desktop]"`. An NVIDIA, Intel or AMD graphics chip is used when it can be; a recent NVIDIA driver is needed for the first (537 was too old in testing), otherwise the next one or the processor does the work.
2. In `agent.yaml`: `remote_desktop: {mode: view}`, or `{mode: control}` for the mouse and keyboard as well, then restart the agent.
3. On the device: `tailscale serve --bg --https=8443 http://127.0.0.1:8796`. This needs HTTPS certificates enabled for the tailnet, and it puts the device's Tailscale name in the public certificate log. Never use `tailscale funnel` for it: a device refuses to open sessions while Funnel publishes that address.
4. Check it with `contextbridge-doctor desktop`.

**Connecting.** On **Devices**, choose **Connect** and enter a fresh authenticator code (not the one you signed in with). Unless the device is `unattended`, someone there must click **Allow viewing** (or **Allow control**) with its own mouse or keyboard; a click through Parsec or another remote-control program doesn't count. The viewer then opens and shows the connection type, latency, bitrate and frame rate. **Disconnect** takes you back to the page you came from, **My computers** or **Devices**. When the session ends for another reason, the viewer says why for a few seconds first.

**Signing in once.** Tick **Trust this computer for remote desktop** when you sign in (or when you enter a code to connect). That browser then opens **My computers** directly and connects without a code. With `unattended: true` in a device's own config, nobody has to click Allow on that device either. Together that means: open the page, click **Connect**.

- The page marks the computer you are at as **This computer** and offers no **Connect** for it, since a computer can't show itself. It knows this from the first time you connected from that browser; before that, every computer looks the same.
- A trusted computer can open remote desktops and nothing else. Files, permissions, assistants and settings still need a sign-in.
- It works only from the Tailscale machines it was used from while you were signed in, and the device checks that itself. So a copied cookie is useless elsewhere. A computer with two Tailscale names (Windows and WSL, say) asks you to sign in once more the first time it uses the second.
- See and remove trusted computers under **Settings**; removing one ends its session. One not used for 30 days, and all of them when you change your passphrase, have to sign in again.
- **What it gives up:** anyone at the unlocked trusted computer can reach your others, and so can any program or AI assistant that can control it. `unattended` is meant for your own computers, never someone else's.

| Rule | Detail |
| --- | --- |
| Who can view | The browser's computer must be signed in to Tailscale as the **same user** as the device, and hold the single-use ticket the dashboard issued. Tagged machines, other users and Funnel are refused |
| At the device | A bar stays up for the whole session: who is connected, connection, latency, bitrate, FPS, time left and **Stop**. The viewer doesn't see it, and clicks from there pass through it. Nor does any other capture: someone at the device through Parsec, say, won't see it either. Stop and Ctrl+Alt+Shift+S end the session. Pressed at the device, they also refuse new requests for 5 minutes; the keys pressed through the viewer only disconnect. "Don't ask again today" lasts until midnight |
| What ends it | Stop, Disconnect, signing out of the dashboard, a passphrase change, locking the device, `max_minutes`, the viewer gone for 10 seconds, or the gateway unreachable for 10 seconds |
| Mouse and keyboard | Only with `mode: control`, which the device checks for every message. Everything held down is let go when the viewer loses focus, disconnects or is silent for 2 seconds |
| Who comes first | Someone using the device's own mouse or keyboard pauses remote input until a second after they stop. It is also held back while an AI client's request is on the screen, so that request can't be answered remotely |
| Can't be controlled | Windows of programs running as administrator, unless the agent does too (not recommended). Windows ignores the input; the viewer says so |
| Not shown | The lock screen and UAC prompts. The viewer says so until they end |
| Recorded | Who, when, from which Tailscale machine and over which routes, how much was sent, and how many clicks and keys. Never pictures, and never which keys |

**Keys the browser keeps for itself,** such as `Alt+Tab` and `Ctrl+W`, reach the device in full screen in Edge and Chrome (hold `Esc` to leave). The toolbar has a **Windows key** button, **Type text** for characters your keyboard lacks, and a monitor picker when the device has more than one.

A viewer sees **everything** on the screen: `desktop.sensitive_windows` hides windows from AI clients, not from the owner.

### Hardware and storage discovery

Seeing what a machine has is separate from reading its files. These tools report hardware the way Device Manager and Disk Management do, and never open a file, so a drive outside `filesystem.roots` still shows up. Whether its files can be read is still up to the roots.

- **`list_hardware`** lists every device the OS knows, grouped into Device Manager's categories (Disk drives, Network adapters, Display adapters, Processors, Universal Serial Bus controllers, ...), with each device's status, problem (`CM_PROB_DISABLED` for a disabled device, say) and `instance_id`. `category` narrows to one group by name or class (`Net`, `DiskDrive`), `problems_only` keeps only devices with a problem, and `include_absent` adds installed devices that are not connected. Windows reads `Get-PnpDevice`. Linux reads sysfs (PCI, USB, block devices, virtual network interfaces, CPUs) and uses `lspci` for names when it is installed; a PCI storage, network, display, sound or USB controller with no driver is reported as a problem.
- **`list_disks`** lists physical disks (model, bus, SSD or HDD, size, partition style, health) with their partitions, and names the disks that have no mounted volume, such as a blank (`RAW`) disk. Windows reads `Get-Disk`, `Get-Partition` and `Get-PhysicalDisk`; Linux needs `lsblk`. On Linux each disk and partition lists every mount point in `mounts` (a WSL root disk is mounted at `/` and at `/mnt/wslg/distro`), with `mount` showing `/` when the device holds it; disks a hypervisor provides are marked `virtual`, since the kernel calls most of them rotational (HDD).
  - **Identity.** `disk_id` tells disks of the same model and size apart and does not depend on disk numbers or device names. It is a hash of the disk's serial number (or WWN), keyed with this OS installation's machine ID; serial numbers themselves are never returned. It survives repartitioning and moving the disk to another port, and changes when the OS is reinstalled or the disk moves to another computer. `identity` is `unique`, `ambiguous` (two disks report the same serial number) or `unavailable` (none, or a placeholder), with an `identity_reason`. Anything but `unique` has a null `disk_id` and is named in `disks_without_safe_identity`: don't pick such a disk for an operation that overwrites it. `table_id` identifies the partition table in the same way; a cloned disk can share it.
  - **Use.** `system_disk` is true when the running system depends on the disk, and null when that can't be seen (a ZFS pool, an inactive volume group). `in_use_by` says how. On Linux it is any of `root`, `boot`, `efi`, `swap`, `mounted`, `raid`, `lvm` and `zfs`, through any nesting of LUKS, LVM and RAID, with the devices built on a partition under its `volumes`. On Windows it is `boot` and `system`.
  - **Partition numbers** are the ones in the partition table; on Linux, a device directly on a disk that is not a partition has a null `number`.
  - **Encryption.** `encryption` is `bitlocker`, `luks`, `dm-crypt`, `none` or `unknown`, and `encryption_state` says whether it is `unlocked` or `locked` (for BitLocker also `encrypting`, `decrypting` or `suspended`). BitLocker is only known for partitions with a drive letter. Encryption done by the drive itself is not detected.
  - **Snapshots.** `snapshot_support` says whether a file system can be captured consistently while in use: `yes` (NTFS and ReFS through VSS, Btrfs, ZFS), `conditional` (LVM, which needs free space that is not checked), `no` (such as ext4 directly on a partition) or `unknown`. It is null for a device with no file system of its own.
- **`list_volumes`** lists mounted volumes with label, file system, size, free space and health. `readable` says whether the file tools may read anything on a volume and `readable_roots` names the allowed folders there.
- **`get_system_info`** now lists every mounted volume under `disks`, each with `readable`, instead of only the volumes that hold a readable root.

- **`list_drivers`** lists device drivers. Windows: each installed driver's device, Device Manager category, version, date, provider, and whether it is signed and by whom (`Win32_PnPSignedDriver`). Linux: each loaded kernel module's version, size, users, and whether it is signed, out-of-tree or proprietary (from its taint), plus the kernel's taint flags. `problems_only` keeps unsigned or third-party drivers; `filter` matches device, module or provider.
- **`list_memory`** lists installed memory: total, slots, and each module's slot, bank, size, type (DDR4, DDR5...), form factor, speed, manufacturer and part number, from SMBIOS (`Win32_PhysicalMemory` on Windows; `/sys/firmware/dmi` on Linux, which only root can read on most systems, else EDAC, else the total alone, with a note saying so).
- **`list_gpus`** lists graphics adapters: name, vendor, driver and its version, memory, current resolution (Windows) or connected displays (Linux), and any problem such as no driver bound. Windows reports adapter memory as a 32-bit value; `memory_at_least: true` marks a 4 GB or larger card read as 4 GB.

- **`get_disk_health`** gives each physical disk's health (SMART): an `assessment` of `ok`, `warning`, `failing` or `unknown` with `reasons` from a fixed list (for example `reallocated_sectors`, `pending_sectors`, `nvme_critical_warning`, `spare_below_threshold`, `worn_out`, `predictive_failure`), plus temperature, wear, power-on hours and error counts, and the `worst` assessment across disks. `disk` limits it to one disk. Linux runs `smartctl -j -a` (smartmontools, from `/usr/sbin`, `/usr/bin` or `/sbin`, never `PATH`) on `sd*`, `nvme*`, `vd*`, `hd*` and `mmcblk*` disks; reading SMART usually needs root, so without it the disk is `unknown` with a note (an NVMe drive still reports its temperature from sysfs). Windows reads `Get-PhysicalDisk` and `Get-StorageReliabilityCounter`; the counters usually need administrator rights, and the OS health status is reported either way. A disk whose counters come back blank is read once more; with no counters at all it is `unknown`, not `ok`, unless Windows itself reports a problem. `uncorrected_errors` is null, with a note, for a drive that gives Windows no error counts (many SSDs). A drive that reports no temperature (Windows gives 0) has `temperature_c` null. No self-test is ever started.

These need `computer:read` and are on by default; `hardware.discover: false` removes them. Serial numbers are not reported.

**Device control** is off by default. With `hardware.control: true` on a Windows device, **`enable_device`** and **`disable_device`** change one device, named by the exact `instance_id` from `list_hardware` (wildcards are refused), and return its status before and after. They take the `computer:execute` scope because a client that can run commands can already do this with PowerShell; the tools add a structured, audited way to do it, not a new power. Processors, system devices and volumes are refused. Disabling the network adapter the agent connects through takes the device offline. Changing a device needs administrator rights, so the agent must run elevated. The instance ID reaches PowerShell through an environment variable, never as script text.

**On Linux**, the same tools change a PCI device (`pci/<slot>`, by detaching its driver and, to enable it, asking the kernel to bind one again through `drivers_probe`) or a USB device (`usb/<port>`, through its `authorized` flag). Storage, memory and system controllers, bridges, processors, USB hubs, and any network adapter carrying the default route (it would cut the agent off) are refused, as are disks, network interfaces and processors listed by other means. The sysfs writes need root; the agent does not elevate, so otherwise the result is "Denied by the operating system". Nothing is run: the agent writes the one value to the one sysfs file.

### Wake-on-LAN

A computer that is asleep or powered off runs no agent, so the gateway cannot reach it. **`wake_device`** wakes it with Wake-on-LAN: the gateway asks another device on the same network, a *relay*, to broadcast the magic packet for it. It returns `state`: `already_online` (the computer answered, so nothing was sent), `sent`, or `online` when the computer's agent connected within `wait_seconds` (at most 120), with which relays sent the packet. `list_devices` marks each computer that can be woken with `wakeable: true`. A computer that just fell asleep can stay listed as online for up to a minute; `wake_device` checks that it answers, so it can be woken straight away.

It is off until two owners opt in. The gateway's config names each computer that may be woken, its adapter's MAC address, the broadcast address to send to, and the devices allowed to relay for it, in order:

```yaml
# computer.yaml (the gateway)
wake:
  targets:
    friday:
      mac: e0:3f:49:7a:ad:e6     # the wired adapter of the computer to wake
      broadcast: 10.0.0.255      # its subnet's broadcast address (default 255.255.255.255)
      port: 9                    # 7 or 9 (default 9)
      relays: [thanatos, p70]    # devices on the same LAN; "local" is the gateway's own computer
```

Each relay opts in in its own `agent.yaml` with `wake: {relay: true}`, which adds the `send_wake_packet` tool. That tool is never offered to MCP clients: only the gateway calls it, with a target's configured values, and the relay checks them itself (an adapter's MAC address, `255.255.255.255` or an address on a private network, port 7 or 9, at most 5 packets), so a gateway cannot use it to send anything else. The packet is built in Python and sent from a UDP socket; nothing is run. A relay needs an agent with this change.

**Who may wake what.** A caller needs `computer:execute` on the computer being woken, the scope that already lets it shut that computer down or restart it, and that computer's registry record must hold it too. The caller names only the device; the address and relays always come from the gateway's config, and an unauthorized caller is not told whether a device is set up. The relay call is made on the gateway's authority, because the gateway's owner and the relay's owner both chose that relay; it still needs `computer:execute` in the relay's registry record and in its own scope ceiling. Each target can be sent at most 6 wake requests per 10 minutes. The gateway audits `wake_device` under the caller, and each relay call as `client: "gateway"` with `on_behalf_of` (the caller) and `target`; the relay's own log records the MAC address and address it sent to.

**Before relying on it**, enable Wake-on-LAN on the computer to be woken, and test it once while you can still reach the machine:

- **Firmware:** turn on "Wake on LAN" or "Power on by PCI-E" in the BIOS/UEFI setup, and turn off deep-sleep or ErP modes that cut power to the network adapter.
- **Linux:** `sudo ethtool <adapter>` shows `Wake-on: g` when it is armed; `d` means disabled. `sudo ethtool -s <adapter> wol g` arms it until the next restart. Make it persistent with NetworkManager (`nmcli connection modify <connection> 802-3-ethernet.wake-on-lan magic`) or netplan (`wakeonlan: true`).
- **Windows:** in Device Manager, the adapter's Advanced tab ("Wake on Magic Packet": Enabled) and Power Management tab ("Only allow a magic packet to wake the computer"), and turn off Fast Startup.
- **Network:** use the wired adapter's MAC address; most Wi-Fi adapters cannot be woken. The packet is a LAN broadcast: it does not cross routers or VPN overlays such as Tailscale, so each relay must be on the target's network, and a subnet broadcast address (`10.0.0.255`) is more reliable than `255.255.255.255` on a relay with several adapters.

Wake-on-LAN wakes a computer from sleep, hibernation or soft-off. It cannot recover one that has frozen, crashed without restarting, or lost power; those need someone at the machine, a hardware watchdog, or a remote power switch.

### Services

Service inspection and control is off on every device until its owner turns it on in the `admin.services` section of `agent.yaml` (or `computer.yaml` for the gateway's own `local` device). Windows uses the Service Control Manager; Linux uses `systemctl` for system `.service` units only (no targets, sockets, timers or `@` templates). macOS offers no service tools.

```yaml
admin:
  services:
    read: true                     # list_services, get_service (computer:read)
    control: [Spooler, myapp]      # the only services stop/start/restart_service may touch
    configure: false               # true: set_service_start_type, for services in `control`
    protected_additional: []       # add-only: more services that are never controlled
```

| Tool | Needs |
|---|---|
| `list_services`, `get_service` | `read: true` and `computer:read` |
| `stop_service` | the service in `control` and `admin:write` |
| `start_service`, `restart_service` | the service in `control`, `admin:write` and `computer:execute` |
| `set_service_start_type` | the service in `control`, `configure: true`, `admin:write` and `computer:execute` |

`admin:write` is new, so no existing token, grant, paired device or OAuth client has it. It must be listed in `auth.scopes`, requested at pairing (`--scopes`), registered and approved by an OAuth client, *and* added to the device's own `scopes` list in `agent.yaml`.

- **Protected services.** ContextBridge never stops, restarts, disables or reconfigures remote-access services (`sshd`/`ssh`, `tailscaled`/`Tailscale`, `TermService`), logging and audit (`EventLog`, `systemd-journald`, `auditd`, `rsyslog`), security (`WinDefend`, `mpssvc`, `SamSs`, `polkit`), services the OS needs (`RpcSs`, `LSM`, `dbus`, `systemd-logind`), or any service whose name starts with `contextbridge`. A config whose `control` list names one fails to load. `protected_additional` adds to the list; nothing removes from it. Names are compared without regard to case. On Linux every alias systemd knows is checked too, so a unit that is the journal under another name is still refused. A stop or restart that would also stop a protected unit through a dependency (`Requires=`, `BindsTo=`, `PartOf=`), or a start that would stop one through a conflict, is refused.
- **What is shown.** Name, display name, state, start type, process ID, account, executable path, and whether the service has arguments and how many. Arguments, environment variables, credentials and failure actions are never shown, under any scope. When the path cannot be cleanly separated from the arguments (an unquoted Windows path with a space in it, say), it is withheld too, and `executable_path_withheld` says why. To see a service's full command line, use `run_command`, which already has full trust.
- **Outcomes.** Each call has a deadline (60 s, or `max_timeout_seconds` if lower). A write reports `outcome`: `completed` (the OS finished, and `succeeded` says whether the service reached the wanted state), `submitted` (the OS accepted it but it had not finished by the deadline), `indeterminate` (it may or may not have reached the OS), or `cancelled` (nothing was submitted). ContextBridge never retries or undoes a write; check with `get_service`. A read that runs out of time is ended along with every process it started, and nothing changes.
- **Privileges.** The agent does not elevate. Most Windows services and all Linux system units need rights the logged-in user lacks, and such a refusal is reported as "Denied by the operating system", not as policy. To allow one user to control one service: on Windows, grant it with `sc sdset <service> ...` (add start, stop and query rights for the user's SID); on Linux, add a polkit rule that allows `org.freedesktop.systemd1.manage-units` for that user and `action.lookup("unit")` equal to the unit.
- **systemctl** is run from `/usr/bin`, `/bin`, `/usr/sbin` or `/sbin`, never found through `PATH`, with an argument list, no shell and a fixed environment. Stops are never forced.

### Logs

`read_logs` is off on every device until its owner turns it on in `admin.logs` (`agent.yaml`, or `computer.yaml` for `local`). Windows reads the System, Application and Security event logs through the Event Log API; Linux reads the systemd journal with `journalctl`. macOS offers no log tool.

```yaml
admin:
  logs:
    read: true                             # read_logs for system and application
    security: false                        # true: the security log too
    max_entries: 200                       # per call, at most 1000
    security_identifiers_additional: []    # Linux, add-only: more identifiers treated as security entries
    security_units_additional: []          # Linux, add-only: more units treated as security entries
```

| Log | Needs |
|---|---|
| `system`, `application` | `read: true` and `logs:read` |
| `security` | `read: true`, `security: true`, `logs:read` and `logs:security` |

Both scopes are new: like `admin:write`, they must be granted to the token or OAuth client *and* listed in the device's own `scopes`. Every spelling of `security` (any case or spacing) needs `logs:security`; any other value is refused.

- **Filters only.** A caller picks the log from those three and may add `since`/`until` (ISO 8601, UTC if no zone), `min_level` (`critical`, `error`, `warning`, `info`, `verbose`), `source` (a plain provider or identifier name) and `limit`. It can never name a channel, a query, a `journalctl` match, a file or a directory.
- **Security entries stay in the security log (Linux).** journald has no separate security log, so every entry is classified: the `auth`/`authpriv` facilities, the audit transport, the identifiers `sudo`, `su`, `sshd`, `sshd-session`, `login`, `polkitd`, `pkexec`, `systemd-logind`, `gdm-password`, `passwd`, `chpasswd`, `useradd`, `usermod`, and the units `sshd`, `ssh` (including per-connection instances), `tailscaled`, `polkit`, `systemd-logind` and `auditd`. `system` and `application` drop every such entry before the limit is applied, whatever the filters (asking for `source: sshd` returns nothing); `security` returns only them. The two `_additional` lists add to the classification; nothing removes from it. On Linux `system` and `application` read the same, general journal.
- **What is shown.** Time, level, source, unit, process ID, event ID and the message, cut to 4 KB; at most 1 MB per response. Command lines, user and boot IDs, and Windows event data are never shown. Log contents are never written to the audit log, only the log name.
- **Still sensitive.** General logs can contain tokens, URLs with credentials, paths and user names written by applications. Grant `logs:read` as access to potentially sensitive data.
- **Privileges.** The agent does not elevate. The Windows Security log needs membership in *Event Log Readers* (or administrator rights); on Linux, the system journal needs membership in `systemd-journal` (or `adm`), and without it only the agent user's own entries are visible (the result says so). A refusal is reported as "Denied by the operating system".
- **journalctl** is run from `/usr/bin` or `/bin`, never found through `PATH`, with fixed flags plus the validated filters, no shell and a fixed environment, and is ended once the limit is reached or the deadline (60 s) passes.

### Registry

`read_registry` and `write_registry` exist only on Windows, and are off until the device's owner turns them on in `admin.registry` and lists the keys each may reach:

```yaml
admin:
  registry:
    read: true
    read_paths: [HKCU\Software\MyApp, HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall]
    write: false
    write_paths: []
```

| Tool | Needs |
|---|---|
| `read_registry` (one key's values and subkey names, or one value) | the key under `read_paths` and `registry:read` |
| `write_registry` (set or delete one value of an existing key) | the key under `write_paths`, `admin:write` and `computer:execute` |

Writing needs `computer:execute` because a registry value can start a program (Run keys, Image File Execution Options, a service's `ImagePath`). `registry:read` is new and, like the other phase 1 scopes, must also be in the device's own `scopes`.

- **One spelling per key.** Paths are compared after reducing root aliases (`HKEY_LOCAL_MACHINE` = `HKLM`), case and `/` or `\`. `CurrentControlSet` and every `ControlSetNNN` compare as one. `HKCR` must pass as both `HKLM\SOFTWARE\Classes` and `HKCU\Software\Classes`, `HKCC` as `HKLM\SYSTEM\CurrentControlSet\Hardware Profiles\Current`, and `HKU\<the agent's SID>` is `HKCU`. A listed key covers its subkeys only: `HKCU\Software\MyApp` does not cover `HKCU\Software\MyApp2`. `view: "32"` reads the `WOW6432Node` location, which must be listed itself.
- **Never**, whatever is listed: `HKLM\SAM`, `HKLM\SECURITY`, `...\Control\Lsa` in any control set, the Winlogon values `DefaultPassword`, `AutoAdminLogon`, `DefaultUserName` and `AltDefaultPassword`, and values named like a password, secret, token or key under a service's `Parameters`. Listing such a key fails to load; such values are shown as `withheld` when their key is read.
- **Links.** Keys are opened one at a time without following symbolic links. A link is followed only after its target, with the rest of the path, passes the same checks; more than 8 links, a loop, or a target outside the registry is refused. Values are read and written through the handle that was checked, never by opening the path again. `write_registry` refuses a key that is itself a link.
- **Limits.** One key per call; 500 values and 500 subkey names; 64 KB per value (`REG_BINARY` as hex); 1 MB per response, marked `truncated` with how many were `left_out`. Writes take `REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD`, `REG_QWORD` and `REG_MULTI_SZ` up to 64 KB; never `REG_BINARY` or `REG_LINK`, and keys are never created.
- **Outcomes.** `write_registry` reports `completed`, or `indeterminate` when the Windows call had not returned by the deadline; check with `read_registry`. Data is never written to the audit log, only its size and hash and the key and value name.
- **Privileges.** The agent does not elevate; a key its account cannot open is "Denied by the operating system".

### Disk backups

These tools check whether a whole disk could be backed up, and list the backups that exist. **No tool can restore, mount or delete a backup**, and making one is a [separate switch](#making-a-backup-windows). They need the `backup:read` scope and are off until the device's owner names at least one repository:

```yaml
backup:
  repositories: ['D:\WindowsImageBackup']      # full paths of folders on this computer
  sources: [disk_0123456789abcdef01234567]     # disk_id values from list_disks
  min_free_bytes: 10737418240                  # must stay free on the repository's drive (10 GiB)
```

- **`backup_list`** shows each repository's state and free space, whether it is `marked` (below), the allowed `sources`, and the Windows system images found (`WindowsImageBackup\<computer>\Backup <date> <time>`). Windows keeps older versions of an image in snapshots of its drive; those are not listed. An image's folder is normally readable only by administrators, so without those rights the repository is `access_denied`.
- **`backup_get`** shows one backup's volumes and their sizes, and `includes_system`: whether Windows was asked to include everything it needs to start.
- **`backup_plan`** takes a `source` and a `repository` and reports `ready`, `blockers` and `warnings`. It is blocked by, among others, a repository on the source's own physical disk, or on one that can't be told apart; a file system in use that can't be frozen in a snapshot; a locked volume; too little space (counting what the disk holds plus 5%, without Windows' paging and hibernation files, which an image leaves out; what an existing image could reuse is not counted); and an agent without administrator rights. On Linux it is always blocked (`no_backend`): use Rescuezilla or Clonezilla media.
- **A backup is never called good.** `status` is `unverified`, `incomplete` when files are missing, or `damaged` when `backup_verify` found a change. `last_verified` is when it last found none. Only a restore shows that an image works.
- **Repositories are hidden from every file tool**, reads included, even inside a readable root or behind a link, because an image holds every file on the disk, including the denied ones. The folder may not exist yet, but its path may not lead through a link. This does not contain commands: on an agent running as administrator, a client with `computer:execute` can reach the folder, or the disk itself. Nor does hiding cover a Linux bind mount of the folder somewhere else, or the separate [filesystem route](#filesystem-route).
- **A marker file hides a repository wherever its drive turns up.** The config hides a folder by its path only. Its drive can return under another letter, or be plugged into a computer whose config never named it. So the file tools also hide any folder holding an entry named `.contextbridge-repository`, with everything below it:
  - `backup_create` puts one in the repository it writes to. Put one in any other by hand; it can be empty. In PowerShell as administrator: `New-Item 'D:\WindowsImageBackup\.contextbridge-repository'`. It also protects images made with Clonezilla or Rescuezilla.
  - The file tools can't create, change, move or remove a marker, or move or delete a folder above one. A folder that can't be checked counts as marked, and `filesystem.drives` doesn't open a drive that is marked at its top or can't be checked.
  - A folder that the agent's user may not enter can no longer be moved or deleted, because a marker inside it could not be seen.
  - A new marker takes effect within a second. Only agents of this version or later honor it: until every computer the drive visits is updated, add the folder's name to `filesystem.deny_extra` there.

#### Making a backup (Windows)

`backup_create` makes an image of a whole disk with Windows' own `wbadmin`. **An image holds every file on the disk, including those no file tool may read**, so it takes three separate steps by the owner:

1. **Install the backup helper.** Making an image needs administrator rights, which the agent should not have. This installs a small separate script that runs as SYSTEM and can only back up the disks you name to the drives you name. Run it in an elevated PowerShell; `-DryRun` shows what it would do:

   ```powershell
   .\scripts\install-backup-helper.ps1 -Source disk_0123456789abcdef01234567 -Repository 'D:\WindowsImageBackup' -DryRun
   ```

   `-AgentUser` names the agent's account if it is not yours, and `-Uninstall` removes everything but the backups. Changing the agent's config can't widen what the helper allows. How it is kept safe is in [the design](docs/disk-backup-design.md#the-helper-d8-windows).
2. **Turn it on in the agent's config:** `create: true` under `backup`, with the same `sources` and `repositories`, and `backup:create` in the device's `scopes`.
3. **Grant `backup:create`** to the device and to the assistant. No existing grant has it.

Then:

- **`backup_plan`** returns a `plan_id` when it is `ready`. It works once, within ten minutes, and only while the disks are laid out as they were.
- **`backup_create`** takes only that `plan_id` and returns a `job_id`. The backup runs on the computer, for up to 24 hours, whether or not the agent and the gateway stay connected. One runs at a time.
- **`backup_status`** shows how it is going and how it ended. `succeeded` means that Windows finished the image, not that a restore was tested. `unknown` means that the job stopped reporting, for example because the computer was turned off.
- **`backup_verify`** finds damage. After each backup the helper reads the whole image back and keeps a SHA-256 of every file in its own folder. `backup_verify` reads the newest image again and compares: it fails with `image_changed` or `image_missing` if anything differs. No backup can run meanwhile. The checksums cover the files in the image's own folder, not Windows' catalog beside it, and only a restore shows that an image works. Opening an image in Windows can change it, and then it no longer matches.
- **`backup_cancel`** stops a job, whoever started it. Windows can take some minutes. Nothing in the repository is deleted, not even an unfinished image.
- **Revoking an assistant stops its backup**, within seconds if the device is connected, and otherwise when it connects again. So does taking `backup:create` from it or from the device, or connecting the assistant anew in a way that ends its earlier access. Removing the device from the gateway does not: the gateway can't reach it any more. Then stop the backup on the computer itself, with `wbadmin stop job` as administrator.

### Scheduled tasks

`admin.scheduled_tasks` is `off` (the default), `read` or `manage` (Windows only):

| Tool | Needs |
|---|---|
| `list_scheduled_tasks` | `read` or `manage`, and `computer:read` |
| `create_scheduled_task`, `delete_scheduled_task` (Windows) | `manage`, `admin:write` and `computer:execute` |

- **Listing.** Windows lists every Task Scheduler task the agent's account can see; Linux lists systemd timers (with the unit each starts), `/etc/crontab`, `/etc/cron.d` and the agent user's own crontab. Each action shows its executable and how many arguments it has, never the arguments. A cron command written in shell syntax (`&&`, `>`, `$VAR`...) has its executable withheld too.
- **Creating** takes typed fields, never XML: a `name`, one `executable` with an `arguments` list, one `trigger` (`{"type": "once", "start": "2026-12-12T09:00:00Z"}`, `daily` with `every`, `weekly` with `days` and `every`, `logon`, or `idle`), an optional `working_directory`, and `time_limit_hours` (at most 72). The task is always `\ContextBridge\<name>`, runs as the agent's own account with `LeastPrivilege` and `InteractiveToken` logon (no stored password), and has one `Exec` action.
- **Registered disabled, verified, then enabled.** The task is registered disabled, read back and checked against every rule and against what was asked; only then is it enabled and read back again. If anything fails it is deleted, and if that fails the error says it is present but disabled. `replace: true` disables the existing `\ContextBridge\` task first and restores it if the new one does not verify.
- **Deleting** works only in `\ContextBridge\`.

### Crash records

Off until the device's owner sets `diagnostics.crash.enabled: true` (in `agent.yaml`, or `computer.yaml` for `local`). These tools read records *about* crashes; none of them opens a dump file.

| Tool | Needs |
|---|---|
| `get_reboot_history`: each boot, and whether the run before it ended `clean`, `unexpected` or in a `crash`, with its uptime | `computer:read` |
| `list_system_crashes`: bug checks and unexpected reboots (Windows), kernel panics, oopses and pstore records (Linux), and the crash dumps present (location, size, time) | `logs:read` |
| `get_crash_details`: one crash's code and parameters, faulting module, stack as `module!function+offset`, related hardware errors, and findings | `logs:read` |
| `get_system_reliability`: counts of crashes, unexpected reboots, hardware, driver and update errors (Windows); per-boot panics, oopses and machine checks, failed units at the previous boot and EDAC counters (Linux) | `logs:read` |

- **Records only.** Windows reads the System log; Linux reads the kernel log of previous boots with `journalctl`, `/sys/fs/pstore` and `/var/crash`, and never uses a journal entry classed as security. Dumps are listed from their folders without being opened, and links are skipped.
- **Structured output.** Nothing from a record is passed through as free text: only codes, parameters, module names and stack frames matched by the parser, each bounded. Shutdown initiators and comments are never shown.
- **Findings** are `suspected` or `insufficient_evidence`; records alone never make a cause `confirmed`.
- **Dump analysis.** `analyze_crash_dump` needs `diagnostics:crash` *and* `logs:read`, and `dump_analysis: true` (plus `allow_full_memory_dumps: true` for anything but a Windows small dump; a kdump is always full). It runs the local debugger (`cdb.exe` from the Windows Kits, or `crash`) on a verified private copy of a dump named by its id, with **local symbols only** (`symbol_sources` may list local folders; no symbol servers), CPU and memory limits and a deadline, and returns only parsed fields. The dump never leaves the machine; nothing is uploaded (`allow_external_upload` may only be `false`). Application (user-mode) dumps are refused. `diagnostics:crash` is new: grant it as access to memory contents. `schtasks.exe` is run from `%SystemRoot%\System32` with an argument list, never `/RU` or `/RP`.

### Managed browser

A device can optionally expose a lightweight, native Python Playwright browser (`pip install 'contextbridge[browser]' && playwright install chromium`). It is **disabled by default** (`browser.enabled: false`), requires an OAuth grant (static tokens on the local listener are refused), and uses two dedicated scopes (`browser:observe` and `browser:act`) that are never in `LEGACY_SCOPES`.

```yaml
browser:
  enabled: true
  allowed_sites: ["example.com", "*.docs.example.com"]   # required; empty list fails closed
  blocked_hosts: []
  allow_private_networks: false
  screenshots: false                                     # off by default
  max_instances: 2
  idle_seconds: 300
  timeout_seconds: 30
```

| Tool | Needs |
|---|---|
| `browser_snapshot` | `browser:observe` |
| `browser_take_screenshot` | `browser:observe` and `browser.screenshots: true` |
| `browser_tabs` (`action: "list"`) | `browser:observe` |
| `browser_tabs` (`new`, `select`, `close`) | `browser:observe` and `browser:act` |
| `browser_navigate`, `browser_click`, `browser_type`, `browser_press_key`, `browser_close` | `browser:act` |

- **Per-grant isolation and mandatory revocation teardown.** Each `(principal, grant)` gets its own headless Chromium worker subprocess inside a dedicated temporary profile directory (`0700`) under the engine's private state folder, contained by `ProcessTree(require_containment=True)`. Revoking or narrowing an OAuth grant (via the dashboard, RFC 7009, refresh-token reuse, or `contextbridge-admin`) immediately sends a `revoke_owner` frame to devices and tears down the worker and its profile directory. On a gateway without a device listener, a `contextbridge-admin` change closes the local browser within about 15 seconds. Disconnecting from the gateway also tears down workers.
- **Input and output hygiene.** `browser_snapshot` omits form-field values. `browser_type` and `browser_press_key` refuse password fields, `browser_press_key` admits only a fixed allowlist of navigation/editing keys (no modifier chords or function keys), typed text is never echoed in results or written to audit logs, and audited URLs record scheme and host only. A snapshot that had to leave content out says `truncated: true`. Downloads and service workers are disabled, camera, microphone, location, clipboard and similar permissions are denied, and Chromium's sandbox remains enabled.
- **Explicit v1 security boundaries (read before enabling).**
  - **Site rules are enforced per connection, but not by the operating system.** `browser.allowed_sites` and the private-network checks apply before navigation and again, in a small proxy inside the worker, to every connection the browser opens: redirects, page resources and WebSockets included. The proxy connects only to the address it checked, so a changed DNS answer is not used. List every host a page needs, such as its CDN, or those parts will not load. There is no OS firewall or network namespace: WebRTC over UDP does not use the proxy, and a compromised browser process could bypass it. List only sites you trust.
  - **Shared OS account.** Workers run under the agent's OS user account; per-grant subprocesses isolate browser state (cookies, storage, tabs, temp files) and process lifetimes, not hostile OS-level tenants.

### MCP servers on a device (federation)

A device can also run other MCP servers, such as agent-desktop for desktop automation or external MCP servers, and offer their tools through the same ContextBridge connection. ChatGPT or Claude then needs one connector, not one per server per machine.

List the servers in that machine's own config (`agent.yaml` on a device, `computer.yaml` for `local`):

```yaml
mcp_servers:
  desktop:                       # server name: lowercase letters, digits, '-'
    command: agent-desktop
    args: [mcp]
    scope: computer:execute      # default; the token and the device grant must both carry it
    tool_scopes:                 # optional: other scopes for single tools (check names with list_devices)
      desktop_snapshot: desktop:observe
      desktop_screenshot: desktop:observe
    # tools: [desktop_snapshot, desktop_click]   # optional allowlist of the server's own tool names
    # env: {NAME: value}                         # added to the credential-stripped environment
    # timeout_seconds: 120                       # per call, at most 600
  playwright:                    # use a name other than 'browser' so tools do not collide with built-in browser_*
    command: npx
    args: ["-y", "@playwright/mcp@<exact version>"]   # pin a version; never @latest
```

How it works:
- The engine starts each server over stdio when the agent (or gateway) starts, lists its tools, and reports them to the gateway. A server that fails to start is logged and tried again in the background, after 5 seconds and then less often (up to every 5 minutes); one that exits is started again on its next call. A server unused for 30 seconds is pinged first, so one that closed an idle connection is restarted without losing the call. When a device's tools change while it is connected, the agent sends the new list to the gateway at once (`device_tools_changed` in the gateway's audit log). A gateway older than the agent learns it on the agent's next connection instead, so upgrade the gateway first.
- Each tool is offered as `<server>_<tool>`, and a tool already named with that prefix keeps its name, so agent-desktop's `desktop_snapshot` stays `desktop_snapshot`. Names never replace a built-in tool. A tool that has its own `device` argument is skipped.
- Callers see each tool once, with an added `device` argument. It defaults to the only device offering the tool (or `local`), and is required when several devices offer it. `list_devices` shows each device's `mcp_tools`.
- Only the machine's own config can add a server. The gateway can call the tools a device reports; it cannot start a program or change the list.
- Every call is checked like a built-in one: the caller's token, the device's registry grant, and the server's scope. It is audited as `requested` → `started` → `completed` on the gateway and the device. Arguments are logged only as a size and a hash, and `completed` records `success: false` when the server reports an error.
- `ledger:read` is for a server that searches a ledger. No built-in tool and no default grant has it: it must be in the device's `scopes`, its pairing and the client's grant. Reading files does not include it, so also hide the ledger's own folder from the file tools with `filesystem.deny_extra`. Like any scope, it does not contain a client that also has `computer:execute`.
- Servers get the same credential-stripped environment as commands. They run with the agent's own account and privileges, so a server is as powerful as what it can do there: grant `computer:execute` (or the scope you chose) only to devices and clients that should drive it.
- Text, images, and structured results are passed through, up to 12 MB per result.

Desktop servers need a desktop: on Windows run the agent with the at-logon task (`install-agent.ps1`), not a boot-time task with no interactive session. When the tools on offer change (a device connects or disconnects, or one of its MCP servers starts or stops offering tools), the gateway sends `notifications/tools/list_changed` to every client that has listed tools, and each lists again to see what it may use. Over HTTP a client receives it only while it keeps its event stream (GET) open; one that does not sees the change when it next lists tools. MCP resources and prompts are not federated.

### Audit trail

Each tool call writes a sequence of JSONL events that share a `request_id`:

| Event | Meaning |
|---|---|
| `requested` | The call arrived, with its arguments. Always written first. |
| `denied` | Authentication, scope, or policy refused it. Nothing ran. |
| `failed` | Refused before anything ran for another reason, such as bad input or a missing file. |
| `started` | Every check passed and the operation is about to touch the machine (resolved path, or argv and cwd). |
| `completed` | The operation finished. `success` says whether it achieved its goal: for commands, exit code 0 and no timeout. A command that ran and exited 1 is `completed` with `success: false`. |
| `exited` | A background session's process ended, with its exit code. |

`requested` also records which `listener` the call came in on (`local` or `remote`), and the later events carry the caller's `client`, which is the OAuth client id for remote calls. A `service_started` event records the policy and tool surface at startup. The audit log fails closed: if the `requested` or `started` event can't be written, the operation does not run. File content and stdin are logged only as a size and a hash, never the text. Audit logs record commands and paths verbatim, so they are created readable only by their owner (mode 0600), and an existing log is tightened to 0600 at startup.

## Remote devices

Other machines join as **devices**. Each runs a small agent that dials *out* to the gateway, so no machine needs an inbound port. The agent enforces its own policy file and keeps its own audit log. A compromised gateway still cannot make a device do more than that device's own config allows.

The steps below connect devices over Tailscale. To run the gateway on a VPS and let agents connect from any network through Cloudflare Tunnel instead, without Tailscale, see [docs/vps-gateway.md](docs/vps-gateway.md).

```
 MCP client ──HTTP+token──▶ gateway (Friday) ◀──WSS, outbound──  agent (Thanatos)
            127.0.0.1:8791   agents listener    Ed25519 identity   own policy + audit
                             Tailscale IP       pinned TLS cert
```

### Setting up a device

On the gateway host, enable the `agents` section of `configs/computer.yaml`:
- set `enabled: true`;
- set `host` to the gateway's Tailscale IP;
- set `tailnet_node_ids` to the Tailscale node IDs of the machines allowed to connect (`Peer[*].ID` in `tailscale status --json` on the gateway). With a non-loopback `host` and an empty list the gateway won't start, and `contextbridge-admin tls-init` and `pair` refuse to run, so set this before the commands below;
- keep `tls_cert`, `tls_key` and `registry` pointing at files under `state/`.

Then:

```sh
contextbridge-admin --config configs/computer.yaml tls-init --hostname friday --ip 100.101.102.103
contextbridge-admin --config configs/computer.yaml pair thanatos --scopes computer:read   # prints a one-time code + fingerprint
./scripts/run-computer.sh                                                   # gateway with the agent listener
```

**Choose the scopes when you pair.** Without `--scopes`, `pair` grants the device the six original scopes (`computer:read`, `computer:write`, `computer:execute`, `computer:process`, `desktop:observe`, `media:discover`), which include running commands. Pass `--scopes` with a comma-separated list to grant less, or to grant a newer scope such as `logs:read` or `browser:observe`, which is never included by default. Browser activation, by contrast, starts with only `computer:read` ticked. A device's scopes cap what any client can do on it, alongside its own policy file.

On the device, copy `configs/agent.yaml` and set:
- `name`;
- `gateway.url` (`wss://<gateway IP>:8792`);
- `gateway.fingerprint` (from the `pair` output), or `gateway.ca_file` if the gateway's certificate is signed by a CA you run;
- the machine's own `filesystem` / `commands` / `processes` policy.

Then:

```sh
./scripts/run-agent.sh enroll --code ABCD-EFGH-IJKL-MNOP   # once: creates the device key (identity file, mode 0600)
./scripts/run-agent.sh                                     # stays connected, reconnects with backoff
```

Set `CONTEXTBRIDGE_AGENT_CONFIG` to use another config file.

Manage devices from the gateway host:

```sh
contextbridge-admin --config configs/computer.yaml devices
contextbridge-admin --config configs/computer.yaml add-scopes thanatos backup:read   # keeps its pairing
contextbridge-admin --config configs/computer.yaml revoke thanatos   # takes effect on the next call
```

`add-scopes` gives an enrolled device more scopes (comma-separated) while it stays connected. That raises only the gateway's cap for the device. The `scopes` list in the device's own agent config must allow them too, which takes an agent restart, and each client still needs them in its grant. A client whose grant already covers them on that device (including grants from before per-device permissions, and static tokens, which cover every device) can use them at once. `remove-scopes <device> <scopes>` takes scopes away again, within a second and without a new pairing. Use these commands rather than editing the registry file: they count every change, which is what ends approvals given under the old permissions.

Pairing is deliberately an admin CLI on the gateway host and not an MCP tool, so holding the MCP token never lets anyone enroll a new machine.

### Activating a device from the browser

With the remote endpoint ([Remote MCP clients](#remote-mcp-clients-chatgpt-claude)) and the agent listener both enabled, a new machine can be added without `pair`, SSH to the gateway, or a code to copy into a terminal. Write the device's config as above, then run:

```sh
contextbridge-agent activate --config configs/agent.local.yaml --server https://mcp.example.com
```

It prints something like *open https://mcp.example.com/activate and enter WXYZ-BCDF*, plus the new key's fingerprint, and waits. On that page you enter the code, sign in with the passphrase and an authenticator code, check the device name, computer, system, and fingerprint, choose the device's scopes (only `computer:read` starts checked), and approve. The installer then saves the identity file and exits; start the agent as usual.

- **The key stays on the device.** The installer generates it and sends only the public half; approval registers exactly that key, so knowing the code alone lets no one enroll anything.
- **Short-lived and bounded.** A code expires after 10 minutes and is delivered once; at most 20 activations wait at a time, and with `remote.client_ip_header` set each address may start 5 per 10 minutes.
- **Same owner check as consent.** Approval needs the passphrase and a fresh TOTP code, and shares the consent page's lockout.
- **Admission still applies.** An activated device connects through the agent listener like any other, so tailnet admission and the device's own policy are unchanged.
- **Audit.** `device_activation_started`, `device_activation_denied`, `device_activation_failed`, `device_activation_expired`, and `device_enrolled` with `via: activation`.

If `agents.public_url` is set, the gateway also tells the installer the address agents connect to, and the installer warns when the config points elsewhere.

### One-command install (Linux and Windows)

The gateway serves installers at `/install/...` with its own addresses (`remote.public_url` and `agents.public_url`) filled in, so a new machine needs no config by hand and no code from the gateway host. Each installs the agent, writes a config from a policy preset, runs the browser activation above, starts the agent, and waits until it reports connected. Run again, each upgrades the installed agent in place and keeps its config and identity.

**Linux:** as the user the agent should run as (not root):

```bash
curl -fsSL https://mcp.example.com/install/remote-linux.sh | sh
```

Options go after `sh -s --`, for example `| sh -s -- --name laptop --policy full`. It installs into `~/.local/share/contextbridge` and runs the agent as a systemd user service, `contextbridge-agent.service`. It asks for sudo only to install missing packages (Python 3.11+ with venv, Git) and to enable lingering, so the agent keeps running while that user is signed out (`--no-linger` skips that). Presets: `readonly` (the default: read the home folder, run a few diagnostic programs) and `full` (read and write the home folder, run any command, end processes).

**Windows:** in PowerShell as Administrator:

```powershell
irm -ErrorAction Stop 'https://mcp.example.com/install/remote-windows.ps1' | iex
```

or download `https://mcp.example.com/install/ContextBridgeSetup.cmd` and double-click it; it asks for administrator approval (UAC) and runs the same thing. Either runs `scripts/bootstrap-agent.ps1` with `-Server` and `-GatewayUrl` set; pass its options with `& ([scriptblock]::Create((irm '<url>'))) -Policy Full -AtLogOn`. Installing needs administrator rights; the agent itself runs with a standard token unless you pass `-Elevated`. The `.cmd` file is not signed, so SmartScreen may warn about it and Smart App Control may block it; the PowerShell command works either way.

macOS is not supported by the installers yet.

### Owner dashboard

`https://<public url>/devices` is the owner's dashboard. After you sign in with the passphrase and an authenticator code (the same check and lockout as the approval pages) it has four pages:

- **Devices:** each device by name, then when it was last seen (or "Online now"), with its system and agent version, and **Remove**, which revokes the device and drops its connection. **Add a device** shows the Windows (`.cmd`, PowerShell, manual) and Linux installers and leads to `/activate`.
- **Endpoints** (`/devices/endpoints`): the MCP endpoint, how to add it to ChatGPT, Claude, Gemini/Antigravity and other MCP clients, and **Assistant access**: for each assistant, a grid of devices and permissions (read, write, execute, process, and any other scope `remote.allow_scopes` allows).
- **Usage** (`/devices/usage`): tool calls this month, the daily average, and six months of totals, counted from the audit log's `requested` events.
- **Settings** (`/devices/settings`): sign out, change the owner passphrase (needs the current one and an authenticator code; other dashboard sessions end), and a light or dark theme.

**Permissions per assistant and per device.** Approving a client creates a grant that starts with what the consent page approved (only read is ticked by default) on the devices chosen there. On Endpoints you can then give it different permissions on each device, add devices or remove them. A tool call needs the scope in the client's token, in its grant for that device, and in the device's own registry grant and policy, so:

- **Narrowing applies on the next request**, for access tokens already issued too, because the gateway reads the grant on every request.
- **The token is the ceiling.** You can tick a permission the token does not carry (it shows with a dashed outline), but the gateway does not enforce it until the client authorizes again. **Request re-authorization** lets the current access token run until it expires (at most `remote.access_token_minutes`); refreshing it then fails, the client starts a new authorization, and the consent page opens with your per-device choices ticked. Approving with the passphrase and a code replaces the old grant and keeps its history. Until then the old grant cannot refresh, so if you deny that page or the client never reconnects it loses access when its token expires; **Cancel request** withdraws the request and it refreshes normally again.
- **A device's own limits always win.** A permission the device cannot use (its registry grant lacks it, or its agent offers no tool for it) shows as "—". Saving leaves such a permission as it was, so it applies if the device allows it later; unticking everything else on a device removes the device, including these. The dashboard never changes how an agent runs: elevation is chosen when it is installed (`-Elevated` on Windows).

**One connection per assistant account.** ChatGPT and Claude register a new client each time a connector is added again, and do not say which account is connecting. So the consent page asks: the first time, you can name the connection (for example *ChatGPT (Chris)*); after that, you pick which named connection this is, or name a new one (a second person's ChatGPT). Approving revokes that connection's earlier grants at once, and leaves other connections alone. Endpoints shows one panel per named connection, with when and from which system and browser it was approved. Grants from before connections had names appear under one panel with their *In use* or *Idle* state: name the one that belongs to someone else, then **Revoke idle connections**.

**Gateways.** When another gateway such as OmniLink ACP connects assistants for you, Endpoints shows one folded profile per assistant it names: display name (yours to edit), devices and permissions, last activity, current authorization, registration history and Revoke. Profiles only arrange the page; every authorization keeps its own access. See [docs/gateway-federation.md](docs/gateway-federation.md).

Each grant keeps its change history (who, what, when), and every change is also an `oauth_grant_changed` audit event. The pages run no scripts and load nothing from elsewhere. Signing in starts a 15-minute session held in gateway memory (a gateway restart ends it). Its cookie is `HttpOnly`, `SameSite=Strict`, and on https `Secure` and `__Host-` prefixed. Every change is a POST carrying the session's CSRF token, and Remove and Revoke ask for confirmation first. Events: `dashboard_signed_in`, `dashboard_sign_in_failed`, `device_revoked_by_owner`, `oauth_grant_changed`, `oauth_reauth_requested`, `oauth_reauth_cancelled`, `oauth_grant_renamed`, `oauth_profile_renamed`, `owner_passphrase_changed`, and `oauth_grant_revoked` with `by: owner_dashboard`.

Only one gateway can use a state folder: a second one refuses to start. If the dashboard warns that no device is connected although some were just seen, an older release that does not take that lock may be running on the same folder and holding the agents' connections. If it warns about a loopback public URL, set `remote.public_url` to the https address clients reach.

### How the channel is secured

- **Tailnet admission.** Unless the listener is on loopback, every connection is checked against the gateway's own `tailscale status --json` before anything else: the peer must be online and its Tailscale IP must belong to exactly one node in `agents.tailnet_node_ids`. A machine reaching the listener over a plain LAN address is refused, as is everything when `tailscale` can't be queried.
- **Enrollment.** `pair` issues a random 80-bit code that is stored only as a hash, expires (15 minutes by default), and works once. The code fixes the device's name and scopes. The agent generates an Ed25519 key, and only the public half is sent and registered.
- **Authentication on every connection.** The gateway sends a fresh 32-byte nonce. The agent signs it, bound to the device id and the gateway id. Unknown, revoked, or wrongly signed devices are refused. Agents refuse a gateway whose id differs from the one they enrolled with.
- **Encryption.**
  - **TLS rules.** The listener must use TLS unless it is on loopback. Agents require `wss://` unless the gateway is on the same machine.
  - **Certificate pinning.** With `gateway.fingerprint` set, agents check the gateway certificate's SHA-256 fingerprint before sending anything. Without it, the certificate and host name are verified against `gateway.ca_file`, or the system's CA store if that is unset too.
  - **Allowed bind addresses.** The listener binds only a specific private address. `0.0.0.0`, `::`, public IPs, and hostnames are refused. In practice that means loopback (an agent on the gateway's own machine) or the gateway's Tailscale IP: a LAN address passes this check, but tailnet admission then refuses every agent that connects to it.
- **Replay protection.** Calls carry a sequence number that must increase on each connection, and a request id the agent never accepts twice.
- **Liveness.** Agents send heartbeats. A device that misses three is dropped and shown offline, and its pending calls fail. Agents reconnect with exponential backoff (reset once a connection is accepted, so a blip after a long outage is retried within a second) and stop permanently once revoked.
- **One connection per device.** An agent refuses to start while another agent with the same identity file is running on that machine. If a second agent holding the same key connects anyway, the gateway pings the established connection: while it answers, the newcomer is refused (`already_connected`, retried with backoff) and the established connection keeps serving. A connection that does not answer within 5 seconds is replaced, so a restarted agent is never locked out by a half-open one.
- **Revocation.** `revoke` marks the device in the registry. The gateway refuses the next call to it and drops its live connection within a second.
- **Secrets stay hidden.** The local device can never read the TLS private key or the device registry, and an agent can never read its own identity file.
- **Audit on both sides.**
  - **Shared request ids.** A remote call carries the same `request_id` in the gateway's audit log and the agent's.
  - **Gateway events.** The gateway's log also records `device_enrolled`, `device_enroll_rejected`, `device_connected`, `device_disconnected`, `device_auth_failed`, `device_duplicate_refused`, `device_scopes_changed`, `device_revoked`, `device_heartbeat_lost`, and `tailnet_admission_denied`.
  - **`started` comes from the agent.** The agent reports `started` only after its own checks pass and its own log has recorded it.

### Windows devices (Thanatos)

The agent runs natively on Windows 10/11 with Python 3.11+. No WSL and no Node are needed.

```powershell
git clone https://github.com/Deep-Sixed/ContextBridge C:\ContextBridge
cd C:\ContextBridge
py -3 -m venv .venv
.venv\Scripts\python -m pip install -e .
copy configs\agent.windows.yaml configs\agent.yaml     # then set name, gateway.url, gateway.fingerprint, policy
.\scripts\run-agent.ps1 enroll -Code ABCD-EFGH-IJKL-MNOP   # once
.\scripts\install-agent.ps1                                # elevated PowerShell; or -AtLogOn without elevation
```

**One-step install.** `scripts/bootstrap-agent.ps1` does all of the above on a new machine: it installs Python and Git with winget if they are missing, clones the repository, creates the virtual environment, writes `configs\agent.local.yaml` (ignored by git, so upgrades never collide with it; an older install's `configs\agent.yaml` is moved there) from a policy preset (`-Policy ReadOnly`, the default, or `-Policy Full`), enrolls with the pairing code, registers the scheduled task, and waits until the agent reports that it connected. Create the code on the gateway host first (`contextbridge-admin pair <name>`; the name defaults to the computer's name in lower case), then in an elevated PowerShell:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/Deep-Sixed/ContextBridge/main/scripts/bootstrap-agent.ps1))) -GatewayUrl wss://agents.example.com -Code ABCD-EFGH-IJKL-MNOP
```

`-AtLogOn` and `-Elevated` pass through to `install-agent.ps1`. On a re-run they default to what the existing scheduled task already uses, so leaving them out keeps an at-sign-in or elevated agent that way; pass `-AtStartup` or `-NoElevation` to switch back. Running it again on an enrolled machine upgrades it in place to `-Revision` (default `main`), keeping its config and identity. To change an enrolled machine's preset, run it with `-Policy Full -ForceConfig` (or `ReadOnly`): it rewrites the config with the same device name and gateway URL, and refuses a `-Name` that differs from the enrolled one. `-DryRun` shows the plan and the config it would write.

**Running as a scheduled task.** `install-agent.ps1` registers a scheduled task that runs the agent as *your* account, never SYSTEM, so commands have exactly your permissions within the agent's policy.
- **Default:** starts at boot whether or not you are signed in. It uses S4U, so no password is stored, but registering it needs an elevated shell.
- **`-AtLogOn`:** starts at sign-in instead, and needs no elevation. The agent must then run without a window, so the script refuses a venv whose `pythonw.exe` opens a console, as venvs made by uv do: closing that window would stop the agent. Create the venv with `py -3 -m venv .venv` as above.
- **`-Elevated`:** runs the task with your full administrator token (run level Highest) instead of the standard one, so commands can change system settings, services and protected files. It needs an elevated shell and an account in the Administrators group, and combines with either trigger. Reinstalling without it goes back to a standard token. Pass `-ExpectElevated` to `check-agent.ps1` so the health check expects it.
- **Either way:** a second trigger repeats every minute from installation on, so an agent that exits is relaunched within a minute; a running one is left alone. To keep the agent stopped, disable the task (`Disable-ScheduledTask`); stopping it lasts only until the next repeat.
- **Logs:** go to `audit\agent.log` (or `-LogFile`), plus the agent's audit log.
- **Removal:** `-Uninstall`.

**Two agents on one Windows machine.** An agent installed with `-Elevated` can't offer [screen capture](#screen-capture): it could replace any program you chose, so it refuses them all. A second agent without administrator rights can. It is a device of its own, run from the same checkout, and `configs\agent.desktop.windows.yaml` sets one up that can see chosen programs and do nothing else.

What it protects, and what it doesn't:
- **A client given only the desktop device** sees the programs you listed, after someone at the computer allows it. It has no files or commands.
- **A client that also has the machine's elevated agent is not confined.** Through that agent it could replace a listed program, change this agent's config, or take a screenshot with a command. For such a client the prompt and the blanking are a courtesy, not a boundary.

To set it up, on the gateway host:

```sh
contextbridge-admin --config <gateway config> pair thanatos-desktop --scopes desktop:observe,desktop:app_capture,desktop:consent_request
```

Check that `remote.allow_scopes` and `remote.allow_devices` in the gateway's config include them. Then on the machine, open a **normal** PowerShell window, not one started with "Run as administrator", in the ContextBridge folder. An administrator could replace the programs you list, so in an elevated window the agent refuses this config, and enrollment fails.

```powershell
copy configs\agent.desktop.windows.yaml configs\agent.desktop.local.yaml     # then set name, gateway and applications
mkdir state\desktop-empty
.venv\Scripts\python -m contextbridge.remote.agent enroll --config configs\agent.desktop.local.yaml --code ABCD-EFGH-IJKL-MNOP
.\scripts\install-agent.ps1 -Config configs\agent.desktop.local.yaml -TaskName 'ContextBridge Desktop Agent' -LogFile audit\desktop-agent.log -AtLogOn
```

- **Nothing may be shared.** Give each agent its own `identity`, `audit_log`, `state_dir`, task name and log file. `state_dir` holds upload records, desktop prompt limits and browser profiles. Without it, all of an account's agents use one folder (`%LOCALAPPDATA%\ContextBridge\transfers`, or `~/.local/state/contextbridge/transfers` on Linux). It must be a folder used for nothing else.
- **Updates.** List the second agent under the machine's `other_agents` in the fleet file (see `configs/fleet.example.yaml`). It can't run commands, so `contextbridge-update-fleet` restarts it through the machine's own agent. Otherwise it keeps running the old code until its task restarts.
- **Checks.** With two agents, `contextbridge-doctor` needs `--config`, and `check-agent.ps1` needs `-TaskName` for the second one. It lists the other agent as a warning.

**What changes on Windows:**
- **Process trees.** Every command runs inside a Windows Job Object. A timeout, `force_terminate`, or `kill` ends the command and everything it started. When a command exits, anything it left running in the background is ended too. If the agent itself is stopped, even by Task Scheduler, every process it started goes with it. Commands run without a console window.
- **Allowlist mode.** Programs must be `.exe`/`.com` files found on `PATH`. The current directory is never searched. Names are case-insensitive (`whoami` matches `WHOAMI.EXE`).
  - **Not programs:** `cmd.exe` built-ins (`dir`, `type`, `echo`) aren't programs, so they can't be allowlisted.
  - **Refused:** `.bat`/`.cmd` scripts, because `cmd.exe` re-parses their arguments, which allows command injection.
  - **Quoting:** command lines are split with Windows rules, so `git -C "C:\Program Files\repo" status` works as written.
- **Unrestricted mode.** `commands.shell` picks the shell: `powershell` (the default), `pwsh`, or `cmd`.
  - **PowerShell:** scripts are passed with `-EncodedCommand`, so quoting is never mangled, and output is forced to UTF-8.
  - **cmd:** receives the command line verbatim.
- **Paths.** Windows silently reinterprets some names, and those could slip past deny patterns, so they are refused:
  - alternate data streams (`notes.md:secret`, `.env::$DATA`);
  - device names (`CON`, `NUL`, `COM1`, …);
  - names ending in a dot or space (`.env.` opens `.env`);
  - `\\?\` / `\\.\` device paths;
  - drive-relative paths (`C:file`).

  Deny patterns ignore case. Windows adds its own defaults: registry hives, DPAPI and credential stores (`Protect`, `Credentials`, `Vault`), browser secrets, `*.ppk`, and `.azure`.
- **Text files.** UTF-16 files (what Windows PowerShell's `>` writes) and UTF-8 files with a BOM are read, searched, and edited as text. Edits keep the file's encoding and BOM. Command output that isn't UTF-8 is decoded with the console code page.
- **Identity key.** The enrolled key file's ACL is reduced to your account and SYSTEM, with inherited access removed. If that fails, enrollment stops instead of leaving the key readable.
- **Processes.** `kill_process` refuses critical Windows processes (`lsass`, `csrss`, `winlogon`, …), even with `allow_kill: true`.

CI runs the whole suite on `windows-latest` as well as Ubuntu. That includes the gateway-and-agent tests and the CLI end-to-end test, plus Windows-only tests for job objects, alternate data streams, `.bat` refusal, ACLs, and the PowerShell and cmd shells.

### When a device is not working: `contextbridge-doctor`

Run it on the device itself, as the user the agent runs as. It needs no gateway connection, so it still works when the device is offline.

```bash
contextbridge-doctor            # finds the agent's scheduled task or systemd unit, and the config it uses
contextbridge-doctor --json     # the same findings, machine-readable
```

On Windows with Smart App Control (or another application control policy), the `contextbridge-doctor.exe` launcher pip creates is unsigned and may be blocked. Run it through the venv's Python instead, which is signed: `.venv\Scripts\python.exe -m contextbridge.doctor`.

Each finding is `ok`, `info`, `WARN` or `FAIL`, and every problem comes with the command or step that fixes it. It checks:

- **Install:** Python and the installed package.
- **Startup:** the Windows task or systemd unit:
  - it is enabled, and the Python it starts exists;
  - it starts at sign-in or boot, and restarts an agent that exits (the every-minute trigger, or `Restart=`);
  - it allows only one copy, has no run-time limit, keeps running on battery, and has lingering on for a user unit.
- **Config and identity:** the config loads, the device is enrolled, and the identity matches the configured name.
- **Process:** an agent is running. If it isn't, the last error from its log file.
- **Connection:** what the agent's audit log says about the last 24 hours: connected now or not, and how often it reconnected.
- **Network:** DNS, TCP and TLS to the gateway, the certificate's expiry, and the clock against the gateway's.

It changes nothing. Its only side effect is that it briefly tries the agent's single-instance lock to see whether an agent holds it. It never connects to the gateway as the device, so the running agent's session is not disturbed. Exit status is 1 when a check fails, 0 otherwise.

## Remote MCP clients (ChatGPT, Claude)

ChatGPT and Claude reach MCP servers from their own clouds, so they need a public HTTPS URL and OAuth. ContextBridge provides both without a third-party identity provider (no Authentik, no hosted relay). The `remote` section of the gateway config adds a second MCP endpoint on its own loopback port. It accepts only OAuth access tokens, and a TLS tunnel publishes it.

```
 Claude / ChatGPT ──HTTPS──▶ Cloudflare Tunnel ────────▶ 127.0.0.1:8793  remote listener (OAuth)
 local MCP client ─────────────────────────────────────────────▶ 127.0.0.1:8791  local listener (static token)
                                     both share one set of devices, policies, sessions, and audit log
```

### Setting it up

1. **Fill in `remote`** in `configs/computer.yaml`:
   - `public_url`: the **exact public HTTPS origin** the tunnel serves, for example `https://mcp.example.com` (no `/mcp` path). The remote Host/Origin guard accepts that hostname, and OAuth discovery and authorization URLs use it. Update this setting whenever you rename the public hostname.
   - `allow_scopes`: the most any remote client can ever be approved for. The default is `[computer:read]`.
   - `allow_devices`: which devices remote clients can be offered. The default is `[local]`; `"*"` means every enrolled device.
2. **Create the owner credentials.** Approving a remote client needs both a passphrase and a code from an authenticator app:

   ```sh
   contextbridge-admin --config configs/computer.yaml owner-init
   ```

   This prints a TOTP secret and an `otpauth://` URI to add to any authenticator app (`qrencode -t ansiutf8 '<uri>'` shows it as a QR code). It saves nothing until you type back a valid code.
3. **Enable the remote listener and publish it through Cloudflare Tunnel.** Set `remote.enabled: true`, set `remote.public_url` to the HTTPS hostname you will publish, and restart the gateway. The gateway won't start remote mode until the owner credentials exist. In Cloudflare, create a tunnel and configure a **Published application** route for the same hostname, with a blank path and a service URL of `http://127.0.0.1:8793` (or your configured `remote.port`). Leave ContextBridge OAuth enabled. See [Cloudflare Tunnel setup and verification](#cloudflare-tunnel-with-a-custom-domain).
4. **Add the connector.** In Claude or ChatGPT, add a custom connector with the URL `<public_url>/mcp`. The client registers itself and opens a ContextBridge consent page in your browser.
5. **Approve on the consent page.**
   - **Permissions.** Only `computer:read` starts ticked; anything more is a deliberate choice.
   - **Devices.** Tick which devices this client may use. A client that names the devices it wants (below) is offered only those.
   - **Confirm.** Enter your passphrase and the current authenticator code.

### Cloudflare Tunnel with a custom domain

A Cloudflare Tunnel can publish the OAuth listener without opening an inbound port. For a host such as `mcp.example.com`:

1. In Cloudflare, create a remotely managed tunnel and run its `cloudflared` connector on the **same host as the ContextBridge gateway**. Store the tunnel token only in the connector's service configuration; never commit or paste it into logs.
2. Add a **Published application** route: hostname `mcp.example.com`, **path left blank**, service URL `http://127.0.0.1:8793` (or the actual `remote.port`). Cloudflare should create the tunnel DNS record. Do not make a second DNS record manually.
3. Set `remote.public_url: https://mcp.example.com` in the **deployment's** gateway YAML, then restart only the ContextBridge gateway. The published URL must match the request's `Host` header; otherwise the Host/Origin guard intentionally returns **HTTP 421 Misdirected Request**. Do not disable the guard to work around a hostname migration.
4. Before changing the client connector, verify:
   - `curl -i https://mcp.example.com/mcp` → **401 Unauthorized** without a token, with a `WWW-Authenticate` metadata URL on the new origin.
   - `curl -i https://mcp.example.com/.well-known/oauth-protected-resource/mcp` → **200**; `resource` is `https://mcp.example.com/mcp`.
   - `curl -i https://mcp.example.com/.well-known/oauth-authorization-server` → **200**; `issuer`, `authorization_endpoint`, `token_endpoint`, and `registration_endpoint` use the new origin.
5. Point the ChatGPT/Claude connector to `https://mcp.example.com/mcp` and complete OAuth consent. Keep the gateway's built-in authentication enabled. A separate Cloudflare Access browser challenge can interrupt MCP OAuth, so test any additional access policy before enforcing it.

**Hostname migration / 421 troubleshooting:** compare the Host header sent by the tunnel with `remote.public_url`. To diagnose locally without weakening the guard, try `curl -i -H 'Host: mcp.example.com' http://127.0.0.1:8793/mcp`: **401** means the new name is accepted, **421** means the running gateway still rejects it. Back up the deployment config before changing it and restart the gateway to reload the settings. A healthy tunnel, DNS record, or wildcard TLS certificate alone does not fix a gateway Host mismatch. Changing `public_url` changes the MCP resource that access tokens are bound to, so tokens issued for the old name stop working: reconnect each ChatGPT or Claude connector after the change, and remove its old registration with `contextbridge-admin oauth-revoke`.

### Managing clients

```sh
contextbridge-admin --config configs/computer.yaml oauth-clients              # who has access, with what
contextbridge-admin --config configs/computer.yaml oauth-revoke <client_id>   # or --all; next request fails
contextbridge-admin --config configs/computer.yaml oauth-unlock               # clear a consent lockout
```

- **New devices need your approval.** A grant names its devices, so a device enrolled later is not visible to existing clients, even with `allow_devices: ["*"]`. Add it to a client's access on the dashboard's **Endpoints** page (see [Owner dashboard](#owner-dashboard)), within the permissions the client was approved for. Without the dashboard, revoke the client and reconnect it, ticking the new device.
- **Missing tools are usually scopes.** A tool appears only when its scope is in both `allow_scopes` and the client's grant. For example, `list_windows` and `media_inventory` stay hidden until `desktop:observe` and `media:discover` are allowed.
- **Keep approval prompts on in the client.** Claude and ChatGPT can ask before each tool call. Let the read-only tools run unprompted if you like, but keep approval for anything that writes, deletes, runs commands or kills processes. Text the assistant reads, such as a web page or a file, can contain planted instructions, and with prompts off those run unattended. Under `command_mode: unrestricted`, a command runs with all of the agent account's access, regardless of the device's file rules, so `run_command` and `start_process` matter most.
- **Disconnect, not uninstall.** To reauthorize a connector, disconnect and reconnect it. Uninstalling it in the client removes the connector itself, and you have to add it again.

### Local agents and desktop apps

Desktop MCP clients, such as a coding agent driving a local model, sign in like Claude and ChatGPT but receive the authorization code on their own machine: they redirect to `http://127.0.0.1:<port>/callback` on a port they pick each time (RFC 8252). To let them register, list the loopback hosts they use:

```yaml
remote:
  allowed_redirect_hosts: [claude.ai, claude.com, chatgpt.com, 127.0.0.1, "::1"]
```

- **Plain HTTP only on loopback.** `127.0.0.1` and `::1` (and `localhost`, if listed) accept `http://` on any port; every other listed host still needs HTTPS.
- **Exact hosts.** A loopback address you don't list, such as `127.0.0.2`, is refused, and so is a name that only starts with one (`127.0.0.1.example.com`).
- **Consent is unchanged.** Each client still needs the owner's passphrase and authenticator code. The consent page names where the code goes (`127.0.0.1:<port>`), and you tick its scopes and devices. Approve a local model's client narrowly, for example `desktop:observe` and `computer:read` on one device.
- **Why it is safe.** A loopback redirect only reaches the computer whose browser approved the request, so a code can't be sent anywhere else. It doesn't help an attacker who can't already run programs on that computer.

### User accounts

On a hosted gateway, the owner (the site admin) can invite other people to sign in. **A user account cannot reach or approve any device yet:** the consent page, `/activate` and the whole dashboard still take only the admin's passphrase and authenticator code. A signed-in user can change their password and sign out. Devices of their own come in a later release ([plan](docs/accounts-plan.md)).

Accounts are off by default. To turn them on:

```yaml
audit:
  retention_days: 90       # required: the privacy notice tells each user how long their calls are logged
remote:
  client_ip_header: CF-Connecting-IP   # behind Cloudflare: limits failed sign-ins per address too
  accounts:
    enabled: true
    google_client_id: 1234-abc.apps.googleusercontent.com   # optional: "Continue with Google"
```

- **Setting `audit.retention_days` deletes older audit entries**, at startup and then daily, whether or not accounts are on. First it saves each day's call count, and nothing else, in `<audit log>.usage.json`, so the Usage page keeps its totals. Leave it unset to keep the log forever.
- **Google sign-in** needs an OAuth client of type *Web application* from the Google Cloud console, with the redirect URI `<public_url>/account/google/callback`. Put its secret in the environment as `CONTEXTBRIDGE_GOOGLE_CLIENT_SECRET`, never in the config; without it the gateway refuses to start. ContextBridge asks Google only for the email address and account id.
- **Inviting.** The dashboard's **Accounts** page makes a link to send to the person. It works once, for 7 days, and a newer link for the same address replaces it. They read the privacy notice, accept it, and choose Google (the invited address only) or a password of at least 12 characters. Using a link does not prove who owns the address, so password accounts show as *email unverified*.
- **Signing in** is at `<public_url>/account`. Sessions end after 15 idle minutes or 12 hours, and when the password changes, the account is suspended, or the user picks **Sign out everywhere**. Five failures in 15 minutes stop password sign-in for that email or address; they never count toward the admin's lockout.
- **The admin can** suspend an account and make a one-hour password reset link. If you raise `audit.retention_days`, each user must accept the notice again.

Events: `account_invited`, `account_invite_cancelled`, `account_created`, `account_signed_in`, `account_sign_in_failed`, `account_password_changed`, `account_sessions_ended`, `account_notice_accepted`, `account_reset_link_created`, `account_suspended`, `account_unsuspended`, and `audit_log_pruned`. They name accounts by id, not email.

### How the remote endpoint is secured

- **Owner consent on every authorization.** No client gets a token until you approve it on the consent page, which requires both the passphrase and a TOTP code.
  - **Single-use codes.** A TOTP code works only once.
  - **Lockout.** Five failures lock approvals for 15 minutes, and `oauth-unlock` clears the lock early. Anyone can trigger the lockout, but no one can get past it. By default one lockout covers every caller, so a stranger's failures lock you out too; behind a tunnel, set `remote.client_ip_header` (for Cloudflare, `CF-Connecting-IP`) and each client address is locked out on its own. Name only a header the tunnel sets itself, replacing anything the client sent: a client that can choose the value can dodge the lockout. From a list such as `X-Forwarded-For`, only the last entry is used.
  - **Stored hashed.** The passphrase is kept only as an scrypt hash.
- **Least privilege.**
  - **Per-client grants.** Each client gets only the scopes and devices you tick. No device starts ticked, even when only one is offered.
  - **Requested devices.** A client may name the devices it wants with an extension parameter on the authorization request, `devices`, space-separated like `scope` (for example `devices=friday%20thanatos`). The consent page then offers only those, among the devices `remote.allow_devices` offers, and says which requested devices are not available; an approval naming any other device grants only the requested ones. A request can narrow your choice, never widen it, and none of its devices starts ticked. A malformed `devices` (empty, repeated, more than 32 names, or not device names) sends `invalid_request` back to the client. A client that names no devices sees every offered device, as before. The page also turns off form autocomplete, so a browser does not restore earlier ticks.
  - **Config caps.** `remote.allow_scopes` and `remote.allow_devices` cap every grant. They are re-applied on every call, so narrowing the config and restarting narrows existing grants too.
  - **Hidden tools.** A tool the client can't use is hidden from its tool list and refused if called.
  - **Device policy still applies.** The device's own policy is enforced on top, exactly as for local calls.
- **Standard OAuth 2.1 for MCP.** The endpoint follows the MCP authorization spec:
  - **Discovery:** RFC 9728 protected-resource metadata and RFC 8414 authorization-server metadata.
  - **Registration:** Dynamic Client Registration, accepted only for redirect URIs on `remote.allowed_redirect_hosts` (Claude and ChatGPT by default). They must use HTTPS, except on a listed loopback host such as `127.0.0.1`, where plain HTTP on any port is allowed for desktop apps ([Local agents and desktop apps](#local-agents-and-desktop-apps)).
  - **PKCE:** S256 is required.
  - **Bound tokens:** tokens are tied to this server's `/mcp` resource.
- **Tokens.** Access tokens are opaque and short-lived (60 minutes by default). Refresh tokens rotate on every use, and presenting an already-rotated refresh token revokes the client's whole grant. A client that doesn't refresh for `refresh_token_days` (30 by default) must be approved again.
  - **Hashed at rest.** Codes and tokens are stored only as SHA-256 hashes, in a 0600 state file the file tools can never read.
  - **Live revocation.** A revocation from the CLI applies to the very next request.
- **Separate listeners.**
  - **Static token:** accepted only on the local listener.
  - **OAuth tokens:** accepted only on the remote listener.
  - **Host/Origin guard:** both listeners refuse requests whose `Host` or `Origin` isn't theirs, which blocks DNS rebinding. The remote listener also accepts the `public_url` name the tunnel forwards.
- **Hardened consent page.** It sends a strict CSP (no scripts, no framing, form posts only to itself and the client's redirect origin) and `no-store`. Every value on it is HTML-escaped.
- **Audit.** These events are written to the computer audit log: `oauth_client_registered`, `oauth_authorization_requested`, `oauth_consent_granted` / `_denied` / `_failed`, `oauth_token_issued`, `oauth_token_refreshed`, `oauth_refresh_reuse_detected`, and `oauth_grant_revoked`.

**Know the boundary.**
- **Commands can reach the secrets.** Granting a remote client `computer:execute` on a device lets it run whatever that device's command policy allows. If that includes a shell, it can read the gateway's secrets the same way any command could, and a shell is not the only way: see the note on `ps` in the computer route's own "Know the boundary".
- **Keep remote clients read-only** unless you need more, and prefer `allowlist` mode.
- **Device names are visible.** The consent page shows the names of the devices you allow remotely to anyone who starts an authorization (only the requested ones, when a client names devices).

## Failover

ContextBridge serves every device through its own gateway, agents, permissions, and transport. The failover drill checks that on a live deployment, and CI checks it on a jailed one.

### The failover drill

Run the drill on the gateway host (Friday) with the ContextBridge gateway and the Thanatos agent running.

```sh
export CONTEXTBRIDGE_COMPUTER_TOKEN=...                                      # the local listener's token
contextbridge-failover --config configs/computer.yaml                        # read-only probes
contextbridge-failover --config configs/computer.yaml --write                # plus a write round trip
contextbridge-failover --config configs/computer.yaml --device thanatos --json
```

It prints PASS, FAIL, or skip for each check:

1. **The gateway answers.** It serves the computer tool surface over MCP, using your token.
2. **Every device is online and working.** By default that is `local` plus each enrolled agent; `--device` limits it. On each device the drill runs:
   - **Read checks:** system info, a directory listing, a file-name search, and a file read.
   - **Commands:** a harmless command (the first of `hostname`, `whoami`, `uname`, `pwd`, `date` the device's policy allows), run once directly and once as a session.
   - **Processes:** a process listing.
   - **Writes (`--write` only):** all inside `<first writable root>/.contextbridge-failover/`:
     - create, write, edit, move, read back, file info, and content search;
     - Word, PDF, and Excel files written and read back;
     - a file deleted and then restored from the trash, where the device keeps one.

No process is killed, and the only file deleted is the drill's own. The exit status is `0` for READY, `1` for NOT READY, and `2` if the drill could not run.

### What CI proves

`tests/test_failover.py` runs the whole deployment from its shipped entry points on Ubuntu and Windows: the computer gateway with its agent and OAuth listeners, and an agent standing in for Thanatos. Everything runs inside a jail:

- **Tripwires:** `npx` and `node` programs come first on `PATH` and record any call.
- **Network jail:** `tests/failover_jail/sitecustomize.py` refuses and records every network destination off the machine, so no hosted relay, registry, or update check can be reached.

Then the test checks each of these:
- **Drill:** passes on both devices, including `--write`.
- **Every tool:** every computer tool works on both devices, apart from `list_windows`, `get_desktop_session`, `lock_screen`, `request_desktop_access`, `capture_screen`, `end_desktop_access` and `media_inventory`, which the test's device policies leave off.
- **Remote client:** a Claude/ChatGPT-style OAuth client reads from both devices and is refused anything it wasn't granted.
- **Restart:** after a gateway restart, the agent reconnects on its own and the OAuth token still works.
- **Audit:** both machines' audit logs show the same requests.
- **Isolation:** nothing touched a tripwire or the network.

### What the computer route leaves out

Some operations are deliberately not tools:
- **Changing policy** happens only on the host, so a client cannot widen its own access.
- **Usage statistics and call history** are in the host's JSONL audit log.
- **Collecting a pending result** is never needed: every call finishes within `call_timeout_seconds`.
- **Stopping an agent** is done on the host, with `contextbridge-admin revoke` or by stopping the agent's service.
- **The caller's identity** is recorded in the audit log but not returned to the client.

Beyond individual tools, the checklist in `docs/capability-roadmap.pdf` also lists capabilities the computer route does not have yet:
- **asynchronous, paged search** sessions;
- legacy **`.xls`** workbooks, images, and fetching URLs;
- the **synchronization** layer (transfer, sync, checksums, conflicts).

Native delete and the PDF, Word, and Excel tools arrived in phase 7 (see [Documents](#documents) and the **Deletes** policy above).

## Network exposure

No route depends on Authentik.
- **Filesystem route (8794):** binds to loopback by default; do not set `serve.host` to a public interface. It has no OAuth front end; the remote endpoint serves only the computer route.
- **Computer MCP endpoints:** refuse any non-loopback address; there is no override.
  - **Local listener (8791):** accepts only the static token.
  - **Remote listener (8793):** accepts only OAuth tokens. It is meant to be published only through a TLS tunnel.
- **Agent listener:** accepts only enrolled devices, and `agents.admission` decides who may even try:
  - **`tailnet`** (the default off loopback): a private address, TLS only, and only the Tailscale nodes listed in `agents.tailnet_node_ids`.
  - **`device-key`** (always on loopback): any network. One-time pairing codes and enrolled Ed25519 keys are the only protection. On loopback a tunnel such as Cloudflare's publishes it and provides TLS (see [docs/vps-gateway.md](docs/vps-gateway.md)); off loopback it may bind a public address, still TLS only.
  - **Either way**, a client address that fails `max_failed_attempts` enrollments or sign-ins (default 10) within `failure_window_seconds` (default 600) is refused until the oldest failure ages out, and the audit log records `agent_rate_limited`. Behind a tunnel, set `agents.client_ip_header` (for Cloudflare, `CF-Connecting-IP`) so the limit sees each real client: without it every agent arrives from the tunnel's loopback address, which is never limited, because one stranger's failures would otherwise lock every agent out. From a forwarded list (`X-Forwarded-For`) only the last entry, the one the proxy added, is used.

Do not forward ports 8791, 8792, or 8794 to the internet. Publish 8793 only through a TLS tunnel, and only once `owner-init` is done.

## Roadmap

1. ~~Independent local filesystem and terminal tools~~
2. ~~Local policy enforcement, execution limits, tests~~
3. ~~Remote agent transport and device registration (outbound agent connections, heartbeats, revocation)~~
4. ~~Windows agent for Thanatos (native agent, job-object process trees, scheduled-task install, Windows CI)~~
5. ~~Authenticated remote MCP endpoint for ChatGPT and Claude (OAuth front end, per-device permissions)~~
6. ~~Failover acceptance test (drill + jailed CI test)~~
7. ~~Native delete (trash with restore) and document tools (PDF, Word, Excel)~~
8. ~~MCP federation, phase 1: MCP servers a device runs, offered through the gateway with a `device` argument~~
9. Hardware and system discovery: ~~devices, disks, partitions and volumes (`list_hardware`, `list_disks`, `list_volumes`), Windows device enable/disable, drivers, memory modules and GPUs (`list_drivers`, `list_memory`, `list_gpus`), services (phase 1), disk health (`get_disk_health`), Linux device control (PCI and USB)~~

Also delivered outside the numbered phases: [browser activation](#activating-a-device-from-the-browser), the [one-command installers](#one-command-install-linux-and-windows), the [owner dashboard](#owner-dashboard) with per-device permissions per assistant, [`contextbridge-doctor`](#when-a-device-is-not-working-contextbridge-doctor), and `contextbridge-update-fleet` (see [docs/vps-gateway.md](docs/vps-gateway.md#8-upgrading)).

## Documentation

`docs/` holds two kinds of document: guides and references for what exists (`vps-gateway.md`, `local-health-check.md`, `binary-transfer.md`, `p2p-transfers.md`, `phase-1-acceptance.md`), and designs and plans (`gateway-federation.md`, `disk-backup-design.md`, `remote-desktop-design.md`, `webrtc-desktop-design.md`, the `phase-1-*` and `phase-2-*` design files, `capability-roadmap.pdf`, `computer-use-linux-review.pdf`). Parts of the designs are already built, and a status line at the top of a design can lag behind the code. The filesystem and computer routes implement the roadmap's filesystem operations; the filesystem route now also offers asynchronous file and content search. The computer route covers search, commands, processes, remote devices, documents (PDF, Word, Excel) and native recoverable delete. Synchronization remains unimplemented. The documents refer to Friday (Linux) and Thanatos (Windows).

- `docs/phase-2-desktop-plan.md` plans desktop interaction. Its first step, `list_windows`, is implemented, and so are milestone 2.2 of `docs/phase-2-desktop-design.md` (`get_desktop_session`, `lock_screen` and `contextbridge-doctor desktop`; see [Desktop and media inventory](#desktop-and-media-inventory)) and the capture and viewing-consent parts of 2.3 (`capture_screen`, `request_desktop_access`, `end_desktop_access`; see [Screen capture](#screen-capture)); the rest is not. Its phase numbers are its own and don't match the [Roadmap](#roadmap) above.
- `docs/disk-backup-design.md` proposes governed disk backup and recovery (`backup_*` tools). Its first two milestones are implemented: the disk identification in [`list_disks`](#hardware-and-storage-discovery) and the read-only [`backup_plan`, `backup_list` and `backup_get`](#disk-backups).
- `docs/remote-desktop-design.md` is the design of the owner's live remote desktop. Viewing and control on Windows are implemented (see [Remote desktop](#remote-desktop)).
- `docs/webrtc-desktop-design.md` proposes a live desktop connection over WebRTC, for AI and for people. Viewing and control by an AI (`live_view`, `live_act`) are implemented (see [Live view](#live-view)).
- `docs/clipboard-design.md` is the design of the clipboard tools. Its first milestone, content types and images on Windows, is implemented (see [Clipboard](#clipboard)). `docs/clipboard-c2-plan.md` plans the second, copied text; its reading half (C2a) is implemented.
- `docs/system-status-design.md` proposes a read-only tool for security status, with its own permission and off by default. Nothing in it is implemented.
- `docs/capability-roadmap.pdf` lists the capabilities ContextBridge targets, with an implementation checklist. The checklist is a blank tracker, not a status report. It is generated by `scripts/build-roadmap-pdf.py`.
- `docs/vps-gateway.md` runs the gateway on a Linux VPS behind Cloudflare Tunnel, with agents connecting from any network without Tailscale, and migrates an existing gateway's devices and client approvals to it.
- `docs/local-health-check.md` is the on-host checklist for Friday and Thanatos: deployed revision, service and enrollment state, exposure, and crash, restart, reboot and half-open recovery tests. Its scripts are in `scripts/healthcheck/`. They were written for the Tailscale layout; the guide lists what to expect on a VPS gateway.
- `docs/computer-use-linux-review.pdf` evaluates `agent-sh/computer-use-linux` as a Linux desktop-control engine for ContextBridge. It is generated by `scripts/build-review-pdf.py`.

Both scripts share `scripts/pdf_common.py`. To rebuild a PDF after editing its script (requires the DejaVu fonts; set `CONTEXTBRIDGE_FONT_DIR` if they are not in a standard font directory):

```sh
python3 -m pip install -e '.[docs]'
./scripts/build-roadmap-pdf.py
./scripts/build-review-pdf.py
```

## Status

No route is production-validated yet. Authentication-front/sidecar deployments are intentionally left out. Service setup is covered where it exists: the Linux one-command installer runs the agent as a systemd user service, the Windows scripts register a scheduled task, and `docs/vps-gateway.md` gives a systemd unit for the gateway. Running the gateway on Friday as a service is left to you.

**Upgrading an older deployment.**
- **The read-only knowledge route is gone.** It served `search` and `fetch` over a JSONL export of a retired data store. `scripts/run-contextbridge.sh`, `configs/contextbridge.yaml`, port 8790 and `MCP_AUTH_TOKEN` are no longer used; stop any service that starts the route and remove its connector from ChatGPT or Claude. `MCP_AUTH_TOKEN` is still stripped from command environments in case a host keeps it set.
- **The filesystem route moved.** If you start it with `scripts/run-contextbridge-fs.sh`, nothing changes. Otherwise start it with `python3 -m contextbridge.filesystem.gateway`. Its timeout settings are now named `CONTEXTBRIDGE_MCP_*`; the old `UGA_MCP_*` names are still read when the new one is unset.

`src/contextbridge/projects.py` (a project-to-host-to-repository registry, see `configs/projects.example.yaml`) and `src/contextbridge/task_ledger.py` (a SQLite ledger of task states) are library foundations: no route, tool, or CLI uses them yet, and neither grants any access.

## License

ContextBridge is released under the MIT License; see [`LICENSE`](LICENSE).
