# Phase 1 addendum — Milestone 1.7: System crash and reliability diagnostics (design)

Status: **proposed, revision 2** (review questions resolved). This addendum to [`phase-1-system-admin-design.md`](phase-1-system-admin-design.md) sets the design and acceptance criteria only. It introduces no scope, tool or setting. Implementation, permission changes, agent upgrades and deployment each need separate approval.

Every principle of the phase 1 design applies here unchanged: required scopes combine with AND, nothing is gained by default, no shell, no elevation, and anything unknown fails closed.

## Implementation status

**Milestone 1.7a (implemented):** `get_reboot_history`, `list_system_crashes`, `get_crash_details` and `get_system_reliability` in `computer/crash.py`, and the `diagnostics.crash` host policy (all five settings validated; `allow_external_upload` must be false). Notes:

- Windows boot history matches 6008, Kernel-Power 41 and the 1001 bug check to the boot they follow (they are logged during the next boot, within 15 minutes) and 6006 to the run it ends. A run with no record either way is `unknown`. `power_loss` is not distinguished from `unexpected`: telling them apart needs Kernel-Power 41's event data, which is not read.
- Linux boot history comes from `journalctl --list-boots` (JSON, systemd 251 or later). A previous boot ended `clean` if `systemd-shutdown` logged, `crash` if its kernel log has a panic or oops, and `unexpected` otherwise.
- Crash ids: `w-<EventRecordID>` (Windows), `k-<boot id>` (Linux kernel log), `p-<pstore file>`; dumps are `d-<digest>`. Ids are validated and looked up again; a dump id is refused by `get_crash_details`.
- Findings from records are never `confirmed`: an uncorrected hardware error or a module on the faulting stack is `suspected`; anything else is `insufficient_evidence`.

**Milestone 1.7b (implemented):** `analyze_crash_dump` and the `diagnostics:crash` scope in `computer/dumps.py`.

- **Local symbols only (the owner's decision).** Symbol servers are not supported: `symbol_sources` accepts only absolute local folders (a URL or a UNC share is a configuration error), the debugger is given only those, network symbol loading is turned off in `cdb` (`.netsyms 0`), and no `_NT_*` variable is inherited. This replaces #98's P1 "symbol-source network isolation": the debugger is never given a network symbol source. Its process is not firewalled by the OS (that needs administrator rights, which the agent does not have); this is a residual risk, limited to the debugger's own behavior with a local-only configuration. Criteria 16 and 17 apply as: 16 holds; 17 does not apply.
- **Validated dump access.** The id maps to a file the agent listed. The file is opened once without following links; the handle must be that regular file (device, file id, size; no reparse point; exactly one hard link). It is copied from the handle into an agent-private folder, the copy's SHA-256 is checked, and the debugger gets only the copy. The folder is deleted afterwards.
- **Type from the header.** `PAGEDU64`/`PAGEDUMP` `DumpType` 4 is a small dump; 1, 2, 5, 6 and 7 are full and need `allow_full_memory_dumps`; `MDMP` (user mode) is refused; a kdump (ELF or makedumpfile) is full. Small dumps up to 64 MB, full up to 8 GB.
- **Debugger.** `cdb.exe` from `Windows Kits\10\Debuggers\x64` under Program Files, or `/usr/bin/crash`, never `PATH`, offered only after a version self-check. Fixed arguments and commands (`cdb -z <copy> -y <local folders> -c ".netsyms 0; .symopt+ 0x100; !analyze -v; q"`; `crash -s --no_crashrc <vmlinux> <copy>` with `sys`, `bt`, `quit` on standard input), a clean environment, the private folder as working directory and home (no `ntsd.ini`, `.crashrc`), one analysis at a time.
- **Limits.** A wall-clock deadline (300 s or the device's `max_timeout_seconds`) ends the whole tree and reports `cancelled`; CPU (240 s) and memory (4 GB) limits are real: `RLIMIT_CPU`/`RLIMIT_AS` on Linux and Job Object job-time and process-memory limits on Windows (`proctree.Limits`). A tree that cannot be limited is not started.
- **Linux symbols** must match the kernel that crashed, read from the vmcore's `OSRELEASE`; without them the result is `insufficient_evidence` and no debugger runs.
- **Findings** never `confirmed`, as in 1.7a.
- **Not exercised in CI:** neither debugger is installed on the CI runners, so the Windows and Linux debugger paths are tested with fake debuggers; the Windows Job Object limits are not exercised.

## Goal

Let an AI client find out why a computer crashed, hung or rebooted unexpectedly, on Windows (bug checks / BSODs, hardware errors, unexpected shutdowns) and on Linux (kernel panics, oopses, machine-check errors), without granting `computer:execute` and without moving memory contents off the machine.

## Prerequisites

- **Milestone 1.1b, independent host-side authorization.** `analyze_crash_dump` needs two scopes, one of which no legacy grant holds, and the engine must refuse it on its own record of the caller's scopes, not only because the gateway did.
- **Milestone 1.3.** `logs:read` is introduced there, along with the log-reading code that the crash-event tools reuse.

## Scope

One new scope, proposed: `diagnostics:crash`.

| Scope | Consent-screen description |
|---|---|
| `diagnostics:crash` | Analyze crash dumps on the device. **Dumps contain portions of the computer's memory, which can include passwords, keys and documents that were open** |

**Why `logs:security` is not reused.** A crash dump has a different confidentiality risk from an event log. It holds a portion of physical or kernel memory at the moment of the crash, so it can contain whatever was in memory then: credentials, keys, document contents, network buffers. Permission to read security logs must not imply permission to analyze memory, and the reverse holds too.

With it the scope model has 13 scopes: the six in `LEGACY_SCOPES` and seven planned additions (the six in the phase 1 design plus `diagnostics:crash`).

Like every new scope, `diagnostics:crash` is not in `LEGACY_SCOPES`, no existing grant or config gains it, and it is added to `ALL_SCOPES` only in the same change as `analyze_crash_dump`.

## Authorization matrix

| Operation | Tool | Required scopes (all) |
|---|---|---|
| Boot and shutdown history | `get_reboot_history` | `computer:read` |
| List crash events and available dumps | `list_system_crashes` | `logs:read` |
| Details of one crash, from event and report records | `get_crash_details` | `logs:read` |
| Reliability summary (crashes, hardware errors, failed drivers and updates) | `get_system_reliability` | `logs:read` |
| Analyze a crash dump locally | `analyze_crash_dump` | `diagnostics:crash` + `logs:read` |

`analyze_crash_dump` needs `logs:read` as well because its findings include everything `get_crash_details` reveals; `diagnostics:crash` alone must not be a way to read crash records without log access. None of these tools has argument-dependent scopes.

**Device problem codes are not crash diagnostics.** A device can malfunction without crashing the system, so device status and problem codes stay with hardware discovery: the existing `list_hardware` tool (`problems_only: true`), under `computer:read` and the existing `hardware.discover` host policy. No milestone 1.7 tool returns them, so they are never reachable through `logs:read` or `diagnostics:crash` alone, and turning off hardware discovery is not bypassed by turning on crash diagnostics.

**What `logs:read` covers.** The `logs:read` tools read records *about* a crash: event-log entries, Windows Error Reporting (WER) report metadata, the Linux kernel log of a previous boot, and pstore console records. They report that a dump *exists* (an id, its type, size and time) but never open it. No tool authorized by `logs:read` reads, parses or returns any part of a dump file.

**What `get_reboot_history` returns.** Under `computer:read` it returns only time, kind (`clean`, `unexpected`, `crash`, `power_loss`) and uptime. Windows event 1074 also records the account and process that initiated a shutdown, and its comment text; these are left out, because `computer:read` does not grant log access.

## Platform mapping

Tool names are the same on both platforms. A tool is advertised only where the installed agent implements it and the host policy enables it.

| Tool | Windows | Linux |
|---|---|---|
| `get_reboot_history` | System log: Event Log 6005/6006/6008, Kernel-Power 41 (via `EvtQuery`) | `journalctl --list-boots -o json` |
| `list_system_crashes` | System log BugCheck 1001 and Kernel-Power 41; WER report metadata; `%SystemRoot%\Minidump`, `%SystemRoot%\MEMORY.DMP`, `%SystemRoot%\LiveKernelReports` (directory listing only) | Kernel log of previous boots (`journalctl -k -b <id> -o json`); `/sys/fs/pstore`; `/var/crash` (kdump, listing only) |
| `get_crash_details` | Bug-check code and parameters from event 1001; WER report fields; WHEA-Logger events near the crash | Panic / oops / BUG lines and the call trace from the kernel log or pstore; MCE records near the crash |
| `get_system_reliability` | Crash, WHEA, Kernel-PnP and WindowsUpdateClient events (no device problem codes; see above) | Panics and oopses per boot; EDAC corrected/uncorrected counters (`/sys/devices/system/edac`); MCE log; failed units at the previous boot |
| `analyze_crash_dump` | `cdb.exe` from Debugging Tools for Windows, run with an argument list (`-z <dump> -c "!analyze -v; q"`) | `crash` utility against a kdump `vmcore` with the `vmlinux` debuginfo matching the kernel that crashed (identified from the vmcore, regardless of the running kernel; if it is unavailable the result is `insufficient_evidence`), commands given on standard input from a fixed list |

Rules from the phase 1 design that apply here:

- Debugger and tool executables are resolved to absolute paths in fixed install locations at startup, never through `PATH` or a shell (see "Executable substituted through the search path" in Deep-Sixed/ContextBridge-Computer-Engine#98).
- The commands given to a debugger come from a fixed list in the agent. No caller-supplied text reaches a debugger command line or its standard input.
- Event-log and journal access reuses the milestone 1.3 code, including its security classification: a record classed as security is never returned under `logs:read` alone.

## Host policy

Proposed fields, not implemented settings. They would sit beside the `admin:` section of `agent.yaml` / `computer.yaml` and are parsed in `ComputerPolicy`. Everything defaults to off.

```yaml
diagnostics:
  crash:
    enabled: false                  # gates all five tools
    dump_analysis: false            # gates analyze_crash_dump (minidumps / small dumps)
    allow_full_memory_dumps: false  # additionally allows kernel, complete and active dumps, and kdump vmcores
    allow_external_upload: false    # reserved: must be false; any other value is a configuration error
    symbol_sources: []              # approved symbol download locations; empty = local symbols only
    # symbol_sources:               # example: the owner explicitly allowlists Microsoft's public symbol server
    #   - https://msdl.microsoft.com/download/symbols
```

- `enabled: false` hides all five tools, even from a caller holding every scope.
- `dump_analysis` without `enabled` is a configuration error, not a silent no-op.
- **Linux symbols.** Analysis of a kdump `vmcore` uses `vmlinux` debugging symbols that match the kernel that crashed, identified from the vmcore itself, regardless of the currently running kernel. If matching symbols are not available, the result is `insufficient_evidence`; the analysis is never run with mismatched symbols.
- **Small versus full dumps.** With `dump_analysis` alone, only small dumps can be analyzed: Windows minidumps in `%SystemRoot%\Minidump`. `MEMORY.DMP` (kernel, complete or active memory dump), `LiveKernelReports` dumps and Linux kdump `vmcore` files hold far more memory and also need `allow_full_memory_dumps`. The dump's type is read from its header, not inferred from its name or location.
- **`allow_external_upload` is reserved.** In milestone 1.7 nothing uploads a dump, and the parser rejects `true`. It exists so that a later proposal to send a dump anywhere has to change the code and this design, not just a setting.
- **`symbol_sources`** lists where the debugger may download symbols from. The default is empty: the debugger uses only symbols already on the machine (Windows: a fixed local cache; Linux: installed debuginfo packages).
  - The host owner may explicitly allowlist Microsoft's public symbol server (`https://msdl.microsoft.com/download/symbols`), or another `https` URL or local directory. Anything else is a configuration error.
  - A symbol source is a **download source only**. Symbol requests carry module names, versions and build ids, never dump contents, and a symbol server is never a destination for a dump or any part of one. External dump upload stays prohibited whatever this list holds.
  - Allowlisting a symbol server tells it which module versions are present on the machine. The setting's documentation says so.
  - The debugger is given exactly these sources and the local cache, and no symbol path from its environment. The host's own network controls still apply.

## Dump selection and file access

- A caller names a dump by the opaque `id` returned by `list_system_crashes`, never by a path. The agent maps the id back to a file it listed itself.
- Only files directly inside the fixed dump directories above are candidates. Links of any kind (symbolic links, junctions, reparse points, hard links to files outside those directories) are refused. The file is opened once, its handle checked against the listed file, and the debugger is given that file, not a re-resolved path.
- A dump larger than a fixed limit, or whose header does not parse as a supported dump type, is refused with a clear error.
- No elevation (phase 1 principle 7). Dump directories are often readable only by administrators. If the agent's account cannot open a dump, the tool says so and does nothing else.

## Analysis execution

- The debugger runs under `proctree.py` (a Windows Job Object with `KILL_ON_JOB_CLOSE`, a POSIX process group on Linux) with a wall-clock deadline, a CPU and memory limit, and one analysis at a time per device. On deadline or cancellation the whole tree is killed and the outcome is reported as `cancelled` or `indeterminate`, as in the phase 1 cancellation rules.
- The debugger's working files go in an agent-private temporary directory that is deleted afterwards, whether the analysis succeeds or not.
- No Windows Error Reporting submission, crash-report upload or telemetry is triggered. The debugger is started with symbol paths set explicitly from `symbol_sources`, so environment variables such as `_NT_SYMBOL_PATH` are not inherited.

## Output: structured, bounded findings

Debugger output is never passed through. The agent parses it into a fixed set of fields, and anything it cannot parse into one of them is dropped.

| Field | Content | Bound |
|---|---|---|
| `crash` | id, time, type (`bugcheck`, `panic`, `oops`, `mce`, `hang`) | — |
| `code` | Bug-check code and symbolic name, or panic reason class | — |
| `parameters` | Bug-check parameters (four numbers) | 4 |
| `module` | Faulting module or driver: name, version, timestamp, vendor if signed | 128 chars per field |
| `stack` | Frames as `module!function+offset` only, no data values | 32 frames |
| `hardware` | Related WHEA / MCE / EDAC records: component, error type, corrected or not | 16 records |
| `findings` | Each with `confidence`: `confirmed`, `suspected` or `insufficient_evidence`, a short reason from a fixed vocabulary, and the fields it is based on | 8 findings |

- **Confirmed versus suspected.** A driver named in a bug check, or appearing on the faulting stack, is a `suspected` cause, not automatically a confirmed root cause. `confirmed` requires additional conclusive diagnostic evidence beyond that. An inference from correlation, such as a driver updated shortly before the crash, is also `suspected`. With no usable evidence the result says `insufficient_evidence` rather than guessing.
- **No memory contents.** Strings, buffers, register contents beyond the instruction pointer, process command lines, environment blocks and user names found in the dump are never returned. Free text from the debugger is not returned either; only values matched by the parser into the fields above.
- Every string is length-bounded and stripped of non-printable characters, as with the existing tool outputs.

## Audit

Each call is audited like other tools, plus for `analyze_crash_dump`: the dump id, type and size, whether it was a full dump, the deadline outcome, and the bug-check code or panic class. Findings beyond that, and anything from the dump's contents, are not written to the audit log.

## Acceptance criteria

1. With the host policy absent, or `enabled: false`, none of the five tools is advertised or callable, for any caller.
2. `diagnostics:crash` is not in `LEGACY_SCOPES`, is not granted by any default, and a caller with every other scope cannot call `analyze_crash_dump`.
3. A caller with `logs:read` but not `diagnostics:crash` sees the three `logs:read` tools but not `analyze_crash_dump`. A caller with `diagnostics:crash` but not `logs:read` sees none of those four tools.
4. The engine refuses `analyze_crash_dump` on its own when the caller's scopes lack `diagnostics:crash`, even if the gateway forwards the call (milestone 1.1b).
5. No `logs:read` or `computer:read` tool opens a dump file. A test with a dump containing a known marker string confirms the marker never appears in their output.
6. `analyze_crash_dump` on a dump containing a known marker string (in a test fixture) returns findings in which the marker does not appear.
7. A kernel, complete, active or kdump dump is refused unless `allow_full_memory_dumps` is true, regardless of its file name.
8. `allow_external_upload: true` is a configuration error. No code path in the agent sends dump bytes over the network; a test with the network disabled confirms analysis needs only local files and configured symbol sources.
9. A dump id that does not come from `list_system_crashes`, a path given as an id, and a link placed in a dump directory are all refused.
10. A debugger that exceeds its deadline is killed with its whole process tree, and the call reports `indeterminate` or `cancelled`.
11. The debugger is the one at the fixed install path even with a hostile `PATH`, and no caller text reaches its command line or standard input.
12. Every finding carries `confirmed`, `suspected` or `insufficient_evidence`, and a correlation alone never yields `confirmed`.
13. `get_reboot_history` never returns the initiating account, process or comment of a shutdown.
14. Windows bug checks and Linux kernel panics are both reported through the same tool names and field set.

Tests for the decisions on the review questions:

15. `analyze_crash_dump` with `diagnostics:crash` alone, and with `logs:read` alone, is denied at the gateway and, independently, by the engine, each naming the missing scope. It is listed and callable only with both.
16. With `symbol_sources` empty, the debugger is started with a local-only symbol path and makes no network request, even with `_NT_SYMBOL_PATH` (or the Linux equivalent) set to a remote server in its environment.
17. With Microsoft's public symbol server allowlisted, the only network requests are symbol downloads from that host; no request carries dump bytes (a test fixture's marker string never appears in any request), and a server not on the list is never contacted.
18. A `symbol_sources` entry that is neither an `https` URL nor a local directory is a configuration error.
19. No milestone 1.7 tool returns device status or problem codes. They remain available from `list_hardware` (`problems_only: true`) with `computer:read`, and `list_hardware` stays hidden when `hardware.discover` is false, whatever `diagnostics.crash` says.
20. A user-mode application dump placed in a dump directory is refused by `analyze_crash_dump` (by its header type, whatever its name), and `list_system_crashes` never offers one for analysis.

## Out of scope for milestone 1.7

- Analysis of user-mode application dumps (WER `LocalDumps`, `.dmp` files of ordinary processes, Linux core dumps). They contain the memory of user applications, a further confidentiality class; `list_system_crashes` may report that WER reports exist, but nothing analyzes them.
- Changing crash-dump configuration (dump type, kdump setup, WER settings). That is a write operation and would need `admin:write` + `computer:execute`.
- Uploading or exporting dumps, to anywhere.
- Live kernel debugging.

## Resolved questions

1. **Does dump analysis also need `logs:read`?** Yes: `analyze_crash_dump` requires `diagnostics:crash` AND `logs:read`.
2. **May Microsoft's public symbol server be used?** Yes, when the host owner explicitly allowlists it in `symbol_sources`. Local symbols remain the default, and it is a symbol download source only; external dump uploads remain prohibited.
3. **Which scope covers device problem codes?** The existing `computer:read`, through `list_hardware` and the existing hardware discovery policy. They are not part of crash diagnostics.
