# Phase 1 — Native system administration (design)

Status: **design for review, revision 3**. This document sets the design and acceptance criteria only. Implementation, permission changes, agent upgrades and deployment each need separate approval.

## Goal

Give AI clients typed, audited tools for services, scheduled tasks, logs and the Windows registry. Today the only way to do these things is `run_command` (`computer:execute`), which grants far more than inspecting a service or reading a log needs. The tools must let an owner grant less than `computer:execute`, and must never become a way around it.

Background: winremote-mcp (v0.4.24) is a functional reference and a security case study only. It is not a dependency, is not federated in production, and may be run only on an isolated Windows test machine. Its failures shaped several rules below: PowerShell built from strings, "read-only" taken to mean "safe", and cancellation that did not stop work.

## Principles

1. **Several required scopes are combined with AND.** A tool that needs `admin:write` and `computer:execute` is denied unless the caller holds both, on that device, through every layer (token, OAuth grant, device registry record, host policy).
2. **Anything that can start a program counts as `computer:execute`.** Starting or restarting a service (it runs that service's configured program), creating a scheduled task, changing a service's configuration and writing the registry (Run keys, Image File Execution Options, service `ImagePath`) all require `computer:execute` in addition to `admin:write`.
3. **Read-only does not mean safe.** Registry values, the security log and service configuration can hold secrets. They get their own scopes, and secret-bearing fields are redacted.
4. **Desktop control is equivalent to execution.** `desktop:act` (phase 4) is described on the consent screen and in the security docs as equivalent to `computer:execute`.
5. **Nothing is gained by default.** New scopes are off by default, existing grants and configs never gain them, and every new tool also needs the host to opt in.
6. **No shell, no unvalidated arguments.** Every OS call is a native API or a fixed program run with an argument list. Every caller-supplied value is validated against a strict pattern or enum before it reaches one.
7. **No elevation.** The agent keeps its current account. Nothing it creates runs with more privilege than that account. An operation the account cannot perform fails with a clear error.
8. **Fail closed.** Anything unknown (a tool, a scope, a log name, a registry view) is denied, without disturbing what already works.

## Existing architecture is preserved

The tools are built into the current engine; there is no new abstraction layer, MCP server or dependency:

- New modules sit beside `hardware.py` under `src/contextbridge/computer/` (for example `services.py`, `tasks.py`, `logs.py`, `registry.py`). Each holds its Windows and Linux implementation.
- Tools are registered in `dispatch.py`'s tool tables, enabled by `available_tools` from `ComputerPolicy`, and executed by `dispatch.Engine` like every other tool.
- OS-specific rules that must be testable on any platform (name validation, path canonicalization, redaction) go in `oscompat.py` style functions taking an explicit `windows` flag.

## Implementation approach (decided)

| Area | Windows | Linux |
|---|---|---|
| Services | Service Control Manager via `ctypes` (`advapi32`) | `systemctl` with an argument list |
| Logs | Event Log API via `ctypes` (`wevtapi` `EvtQuery`) | `journalctl -o json` with an argument list |
| Scheduled tasks | `schtasks.exe` with an argument list; tasks defined by validated XML | read: `systemctl list-timers` and cron files; create/modify: **phase 1b** |
| Registry | `winreg` | not offered |

Rules for every external program:

- The executable is resolved to an absolute path in the system directory (`%SystemRoot%\System32\schtasks.exe`, `/usr/bin/systemctl` or the path `shutil.which` finds at startup), never through a shell.
- Arguments are built from fixed flags plus validated values. A value is never allowed to begin with `-`, and `--` separates options from names where the program supports it.
- Output is parsed from a structured format (`schtasks /XML`, `journalctl -o json`, `systemctl show --property=…`), with `defusedxml` (already a dependency) for XML.
- No new runtime dependency is added for phase 1. A `pywin32` or D-Bus dependency may be proposed later only if this approach proves insufficient.

## Scope model

Six existing scopes plus six new ones, 12 in total.

| Existing (`LEGACY_SCOPES`) | New |
|---|---|
| `computer:read` | `logs:read` |
| `computer:write` | `logs:security` |
| `computer:execute` | `registry:read` |
| `computer:process` | `admin:write` |
| `desktop:observe` | `desktop:act` (phase 4) |
| `media:discover` | `network:diagnose` (later phase) |

**Legacy scope set.** `scopes.py` defines `LEGACY_SCOPES` as an immutable tuple literal of exactly the six existing scopes. It is never computed from `ALL_SCOPES` and never changes when scopes are added. A test asserts its exact value. Every backward-compatible default uses `LEGACY_SCOPES`, never `ALL_SCOPES` (see Backward compatibility).

A new scope is added to `ALL_SCOPES` in the same change as the first tool that needs it, so the consent screen never offers a permission that does nothing. Phase 1 adds `logs:read`, `logs:security`, `registry:read` and `admin:write`.

Consent-screen descriptions (`SCOPE_DESCRIPTIONS`, `oauth/provider.py`):

| Scope | Description |
|---|---|
| `logs:read` | Read system and application logs (not security or sign-in records, but they can still contain sensitive details) |
| `logs:security` | Read security and sign-in logs |
| `registry:read` | Read registry values in allowed locations, which may include stored secrets |
| `admin:write` | Stop approved services. Starting services and changing configuration also need "Run commands" |
| `desktop:act` | Control the mouse, keyboard and applications. **As powerful as running commands** |
| `network:diagnose` | Ping and test connections to hosts the device's owner allows |

## Authorization matrix

| Operation | Tool | Required scopes (all) |
|---|---|---|
| List services | `list_services` | `computer:read` |
| Get one service | `get_service` | `computer:read` |
| List scheduled tasks | `list_scheduled_tasks` | `computer:read` |
| Read system/application logs | `read_logs` (`log` = `system` or `application`) | `logs:read` |
| Read security logs | `read_logs` (`log` = `security`) | `logs:read` + `logs:security` |
| Read registry values or subkey names | `read_registry` | `registry:read` |
| Stop an approved service | `stop_service` | `admin:write` |
| Start or restart an approved service | `start_service`, `restart_service` | `admin:write` + `computer:execute` |
| Change an approved service's start type | `set_service_start_type` | `admin:write` + `computer:execute` |
| Create, replace or delete a scheduled task (Windows) | `create_scheduled_task`, `delete_scheduled_task` | `admin:write` + `computer:execute` |
| Write or delete a registry value | `write_registry` | `admin:write` + `computer:execute` |
| Desktop interaction (phase 4) | — | `desktop:act` |
| Network diagnostics (later phase) | — | `network:diagnose` |

`read_logs` needs `logs:security` only for the security log, so its requirement depends on an argument. One function resolves a call's required scopes from the tool and its validated arguments. The gateway and the host both use it, before any other check.

**Catalogue visibility for argument-dependent scopes.** Each tool has *base* scopes, the scopes every call needs (`logs:read` for `read_logs`), and may have *argument* scopes, needed only for some argument values (`logs:security` when `log` is `security`).
- A tool is listed to a caller when it holds the base scopes on at least one device that offers the tool. Argument scopes do not affect listing.
- The input schema is the same for every caller: `log` always lists `system`, `application` and `security`. It is not narrowed per caller, so every client sees one stable schema and `notifications/tools/list_changed` is not triggered by grant differences.
- The tool's description states that `security` needs the "Read security and sign-in logs" permission.
- A call that needs an argument scope the caller lacks is denied at the gateway with an error naming the missing scope, before anything reaches the device. It is audited like any other denial.
- Any future tool with argument scopes follows the same rule.

## Platform mapping

Tool names are the same on both platforms. A tool is advertised only where the installed agent implements it and the host policy enables it.

| Tool | Windows | Linux |
|---|---|---|
| `list_services`, `get_service` | SCM | `systemctl list-units` / `show --property=…` |
| `start_service`, `stop_service`, `restart_service` | SCM | `systemctl start` / `stop` / `restart` |
| `set_service_start_type` | `ChangeServiceConfigW`, start type only | `systemctl enable` / `disable` |
| `list_scheduled_tasks` | `schtasks /Query /XML` | `systemctl list-timers`; `/etc/crontab`, `/etc/cron.d`, the agent user's crontab |
| `create_scheduled_task`, `delete_scheduled_task` | `schtasks /Create /XML` / `/Delete` | **phase 1b** (systemd user timers) |
| `read_logs` | `EvtQuery` | `journalctl -o json` |
| `read_registry`, `write_registry` | `winreg` | not offered |

## Host policy (second enforcement layer)

Each device's own config must opt in, in a new `admin:` section of `agent.yaml` / `computer.yaml`, parsed in `ComputerPolicy` (`policy.py`) and checked in `available_tools` (`dispatch.py`). Everything defaults to off, including tools that only need `computer:read`, so upgrading an agent changes nothing until its owner opts in.

```yaml
admin:
  services:
    read: true
    control: [Spooler, myapp.service]   # explicit allowlist; empty or absent = no service can be controlled
    configure: false                    # allows set_service_start_type for services in `control`
    protected_additional:               # add-only: extends the built-in protected list, never reduces it
      - cloudflared
  scheduled_tasks: read                 # off | read | manage (manage is Windows-only in phase 1)
  logs:
    read: true
    security: false
    max_entries: 200                    # per call, capped at 1000
    security_identifiers_additional:    # add-only: more SYSLOG_IDENTIFIER/_COMM values classed as security (Linux)
      - contextbridge
    security_units_additional:          # add-only: more systemd units whose entries are classed as security (Linux)
      - cloudflared.service
  registry:
    read: true
    write: false
    read_paths:                         # allowlist of key prefixes
      - HKCU\Software\MyApp
      - HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall
    write_paths: []
```

## Services

**Allowlist and protected services.** Every control operation (`start_service`, `stop_service`, `restart_service`, `set_service_start_type`) requires the service to be named in `admin.services.control`. A built-in protected list sits above it:

- Protected services can never be stopped, restarted, disabled or reconfigured through ContextBridge. A config whose `control` list names one fails to load, with an error naming it, rather than being silently ignored.
- The protected list covers:
  - ContextBridge's own agent and gateway services.
  - Remote access: `tailscaled`, `sshd`/`ssh`, `TermService`.
  - Logging and audit, so activity cannot be hidden: `EventLog`, `systemd-journald`, `auditd`, `rsyslog`.
  - Security: `WinDefend`, `mpssvc`, `SamSs`, `polkit`.
  - Services the OS cannot run without: `RpcSs`, `LSM`, `dbus`, `systemd-logind`.
- Host policy can extend the list with `admin.services.protected_additional`, never reduce it. There is no setting that removes a built-in entry, and an added entry gets exactly the same protection as a built-in one.
- Names are compared case-insensitively. On Linux they are compared after resolving aliases (`ssh.service` and `sshd.service`, and `systemctl show -p Id,Names`), so an alias cannot be used to reach a protected unit.
- Linux control is limited to `.service` units. Targets, sockets, timers and templates with an `@` are not controllable in phase 1.

**Withheld configuration.** `get_service` and `list_services` return the following.

| Category | Fields |
|---|---|
| Returned | name, display name, state, start type, process ID, service account name, executable path, whether it has arguments and how many |
| Never returned, under any scope | the service's command-line arguments, environment variables (Windows `Environment` value; Linux `Environment=` / `EnvironmentFile=`), credentials, failure-action commands |

Arguments are withheld outright rather than redacted by pattern. Credentials appear in too many forms (bare positional values, connection strings, encoded blobs) for a pattern to catch them reliably, and no scope unlocks them: `registry:read` does not either. An owner who needs a service's arguments can read them through `run_command` (`computer:execute`), which is already the full-trust path.

The executable path is split from its arguments by the agent: on Windows with the `CommandLineToArgvW` rules, on Linux from `ExecStart`'s `path` field. When the path cannot be separated unambiguously, the path is withheld too and the result says so.

On Linux only an explicit `--property=` list is requested from `systemctl show`, so new systemd properties never leak through by default.

## Scheduled tasks (Windows, phase 1)

Callers never send XML. `create_scheduled_task` takes typed fields:

- name
- one action: an executable path plus an argument list
- one trigger: once, daily, weekly, at logon of the agent user, or on idle
- an optional working directory

The agent builds the task XML itself, validates it, writes it to a temporary file only the agent account can read, and passes it with `schtasks /Create /TN \ContextBridge\<name> /XML <file>`.

**Register disabled, verify, then enable.** A task must not be able to run before it has been verified:
1. The submitted XML always has `Settings/Enabled` set to `false`, so the task cannot start even if a trigger fires during the next steps.
2. The agent reads the registered task back (`schtasks /Query /TN … /XML`) and checks it against every rule below.
3. Only if the check passes does the agent enable it (`schtasks /Change /TN … /ENABLE`), then reads it back once more to confirm it is enabled and otherwise unchanged.
4. If any step fails, the agent deletes the task. If that delete fails, the call reports the task's name and that it is present but disabled. It never reports success.

With `replace: true`, the existing task is first disabled, then replaced by the disabled new definition, so neither version can run between steps.

**Elevated execution is prohibited.** The validator rejects, and a re-read after creation verifies against, any task that does not meet all of the following:

- `Principal/UserId` is the agent account's own SID. Never `SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, another user, or a group.
- `RunLevel` is `LeastPrivilege`; `HighestAvailable` is rejected.
- `LogonType` is `InteractiveToken`. No stored password: `/RU` and `/RP` are never passed, and `Password` and `S4U` logon types are rejected.
- Only `Exec` actions. `ComHandler`, `SendEmail` and `ShowMessage` are rejected.
- No `Settings/AllowHardTerminate=false`, and an `ExecutionTimeLimit` of at most 72 hours.

**Scope of management.** Tasks live only in the `\ContextBridge\` folder. `create_scheduled_task` replaces an existing task only when `replace: true` is passed and the existing task is in that folder. `delete_scheduled_task` deletes only from that folder. `list_scheduled_tasks` can read all tasks the agent account can see. Action arguments are withheld as for services: it returns each action's executable path and argument count, never the arguments themselves.

**Implementation notes (milestone 1.5).** `computer/tasks.py`. Triggers are `once`, `daily` (`every` days), `weekly` (`days`, `every` weeks), `logon` (the agent's own account) and `idle`; `trigger.start` must carry a time zone and is stored in UTC. `replace` keeps the old definition (read before it is disabled) and recreates it from that XML if the new one does not verify; when that also fails the old task is left disabled and the error says so. On Linux, `list_scheduled_tasks` reads system timers through `systemctl` (the started unit's `ExecStart` split as for services), `/etc/crontab`, `/etc/cron.d` (files named only with letters, digits, `-` and `_`) and `crontab -l`; cron commands with shell syntax have their executable withheld. `admin.scheduled_tasks: manage` on a non-Windows device is a configuration error. Acceptance criterion 6's "a trigger fired before verification does not run" is shown by the task being registered with `Settings/Enabled=false` and enabled only after verification (tested against a recorded schtasks sequence); it is not fired on a real machine in CI.

**Linux (phase 1b).** Creating and modifying systemd user timers is deferred. When it comes, the same rules apply: user units only, the agent's own account, no system units, no `sudo` or `pkexec` in the action.

## Logs

The log is chosen from an enum: `system`, `application`, `security`. Callers cannot supply a channel name, query, XPath, `journalctl` match expression, file or directory. Filters are typed: time range, minimum level, maximum entries, and an optional source name validated against a strict pattern.

**Windows.** `system` and `application` map to the `System` and `Application` channels. `security` maps to `Security`. The `EvtQuery` structured query is built by the agent from the typed filters. An owner may add further channels in host policy (`admin.logs.channels`), each marked `general` or `security` by the owner. Unlisted channels are denied. Channels such as `Microsoft-Windows-PowerShell/Operational`, `Microsoft-Windows-Sysmon/Operational` and `Microsoft-Windows-TerminalServices-*` can only be added as `security`.

**Linux: preventing a bypass of security-log authorization.** journald has no separate security log, so a general query would otherwise return sign-in and privilege records. The agent therefore:

1. Classifies every entry as security if any of these hold:
   - `SYSLOG_FACILITY` is 4 (`auth`) or 10 (`authpriv`)
   - `_TRANSPORT` is `audit`
   - `SYSLOG_IDENTIFIER` or `_COMM` is one of `sudo`, `su`, `sshd`, `sshd-session`, `login`, `polkitd`, `pkexec`, `systemd-logind`, `gdm-password`, `passwd`, `chpasswd`, `useradd`, `usermod`
   - `_SYSTEMD_UNIT` is one of the protected security or remote-access units
2. For `system` and `application`, drops every entry classified as security, **after** `journalctl` returns and before any limit is applied to the result. A caller's source filter cannot select security entries, because the classification runs on every entry whatever the filter.
3. For `security`, returns only entries classified as security.
4. Never passes `--file`, `--directory`, `--root`, `--merge` or a raw match to `journalctl`. The arguments are fixed flags plus validated `--since`, `--until`, `--priority`, `--lines` and `--identifier`.

The classification list lives in one place and is shared by the security and general paths, so the two can never disagree about an entry. Host policy can extend it with `admin.logs.security_identifiers_additional` and `admin.logs.security_units_additional`, never reduce it. Added entries are applied by the same function, so they are excluded from general reads and included in security reads.

**Implementation notes (milestone 1.3).** `computer/logs.py` and `computer/_evt.py`. `admin.logs.channels` (further Windows channels) is not implemented yet: only `System`, `Application` and `Security` can be read, and the setting is refused as unknown. On Linux, `system` and `application` both read the general (non-security) journal. Classification also checks the `UNIT` and `OBJECT_SYSTEMD_UNIT` fields, and counts a unit's template instances (`sshd@….service`) as the template.

**Limitation: general logs are not guaranteed free of sensitive data.** The security classification keeps out the records that are security records by origin: sign-ins, privilege use, audit. It cannot guarantee that `system` or `application` entries contain nothing sensitive. Applications log tokens, URLs with credentials, file paths, user names and error dumps, and Windows `Application` and `System` events can carry the same. `logs:read` should therefore be granted as access to potentially sensitive data. Its consent text and the security documentation say so, and the owner can narrow it with `security_identifiers_additional`, `security_units_additional` and, on Windows, by not adding further channels.

## Registry

**Paths.** Every path is canonicalized before any allow or deny check:

- Root aliases (`HKLM`/`HKEY_LOCAL_MACHINE` and so on), case, `/` versus `\`, repeated and trailing separators.
- `CurrentControlSet` is checked as itself and as each `ControlSetNNN`. `HKCR` is checked as both `HKLM\SOFTWARE\Classes` and `HKCU\Software\Classes`. `HKCC` is checked as `HKLM\SYSTEM\CurrentControlSet\Hardware Profiles\Current`. `HKCU` and `HKU\<agent SID>` are treated as the same key. Any other `HKU\<SID>` is denied unless explicitly listed.
- A prefix matches only on a `\` boundary (`HKCU\Software2` does not match `HKCU\Software`).

**Always denied**, whatever `read_paths` or `write_paths` say, in every form above:

- `HKLM\SAM` and `HKLM\SECURITY`
- `HKLM\SYSTEM\*ControlSet*\Control\Lsa`
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` values `DefaultPassword`, `AutoAdminLogon`, `DefaultUserName` and `AltDefaultPassword`
- `HKLM\SYSTEM\*ControlSet*\Services\*\Parameters` values whose names contain `password`, `secret`, `token` or `key`

**Alternate registry views.** `read_registry` and `write_registry` take an optional `view` of `64` (default on 64-bit Windows) or `32`. The allow/deny check runs on the canonical path for the chosen view. For `32`, that is the path with `WOW6432Node` inserted where Windows redirects it. A path that names `WOW6432Node` directly is canonicalized to the same form, so the two spellings cannot be used to reach a key one of them denies. `KEY_WOW64_32KEY`/`KEY_WOW64_64KEY` are set only from `view`, never from caller-supplied flags.

**Registry symbolic links, for reads and writes.** A key can be a symbolic link (a key with a `REG_LINK` value named `SymbolicLinkValue`) to anywhere in the registry. An allowed path could therefore reach a denied key without ever spelling it. For both `read_registry` and `write_registry`:
1. The agent opens the path one component at a time from its root, each with `REG_OPTION_OPEN_LINK` so a link is opened as itself rather than followed. This is via `ctypes` `RegOpenKeyExW` where `winreg.OpenKeyEx`'s options argument proves insufficient.
2. At each component it checks for `SymbolicLinkValue`. When a component is a link, its target is read and the allow/deny check runs again on the target's canonical path, with the rest of the path appended.
3. The final key is opened only if every resolved path passes.
4. More than 8 links in one path, a link to a path that cannot be canonicalized, or a link loop is denied.
5. The known system link `CurrentControlSet` is handled the same way, which is why `ControlSetNNN` forms are always checked too.
6. `write_registry` additionally refuses to write into a key that is itself a link, and never creates `REG_LINK` values.

**Limits.**

| Limit | Value |
|---|---|
| Depth | one key per call; no recursive reads |
| Entries per call | at most 500 values and 500 subkey names |
| Per value | at most 64 KB; `REG_BINARY` returned as hex within that limit |
| Total response | at most 1 MB; when reached, the result is truncated, marked `truncated: true`, and says how many entries were left out |
| Writes | `REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD`, `REG_QWORD` and `REG_MULTI_SZ` only (no `REG_BINARY` or `REG_LINK`), value at most 64 KB |

**Implementation notes (milestone 1.4).** `computer/registry.py` (canonical paths, checks, the link-aware walk, limits) and `computer/_winreg.py` (the `winreg` backend). `view: 32` is opened at the explicit `WOW6432Node` path with `KEY_WOW64_64KEY`, so Windows never redirects a key the checks did not see. `HKCU` is opened as `HKU\<SID>` and `HKCU\Software\Classes` as `HKU\<SID>_Classes`. `write_registry` sets or deletes a value of an existing key; it never creates keys. HKCR cannot be written (name the HKLM or HKCU form). A write that has not returned by the deadline is `indeterminate`; there is no `submitted` for registry writes.

## Privileges

The agent runs as the logged-in user (`install-agent.ps1`'s at-logon task, or a user service on Linux). Without elevation:

- Most Windows services cannot be started or stopped, and the security log is readable only by administrators or members of *Event Log Readers*.
- On Linux, system units need polkit authorization, and other users' journal entries need membership in `systemd-journal` or `adm`.

ContextBridge does not elevate. Tools report "denied by the operating system" distinctly from "denied by ContextBridge policy". The documentation explains how an owner can grant narrow rights: a per-service DACL via `sc sdset`, *Event Log Readers* membership, or a polkit rule for named units. The same rule applies to phase 2's RDP session reconnection: it stays conditional until its privilege requirement is verified, and is not a reason to elevate the agent.

## Limits and deadlines

| Limit | Value |
|---|---|
| Call deadline | the existing tool timeout |
| `list_services` / `list_scheduled_tasks` | at most 1,000 entries, with `filter` and paging |
| `read_logs` | at most `admin.logs.max_entries` (≤ 1,000) per call; messages truncated to 4 KB each; total response ≤ 1 MB |
| Registry | see Registry |
| Argument size | the existing `MAX_ARGUMENT_BYTES` |

## Cancellation and deadlines

Two different things can be cancelled, and the result says which happened.

**Every child process runs through `proctree.py`.** This is the existing process-tree mechanism used by `run_command`. `CREATE_NEW_PROCESS_GROUP` on its own does not end a process's children on Windows, so it is not relied on.
- On Windows, `proctree` starts the child suspended, places it in a Job Object created with `KILL_ON_JOB_CLOSE`, and only then resumes it. Terminating the job ends the whole tree, and the job also ends the tree if the agent itself dies.
- On POSIX, the child leads its own process group and the group is killed. `systemctl`, `journalctl` and `schtasks` do not detach, so the group covers everything they start.
- No phase 1 module calls `subprocess` directly. An acceptance test enforces this.

**Local execution.** The agent's own work: a running `schtasks`, `systemctl` or `journalctl` process, or an `EvtQuery` read in progress. On cancellation or deadline the agent ends it for real:
- terminates the process tree through `proctree` and waits for it to exit
- closes the query handle
- discards partial output

For read tools, the result is `cancelled` and nothing changed on the system.

**An operation already submitted to the operating system.** Once a state change has been handed to the OS, ContextBridge cannot take it back:
- `StartService` / `ControlService` accepted by the SCM
- a `systemctl start` job queued
- a task registered
- `RegSetValueEx` returned

**Write outcomes.** A cancelled or timed-out write reports exactly one of three outcomes:

| Outcome | When | Audit |
|---|---|---|
| `cancelled` | the agent can show nothing was handed to the OS: the cancel arrived before the submitting call or process was started | `cancelled` |
| `submitted` | the OS confirmed it accepted the change (a native call returned success, or a program exited 0) before the cancel or deadline | `cancelled_after_submit` |
| `indeterminate` | submission may have happened but cannot be confirmed: a `schtasks` or `systemctl` process was ended after it started, a native call was still blocked, or the confirming read-back did not complete | `cancelled_indeterminate` |

`cancelled` is only reported when it can be shown. Any doubt is `indeterminate`, never `cancelled`.

For `submitted` and `indeterminate`:
- The result includes the last observed state, if any (for example the service's state when it was last queried), and says the outcome may still change. `indeterminate` also says which step was in progress, and names the read tool that shows the current state (`get_service`, `list_scheduled_tasks`, `read_registry`).
- The audit log records the operation and the bounded target.
- ContextBridge does not attempt a compensating action (stopping a service it just started, deleting a task it just created) and does not retry. Write operations are not idempotent, so a retry is the caller's decision, after checking with the read tools.
- The one exception is task creation: a task that was registered disabled but not yet verified is deleted, as described under Scheduled tasks. Deleting a task that never ran is cleanup, not compensation.

Each write tool marks the point immediately before it submits and the point at which the OS confirms, so the engine knows which outcome applies.

## Gateway changes

1. `TOOL_SCOPES` (`server.py`) becomes `dict[str, tuple[str, ...]]`, plus the shared function for argument-dependent requirements. Every place that checks a scope checks all of them, and denial messages name each missing scope:
   - `token_authorizer`
   - `_Router.check` (registry record)
   - `_check_grant` (per-device OAuth grant)
   - the tool-listing filter, so a tool is listed only when every scope is held
2. **Unknown tools fail closed without disruption.** When a device reports a built-in tool name the gateway does not know (a newer agent), or a federated tool whose scope the gateway does not know:
   - The gateway drops that tool from the device's offered set, so it is never listed and every call to it is denied.
   - The gateway records `device_tool_unknown` in its audit log, once per tool per connection.
   - The gateway keeps the connection and every tool it does know, so established capabilities are unaffected.

   No code path may index `TOOL_SCOPES[tool]` without a default. Today `_Router.check` does; it becomes a lookup that denies on a miss. Gateways are upgraded before agents, as for federation.
3. Federated tools keep their single configured scope. The docs warn host owners not to map a write-capable federated tool to a read scope.

## Host-side authorization (milestone 1.1b)

Every remote device checks each call's scopes itself, independently of the gateway, before the call reaches the engine (`computer/authz.py`, `host_authorize`):

1. **Device ceiling.** `scopes` in `agent.yaml` lists the scopes the device's owner allows. It is set only on the device, never by the gateway. Absent, it is `LEGACY_SCOPES`, so an upgraded agent keeps exactly what it had and a new scope must be listed by the owner. An unknown name is a configuration error. Built-in and federated tools needing a scope outside the ceiling are not advertised.
2. **Gateway authorization.** The gateway sends the scopes it authorized with each `call` (`scopes`), and announces this as the `call_scopes` feature. An agent connected to such a gateway refuses a call that carries none.
3. **Independent resolution.** The agent resolves the call's required scopes from the tool and its arguments with the same function the gateway uses (`resolve_call`), including argument scopes, and runs the call with its own normalized arguments. It refuses the call unless every required scope is within its ceiling and among the scopes the gateway authorized. A gateway that skips a check, resolves a requirement differently (an older argument rule, say) or is compromised cannot get more on the device than its ceiling.
4. **Explicit feature negotiation.** An agent that performs this check declares `host_scopes` in its capabilities (`features`); a missing or malformed declaration counts as none. At the point it sends a call, the gateway resolves the call's required scopes itself, from the tool and its arguments (or a federated tool's configured scope), and never from the call's metadata. It refuses to send a call whose authorization is missing, malformed, empty or lacks any required scope, or whose requirements it cannot resolve, whatever agent is at the other end. A call needing explicit authorization (below) is never sent to an agent that has not declared `host_scopes`.
5. **Explicit authorization and older gateways.** Only a tool needing exactly one scope from `LEGACY_SCOPES`, with no argument rule (the tools that existed before devices checked scopes), is exempt from *explicit authorization*. Every tool needing more than one scope, any newly introduced scope (a future `read_registry` needing only `registry:read`, say) or governed by an argument rule needs it. A gateway that predates this sends no scopes and does not announce `call_scopes`; the agent then runs only exempt tools, within its ceiling, and refuses everything else.

| Call | Older gateway (no scopes sent) | Current gateway |
|---|---|---|
| Single legacy-scope tool, no argument rule | Allowed within the device ceiling | Gateway checks, then device ceiling and authorized scopes |
| Tool needing one new scope | Refused by the device | Gateway checks, then device ceiling and authorized scopes |
| Multi-scope tool | Refused by the device | Gateway checks, then device ceiling and authorized scopes |
| Argument-dependent tool | Refused by the device | Gateway checks, then device ceiling and authorized scopes |
| Unknown tool | Refused | Refused |

The gateway's own machine (`local`) has no separate host process: there the gateway's checks and the engine run in the same process.

### Trust boundary

What the device check guarantees, and what it does not:

- **Enforced independently by the device:** what a call *needs* (resolved on the device from the tool and its arguments, including argument scopes and normalization), and the device's *ceiling* (set only by its owner). No gateway, honest or compromised, can run a tool on a device whose required scopes exceed that device's ceiling, or a multi-scope or argument-dependent tool without stating that it authorized every scope.
- **Asserted by the gateway and trusted by the device:** what the *caller* holds. The device does not authenticate the original AI client and does not verify its token or OAuth grant; it relies on the authenticated gateway connection and the scopes the gateway says it authorized for the call. A compromised gateway can therefore claim a client holds any scope within the device's ceiling. Narrowing the ceiling is how a device owner limits that exposure. There is deliberately no second OAuth system on each device.
- **Enforced by the operating system and the device's own policy:** paths, commands, allowlists, protected services, limits and the agent account's privileges. These apply after the scope checks, whoever authorized the call.
- **Broad scopes subsume narrow ones.** A typed tool's narrow scope limits only that tool. A caller holding `computer:execute` on a device whose command policy allows it can do much of what the administrative tools do, and more. Granting `computer:execute` (or keeping it in a device's ceiling) should be treated as granting administrative capability, whatever the narrower scopes say.

## Backward compatibility

| Place | Today | Change |
|---|---|---|
| Static token: `auth.scopes` default (`load_scopes`, `server.py`) | `ALL_SCOPES` | `LEGACY_SCOPES`; new scopes only when listed |
| Device pairing: `contextbridge-admin pair --scopes` default (`admin.py`) | `ALL_SCOPES` | `LEGACY_SCOPES` |
| OAuth dynamic client registration `default_scopes` (`provider.py`) | `ALL_SCOPES` | `LEGACY_SCOPES`; a client must ask for a new scope explicitly |
| OAuth `remote.allow_scopes` | `[computer:read]` | unchanged; new scopes are grantable only when the owner adds them |
| Existing OAuth grants and device records | explicit scope lists | unchanged; they never gain new scopes. Reauthorization is the only way to add them |
| Consent screen | pre-checks `computer:read` | new scopes are never pre-checked |

## Audit

Admin tools use the existing `requested` → `started` → `completed` audit on gateway and device, plus `cancelled_after_submit` and `cancelled_indeterminate` (see above). Because arguments are logged only as a size and hash, admin tools also record a bounded `target`:

- the service or unit name, task path, log name, or registry key plus value name
- truncated to 256 characters, with control characters escaped and newlines removed
- when truncated, followed by a SHA-256 of the full target so it can still be matched

Registry data, task action arguments, service arguments and log contents are never logged. A denial records which scopes were missing, and whether ContextBridge policy or the operating system refused.

## Acceptance criteria

1. Unauthorized calls are denied at the gateway before anything is sent to a device, and the host denies them again if they arrive anyway (tested with the gateway check bypassed).
2. Every row of the authorization matrix is tested with each required scope missing in turn, at each layer (token, per-device grant, registry record, host policy). In particular:
   - `admin:write` without `computer:execute` never starts or restarts a service, changes a start type, creates a task, or writes the registry.
   - `admin:write` alone can stop only an allowlisted, unprotected service.
3. Protected services:
   - Stop, restart, disable and reconfigure are refused for every protected service, including by alias and different case.
   - A config listing a protected service in `control` fails to load.
   - A service not in `control` cannot be controlled.
   - A service in `protected_additional` gets the same protection as a built-in one, and no config value removes a built-in entry.
4. Security logs:
   - `read_logs` for `security` is denied with `logs:read` alone, for every spelling of the log name.
   - On Linux, a `system` or `application` query never returns an entry the security classification matches, whatever its filters, including when its source filter is `sshd`.
   - An identifier or unit added through `security_identifiers_additional` / `security_units_additional` is excluded from general reads and included in security reads. No config value removes a built-in classification.
5. Registry:
   - Path tests cover aliases, case, separators, prefix confusion, `ControlSetNNN`, `HKCR`/`HKCC`/`HKU` mapping, and both views and `WOW6432Node` spellings.
   - The always-denied keys stay denied even if listed.
   - A symbolic link inside an allowed path that points at a denied key is refused, for both `read_registry` and `write_registry`. So are link chains longer than 8 and link loops.
   - The aggregate limits truncate and mark results.
6. Scheduled tasks:
   - Each prohibited setting (SYSTEM or another principal, `HighestAvailable`, stored password, non-`Exec` action, folder outside `\ContextBridge\`) is rejected.
   - A task is registered disabled. A test that fires its trigger before verification completes shows it does not run.
   - A task whose read-back differs is deleted, a task is enabled only after verification passes, and a failed delete is reported, never success.
7. Withheld data: service arguments, service environment values and task action arguments are absent from every output under every scope combination (including `registry:read` and all scopes together) and from the audit log. When a path cannot be split from its arguments, the path is withheld too.
8. Compatibility:
   - `LEGACY_SCOPES` equals the six existing scopes exactly.
   - A config written before phase 1 (a static token without `auth.scopes`, existing grants, existing device records, newly paired devices with no `--scopes`) has exactly the same tools and scopes after upgrading.
9. An unknown tool reported by an agent is not listed, is denied when called, is audited once, and leaves the device's other tools working.
10. No new tool is advertised on an upgraded agent until its host policy opts in, and none appears on a platform that does not implement it.
11. Cancellation:
    - A cancelled read leaves no process behind, including grandchildren (tested on Windows with a child that starts its own child), and reports `cancelled`.
    - A write cancelled before submission reports `cancelled`, and one cancelled after confirmed submission reports `submitted` (audited `cancelled_after_submit`).
    - A write whose program is ended mid-run, or whose native call has not returned, reports `indeterminate` (audited `cancelled_indeterminate`), never `cancelled`.
12. Every child process in the new code is started through `proctree.py`. No phase 1 module calls `subprocess` directly, uses a shell or passes an unvalidated argument (enforced by a test that scans for it), and no runtime dependency is added.
13. Catalogue: a caller with `logs:read` but not `logs:security` sees `read_logs` with the same schema as every other caller, and a `security` call is denied at the gateway with the missing scope named. A caller without `logs:read` does not see `read_logs`.
14. Existing filesystem roots, `secret_paths` and the credential-stripped environment are unchanged.
15. CI runs on Ubuntu and Windows; Windows-only rules are unit-tested through the `windows` flag pattern, with a Windows integration test where CI allows.

## Out of scope for phase 1

- Linux scheduled-task creation and modification (phase 1b).
- `desktop:act`, screenshots, OCR, session reconnection (phases 2–4).
- `network:diagnose` tools. When they come: targets are limited to an allowlist in host policy, private and loopback addresses are blocked unless listed, the address checked is the address connected to (no second DNS lookup), and arguments are never passed through as flags.
- Changing a service's executable path, arguments or account.
- Running winremote-mcp anywhere but an isolated Windows test machine.

## Resolved questions

1. Host policy may extend, never reduce, the built-in protected-service list (`admin.services.protected_additional`).
2. Host policy may extend, never reduce, the built-in Linux security-log classification (`admin.logs.security_identifiers_additional`, `admin.logs.security_units_additional`).

No questions remain open.
