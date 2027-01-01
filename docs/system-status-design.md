# Security status

Status: **design for review, revision 4. Nothing here is built.** Implementation, permission changes, agent upgrades and deployment each need separate approval. HOLD for architectural review. Checked against `main` at `c97a730`. What changed is [at the end](#changes-in-revision-4).

**Goal:** let an assistant answer "which protections does this computer report, and which ways in are turned on?" without giving it a way to run commands.

## What it adds

One tool, `get_security_status`, for phase S1. It is read-only, off by default and audited.

| | |
|---|---|
| Scope | `computer:security_read`, new |
| Device setting | `diagnostics.security.enabled`, default false |
| Also needed for service fields | `admin.services.read`, which exists already |
| Argument | `device` only |

**Who it is for:** assistants allowed to read but not to run commands, devices where commands are disabled or limited to an allowlist, and support work that needs the same answer in the same form each time. A client that can run commands on a device in `unrestricted` mode can already read most of this.

**Not included:** network and extended system information ([deferred](#deferred)), changing any setting, connecting to anything, scores, comparisons between devices, schedules, history and alerts.

## Decisions

1. **`get_system_info` does not change**, in output, scope or availability. It is always on and needs only `computer:read`, so new fields would reach clients nobody approved for them.
2. **The new setting is not added to `ComputerPolicy.summary()`.** `get_system_info` returns that summary as `policy`, so a new key there would change its output. `list_devices` shows whether a device offers the tool, and the doctor reports the setting.
3. **Observations, not verdicts.** There is no "secure" result and no score. What can't be established is `unknown` with a reason, and never looks like a good result or a bad one. The tool's description must include: *This tool reports selected operating-system observations. It does not establish that the computer is secure, reachable, free of malware or protected against attack. Unavailable observations remain inconclusive.*
4. **Service inspection keeps its owner setting.** The README promises that it is off until the owner turns on `admin.services`. This tool makes no exception.
5. **Collected only when called.** No background collection, cache, stored result or sending anywhere but to the caller.
6. **A fixed list of fields and sources.** Adding either needs a change to this document and review.
7. **Never elevated.** What the agent's account can't read is `unknown`.

## Result format

Shortened to two fields:

```json
{
  "platform": "windows",
  "environment": "computer",
  "fields": {
    "secure_boot": {"status": "observed", "value": "enabled"},
    "ssh_service": {"status": "unknown", "reason": "policy_disabled"}
  }
}
```

- `platform` is `windows` or `linux`.
- `environment` says what the result describes: `computer`, `wsl`, `container` or `unknown`. **For `wsl` and `container` it describes the guest only.** A virtual machine is `computer`: its values are the virtual machine's own, and the description says so.
- Every field in the table below is always present, so a missing check can't go unnoticed. Its `status` is one of:

| Status | Meaning | Has |
|---|---|---|
| `observed` | The source gave this value. **Not "safe"** | `value` |
| `not_applicable` | Has no meaning on this platform | `reason`: `other_platform` |
| `unknown` | Applies, but could not be established | `reason`, below |

| Reason for `unknown` | Meaning |
|---|---|
| `policy_disabled` | The owner has not turned on `admin.services.read`. Nothing was asked |
| `not_visible_from_guest` | Belongs to the computer around this guest |
| `source_unavailable` | The system component that answers this is absent or stopped |
| `access_denied` | The agent's account may not read it |
| `not_present` | The value is not set, and the system documents no default |
| `activation_configured` | The service is stopped, and something is configured to start it. Whether that works was not established |
| `ambiguous` | The source gave something unexpected, or the environment is unknown |
| `timed_out`, `busy` | See [Failure handling](#failure-handling) |
| `read_failed` | Anything else |

When more than one could apply, the first of these decides, and nothing later in the order is tried:

1. **Platform:** `not_applicable`.
2. **Owner's policy:** `policy_disabled`.
3. **Guest:** `not_visible_from_guest`, or `ambiguous` when the environment is unknown.
4. **The source:** `busy`, `source_unavailable`, `access_denied`.
5. **What it gave:** a value, or one of the other reasons.

## Fields

| Field | Value | Platform and source | Privacy |
|---|---|---|---|
| `antivirus` | `good`, `poor`, `not_monitored`, `snoozed` | Windows: `WscGetSecurityProviderHealth` | Shows a weak spot. No product name |
| `firewall` | As above | Windows: the same | Shows a weak spot. No rules |
| `firewall_service` | `active`, `not_active` | Linux: state of `ufw`, `firewalld` and `nftables`. **Service field** | Shows a weak spot. No rules |
| `defender_definitions_age_days` | Whole days | Windows: `SignaturesLastUpdated` | Low |
| `secure_boot` | `enabled`, `disabled` | Windows: `UEFISecureBootEnabled`. Linux: the `SecureBoot` EFI variable | Low |
| `tpm` | `none`, `1.2`, `2.0` | Windows: `Tbsi_GetDeviceInfo`. Linux: `tpm_version_major` in sysfs | Version only. No key is opened |
| `code_integrity` | `enabled` and `test_signing`, each true or false | Windows: `NtQuerySystemInformation`, code integrity class | Low. [One number holds more than this](#what-a-source-gives-beyond-the-table) |
| `memory_integrity` | `on`, `audit_only`, `off` | Windows: the same answer | Low |
| `smart_app_control` | `off`, `on`, `evaluation` | Windows: `VerifiedAndReputablePolicyState` | Low |
| `kernel_lockdown` | `none`, `integrity`, `confidentiality` | Linux: `/sys/kernel/security/lockdown` | Low |
| `rdp_setting` | `allowed`, `denied` | Windows: `fDenyTSConnections` | **High:** a way in |
| `rdp_nla_setting` | `required`, `not_required` | Windows: `UserAuthentication` | **High** |
| `xrdp_service` | `running`, `not_running`, `not_installed` | Linux: state of `xrdp`. **Service field** | **High:** a way in |
| `ssh_service` | `running`, `not_running`, `not_installed` | Windows: state of `sshd`. Linux: state of `ssh` and `sshd`. **Service field** | **High:** a way in. No configuration |

Drive encryption is already in `list_disks` and is not repeated.

### What each value does not prove

The tool and field descriptions must say this.

- **`antivirus` and `firewall` are Security Center's opinion.** When that service is stopped, the call returns `S_FALSE` together with a health of "poor". **Only `S_OK` is accepted;** `S_FALSE` is `unknown`, `source_unavailable`. Microsoft lists no supported Windows Server version for the call, so it is not made there and both fields are `unknown`, `source_unavailable`.
- **`firewall_service` says that a service is active, not that traffic is filtered.** An active `nftables` can have no rules, and reading rules needs root. `not_active` means that at least one of the three is installed and none is active. Rules can still be loaded another way. With none installed the field is `unknown`, `source_unavailable`. One active service is enough for `active`; `not_active` needs the state of all three, so if any can't be read the field is `unknown`.
- **`memory_integrity` is `unknown`, `ambiguous` when Windows reports both enforcement and audit mode.** Microsoft documents that the audit flag can be set whether or not enforcement is on, but not what the two mean together. `audit_only` means that the audit flag is set and the enforcement flag is not.
- **`defender_definitions_age_days` covers Microsoft Defender only**, and means little when another antivirus is active. A date in the future is `ambiguous`.
- **`rdp_setting` and `rdp_nla_setting` are configuration.** They don't show whether the port can be reached. Group Policy overrides the local setting, so its value is read first. The local value is used **only when the policy value is confirmed absent**. A policy value that is denied, malformed or timed out makes the field `unknown`; it never falls back to a local value that may be overruled.
- **`ssh_service` and `xrdp_service` are service states**, not proof that anyone can or can't connect. Only a service that is fully up is `running`, and only one that is stopped or failed is `not_running`. One that is starting, stopping or reloading is `unknown`, `ambiguous`.
- **A stopped service may still be started by a connection.** When the stopped unit names a trigger in its own `TriggeredBy` property, the field is `unknown`, `activation_configured`. That shows a configured relationship, not that the trigger is active or accepts connections. A socket that starts a separate copy for each connection is not noticed at all, so `not_running` must not be read as "no SSH".
- **Automatic sign-in is not checked**, and the description says so. ContextBridge never shows `AutoAdminLogon`, whatever the owner allows.

### Service fields

`firewall_service`, `xrdp_service` and `ssh_service` need `admin.services.read` as well as this tool's own setting.

- Without it each is `unknown`, `policy_disabled`, and **no service is asked about**. The other fields are still returned.
- The names are constants. Only `.service` units are asked about, as for the service tools, with the same program at the same fixed path.
- Only the state in the table is returned: no start type, account, path, process ID or other service.
- The `computer:read` scope, which `list_services` needs, is not also required. Requiring it would mean giving general file and process reading to a client that should only see protection settings. The consent text for `computer:security_read` names these fields.
- `antivirus` and `firewall` can show `source_unavailable` when Security Center is stopped. That stays generic: the result does not name the service or its state.

On Linux, then, a device whose owner allows only this tool answers little beyond Secure Boot, TPM and kernel lockdown. That is the price of decision 4, and still useful to a client that can't run commands. A result with nothing observed is inconclusive, and is never summed up.

## Never collected

- **Lasting identifiers:** serial numbers, hardware UUIDs, MachineGuid, `/etc/machine-id`, TPM keys, MAC addresses, or hashes of any of them.
- **Activity:** input, idle time, window titles, browsing, network peers.
- **Credentials:** passwords, keys, tokens, and everything about automatic sign-in, including whether it is on.
- **Anti-analysis checks:** debuggers, traffic-inspection tools, or whether anyone is examining ContextBridge.
- **Names:** user, organization and network names, and names of installed products. (`defender_definitions_age_days` names Microsoft Defender, which the field is about, and does not say whether it is the product in use.)

### What a source gives beyond the table

None of these is asked for. But some interfaces answer with more than one fact at once, so "never collected" needs a precise meaning:

- **Where a narrower read exists, it must be used.**
- **Where none exists, the collector keeps only the approved values and discards the rest at once**, before anything is stored, compared, logged, returned or put in an error.

The case known today is the source of `code_integrity` and `memory_integrity`. Windows returns one number whose bits include whether a kernel debugger is attached, which is an excluded check. The collector keeps exactly these bits by mask, and the unmasked number never leaves it:

| Bit | Used for |
|---|---|
| `0x01` | `enabled` |
| `0x02` | `test_signing` |
| `0x400` (enforcement), `0x800` (audit mode) | `memory_integrity`, below |

| `0x400` | `0x800` | `memory_integrity` |
|---|---|---|
| Clear | Clear | `off` |
| Set | Clear | `on` |
| Clear | Set | `audit_only` |
| Set | Set | `unknown`, `ambiguous` |

Any other source found to do this is added here before it is used.

### Registry reads

`read_registry` has its own scope, path list and permanent exclusions. This tool doesn't go through it, and is not a way around it:

- It opens only the exact values listed below, each by name. It never lists a key, and takes no path from the caller.
- Every permanent exclusion of `read_registry` also applies here, checked with the same function before the read. None of the listed values is excluded today: each was run through the checks on `main`. Its protection against registry links applies too, so a listed path can't lead to another key.

| Field | Key under `HKLM` | Value |
|---|---|---|
| `secure_boot` | `SYSTEM\CurrentControlSet\Control\SecureBoot\State` | `UEFISecureBootEnabled` |
| `smart_app_control` | `SYSTEM\CurrentControlSet\Control\CI\Policy` | `VerifiedAndReputablePolicyState` |
| `defender_definitions_age_days` | `SOFTWARE\Microsoft\Windows Defender\Signature Updates` | `SignaturesLastUpdated` |
| `rdp_setting`, policy | `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` | `fDenyTSConnections` |
| `rdp_setting`, local | `SYSTEM\CurrentControlSet\Control\Terminal Server` | `fDenyTSConnections` |
| `rdp_nla_setting`, policy | `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` | `UserAuthentication` |
| `rdp_nla_setting`, local | `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp` | `UserAuthentication` |

## Permissions

```yaml
scopes: [computer:read, computer:security_read]   # with the others this device allows
diagnostics:
  security: {enabled: true}   # default false
admin:
  services: {read: true}      # only for the service fields
```

`diagnostics.security` accepts only `enabled`, true or false. Anything else stops the agent from starting, as for `diagnostics.crash`.

ContextBridge has four calling paths, and they don't make the same checks:

| Caller | Device | All of these must allow the call |
|---|---|---|
| OAuth client | Remote | Token scope; `remote.allow_scopes` and `remote.allow_devices`; the grant for that device; the device's registry record; the agent's `scopes`; the device setting |
| OAuth client | `local` | Token scope; `remote.allow_scopes` and `remote.allow_devices`; the grant for `local`; the gateway's own device setting |
| Static token | Remote | Token scope; the device's registry record; the agent's `scopes`; the device setting |
| Static token | `local` | Token scope; the gateway's own device setting |

- **The agent checks its own ceiling and setting.** It also checks the scopes the gateway says it authorized. It can't see the OAuth grant, and trusts the gateway for that, as for every tool. The gateway refuses the call for an agent too old to check scopes itself.
- **A static token is allowed only if the owner lists the scope in `auth.scopes`.** It then covers every device whose own limits allow the tool, as static tokens always have.
- The scope goes in `ALL_SCOPES` and **never** in `LEGACY_SCOPES`, so no default for tokens, pairing, consent or agents includes it.

Consent text for `computer:security_read`: *See what this computer reports about its protection, including possible gaps, and its remote desktop and SSH settings.*

## Backward compatibility

- Without new configuration, existing clients, tokens, grants and devices keep their built-in tools and results.
- **One exception: the name becomes reserved.** A tool called `get_security_status` from a federated MCP server would be skipped, with only a log line. **Before upgrading, check every device's MCP servers for that name.** If it is in use, stop until the owner has decided.
- A new gateway with an old agent does not offer the tool on that device. An old gateway does not offer a new agent's tool, and the agent refuses it to a gateway that sends no authorized scopes.

### Turning it on

Gateway first, then the agent, then the agent's config: an agent that predates the scope or the setting refuses to start when its config names either. After that, the device's registry record (`add-scopes`), then `remote.allow_scopes` or `auth.scopes`, then each client's approval.

### Turning it off, and going back

**To stop access at once:** turn off `diagnostics.security.enabled` where the tool runs, and restart. For a remote device that is its agent; for `local` it is the gateway. That alone stops every caller, but makes the clean-up below harder.

**To go back to an older release**, the order matters. The dashboard offers a permission for an online device only while the device offers its tool, and keeps one it doesn't show. So the permission must come off the grants **before** the tool is turned off:

1. Record each client's permissions for each device.
2. Withdraw the tool from clients that come through another gateway.
3. Untick `computer:security_read` for every client and device on the Endpoints page, and check that nothing else changed.
4. Turn off the setting on every agent, and on the gateway for `local`. Confirm that the tool is refused.
5. Take the scope and the section out of every config: the agents' `scopes` and `diagnostics.security`, and the gateway's `remote.allow_scopes`, `auth.scopes` and `diagnostics.security`. Older code refuses to start when its config names either.
6. Install the older release, and compare permissions and tools with the record.

Two limits:

- **No command removes one scope from a device's registry record.** Only revoking the device and pairing it again does. What is left gives nothing by itself. So access can be stopped completely, but the stored state is not fully restored without pairing again or restoring a backup.
- **A grant that still holds the scope is a risk on an older gateway.** Some dashboard code sorts scopes by a list of known ones and fails on an unknown one; other code ignores it. This has not been reproduced, so qualification must open, edit and re-authorize such a grant on the older release.

## Clients behind a gateway that pins the tool list

Some clients come through another gateway that keeps its own approved copy of the tool list, such as OmniLink ACP. Upgrading ContextBridge changes nothing for them, and **offering them this tool is not part of S1.** It needs its own written procedure, qualification and approval by the owner.

**Until then, no client is linked again for this tool.** A new link replaces the client's old one. It registers a new client, and the consent page then gives every chosen scope on every chosen device. A client with different permissions on different devices would have wider access from that moment until someone narrowed it, and comparing afterwards is too late.

The procedure must show, on an isolated copy and for each client before it is changed, that:

- linking, and going back, keep the client's full set of permissions for each device, with **nothing lost and nothing wider even briefly**. A client for which that can't be shown is left alone;
- the tool list gains exactly one tool, with every other definition unchanged, because a changed or missing tool suspends every client's permission for it. A fresh export is not safe: it holds only what one caller can see;
- a client whose permissions are the same on every device goes first.

## Failure handling

- **Each field is read on its own.** One failure makes that field `unknown` and leaves the rest.
- **Ten seconds on the device**, from when the tool starts there to its answer, including waiting for another collection. Waiting for one of the agent's call slots and the time on the network come on top, as for every tool. Fields not finished by then are `timed_out`.
- **Programs are ended with their children** at the deadline. Only `systemctl` and `systemd-detect-virt` are run, at fixed paths with fixed arguments and no shell.
- One collection runs at a time on a device. A second call waits within its own ten seconds.
- **A native read that hangs can't be ended**, only abandoned on its own worker thread. The service tools do that today, but start a new worker for every call, so this needs more:
  - Each source has **one worker slot** on each device. A source is one system interface, whatever number of fields it fills: `antivirus` and `firewall` share one, and so do `code_integrity` and `memory_integrity`.
  - The slot stays taken until the read really returns. Meanwhile that source's fields are `unknown`, `busy` at once, and no second read starts.
  - A late result is thrown away and never used for a later call. After that the source works again.
  - Other sources are not affected, and a stuck worker doesn't stop the agent from closing.
- No PowerShell and no WMI, whose first query can take over a minute.

## Audit and errors

What ContextBridge does today applies here, and no more than that is promised:

| Record | If it can't be written |
|---|---|
| `requested`, on the gateway or the agent | The call is refused and nothing is read |
| `started`, where the tool runs: on the agent, or on the gateway for `local` | Nothing is read |
| `started`, on the gateway for a remote device | **The read goes ahead.** The gateway only prints a warning. The agent has recorded the start, and the gateway has recorded the request |
| `completed`, on the gateway | The call fails and the caller gets no result |
| `completed`, on the agent | The result is still sent. The gateway has its own record |

- **Results are never logged.** A log of results would be the stored history that decision 5 rules out.
- **No system error text leaves a collector.** Error text from a failed call is normally logged and returned, and can hold paths or names. So each collector turns every failure into one of the reasons above and drops the original, including anything a program wrote to stderr. A failure outside the collectors gives one fixed message.
- Arguments are recorded before authorization, as for every tool. This tool accepts only `device`, so what a malformed call can put in the log is the caller's own text, never data from the device.

Making the gateway's record of a remote start a condition for reading would change the protocol for every tool. That is outside S1.

## WSL and containers

WSL is a guest: it sees its own Linux system, not the Windows computer around it.

- **Detection, in this order:** `systemd-detect-virt --container` names a container other than WSL: `container`, also inside WSL. Otherwise, `microsoft` in `/proc/sys/kernel/osrelease`: `wsl`. Otherwise, the program ran and found none: `computer`. Otherwise `unknown`.
- Without that program, a container inside WSL is reported as `wsl`. Both are guests, so the rules below are the same.
- In a guest, `secure_boot`, `tpm` and `kernel_lockdown` are `unknown`, `not_visible_from_guest`. When `environment` is `unknown` they are `unknown`, `ambiguous`.
- Service fields describe the guest. Without systemd they are `unknown`, `source_unavailable`.
- **The agent never starts a Windows program or reads `/mnt/c` to fill a gap.** The Windows computer is a separate device with its own owner settings, and this would bypass them.

macOS is not supported: the tool is not offered there.

## What has been checked so far

One read-only probe, on one Windows 11 desktop, from a normal account without administrator rights. The Windows sources for `antivirus`, `firewall`, `defender_definitions_age_days`, `secure_boot`, `tpm`, `code_integrity`, `smart_app_control` and the two RDP settings answered, each in under 15 ms.

**Not tested:** anything on Linux or WSL, Group Policy values, a stopped Security Center, Windows Server, and an agent running as a service outside the signed-in session.

## Acceptance tests

Automated, on Windows and Linux CI:

1. **Off by default.** With an unchanged config the tool is not offered, and a direct call to the device is refused.
2. **All four calling paths.** For each row of the permission table, every listed check, `remote.allow_scopes` and `remote.allow_devices` among them, refuses the call when it alone is missing, and the call works when all are present.
3. **Defaults.** `LEGACY_SCOPES` equals its literal value, and no default for tokens, pairing, consent, agents or the gateway's own device includes the new scope or turns the setting on. Tokens and grants issued before the upgrade are unchanged.
4. **`get_system_info` is frozen.** With fixed inputs its whole result, including `policy`, is the same with the setting off and on, and for the same callers.
5. **Exact fields.** Every field is present, with an allowed combination of status, value and reason. Anything else fails the test.
6. **Service setting off.** The three fields are `policy_disabled`, and a fake service manager records that it was never asked. Turning it on asks only about the listed names. On Windows, the Linux fields are `not_applicable` whatever the setting.
7. **Nothing excluded.** The fake registry fails the test if any value outside the list is opened, `AutoAdminLogon` among them, or if a key is listed. Marked user names, serials and passwords in every fake source appear nowhere in results. Setting any other code integrity bit changes nothing in the result, and the unmasked number is found nowhere. All four combinations of `0x400` and `0x800` give the stated `memory_integrity`.
8. **No leaks through errors.** Each source, the code around the collectors and a malformed call each raise an error holding marked text. The mark appears in no reply, audit log, gateway or agent log, or stderr.
9. **Audit failures.** Each record in the table is made to fail alone, for a remote and a local device, with the stated result. That includes the remote read that goes ahead.
10. **Security Center.** `S_FALSE` with "poor" gives `source_unavailable`. Other return codes and unlisted health values are `unknown`. On Windows Server the call is never made.
11. **Linux firewall.** Every combination of installed and active services gives the stated value, including an active service with no rules, which is still only `active`. If one state can't be read and none is active, the field is `unknown`.
12. **Service states.** Each systemd and Windows state gives the stated value. A stopped service with a trigger is `activation_configured`, whether or not the trigger is active.
13. **Group Policy.** Its RDP values override the local ones. When it can't be read, the field is `unknown` and the local value is not used.
14. **Deadline.** One read hangs: the call answers in time, other fields are complete, repeated and simultaneous calls add no second worker for that source, and the agent still closes. When the read returns late, its result appears in no call, and the next call reads again. The same with two sources stuck at once.
15. **On demand.** Starting and running the agent without a call reads none of the sources. Two calls read them twice, and nothing is kept between them.
16. **Guests.** With a simulated WSL, container, container inside WSL, unknown environment and system without systemd, host fields are `unknown`, and no Windows program or `/mnt` path is touched.
17. **Mixed versions and bad config.** Old gateway with new agent, and the reverse, neither offer nor run the tool, and existing tools work. An empty, misspelled or wrongly typed `diagnostics.security` section stops the agent or leaves the tool off, never on.
18. **Name in use.** A federated tool of the same name is skipped and logged, and the check finds it before anything is upgraded.
19. **Nothing observed.** When every field is `unknown`, the result has no summary, and the tool's description says that this is inconclusive.

## Independent qualification

The person or assistant that wrote the code does not qualify it. A different reviewer works from the exact commit to be merged, and a later commit needs the affected checks again.

1. **Review** the code against this document, field by field, including which sources are opened.
2. **Run it on real systems:** a Windows desktop, a Windows Server, a Linux desktop, a Linux server with socket-started SSH, WSL and a container. Windows is tried both in the signed-in session and as a background service, because Security Center may answer differently there.
3. **Compare every value** with the operating system's own tools, and explain every `unknown`.
4. **Try to get around it:** each missing permission, service states without `admin.services.read`, and excluded values through errors.
5. **Rehearse turning it on and going back**, in the order given, on a copy of a gateway's stored state, with a remote device and `local`. Include an older gateway with a registry record and a grant that still hold the scope.
6. **Confirm nothing else changed:** `get_system_info` before and after, and existing clients' tool lists.
7. **Record** the commit, kinds of system, results and open problems. Published records use made-up device labels and leave out actual security findings and addresses.

The tool is enabled on a device only after it is qualified and the owner approves that device.

## Deferred

Revision 2 also proposed these. They are **not approved and not designed here**. Each needs its own document, review and permission. Neither permission is created with S1.

**S2, network status** (listening ports, adapters, DNS, proxy, clock). A new design must first settle:

- What each platform's interface returns beyond what is needed, such as remote addresses and process IDs, and whether a narrower one exists. What may never be requested, what is unavoidable, and what may never leave the collector are separate requirements.
- How program names are cleaned. Some programs put their arguments in their own name, and the process list already guards against that. Names must be at least as safe there, and `unknown` when a safe one can't be established.
- How a list that the operating system shortened is told apart from a complete one.
- Whether private addresses and adapter names are shown by default or only on request. The owner chose to show both, and the reviewer disagreed. Both are open again.
- Settled already: a request for process names without permission is refused, and UDP is left out. The gateway and the device each check that permission, the argument accepts only true or false, and the device's process-list setting is checked before any process is looked at.

**S3, extended system information** (model, firmware, version, battery). First show a concrete need that `get_system_info` doesn't meet. Together these fields help tell one machine from another, and makers sometimes put a serial number in a model name, so free text from the maker can't be promised to hold none. Start from the fewest fields, and leave that text out until the promise can be kept.

## Review questions, answered

The independent reviewer of revision 3 answered its three questions, and the design follows the answers:

1. **Callers don't also need `computer:read`** for the service fields.
2. **Linux stays**, although it reports little without `admin.services.read`.
3. **The limits needed one more sentence**, now required in the tool's description (decision 3).

## Changes in revision 4

- **Audit:** a remote read goes ahead when the gateway can't record its start. Revision 3 said that it was refused.
- **Other gateways:** offering the tool through one is no longer part of S1. Relinking could widen a client's access, so it is ruled out until a procedure is shown not to.
- **SSH and xRDP:** `started_on_demand` is now `activation_configured`, because a configured trigger doesn't prove that it works.
- **Code integrity:** the source also reports an excluded fact, so the design now says which bits are kept and that the rest are discarded at once. `memory_integrity` is a field of its own, and `unknown` when enforcement and audit mode are both reported.
- The permission table includes the gateway's limits on remote scopes and devices.
- Going back takes the permission off clients before the tool is turned off.
- Listed: every registry value that is read.
- Specified: which reason wins, one worker slot for each source, an unreadable Group Policy value, service states in between, and nested guests.
- One more acceptance test, and most of the others widened.
