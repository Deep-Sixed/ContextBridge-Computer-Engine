# Security status

Status: **design for review, revision 3. Nothing here is built.** Implementation, permission changes, agent upgrades and deployment each need separate approval. HOLD for architectural review. Checked against `main` at `c97a730`. What changed is [at the end](#changes-in-revision-3).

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
3. **Observations, not verdicts.** There is no "secure" result and no score. What can't be established is `unknown` with a reason, and never looks like a good result or a bad one.
4. **Service inspection keeps its owner setting.** The README promises that it is off until the owner turns on `admin.services`. This tool makes no exception.
5. **Collected only when called.** No background collection, cache, stored result or sending anywhere but to the caller.
6. **A fixed list of fields and sources.** Adding either needs a change to this document and review.
7. **Never elevated.** What the agent's account can't read is `unknown`.

## Result format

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
| `started_on_demand` | The service is stopped, but the system can start it when someone connects |
| `ambiguous` | The source gave something unexpected, or the environment is unknown |
| `timed_out`, `busy` | See [Failure handling](#failure-handling) |
| `read_failed` | Anything else |

## Fields

| Field | Value | Platform and source | Privacy |
|---|---|---|---|
| `antivirus` | `good`, `poor`, `not_monitored`, `snoozed` | Windows: `WscGetSecurityProviderHealth` | Shows a weak spot. No product name |
| `firewall` | As above | Windows: the same | Shows a weak spot. No rules |
| `firewall_service` | `active`, `not_active` | Linux: state of `ufw`, `firewalld` and `nftables`. **Service field** | Shows a weak spot. No rules |
| `defender_definitions_age_days` | Whole days | Windows: `SignaturesLastUpdated` | Low |
| `secure_boot` | `enabled`, `disabled` | Windows: `UEFISecureBootEnabled`. Linux: the `SecureBoot` EFI variable | Low |
| `tpm` | `none`, `1.2`, `2.0` | Windows: `Tbsi_GetDeviceInfo`. Linux: `tpm_version_major` in sysfs | Version only. No key is opened |
| `code_integrity` | `enabled`, `test_signing`, `memory_integrity`, each true or false | Windows: `NtQuerySystemInformation`, code integrity class | Low |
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
- **`firewall_service` says that a service is active, not that traffic is filtered.** An active `nftables` can have no rules, and reading rules needs root. `not_active` means that at least one of the three is installed and none is active. Rules can still be loaded another way. With none installed the field is `unknown`, `source_unavailable`.
- **`defender_definitions_age_days` covers Microsoft Defender only**, and means little when another antivirus is active. A date in the future is `ambiguous`.
- **`rdp_setting` and `rdp_nla_setting` are configuration.** They don't show whether the port can be reached. Group Policy overrides the local setting, so its value is read first and used when present.
- **`ssh_service` and `xrdp_service` are service states**, not proof that anyone can or can't connect. systemd can keep a service stopped and start it for the first connection. When the stopped unit names such a trigger in its own `TriggeredBy` property, the field is `unknown`, `started_on_demand`. A socket that starts a separate copy for each connection is not noticed, so `not_running` must not be read as "no SSH".
- **Automatic sign-in is not checked**, and the description says so. ContextBridge never shows `AutoAdminLogon`, whatever the owner allows.

### Service fields

`firewall_service`, `xrdp_service` and `ssh_service` need `admin.services.read` as well as this tool's own setting.

- Without it each is `unknown`, `policy_disabled`, and **no service is asked about**. The other fields are still returned.
- The names are constants. Only `.service` units are asked about, as for the service tools, with the same program at the same fixed path.
- Only the state in the table is returned: no start type, account, path, process ID or other service.
- The `computer:read` scope, which `list_services` needs, is not also required. The consent text for `computer:security_read` names these fields. [For the reviewer](#for-the-reviewer) asks whether that is right.

On Linux, then, a device whose owner allows only this tool answers little beyond Secure Boot, TPM and kernel lockdown. That is the price of decision 4.

## Never collected

- **Lasting identifiers:** serial numbers, hardware UUIDs, MachineGuid, `/etc/machine-id`, TPM keys, MAC addresses, or hashes of any of them.
- **Activity:** input, idle time, window titles, browsing, network peers.
- **Credentials:** passwords, keys, tokens, and everything about automatic sign-in, including whether it is on.
- **Anti-analysis checks:** debuggers, traffic-inspection tools, or whether anyone is examining ContextBridge.
- **Names:** user, product, organization and network names.

No source above returns any of these, and none is asked for. Where an interface returns more than one value, the extra values are discarded inside that field's collector and go nowhere else.

### Registry reads

`read_registry` has its own scope, path list and permanent exclusions. This tool doesn't go through it, and is not a way around it:

- It opens only the exact values that the table and the Group Policy note name, each by name. It never lists a key, and takes no path from the caller.
- Every permanent exclusion of `read_registry` also applies here, checked with the same function before the read. None of the listed values is excluded today.
- Before implementation, the full path of each value is added to this document and reviewed.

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
| OAuth client | Remote | Token scope; the grant for that device; the device's registry record; the agent's `scopes`; the device setting |
| OAuth client | `local` | Token scope; the grant for `local`; the gateway's own device setting |
| Static token | Remote | Token scope; the device's registry record; the agent's `scopes`; the device setting |
| Static token | `local` | Token scope; the gateway's own device setting |

- **The agent checks its own ceiling and setting.** It also checks the scopes the gateway says it authorized. It can't see the OAuth grant, and trusts the gateway for that, as for every tool.
- **A static token is allowed only if the owner lists the scope in `auth.scopes`.** It then covers every device whose own limits allow the tool, as static tokens always have.
- The scope goes in `ALL_SCOPES` and **never** in `LEGACY_SCOPES`, so no default for tokens, pairing, consent or agents includes it.

Consent text for `computer:security_read`: *See this computer's protection settings, including gaps such as a firewall that is off, and whether remote desktop and SSH are turned on.*

## Backward compatibility

- Without new configuration, existing clients, tokens, grants and devices keep their built-in tools and results.
- **One exception: the name becomes reserved.** A tool called `get_security_status` from a federated MCP server would be skipped, with only a log line. **Before upgrading, check every device's MCP servers for that name.** If it is in use, stop until the owner has decided.
- A new gateway with an old agent does not offer the tool on that device. An old gateway does not offer a new agent's tool, and the agent refuses it to a gateway that sends no authorized scopes.

### Turning it on

Gateway first, then the agent, then the agent's config: an agent that predates the scope or the setting refuses to start when its config names either. After that, the device's registry record (`add-scopes`), then `remote.allow_scopes` or `auth.scopes`, then each client's approval.

### Turning it off, and going back

**To stop access:** turn off `diagnostics.security.enabled` and restart the agent. That alone stops every caller, whatever else still lists the scope.

**To go back to an older release**, first remove what the older code doesn't know:

| Where | How | If it is left |
|---|---|---|
| Each client's grant | Untick it on the Endpoints page | The older dashboard may fail on a scope it doesn't know |
| `remote.allow_scopes`, `auth.scopes` | Edit the config | The older gateway refuses to start |
| The agent's `scopes` and `diagnostics.security` | Edit the config | The older agent refuses to start |
| The device's registry record | **No command removes one scope.** Only revoking and pairing the device again does | Gives nothing by itself. Qualification must show that the older gateway loads it |

So access can be stopped completely, but the stored state is not fully restored without pairing again or restoring a backup of it.

## Clients behind a gateway that pins the tool list

Some clients come through another gateway that keeps its own approved copy of the tool list, such as OmniLink ACP. Upgrading ContextBridge changes nothing for them. Three things there can break existing access:

- **Replacing the list with a fresh export.** An export holds what one caller can see, so it can drop tools in use.
- **Changing or removing a listed tool**, which suspends every client's permission for it.
- **Approving a new link.** A new link **replaces** the client's existing one, which is then revoked. It must carry every scope and device the client should keep, not only the new scope. ContextBridge can hold different permissions for each device, and one broad approval would flatten them.

With the owner's approval for each step that changes something:

1. Record the list, the active permissions, and each affected client's devices and per-device scopes. Record no tokens.
2. Confirm the qualified version and settings on the devices, and that the name is not in use.
3. Prepare a list with exactly one tool added and every other definition unchanged. Compare before installing.
4. Install it, and confirm that every earlier permission is still active.
5. Choose **one pilot client**. Link it again with its complete intended permissions for each device, and compare them with the record: nothing lost, nothing added but the new scope.
6. Check that its earlier tools still work. Only then permit the new tool for it.
7. Check an allowed device, a refused device, and a client that was not changed.
8. Repeat for other clients one at a time.

**Going back:** withdraw the permission for the tool, then take it off the list. The old link can't be reused, because it was revoked. Getting the earlier permissions back means approving another link with the recorded ones.

## Failure handling

- **Each field is read on its own.** One failure makes that field `unknown` and leaves the rest.
- **Ten seconds for the whole call on the device**, from accepting it to answering, waiting included. Fields not finished by then are `timed_out`.
- **Programs are ended with their children** at the deadline. Only `systemctl` and `systemd-detect-virt` are run, at fixed paths with fixed arguments and no shell.
- **A native read that hangs can't be ended.** It is left on its own worker thread, as the service tools do today, and its late result is discarded. Until it returns, that source is not read again and its fields are `unknown`, `busy`. So there is never more than one stuck worker for each source, and none of them stops the agent from closing.
- One collection runs at a time on a device. A second call waits within its own ten seconds.
- No PowerShell and no WMI, whose first query can take over a minute.

## Audit and errors

What ContextBridge does today applies here, and no more than that is promised:

| Record | If it can't be written |
|---|---|
| `requested` and `started`, on the gateway and on the agent | The call is refused and nothing is read |
| `completed`, on the gateway | The call fails and the caller gets no result |
| `completed`, on the agent | The result is still sent. The gateway has its own record |

- **Results are never logged.** A log of results would be the stored history that decision 5 rules out.
- **No system error text leaves a collector.** Error text from a failed call is normally logged and returned, and can hold paths or names. So each collector turns every failure into one of the reasons above and drops the original, including anything a program wrote to stderr. A failure outside the collectors gives one fixed message.
- Arguments are recorded before authorization, as for every tool. This tool accepts only `device`, so what a malformed call can put in the log is the caller's own text, never data from the device.

## WSL and containers

WSL is a guest: it sees its own Linux system, not the Windows computer around it.

- WSL is recognized by `microsoft` in `/proc/sys/kernel/osrelease`, and a container by `systemd-detect-virt --container`. If that program is missing, `environment` is `unknown`.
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
2. **All four calling paths.** For each row of the permission table, every listed check refuses the call when it alone is missing, and the call works when all are present.
3. **Defaults.** `LEGACY_SCOPES` equals its literal value, and no default for tokens, pairing, consent or agents includes the new scope.
4. **`get_system_info` is frozen.** Its keys and types, including those of `policy`, are the same with the setting off and on.
5. **Exact fields.** Every field is present with a listed status, value and reason. Anything else fails the test.
6. **Service setting off.** The three fields are `policy_disabled`, and a fake service manager records that it was never asked. Turning it on asks only about the listed names.
7. **Nothing excluded.** The fake registry fails the test if any value outside the list is opened, `AutoAdminLogon` among them, or if a key is listed. Marked user names, serials and passwords in every fake source appear nowhere in results.
8. **No leaks through errors.** Each source, and the code around the collectors, raises an error holding marked text. The mark appears in no reply, audit log, gateway or agent log, or stderr.
9. **Audit failures.** Each record in the table is made to fail, on each side, with the stated result.
10. **Security Center.** `S_FALSE` with "poor" gives `source_unavailable`. On Windows Server the call is never made.
11. **Linux firewall.** Every combination of installed and active services gives the stated value, including an active service with no rules, which is still only `active`.
12. **SSH started on demand.** A stopped service with a trigger is `started_on_demand`, not `not_running`.
13. **Group Policy.** Its RDP values override the local ones.
14. **Deadline.** One read hangs: the call answers in time, other fields are complete, repeated and simultaneous calls add no second worker for that source, and the agent still closes.
15. **On demand.** Starting and running the agent without a call reads none of the sources. Two calls read them twice.
16. **Guests.** With a simulated WSL, container and unknown environment, host fields are `unknown`, and no Windows program or `/mnt` path is touched.
17. **Mixed versions and bad config.** Old gateway with new agent, and the reverse, neither offer nor run the tool, and existing tools work. An empty, misspelled or wrongly typed `diagnostics.security` section stops the agent or leaves the tool off, never on.
18. **Name in use.** A federated tool of the same name is skipped and logged, and the check before upgrading finds it.

## Independent qualification

The person or assistant that wrote the code does not qualify it. A different reviewer works from the exact commit to be merged, and a later commit needs the affected checks again.

1. **Review** the code against this document, field by field, including which sources are opened.
2. **Run it on real systems:** a Windows desktop, a Windows Server, a Linux desktop, a Linux server with socket-started SSH, WSL and a container. Windows is tried both in the signed-in session and as a background service, because Security Center may answer differently there.
3. **Compare every value** with the operating system's own tools, and explain every `unknown`.
4. **Try to get around it:** each missing permission, service states without `admin.services.read`, and excluded values through errors.
5. **Rehearse turning it on and going back** on a copy of a gateway's stored state, including an older gateway reading a registry record that still has the scope.
6. **Rehearse the steps for a pinned list** with a client that has different permissions on different devices.
7. **Confirm nothing else changed:** `get_system_info` before and after, and existing clients' tool lists.
8. **Record** the commit, kinds of system, results and open problems. Published records use made-up device labels and leave out actual security findings.

The tool is enabled on a device only after it is qualified and the owner approves that device.

## Deferred

Revision 2 also proposed these. They are **not approved and not designed here**. Each needs its own document, review and permission. Neither permission is created with S1.

**S2, network status** (listening ports, adapters, DNS, proxy, clock). A new design must first settle:

- What each platform's interface returns beyond what is needed, such as remote addresses and process IDs, and whether a narrower one exists. What may never be requested, what is unavoidable, and what may never leave the collector are separate requirements.
- How program names are cleaned. Some programs put their arguments in their own name, and the process list already guards against that. Names must be at least as safe there, and `unknown` when a safe one can't be established.
- How a list that the operating system shortened is told apart from a complete one.
- Whether private addresses and adapter names are shown by default or only on request. The owner chose to show both, and the reviewer disagreed. Both are open again.
- Settled already: a request for process names without permission is refused, and UDP is left out.

**S3, extended system information** (model, firmware, version, battery). First show a concrete need that `get_system_info` doesn't meet. Together these fields help tell one machine from another, and makers sometimes put a serial number in a model name, so free text from the maker can't be promised to hold none.

## For the reviewer

1. Is `admin.services.read` enough for the service fields, or should the caller also need `computer:read`, as `list_services` does?
2. Is a tool that answers this little on Linux without that setting still worth offering there?
3. Are the limits in "What each value does not prove" clear enough to stop a result being read as "this computer is safe"?

## Changes in revision 3

- Covers the security tool only. Network and extended system information are deferred.
- Service fields now need `admin.services.read`. Revision 2 made an exception, which contradicted the README.
- The four calling paths are described separately. Revision 2 described one and claimed it for all.
- Security Center's "poor" is ignored when its service is stopped.
- `ok` is now `observed`, and field names say what is measured: `firewall_service`, `rdp_setting`, `rdp_nla_setting`, `xrdp_service`, `ssh_service`.
- The audit, error and time limit sections promise only what the code can do.
- Going back and linking through another gateway are described completely, including what can't be undone.
- Corrected the claim that `computer:execute` always reaches this information: commands can be disabled or limited.
- Seven more acceptance tests.
