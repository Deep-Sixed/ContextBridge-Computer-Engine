# System status: security, network and extended system information

Status: **design for review, revision 2. Nothing here is built.** Implementation, permission changes, agent upgrades and deployment each need separate approval. HOLD for architectural review. Checked against `main` at `ce401e7`. What changed since revision 1 is [at the end](#changes-in-revision-2).

**Goal:** answer "is this computer protected?", "what is listening on it, and why can't it connect?" and "exactly what machine is this?" for any enrolled device, without needing `computer:execute` and without building a device fingerprint.

## What it adds

| Phase | Tool | Scope | Device setting |
|---|---|---|---|
| **S1** | `get_security_status` | `computer:security_read` | `diagnostics.security.enabled` |
| **S2** | `get_network_status` | `computer:network_read` | `diagnostics.network.enabled` |
| **S3** | `get_extended_system_info` | `computer:system_extended` | `diagnostics.system.enabled` |

All three are off by default, read-only, audited and independent: having one gives nothing of another. Each phase is its own pull request, review and qualification.

**Not included:** changing any setting, pinging or connecting to anything (`network:diagnose`, still a later phase), comparing devices, scores, schedules, history or alerts.

## Decisions

1. **`get_system_info` does not change**, in output, scope or availability. It is always on and needs only `computer:read`, so adding fields would give existing clients data nobody approved.
2. **The new settings are not added to `ComputerPolicy.summary()`.** `get_system_info` returns that summary as `policy`, so a new key there would change its output. `list_devices` already shows whether a device offers each tool, in `tools`, and the doctor reports the settings.
3. **Three scopes, not one.** Open ports help an attacker choose a target. Protection gaps help choose a method. A computer's model does neither.
4. **Collected only when called.** No background collection, cache, stored result, comparison with an earlier call, or sending anywhere but to the caller.
5. **Facts, not verdicts.** No "secure" result and no score. A value that can't be read is `unknown` with a reason, and never looks like a good result.
6. **A fixed list of fields.** What is not in the tables below is not returned. Adding a field needs a change to this document and review.
7. **Never elevated.** The agent keeps its account. What that account can't read is `unknown`.

## Never collected

These are excluded from results, the audit log and error messages:

- **Lasting identifiers:** serial numbers, hardware UUIDs, MachineGuid, `/etc/machine-id`, Windows product and SQM IDs, TPM keys, MAC addresses, router identity, volume and boot IDs, certificate or font lists. This includes **hashes of them**: a hash of a stable value is itself a stable identifier.
- **Activity:** keyboard and mouse counts, idle time, window titles, browsing, remote peers of open connections.
- **Credentials:** passwords, keys, tokens, product keys, everything about automatic sign-in, including whether it is on, proxy addresses (they can hold a password), VPN profiles, Wi-Fi names.
- **Anti-analysis checks:** debuggers, reverse-engineering or traffic-inspection tools, injected libraries, anti-detect browsers, hosts-file entries, or whether anyone is examining ContextBridge.

Reading an excluded value and then dropping it is not allowed where a narrower read exists. For example, `rdp_server` and `rdp_nla` read their two registry values by name and never enumerate the keys.

**Automatic sign-in stays hidden.** ContextBridge never shows the Winlogon value `AutoAdminLogon`, whatever the owner allows ([registry rules](phase-1-system-admin-design.md#registry)). These tools keep that rule on Windows, and on Linux leave out the display manager's equivalent. The cost is that `get_security_status` can't warn that a restart may leave a computer signed in, so its description says that it does not check this.

## Result format

```json
{
  "platform": "windows",
  "environment": "physical",
  "fields": {
    "secure_boot": {"status": "ok", "value": "enabled"},
    "tpm": {"status": "unknown", "reason": "access_denied"}
  }
}
```

- `platform` is `windows` or `linux`. `environment` is `physical`, `virtual`, `container`, `wsl` or `unknown`, as the system describes itself.
- **`status: ok` means "read successfully", not "safe".** The tool descriptions must say so.
- Every field in a tool's table is always present, so a missing check can't go unnoticed. Its `status` is one of:

| Status | Meaning | Has |
|---|---|---|
| `ok` | Read | `value` |
| `not_applicable` | Has no meaning here (Smart App Control on Linux) | `reason` |
| `unknown` | Applies, but could not be established | `reason` |

- `reason` is one of `unsupported_platform`, `not_visible_from_guest`, `access_denied`, `not_present`, `ambiguous`, `timed_out`, `read_failed`. Raw system errors are not returned, because they can hold paths and names.

## `get_security_status`

| Field | Value | Windows | Linux | Privacy |
|---|---|---|---|---|
| `antivirus` | `good`, `poor`, `not_monitored`, `snoozed` | `WscGetSecurityProviderHealth` | `not_applicable` | Shows a weak spot. No product name |
| `firewall` | Windows: as above. Linux: `active`, `inactive` | `WscGetSecurityProviderHealth` | Whether `ufw`, `firewalld` or `nftables` is active, by `systemctl is-active` | Shows a weak spot. No rules |
| `defender_definitions_age_days` | Whole days | `SignaturesLastUpdated` | `not_applicable` | Low |
| `secure_boot` | `enabled`, `disabled` | `UEFISecureBootEnabled` | The `SecureBoot` EFI variable | Low |
| `tpm` | `none`, `1.2`, `2.0` | `Tbsi_GetDeviceInfo` | `tpm_version_major` in sysfs | Version only. No key is opened |
| `code_integrity` | `enabled`, `test_signing` and `memory_integrity`, each true or false | `NtQuerySystemInformation`, code integrity class | `not_applicable` | Low |
| `smart_app_control` | `off`, `on`, `evaluation` | `VerifiedAndReputablePolicyState` | `not_applicable` | Low |
| `kernel_lockdown` | `none`, `integrity`, `confidentiality` | `not_applicable` | `/sys/kernel/security/lockdown` | Low |
| `rdp_server` | `enabled`, `disabled` | `fDenyTSConnections` | `xrdp` service state | **High:** a way in |
| `rdp_nla` | `required`, `not_required` | `UserAuthentication` | `not_applicable` | **High** |
| `ssh_server` | `running`, `stopped`, `not_installed` | `sshd` service state | `ssh`/`sshd` service and socket state | **High:** a way in. No configuration |

- Drive encryption is already in `list_disks` and is not repeated.
- **An installed firewall service is not proof of a working firewall.** On Linux an active `nftables` service can have no rules, and reading rules needs root. The field's description says it reports the service only. With none of the three found, it is `unknown`, not `inactive`: rules may be loaded another way.
- **Definition age means little when another antivirus is active**, so the description says that it covers Microsoft Defender only.
- Windows Server has no Security Center: `antivirus` and `firewall` are `unknown` there.
- `rdp_server` and `rdp_nla` describe the operating system's own remote desktop (RDP), not [ContextBridge's](remote-desktop-design.md), whose setting `get_system_info` already returns as `remote_desktop`. `enabled` is the setting. Whether the port is reachable is not tested.

### Service states are a fixed exception

`list_services` and `get_service` need `admin.services.read`. `get_security_status` does not, although three of its fields report whether a service is running. That is deliberate, and limited to this list:

| Field | Services |
|---|---|
| `firewall` (Linux) | `ufw`, `firewalld`, `nftables` |
| `rdp_server` (Linux) | `xrdp` |
| `ssh_server` | `sshd` on Windows; `ssh` and `sshd`, service and socket, on Linux |

- The names are constants in the code. The caller can't supply one, and the tool takes no argument for it.
- Only the state in the field table is returned: no start type, account, path, process ID or other service.
- In `get_network_status`, `clock_sync` is the one similar case: on Windows it reads the start type of `W32Time`, and returns only `enabled` or `disabled`.
- The owner allows it by turning on `diagnostics.security.enabled` (for `clock_sync`, `diagnostics.network.enabled`), whose documentation says so. Adding a service needs a change to this document and review.

## `get_network_status`

One argument: `include_processes` (true or false, default false).

| Field | Value | Windows and Linux source | Privacy |
|---|---|---|---|
| `listeners` | TCP ports open for connections: `port`, `family` (`ipv4`, `ipv6`), `exposure` (`loopback`, `specific_address`, `all_addresses`) | `psutil.net_connections` | **High:** a map of what can be attacked. The address itself is not shown |
| `listeners[].process` | `pid` and program `name`. **Only with `include_processes`** | `psutil` | **High:** shows what is installed and running |
| `adapters` | `name`, `up`, `kind` (`ethernet`, `wifi`, `tunnel`, `virtual`, `loopback`, `other`), `speed_mbps` | `psutil.net_if_stats`, adapter type | Medium: a name can give away a VPN or employer. No MAC address |
| `adapters[].addresses` | Private IPv4 with prefix length. For public IPv4 and all IPv6, only the kind (`public`, `link_local`, `unique_local`) | `psutil.net_if_addrs` | Medium: internal layout. Public addresses locate a person, and an IPv6 address can contain the MAC address |
| `dns_servers` | IPv4 addresses; for IPv6, only the kind | `GetNetworkParams`; `/etc/resolv.conf`, and `resolvectl` where it is used | Medium: can name a provider or employer. No search domains |
| `proxy` | `none`, `manual`, `automatic_script`, `environment` | Internet settings; proxy environment variables | Kind only. The address is never returned |
| `clock_sync` | `enabled`, `disabled` | `W32Time` start type and `Type` | Low. On Linux, `timedatectl`. No server name |

- UDP is left out: a bound UDP socket does not show whether anything accepts packets. Established connections are left out because they show whom the computer talks to.
- `listeners` holds at most 500 rows, with `truncated: true` when there are more.
- `tunnel` is a best guess from the adapter type. It does not prove that a VPN protects any traffic.
- `proxy` describes the account the agent runs as, which may differ from the signed-in person's.

### Process names follow the process-list permission

Program names and PIDs are what `list_processes` shows. This tool must not become a way around it. `include_processes: true` needs **all** of:

1. `computer:network_read`, in the token, the grant, the device's registry record and the device's `scopes`;
2. `computer:read` in the same places, which is what `list_processes` needs;
3. `processes.list: true` in the device's policy.

The extra scope is an `ArgumentRule` in `ARGUMENT_SCOPES`, as for `read_logs` with `log: security`, so the gateway and the device both check it. The engine checks the policy setting. If any is missing, **the call is refused** with what is missing; names are not left out silently.

- Without `include_processes`, the result has no process data at all and does not hint that some was withheld.
- `processes.command_lines` never applies here: arguments are never shown, whatever its value.
- A listener whose owner the agent can't see has `process: {"status": "unknown", "reason": "access_denied"}`. This is normal on Linux without root.
- **The port alone still suggests a program** (5432 is probably PostgreSQL). This rule protects process data; it can't hide what a port number implies. That is one reason listeners need their own scope.

## `get_extended_system_info`

| Field | Value | Windows | Linux | Privacy |
|---|---|---|---|---|
| `manufacturer`, `model` | Text | Registry, `HARDWARE\DESCRIPTION\System\BIOS` | `/sys/class/dmi/id` | Shared by every unit of that model |
| `motherboard` | Text | Same | Same | Same |
| `firmware_version`, `firmware_date` | Text, date | Same | Same | Low |
| `boot_mode` | `uefi`, `legacy` | `GetFirmwareType` | `/sys/firmware/efi` | Low |
| `os_edition`, `os_build` | Text | `EditionID`, `DisplayVersion`, build and revision | `/etc/os-release`, kernel release | Low |
| `os_installed` | **Year and month only** | `InstallDate` | `not_applicable`: no reliable source | An exact time is close to unique, so it is rounded on the device |
| `battery` | `present`, `charge_percent`, `on_mains`, `wear_percent`, whole numbers | `GetSystemPowerStatus`, battery driver | `/sys/class/power_supply` | Low. No serial number, maker or cycle count |

- Text is cut to 128 characters with control characters removed. Makers' placeholders ("To be filled by O.E.M.", "Default string") are `unknown`, `not_present`.
- Manufacturers sometimes put a serial number in a model field. `*_serial`, `*_uuid` and `*_asset_tag` are never opened, but the text that is returned can't be guaranteed free of one.
- `environment` comes from `systemd-detect-virt`, or the manufacturer and model on Windows. The processor's hypervisor flag is not used: it is also set on a physical Windows computer that runs Hyper-V.

**Combined, these fields narrow down a machine even though none identifies it.** A model, firmware version, build and install month together may be unusual. This tool is therefore not anonymous, and its consent text must not suggest it.

## WSL and containers

WSL is a guest: it sees its own Linux system, not the Windows computer around it.

- WSL is recognized by `microsoft` in `/proc/sys/kernel/osrelease`. `environment` is then `wsl`.
- `secure_boot`, `tpm`, `kernel_lockdown`, `boot_mode`, firmware, manufacturer, model and battery are `unknown`, `not_visible_from_guest`. A value the guest appears to have is not reported as the computer's.
- **The agent never starts a Windows program** (`powershell.exe`, `reg.exe`) or reads `/mnt/c` to fill a gap. The Windows computer is a separate device with its own owner settings and scopes, and this would bypass them. To see it, call its own agent.
- With WSL's default networking, listeners and adapters are the guest's. With mirrored networking they can overlap with those of Windows. The tool can't tell which reliably, so its description says that a WSL result describes the guest only.
- WSL may run without systemd. Service states are then `unknown`, `not_present`.
- Containers follow the same rule: what belongs to the host is `not_visible_from_guest`.

macOS is not supported: there the tools are not offered.

Where the gateway has no local device, or the client may not use it, `device` is required for these tools, as for every other.

## Device policy and permissions

```yaml
scopes: [computer:read, computer:security_read]   # with the others this device allows
diagnostics:
  security: {enabled: true}   # default false
  network: {enabled: false}
  system: {enabled: false}
```

- Each section accepts only `enabled`, true or false. Anything else stops the agent from starting, as for `diagnostics.crash`.
- A tool runs only if the setting is on **and** its scope is in the caller's token, the OAuth grant, the device's registry record and the device's `scopes`. The device checks for itself; it does not rely on the gateway.
- The new scopes go in `ALL_SCOPES`, each with its tool, and **never** in `LEGACY_SCOPES`.
- Consent screen text:

| Scope | Text |
|---|---|
| `computer:security_read` | See this computer's protection settings, including gaps such as a disabled firewall or remote access being on |
| `computer:network_read` | See this computer's open ports, network adapters and DNS servers |
| `computer:system_extended` | See this computer's model, firmware, system version and battery condition |

**`computer:execute` reaches all of this anyway**, because a command can read it. These permissions limit clients that do not have it.

## Backward compatibility

- Without new configuration, every client, token, grant and device keeps exactly the tools and results it has.
- **Upgrade before configuring.** An agent that predates a scope refuses to start when its `scopes` name it, and one that predates a `diagnostics` section refuses that too. So the order is: gateway, agent, then agent config. To go back, remove the settings first.
- A new gateway with an old agent does not offer the tool on that device. An old gateway does not know a new agent's tool and does not offer it. A device also refuses these tools to a gateway that sends no authorized scopes, since the scopes are not legacy ones.
- The three names become reserved. A tool of that name from a federated MCP server is then skipped, with only a log line, so the release notes must say so.

## Clients behind a gateway that pins the tool list

Some clients reach ContextBridge through another gateway that keeps its own approved copy of the tool list, such as OmniLink ACP. Upgrading ContextBridge changes nothing for them. Each phase needs these steps there, after the devices are ready and with the owner's approval:

1. **Add only the new tool's definition to the saved list.** Don't replace the list with a fresh export. An export holds what that one caller can see, so it can drop tools in use, and in OmniLink a changed or removed tool suspends every client's permission for it.
2. **Compare before installing:** exactly one tool added, none changed or removed.
3. **Grant the tool** to each chosen client. Being in the list gives no one access.
4. **Approve the new scope** in a new ContextBridge link for each of those clients. An existing link keeps the scopes it was approved with.
5. **Check** that every earlier permission is still active, that a chosen client can call the tool on an allowed device, and that another client can't.

To go back, revoke the grants before removing the tool from the list.

## Failure handling

- Each field is read on its own. One failure makes that field `unknown` and leaves the rest.
- The whole call has 10 seconds. Fields not finished are `unknown`, `timed_out`. Programs started for a read are stopped with their children.
- Only one collection runs at a time for each tool on a device. A second call waits within its own 10 seconds.
- Windows reads use the registry and system libraries, not PowerShell or WMI, whose first query can take over a minute. The few Linux programs (`systemctl`, `resolvectl`, `timedatectl`, `systemd-detect-virt`) run by absolute path, with fixed arguments and no shell. No caller text reaches any of them.
- The call fails as a whole only for a refusal, bad arguments, or an audit log that can't be written.

## Audit

The usual events are written for every call, refused ones included. `include_processes` is added to the audited arguments. **Results are never logged:** the log would otherwise become the stored history this design rules out.

## What has been checked so far

One read-only probe, on one Windows 11 desktop, from a normal account without administrator rights:

- The Windows sources for `antivirus`, `firewall`, `defender_definitions_age_days`, `secure_boot`, `tpm`, `code_integrity`, `smart_app_control`, `rdp_server`, `rdp_nla`, listeners with their programs, manufacturer, model, motherboard, firmware, edition, build and install date all answered. Each took under 15 ms. The probe also read `AutoAdminLogon`, which is no longer part of the design.
- **Not tested:** anything on Linux or WSL, battery wear, `boot_mode`, DNS, proxy, address kinds, Windows Server, and an agent running as a service outside the signed-in session. Security Center may answer differently there.

## Acceptance tests

Automated, for each tool on Windows and Linux CI:

1. **Off by default.** With an unchanged config the tool is not offered, and a direct call to the device is refused.
2. **Each layer refuses alone.** Removing the scope from the token, grant, registry record or device ceiling, or turning off the setting, each refuses the call. Neither of the other two new scopes helps.
3. **Legacy unchanged.** `LEGACY_SCOPES` equals its literal value. The keys of `get_system_info`, including those of `policy`, are the same with all three settings off and on.
4. **Exact fields.** Results are compared with the tables here; an unlisted key fails the test.
5. **Nothing excluded.** With fake sources full of marked serials, UUIDs, MAC addresses, user names, passwords and proxy credentials, no mark appears in results, errors or the audit log. Fakes also fail the test if an excluded value is opened, `AutoAdminLogon` among them.
6. **Process names.** `include_processes` is refused without `computer:read`, and separately with `processes.list: false`, at the gateway where it applies and on the device. Without the argument no process is looked up. Arguments never appear, even with `processes.command_lines: true`.
7. **Failures.** Access denied, missing sources, malformed data and a hung read each give the right reason, leave other fields intact and finish in time. None yields a value that reads as good.
8. **On demand.** Starting and running the agent without a call reads none of the sources. Two calls read them twice.
9. **WSL and containers.** With a simulated guest, host fields are `not_visible_from_guest`, and no Windows program or `/mnt` path is touched.
10. **Service states.** With `admin.services.read` off, `get_security_status` asks only about the services in its fixed list, and `list_services` and `get_service` are still refused.
11. **Mixed versions.** Old gateway with new agent, and the reverse, neither offer nor run the tool, and all existing tools work.

## Independent qualification

The person or assistant that wrote a phase does not qualify it. For each phase, a different reviewer works from the exact commit to be merged, and a later commit needs the affected checks again.

1. **Review** the code against this document, field by field, including which sources are opened.
2. **Run it on real devices:** a Windows desktop, a Windows laptop with a battery, a Linux computer, a Linux server and WSL. Windows is tried both in the signed-in session and as a background agent.
3. **Compare every returned value** with the operating system's own tools, and explain every `unknown`.
4. **Try to get around it:** each missing permission, process names without the process list, and excluded values through errors.
5. **Confirm nothing else changed:** `get_system_info` before and after, and existing clients' tool lists.
6. **Record** the commit, devices, results and open problems. Published records leave out devices' actual security findings and addresses.

A phase is enabled on a device only after it is qualified and the owner approves that device.

## Decisions on the review questions

The owner decided these for revision 2. The architectural review can still challenge them.

| | Question | Decision |
|---|---|---|
| Q1 | Refuse a call for process names without permission, or return the ports without them? | **Refuse**, so that a missing permission is visible |
| Q2 | Show private IPv4 addresses, or only their kind? | **Show them:** most connection problems need them |
| Q3 | Show adapter names, which can give away a VPN or employer? | **Show them** |
| Q4 | Report automatic sign-in? | **No.** It would break the rule that `AutoAdminLogon` is never shown. Changing that rule would be a separate decision |
| Q5 | Leave UDP out? | **Yes**, for S2 |

## Changes in revision 2

- Removed `automatic_sign_in` (Q4). Revision 1 proposed it without noticing the existing rule.
- Renamed `remote_desktop` to `rdp_server` and `remote_desktop_nla` to `rdp_nla`, because ContextBridge has a remote desktop of its own.
- Stated that reporting a few service states without `admin.services.read` is a fixed exception, with a test.
- Added the steps for clients behind a gateway that pins the tool list.
- Removed the note about calls without a `device`: fixed separately in #229.
