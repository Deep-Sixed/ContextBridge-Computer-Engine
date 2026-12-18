# Browser interaction (design)

Status: **design for review, revision 1.** Documentation only. This document proposes how ContextBridge should govern browser automation. It does not authorize implementation, permission changes, enabling Playwright on any device, changes to existing grants, or starting any phase below. Each phase needs its own approval, as in phases 1 and 2.

Throughout, statements are marked:

- **[Verified]**: what the repository does today, with the file and symbol it comes from (as of `f35cf35`).
- **[Proposed]**: new design in this document.
- **[Open]**: a decision this document leaves to review (collected in [Open questions](#open-questions)).
- **[Unverified]**: a statement about Playwright or Playwright MCP that has not been checked against a pinned release. Phase B1 checks each one.

## Goal

Let an AI client use a web browser on a device (open pages, read them, fill in forms, click) when the device's owner allows it, so that:

- each client works in its own browser state, never in another client's tabs, cookies or sign-ins;
- what a client can read, where it can go and what it can submit are set by the owner and enforced by ContextBridge, on the gateway and again on the device;
- consequential steps (downloads, uploads, signed-in sites, sensitive submissions) need the owner's approval;
- the person at the computer can take over, and the client cannot carry on until the person explicitly hands back.

## Architectural requirements

These carry over from the rest of ContextBridge and bind every phase:

1. **ContextBridge stays independently deployable.** No phase may require OmniLink ACP, OmniLink Vault, RunnerPool, Podman or Firecracker. Each can be an optional backend or an extra boundary in front, never a dependency. (This matches the invariant in `docs/gateway-federation.md`, "Non-goals and invariants".)
2. **ContextBridge's own authorization is authoritative at its boundary.** OmniLink can refuse more; it cannot allow what ContextBridge refuses or stand in for ContextBridge's checks.
3. **Reuse Playwright MCP and the existing federation** wherever they suffice. ContextBridge adds governance and isolation, not a second browser driver, unless a phase shows federation cannot enforce a requirement.
4. **No autonomous agent reasoning.** ContextBridge executes and governs; the AI client decides what to do. No Browser-Use-style agent loop, no LLM calls from ContextBridge.
5. **No anti-bot evasion.** No stealth plugins, fingerprint spoofing, CAPTCHA solving or detection bypass. A site that blocks automation is a reason to hand off to the person.
6. **A browser profile is not a security boundary.** A separate profile separates cookies and storage. It does not separate processes, files, the network or the operating-system account. Every isolation claim below says which of these it covers.

## Background: what exists today

### Milestone 8 MCP federation [Verified]

A device's own config can list MCP servers under `mcp_servers`, and the README's example already names Playwright MCP (`README.md`, "MCP servers on a device (federation)"). The code:

| What | Where |
|---|---|
| Config parsing: `command`, `args`, one `scope` per server, optional `tools` allowlist, `tool_scopes` per tool, `env`, `cwd`, `timeout_seconds`, `startup_seconds` | `computer/federation.py`: `McpServerConfig`, `load_mcp_servers` |
| One stdio process and one `ClientSession` per configured server, per device | `federation.py`: `_Server`, `Federation._launch`, `Federation._serve` |
| Started at agent or gateway start; retried with back-off if it fails; restarted on the next call if it exits | `Federation.start`, `_retry_unstarted`, `_restart` |
| Tools offered as `<server>_<tool>`; a tool already carrying that prefix keeps its name, so a server named `browser` offers `browser_navigate` | `exposed_name`, `_rebuild` |
| Built-in tool names can never be taken | `dispatch.py`: `RESERVED_TOOL_NAMES`, `build_federation` |
| Credential-stripped environment for the server | `build_federation` passes `policy.child_env()` (`policy.py`: `ComputerPolicy.child_env`) |
| Gateway check: the token's scopes must cover the tool's single configured scope | `remote/hub.py`: `Hub.call` (`needs = (federated.scope,)`), `authz.check_authorization` |
| Device check: the scope must be within the device's own ceiling and among the scopes the gateway authorized | `remote/agent.py`: `Agent._authorize`; `authz.py`: `host_authorize(..., federated_scope=...)` |
| Tool list changes pushed to the gateway, then `notifications/tools/list_changed` to clients | `agent.py`: `_federation_changed`; `protocol.py`: `FEATURE_TOOL_UPDATES` |
| Audit: arguments only as size and hash; `requested`, `started`, `completed` on gateway and device | `audit.py`: `digest_args`, `mark_started`; `dispatch.py`: `Engine._execute_federated` |
| Results (text, images, structured content) passed through unchanged, up to 12 MB | `Federation._call`, `MAX_RESULT_BYTES` |
| Tests | `tests/test_federation.py` |

### What the device knows about the caller [Verified]

- The gateway knows the caller: `token_authorizer` in `computer/server.py` returns `token.client_id`, and `CallAudit` records it.
- **The device does not.** A `call` message carries `request_id`, `tool`, `args` and `scopes` only (`remote/protocol.py` module docstring; `Hub.call`). The docstring of `computer/transfer_owners.py` states it directly: "a device cannot tell callers apart".
- There is one precedent for passing caller identity: uploads. The gateway derives an opaque key, `transfer_owner_key(listener, client)` (`audit.py`), sends it only for `OWNED_TOOLS`, and only to agents that announce `FEATURE_TRANSFER_OWNER` (`protocol.py`, `Hub.call`). This design reuses that pattern.
- Callers on the static-token listener all share one `client_id` (`server.py`: `StaticTokenVerifier({token: {"client_id": CLIENT_ID, ...}})`), so they are one principal. OAuth clients each have their own. OmniLink registers one OAuth client per OmniLink principal (`docs/gateway-federation.md`, "What OmniLink sends"), so those arrive as distinct principals already.

### Related decisions elsewhere [Verified]

- Phase 2 desktop design (`docs/phase-2-desktop-design.md`): two-level scopes, "acting on the desktop is executing" (principle 1), owner-configured sensitive windows (principle 5), approval prompts planned for milestone 2.5 (designed, not implemented; no approval code exists in `src/`), and open question 6 on browsers, resolved [below](#resolving-phase-2-question-6).
- Built-in sensitive window titles include `"contextbridge"`, "the dashboard and consent pages, in any browser" (`computer/capture.py`: `BUILTIN_SENSITIVE_TITLES`).

## Gaps that justify new work

Enabling Playwright MCP through federation works today, but leaves these gaps. Each one maps to a phase.

| # | Gap | Why it matters for a browser | Evidence | Phase |
|---|---|---|---|---|
| G1 | **One server process shared by every caller on a device** | Two clients share tabs, cookies, storage and signed-in sessions; one can read or act in the other's session | `Federation._servers` holds one `_Server` per config entry; `Federation.call(name, arguments)` has no caller argument | B2 |
| G2 | **The device cannot tell callers apart** | Isolation cannot be enforced where the browser runs | `call` message fields; `transfer_owners.py` docstring | B2 |
| G3 | **One scope per federated tool** | A browser action cannot require two scopes (for example `browser:act` and an approval-bearing scope); every tool is all-or-nothing on `computer:execute` by default | `FederatedTool.scope: str`; `Hub.call` and `host_authorize` use `(federated_scope,)` | B3 |
| G4 | **No navigation policy ContextBridge enforces** | Any limit on sites lives in Playwright MCP's flags, which the gateway cannot see or check; nothing stops the browser reaching `localhost`, the LAN, cloud metadata addresses or the ContextBridge dashboard | federation passes `args` through; no URL handling in `federation.py` | B3 |
| G5 | **Results are not inspected** | Screenshots and accessibility snapshots of sensitive pages reach the client; desktop redaction (`capture.py`) does not apply | `Federation._call` returns `result.content` unchanged | B4 |
| G6 | **No approvals or handoff** | Downloads, uploads, signed-in profiles and form submissions run without the owner seeing them; no way for the person to take over | no approval code in `src/` | B5 |
| G7 | **Tools that reach outside the browser** | A file-upload tool reads local paths without ContextBridge's path rules; a script-evaluation tool runs arbitrary page JavaScript | [Unverified] Playwright MCP offers tools of this kind; the `tools` allowlist (`McpServerConfig.tools`) can withhold them | B1 (withhold), B5 (govern) |
| G8 | **Desktop tools can reach a governed browser** | A client with desktop capture or input on the same machine could read or drive the browser window and skip every browser rule | phase 2 design, open question 6 | B4 |

## Principles [Proposed]

1. **Every browser call belongs to one principal.** A principal is one OAuth client on one listener (the `transfer_owner_key` derivation). Browser state is never shared between principals.
2. **Policy is enforced outside the browser.** Rules that matter (navigation, local-network access, downloads) are enforced by something the page cannot reach: the device's governance layer, a proxy the browser is forced through, or the operating system. In-browser settings are defence in depth only.
3. **The device fails closed.** A browser call without a principal, from a gateway that cannot send one, or for a principal the device has been told is revoked, is refused.
4. **Reading a page is less than acting on it, and acting is less than reaching outside it.** Separate scopes for observing, acting, transferring files, running scripts and using signed-in profiles.
5. **The person at the computer stays in charge,** as in phase 2 principle 4: handoff suspends the client, and only the owner resumes it.
6. **Nothing learned from a page is trusted as policy.** Page titles, URLs in tool output and page text can be forged by the page. Policy decisions use what the governance layer observed itself (for example, the hosts the proxy saw).

## Principal-scoped isolation

### Options compared [Proposed]

| | A. One MCP process per principal | B. One process, one browser context per principal | C. One OS sandbox per principal (container or microVM) |
|---|---|---|---|
| How | Federation starts a separate Playwright MCP process (and so a separate browser) for each principal | One browser; each principal gets its own Playwright `BrowserContext` | Option A, with the process inside a container or microVM per principal |
| Cookies, storage, tabs | Separate | Separate | Separate |
| Browser process and memory | Separate | **Shared**: a renderer or browser exploit reaches every principal | Separate |
| Files and OS account | **Shared** (the agent's account) | Shared | Separate |
| Network | Shared unless each process has its own proxy port | Shared; per-context proxy possible [Unverified] | Separate |
| Works with Playwright MCP unchanged | Yes, with one profile directory or `--isolated` per process [Unverified flags] | Only if Playwright MCP maps clients to contexts itself [Unverified]; otherwise needs a native driver | Yes |
| Generic for other MCP servers | **Yes** | No, browser only | Yes |
| Cost | One browser per active principal (hundreds of MB each) | Lowest | Highest; needs an external backend |
| Dependencies | None new | None new, or a native driver | Podman, Firecracker or RunnerPool (optional only) |

**Recommendation: A as the built-in mode, C as an optional backend (phase B6), not B.** A is the only option that is both generic (see [below](#principal-isolated-federation-as-a-general-capability)) and needs nothing beyond what federation already does. B saves memory but shares the browser process, and would mean ContextBridge drives Playwright itself, against requirement 3. A does not separate files or the OS account, which the docs must state plainly (requirement 6). Machines where that matters use C.

### Identity on the wire [Proposed]

- A new feature pair, `principal_v1`, in `GATEWAY_FEATURES` and `AGENT_FEATURES` (`remote/protocol.py`), following `FEATURE_TRANSFER_OWNER`.
- The gateway adds `"principal": transfer_owner_key(listener, client)` to every `call` for a tool from a principal-isolated server. The key is opaque to the device: a hash, never the client's name or token.
- The gateway refuses to send such a call to a device that does not announce `principal_v1`. The device refuses such a call without a principal, or with a malformed one. Calls to device-shared servers are unchanged.
- The local device (`local`, the gateway's own `Engine`) gets the same key through the call binding (`bind_call`, `CallAudit`) rather than the wire.

### Lifecycle [Proposed]

| Event | Behaviour |
|---|---|
| First call from a principal | Start that principal's instance (a new `_Server` keyed by server name and principal), list its tools, then run the call. Its tools are the same as every other instance's; the gateway lists tools per server, not per principal. |
| Later calls | Routed to that principal's instance only. |
| Idle | Stopped after `idle_seconds` (default 900) with no call. Its state is kept or deleted according to `persistence` (below). |
| Too many instances | `max_instances` per server per device (default 4). A new principal beyond that is refused with a clear error; ContextBridge never evicts an active principal to make room. Idle instances are stopped first. |
| Concurrency | Calls from one principal to one instance are serialized (a browser has one focused page). Calls from different principals run in parallel. A per-device `max_concurrent` caps total load. |
| Instance crashes | Restarted on that principal's next call, as `Federation._restart` does now; other principals are unaffected. Pages and tabs are gone; storage survives only if persistent. |
| Agent or gateway restart | All instances stop. None is restored until its principal calls again. Ephemeral state is deleted at shutdown and, if shutdown was not clean, at the next start. |
| Grant revoked, client deleted | The gateway sends a new `principal_revoked` message (under `principal_v1`) to every connected device; each stops that principal's instances and deletes their state, including persistent profiles unless the owner chose to keep them. Devices offline at the time get the list of revoked keys on their next `welcome`. Until a device has processed it, the gateway already refuses that principal's calls, because its token no longer validates (`provider.py`: `revoke_token`, `store.revoke_grant`). |
| Owner stops a session | Dashboard action: stop one principal's instance, or all instances on a device. |

### Profile persistence [Proposed]

- `persistence: ephemeral` (default): a fresh profile per instance start, deleted when it stops. Nothing survives a restart.
- `persistence: per_principal`: a profile directory per principal under the agent's state directory, owner-only permissions (0700, or an owner-only ACL on Windows), reused across restarts. Signed-in sessions survive. It needs the `browser:profile` scope (below) and the owner's approval the first time a principal uses it.
- Profiles are never shared between principals, never point at the person's everyday browser profile, and are never readable through ContextBridge's own file tools: the profile root is added to the host policy's denied paths, as `policy.py` already does for browser secrets on Windows (`WINDOWS_DEFAULT_DENY`).
- Exporting or importing storage state (cookies) is out of scope.

## Principal-isolated federation as a general capability

**Recommendation: build isolation into federation, not into a browser module.** Any stateful MCP server has the same problem as G1: a database client with an open transaction, a shell server with a working directory, a desktop automation server with focus, a note-taking server with a current document. The browser makes it visible because of cookies and sign-ins.

The proposed config is a property of each `mcp_servers` entry:

```yaml
mcp_servers:
  browser:
    command: npx
    args: ["-y", "@playwright/mcp@<exact version>", "--isolated"]   # flags checked in B1
    isolation: principal        # device (today's behaviour, the default) | principal
    idle_seconds: 900
    max_instances: 4
    persistence: ephemeral      # ephemeral | per_principal  (principal isolation only)
    instance_args: ["--user-data-dir", "{profile_dir}"]  # optional; {profile_dir} filled per principal
```

| Mode | Behaviour | Use for |
|---|---|---|
| `device` (default) | One instance per device shared by every authorized caller. Exactly today's federation. | Stateless servers, or ones where sharing is intended |
| `principal` | One instance per principal, with its own state directory, started on demand | Browsers, and any stateful server |

- The default stays `device`, so no existing config changes behaviour.
- `{profile_dir}` is the only substitution. It is a directory ContextBridge creates, so a config cannot point two principals at one directory.
- The same mechanism serves agent isolation in systems built on top (for example, separate agents behind separate OAuth clients). Agents that share one OAuth client are one principal; finer separation needs separate clients. **[Open]** whether a sub-principal (for example an `X-Agent-Id` from a trusted gateway) should ever be honoured: this document recommends not, because ContextBridge cannot verify it.
- Browser-specific governance (B3 to B5) is then a layer on top of a principal-isolated server, enabled by `governance: browser` on that entry.

## Scopes

### Browser scopes [Proposed]

Added to `ALL_SCOPES` (`computer/scopes.py`) with their first tool, never to `LEGACY_SCOPES`, as every phase 1 and 2 scope was.

| Scope | Allows | Consent-screen description |
|---|---|---|
| `browser:observe` | Page snapshot (accessibility tree), screenshot, page text, list of tabs, console messages | See the pages open in this client's own browser on the device |
| `browser:act` | Navigate within the allowed sites, click, type, select, press keys, open and close tabs, go back, handle dialogs | Use a browser on the device to open allowed sites and fill in and submit forms. **Actions can have real effects on those sites** |
| `browser:transfer` | Downloads into the browser's quarantine folder; uploads of files from it | Download files from, and upload files to, websites. Needs file permissions too |
| `browser:profile` | Use a persistent signed-in profile (`persistence: per_principal`) | Keep a browser profile that stays signed in to websites between sessions |
| `browser:script` | Run JavaScript in a page | Run code inside web pages. **This can read and change anything on those pages** |

- **Why `browser:act` does not need `computer:execute`** when governance is on, unlike desktop input (phase 2 principle 1): a governed browser cannot launch programs. External protocol handlers are blocked, downloads go to quarantine and are never opened, and file uploads come only from quarantine. A server with `governance: off` (today's plain federation) keeps `computer:execute`, so nothing becomes weaker than now. **[Open]** confirm this split.
- **Approvals do not have scopes.** An approval is the owner's decision per operation, not a permission a client can hold (see [Approvals](#approvals)).

### Multiple scopes for a federated tool [Proposed]

Federation needs to require more than one scope for a tool (G3). This is generic, not browser-specific:

- `tool_scopes` values may be a list (all required). `FederatedTool.scope` becomes a tuple on the wire, sent as a list to gateways that announce a new `federated_scopes_v1` feature; older gateways get the first scope only and the agent refuses calls whose full set was not authorized.
- `Hub.call` and `host_authorize` use the full tuple instead of `(federated.scope,)`.
- With `governance: browser`, the tool-to-scope map is **built in** and the config's `tool_scopes` cannot weaken it. Tools the map does not know are withheld, so a new Playwright MCP release cannot add an ungoverned tool by itself.

### Authorization, unchanged in shape [Proposed]

The order of checks stays what it is today; browser rules add to it:

1. Gateway: token scopes cover every required scope (`check_authorization`); the device offers the tool.
2. Gateway: principal key added; principal not revoked.
3. Device: scopes within the device ceiling and the gateway's authorized set (`host_authorize`).
4. Device governance layer: navigation policy, approvals, handoff state, sensitive-content rules.
5. Playwright MCP runs the call.

OmniLink, when in front, may refuse at its own boundary before step 1. Nothing it sends changes steps 1 to 4.

## Navigation policy

### Host policy [Proposed]

In `agent.yaml` / `computer.yaml`, beside `desktop:`, everything off by default:

```yaml
browser:
  allowed_sites:                  # required; empty means every navigation is refused
    - "https://*.example.com"
    - "https://docs.python.org"
  blocked_sites: []               # checked first
  allow_private_networks: false   # loopback, RFC 1918, link-local, CGNAT, ULA, multicast, metadata addresses
  allow_http: false               # plain-http sites, even when listed
  downloads: off                  # off | approve
  uploads: off                    # off | approve
  profiles: off                   # off | approve  (persistent signed-in profiles)
  sensitive_sites:                # observe tools return a placeholder on these
    - "https://*.mybank.example"
  submissions_need_approval:      # form submissions to these need approval
    - "https://*.example.com/checkout*"
  headed: false                   # true shows a window, needed for handoff
```

### Where the rules are enforced [Proposed]

Rules are checked at three points, in this order:

1. **Before the call** (device governance layer): a navigation URL argument is parsed and checked. Only `https:` (and `http:` if allowed) are accepted. `file:`, `data:`, `javascript:`, `blob:` from outside, `chrome:`, `about:` other than `about:blank`, `view-source:`, `devtools:` and external protocol handlers are refused.
2. **In the network path** (authoritative): each instance is launched with its browser forced through a forward proxy the governance layer runs on loopback, one port per instance. The proxy sees every request, including redirects, subresources, new tabs, pop-ups, `window.open`, service-worker fetches, WebSockets (`CONNECT`) and prefetches, and refuses those outside policy. The page cannot change it.
3. **In the browser** (defence in depth): Playwright MCP's own origin flags, a blocked-protocol list, and disabled service workers, where the pinned release supports them [Unverified].

Specific cases:

| Case | Rule |
|---|---|
| Redirects | Each hop is a new request through the proxy and must be allowed on its own. A redirect to a disallowed site fails at that hop. |
| New tabs and pop-ups | Same proxy, so same rules. They belong to the same principal's instance. |
| DNS rebinding | The proxy resolves the name itself, refuses any answer in a private or special range unless `allow_private_networks`, and connects to the address it checked, not a second lookup. |
| Local resources | Loopback and the device's own addresses are private, so refused by default. The ContextBridge gateway, dashboard, consent and activation pages are **always** refused, whatever the policy says, so a client can never approve its own consent or reach the owner's dashboard. |
| Cloud metadata | `169.254.169.254`, `fd00:ec2::254` and their names are always refused. |
| Proxy bypass | The browser is launched with no direct route the proxy does not see: proxy settings fixed at launch, QUIC disabled, `--proxy-bypass-list` empty. **[Open]** whether B3 relies on this or requires OS-level egress control. Without it, a renderer exploit could open a socket directly; B6's backends close that gap. |
| Audit | Each refusal is audited with the host only, never the path or query (URLs carry tokens). |

## Sensitive content protection [Proposed]

| Output | Rule |
|---|---|
| Screenshots | If any frame of the page comes from a `sensitive_sites` host (as the proxy recorded it, not as the page reports), the whole screenshot is replaced with a placeholder image naming the reason. No partial redaction in B4. |
| Accessibility snapshots and page text | Same rule. In addition, the values of password fields, and fields marked `autocomplete` as one-time codes or card numbers, are replaced with `[redacted]` in every snapshot. **[Unverified]** whether Playwright MCP's snapshot includes field values; B1 checks. |
| Console and network logs | Withheld unless the instance has no sensitive sites open; never include request headers or cookies. |
| Typed text | A client never types credentials into a page. Signing in is done by the person during handoff. `browser:act` refuses typing into a password field. |
| Audit records | Arguments as size and hash only (`digest_args`, unchanged). Results never audited. Navigation records keep scheme and host only. Snapshots and screenshots are never written to disk outside the instance's own profile, and an ephemeral profile is deleted. |
| The ContextBridge UI | Always sensitive, in every browser, as `BUILTIN_SENSITIVE_TITLES` already treats it for desktop capture. |

The governance layer learns which hosts a page loaded from the proxy, which is per instance. It never trusts page titles or URLs printed by the page or by Playwright MCP's own output for this decision (principle 6).

## Approvals

### Operations that need approval [Proposed]

| Operation | When | Default |
|---|---|---|
| Download | Each file, before it leaves quarantine as a completed file | Refused unless `downloads: approve` |
| Upload | Each file; only files already in that principal's quarantine folder, never an arbitrary path | Refused unless `uploads: approve` |
| Persistent profile | First use per principal, and after each owner reset | Refused unless `profiles: approve` |
| Sensitive submission | A form submission or non-GET request to a `submissions_need_approval` site | Approval |
| Script | Each `browser:script` call | Approval, always |
| Navigation outside `allowed_sites` | Never approvable from the client side; the owner edits the policy | Refused |

### Mechanism [Proposed]

- Uses the approval prompts planned for phase 2 milestone 2.5 (`docs/phase-2-desktop-design.md`), not a second mechanism. Prompts appear on the owner's dashboard and, when the browser is headed, at the device.
- The prompt shows the principal's client name, the device, the operation, and the host (and file name and size for transfers). It never shows page content.
- The call waits for the decision up to its timeout and then fails as refused. A refusal is final for that call; the client may ask again by calling again.
- A pending approval holds the principal's instance: other calls from that principal wait or fail; other principals are unaffected.
- OmniLink, when present, may require its own approval in addition. It cannot grant a ContextBridge approval.

## Human handoff [Proposed]

- **Request.** A client calls `browser_request_handoff` with a short reason (for example "sign-in needed", "site shows a CAPTCHA"). It needs `browser:act`. The instance must be headed; a headless instance refuses with a reason.
- **Suspension.** The instance's state becomes `handed_off`. Every call from the client to it is refused with `handed_off` (not queued). The proxy keeps enforcing navigation policy for the person too, because the person is acting inside a governed instance, not their own browser.
- **Exclusive control.** While handed off, only the person at the computer acts. While not handed off, the window shows a visible banner that the client is in control, and local input to it is not blocked: if the person types into it, the device switches to `handed_off` itself (the person takes over).
- **Resumption.** Only the owner resumes, from the dashboard or a control on the banner, never the client. Resuming records who resumed and invalidates any snapshot or element reference taken before the handoff.
- **Timeout.** A handoff not resumed within `handoff_seconds` (default 1800) stops the instance.
- **Audit.** `handoff_requested`, `handoff_taken` (local input), `handoff_resumed`, `handoff_expired`, each with principal key, device and reason, never page content.

## Resolving phase 2 question 6

Phase 2 question 6 asks whether browsers should be on the built-in list of programs that cannot be chosen at application level. **[Proposed resolution, needs approval]:**

1. **Governed browser instances are invisible to desktop tools, at both levels.** Every process descended from a federation instance with `governance: browser` (tracked with a process group or Job Object like those in `computer/proctree.py`; federation starts servers through the MCP SDK's `stdio_client` today and does not use it, so B4 adds this) is a built-in sensitive window: blanked in captures, left out of window lists, text and element trees, and refusing desktop input. This holds even with whole-desktop `desktop:act`. Otherwise a desktop client could read sensitive sites or drive the browser outside navigation policy (G8).
2. **The person's everyday browsers are refused at application level by default.** `chrome`, `msedge`, `firefox`, `brave`, `chromium` and similar join the built-in refusal list. An owner who wants a desktop client to use one may list it with `allow_browser_applications: true`, and the consent screen and dashboard then warn that browser rules do not apply to that browser, because it is outside ContextBridge's browser governance.
3. **Whole-desktop level** (`desktop:capture`, `desktop:act`) can still see and use everyday browsers, as it can any program. Point 1 still hides governed instances from it.

This replaces phase 2's recommended answer to question 6 ("left to the owner with a warning") with a default refusal, because browser governance now exists and a listed browser would bypass it. Phase 2's design document should be updated to point here once this is approved.

## Optional execution backends [Proposed]

Built-in mode (A above) runs instances as child processes under the agent's account. An optional `backend` per server can run each principal's instance elsewhere:

```yaml
mcp_servers:
  browser:
    isolation: principal
    backend: process            # process (built in, the default) | container | external
    # backend_options: {...}    # per backend
```

| Backend | What it adds | Dependency |
|---|---|---|
| `process` | Nothing beyond A | None |
| `container` | Separate filesystem, network namespace (egress only to the proxy), OS user per principal | A container runtime (Podman or Docker) on that machine, used only when configured |
| `external` | Delegates the instance to an outside service (for example RunnerPool with microVMs) through a small documented interface: start instance, stdio or HTTP MCP endpoint, stop instance, delete state | The outside service, used only when configured |

- A missing backend is a configuration error at start for that server only; other servers and the agent run as normal.
- Scope checks, principal keys, navigation policy, approvals and audit stay in ContextBridge for every backend. A backend never makes authorization decisions.
- No backend receives credentials from OmniLink Vault or anywhere else. Sign-ins happen by handoff. **[Open]** whether a future phase should let an owner pre-load a profile from a vault, as a separate design.

## Phases

Each phase is one PR (or a short series), with its own approval and a qualification gate: the next phase does not start until the gate is passed and recorded. Phases that touch production devices say so.

| Phase | Deliverable | Changes code | Gate to the next phase |
|---|---|---|---|
| B0 | This design and its threat model, reviewed | No | Owner approves the design and answers the open questions |
| B1 | Federated Playwright qualification on a test device | Config and docs only | Qualification report |
| B2 | Principal-isolated federation (generic), `principal_v1`, lifecycle, revocation | Yes | Isolation tests pass on Linux and Windows CI |
| B3 | Browser scopes, multi-scope federated tools, governance layer, navigation proxy | Yes | Navigation negative tests pass |
| B4 | Sensitive content protection; desktop interaction with governed instances (question 6) | Yes | Redaction tests pass |
| B5 | Approvals (with phase 2 milestone 2.5) and handoff | Yes | Approval and handoff tests pass |
| B6 | Optional `container` and `external` backends | Yes | Backend tests pass; built-in mode unchanged |
| B7 | Multi-client end-to-end acceptance | Tests only | Owner signs off for production use |

### B0: design and threat model

Threats this design addresses, each mapped to a control:

| Threat | Control |
|---|---|
| One client reads or acts in another client's browser state | B2 principal isolation |
| A client reaches the LAN, loopback, metadata or ContextBridge's own UI through the browser | B3 proxy, always-refused hosts |
| A page redirects or opens a tab to a disallowed site | B3 proxy per request |
| A page uses DNS rebinding to reach a private address | B3 proxy resolves and pins |
| A client reads a banking page or a password field | B4 sensitive sites, field redaction |
| A client downloads and runs a file | B3 no protocol handlers; B5 quarantine and approval; downloads never opened |
| A client uploads an arbitrary local file | G7: upload tool withheld (B1), then quarantine-only (B5) |
| A desktop client bypasses browser rules | B4 governed instances hidden from desktop tools; question 6 resolution |
| A revoked client keeps a browser session | B2 revocation message, gateway token check |
| A renderer exploit escapes the browser | Not addressed by A (stated); B6 `container` or `external` |
| A client signs in with credentials it holds | Typing into password fields refused; sign-in by handoff |
| Anti-bot evasion | Out of scope (requirement 5) |

### B1: federated Playwright qualification

On a **test device only**, with a pinned Playwright MCP version, using only today's federation:

- Configure `mcp_servers.browser` with a `tools` allowlist that withholds file upload, script evaluation, browser installation and any tool reaching the filesystem; `scope: computer:execute`; `--isolated` or an equivalent [Unverified].
- Record, for the pinned version: the full tool list and schemas; which flags exist for isolation, origins, proxy, service workers, headless; whether snapshots include field values; whether HTTP mode maps clients to contexts; how downloads are stored.
- Demonstrate G1 with two clients (expected: shared state) so B2 has a failing test to fix.

Acceptance: the report answers every [Unverified] item in this document, and lists the tool-to-scope map for B3.

### Acceptance criteria and negative tests

Positive criteria are listed first in each phase, then negative tests, which must each fail closed.

**B2: principal isolation**

1. Two clients on one device each get their own instance; a cookie set by one is not visible to the other; tab lists differ.
2. `isolation: device` servers behave exactly as today (existing `tests/test_federation.py` passes unchanged).
3. Instances stop after `idle_seconds`; ephemeral state is gone afterwards; persistent state survives a restart only with `per_principal`.
4. Negative: a call without a principal to a principal-isolated tool is refused by the device; a gateway without `principal_v1` cannot call it; a malformed principal key is refused.
5. Negative: after revocation, the client's call is refused at the gateway, and the device has stopped the instance and deleted its state; a device offline during revocation does so on reconnect before serving any call.
6. Negative: the `max_instances + 1`th principal is refused and no existing instance is evicted.
7. Negative: a crash of one principal's instance does not affect another's.

**B3: scopes and navigation**

1. Each browser tool requires exactly the scopes in the built-in map, at the gateway and on the device; a token missing any one is refused, naming it.
2. Negative: `file:`, `javascript:`, `data:`, `chrome:`, `view-source:` and external protocol URLs are refused before the call.
3. Negative: a page on an allowed site that redirects (HTTP 30x, meta refresh, JavaScript) to a disallowed site loads nothing from it.
4. Negative: `window.open` and `target=_blank` to a disallowed site load nothing from it.
5. Negative: `localhost`, `127.0.0.1`, `[::1]`, the device's LAN address, `169.254.169.254`, and a hostname that resolves to any of them are refused, including after a DNS answer changes between checks.
6. Negative: the ContextBridge gateway, dashboard and consent pages are refused even when listed in `allowed_sites` and with `allow_private_networks: true`.
7. Negative: a WebSocket or service-worker fetch to a disallowed host is refused.
8. Negative: a tool added by a newer Playwright MCP release, not in the built-in map, is not offered.

**B4: sensitive content**

1. Screenshot, snapshot and text calls on a `sensitive_sites` page return the placeholder; so does a page on an allowed site that embeds a frame from a sensitive site.
2. Password field values never appear in any snapshot.
3. Negative: a page that sets its title or prints a URL claiming to be non-sensitive is still treated as sensitive when the proxy saw a sensitive host.
4. Negative: `capture_screen`, `list_windows`, `get_ui_elements` and every desktop input tool cannot see or act on a governed instance's window, at application and whole-desktop level.
5. Negative: an everyday browser listed at application level is refused unless `allow_browser_applications: true`.
6. Audit records contain no path, query, page text or image.

**B5: approvals and handoff**

1. Each operation in the approvals table prompts the owner and proceeds only on approval.
2. Negative: a denied or timed-out approval leaves no downloaded file outside quarantine and submits nothing.
3. Negative: an upload naming a path outside the principal's quarantine is refused without reading it.
4. Negative: during handoff every client call is refused with `handed_off`; the client cannot resume.
5. Negative: local input during client control switches to `handed_off`.
6. Resumption by the owner invalidates earlier element references.

**B6: backends**

1. With `backend: process`, behaviour equals B5.
2. Negative: a misconfigured backend disables only its server; the agent and other servers run.
3. Negative: with `container`, the instance cannot reach any host except through the proxy, and cannot read the agent's files.
4. Negative: removing every optional dependency leaves ContextBridge's tests passing (independent deployability).

**B7: multi-client acceptance**

1. ChatGPT, Claude and a client through OmniLink each run a scripted browsing task on the same device at once, with no state crossing between them.
2. Revoking one mid-task stops only that one.
3. OmniLink refusing a call has no effect on ContextBridge's state; ContextBridge refusing a call cannot be overridden through OmniLink.
4. Runs on Thanatos (Windows) and one Linux device, with production enablement only after owner sign-off.

## Out of scope

- An autonomous browsing agent, task planning, or any LLM call from ContextBridge.
- Anti-bot evasion, CAPTCHA solving, fingerprint changes.
- Driving the person's everyday browser profile or its saved passwords.
- Credential injection from any vault (see [Optional execution backends](#optional-execution-backends-proposed)).
- Recording, video or continuous streaming of browser sessions.
- Partial redaction inside a screenshot (B4 replaces the whole image).

## Open questions

1. **Isolation model:** process per principal (A) as built-in, container or microVM (C) as optional, context per principal (B) not used. Agree?
2. **Generic federation:** add `isolation: device | principal` to all federated servers (recommended), or keep it browser-only?
3. **`browser:act` without `computer:execute`** when governance is on (recommended), or keep `computer:execute` for every browser action?
4. **Sub-principals:** honour an agent identifier sent by a trusted gateway such as OmniLink, or require one OAuth client per isolated agent (recommended)?
5. **Network enforcement for B3:** a loopback proxy with launch flags (recommended for B3), or require OS-level egress control from B3 onwards?
6. **Question 6 resolution:** governed instances hidden from all desktop tools, and everyday browsers refused at application level unless the owner opts in (recommended)?
7. **Persistent profiles:** allowed at all (with `browser:profile` and approval), or ephemeral only until B7?
8. **Defaults:** `max_instances` 4, `idle_seconds` 900, `handoff_seconds` 1800?
9. **First test device for B1:** a non-production Linux machine (recommended), Friday, or Thanatos?
