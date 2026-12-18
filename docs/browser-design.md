# Browser interaction (design)

Status: **design for review, revision 2.1.** Documentation only. Revision 1 was reviewed on PR #151; the architectural direction was accepted and ten revisions were requested (B0-01 to B0-10). Revision 2 addressed them, recorded decisions on revision 1's nine open questions, and narrowed several claims revision 1 made too broadly. Revision 2.1 applies the review of revision 2: taint reset is owner-only, `handoff_sites` no longer allow observation before handoff, and open questions O1 to O5 are decided.

This document authorizes nothing: no implementation, no B1 qualification, no Playwright on any device, no change to configuration or grants. Each phase below needs its own explicit authorization and a recorded qualification result.

Every statement is marked:

- **[Verified]**: what the repository does today, with its file and symbol (as of `f35cf35`).
- **[Proposed]**: new design in this document.
- **[Decided]**: a proposal the review settled (see [Decision record](#decision-record)).
- **[Open]**: still to be decided (see [Remaining open questions](#remaining-open-questions-limitations-and-blockers)).
- **[Unverified]**: a statement about Playwright, Playwright MCP or a browser that has not been checked against a pinned release. B1 checks each one. Nothing marked [Unverified] is a guarantee.

## Contents

1. [Goal and two layers](#goal-and-two-layers)
2. [Architectural invariants](#architectural-invariants)
3. [What exists today](#what-exists-today)
4. [Gaps](#gaps)
5. [Isolation guarantees](#isolation-guarantees) (B0-01)
6. [Layer 1: principal-isolated federation](#layer-1-principal-isolated-federation) (B0-04, B0-05)
7. [Layer 2: browser governance](#layer-2-browser-governance)
   - [Scopes](#scopes)
   - [Network policy](#network-policy) (B0-02)
   - [Consequential actions and submissions](#consequential-actions-and-submissions) (B0-03)
   - [Sensitive content](#sensitive-content) (B0-08)
   - [Approvals](#approvals) (B0-07)
   - [Human handoff](#human-handoff) (B0-10)
   - [Profiles and session lifecycle](#profiles-and-session-lifecycle) (B0-09)
8. [Cross-capability isolation and phase 2 question 6](#cross-capability-isolation-and-phase-2-question-6) (B0-06)
9. [Optional execution backends](#optional-execution-backends)
10. [Threat model and control matrix](#threat-model-and-control-matrix)
11. [Phases, dependencies and qualification gates](#phases-dependencies-and-qualification-gates)
12. [Decision record](#decision-record)
13. [Review-resolution matrix](#review-resolution-matrix)
14. [Remaining open questions, limitations and blockers](#remaining-open-questions-limitations-and-blockers)
15. [Out of scope](#out-of-scope)

## Goal and two layers

Let an AI client use a web browser on a device when the device's owner allows it, with each client in its own browser state, and with what it can reach, read and do set by the owner and enforced by ContextBridge.

The design has two layers that ship separately:

| Layer | Responsibility | Browser-specific |
|---|---|---|
| **1. Principal-isolated MCP federation** | Caller identity on the wire, one server instance per principal, instance lifecycle, state separation, multi-scope authorization of federated tools | No: any stateful MCP server can use it |
| **2. Browser governance** | Browser scopes, network policy, consequential-action rules, content protection, approvals, handoff | Yes |

Layer 1 is useful without layer 2. Layer 2 requires layer 1.

## Architectural invariants

These bind every phase. A phase that cannot meet one stops.

1. **ContextBridge stays independently deployable.** OmniLink ACP, OmniLink Vault, RunnerPool, Podman and Firecracker are optional integrations, never dependencies (consistent with `docs/gateway-federation.md`, "Non-goals and invariants").
2. **ContextBridge authorization is authoritative at its boundary.** OmniLink may refuse more. It cannot allow what ContextBridge refuses, or replace a ContextBridge check.
3. **Reuse MCP federation and Playwright MCP** wherever their capabilities suffice. Where a requirement needs more, this document says so and marks the extra integration.
4. **No autonomous agent reasoning** inside ContextBridge.
5. **No anti-bot evasion.**
6. **No unverified security guarantees.** A guarantee is stated only with the mechanism that enforces it and the phase that qualifies it.
7. **Fail closed.** When a required governance control is unavailable (not supported by the endpoint, not qualified, not configured), the operation it governs is unavailable.

## What exists today

### Milestone 8 MCP federation [Verified]

| Behaviour | Where |
|---|---|
| `mcp_servers` config: `command`, `args`, one `scope` per server, optional `tools` allowlist, `tool_scopes` per tool, `env`, `cwd`, `timeout_seconds`, `startup_seconds` | `computer/federation.py`: `McpServerConfig`, `load_mcp_servers` |
| One stdio process and one `ClientSession` per configured server per device | `federation.py`: `_Server`, `Federation._launch`, `Federation._serve` |
| Start at agent or gateway start; retry with back-off; restart on the next call after an exit | `Federation.start`, `_retry_unstarted`, `_restart` |
| Exposed names `<server>_<tool>`; a tool already carrying the prefix keeps its name | `exposed_name`, `_rebuild` |
| Built-in tool names cannot be taken | `computer/dispatch.py`: `RESERVED_TOOL_NAMES`, `build_federation` |
| Credential-stripped environment | `build_federation` passes `ComputerPolicy.child_env()` (`computer/policy.py`) |
| A federated tool has exactly one scope | `FederatedTool.scope: str`; `remote/hub.py`: `Hub.call` uses `needs = (federated.scope,)`; `computer/authz.py`: `host_authorize(..., federated_scope=...)` uses `(federated_scope,)` |
| The agent advertises only tools whose scope its own ceiling allows | `remote/agent.py`: `Agent._federated_wire` |
| Tool-list changes pushed to gateways that announce `tool_updates` | `Agent._federation_changed`; `remote/protocol.py`: `FEATURE_TOOL_UPDATES` |
| Audit of arguments as size and hash only | `computer/audit.py`: `digest_args`; `Engine._execute_federated` |
| Results passed through unchanged up to 12 MB | `Federation._call`, `MAX_RESULT_BYTES` |
| Tests | `tests/test_federation.py`, `tests/test_scope_enforcement.py` |

### Identity, revocation and in-flight calls [Verified]

- **The gateway knows the caller.** `token_authorizer` (`computer/server.py`) returns `token.client_id`; `CallAudit` (`audit.py`) records it.
- **The device does not.** A `call` carries `request_id`, `tool`, `args` and `scopes` (`protocol.py` docstring; `Hub.call`). `computer/transfer_owners.py`'s docstring: "a device cannot tell callers apart".
- **One precedent for identity on the wire.** For `OWNED_TOOLS` only (`dispatch.py`), the gateway sends `transfer_owner_key(listener, client)` (`audit.py`: an unkeyed SHA-256 of listener and client id), and only to agents announcing `FEATURE_TRANSFER_OWNER` (`protocol.py`).
- **The device trusts the gateway's assertion of what the caller holds** and checks it against its own ceiling (`host_authorize` docstring; trust boundary in `docs/phase-1-system-admin-design.md`). The connection is mutually authenticated: device key challenge (`protocol.py`, `hello`/`challenge`/`auth`) over TLS (`remote/tls.py`).
- **Static-token callers are one principal.** `StaticTokenVerifier({token: {"client_id": CLIENT_ID, ...}})` (`server.py`).
- **Revocation is per grant or per client.** `OAuthStore.revoke_grant` and `revoke_client` ("revoke every grant a client holds and forget the client") in `oauth/store.py`; `revoke_token` in `oauth/provider.py`. Tokens are looked up on each request (`load_access_token`), so a revoked token fails its next call.
- **Revocation does not stop a call already running.** The agent runs a call with `asyncio.to_thread(self.engine.execute, ...)` (`agent.py`) and, if the gateway has gone, logs `result_undelivered`. Nothing cancels the work.
- **Client ids** reach `register_client` (`oauth/provider.py`) already set by the MCP SDK. [Unverified] whether they are random per registration.
- **The owner dashboard** requires the passphrase and an authenticator code (`oauth/dashboard.py` module docstring, `verify_owner`).

### Related decisions [Verified]

- Phase 2 (`docs/phase-2-desktop-design.md`): two-level desktop scopes; principle 1 "acting on the desktop is executing"; sensitive windows (principle 5); approval prompts as milestone 2.5, designed but not implemented (no approval code in `src/`); open question 6 on browsers.
- `BUILTIN_SENSITIVE_TITLES = ("contextbridge",)` in `computer/capture.py`.
- Windows default-denied paths include browser secrets (`WINDOWS_DEFAULT_DENY`, `policy.py`).

## Gaps

| # | Gap | Evidence | Addressed in |
|---|---|---|---|
| G1 | One server process shared by every caller on a device | `Federation._servers`; `Federation.call(name, arguments)` | Layer 1, B2 |
| G2 | The device cannot tell callers apart | `call` message; `transfer_owners.py` | Layer 1, B2 |
| G3 | One scope per federated tool | `FederatedTool.scope`; `Hub.call`; `host_authorize` | Layer 1, B2 |
| G4 | No network policy ContextBridge enforces | no URL or network handling in `federation.py` | B3 |
| G5 | Results not inspected | `Federation._call` returns `result.content` unchanged | B4 |
| G6 | No approvals, no handoff | no approval code in `src/` | B5 (with phase 2 milestone 2.5) |
| G7 | Browser tools that reach outside the browser (file upload, script evaluation) [Unverified for Playwright MCP] | `tools` allowlist exists to withhold them (`McpServerConfig.tools`) | B1 withholds; B5 governs |
| G8 | Other capabilities on the same device can reach a governed browser | phase 2 question 6; same OS account | Cross-capability section |
| G9 | Revocation does not stop running work | `asyncio.to_thread(self.engine.execute, ...)`, `result_undelivered` | Layer 1, B2 |

## Isolation guarantees

(B0-01.) Three kinds of isolation, never to be conflated:

| Kind | Meaning | Mechanism |
|---|---|---|
| **State isolation** | Separate cookies, storage, tabs, history and profile per principal | Separate profile directory per instance |
| **Process isolation** | Separate MCP server and browser processes per principal; one crashing or hanging does not affect another | Separate process tree per instance |
| **Security isolation** | One principal's instance cannot read another's files, memory or network, nor the agent's, even if the browser or server is compromised | An enforced boundary: separate OS account with filesystem permissions, network namespace or firewall rules, container, or microVM |

What each backend gives [Proposed]:

| Backend | State | Process | Security | Threat it handles | Threat it does not |
|---|---|---|---|---|---|
| `process` (built in) | Yes | Yes | **No** | A well-behaved client seeing another client's session through shared browser state | A compromised browser or server; any code running as the agent's account (it can read every profile, attach to every process, open any connection the account can) |
| `process` with a dedicated OS account per instance (built in, needs one-time owner setup) | Yes | Yes | Partial: filesystem by OS permissions; network only with OS egress rules for that account | Most cross-principal file access | Kernel or OS escalation; shared display server on Linux X11 [Unverified] |
| `container` (optional) | Yes | Yes | Yes, to the runtime's strength | Filesystem and network escape to the host | Container escape; shared kernel |
| `external` (optional, for example microVMs) | Yes | Yes | Yes, to the backend's strength | As container, plus kernel separation for microVMs | Whatever the backend does not claim |

[Decided] B2 delivers state and process isolation only. Documentation, the dashboard and `list_devices` must say "state and process isolation, not a security boundary" for the `process` backend. No document may describe separate processes under one OS account as a security boundary.

## Layer 1: principal-isolated federation

### Configuration [Proposed]

Per `mcp_servers` entry, generic:

```yaml
mcp_servers:
  browser:
    command: npx
    args: ["-y", "@playwright/mcp@<exact version>"]   # exact version and flags fixed by B1
    isolation: principal        # device (default: today's behaviour) | principal
    idle_seconds: 900           # provisional (decision 8)
    max_instances: 4            # provisional (decision 8)
    max_concurrent: 4
    persistence: ephemeral      # the only value allowed until separately authorized (decision 7)
    instance_args: ["--user-data-dir", "{profile_dir}"]   # {profile_dir} is the only substitution
    backend: process            # process | container | external
```

`isolation: device` keeps today's behaviour exactly, so no existing config changes.

### Principal identity and trust boundary (B0-04) [Proposed]

**Who derives it.** Only the gateway. The principal key is computed from the authenticated token the gateway itself verified, never from anything the client sends:

`principal = H(listener, client_id, registration_id)`

- `listener` and `client_id` as in `transfer_owner_key` today.
- `registration_id`: a value ContextBridge stores at registration (for example its own random nonce saved with the client in `OAuthStore`), so a client deleted with `revoke_client` and registered again gets a new principal even if the SDK reused the id [Unverified whether it can].
- `H` is SHA-256 over a canonical encoding, as `transfer_owner_key` does. It needs no secret: the device cannot forge calls (the connection is authenticated), and the key only names a namespace.

**Session binding.** An instance belongs to `(principal, grant_id)`. A call made under a different grant of the same client gets a different instance. A fresh consent never inherits browser state from an earlier one.

**Namespace.** Instance state lives under `<agent state>/federation/<server>/<principal>/<grant hash>/`, created by ContextBridge with owner-only permissions. Neither part comes from a client string, so no path can be injected.

**Not trusted:** any agent or sub-principal identifier from a client or from an upstream gateway such as OmniLink [Decided, decision 4]. Agents that need separate state use separate OAuth clients.

**Wire.** Feature pair `principal_v1` in `GATEWAY_FEATURES` and `AGENT_FEATURES` (`protocol.py`), following `FEATURE_TRANSFER_OWNER`:

- The gateway adds `principal` and `grant` (opaque hashes) to every call for a tool from a principal-isolated server.
- The agent advertises principal-isolated tools only to a gateway whose `welcome` lists `principal_v1`; otherwise it withholds them.
- The agent refuses such a call with a missing or malformed `principal` or `grant`.
- The local device gets the same values through `bind_call` / `CallAudit` instead of the wire.

### Lifecycle [Proposed]

| Event | Behaviour |
|---|---|
| First call for `(principal, grant)` | Create the namespace, start the instance, list its tools, run the call. |
| Later calls | Routed to that instance only. Calls to one instance are serialized; different instances run in parallel up to `max_concurrent`. |
| Idle for `idle_seconds` | Instance stopped; ephemeral state deleted. |
| `max_instances` reached | New `(principal, grant)` refused with a clear error. Idle instances are stopped first; an active one is never evicted. |
| Instance crash | Restarted on that principal's next call (as `Federation._restart`); state of other instances untouched. Open pages are lost. |
| Agent or gateway restart | All instances stop. Ephemeral state is deleted at shutdown, and at the next start if shutdown was not clean. Nothing is restored automatically. |

### Revocation, disconnect and policy sync (B0-04, G9) [Proposed]

**Token invalidation is not termination.** Revoking a token stops new calls at the gateway (verified behaviour). Running work must be stopped separately:

| Event | Gateway | Device |
|---|---|---|
| **Grant revoked** (`revoke_grant`) | Refuses further calls under that grant; sends `instance_revoked {principal, grant}` to every connected device holding instances for it | Kills that instance's process tree (cancelling any running call, which reports `cancelled`), cancels its pending approvals, deletes its state. Other grants of the same client are untouched. |
| **Client revoked or deleted** (`revoke_client`) | As above, for every grant, plus `principal_revoked {principal}` | Every instance of the principal stopped and deleted. |
| **Device offline during revocation** | Keeps a list of revoked `(principal, grant)` pairs until each device has acknowledged it | On reconnect, applies the list (received in `welcome`) before accepting any call. |
| **Gateway disconnects** | n/a | Running calls on principal-isolated instances are cancelled (not left to finish, unlike built-in tools today); instances are **suspended**: no calls, processes kept until `idle_seconds`. |
| **Reconnect** | Sends revocation list and its feature set in `welcome` | Applies revocations, re-reads its own browser policy and recomputes `policy_revision` (a hash of the device's browser policy); only then accepts calls. Approvals bound to an earlier revision are void. |
| **Client re-registers after deletion** | New `registration_id`, so a new principal | Nothing from the old principal survives (it was deleted on revocation). |

### Multi-scope federated tools (B0-05) [Proposed]

- `tool_scopes` values may be a list; all are required. `FederatedTool` carries a tuple.
- New feature `federated_scopes_v1`. The agent advertises a tool whose requirement is more than one scope **only** to a gateway announcing it. To an older gateway it withholds the tool entirely: never a reduced single-scope form.
- An agent that receives a call for such a tool from a gateway without the feature refuses it (defence in depth; the gateway should not have the tool listed).
- Single-scope tools are sent exactly as today, to every gateway. Legacy federation is unchanged.
- `Hub.call` and `host_authorize` check the full tuple.

## Layer 2: browser governance

Enabled by `governance: browser` on a principal-isolated server. With governance on, the tool-to-scope map is built in, config cannot weaken it, and any tool the map does not know (for example one added by a newer Playwright MCP) is withheld.

### Scopes

[Proposed; decision 3 applied.] Added to `ALL_SCOPES` (`computer/scopes.py`) with their first tool, never to `LEGACY_SCOPES`.

| Scope | Allows | Also requires |
|---|---|---|
| `browser:observe` | Snapshot, screenshot, page text, tab list | — |
| `browser:act` | Navigate within policy, click, type, select, keys, tabs, back, dialogs, handoff request | `computer:execute` **until B7 qualifies the governance boundary** [Decided]; dropping it later is a separate decision |
| `browser:transfer` | Downloads into quarantine; uploads from quarantine | `browser:act`, and the approval flow |
| `browser:script` | Run JavaScript in a page | `browser:act` + `computer:execute`; approval each call; withheld until B5 |
| `browser:profile` | Persistent profile | Not offered (decision 7) |

### Network policy

(B0-02.) Revision 1 treated a forward proxy as the enforcement point. Revision 2 separates three things:

| Level | What it controls | What it can see | Enforced by | Status |
|---|---|---|---|---|
| **N1. Destination policy** | Which hosts and ports an instance may connect to | For HTTPS: the host in `CONNECT` (and SNI). **Not** the path, method, headers, form data or body | Per-instance forward proxy on loopback, with its own DNS resolution | [Proposed] B3 |
| **N2. Egress enforcement** | That the instance has **no route except N1**, whatever the browser does | Connections | The OS: per-account firewall rules (nftables `owner` match on Linux; Windows Filtering Platform / firewall rules for a dedicated account or AppContainer [Unverified]), a network namespace, a container network, or a microVM | [Proposed] gate B3-E |
| **N3. In-browser request governance** | Which requests a page may make, by method, URL path, frame | Full request inside the browser | Browser integration (Playwright request routing or an extension) | [Unverified]; not available through unmodified Playwright MCP as far as known; see next section |

Rules:

- **Launch flags are not enforcement.** Proxy flags, disabling QUIC and similar settings route a well-behaved browser through N1. They do not stop a compromised renderer or a browser feature that ignores the proxy from connecting directly. Without N2, the network policy is a configuration, not a boundary.
- **[Decided] No security claim without N2.** An instance without a qualified N2 mechanism runs in **qualification mode** only: allowed on disposable test environments with synthetic data, refused (fail closed) where the device policy says `environment: production`.
- **Path-based rules are N3, not N1.** Revision 1's `submissions_need_approval` with URL paths cannot be enforced by an HTTPS forward proxy and is withdrawn from N1. A TLS-intercepting proxy would see paths and methods, but still could not tell agent-initiated from page-initiated requests (see below), and would see every request body, including credentials typed during handoff. It is **not authorized** in this architecture [Decided, O3].

Destination rules [Proposed], enforced at N1 and backstopped by N2:

| Case | Rule |
|---|---|
| Allowed hosts | `allowed_sites` (scheme and host patterns). Empty list: every navigation refused. |
| Before the call | A navigation argument is parsed; only `https:` (and `http:` if `allow_http`) accepted. `file:`, `data:`, `javascript:`, `chrome:`, `about:` other than `about:blank`, `view-source:`, `devtools:` and external protocol handlers refused. |
| Redirects, new tabs, pop-ups, prefetch, service workers, WebSockets | Each is a new connection through N1 and checked independently. N1 cannot tell which tab made it (see [Sensitive content](#sensitive-content)). |
| DNS rebinding | N1 resolves the name, refuses private and special-purpose answers unless `allow_private_networks`, and connects to the checked address. |
| Always refused | Loopback and the device's own addresses (unless `allow_private_networks`), cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`), and **every ContextBridge gateway, dashboard, consent and activation endpoint regardless of policy**. |
| Browser control channel | The instance must use a pipe, not a TCP remote-debugging port, between server and browser [Unverified]; a TCP port would be reachable by any local process. |
| Audit | Refusals recorded with scheme and host only. |

### Consequential actions and submissions

(B0-03.) Revision 1 implied every sensitive submission could be intercepted and approved. It cannot. Revision 2 states what each mechanism can and cannot guarantee.

**The problem.** After one agent action (a click), a page can send any number of requests by itself: form posts, `fetch()`, `navigator.sendBeacon`, WebSocket messages, timers, service workers. A tool-call boundary sees the click, not those requests. HTTP method is not a reliable signal: a `GET` can place an order or confirm a link, and a `POST` can be a search.

**What is achievable, by mechanism:**

| Mechanism | Guarantee | Available through unmodified Playwright MCP |
|---|---|---|
| Tool-call gating (the governance layer refuses or approves an action tool before it runs) | The agent's own action does not start without approval | Yes |
| N1 destination policy | No connection to a host outside `allowed_sites` (with N2: as a boundary) | Yes, by launch configuration [Unverified flags] |
| N3 per-request interception (method, URL, frame) | Requests the browser routes through interception can be held or refused | **No** as far as known [Unverified]; needs additional integration (a Playwright MCP extension or fork, or a browser extension; TLS interception is not authorized, O3) |
| Distinguishing agent-initiated from page-initiated requests | **Not achievable in general.** Timing heuristics are not a guarantee | No |

**Design consequence [Proposed]:**

1. Sites are classified by the owner:
   - `allowed_sites`: the agent may act; the owner accepts that actions there may have consequences, as they would for a person using the site.
   - `observe_only_sites`: navigation and observation only; every action tool refused at the tool-call boundary (fail closed) [Decided, O5]. **Limitation:** without N3, requests the page generates by itself are not blocked, and the dashboard says so for any policy that lists such sites. N3, if added later, additionally blocks non-`GET`/`HEAD` requests and WebSocket upgrades, as a mitigation, not a guarantee.
   - `handoff_sites`: sensitive or authentication-related sites (accounts, banking, email, payments). The client may ask to navigate to one, but gets **no observation and no action** there: as soon as N1 records a connection from the instance to a `handoff_sites` host, whichever tab made it, the instance moves to `handoff_pending` and the navigation result carries no page content. Access to protected content happens only in [handoff](#human-handoff), by the person. Every `handoff_sites` host is also treated as a `sensitive_sites` host, so the instance is tainted (see [Sensitive content](#sensitive-content)).
2. **Where an approval boundary cannot be established, the operation is unavailable or requires handoff** (invariant 7). There is no "approve this submission" for page-generated requests.
3. Purchases, payments, account changes, messages sent on the owner's behalf and similar actions belong on `handoff_sites`. The documentation must say that `allowed_sites` means "the agent may cause consequences here".

### Sensitive content

(B0-08.)

**Attribution.** N1 is per instance: it knows that the instance contacted a host, not which tab or frame did. Page titles, URLs in page content or in Playwright MCP's text output are controlled by the page and never used for policy (website content is untrusted data, never authorization or instructions).

**Conservative rule [Proposed]: instance taint.** Once N1 records any connection from an instance to a `sensitive_sites` host, the instance is **tainted**: every observation result is withheld until the **owner** resets it on the authenticated dashboard (all pages closed and the ephemeral profile recreated) [Decided, O2]. The client cannot reset, clear or work around the taint: closing tabs, navigating away or calling any tool leaves it in place. The client may only ask the owner, by a `browser_request_reset` call that raises a dashboard notice. The taint is recorded against `(principal, grant)` by the governance layer, not held in the browser, so a crash, idle stop or restart of the instance does not clear it. Frame-level attribution would allow finer rules but needs N3 integration [Unverified]; until then the rule is per instance.

**Every result channel:**

| Channel | Untainted instance | Tainted instance |
|---|---|---|
| Screenshot | Returned | Placeholder image stating why |
| Accessibility snapshot, page text, extracted content | Returned, with password-field values and fields marked one-time-code or card-number replaced by `[redacted]` where the governance layer can identify them [Unverified that snapshots carry values] | Withheld |
| Console output | Withheld unless the tool map allows it explicitly | Withheld |
| Network request lists | Withheld (contain URLs with tokens) | Withheld |
| Structured results | Passed only for tools in the built-in map, filtered by field | Withheld |
| Errors from the server | Replaced by a generic error with a category; the raw text (which may quote page content) is not returned | Same |
| Generated artifacts (saved screenshots, PDFs, traces, downloads) | Written only inside the instance namespace; never returned by path; traces and video off | Same, and deleted on reset |
| Audit records | Size and hash of arguments (`digest_args`, unchanged); scheme and host for navigation; never results | Same |

Content returned to the client is marked as untrusted website content in the tool result, so clients can treat it as data.

### Approvals

(B0-07.) Reuses phase 2 milestone 2.5's approval infrastructure (designed, not built). Browser governance adds operation kinds, not a second mechanism.

**What needs approval [Proposed]:** download release from quarantine, upload from quarantine, `browser:script` calls, and (when authorized in future) first use of a persistent profile. Page-generated submissions are not approvable (see above).

**Binding.** An approval is a single-use record:

| Field | Purpose |
|---|---|
| `approval_id` | Random, unguessable |
| `principal`, `grant`, `device`, `instance` | Who and where |
| `operation` | Kind (`download`, `upload`, `script`) |
| `operation_digest` | Exactly what: for a download, file name, size and SHA-256 of the quarantined file; for an upload, the same for the file and the target host; for a script, SHA-256 of the script text and the target host |
| `policy_revision` | The device's browser policy hash when requested |
| `expires_at` | 120 s [Decided, O4]; a later per-device setting may change it, never above 600 s |

**Rules:**

- Consumed atomically on use; a second use is refused (no replay).
- The governance layer re-computes the digest at execution and refuses on any difference. An approval never authorizes a materially different operation.
- Void on: expiry, refusal, client cancellation, instance stop or revocation, handoff start, policy revision change, gateway disconnect.
- Concurrent requests are independent records; at most 4 pending per principal [Proposed]; more are refused.
- **What the owner sees:** client name, device, operation, host, and for files the name, size and type. Never page content, screenshots or script text by default; script text can be expanded on the authenticated dashboard by explicit choice.
- Approvals are given only on the authenticated dashboard (passphrase and authenticator, as today).

### Human handoff

(B0-10.) An explicit state machine per instance [Proposed]:

```
active ──request_handoff──► handoff_pending ──owner accepts──► handed_off ──owner resumes──► active
  │                              │                                 │
  └─local input detected─────────┴──────────────►  handed_off      └─timeout──► stopped
```

| Transition | Effect |
|---|---|
| `active → handoff_pending` | Client calls `browser_request_handoff` with a short reason (needs `browser:act`). Requires a headed instance in an interactive session; otherwise refused. Any running call is cancelled. Pending approvals are void. |
| `active → handoff_pending` (automatic) | N1 records a connection to a `handoff_sites` host. Same effects as above; the client receives no page content. On a headless instance, or with no interactive session, handoff is impossible: the connection is refused at N1 instead, and the instance is tainted. |
| `→ handed_off` | Owner accepts on the dashboard, or the person at the computer starts using the window (local input is detected and taken as acceptance). From here every client call to the instance is refused with `handed_off`, not queued. The client holds no authority to act. |
| During `handed_off` | The person acts; N1 and N2 still apply (the person is inside a governed instance, not their own browser). Observation by the client is also refused, so the person's sign-in and account content are not watched. |
| `handed_off → active` | Only the owner, authenticated on the dashboard. A control on the browser window alone is not enough, because the window is not an authenticated channel. All element references, snapshots and pending approvals from before the handoff are invalid. The instance stays tainted after resumption whenever it has touched a `sensitive_sites` or `handoff_sites` host, so the client still cannot observe; the owner may instead choose **resume and reset**, which closes every page and recreates the ephemeral profile before the client continues (signed-in state is then gone, by design). The client never regains observation of protected content without that owner decision. |
| Timeout | After `handoff_seconds` (provisional 1800) the instance stops and its ephemeral state is deleted. |
| Revocation during handoff | As any revocation: instance stopped and deleted. |

Exclusive control: while `active`, a visible banner says a client is in control; while `handed_off`, the client cannot act or observe.

Audit: `handoff_requested`, `handoff_accepted` (dashboard or local input), `handoff_resumed` (by whom), `handoff_expired`.

### Profiles and session lifecycle

(B0-09.)

- **[Decided] Ephemeral only** through qualification and until separately authorized. Each instance start creates a fresh profile in its namespace; stopping deletes it.
- **Deletion is not secure erasure.** Deleting files does not guarantee the data is unrecoverable (journaling filesystems, SSD wear levelling, backups, swap). The design claims removal from ContextBridge's view, not erasure. Full-disk encryption on the device is the owner's mitigation and is recommended in the deployment notes.
- Profile directories are owner-only (0700, or an owner-only ACL on Windows) and added to the host policy's denied paths so ContextBridge's own file tools cannot read them.
- **Persistent profiles (future, not authorized).** If later proposed, they need: an owner-chosen retention period; deletion on grant or client revocation; ownership by `(principal, grant, device)` and never transferable; a statement that browser cookie encryption (OS keychain or DPAPI) protects against other OS accounts, not against code running as the same account [Unverified detail per browser]; and first-use approval.

## Cross-capability isolation and phase 2 question 6

(B0-06.) Hiding windows is not isolation. A governed browser on a device shares that device with every other capability ContextBridge offers.

**Interactions [Proposed analysis]:**

| Capability | How it could reach a governed instance | Control with `process` backend | Control with security isolation |
|---|---|---|---|
| Whole-desktop capture (`desktop:capture`) | Full-screen pixels include the browser window | Governed windows blanked by geometry before encoding, as phase 2 blanks sensitive windows; refuse capture entirely while a governed instance is tainted and visible [Proposed] | Instance has no window on the host display (headless, or its own display in the container) |
| Desktop input by coordinates or keys (`desktop:act`) | Click or type into the window | Phase 2's foreground and point checks refuse input when the target or foreground is a governed window; `focus_window` refuses it | No host window to target |
| Filesystem (`computer:read`/`write`) | Read profiles, cookies, downloads | Namespace added to denied paths | Namespace not on the host filesystem, or owned by another account |
| Commands (`computer:execute`) | Run code as the agent's account: read any profile, attach to processes, open direct connections | **Not controllable** | Different account, container or VM |
| Process tools (`computer:process`, `list_processes`) | See command lines, kill instances | Instance processes hidden from `list_processes` output for other principals and refused by `kill_process` [Proposed]; a `computer:execute` caller can still reach them | Not visible to the host |

**Trust assumption [Decided wording]:** with the `process` backend, any client holding `computer:execute` on the device is trusted with every browser principal's state on that device. The dashboard shows this on the device page whenever a governed server and a `computer:execute` grant coexist.

**Deployment restriction [Proposed]:** a device whose browser principals do not all trust each other's `computer:execute` holders must use a backend that provides security isolation. Otherwise governance on that device is qualification-only.

**Phase 2 question 6 [Decided, subject to B4 qualification against whole-desktop access]:**

1. Governed instances are hidden from and refuse every desktop tool at both levels, using the controls in the table. "Hidden" is qualified by tests against whole-desktop capture and coordinate input, not assumed.
2. Everyday browsers (`chrome`, `msedge`, `firefox`, `brave`, `chromium` and similar) join phase 2's built-in application-level refusal list. An owner may allow one with `allow_browser_applications: true`; the consent screen and dashboard then warn that browser governance does not apply to it.
3. Whole-desktop access can still use everyday browsers, as any program.

Phase 2's design should be updated to point here once B0 is approved.

## Optional execution backends

[Proposed]

| Backend | Adds | Dependency | Used when |
|---|---|---|---|
| `process` | State and process isolation | None | Default |
| `process` + dedicated OS account | Filesystem separation; N2 by OS firewall rules for that account | Owner runs a one-time, reviewed setup script that creates the account and rules (an OS feature, not an external runtime); the agent never holds administrator rights and never runs it [Decided, O1] | B3-E on hosts without containers |
| `container` | Security isolation to the runtime's strength; N2 by container network with only N1 reachable | A container runtime, only on hosts that configure it | B3-E, B6 |
| `external` | Delegates instance start/stop/delete and an MCP endpoint to an outside service (for example RunnerPool) | That service, only when configured | B6 |

- A missing or failing backend disables only its server, at start, with a clear reason. The agent and other servers run.
- Every backend leaves authorization, principal keys, network policy decisions, approvals and audit in ContextBridge. A backend never decides policy.
- No backend receives credentials from OmniLink Vault or elsewhere. Sign-ins happen in handoff.

## Threat model and control matrix

| # | Threat | Control | Phase | Guarantee level |
|---|---|---|---|---|
| T1 | Client reads or acts in another client's browser state | Principal-isolated instances bound to `(principal, grant)` | B2 | State and process isolation |
| T2 | Compromised browser or server reads another principal's data | Security-isolating backend | B3-E / B6 | Only with that backend |
| T3 | Client reaches loopback, LAN, metadata or ContextBridge UI | N1 always-refused hosts | B3 | Boundary only with N2 |
| T4 | Redirect, pop-up or service worker reaches a disallowed host | N1 per connection | B3 | Boundary only with N2 |
| T5 | DNS rebinding | N1 resolves and pins | B3 | Boundary only with N2 |
| T6 | Browser connects directly, ignoring the proxy | N2 OS egress enforcement | B3-E | Qualified per mechanism |
| T7 | Page generates a consequential request after an agent action | Site classes; handoff for consequential sites | B3, B5 | Tool boundary only; page requests not governed (stated limitation) |
| T8 | Client reads a sensitive page | Instance taint, all result channels | B4 | Per instance, conservative |
| T9 | Page content steers policy (forged title or URL) | Policy uses N1 observations only | B3, B4 | Design rule |
| T10 | Download executed or file exfiltrated by upload | Quarantine; digest-bound single-use approval; upload only from quarantine | B5 | Tool boundary |
| T11 | Approval replayed or reused for a different operation | Single use, digest recheck, voiding rules | B5 | Design rule, tested |
| T12 | Revoked client's operation keeps running | `instance_revoked`/`principal_revoked`; process tree killed | B2 | Tested |
| T13 | Stale state after gateway disconnect | Calls cancelled, instances suspended, sync before new calls | B2 | Tested |
| T14 | Older gateway authorizes a multi-scope tool with one scope | Tool withheld without `federated_scopes_v1` | B2 | Tested |
| T15 | Desktop tools read or drive a governed window | Blanking, input refusal, process-tool filtering | B4 | Qualified against whole-desktop |
| T16 | `computer:execute` holder reads browser state | Not controllable with `process` backend; stated trust assumption; isolating backend | B4 (disclosure), B6 | Only with isolating backend |
| T17 | Agent signs in with held credentials | Password-field typing refused; sign-in by handoff | B5 | Tool boundary |
| T18 | Client continues acting during handoff | State machine refuses all client calls | B5 | Tested |
| T19 | Profile data survives deletion on disk | Stated limitation; full-disk encryption recommended | B2 | None claimed |
| T20 | New Playwright MCP release adds an ungoverned tool | Built-in tool map; unknown tools withheld | B3 | Tested |
| T21 | Anti-bot evasion requested | Out of scope; handoff | — | Design rule |

## Phases, dependencies and qualification gates

Phase identifiers are kept from revision 1. B3 gains a second gate, B3-E.

**Gate rules [Decided]:**

- Every phase needs explicit authorization before it starts and a recorded qualification result before the next one.
- A partial pass or any failed required test blocks advancement. Retest within the same phase until all required criteria pass.
- Production enablement is prohibited until B7 passes and the owner approves it explicitly.

| Phase | Deliverable | Depends on | Gate |
|---|---|---|---|
| B0 | This design, revision 2 | — | Owner approves B0 |
| B1 | Federated Playwright qualification (no ContextBridge code) | B0 | Qualification report accepted |
| B2 | Layer 1: principal-isolated federation, `principal_v1`, `federated_scopes_v1`, lifecycle, revocation, disconnect handling | B1 | B2 criteria pass on Linux and Windows CI |
| B3 | Browser scopes and tool map, N1 per-instance proxy, site classes; qualification mode only | B2 | B3 criteria pass |
| B3-E | N2 egress enforcement, by at least one mechanism: dedicated OS account with firewall rules (built in), or a `container`/`external` backend from B6 | B3, and B6 if a backend is used | Bypass tests pass for each mechanism claimed |
| B4 | Sensitive content (all channels), cross-capability controls, question 6 | B3 | B4 criteria pass, including whole-desktop bypass tests |
| B5 | Approvals (with phase 2 milestone 2.5), quarantine, handoff | B4 and phase 2 milestone 2.5 | B5 criteria pass |
| B6 | Optional `container` and `external` backends | B2 | B6 criteria pass; built-in mode unchanged |
| B7 | Multi-client acceptance | B5 and B3-E | B7 criteria pass; owner approves production enablement |

**Resolving the B3/B6 dependency.** B3 does not depend on B6. B3-E can be satisfied by the built-in dedicated-account mechanism with no optional runtime, or by a B6 backend where the owner chooses one. B7 needs B3-E passed by at least one mechanism on each device that will be enabled. So no optional runtime becomes mandatory.

### B1: federated Playwright qualification

Remains unauthorized until B0 revision 2 is approved. Environment [Decided]: a disposable, non-production Linux environment with synthetic accounts and test data. No personal browser profiles, production credentials or authenticated production services.

The report must establish:

1. Exact Playwright MCP version, its npm package integrity hash, its dependency tree, and the browser build it uses (provenance).
2. Actual tool list, schemas and annotations; every configuration flag relevant to isolation, profile location, proxy, origins, service workers, headless mode, output directory, and the browser control channel (pipe or port).
3. Browser process and profile lifecycle: what starts, what persists, what is left behind after stop and after a kill.
4. Filesystem and network limitations: files written outside the profile, connections made that bypass a configured proxy (measured with host-level packet capture), behaviour with QUIC and WebSockets.
5. Screenshot, snapshot and artifact behaviour: whether snapshots include field values, where screenshots and downloads are saved, what errors contain.
6. Compatibility with existing federation: tool names under `exposed_name`, schema sizes against `MAX_SCHEMA_BYTES`, result sizes against `MAX_RESULT_BYTES`, timeouts.
7. Resource use and concurrency: memory and CPU per instance, start time, with 1, 2 and 4 instances (input to decision 8).
8. Demonstration of G1 with two clients through today's federation (expected: shared state), as B2's first failing test.
9. A complete inventory of requirements in this document that unmodified Playwright MCP cannot meet, each marked with the integration it would need.

Every [Unverified] item in this document is resolved in the report as confirmed, refuted (with the design change it requires) or not testable.

### Acceptance criteria

Each list: required positive criteria, then negative tests (each must fail closed).

**B2: principal-isolated federation**

1. Two principals on one device get separate instances; a cookie set by one is absent for the other; tab lists differ.
2. Two grants of one client get separate instances.
3. `isolation: device` servers behave exactly as today; existing `tests/test_federation.py` passes unchanged.
4. Idle instances stop after `idle_seconds`; their namespace is gone afterwards.
5. Negative: a principal-isolated call without `principal` or `grant`, or with malformed values, is refused by the device.
6. Negative: a gateway without `principal_v1` is not offered principal-isolated tools, and a call to one is refused.
7. Negative: a multi-scope tool is not offered to a gateway without `federated_scopes_v1`, and a call to it from such a gateway is refused; single-scope tools are still offered.
8. Negative: revoking a grant during a long-running call cancels the call (`cancelled`) and deletes the instance within a bounded time; the same client's other grant is unaffected.
9. Negative: a device offline during revocation applies it on reconnect before serving any call.
10. Negative: after gateway disconnect, a running call is cancelled; on reconnect no call is accepted before revocations and policy revision are processed.
11. Negative: a client deleted and re-registered gets none of the old state.
12. Negative: the `max_instances + 1`th principal is refused; no active instance is evicted.
13. Negative: a crash of one instance does not affect another.

**B3: scopes, tool map, N1**

1. Each tool requires exactly the scopes in the built-in map, at gateway and device; a missing scope is named in the refusal.
2. Negative: `file:`, `javascript:`, `data:`, `chrome:`, `view-source:` and external-protocol navigations are refused before the call.
3. Negative: redirects (30x, meta refresh, script), `window.open`, `target=_blank`, WebSocket and service-worker connections to disallowed hosts make no connection to them (checked at N1 and by packet capture).
4. Negative: loopback, the device's addresses, metadata addresses, and names resolving to them (including a rebinding name) are refused.
5. Negative: ContextBridge gateway, dashboard, consent and activation endpoints are refused even if listed in `allowed_sites` with `allow_private_networks: true`.
6. Negative: action tools on `observe_only_sites` and `handoff_sites` are refused.
7. Negative: a tool not in the built-in map is not offered.
8. Negative: with `environment: production` and no B3-E mechanism, the governed server refuses to start.
9. Negative: a navigation to a `handoff_sites` host returns no page content and moves the instance to `handoff_pending`; so does a redirect, pop-up or subresource connection to one from a page on an allowed site.
10. Negative: with N3 absent, `observe_only_sites` behave fail closed: every action tool there is refused, and the documented limitation (page-generated requests are not blocked) is shown on the dashboard for that policy.

**B3-E: egress enforcement (per mechanism claimed)**

1. A process inside the instance's boundary cannot connect to any host except N1, tested with a deliberately misconfigured browser (no proxy) and a raw socket client run inside the boundary.
2. Negative: direct TCP, UDP (including QUIC) and DNS to outside resolvers fail.
3. Negative: the instance cannot reach the gateway, the dashboard or loopback services directly.

**B4: sensitive content and cross-capability**

1. After any connection to a `sensitive_sites` or `handoff_sites` host, every observation channel in the table returns the placeholder or withholds; an owner reset on the authenticated dashboard clears the taint.
2. Negative: a page that forges its title or prints a non-sensitive URL does not avoid taint.
3. Negative: an untainted page embedding a sensitive frame taints the instance.
4. Negative: server errors are never returned with raw page text.
5. Negative: whole-desktop `capture_screen` shows the governed window blanked; whole-desktop coordinate and keyboard input to it are refused; `focus_window` on it is refused.
6. Negative: another principal's `list_processes` does not show the instance's command lines; `kill_process` on them is refused.
7. Negative: file tools cannot read any instance namespace.
8. Negative: an everyday browser at application level is refused unless `allow_browser_applications: true`.
9. The dashboard shows the `computer:execute` trust warning when the condition holds.
10. Negative: the client cannot clear a taint: closing all tabs, navigating to an allowed site, letting the instance stop on idle timeout, or calling `browser_request_reset` leaves observation withheld until the owner resets.
11. Negative: a taint survives a crash, a deliberate crash induced by a page, an idle stop and an agent restart: it is recorded against `(principal, grant)`, not held in the browser, so only the owner's reset clears it.

**B5: approvals, quarantine, handoff**

1. Each approvable operation proceeds only after an owner approval on the authenticated dashboard.
2. Negative: reusing a consumed approval is refused.
3. Negative: a file changed in quarantine after approval (different digest) is refused.
4. Negative: approvals are void after expiry, policy revision change, handoff start, instance stop, revocation and gateway disconnect.
5. Negative: an upload naming any path outside the principal's quarantine is refused without reading the path.
6. Negative: during `handoff_pending` and `handed_off`, every client call (act and observe) is refused with `handed_off`.
7. Negative: the client cannot resume; resuming needs the authenticated dashboard; element references from before handoff are refused afterwards.
8. Negative: local input while `active` moves the instance to `handed_off`.
9. Negative: typing into a password field is refused.
10. Negative: after the owner resumes a handoff on a `handoff_sites` host without reset, every client observation call is still withheld; after **resume and reset**, no page or signed-in state from the handoff remains.
11. Negative: an approval request older than 120 s is refused; a configured expiry above 600 s is a policy error.

**B6: backends**

1. With `backend: process`, behaviour equals B5.
2. Negative: a missing or misconfigured backend disables only its server.
3. Negative: inside `container`, the instance cannot read host files outside its namespace.
4. Negative: removing every optional dependency leaves the full test suite passing (independent deployability).

**B7: multi-client acceptance**

1. Three clients (for example ChatGPT, Claude and one through OmniLink) run scripted tasks on one device concurrently, with no state crossing.
2. Revoking one mid-task stops only that one.
3. OmniLink refusing a call does not change ContextBridge state; ContextBridge refusing a call cannot be overridden through OmniLink.
4. Runs on one Linux and one Windows device with B3-E mechanisms qualified on each.
5. Owner explicitly approves production enablement, per device.

## Decision record

The review's decisions on revision 1's nine open questions:

| # | Question | Decision | Where applied |
|---|---|---|---|
| 1 | Isolation model | Process per principal built in; containers and microVMs as optional backends; no shared browser contexts initially | [Isolation guarantees](#isolation-guarantees), [Optional execution backends](#optional-execution-backends) |
| 2 | Generic federation | Principal isolation is a general federation capability | [Layer 1](#layer-1-principal-isolated-federation) |
| 3 | Browser action scope | Separate `browser:act`; keep `computer:execute` until the governance boundary is qualified | [Scopes](#scopes) |
| 4 | Sub-principals | Separate OAuth clients required; no externally supplied agent identifiers trusted | [Principal identity](#principal-identity-and-trust-boundary-b0-04-proposed) |
| 5 | Network enforcement | OS-level egress control required before any security claim; proxy-only is qualification-only | [Network policy](#network-policy), B3-E |
| 6 | Phase 2 question 6 | Proposed resolution accepted, subject to qualification against whole-desktop access | [Cross-capability isolation](#cross-capability-isolation-and-phase-2-question-6) |
| 7 | Persistent profiles | Ephemeral only through qualification; persistent profiles need separate authorization | [Profiles](#profiles-and-session-lifecycle) |
| 8 | Defaults | 4 instances, 900 s idle, 1800 s handoff, provisionally; benchmarked in B1 before final | [Configuration](#configuration-proposed), B1 item 7 |
| 9 | B1 environment | Disposable non-production Linux, synthetic accounts and data | [B1](#b1-federated-playwright-qualification) |

Decisions on revision 2's open questions (review of revision 2):

| # | Question | Decision | Where applied |
|---|---|---|---|
| O1 | Privileged setup for the dedicated-OS-account egress mechanism | Permitted only as an explicitly owner-run, reviewed setup script. The agent is never granted administrator rights (phase 1 principle 7) and never runs the script itself | [Optional execution backends](#optional-execution-backends), B3-E |
| O2 | Who may reset a tainted instance | Owner only, on the authenticated dashboard | [Sensitive content](#sensitive-content), [Human handoff](#human-handoff), B4 tests 1, 10, 11 |
| O3 | TLS interception as a future N3 mechanism | Not authorized in this architecture. Any future proposal needs its own design and approval | [Network policy](#network-policy) |
| O4 | Approval expiry | 120 s default; may become configurable per device later, bounded at 600 s | [Approvals](#approvals), B5 test 11 |
| O5 | `observe_only_sites` | Retained, with a fail-closed tool policy (every action tool refused) and the limitation documented: without N3, page-generated requests there are not blocked | [Consequential actions](#consequential-actions-and-submissions), B3 test 10 |

Correction from the review of revision 2:

| Issue | Change |
|---|---|
| `handoff_sites` allowed observation before handoff, which could expose account details | No observation or action on `handoff_sites`; a connection to one moves the instance to `handoff_pending` and taints it; after resumption observation stays withheld unless the owner chooses resume and reset (B3 test 9, B5 test 10) |

## Review-resolution matrix

| Item | Request | Resolution | Section |
|---|---|---|---|
| B0-01 | Distinguish state, process and security isolation; threat model per backend | Three-way definition; per-backend table of what each handles and does not | [Isolation guarantees](#isolation-guarantees) |
| B0-02 | Proxy configuration vs enforceable isolation; HTTPS proxy cannot see paths or methods | N1/N2/N3 split; no security claim without N2; path rules moved out of N1; B3-E gate | [Network policy](#network-policy), [Phases](#phases-dependencies-and-qualification-gates) |
| B0-03 | Page-generated submissions; method unreliable; unavailable or handoff when no boundary | Mechanism-by-guarantee table; site classes; no approval for page requests; handoff for consequential sites; Playwright MCP limits stated | [Consequential actions](#consequential-actions-and-submissions) |
| B0-04 | Principal trust boundary, binding, revocation, disconnect, sync, re-registration, grant vs principal | Gateway-derived key with registration id; `(principal, grant)` binding; revocation and disconnect tables; token invalidation vs termination | [Layer 1](#layer-1-principal-isolated-federation) |
| B0-05 | Older gateways must not get weakened multi-scope tools | `federated_scopes_v1`; tools withheld; device refuses; legacy unchanged | [Multi-scope federated tools](#multi-scope-federated-tools-b0-05-proposed) |
| B0-06 | Window filtering insufficient; other capabilities; broad-privilege clients | Per-capability table; stated `computer:execute` trust assumption; deployment restriction | [Cross-capability isolation](#cross-capability-isolation-and-phase-2-question-6) |
| B0-07 | Single-use, bound approvals; expiry, replay, concurrency, revocation; owner information | Approval record and rules; digest recheck; voiding list; what the owner sees; phase 2 infrastructure | [Approvals](#approvals) |
| B0-08 | Destination vs frame attribution; conservative behaviour; all channels; content untrusted | Instance taint; channel table including errors and artifacts; page content never used for policy | [Sensitive content](#sensitive-content) |
| B0-09 | Ephemeral default; persistence documented; no secure-erasure claim | Ephemeral only; deletion is not erasure; future persistent requirements listed | [Profiles](#profiles-and-session-lifecycle) |
| B0-10 | Handoff as state transition; pending ops; exclusive control; owner auth; timeout; references | State machine and transition table; resume only on authenticated dashboard | [Human handoff](#human-handoff) |
| Review note | `submissions_need_approval` with paths unenforceable at an HTTPS proxy | Withdrawn; replaced by site classes and N3 as a future integration | [Network policy](#network-policy) |

## Remaining open questions, limitations and blockers

**Open questions**

Revision 2's questions O1 to O5 are decided (see [Decision record](#decision-record)). No architectural question remains open for B0. Questions that B1 must answer are the [Unverified] items listed in its plan.

**Known limitations (stated, not solved)**

- The `process` backend gives no security isolation; any `computer:execute` holder on the device can reach every browser principal's state (T16).
- Page-generated requests on `allowed_sites` are not governed; the owner accepts their consequences by listing the site (T7).
- Sensitive-content protection is per instance, not per frame, until in-browser integration exists (T8).
- File deletion is not secure erasure (T19).
- On Linux X11, windows on a shared display can observe each other [Unverified]; the `process` backend inherits this.

**Blockers**

- B1 is not authorized until B0 (revision 2.1) is approved.
- B5 depends on phase 2 milestone 2.5 (approval prompts), which is designed but not implemented.
- B7 and any production enablement depend on B3-E passing on each target device.

## Out of scope

- Any autonomous browsing agent or LLM call from ContextBridge.
- Anti-bot evasion, CAPTCHA solving, fingerprint changes.
- Driving the person's everyday browser or its saved passwords.
- Credential injection from any vault.
- Recording, video or continuous streaming of browser sessions.
- Partial redaction inside a screenshot.
- Approving individual page-generated requests.
