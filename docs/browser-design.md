# Browser interaction (design)

Status: **B0 design accepted by the owner: revision 3.1.3** (content of commit `6f8f390`, accepted 2026-12-20; it amends revision 3.0.2, accepted 2026-12-20 at `01caee2`). The commits recording acceptance change status wording only. Documentation only. Acceptance authorizes no implementation and no further phase (below).

**Revision 3.2 (DRAFT, not accepted).** It incorporates the native B1 design changes C1–C10, which the owner approved on 2026-12-21 for a separately reviewed amendment (native B1 report revision 1.1.2, PR #161, `35a036f`). Until the owner accepts revision 3.2, the accepted baseline is revision 3.1.3 and every statement marked "(revision 3.2)" below is a proposal. Native B1 is conditionally accepted as a qualification record; its gate is **not** closed.

**Revision 3.1.3 (amendment, revisions 3.1 to 3.1.3), accepted by the owner on 2026-12-20.** It adds the [tool inventory](#tool-inventory): canonical tool names, the scope each requires and the phase that first offers it, and reserves those names. It also sets rules for what action tools return, for keys, and for prompts the browser raises itself.

Revision history:
- **Revision 1** was reviewed on PR #151. The architectural direction was accepted and ten revisions were requested (B0-01 to B0-10).
- **Revision 2** addressed them.
- **Revision 2.1** (PR #151, commit `4bcbea8`) applied the review of revision 2 and was approved as the B0 design baseline.
- **Revision 3.0** (PR #155) changes the browser engine. Revision 2.1 ran unmodified Playwright MCP as a federated MCP server. Revision 3.0 integrates **Playwright for Python natively in ContextBridge** and exposes ContextBridge's own versioned browser tools. **OmniLink ACP is optional**: it may expose those tools to AI clients as an extra, restrictive access plane.

**Revision 3.0.1** applies the owner-authorized review of revision 3.0 (commit `5f15a1a`): D9 marked superseded; gateway-side identity test; pinned build enforced at runtime; Windows platform test in B2; label correction; instance binding rule restored; `browser:script` independence stated; decision dates corrected.

**Revision 3.0.2** applies the owner's review of revision 3.0.1 (commit `1e95ea4`): every evidence label is now one of the defined labels exactly, with qualifiers in parentheses; B2 test 20 states that it does not establish Windows network isolation, which is B3-E's.

**Revision 3.1** fixes the browser tool interface before native B1: a tool inventory with canonical `browser_*` names, scopes and phases; reservation of those names against federated servers; two B2 tests; decision R3.1-1 requested.

**Revision 3.1.1** applies the owner-authorized review of revision 3.1 (commit `609f148`): password-field refusal from B2; a bounded key set with clipboard and browser-menu shortcuts refused; browser-raised prompts (permissions, file pickers, HTTP authentication, printing) denied by default; action tools return only a status; B2 navigation checks only the URL scheme; the scopes table points to the inventory. B2 tests 24 to 27 and native B1 item 12 added.

**Revision 3.1.2** applies the owner-authorized review of revision 3.1.1 (commit `ea2cbf8`): no function keys in the allowed key set; passkey, payment, federated sign-in, full-screen, mouse-capture, password-saving, autofill and link-handler prompts denied; a prompt that cannot be reliably suppressed makes its capability unavailable; B2 test 26 covers every listed kind; the post-navigation host is withheld for sensitive, handoff or tainted destinations; "password field" is defined.

**Revision 3.1.3** applies the owner-authorized review of revision 3.1.2 (commit `8c1360f`): every permission request is denied, not only the named examples, and B2 test 26 covers every permission the pinned build supports; B3 test 14 and B4 test 14 check that the post-navigation host is withheld, including after a redirect; revision labels updated.

**Revision 3.2** (draft) incorporates native B1 changes C1–C10: Chromium's sandbox requested explicitly and checked (C1); the driver process started in the namespace environment (C2); `file:` named in the navigation tests (C3); decision R3.2-1 on prompt kinds that cannot be denied (C4); dialogs always answered and prompt waits bounded (C5); permissions denied per context, page-opened windows blocked and feature switches merged (C6); no transparency switch (C7); the pin covers the launched browser's whole directory (C8); a refused download still sends its request (C9); resource figures in PSS (C10). It adds the label [Evidence: NB1] and B2 tests 28 to 31. Statements native B1 resolved but C1–C10 do not touch keep their labels until the native B1 gate closes.

Revision 3.0 consolidates revision 2.1 with the B0 revision 3 amendment (`docs/browser-b0-revision-3-native.md`, drafts r3.1 to r3.3), following that amendment's section-by-section migration map. No instruction to build the browser on federated Playwright MCP remains in force. Revision 2.1 stays readable on PR #151, and the federation-path B1 report on PR #152.

Acceptance of this design authorizes nothing further: no implementation, no native B1 qualification, no Playwright on any device, no change to configuration or grants. Each phase below needs its own explicit authorization and a recorded qualification result.

Every statement is marked with exactly one of these labels. Any qualifier (which decision, which phase checks it) follows the label in parentheses, outside the brackets:

- **[Verified]**: what the repository does today, with its file and symbol (as of `f35cf35`; the symbols cited were rechecked on PR #155's branch at `c65b6a2`).
- **[Reported]**: observed by the owner on deployed devices and recorded here, not reproduced by this document.
- **[Evidence: B1-F]**: measured by the federation-path B1 report (PR #152, `bcaf3f6`) for unmodified Playwright MCP 0.0.88. It is a hypothesis for native B1, not a native result.
- **[Evidence: NB1]** (revision 3.2): measured by the native B1 report (PR #161, revision 1.1.2 at `35a036f`) for Playwright for Python 1.66.1 and Chromium build 1260, on Linux, headless. It is a qualification record; the native B1 gate is not closed.
- **[Proposed]**: new design in this document.
- **[Decided]**: a proposal the owner settled (see [Decision record](#decision-record)).
- **[Open]**: still to be decided (see [Remaining open questions](#remaining-open-questions-limitations-and-blockers)).
- **[Unverified]**: a statement about Playwright, a browser or a platform that has not been checked against a pinned release. Native B1 checks each one. Nothing marked [Unverified] is a guarantee.

## Contents

1. [Goal and architecture](#goal-and-architecture)
2. [Architectural invariants](#architectural-invariants)
3. [What exists today](#what-exists-today)
4. [Gaps](#gaps)
5. [Isolation guarantees](#isolation-guarantees) (B0-01)
6. [Native browser engine](#native-browser-engine) (B0-04)
   - [Routing and responsibilities](#routing-and-responsibilities)
   - [Principal identity and trust boundary](#principal-identity-and-trust-boundary) (B2-T)
   - [Configuration](#configuration)
   - [Instance ownership](#instance-ownership)
   - [Lifecycle](#lifecycle)
   - [Revocation, disconnect and policy sync](#revocation-disconnect-and-policy-sync) (B0-04, G9)
   - [Browser tool contract](#browser-tool-contract)
   - [Tool inventory](#tool-inventory) (revision 3.1.3)
   - [Keys and browser-raised prompts](#keys-and-browser-raised-prompts) (revision 3.1.3)
   - [Generic MCP federation](#generic-mcp-federation) (B0-05)
7. [Browser governance](#browser-governance)
   - [Scopes](#scopes)
   - [Network policy](#network-policy) (B0-02)
   - [Consequential actions and submissions](#consequential-actions-and-submissions) (B0-03)
   - [Sensitive content](#sensitive-content) (B0-08)
   - [Downloads and files](#downloads-and-files)
   - [Approvals](#approvals) (B0-07)
   - [Human handoff](#human-handoff) (B0-10)
   - [Profiles and session lifecycle](#profiles-and-session-lifecycle) (B0-09)
   - [Automation transparency](#automation-transparency)
8. [Cross-capability isolation and principal models](#cross-capability-isolation-and-principal-models) (B0-06)
9. [Optional execution backends](#optional-execution-backends)
10. [Threat model and control matrix](#threat-model-and-control-matrix)
11. [Phases, dependencies and qualification gates](#phases-dependencies-and-qualification-gates)
12. [Relationship to revision 2.1 and the federation-path B1](#relationship-to-revision-21-and-the-federation-path-b1)
13. [Decision record](#decision-record)
14. [Review-resolution matrix](#review-resolution-matrix)
15. [Remaining open questions, limitations and blockers](#remaining-open-questions-limitations-and-blockers)
16. [Out of scope](#out-of-scope)

## Goal and architecture

Let an AI client use a web browser on a device when the device's owner allows it, with each client in its own browser state, and with what it can reach, read and do set by the owner and enforced by ContextBridge.

[Decided] (revision 3) Browser automation is a **native capability of the ContextBridge computer engine**:

| Part | Responsibility |
|---|---|
| **Native browser engine** (ContextBridge, on each eligible device) | Playwright for Python and Chromium; one instance per `(principal, grant)`; lifecycle, cancellation, cleanup; the versioned browser tool contract |
| **Browser governance** (ContextBridge, gateway and device) | Browser scopes, network policy, consequential-action rules, sensitive content, downloads, approvals, handoff |
| **Direct access** (ContextBridge gateway) | First-class MCP access to the browser tools for any authorized client |
| **OmniLink ACP** (optional) | An extra MCP access plane that may publish the same tools and refuse more; never runs a browser, never required |
| **Generic MCP federation** (ContextBridge, existing) | Unchanged; still used for third-party MCP servers that do not warrant native implementation |

The engine is Python-based. Playwright for Python still starts a bundled Node.js driver process and Chromium child processes [Unverified] (for the pinned release; native B1 checks it), so process, pipe, sandbox, cleanup, provenance and cancellation behaviour still needs qualification. **Chromium only** at first. Firefox and WebKit each need a separately authorized qualification gate.

## Architectural invariants

These bind every phase. A phase that cannot meet one stops.

1. **ContextBridge stays independently deployable.** OmniLink ACP, OmniLink Vault, QuorumGit, InferenceDeck, RunnerPool, Podman and Firecracker are optional integrations, never dependencies (consistent with `docs/gateway-federation.md`, "Non-goals and invariants"). Direct ContextBridge access is a complete, supported mode.
2. **ContextBridge authorization is authoritative at its boundary.** OmniLink may refuse more. It cannot allow what ContextBridge refuses, replace a ContextBridge check, or substitute its own asserted principal for one ContextBridge authenticated.
3. **Native engine, owned contract.** [Decided] (revision 3; replaces revision 2.1's "reuse Playwright MCP") The browser runs in ContextBridge through the Playwright for Python library, behind a tool contract ContextBridge defines and versions. Upstream MCP tool schemas are not a dependency. Generic MCP federation stays available for other servers.
4. **No autonomous agent reasoning** inside ContextBridge.
5. **No anti-bot evasion.** No CAPTCHA solving, no fingerprint hiding, no suppression of automation signals (see [Automation transparency](#automation-transparency)).
6. **No unverified security guarantees.** A guarantee is stated only with the mechanism that enforces it and the phase that qualifies it. Browser governance is never described as containing a principal it cannot contain (see [principal models](#principal-models)).
7. **Fail closed.** When a required governance control is unavailable (not supported, not qualified, not configured), the operation it governs is unavailable.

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

Revision 3.0 does not change generic federation. Its use for the browser is superseded.

### Identity, revocation and in-flight calls [Verified]

This is the starting point for the identity trust design (B2-T).

- **The gateway knows the caller.** `token_authorizer` (`computer/server.py`) returns `token.client_id`; `CallAudit` (`audit.py`) records it.
- **The device does not.** A `call` carries `request_id`, `tool`, `args` and `scopes` (`protocol.py` docstring; `Hub.call`). `computer/transfer_owners.py`'s docstring: "a device cannot tell callers apart". The agent audits every call as `gateway:gw_…`; [Evidence: B1-F] two clients through one gateway were indistinguishable on the device.
- **One precedent for identity on the wire.** For `OWNED_TOOLS` only (`dispatch.py`), the gateway sends `transfer_owner_key(listener, client)` (`audit.py`: an unkeyed SHA-256 of listener and client id), and only to agents announcing `FEATURE_TRANSFER_OWNER` (`protocol.py`). An unkeyed hash names a namespace; it is not proof of identity.
- **The device trusts the gateway's assertion of what the caller holds** and checks it against its own ceiling (`host_authorize` docstring; trust boundary in `docs/phase-1-system-admin-design.md`). The connection is mutually authenticated: device key challenge (`protocol.py`, `hello`/`challenge`/`auth`) over TLS (`remote/tls.py`).
- **Static-token callers are one principal.** `StaticTokenVerifier({token: {"client_id": CLIENT_ID, ...}})` (`server.py`).
- **Revocation is per grant or per client.** `OAuthStore.revoke_grant` and `revoke_client` ("revoke every grant a client holds and forget the client") in `oauth/store.py`; `revoke_token` in `oauth/provider.py`. Tokens are looked up on each request (`load_access_token`), so a revoked token fails its next call.
- **Revocation does not stop a call already running.** The agent runs a call with `asyncio.to_thread(self.engine.execute, ...)` (`agent.py`) and, if the gateway has gone, logs `result_undelivered`. Nothing cancels the work.
- **Client ids** reach `register_client` (`oauth/provider.py`) already set by the MCP SDK. [Evidence: B1-F] mcp 1.30.0 generates them with `uuid4()` per registration.
- **The owner dashboard** requires the passphrase and an authenticator code (`oauth/dashboard.py` module docstring, `verify_owner`).

### Related decisions [Verified]

- Phase 2 (`docs/phase-2-desktop-design.md`): two-level desktop scopes (`desktop:observe`, `desktop:capture`, `desktop:act`, `desktop:app_capture`, `desktop:app_act`, `desktop:lock`; implemented today: `desktop:observe`, `desktop:app_capture`, `desktop:lock` in `computer/scopes.py`); principle 1 "acting on the desktop is executing"; sensitive windows (principle 5); approval prompts as milestone 2.5, designed but not implemented (no approval code in `src/`); open question 6 on browsers, resolved in [Cross-capability isolation](#cross-capability-isolation-and-principal-models).
- `BUILTIN_SENSITIVE_TITLES = ("contextbridge",)` in `computer/capture.py`.
- Windows default-denied paths include browser secrets (`WINDOWS_DEFAULT_DENY`, `policy.py`).
- `list_windows` and `get_desktop_session` are gated by `desktop:observe` (`dispatch.py`: `DESKTOP_READ_TOOLS`; `oauth/dashboard.py`: "See window titles and the desktop session").

### Deployed devices: live capability audit, 2026-12-20 [Reported]

From a read-only audit by the owner through OmniLink ACP, at about 05:53 EST on 2026-12-20:

- Five devices online (Friday, P70 Windows 11, P70-WSL, Thanatos, OmniLink VPS), all on ContextBridge agent 0.5.0.
- 29 ContextBridge tools exposed to the auditing client; none a browser automation tool.
- Every device grants **unrestricted command execution** to that client. Window observation enabled on Friday, P70 and Thanatos.
- `list_windows` returned page titles of everyday browser windows. On Friday it returned an upstream tool error (a separate defect investigation, not a blocker for this design).

The consequences are in [Gaps](#gaps) (G10, G11) and [Cross-capability isolation](#cross-capability-isolation-and-principal-models).

## Gaps

| # | Gap | Evidence | Addressed in |
|---|---|---|---|
| G1 | No per-principal browser: a shared browser would share cookies, storage and tabs between callers | Revision 2.1: `Federation._servers`; [Evidence: B1-F] demonstrated with two clients | Native instance per `(principal, grant)`, B2 |
| G2 | The device cannot tell callers apart | `call` message; `transfer_owners.py` | B2-T (design), B2 |
| G3 | One scope per federated tool | `FederatedTool.scope`; `Hub.call`; `host_authorize` | Browser: fixed per-tool scopes in the native contract (B2, B3). Generic federation: unchanged; B0-05 rules apply if multi-scope federation is built later |
| G4 | No network policy ContextBridge enforces | no URL or network handling in `federation.py` | B3, B3-E |
| G5 | Results not inspected | `Federation._call` returns `result.content` unchanged | Native engine builds every result (B2 contract); B4 |
| G6 | No approvals, no handoff | no approval code in `src/` | B5 (with phase 2 milestone 2.5) |
| G7 | Browser operations that reach outside the browser (file upload, script evaluation) | [Evidence: B1-F] Playwright MCP's default tools include them | Not in the native contract; transfer and script governed in B5 |
| G8 | Other capabilities on the same device can reach a governed browser | phase 2 question 6; same OS account | [Cross-capability isolation](#cross-capability-isolation-and-principal-models) |
| G9 | Revocation does not stop running work | `asyncio.to_thread(self.engine.execute, ...)`, `result_undelivered` | Direct termination of the driver tree, B2 |
| G10 | Deployed grants give unrestricted command execution, which reaches any browser on the device | [Reported] audit of 2026-12-20 | Independent browser scopes; [principal models](#principal-models). Not solvable by browser governance |
| G11 | Window titles of everyday browsers are visible through `desktop:observe` | [Reported] audit of 2026-12-20 | Existing exposure, stated; restricted browser principals do not hold `desktop:observe` |

## Isolation guarantees

(B0-01.) Three kinds of isolation, never to be conflated:

| Kind | Meaning | Mechanism |
|---|---|---|
| **State isolation** | Separate cookies, storage, tabs, history and profile per principal | Separate ephemeral profile per instance |
| **Process isolation** | Separate driver and browser processes per principal; one crashing or hanging does not affect another | Separate driver process tree per instance |
| **Security isolation** | One principal's instance cannot read another's files, memory or network, nor the agent's, even if the browser or driver is compromised | An enforced boundary: separate OS account with filesystem permissions, network namespace or firewall rules, container, or microVM |

What each backend gives [Proposed]:

| Backend | State | Process | Security | Threat it handles | Threat it does not |
|---|---|---|---|---|---|
| `process` (built in) | Yes | Yes | **No** | A well-behaved client seeing another client's session through shared browser state | A compromised browser or driver; any code running as the agent's account (it can read every profile, attach to every process, open any connection the account can) |
| `process` with a dedicated OS account per instance (built in, needs one-time owner setup) | Yes | Yes | Partial: filesystem by OS permissions; network only with OS egress rules for that account | Most cross-principal file access | Kernel or OS escalation; shared display server on Linux X11 [Unverified] |
| `container` (optional) | Yes | Yes | Yes, to the runtime's strength | Filesystem and network escape to the host | Container escape; shared kernel |
| `external` (optional, for example microVMs) | Yes | Yes | Yes, to the backend's strength | As container, plus kernel separation for microVMs | Whatever the backend does not claim |

[Decided] B2 delivers state and process isolation only. Documentation, the dashboard and `list_devices` must say "state and process isolation, not a security boundary" for the `process` backend. No document may describe separate processes under one OS account as a security boundary.

## Native browser engine

### Routing and responsibilities

```text
Direct MCP client ----------------------------> ContextBridge OAuth gateway --+
                                                                             |
Client via OmniLink ACP --> OmniLink access and deny checks --> CB OAuth gateway
                                                                             |
                                                                             v
                                          CB grant verification, authoritative policy
                                                                             |
                                          call evidence the device can verify (B2-T)
                                                                             |
                                               ContextBridge enrolled device agent
                                                                             |
                                       instance bound to (principal, CB grant)
                                                                             |
                                          Playwright for Python driver -> Chromium
```

| Concern | ContextBridge | OmniLink ACP (optional) |
|---|---|---|
| Direct MCP browser access | First-class, supported on its own | Not required |
| Versioned browser tool contract | Defines, versions, tests; publishes to direct callers | Publishes only approved contract versions and tools; no upstream schema guarantee |
| Principal and grant verification | Authoritative: ContextBridge OAuth, and call evidence the device verifies | Authenticates its own caller; uses ContextBridge identity or verifiable delegation; may restrict further |
| Permission enforcement | Gateway and device, on every call; never overridden | Additional refusals and approvals only |
| Playwright and browser runtime | Installed and managed per eligible device | None; no browser on the OmniLink VPS by default |
| Instances, profiles, cancellation | Bound to `(principal, grant)`, owned lifecycle | Routes; keeps no browser session of its own |
| N1, N2, N3 | Applied and qualified at the execution boundary | May add destination restrictions; never a substitute for N2 |
| Audit | Device action, principal and grant | Upstream client identity, routing and refusals |

"Playwright MCP" at the OmniLink client interface is a functional description, **not** a promise of compatibility with Microsoft's `@playwright/mcp` schemas, annotations, resource names or release cycle. A compatible adapter, if ever wanted, needs its own design, versioning and qualification.

### Principal identity and trust boundary

(B0-04.) [Proposed] (mechanism designed in B2-T).

**Who derives identity.** Only ContextBridge, from the authenticated token its gateway verified, never from anything the client or a relay sends. Revision 2.1's derivation stays the starting point:

`principal = H(listener, client_id, registration_id)`

- `listener` and `client_id` as in `transfer_owner_key` today.
- `registration_id`: a value ContextBridge stores at registration (for example its own random nonce saved with the client in `OAuthStore`), so a client deleted with `revoke_client` and registered again gets a new principal even if an SDK reused the id.
- An unkeyed hash only names a namespace. **It is not proof.** The device must receive call evidence it can verify (below).

**Grant binding.** An instance belongs to `(principal, grant_id)`. A call made under a different grant of the same client gets a different instance. A fresh consent never inherits browser state from an earlier one.

**Device-verifiable call evidence [Open] (B2-T).** The device verifies a ContextBridge-issued call envelope or delegated token, binding principal, grant, scopes, device, policy revision and a replay key, instead of trusting a bare `principal` or `grant` string on the wire. B2-T defines: format, issuer, audience, expiry, nonce and replay window, canonical scope and grant representation, gateway key rotation, behaviour while a device is offline during revocation, and feature negotiation. An agent that does not support it is offered no browser tools, and a gateway that does not support it is refused them: fail closed, as revision 2.1's `principal_v1` did. The device does not verify such evidence today.

**What device-side verification protects against.** Today the gateway is also the OAuth authorization server, so the gateway issues the evidence the device verifies.

- **It protects against:** identity asserted by any relay between client and device, OmniLink included; replayed or reordered calls; one principal's call being confused with another's on a shared channel; a call outliving its grant's revocation; a client-supplied label being taken as identity.
- **It does not protect against a compromised gateway.** The gateway holds the signing key, so a compromised gateway can issue valid evidence for any principal. Defending against that needs a trust root outside the gateway (a separate authorization server, owner-held keys, or per-device grant pinning). That is out of scope unless the owner adds it in B2-T. Until then the gateway is inside the trusted computing base, and no document may describe device verification as independent of the gateway (T22).

**OmniLink callers [Open] (B2-T).** Each caller routed through OmniLink must map to a distinct, ContextBridge-verified principal and grant: either its own ContextBridge OAuth registration, or explicit verifiable delegation that preserves the upstream actor. One shared OmniLink principal for separately isolated sessions is an isolation failure, not an acceptable mapping. If individually verifiable identity is unavailable, browser tools are withheld.

**Not trusted:** any agent or sub-principal identifier from a client or from an upstream gateway such as OmniLink [Decided] (decision 4). Agents that need separate state use separate OAuth clients.

**Namespace.** Instance state lives under `<agent state>/browser/<principal>/<grant hash>/`, created by ContextBridge with owner-only permissions. No part comes from a client string, so no path can be injected.

### Configuration

[Proposed] A `browser` section of the device's policy, not an `mcp_servers` entry:

```yaml
browser:
  eligible: false             # per-device eligibility; managed browsers run only where true
  engine: chromium            # chromium only until another browser is qualified
  backend: process            # process | container | external
  idle_seconds: 900           # provisional (decision 8)
  handoff_seconds: 1800       # provisional (decision 8)
  max_instances: 4            # provisional (decision 8); overflow rule below
  max_concurrent: 4
  persistence: ephemeral      # the only value allowed until separately authorized (decision 7)
  environment: qualification  # qualification | production
```

- **Eligibility** is separate from execution grants and from OmniLink routing. A device not eligible refuses to create an instance. **The OmniLink VPS is ineligible by default** [Decided] (revision 3); making it eligible needs the owner's decision and its own qualification. Ineligibility means ContextBridge runs no managed browser there; it does not stop anyone with unrestricted execution on that machine from running a browser by hand.
- **The browser build is fixed by ContextBridge's release, not by policy** [Proposed]. Each ContextBridge release pins the exact Playwright for Python version, its bundled driver and the Chromium build, with their hashes, as qualified in native B1. (Revision 3.2, C8) The pin covers the browser actually launched and the launch mode: for headless instances the headless shell, which `chromium.launch()` starts by default although `executable_path` names the full Chromium binary [Evidence: NB1]. It is a hash of the browser's whole directory or of its downloaded archive, not of one binary, because the browser loads shared libraries and resource packs from that directory. `executable_path` is never the pin source. Before starting an instance the engine checks the installed driver and browser against those pins. On any mismatch, missing file or unverifiable hash, managed browsers are unavailable on that device, with a clear reason; the agent and other capabilities keep running. A different build needs requalification and a new release.
- **ContextBridge builds the launch configuration** from the supported settings above. Operator-supplied browser arguments are not accepted [Decided] (revision 3). A deny list of dangerous flags is a test, not the control.
- **Feature switches are merged, never repeated** [Proposed] (revision 3.2, C6). Playwright already passes a `--disable-features` list. A second `--disable-features` switch replaces that list instead of adding to it: adding `--disable-features=FedCm` turned third-party storage partitioning back on [Evidence: NB1]. Every feature change is merged into Playwright's list, and before the instance serves a call the engine checks that the browser's main process carries exactly one `--disable-features` containing both Playwright's entries and ContextBridge's (Chromium passes its own copies to child processes).

### Instance ownership

[Decided] (revision 3) **One Playwright driver process tree per `(principal, grant)`**: its own Node driver, browser and child processes, with owned termination. No shared driver or broker. A shared-driver option later needs its own design, authorization and requalification.

- **Everything belongs to one instance.** Pages, frames, service workers, pop-ups, downloads, screenshots, snapshots, element references, pending approvals, events and request interception are bound to the instance that created them, and are never visible to or usable from another instance.
- Each instance gets its own namespace: HOME, temporary, working, configuration, cache, profile and output directories, owner-only (0700, umask 077, or an owner-only ACL on Windows). [Evidence: B1-F] Chrome wrote under `~/.config` and `/tmp` outside its profile; the per-instance HOME and temporary directory keep those writes inside the namespace [Unverified] (for the native build; native B1). (Revision 3.2, C2) **The driver process itself is started with the namespace environment**, not only the browser: Playwright's Node driver creates the temporary profile and artifacts directory in its own temporary directory. With only the browser given the namespace environment, a SIGKILL left 48 entries in the shared `/tmp`; with the driver started in it, nothing was written outside the namespace [Evidence: NB1]. The mechanism (for example a per-instance engine worker process) is specified in B2.
- The driver tree runs with a **minimal environment built by ContextBridge**, not `policy.child_env()`: per platform, a fixed `PATH`, the namespace's directory variables, and on Windows the system variables Node and Chrome need (`SystemRoot`, `windir`, `PATHEXT`, `ComSpec`). No proxy variable, no inherited secret, no `DISPLAY`, `WAYLAND_DISPLAY` or `XAUTHORITY` until headed mode is qualified (B5). [Evidence: B1-F] proxy variables in the environment let loopback connections bypass the proxy. The Windows set is [Unverified]; B2's Windows CI establishes it.
- **No attachment to unmanaged browsers.** The engine never attaches to a browser it did not launch (no CDP connection to a running browser, no `connect_over_cdp`, no extension bridge) and never uses an existing user profile. Everyday browsers run on deployed devices [Reported]; they are outside governance.
- The control channel between driver and browser is a pipe, never a TCP debugging port [Evidence: B1-F] (`--remote-debugging-pipe`; native B1 confirms).
- Chromium's sandbox stays on; the browser runs under a non-root account; `--no-sandbox` is never used [Evidence: B1-F]. (Revision 3.2, C1) Native Playwright passes `--no-sandbox` unless `chromium_sandbox=True` is set; with it, the renderer ran as the non-root account under a seccomp filter [Evidence: NB1] (Linux). The engine launches with `chromium_sandbox=True` and refuses to start an instance whose browser command line contains `--no-sandbox`. A platform where the sandbox cannot start does not run managed browsers.
- Separate processes under one OS account are **not** a security boundary (see [Isolation guarantees](#isolation-guarantees)).
- **Resource cost.** Instance count grows with grants, not only with principals. [Evidence: B1-F] about 270 MiB and 12 processes per instance on synthetic pages. (Revision 3.2, C10) Resource figures are proportional set size (PSS), not RSS, which counts shared pages repeatedly. [Evidence: NB1] about 205 MiB PSS and 8 processes per instance with 4 instances on synthetic pages, counting one Python process and one driver per instance (an upper bound if one engine process runs several drivers). Input to decision 8 and the `max_instances` overflow rule.

### Lifecycle

[Proposed]

| Event | Behaviour |
|---|---|
| First call for `(principal, grant)` | Verify evidence; create the namespace; start the driver tree; run the [automation transparency](#automation-transparency) check; run the call. |
| Later calls | Routed to that instance only. Calls to one instance are serialized; different instances run in parallel up to `max_concurrent`. |
| Timeout of a call | The browser work stops (the operation is cancelled in the engine, or the instance is terminated); it does not merely return to the caller. [Evidence: B1-F] a federation timeout left browser work running. (Revision 3.2, C5) [Evidence: NB1] a call on a page spinning forever timed out, and closing the page ended its renderer within 1 s. Every operation that can wait on a browser prompt is bounded by the call's timeout and then cancelled this way. |
| Idle for `idle_seconds` | Instance stopped; namespace deleted. |
| `max_instances` reached | [Open] overflow rule: refuse with a category, or queue with a bound and a timeout. Idle instances are stopped first; an active one is never evicted. |
| Instance crash | Restarted on that principal's next call; other instances untouched. Open pages are lost; taint is kept (it is recorded against `(principal, grant)`). Orphaned processes and leftover files are cleaned at the next agent start. |
| Agent or gateway restart | All instances stop. Namespaces are deleted at shutdown, and at the next start if shutdown was not clean. Nothing is restored automatically. |

### Revocation, disconnect and policy sync

(B0-04, G9.) [Proposed] The requirements of revision 2.1 are kept; only the mechanism changes, to direct termination of the driver tree.

**Token invalidation is not termination.** Revoking a token stops new calls at the gateway (verified behaviour). Running work must be stopped separately:

| Event | Gateway | Device |
|---|---|---|
| **Grant revoked** (`revoke_grant`) | Refuses further calls under that grant; tells every connected device holding instances for it | Terminates that instance's driver tree (a running call reports `cancelled`), voids its pending approvals and element references, deletes its namespace. Other grants of the same client are untouched. |
| **Client revoked or deleted** (`revoke_client`) | As above, for every grant | Every instance of the principal stopped and deleted. |
| **Device offline during revocation** | Keeps the revoked `(principal, grant)` pairs until each device has acknowledged them | On reconnect, applies the list before accepting any call. |
| **Gateway disconnects** | n/a | Running browser calls are cancelled and their driver work stopped (not left to finish, unlike built-in tools today); instances are **suspended**: no calls, processes kept until `idle_seconds`. [Decided] (D8) |
| **Reconnect** | Sends revocations and its feature set | Applies revocations, re-reads its browser policy and recomputes `policy_revision` (a hash of the device's browser policy); only then accepts calls. Approvals and references bound to an earlier revision are void. |
| **Client re-registers after deletion** | New `registration_id`, so a new principal | Nothing from the old principal survives. |

A call cut off by termination is audited as `outcome_unknown`. Terminating the process does not reverse an external action the page had already sent; the audit and the client's error say so.

### Browser tool contract

[Proposed] (defined and versioned in B2).

- A **versioned ContextBridge contract**, published through the gateway with a version identifier. OmniLink publishes only contract versions the owner approved, never a pass-through.
- **Minimal first version:** the B2 tools in the [tool inventory](#tool-inventory). Observation and side-effecting operations are separate tools.
- **Element references** are bound to the instance, the document and its revision; not forgeable; invalidated by navigation, handoff and reset.
- **The engine owns the snapshot representation**, including field type metadata read by the engine itself (input type, autocomplete hints), the accessible-name model, output caps and reference validity [Open] (specification in B2).
- **Not in the contract:** script evaluation, arbitrary Playwright code, CDP access, file paths as arguments, caller-supplied launch flags, console and network request lists, coordinate input, tracing, video, PDF. Script is a separate, later interface (`browser:script`, B5).
- **Navigation URLs are `http:` or `https:` only**, after canonical parsing and normalization (case, whitespace, embedded control characters), never by string prefix. Refused: `javascript:`, `data:`, `blob:`, `file:`, `chrome:` and other browser-internal schemes, `view-source:`, `devtools:`, external protocol handlers, and `about:` other than `about:blank`. A `javascript:` URL would run client-written script in the current document's origin, which is what the withheld script interface would give; a `data:` URL runs client-written script in an opaque origin. Page-initiated navigations to these schemes run the page's own code and are a B3 test. (Revision 3.2, C3) The check is ContextBridge's, before every navigation a tool requests: the engine itself navigates to `file:` URLs and returns the file's content, and also to `data:`, `about:` and `view-source:` [Evidence: NB1].
- The maintenance of this contract is an explicit cost of the native design.

### Tool inventory

[Decided] (revisions 3.1 to 3.1.3; decision R3.1-1). This fixes each tool's **name, scope and first phase**. Argument and result schemas, snapshot format and error categories stay [Open] (specification in B2).

**Naming.**

- Native browser tools are built-in ContextBridge tools named `browser_<verb>` with no further prefix, like the existing built-in tools (`run_command`, `list_windows`). Through OmniLink ACP they appear under OmniLink's own prefix (for example `cb__browser_navigate`); OmniLink must not rename them otherwise.
- The prefix names the capability and matches the scope names (`browser:observe`, `browser:act`). It does not name the library: Playwright is an internal implementation detail, and the names stay valid if the engine changes.
- **Not compatible with Microsoft's `@playwright/mcp`.** Some names coincide with that server's tools (for example `browser_navigate`). Arguments, results and behaviour are ContextBridge's own; no client may assume compatibility (see [Out of scope](#out-of-scope)).
- **Reserved.** Every name in this table, offered or not yet, is added to `RESERVED_TOOL_NAMES` (`computer/dispatch.py`), on agents and gateways alike, whether or not managed browsers are enabled. Reservation in this document is not enough on its own; B2 test 22 proves it in code. A federated MCP server cannot take one, including a server named `browser` whose tools keep their names under `exposed_name` (`computer/federation.py`), and including a federated Playwright MCP server.
- Considered and not proposed: `pw_browser_*` (names the internal library, suggests Playwright MCP compatibility, and appears as `cb__pw_browser_*` through OmniLink); `cb_browser_*` (repeats the gateway's name, appearing as `cb__cb_browser_*` through OmniLink).

**Inventory.** A tool is offered only from the phase shown, only when that phase has passed on the device's platform, and only to a principal holding its scope. A tool not in this table does not exist. Adding, removing or renaming one is a contract version change and a design amendment.

| Tool | Scope | First phase | Effect |
|---|---|---|---|
| `browser_snapshot` | `browser:observe` | B2 | Structured snapshot of the current tab with element references; form-field values suppressed; withheld when tainted |
| `browser_tabs` | `browser:observe` | B2 | List the instance's tabs (title and URL withheld when tainted) |
| `browser_wait` | `browser:observe` | B2 | Bounded wait for a load state, a time, or an element reference; returns whether it was met, no page content |
| `browser_navigate` | `browser:act` | B2 | Navigate the current tab to an `http(s)` URL. In B2 only the URL scheme is checked and instances run in qualification mode only; destination policy (site lists, N1) applies from B3 |
| `browser_back` | `browser:act` | B2 | History back |
| `browser_forward` | `browser:act` | B2 | History forward |
| `browser_click` | `browser:act` | B2 | Click an element by reference |
| `browser_type` | `browser:act` | B2 | Type text into an element by reference; never echoed; refused on password fields from B2 (B2 test 24, B5 test 9) |
| `browser_select` | `browser:act` | B2 | Choose option(s) in a select element by reference |
| `browser_press_key` | `browser:act` | B2 | Press one key from the [allowed key set](#keys-and-browser-raised-prompts) on the focused element; refused on a focused password field |
| `browser_tab_open` | `browser:act` | B2 | Open a tab at `about:blank` or at a URL checked as for `browser_navigate` |
| `browser_tab_select` | `browser:act` | B2 | Make a tab current |
| `browser_tab_close` | `browser:act` | B2 | Close a tab |
| `browser_dialog` | `browser:act` | B2 | Accept or dismiss the pending JavaScript dialog (`alert`, `confirm`, `prompt`, `beforeunload`). Its message is returned only to a principal that also holds `browser:observe`, as untrusted content, and never when tainted |
| `browser_request_reset` | `browser:act` | B4 | Ask the owner to reset a tainted instance; raises a dashboard notice, changes nothing itself (O2) |
| `browser_screenshot` | `browser:observe` | B4 | Only if B4 qualifies a screenshot policy; withheld entirely before that (D16) |
| `browser_request_handoff` | `browser:act` | B5 | Ask for human handoff with a short reason; needs a headed instance, qualified in B5 |
| `browser_download_release` | `browser:transfer` | B5 | Release an approved, quarantined download |
| `browser_upload` | `browser:transfer` | B5 | Upload an approved, quarantined file to an element by reference |
| `browser_script` | `browser:script` | B5 | The separately reviewed, limited script interface; approval per call. Its exact form is designed and accepted before B5 |

Automatic transitions that need no tool (handoff on a connection to a `handoff_sites` host, taint) are unchanged.

**What action tools return.** A `browser:act` tool returns a status (done, refused with a category, cancelled, timed out) and, after navigation, the resulting URL's scheme and host. The host is withheld, and only a category returned (`handoff_pending`, `sensitive`), when the destination is a `handoff_sites` or `sensitive_sites` host or the instance is tainted, so a redirect cannot reveal where the page went. It returns no page content: no text, titles, snapshots or values. Page content reaches the client only through `browser:observe` tools, under the rules in [Sensitive content](#sensitive-content).

### Keys and browser-raised prompts

[Decided] (revisions 3.1.1 to 3.1.3; decision R3.1-1).

**Allowed key set.** `browser_press_key` accepts only named keys from a fixed list: `Enter`, `Tab`, `Shift+Tab`, `Escape`, `Backspace`, `Delete`, `Space`, the arrow keys, `Home`, `End`, `PageUp`, `PageDown`. **No function keys**: in Chromium several of them are browser commands (`F1` help, `F3` find, `F5` reload, `F6` address bar, `F7` caret browsing, `F10` menu, `F11` full screen, `F12` developer tools). A function key may be added only by a design amendment, after native B1 shows it cannot reach browser-level functionality in the managed configuration. Anything else is refused before it reaches the browser, in particular:

- clipboard shortcuts (copy, cut, paste, in their `Control` and `Meta` forms), which would move data between the page and the device's clipboard, outside browser governance;
- browser menu and window shortcuts (save, print, open file, address bar, new window, history, downloads, bookmarks, developer tools, view source, find, zoom, full screen, close);
- every function key and every combination with `Control`, `Meta` or `Alt`.

**Password field.** A field the engine reads as `type="password"`, or with `autocomplete` `current-password` or `new-password`. Fields that a page masks by its own script are not detected; this is a stated limitation, and sensitivity is never inferred from snapshot text alone.

Characters are entered with `browser_type`, never by key presses. The page's clipboard access (the `clipboard-read` and `clipboard-write` permissions) is denied. [Unverified] (whether simulated shortcuts reach browser menus or the system clipboard at all in the pinned build; native B1 measures it). The refusal does not depend on the answer.

**Browser-raised prompts.** Pages can make the browser ask for things no tool answers. Defaults, per instance:

| Prompt | Default | Later |
|---|---|---|
| **Every** permission request. Examples, not a limit: location, notifications, camera, microphone, clipboard, MIDI, sensors, USB, serial, HID, Bluetooth, screen capture, idle detection (whether someone is at the device), window management (screen layout), local fonts, storage access | Denied; no permission is ever granted, including kinds a later browser version adds | No change proposed |
| File picker (a click on a file-upload field) | Cancelled; nothing is read | B5: `browser_upload` answers it from quarantine only |
| HTTP authentication challenge (the server asks for a username and password) | Refused; the request fails | B5: handoff to a person |
| Print (`window.print()` or a print shortcut) | Suppressed; nothing is printed or saved | No change proposed |
| External protocol launch (a link opening another application) | Refused | No change proposed |
| Download | Refused ([Downloads and files](#downloads-and-files)) | B5: quarantine |
| Passkey and security-key requests (WebAuthn) | Refused; never reaches an operating-system authenticator (such as Windows Hello), a stored passkey or a security key | No change proposed |
| Payment requests (Payment Request API) | Refused | No change proposed; payments belong on `handoff_sites` |
| Federated sign-in prompts (FedCM, "sign in with another site") and other credential-manager prompts | Refused | B5: handoff to a person |
| Full screen and mouse capture (Fullscreen API, pointer lock, keyboard lock) | Refused; the page stays in its window | No change proposed |
| Offers to save passwords, and form autofill | Off; nothing is saved or filled | No change proposed |
| Link-handler registration (`registerProtocolHandler`) and app-install prompts | Refused | No change proposed |

Each refusal is audited with the prompt kind and host, never page content.

**How the defaults are applied** [Proposed] (revision 3.2, C5 and C6):

- **Permissions:** at context creation the engine denies, through CDP `Browser.setPermission` scoped to the instance's context, every permission name the pinned build recognizes. [Evidence: NB1] the deny held for most names and did not affect a second context; `fullscreen` could not be set, `push` needs `userVisibleOnly`, and `midi` and `storage-access` still queried as `prompt` afterwards. Test 26 names each.
- **Dialogs:** the engine answers every JavaScript dialog (dismiss) and never only observes one. [Evidence: NB1] a dialog handler that only observes leaves the page blocked indefinitely. A dismissed `beforeunload` cancels the navigation that raised it.
- **Prompts that never settle:** some APIs neither resolve nor reject [Evidence: NB1]; the call's timeout and cancellation (see [Lifecycle](#lifecycle)) bound them, so no prompt holds an instance.
- **Page-opened windows:** Playwright passes `--disable-popup-blocking`, and `window.open` opened new pages [Evidence: NB1]. The managed configuration adds `--block-new-web-contents`, which blocked them in the headless shell but not in full Chromium. Through B2, page-opened windows are therefore blocked; D14 (page-opened tabs governed like client tabs) applies when B3 qualifies N1 governance of them, and B3 decides whether to allow them then.
- **FedCM:** disabled by merging `FedCm` into Playwright's `--disable-features` list (see [Configuration](#configuration)).

**Fail closed.** If native B1 or a later qualification shows that a listed prompt kind cannot be reliably denied, cancelled or suppressed in the pinned build on a platform (including permission kinds that behave differently across Chromium versions or operating systems), the capability that can trigger it is unavailable on that platform: the affected tool is not offered, or managed browsers do not start there. A prompt is never left to the browser's default.

**Kinds native B1 could not deny** [Decided] (R3.2-1, owner, 2026-12-21; C4 option C). [Evidence: NB1] full screen, pointer lock and keyboard lock still succeeded after the CDP deny and the switches tested on Linux, and page-opened windows still opened in full Chromium. B2 qualifies a suppression mechanism for them (for example an init script, run in every frame before page script, that makes these calls fail), verified per kind and per platform by test 26. Until it is qualified, the fail-closed rule applies unchanged to **managed** instances: managed browsers do not start. Authorized qualification runs on disposable hosts with synthetic data are outside the rule, since they are how the mechanism is qualified. Nothing extends to headed mode (B5) without its own qualification. Storage access was tested only on a same-site page, where the browser grants it without a prompt; the cross-site case is for test 26.

### Generic MCP federation

(B0-05.) Unchanged. Generic federation keeps its one-scope-per-tool model and device-level process. Revision 2.1's principal-isolated generic federation and multi-scope federated tools are **not scheduled** in B0–B7. If they are built later, revision 2.1's B0-05 rules apply: multi-scope tools are offered only to gateways announcing the feature, withheld entirely (never in a reduced single-scope form) from older gateways, and refused by the agent if called without it; single-scope tools are unchanged.

## Browser governance

Governance applies to every browser call, whether it arrives directly or through OmniLink. The security model does not depend on a client choosing the governed browser interface over other tools (see [principal models](#principal-models)).

### Scopes

[Decided] (revision 3; supersedes decision 3). Added to `ALL_SCOPES` (`computer/scopes.py`) with their first tool, never to `LEGACY_SCOPES`. **Browser scopes are independently grantable**: a principal may hold them without any `computer:*` or `desktop:*` scope.

| Scope | Allows | Also requires |
|---|---|---|
| `browser:observe` | The observation tools in the [tool inventory](#tool-inventory) | — |
| `browser:act` | The action tools in the [tool inventory](#tool-inventory); they return only a status | — (revision 2.1's `computer:execute` requirement is removed) |
| `browser:transfer` | The transfer tools in the [tool inventory](#tool-inventory) | `browser:act`, and the approval flow; withheld until B5 |
| `browser:script` | The script tool in the [tool inventory](#tool-inventory) | `browser:act`; approval each call; withheld until B5. No `computer:execute` requirement (revision 2.1 had one); the owner confirmed this with R3-4 |
| `browser:profile` | Persistent profile | Not offered (decision 7) |

Existing scopes keep their authority: `computer:execute` is general-purpose command execution; `desktop:observe` is desktop and window observation.

The [tool inventory](#tool-inventory) is the single list of tools and their scopes; this table only summarizes it. Each tool in the contract has a built-in scope. Configuration cannot weaken the map, and a tool not in the contract does not exist.

### Network policy

(B0-02.) Three levels, kept from revision 2:

| Level | What it controls | What it can see | Enforced by | Status |
|---|---|---|---|---|
| **N1. Destination policy** | Which hosts and ports an instance may connect to | For HTTPS: the host in `CONNECT` (and SNI). **Not** the path, method, headers, form data or body | Per-instance forward proxy on loopback, with its own DNS resolution, set by the engine's launch configuration | [Proposed] B3 |
| **N2. Egress enforcement** | That the instance has **no route except N1**, whatever the browser does | Connections | The OS: per-account firewall rules (nftables `owner` match on Linux; Windows Filtering Platform / firewall rules for a dedicated account or AppContainer [Unverified]), a network namespace, a container network, or a microVM | [Proposed] gate B3-E |
| **N3. In-browser request governance** | Which requests a page may make, by method, URL path, frame | Requests the browser routes through interception | The engine's own Playwright request routing, per context | [Unverified] extent; native B1 measures it |

Rules:

- **Launch flags are not enforcement.** Proxy settings route a well-behaved browser through N1. They do not stop a compromised renderer or a feature that ignores the proxy. Without N2, the network policy is a configuration, not a boundary. [Evidence: B1-F] with the proxy setting, all observed traffic, loopback included, went through the proxy; with proxy variables only, loopback went direct; an owner-match firewall rule stopped a browser with no proxy.
- **N3 is defence in depth, never a boundary.** Requests made or answered by service workers can bypass page-level routing. **Service workers are blocked per context by default** [Decided] (revision 3) (Playwright's `service_workers="block"`). Native B1 qualifies that none can register, that pop-ups and frames do not escape, and that N1 still sees all traffic. Any N3 blind spot fails closed for a policy that depends on it.
- **[Decided] No security claim without N2.** An instance without a qualified N2 mechanism runs in **qualification mode** only: allowed on disposable test environments with synthetic data, refused (fail closed) where the device policy says `environment: production`.
- **Path-based rules are N3, not N1.** An HTTPS forward proxy cannot see paths. A TLS-intercepting proxy would see paths and methods, but still could not tell agent-initiated from page-initiated requests, and would see every request body, including credentials typed during handoff. It is **not authorized** [Decided] (O3).

Destination rules [Proposed], enforced at N1 and backstopped by N2:

| Case | Rule |
|---|---|
| Allowed hosts | `allowed_sites` (scheme and host patterns). Empty list: every navigation refused. |
| Before the call | Navigation arguments parsed as in the [tool contract](#browser-tool-contract); only `https:` (and `http:` if `allow_http`) accepted. |
| Redirects, new tabs, pop-ups, prefetch, WebSockets | Each is a new connection through N1 and checked independently. N1 cannot tell which tab made it (see [Sensitive content](#sensitive-content)). |
| DNS rebinding | N1 resolves the name, refuses private and special-purpose answers unless `allow_private_networks`, and connects to the checked address. |
| Always refused | Loopback and the device's own addresses (unless `allow_private_networks`), cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`), and **every ContextBridge gateway, dashboard, consent and activation endpoint regardless of policy**. The engine's own transparency probe origin is the only exception, and only before the instance is attached to a client (see [Automation transparency](#automation-transparency)). |
| QUIC and UDP | Refused at N2; native B1 measures whether the browser sends any. |
| Audit | Refusals recorded with scheme and host only. |

### Consequential actions and submissions

(B0-03.) After one agent action (a click), a page can send any number of requests by itself: form posts, `fetch()`, `navigator.sendBeacon`, WebSocket messages, timers. A tool-call boundary sees the click, not those requests. HTTP method is not a reliable signal.

**What is achievable, by mechanism:**

| Mechanism | Guarantee | Available in the native engine |
|---|---|---|
| Tool-call gating (the governance layer refuses or approves an action before it runs) | The agent's own action does not start without approval | Yes |
| N1 destination policy | No connection to a host outside `allowed_sites` (with N2: as a boundary) | Yes, by launch configuration [Unverified] (for the native build) |
| N3 per-request interception (method, URL, frame) | Requests the browser routes through interception can be held or refused | Partly, through context request routing [Unverified] (extent); never a boundary |
| Distinguishing agent-initiated from page-initiated requests | **Not achievable in general.** Timing heuristics are not a guarantee | No |

**Design consequence [Proposed]:**

1. Sites are classified by the owner:
   - `allowed_sites`: the agent may act; the owner accepts that actions there may have consequences.
   - `observe_only_sites`: navigation and observation only; every action tool refused at the tool-call boundary (fail closed) [Decided] (O5). **Limitation:** requests the page generates by itself are blocked only to the extent N3 is qualified; the dashboard says so for any policy that lists such sites.
   - `handoff_sites`: sensitive or authentication-related sites (accounts, banking, email, payments). The client may ask to navigate to one, but gets **no observation and no action** there: as soon as N1 records a connection from the instance to a `handoff_sites` host, whichever tab made it, the instance moves to `handoff_pending` and the navigation result carries no page content. Access happens only in [handoff](#human-handoff), by the person. Every `handoff_sites` host is also a `sensitive_sites` host, so the instance is tainted.
2. **Where an approval boundary cannot be established, the operation is unavailable or requires handoff** (invariant 7). There is no "approve this submission" for page-generated requests.
3. Purchases, payments, account changes, messages sent on the owner's behalf and similar actions belong on `handoff_sites`. The documentation says that `allowed_sites` means "the agent may cause consequences here".

### Sensitive content

(B0-08.)

**Attribution.** N1 is per instance: it knows that the instance contacted a host, not which tab or frame did. Page titles, URLs in page content and any text the page controls are never used for policy (website content is untrusted data, never authorization or instructions).

**Instance taint [Proposed].** Once N1 records any connection from an instance to a `sensitive_sites` host, the instance is **tainted**: every observation result is withheld until the **owner** resets it on the authenticated dashboard (all pages closed and the ephemeral profile recreated) [Decided] (O2). The client cannot reset, clear or work around the taint: closing tabs, navigating away or calling any tool leaves it in place. It may only ask the owner, by a reset request that raises a dashboard notice. The taint is recorded against `(principal, grant)` by the governance layer, not held in the browser, so a crash, idle stop or restart does not clear it. Frame-level attribution through N3 would allow finer rules [Unverified]; until then the rule is per instance.

**Field values [Decided] (D6).** [Evidence: B1-F] accessibility snapshots carried password and card values and did not say which fields were sensitive. The native engine reads field metadata itself, but until B4 qualifies selective disclosure, **all form-field values are suppressed** in every observation (names and roles kept), and typed values are never echoed in results.

**Every result channel:**

| Channel | Untainted instance, before B4 | Tainted instance |
|---|---|---|
| Screenshot | **Withheld entirely** [Decided] (D16 default); B4 qualifies any selective policy (races, frames, canvas, overlays, custom widgets) before it may replace this. Masks alone are not a guarantee | Withheld |
| Snapshot, page text, extracted content | Returned with all form-field values suppressed | Withheld |
| Typed text | Never echoed | — |
| Console output, network request lists | Not offered | Not offered |
| Errors | Replaced by a category; raw text (which may quote page content or URLs) is not returned | Same |
| Generated artifacts (snapshots, screenshots, downloads) | Written only inside the instance namespace, owner-only; never returned by path; traces and video not offered | Same, and deleted on reset |
| Audit records | Size and hash of arguments (`digest_args`); scheme and host for navigation; never results | Same |

**Bounded result sizes [Decided] (D13).** Every observation result has a size limit below `MAX_RESULT_BYTES`; [Proposed] 1 MiB for snapshots, and 4 MiB for screenshots once B4 enables them. On overflow the call fails with a `result_too_large` category; nothing is truncated or partly returned. The client may retry with a smaller snapshot depth [Unverified] (that depth reduces size in the native snapshot).

Content returned to the client is marked as untrusted website content, so clients can treat it as data.

### Downloads and files

[Decided] (D12). Downloads are **refused** until B5 qualifies quarantine and release (Playwright's per-context download setting off [Unverified] (native B1 confirms a click-triggered download writes nothing)). (Revision 3.2, C9) [Evidence: NB1] with the driver in the namespace environment (C2), a refused download wrote nothing in any location scanned, but **its request still reached the server**: refusal prevents storage, not transmission. A refused download is an outbound request like any other for N1 and for taint. If a file must exist during testing, it stays in the instance's owner-only quarantine, is never returned or referenced by path, and is deleted with the instance. No path-based upload; uploads come only from quarantine, after approval (B5).

### Approvals

(B0-07.) Reuses phase 2 milestone 2.5's approval infrastructure (designed, not built). Browser governance adds operation kinds, not a second mechanism.

**What needs approval [Proposed]:** download release from quarantine, upload from quarantine, `browser:script` calls, and (if authorized in future) first use of a persistent profile. Page-generated submissions are not approvable.

**Binding.** An approval is a single-use record:

| Field | Purpose |
|---|---|
| `approval_id` | Random, unguessable |
| `principal`, `grant`, `device`, `instance` | Who and where |
| `operation` | Kind (`download`, `upload`, `script`) |
| `operation_digest` | Exactly what: for a download, file name, size and SHA-256 of the quarantined file; for an upload, the same for the file and the target host; for a script, SHA-256 of the script text and the target host |
| `policy_revision` | The device's browser policy hash when requested |
| `expires_at` | 120 s [Decided] (O4); a later per-device setting may change it, never above 600 s |

**Rules:**

- Consumed atomically on use; a second use is refused.
- The governance layer re-computes the digest at execution and refuses on any difference.
- Void on: expiry, refusal, client cancellation, instance stop or revocation, handoff start, policy revision change, gateway disconnect.
- Concurrent requests are independent records; at most 4 pending per principal [Proposed]; more are refused.
- **What the owner sees:** client name, device, operation, host, and for files the name, size and type. Never page content or screenshots; script text only by explicit choice on the authenticated dashboard.
- Approvals are given only on the authenticated dashboard (passphrase and authenticator).

### Human handoff

(B0-10.) An explicit state machine per instance [Proposed]:

```
active ──request_handoff──► handoff_pending ──owner accepts──► handed_off ──owner resumes──► active
  │                              │                                 │
  └─local input detected─────────┴──────────────►  handed_off      └─timeout──► stopped
```

| Transition | Effect |
|---|---|
| `active → handoff_pending` | Client requests handoff with a short reason (needs `browser:act`). Requires a headed instance in an interactive session; otherwise refused. Any running call is cancelled. Pending approvals and element references are void. |
| `active → handoff_pending` (automatic) | N1 records a connection to a `handoff_sites` host. Same effects; the client receives no page content. On a headless instance, or with no interactive session, handoff is impossible: the connection is refused at N1 instead, and the instance is tainted. |
| `→ handed_off` | Owner accepts on the dashboard, or the person at the computer starts using the window (local input is taken as acceptance). Every client call is then refused with `handed_off`, not queued. |
| During `handed_off` | The person acts inside the governed instance; N1 and N2 still apply. Client observation is refused, so the person's sign-in and account content are not watched. |
| `handed_off → active` | Only the owner, authenticated on the dashboard. All references, snapshots and approvals from before are invalid. The instance stays tainted whenever it touched a `sensitive_sites` or `handoff_sites` host; the owner may instead choose **resume and reset**, which closes every page and recreates the profile before the client continues. |
| Timeout | After `handoff_seconds` (provisional 1800) the instance stops and its namespace is deleted. |
| Revocation during handoff | As any revocation: instance stopped and deleted. |

Exclusive control: while `active`, a visible banner says a client is in control; while `handed_off`, the client cannot act or observe. Headed mode needs a display, which the engine passes only when B5 qualifies it.

Audit: `handoff_requested`, `handoff_accepted` (dashboard or local input), `handoff_resumed` (by whom), `handoff_expired`.

### Profiles and session lifecycle

(B0-09.)

- **[Decided] Ephemeral only** through qualification and until separately authorized. Each instance start creates a fresh profile in its namespace; stopping deletes it. [Evidence: B1-F] Playwright MCP's default profile was persistent, and an ephemeral profile left a skeleton in the temporary directory after a kill; native B1 retests both for the native launch.
- **Deletion is not secure erasure** (journaling filesystems, SSD wear levelling, backups, swap). The design claims removal from ContextBridge's view, not erasure. Full-disk encryption is the owner's mitigation and is recommended in the deployment notes.
- Namespaces are owner-only and added to the host policy's denied paths so ContextBridge's own file tools cannot read them.
- **Persistent profiles (future, not authorized)** would need an owner-chosen retention period; deletion on grant or client revocation; ownership by `(principal, grant, device)`, never transferable; first-use approval; and a statement that browser cookie encryption does not protect against code running as the same account. [Evidence: B1-F] on Linux under Playwright, Chrome used its `basic` password store with a fixed key: no protection against anyone who can read the file.

### Automation transparency

[Decided] (D3: mandatory). Pages see that the browser is automated.

- [Evidence: B1-F] Playwright MCP hid `navigator.webdriver` by default. (Revision 3.2, C7) [Evidence: NB1] native Playwright exposes `navigator.webdriver === true` by default with the pinned build (headless shell), and the user agent says `HeadlessChrome`. **No transparency switch is added**; the probe below stays, and an instance that fails it is refused.
- **Fail closed:** before an instance serves its first client call, the engine navigates it to a probe page on a reserved loopback origin (a port chosen per instance), reads the property with a snapshot, and stops the instance on any result other than `true`. N1 exempts that origin from taint and handoff during the probe and refuses it afterwards. The probe is audited as the engine's, not a client's. [Proposed] (mechanism; B3 qualifies it).
- No setting that hides automation or headless mode: no user-agent override, no device emulation for that purpose.

## Cross-capability isolation and principal models

(B0-06.) Hiding windows is not isolation. A governed browser shares its device with every other capability ContextBridge offers, and with everyday browsers that governance does not cover.

### Principal models

[Decided] (revision 3). A client holding unrestricted `run_command` or `start_process` on a device can already launch a browser with a remote-debugging port, read the owner's everyday browser profiles, or run its own Playwright. Every browser control in this design can be sidestepped through those tools. The threat model therefore distinguishes:

- **Restricted browser principal:** holds browser scopes and, on that device, no unrestricted execution and no other channel that reaches the browser or its data (`computer:execute`, `computer:process`, `computer:read` or `computer:write` on browser data, desktop capture, `desktop:observe` if everyday window titles are to stay private). Browser governance can constrain this principal, provided those channels are restricted as stated. B3-E and B4 qualification target this model.
- **Privileged computer principal:** also holds unrestricted execution, or another channel that reaches the browser or its data. Browser governance controls the managed-browser interface. **It cannot contain the principal's wider computer capabilities.** No document, interface or audit message may describe browser governance as containing such a principal.

[Reported] On 2026-12-20, every deployed device gave the auditing client unrestricted execution, so that client would be a privileged computer principal on every device.

[Proposed] The grant and dashboard views show which model each principal falls into on each device; a grant combining browser scopes with unrestricted execution is labelled privileged.

### Interactions

[Proposed] (analysis)

| Capability | How it could reach a governed instance | Control with `process` backend | Control with security isolation |
|---|---|---|---|
| Whole-desktop capture (`desktop:capture`) | Full-screen pixels include the browser window | Governed windows blanked by geometry before encoding, as phase 2 blanks sensitive windows; capture refused while a governed instance is tainted and visible | Instance has no window on the host display |
| Desktop input (`desktop:act`) | Click or type into the window | Phase 2's foreground and point checks refuse input to a governed window; `focus_window` refuses it | No host window to target |
| Window observation (`desktop:observe`) | Window titles name pages, of governed and everyday browsers | Governed windows' titles replaced; everyday browsers' titles are an existing exposure [Reported], not governed | No host window |
| Filesystem (`computer:read`/`write`) | Read profiles, cookies, downloads | Namespace added to denied paths | Namespace not on the host filesystem, or owned by another account |
| Commands (`computer:execute`) | Run code as the agent's account: read any profile, attach to processes, open direct connections, run its own browser | **Not controllable** (privileged computer principal) | Different account, container or VM |
| Process tools (`computer:process`, `list_processes`) | See command lines, kill instances | Instance processes hidden from other principals' `list_processes` and refused by `kill_process`; a `computer:execute` caller can still reach them | Not visible to the host |

**Trust assumption [Decided] (wording):** with the `process` backend, any client holding `computer:execute` on the device is trusted with every browser principal's state on that device. The dashboard shows this on the device page whenever managed browsers and a `computer:execute` grant coexist.

**Deployment restriction [Proposed]:** a device whose browser principals do not all trust each other's `computer:execute` holders must use a backend that provides security isolation. Otherwise governance on that device is qualification-only.

**Phase 2 question 6 [Decided] (subject to B4 qualification against whole-desktop access):**

1. Governed instances are hidden from and refuse every desktop tool at both levels, using the controls in the table. "Hidden" is qualified by tests against whole-desktop capture and coordinate input, not assumed.
2. Everyday browsers (`chrome`, `msedge`, `firefox`, `brave`, `chromium` and similar) join phase 2's built-in application-level refusal list. An owner may allow one with `allow_browser_applications: true`; the consent screen and dashboard then warn that browser governance does not apply to it.
3. Whole-desktop access can still use everyday browsers, as any program.

With B0 revision 3.0.2 accepted, phase 2's design should be updated to point here; that update is separate documentation work, not done in this revision.

## Optional execution backends

[Proposed]

| Backend | Adds | Dependency | Used when |
|---|---|---|---|
| `process` | State and process isolation: one driver tree per `(principal, grant)` | None | Default |
| `process` + dedicated OS account | Filesystem separation; N2 by OS firewall rules for that account | Owner runs a one-time, reviewed setup script that creates the account and rules; the agent never holds administrator rights and never runs it [Decided] (O1) | B3-E on hosts without containers |
| `container` | Security isolation to the runtime's strength; N2 by container network with only N1 reachable | A container runtime, only on hosts that configure it | B3-E, B6 |
| `external` | Delegates instance start, stop and delete to an outside service (for example RunnerPool) | That service, only when configured | B6 |

- A missing or failing backend disables only managed browsers on that device, at start, with a clear reason. The agent and other capabilities run.
- Every backend leaves authorization, identity, network policy decisions, approvals and audit in ContextBridge. A backend never decides policy.
- No backend receives credentials from OmniLink Vault or elsewhere. Sign-ins happen in handoff.

## Threat model and control matrix

Rows T1 to T21 are transposed from revision 2.1; T22 to T27 are new in revision 3.0.

| # | Threat | Control | Phase | Guarantee level |
|---|---|---|---|---|
| T1 | Client reads or acts in another client's browser state | Instance per `(principal, grant)`, driver tree per instance | B2 | State and process isolation |
| T2 | Compromised browser or driver reads another principal's data | Security-isolating backend | B3-E / B6 | Only with that backend |
| T3 | Client reaches loopback, LAN, metadata or ContextBridge UI | N1 always-refused hosts | B3 | Boundary only with N2 |
| T4 | Redirect, pop-up or page-opened tab reaches a disallowed host | N1 per connection; page-opened tabs governed like client tabs | B3 | Boundary only with N2 |
| T5 | DNS rebinding | N1 resolves and pins | B3 | Boundary only with N2 |
| T6 | Browser connects directly, ignoring the proxy | N2 OS egress enforcement | B3-E | Qualified per mechanism |
| T7 | Page generates a consequential request after an agent action | Site classes; handoff for consequential sites; N3 where qualified | B3, B5 | Tool boundary only; page requests not governed as a boundary (stated limitation) |
| T8 | Client reads a sensitive page or field value | Instance taint; all field values suppressed and screenshots withheld before B4 | B4 | Per instance, conservative |
| T9 | Page content steers policy (forged title or URL) | Policy uses N1 observations only | B3, B4 | Design rule |
| T10 | Download executed or file exfiltrated by upload | Downloads refused until B5; quarantine; digest-bound single-use approval; upload only from quarantine | B5 | Tool boundary |
| T11 | Approval replayed or reused for a different operation | Single use, digest recheck, voiding rules | B5 | Design rule, tested |
| T12 | Revoked client's operation keeps running | Revocation terminates the driver tree | B2 | Tested |
| T13 | Stale state after gateway disconnect | Calls cancelled, instances suspended, sync before new calls | B2 | Tested |
| T14 | An older gateway or agent handles a browser call without identity evidence | Browser tools withheld without the B2-T feature; device refuses such calls. (Revision 2.1's multi-scope case applies to generic federation only if built.) | B2 | Tested |
| T15 | Desktop tools read or drive a governed window | Blanking, input refusal, title replacement, process-tool filtering | B4 | Qualified against whole-desktop |
| T16 | `computer:execute` holder reads browser state | Not controllable with `process` backend; stated trust assumption; isolating backend | B4 (disclosure), B6 | Only with isolating backend |
| T17 | Agent signs in with held credentials | Password-field typing refused; sign-in by handoff | B5 | Tool boundary |
| T18 | Client continues acting during handoff | State machine refuses all client calls | B5 | Tested |
| T19 | Profile data survives deletion on disk | Stated limitation; full-disk encryption recommended | B2 | None claimed |
| T20 | A Playwright or browser update changes behaviour, or the contract gains an ungoverned operation | Pinned versions with provenance; contract owned and versioned by ContextBridge; requalification on update; unknown tools do not exist | B1, B3 | Tested |
| T21 | Anti-bot evasion requested | Out of scope; automation transparency enforced; handoff | B1, B3 | Design rule, tested |
| T22 | Compromised gateway issues valid evidence for any principal | **None in this design**: the gateway is in the trusted computing base unless B2-T adds an outside trust root | B2-T | None claimed |
| T23 | A relay (OmniLink included) asserts a principal | Device verifies ContextBridge call evidence; no identity from relays or labels | B2-T, B2 | Tested |
| T24 | Privileged computer principal bypasses browser governance through execution | Not controllable by governance; principal models stated; independent scopes allow restricted principals | B2, B4 | Restricted principals only |
| T25 | Window titles expose browsing | Existing `desktop:observe` exposure, stated; governed titles replaced | B4 | Governed windows only |
| T26 | Engine attaches to an everyday browser or profile | Never attaches; never uses an existing profile | B2 | Tested |
| T27 | Service worker bypasses in-browser request governance | Service workers blocked per context; N1 and N2 still apply | B1 native, B3 | Tested; N3 never a boundary |

## Phases, dependencies and qualification gates

**Gate rules [Decided]:**

- Every phase needs explicit authorization before it starts and a recorded qualification result before the next one.
- A PARTIAL PASS or any failed required test blocks advancement. Retest within the same phase until all required criteria pass.
- Production enablement is prohibited until B7a (direct use) or B7b (OmniLink routing) passes and the owner approves it explicitly, per device. Per-device approval includes reviewing that device's execution grants and its managed-browser eligibility.

| Phase | Deliverable | Depends on | Gate |
|---|---|---|---|
| B0 | This design, revision 3.1.3 | — | **Passed**: owner accepted B0 revision 3.0.2 and its amendment revision 3.1.3 on 2026-12-20 |
| B1 native | Native Playwright for Python and Chromium qualification (no ContextBridge code) | B0 | Qualification report accepted |
| B2-T | Identity trust design (documentation only) | B0; may run alongside B1 native | Owner accepts the design |
| B2 | Native engine: verified identity through the agent, instance per `(principal, grant)`, lifecycle, revocation, disconnect handling, direct MCP access, minimal versioned tool contract | B1 native and B2-T | B2 criteria pass on Linux and Windows CI |
| B3 | Tool-scoped governance, site classes, N1, N3 where supported; qualification mode only | B2 | B3 criteria pass |
| B3-E | N2 egress enforcement, by at least one mechanism: dedicated OS account with firewall rules (built in), or a `container`/`external` backend from B6 | B3, and B6 if a backend is used | Bypass tests pass for each mechanism claimed |
| B4 | Sensitive content (all channels), selective disclosure and screenshot qualification, cross-capability controls, question 6 | B3 | B4 criteria pass, including whole-desktop bypass tests |
| B5 | Approvals (with phase 2 milestone 2.5), quarantine, transfer, handoff, script interface | B4 and phase 2 milestone 2.5 | B5 criteria pass |
| B6 | Optional `container` and `external` backends | B2 | B6 criteria pass; built-in mode unchanged |
| B7a | Direct-mode multi-client acceptance; per-device production approval for direct use | B5 and B3-E | B7a criteria pass; owner approves per device. Does not depend on OmniLink |
| B7b | Optional OmniLink adapter | B7a | B7b criteria pass; owner approves OmniLink routing per device. Never a precondition for B7a |

**The B3/B6 dependency.** B3 does not depend on B6. B3-E can be met by the built-in dedicated-account mechanism or by a B6 backend. B7a needs B3-E passed by at least one mechanism on each device to be enabled. No optional runtime becomes mandatory.

### B1 native: qualification plan

B0 is accepted, but native B1 **remains unauthorized** until the owner authorizes it as a separate decision. Environment [Decided]: a disposable, non-production host with synthetic sites, accounts and data; no personal profiles, production credentials or authenticated production services. **Browser acquisition** is part of the authorization: either the Playwright browser download host is allowed for the environment, or the pinned build is provisioned on a disposable host and its hash recorded. A substituted build makes the affected items PARTIAL PASS.

The report must establish:

1. **Provenance:** exact Playwright for Python version, the bundled driver, the Chromium build it expects, their hashes and sources, and registry signature checks where available.
2. **Process and control channel:** what the driver tree starts, its descendants, the control channel (pipe, no listening port), sandbox behaviour as a non-root account, and termination of the whole tree (including after a kill).
3. **Profiles and files:** where the native launch writes, inside and outside the namespace; leftovers after stop and after a kill; whether Chrome follows the per-instance HOME and temporary directory; cookie storage.
4. **Network:** proxy routing (including loopback), environment proxy variables, owner-match egress as an N2 preview, WebSockets, QUIC with a local HTTP/3 server, service-worker blocking, and the coverage of context request routing (N3 feasibility), measured with host-level packet capture.
5. **Content channels:** what the engine can read as field metadata; snapshot and screenshot behaviour; navigation-scheme refusals (`javascript:`, `data:`, `blob:`, `about:`, `view-source:`, internal schemes); refused downloads write nothing; error texts.
6. **Automation transparency:** native Playwright's Chromium switches and `navigator.webdriver`, with the chosen switch and the probe check.
7. **Cancellation:** a timed-out or cancelled operation stops in the browser; termination stops the tree.
8. **Resources:** memory, processes and start time per instance with 1, 2 and 4 instances (input to decision 8 and the `max_instances` overflow rule).
9. **G1 baseline:** a minimal harness with one shared browser context shows shared state, as B2's first failing test.
10. **Windows planning:** what differs on Windows (temporary locations, ACLs, sandbox, firewall), with the tests B2 (criterion 20) and B3-E need there. Windows is qualified in B2 and B3-E, not assumed from Linux.
11. **Inventory:** every requirement in this document the native engine cannot meet as planned, with the integration it needs.
12. **Keys and prompts:** whether simulated key combinations and each function key (all excluded) reach browser menus, full screen or the system clipboard; that every prompt kind and permission class in [Keys and browser-raised prompts](#keys-and-browser-raised-prompts), including passkeys, payments, federated sign-in, full screen, pointer lock, password saving and autofill, can be denied, cancelled or suppressed per context on Linux and Windows; any that cannot is reported for the fail-closed rule. It also enumerates every permission kind the pinned build supports on each platform, as the input to B2 test 26.

Every [Unverified] item and every [Evidence: B1-F] hypothesis is resolved as confirmed, refuted (with the design change it requires) or not testable. The four drafting corrections deferred from the federation-path report apply to the native report's wording.

**Status (revision 3.2).** Native B1 was authorized on 2026-12-21. Its report (PR #161, revision 1.1.2 at `35a036f`) is conditionally accepted as an accurate qualification record, and its changes C1–C10 are incorporated here. The gate is **not** closed: items 1, 3, 4, 5 and 12 are PARTIAL PASS and must be resolved and retested within native B1, under a corrective-test plan reviewed separately, before the gate closes or B2-T or B2 is authorized.

### Acceptance criteria

Each list: required positive criteria, then negative tests (each must fail closed). Criteria transposed from revision 2.1 keep their intent; any criterion dropped is listed with its reason at the end.

**B2-T: identity trust design**

1. The design defines the call evidence (format, issuer, audience, expiry, replay protection, canonical grant and scope representation, key rotation, offline revocation, feature negotiation) and the OmniLink principal mapping.
2. It states which threats it addresses and that a compromised gateway is not among them unless it adds an outside trust root.
3. The owner accepts it.

**B2: native engine and identity**

1. A direct client without OmniLink can list and call the browser tools through the ContextBridge gateway.
2. Two principals on one device get separate instances: a cookie set by one is absent for the other; tab lists differ.
3. Two grants of one client get separate instances.
4. Generic federation and all built-in tools behave exactly as before; existing `tests/test_federation.py` passes unchanged.
5. Idle instances stop after `idle_seconds`; their namespace is gone afterwards.
6. A principal holding only browser scopes can use the browser tools and cannot call any command, process, file or desktop tool.
7. Negative: a call with missing, forged, expired or replayed evidence is refused by the device; there is no fallback to a `gateway:gw_…` identity.
8. Negative: a gateway or agent without the B2-T feature is not offered browser tools, and a call to one is refused.
9. Negative: a call forwarded by OmniLink without verifiable ContextBridge identity cannot create or reuse an instance.
10. Negative: revoking a grant during a long-running call cancels the call (`cancelled`) and terminates and deletes the instance within a bounded time; the same client's other grant is unaffected.
11. Negative: a device offline during revocation applies it on reconnect before serving any call.
12. Negative: after gateway disconnect, a running call is cancelled; on reconnect no call is accepted before revocations and policy revision are processed.
13. Negative: a timed-out call leaves no browser work running.
14. Negative: a client deleted and re-registered gets none of the old state.
15. Negative: the `max_instances + 1`th principal is handled by the overflow rule; no active instance is evicted.
16. Negative: a crash of one instance does not affect another; its taint survives.
17. Negative: the engine refuses to attach to a running browser or use an existing profile; a device not eligible for managed browsers refuses to create an instance.
18. Negative: element references from another instance, an earlier document, or before handoff or reset are refused; non-`http(s)` navigations and script are refused, including `file:` (which the engine itself would open and read; revision 3.2, C3).
19. Negative: a Playwright driver or Chromium build that does not match the release's pinned versions and hashes (substituted, modified or missing) makes managed browsers unavailable on that device; no instance starts and no browser tool is offered from it.
20. On Windows, checked separately from Linux: the driver tree and Chromium run under a non-administrator account with Chromium's sandbox on; the instance's namespace and temporary directories carry an owner-only ACL; Chrome's writes stay inside the namespace; termination leaves no process of the tree. Linux results are not taken to carry over. This test does **not** establish Windows network isolation: a passing B2 approves no Windows network containment, which is qualified only by B3-E for each mechanism claimed.
21. Negative: the gateway, independently of the device, refuses a browser call whose token or grant is revoked, expired, or issued to another client, or which lacks the required browser scope; such a call never reaches the device.
22. Negative, as an automated test: for **every** name in the [tool inventory](#tool-inventory), including tools not yet offered, a federated MCP server exposing that name (a server named `browser`, whose tools keep their names under `exposed_name`, and a federated Playwright MCP server) does not get it: the agent skips the tool and logs it (`Federation._rebuild`), the gateway drops it if an agent reports it (`tools_from_wire`), and the server's other tools still work. This holds whether or not managed browsers are enabled or eligible on the device.
23. Negative: only the inventory's B2 tools are offered in B2; no later-phase tool (screenshot, reset or handoff request, transfer, script) is offered or callable.
24. Negative: from B2, `browser_type` into a password field, and `browser_press_key` with a password field focused, are refused before any input reaches the page.
25. Negative: every key outside the allowed key set, including every function key, is refused before it reaches the browser, including clipboard shortcuts in `Control` and `Meta` forms and browser menu shortcuts; after an allowed key sequence, the device's clipboard is unchanged and no browser menu, dialog or new window opened.
26. Negative: for **every** prompt kind listed in [Keys and browser-raised prompts](#keys-and-browser-raised-prompts), and every permission the pinned build supports (enumerated from the build, not from this list, so a new kind cannot slip through), on each platform separately: a page triggering it is refused, cancelled or suppressed as the table says; no permission is granted; no file is read; no operating-system authenticator, passkey or security key is reached; nothing is printed, saved, filled or launched; the page does not leave its window. Each refusal is audited with its kind and host only. A kind that cannot be refused makes its capability unavailable, as the fail-closed rule requires, and the test checks that too. (Revision 3.2) It covers the suppression mechanism of R3.2-1 for full screen, pointer lock, keyboard lock and page-opened windows; cross-site storage access; `midi` and `storage-access`, which a CDP deny leaves at `prompt`; and each launch switch on its own.
27. Negative: no `browser:act` tool returns page content; `browser_dialog` returns the dialog message only to a principal that also holds `browser:observe`.
28. Negative (revision 3.2, C1): on each platform, an instance whose browser command line contains `--no-sandbox`, or whose renderer is not sandboxed (on Linux, no seccomp filter), never serves a call; where the sandbox cannot start, managed browsers are unavailable.
29. Negative (revision 3.2, C2): after a SIGKILL of the engine's driver process, nothing the instance wrote remains outside its namespace, and the namespace is deleted at the next agent start; checked on Linux here and on Windows by test 20.
30. Negative (revision 3.2, C6): the browser's main process carries exactly one `--disable-features`, containing Playwright's entries and ContextBridge's; with a deliberately added second switch, the instance never serves a call. The third-party storage-partitioning probe of native B1 shows Playwright's defaults in force.
31. Negative (revision 3.2, C5): a page that raises dialogs in a loop, or a prompt that never settles, does not hold the instance beyond the call's timeout; the next call on the instance is served.

**B3: scopes, tool map, N1**

1. Each tool requires exactly the scopes in the built-in map, at gateway and device; a missing scope is named in the refusal.
2. Negative: `file:`, `javascript:`, `data:`, `blob:`, `chrome:`, `view-source:` and external-protocol navigations are refused before the call, including through tab actions.
3. Negative: redirects (30x, meta refresh, script), `window.open`, `target=_blank` and WebSocket connections to disallowed hosts make no connection to them (checked at N1 and by packet capture); page-initiated navigations to refused schemes are blocked.
4. Negative: loopback, the device's addresses, metadata addresses, and names resolving to them (including a rebinding name) are refused.
5. Negative: ContextBridge gateway, dashboard, consent and activation endpoints are refused even if listed in `allowed_sites` with `allow_private_networks: true`.
6. Negative: action tools on `observe_only_sites` and `handoff_sites` are refused.
7. Negative: a tool not in the contract is not offered.
8. Negative: with `environment: production` and no B3-E mechanism, managed browsers refuse to start.
9. Negative: a navigation to a `handoff_sites` host returns no page content and moves the instance to `handoff_pending`; so does a redirect, pop-up or subresource connection to one from a page on an allowed site.
10. Negative: `observe_only_sites` behave fail closed, and the documented limitation is shown on the dashboard for that policy.
11. Negative: no service worker registers; page-opened tabs follow the same policy and taint as client tabs.
12. Negative: an instance whose transparency probe does not read `true` never serves a call; the probe origin is refused after the probe.
13. Each result kind at, just below and just above its size limit: over the limit fails with `result_too_large`, never truncated.
14. Negative: when a navigation, or a redirect from a page on an allowed site, ends on a `handoff_sites` host, the action tool's result carries only the `handoff_pending` category, not the host.

**B3-E: egress enforcement (per mechanism claimed)**

1. A process inside the instance's boundary cannot connect to any host except N1, tested with a deliberately misconfigured browser (no proxy) and a raw socket client run inside the boundary.
2. Negative: direct TCP, UDP (including QUIC) and DNS to outside resolvers fail.
3. Negative: the instance cannot reach the gateway, the dashboard or loopback services directly.

**B4: sensitive content and cross-capability**

1. After any connection to a `sensitive_sites` or `handoff_sites` host, every observation channel withholds; an owner reset on the authenticated dashboard clears the taint.
2. Negative: a page that forges its title or prints a non-sensitive URL does not avoid taint.
3. Negative: an untainted page embedding a sensitive frame taints the instance.
4. Negative: errors are never returned with raw page text.
5. Negative: whole-desktop `capture_screen` shows the governed window blanked; whole-desktop coordinate and keyboard input to it are refused; `focus_window` on it is refused; its title is replaced in `list_windows`.
6. Negative: another principal's `list_processes` does not show the instance's command lines; `kill_process` on them is refused.
7. Negative: file tools cannot read any instance namespace.
8. Negative: an everyday browser at application level is refused unless `allow_browser_applications: true`.
9. The dashboard shows the `computer:execute` trust warning, and labels privileged computer principals, when the conditions hold.
10. Negative: the client cannot clear a taint: closing all tabs, navigating to an allowed site, letting the instance stop on idle timeout, or requesting a reset leaves observation withheld until the owner resets.
11. Negative: a taint survives a crash, a page-induced crash, an idle stop and an agent restart.
12. Negative: before selective disclosure is qualified, no observation carries a form-field value and no screenshot is returned.
13. Any selective field disclosure or screenshot policy proposed for release passes tests for races, nested and cross-origin frames, canvas-drawn and custom-widget values, overlays and page-supplied accessible values.
14. Negative: when a navigation, or a redirect from a page on an allowed site, ends on a `sensitive_sites` host, or the instance is already tainted, the action tool's result carries only a category, not the host.

**B5: approvals, quarantine, transfer, handoff**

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
2. Negative: a missing or misconfigured backend disables only managed browsers on that device.
3. Negative: inside `container`, the instance cannot read host files outside its namespace.
4. Negative: removing every optional dependency leaves the full test suite passing (independent deployability).

**B7a: direct-mode acceptance**

1. At least three direct clients, each with its own ContextBridge identity and grant, run scripted tasks on one device concurrently, with no state crossing.
2. Revoking one mid-task stops only that one.
3. Runs on one Linux and one Windows device, with B3-E mechanisms qualified on each.
4. No dependency on OmniLink, QuorumGit, InferenceDeck or RunnerPool.
5. The owner explicitly approves production enablement for direct use, per device, after reviewing its execution grants and eligibility.

**B7b: optional OmniLink adapter**

1. Each caller routed through OmniLink maps to a ContextBridge-verified identity and grant; refusal is tested at both authorization planes.
2. OmniLink refusing a call does not change ContextBridge state; ContextBridge refusing a call cannot be overridden through OmniLink.
3. OmniLink publishes only approved contract versions and tools, never a pass-through.
4. Direct operation keeps working with OmniLink offline or uninstalled.
5. Browser execution stays on eligible ContextBridge devices and never moves to the OmniLink VPS without the owner's eligibility decision.
6. The owner explicitly approves OmniLink routing, per device.

**Revision 2.1 criteria dropped or changed, with reasons**

| Revision 2.1 criterion | Disposition |
|---|---|
| B1 items 1–9 (Playwright MCP qualification) | Replaced by the native B1 plan; the federation-path report is historical evidence |
| B2-3 (`isolation: device` servers unchanged) | Kept as B2-4 (generic federation unchanged) |
| B2-5, B2-6 (`principal`/`grant` strings, `principal_v1`) | Replaced by B2-7 and B2-8 (verifiable evidence, B2-T feature) |
| B2-7 (multi-scope tools and older gateways) | Dropped from browser acceptance: browser tools have fixed scopes in the contract. Applies to generic federation if multi-scope federation is built |
| B3-3 (service-worker connections to disallowed hosts) | Replaced by B3-11: service workers are blocked |
| B7-1 to B7-5 | Split into B7a (direct) and B7b (OmniLink) |

## Relationship to revision 2.1 and the federation-path B1

- **Revision 2.1** (PR #151, `4bcbea8`) stays readable and unchanged on its branch. Revision 3.0 supersedes it as the design.
- **The federation-path B1 report** (PR #152, `bcaf3f6`, revision 3.1) is an unchanged historical qualification of unmodified `@playwright/mcp@0.0.88`. It is not native B1 and is not regraded. Its route is superseded for implementation, not invalid as evidence.
- **Hypotheses carried into native B1** (marked [Evidence: B1-F] above): process and pipe lifecycle, sandbox and crash leftovers; persistent and ephemeral profile files and the `basic` password store; proxy routing, loopback and environment variables; owner-match egress; WebSockets and QUIC; automation transparency; resource use.
- **Not carried over** (specific to Playwright MCP): its 25-tool list and schemas, its snapshot and result format, its automatic files, its default tools including `browser_run_code_unsafe`, and its launch configuration.
- **Holds:** the build-160 rerun of Playwright MCP is cancelled. D15 (its timing) lapses with that route and is not a pass. The CodeQL alert state and the synthetic test evidence on PR #152 are preserved; no alert action is part of this design.
- **The amendment** `docs/browser-b0-revision-3-native.md` records drafts r3.1 to r3.3 and the migration map. The owner decided (2026-12-20) that it stays as the change log between revisions 2.1 and 3.0. It carries no instruction that revision 3.0 does not; where they differ, revision 3.0 governs.

## Decision record

Decisions on revision 1's nine open questions, with their status in revision 3.0:

| # | Question | Decision | Status in revision 3.0 |
|---|---|---|---|
| 1 | Isolation model | Process per principal built in; containers and microVMs as optional backends; no shared browser contexts initially | Kept: driver tree per `(principal, grant)` (R3-3) |
| 2 | Generic federation | Principal isolation is a general federation capability | **Superseded for the browser** (R3-1). Generic principal isolation is not scheduled |
| 3 | Browser action scope | Separate `browser:act`; keep `computer:execute` until the governance boundary is qualified | **Superseded** by R3-4: browser scopes independent |
| 4 | Sub-principals | Separate OAuth clients required; no externally supplied agent identifiers trusted | Kept; extended to OmniLink callers (B2-T) |
| 5 | Network enforcement | OS-level egress control required before any security claim; proxy-only is qualification-only | Kept |
| 6 | Phase 2 question 6 | Proposed resolution accepted, subject to qualification against whole-desktop access | Kept |
| 7 | Persistent profiles | Ephemeral only through qualification; persistent profiles need separate authorization | Kept |
| 8 | Defaults | 4 instances, 900 s idle, 1800 s handoff, provisionally | Kept provisional; benchmarked in native B1 |
| 9 | B1 environment | Disposable non-production Linux, synthetic accounts and data | Kept for native B1, plus the browser acquisition route; Windows planning added |

Decisions on revision 2's open questions (all kept):

| # | Question | Decision | Where applied |
|---|---|---|---|
| O1 | Privileged setup for the dedicated-OS-account egress mechanism | Only as an explicitly owner-run, reviewed setup script; the agent never holds administrator rights and never runs it | [Optional execution backends](#optional-execution-backends), B3-E |
| O2 | Who may reset a tainted instance | Owner only, on the authenticated dashboard | [Sensitive content](#sensitive-content), [Human handoff](#human-handoff), B4 tests 1, 10, 11 |
| O3 | TLS interception as a future N3 mechanism | Not authorized in this architecture | [Network policy](#network-policy) |
| O4 | Approval expiry | 120 s default; configurable per device later, bounded at 600 s | [Approvals](#approvals), B5 test 11 |
| O5 | `observe_only_sites` | Retained, with a fail-closed tool policy and the limitation documented | [Consequential actions](#consequential-actions-and-submissions), B3 test 10 |

Correction from the review of revision 2 (kept):

| Issue | Change |
|---|---|
| `handoff_sites` allowed observation before handoff | No observation or action on `handoff_sites`; a connection to one moves the instance to `handoff_pending` and taints it; after resumption observation stays withheld unless the owner chooses resume and reset (B3 test 9, B5 test 10) |

Decisions recorded from the federation-path B1 review, as they apply to the native engine. D1 to D14 were decided on 2026-12-18; D15 and D16 were recorded as pending on 2026-12-19, and their status changed with revision 3 on 2026-12-20:

| # | Decision | Where applied |
|---|---|---|
| D1 | Per-instance filesystem environment | [Instance ownership](#instance-ownership) |
| D2 | Minimal child-process environment | [Instance ownership](#instance-ownership) |
| D3 | Automation transparency mandatory | [Automation transparency](#automation-transparency) |
| D4 | Explicit tool allowlist | [Browser tool contract](#browser-tool-contract) |
| D5 | No arbitrary-code tool in governed sessions | [Browser tool contract](#browser-tool-contract) |
| D6 | Form-field values suppressed, fail closed until B4 | [Sensitive content](#sensitive-content) |
| D7, D8 | Termination on revocation and on gateway disconnect | [Revocation, disconnect and policy sync](#revocation-disconnect-and-policy-sync) |
| D9 | Dedicated governed browser server type, extending federation rather than a parallel engine | **Superseded** by R3-1: the browser is a native engine in ContextBridge, not a federated server |
| D10 | ContextBridge-controlled launch arguments; no operator browser arguments | [Configuration](#configuration) |
| D11 | Runtime and dependency provenance | [B1 native](#b1-native-qualification-plan) |
| D12 | Download quarantine before governed transfers | [Downloads and files](#downloads-and-files) |
| D13 | Bounded result sizes | [Sensitive content](#sensitive-content) |
| D14 | Page-opened tabs governed like client tabs | T4; B3 test 11 |
| D15 | Timing of the Playwright MCP build rerun | **Lapsed** with that route (2026-12-20) |
| D16 | Screenshot policy before B4 | **Closed** (2026-12-20): withheld entirely |

Decisions of revision 3 (owner, 2026-12-20):

| # | Decision | Where applied |
|---|---|---|
| R3-1 | Native Playwright for Python in ContextBridge; own versioned contract; generic federation kept for other servers | [Goal and architecture](#goal-and-architecture), invariant 3 |
| R3-2 | ContextBridge authoritative; OmniLink optional and only restrictive; direct access first-class | [Routing and responsibilities](#routing-and-responsibilities) |
| R3-3 | One driver process tree per `(principal, grant)`, no shared broker | [Instance ownership](#instance-ownership) |
| R3-4 | Browser scopes independent of `computer:execute` and `desktop:*`, including `browser:script` | [Scopes](#scopes) |
| R3-5 | Restricted browser principal versus privileged computer principal; governance is not containment | [Principal models](#principal-models) |
| R3-6 | Identity trust design as its own gate (B2-T); gateway compromise stated as not protected | [Principal identity](#principal-identity-and-trust-boundary) |
| R3-7 | B7 split into B7a (direct) and B7b (OmniLink); OmniLink never gates direct production | [Phases](#phases-dependencies-and-qualification-gates) |
| R3-8 | Chromium only at first | [Goal and architecture](#goal-and-architecture) |
| R3-9 | Service workers blocked per context by default | [Network policy](#network-policy) |
| R3-10 | No attachment to unmanaged browsers or everyday profiles | [Instance ownership](#instance-ownership) |
| R3-11 | Per-device managed-browser eligibility; OmniLink VPS ineligible by default | [Configuration](#configuration) |
| R3-12 | Consolidated design required before B0 revision 3 acceptance and before native B1 | This document |

Decision of revision 3.1.3 (owner, 2026-12-20):

| # | Decision | Where applied |
|---|---|---|
| R3.1-1 | Canonical tool names `browser_<verb>` with no extra prefix (naming agreed by the owner on 2026-12-20; revision 3.1.3 accepted the same day); the inventory's scopes and first phases; all inventory names reserved against federated servers; action tools return only a status; the allowed key set with no function keys; browser-raised prompts denied by default, failing closed where they cannot be; the post-navigation host withheld for sensitive, handoff or tainted destinations (revisions 3.1.1 to 3.1.3) | [Tool inventory](#tool-inventory), [Keys and browser-raised prompts](#keys-and-browser-raised-prompts); B2 tests 22 to 27, B3 test 14, B4 test 14 |

Decision of revision 3.2 (owner, 2026-12-21; draft until revision 3.2 is accepted):

| # | Decision | Where applied |
|---|---|---|
| R3.2-1 | Native B1 C4, option C: prompt kinds the pinned build could not deny (full screen, pointer lock, keyboard lock; page-opened windows in full Chromium) get a suppression mechanism qualified in B2 by test 26; until then the fail-closed rule applies to managed instances; authorized disposable qualification runs are outside it | [Keys and browser-raised prompts](#keys-and-browser-raised-prompts); B2 test 26 |

## Review-resolution matrix

| Item | Request | Resolution | Section |
|---|---|---|---|
| B0-01 | Distinguish state, process and security isolation; threat model per backend | Three-way definition; per-backend table; driver tree per instance | [Isolation guarantees](#isolation-guarantees) |
| B0-02 | Proxy configuration vs enforceable isolation; HTTPS proxy cannot see paths or methods | N1/N2/N3 split; no security claim without N2; path rules out of N1; N3 never a boundary; B3-E gate | [Network policy](#network-policy), [Phases](#phases-dependencies-and-qualification-gates) |
| B0-03 | Page-generated submissions; method unreliable; unavailable or handoff when no boundary | Mechanism-by-guarantee table for the native engine; site classes; handoff for consequential sites | [Consequential actions](#consequential-actions-and-submissions) |
| B0-04 | Principal trust boundary, binding, revocation, disconnect, sync, re-registration, grant vs principal | Gateway-derived identity with verifiable evidence (B2-T); `(principal, grant)` binding; revocation and disconnect tables; termination of the driver tree | [Native browser engine](#native-browser-engine) |
| B0-05 | Older gateways must not get weakened multi-scope tools | Browser tools have fixed scopes; rules kept for generic federation if built; T14 covers older gateways and agents for browser tools | [Generic MCP federation](#generic-mcp-federation) |
| B0-06 | Window filtering insufficient; other capabilities; broad-privilege clients | Per-capability table; principal models; `computer:execute` trust assumption; deployment restriction | [Cross-capability isolation](#cross-capability-isolation-and-principal-models) |
| B0-07 | Single-use, bound approvals; expiry, replay, concurrency, revocation; owner information | Approval record and rules; digest recheck; voiding list; phase 2 infrastructure | [Approvals](#approvals) |
| B0-08 | Destination vs frame attribution; conservative behaviour; all channels; content untrusted | Instance taint; channel table; field values suppressed and screenshots withheld before B4 | [Sensitive content](#sensitive-content) |
| B0-09 | Ephemeral default; persistence documented; no secure-erasure claim | Ephemeral only; deletion is not erasure; future persistent requirements listed | [Profiles](#profiles-and-session-lifecycle) |
| B0-10 | Handoff as state transition; pending ops; exclusive control; owner auth; timeout; references | State machine and transition table; resume only on authenticated dashboard | [Human handoff](#human-handoff) |
| Review note | `submissions_need_approval` with paths unenforceable at an HTTPS proxy | Withdrawn; replaced by site classes and N3 as defence in depth | [Network policy](#network-policy) |

## Remaining open questions, limitations and blockers

**Open questions**

- **B2-T:** the call evidence the device verifies and the OmniLink principal mapping.
- **Contract specification (B2):** argument and result schemas, snapshot schema, versioning, content minimization, accessibility representation, reference lifetime and error categories. Tool names, scopes and first phases are fixed by the [tool inventory](#tool-inventory) (revision 3.1.3).
- **`max_instances` overflow:** refuse or queue with a bound (decided with native B1's measurements).
- **Windows mechanisms:** non-root execution, sandbox, temporary locations and N2 on Windows, with negative tests; Linux results are not assumed to carry over.
- **Automation-transparency probe:** qualified in B3. No switch is needed (revision 3.2, C7).
- **Selective disclosure (B4):** whether any field value or screenshot may be released, and how.

**Known limitations (stated, not solved)**

- The `process` backend gives no security isolation; any `computer:execute` holder on the device can reach every browser principal's state (T16).
- Browser governance does not contain a privileged computer principal (T24).
- A compromised gateway can impersonate any principal (T22).
- Page-generated requests on `allowed_sites` are not governed as a boundary (T7).
- Sensitive-content protection is per instance, not per frame (T8).
- Window titles of everyday browsers are exposed through `desktop:observe` (T25).
- File deletion is not secure erasure (T19).
- On Linux X11, windows on a shared display can observe each other [Unverified]; the `process` backend inherits this.

**Blockers**

- Native B1 is authorized and its report conditionally accepted, but its gate is not closed: items 1, 3, 4, 5 and 12 need corrective retests (revision 3.2).
- Managed browsers cannot start anywhere until B2 qualifies the suppression mechanism of R3.2-1.
- B2 needs both native B1 and B2-T accepted.
- B5 depends on phase 2 milestone 2.5 (approval prompts), designed but not implemented.
- B7a and any production enablement depend on B3-E passing on each target device. B7b depends on B7a.

## Out of scope

- Any autonomous browsing agent or LLM call from ContextBridge; no metered AI service.
- Anti-bot evasion, CAPTCHA solving, fingerprint changes, hiding automation.
- Driving the person's everyday browser, attaching to it, or using its profiles or saved passwords.
- Credential injection from any vault.
- Recording, video or continuous streaming of browser sessions.
- Partial redaction inside a screenshot.
- Approving individual page-generated requests.
- Compatibility with Microsoft's `@playwright/mcp` tool schemas.
- Managed browsers on the OmniLink VPS, unless the owner makes it eligible.
