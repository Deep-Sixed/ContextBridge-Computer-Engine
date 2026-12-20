# B0 revision 3 — native Playwright execution and optional OmniLink MCP access

**Status: PROPOSED / DESIGN REVIEW ONLY — not accepted. Draft r3.2.**  
**Parent baseline:** B0 revision 2.1, commit `4bcbea8`, PR #151.  
**Prior qualification evidence:** federation-path B1 report revision 3.1, commit `bcaf3f6`, PR #152.  
**Scope:** design and qualification-route change only. No implementation, grants, runtime installation, deployment, or production enablement is authorized.

This document is the proposed **revision 3 architectural replacement** for the browser execution and federation sections of `docs/browser-design.md` revision 2.1. It deliberately keeps that historical baseline unchanged for review and auditability. **Before owner acceptance of B0 r3, the canonical design must be consolidated so that no contradictory federated-browser implementation instructions remain in force; at minimum the complete section-by-section mapping below must be reviewed and approved.** Native B1 additionally requires an accepted single canonical design incorporating this amendment, rather than relying on two documents with incompatible implementation directions. A new authorization is required for each phase.

**Draft r3.2** retains the owner-authorized r3.1 review changes from `440fd8d` and resolves the remaining ambiguities:
- the threat model of device-side verification (section 1);
- a separate identity trust design gate, B2-T (section 6);
- B7 split into B7a, direct-mode acceptance, and B7b, the optional OmniLink adapter, so OmniLink does not gate direct production;
- section 4 and Q3 now agree: a dedicated driver process tree per `(principal, grant)` is required initially;
- a complete migration mapping is provided below and canonical consolidation is a pre-acceptance gate (section 8);
- D16 closed for its default;
- service-worker blocking named as the default to qualify;
- the browser download host made part of native B1 authorization.

## 1. Decision requested

Adopt **native Playwright for Python inside ContextBridge** as the browser execution engine. Expose ContextBridge's **own versioned browser MCP tool contract** through its first-class gateway. **OmniLink ACP may optionally expose that contract to AI clients as an additional, restrictive MCP access plane**, without running its own browser process and without becoming a mandatory dependency.

"Playwright MCP" at the OmniLink client interface is a functional description, **not** a promise of drop-in compatibility with Microsoft's `@playwright/mcp` schemas, annotations, resource names, or release cycle. An official Microsoft-compatible adapter, if ever desired, must be independently designed, versioned and qualified.

### Trust and routing model

```text
Direct MCP client --------------------> ContextBridge OAuth gateway ------+
                                                                         |
Client via OmniLink ACP --> OmniLink MCP access/deny checks --> CB OAuth gateway
                                                                         |
                                                                         v
                                        CB grant verification / authoritative policy
                                                                         |
                                          signed or independently verifiable call identity
                                                                         |
                                              ContextBridge enrolled device agent
                                                                         |
                                         (principal, CB grant)-bound browser instance
                                                                         |
                                       native Playwright Python -> Chromium
```

OmniLink is optional; direct ContextBridge MCP remains a complete supported mode. OmniLink cannot broaden ContextBridge grants, substitute its own asserted principal for a ContextBridge-authenticated principal, or bypass the ContextBridge gateway/device refusal path. The device verifies a ContextBridge-issued authenticated call envelope (or locally verifiable delegated token), including the identity/grant binding and authorization attributes, instead of trusting a bare `principal` / `grant` string on the wire. Protocol mechanism and replay protection are designed in B2-T and implemented and qualified in B2. This document does not claim that today's device verifies such tokens.

**What device-side verification does and does not protect against.** Today the ContextBridge gateway is also the OAuth authorization server, so the gateway issues the evidence the device verifies.
- **It protects against:**
  - identity asserted by any relay or forwarder between the client and the device, OmniLink included;
  - replayed or reordered calls;
  - one principal's call being confused with another's on a shared channel;
  - a call outliving its grant's revocation;
  - a client-supplied label being taken as identity.
- **It does not protect against a compromised gateway.** The gateway holds the signing key, so a compromised gateway can issue valid evidence for any principal. Defending against that needs a trust root outside the gateway, for example an authorization server separate from the gateway, owner-held keys, or per-device grant pinning. That is out of scope unless the owner adds it in B2-T; until then, the gateway stays inside the trusted computing base.

The B2-T trust design must state which of these threats it addresses. It must not describe device verification as independent of the gateway.

**Identity:** The authenticated ContextBridge OAuth client registration and grant bind the instance namespace. An OmniLink-originated call must map to a distinct, ContextBridge-verified principal/grant; treating every OmniLink caller as `gateway:gw_…` is an isolation failure, not an acceptable identity mapping. If individually verifiable caller identity is unavailable, managed browser tools are withheld. Separate sub-agents require separate ContextBridge OAuth identities/grants rather than arbitrary client-submitted labels.

**Enforcement:** ContextBridge's gateway **and device-side policy enforcement** are authoritative. OmniLink may deny more but cannot grant more. Local enforcement must check scopes, device ceiling, identity, per-instance policy revision and lifecycle state. Revocation/disconnect must kill active browser work as specified below. No code running under the browser principal gets a right to alter the policy or assert a different grant.

## 2. Responsibilities and dependency boundary

| Concern | ContextBridge | OmniLink ACP |
|---|---|---|
| Direct MCP browser access | First-class, supported independently | Not required |
| Versioned browser tool contract | Defines, versions, tests; publishes to direct callers | Maps/publishes only authorized tools; no implicit upstream schema guarantee |
| Principal and grant verification | Authoritative ContextBridge OAuth and verifiable device-bound call evidence | Authenticates its caller; uses separately verified CB identity/delegation; may further restrict |
| Permission enforcement | Gateway + device; never overridden | Additional deny/approval checks only |
| Native Playwright and browser runtime | Installed/managed per target device | No Playwright/Chromium requirement on ACP VPS |
| Browser contexts, ephemeral profiles, cancellation | Bound to (principal, CB grant), with owned lifecycle | Routes, observes authorization state; must not keep a bypassing browser session |
| N1, N2, N3 controls | Applied/qualified at execution boundary | May impose additional destination restrictions; not substitute for N2 |
| Audit | Device action and CB principal/grant audit | Upstream client identity, routing/deny audit |
| Optional backends | Process baseline; containers/external optional | Optional access plane, never an execution dependency |

Python Playwright still launches a bundled Node.js driver and Chromium child processes. It does **not** eliminate child-process, pipe-channel, sandbox, crash-cleanup, provenance or cancellation testing. Qualify **Chromium only** initially. Firefox/WebKit require separately authorized browser-specific qualification gates.

## 3. Revision 2.1 invariants preserved

All revision 2.1 invariants survive **except** the implementation preference to reuse Playwright MCP as the browser engine (former invariant 3), which is explicitly replaced by native Playwright; generic MCP federation itself remains available and unchanged for non-browser servers.

Preserve unchanged in intent:
- ContextBridge deploys standalone; OmniLink ACP, OmniLink Vault, QuorumGit, InferenceDeck, RunnerPool, Podman, Firecracker and any other orchestration layer are optional.
- ContextBridge authorization is authoritative; downstream planes can only restrict.
- No autonomous agent reasoning in ContextBridge, no CAPTCHA solving, no anti-bot evasion or fingerprint hiding.
- Fail closed for unsupported/unqualified governance.
- `browser:observe`, `browser:act`, `browser:transfer`, `browser:script`, and non-offered `browser:profile` scopes, with `browser:act` requiring `computer:execute` until a separately approved gate removes that dependency.
- N1 destination proxy, **N2 enforced OS egress** and N3 in-browser interception remain distinct. N3 is defense in depth and **never** an N2 security boundary; no TLS interception or bypass-evasion authorization is implied.
- State/process isolation is not security isolation. Shared OS-account processes offer no cross-principal security boundary.
- Taint follows (principal, grant) over browser crashes, restart and idle stop. **Only the owner** may reset it through the authenticated dashboard.
- `handoff_sites` trigger handoff/taint without exposing page content; owner-only resume and separately owner-only reset. One-time expiry/digest/policy-bound approvals remain required.
- Ephemeral profiles only through qualification; no claim of secure erasure.
- Cross-capability screen, desktop, filesystem, process and network bypasses remain in scope.
- No production enablement before B7a (direct use) or B7b (OmniLink routing), each with explicit per-device owner approval.

Existing native computer tools and generic federation must remain backward compatible; browser capabilities are additive and gated.

## 4. Native engine design obligations

**Owned instance.** Key the instance by an independently validated `(CB principal, CB grant)` pair. Allocate namespace, temporary directory, HOME and browser data directory per instance, with restrictive permissions. **For the initial implementation, use a separate native Python Playwright driver/Node child-process tree per `(principal, grant)` instance, with owned termination and no shared broker.** This matches the isolation objective and makes termination on revocation independently testable. Qualify actual process-tree membership and leftovers in native B1; do not claim that separate processes under one OS account form a security boundary. Never accept directory names derived directly from client input. Bind all pages, frames, service workers, pop-ups, downloads, screenshots, snapshots, pending approvals, events and request interception to that instance.

**No arbitrary execution surface.** Publish a strict built-in tool allowlist. No generic `browser_evaluate`, `browser_run_code_unsafe`, CDP endpoint, arbitrary JavaScript navigation, arbitrary file path, unvalidated tab URL or caller-controlled launch flags in the initial contract. Only `http:` and `https:` navigation after canonical parsing and governance validation. `browser:script` stays withheld until B5, and even then requires a separately reviewed limited interface plus approval.

**Tools and references.** Define a **versioned ContextBridge contract** in B2: navigate, structured snapshot, safe element-ref interaction, tabs, back/forward, wait with bounds, and conservative observation. Separate observation operations from side-effecting tab actions. Element references must be instance-bound, origin/document/revision-aware, non-forgeable, invalidated after navigation, handoff, and reset. The engine owns the snapshot representation, field type metadata, accessible-name model, output caps, and reference validity. This maintenance burden is an explicit cost of the native design.

**Sensitive results.** Before B4, suppress all form-field values in observations, withhold screenshots entirely (this closes D16, from the federation-path B1 report, for its default; selective screenshot policy is a B4 question), prevent typed values being echoed, sanitize errors and page-controlled console/network text, and never expose output file paths. Do not infer sensitivity from a downstream textual snapshot alone. In B4, qualify selective suppression and screenshot masks against races, nested frames, rendered text/canvas, overlays, accessible values and page-supplied strings. Masks are not by themselves a security guarantee. Restrict all results and error channels by explicit size limits.

**Downloads and files.** Deny downloads until the transfer/quarantine implementation is qualified. If files must temporarily exist during testing, confine them to per-instance owner-only quarantine and prevent client retrieval; do not auto-save readable artifacts. Path-based upload is disallowed; approved quarantine-to-upload flow belongs to B5.

**Lifecycle.** Bound queue, concurrency, timeouts, memory/processes, idle and handoff states. A timeout must stop browser work, not merely return to the caller. On grant/client revocation or gateway disconnect, cancel all ongoing calls, terminate the relevant owned process tree where required, invalidate references and approvals, and prevent resumption until revocation/policy sync. Track orphaned driver/browser processes and crash leftovers. B0 revision 2.1's 4 instances/900-second idle/1800-second handoff values remain **provisional**, not native benchmarks.

**Network.** Use per-instance N1 policy plus host-enforced N2 with negative TCP, DNS, UDP/QUIC, loopback, rebinding and private endpoint probes. N3 request routing covers browser-created fetches, redirects, WebSockets, pop-ups, frames and service workers to the extent experimentally demonstrated. Any N3 blind spot fails closed for a policy that depends on it. Requests intercepted or fulfilled by service workers may bypass Playwright's page-level request routing. **Block service workers per context by default** (Playwright's `service_workers="block"` context option); native B1 must qualify that they cannot register, that pop-ups/frames cannot escape this policy, and that N1 still sees all traffic. Do not treat `page.route` as N2 or as a complete N3 boundary.

**Platform:** Browser qualification must run on a normal, non-root execution account with Chromium sandbox enabled. Validate Linux and Windows independently, including Windows TEMP/ACL semantics and firewall. No `--no-sandbox` workaround.

**Provenance:** Pin Playwright Python package, bundled Node driver and Chromium exact build with lock/hash verification and reproducible acquisition. Playwright downloads its browser builds from `cdn.playwright.dev`, which the federation-path B1 container could not reach. Authorizing native B1 therefore includes one of two things: allowing that host for the qualification environment, or a disposable host where the pinned build is provisioned and its hash recorded. Substituting a different build, as the federation-path B1 had to, would make the affected items PARTIAL PASS. Native PyPI or browser build substitutions need explicit evidence, not a silent replacement. No unattended metered API dependency.

## 5. B1 federation evidence: retention and supersession

PR #152 (`bcaf3f6`, revision 3.1) is an **unchanged historical qualification report** of unmodified `@playwright/mcp@0.0.88` on the federation path. It remains a draft and is **not accepted as native B1**. Do not regrade or alter its measurements retrospectively. Record its route as **superseded for implementation**, not invalid evidence.

The following observed risks/behaviours are **hypotheses to retest in native B1**, not automatically passed by it:
- Chromium/Playwright child-process and pipe channel lifecycle, sandbox and crash leftovers.
- Ephemeral vs persistent profile files; `basic` password-store and cookie exposure.
- Proxy flags, loopback and bypasses, OS-account egress enforcement, DNS, WebSockets and QUIC.
- Automation transparency (`navigator.webdriver`) and its exact cause; an upstream bundled file contained both Playwright and Playwright MCP.
- Resource memory and concurrency; existing federation measurements are not native engine benchmarks.

These observations are **Playwright MCP-specific and do not transfer as native test results**: upstream 25-tool list and schemas, snapshot/result representation, auto-generated files, default tool exposure, `browser_run_code_unsafe`, and `@playwright/mcp` launch configuration.

**Hold:** Pause/cancel the proposed **build-160 re-run of Playwright MCP**; do not dispatch additional qualification jobs on the abandoned federation route. Pending D15 (timing of that build rerun) lapses **for that route** and must not be misrepresented as passed. **D16 is CLOSED for the pre-B4 default: screenshots are withheld entirely**; B4 separately qualifies any future masking or selective release, with no guarantee implied. Carry forward the four deferred B1 corrections to the native B1 plan, where they require fresh qualification. Preserve the original CodeQL alert state and the synthetic test evidence; no alert dismissal, rewriting, or workflow rerun is authorized here.

No live job cancellation is claimed by this document; it is the routing/authorization hold for future work.

## 6. Revised phased acceptance route (proposal only)

The existing sequential gate rule remains: **a PARTIAL PASS or FAIL blocks advancement; retest within the same phase.** No phase starts without separate owner authorization.

| Phase | Native route deliverable | Dependency / exit |
|---|---|---|
| **B0 r3** | Approve native architecture, reviewed migration map and consolidated canonical design with no contradictory federated-browser instructions | Owner design review and explicit acceptance **after** canonical consolidation |
| **B1 native** | Qualify pinned Python Playwright + Chromium (one driver tree per instance, launch, profiles, transparency, N1/N2/N3 including service-worker blocking, content channels, cancellation, Windows-specific planning), using disposable hosts and synthetic sites | Owner authorizes B1 **after accepted consolidated B0**, including verified browser acquisition route (section 4, Provenance); report accepted with all required criteria PASS |
| **B2-T** | Identity trust design, documentation only: the call envelope or delegated token, issuer, audience, expiry, replay key, canonical grant representation, key rotation, revocation while offline, feature negotiation with older agents, OmniLink principal mapping (Q1, Q2), and the threat model stated in section 1 | B0 r3 accepted; may run alongside B1 native because it needs no browser; owner accepts the design |
| **B2** | Implement ContextBridge identity verification through the agent as accepted in B2-T, state/process instance binding, revocation, lifecycle, direct MCP, **minimal versioned browser tool contract** | B1 native and B2-T accepted, B2 separately authorized, Linux/Windows CI and negative isolation/identity tests pass |
| **B3** | Tool-scoped governance, site classes, N1 and N3 where supported; qualification mode | B2 pass |
| **B3-E** | Enforced N2 on each claimed platform/runtime, with bypass tests | B3; B6 if using optional backend |
| **B4** | Sensitive content and result channels, screenshot masking qualification, cross-capability bypass controls | B3 pass |
| **B5** | Owner approvals, quarantine, owner handoff, revocation of approvals; phase 2 milestone 2.5 | B4 and approval infrastructure pass |
| **B6** | Optional containers/external backends; never required for normal standalone ContextBridge | B2 pass; do not silently promote |
| **B7a** | Direct-mode acceptance: multiple direct clients through the ContextBridge gateway, multi-client isolation, N2 on each claimed platform; per-device production approval for direct use | B5 + B3-E pass; owner explicitly approves production per device. Does not depend on OmniLink |
| **B7b** | Optional OmniLink adapter: versioned discovery and catalogue publishing, per-client identity continuity, denial at both authorization planes | B7a pass; owner separately approves OmniLink routing per device. Never a precondition for B7a |

B2 contract minimum acceptance:
1. Direct client without OmniLink can enumerate and call browser tools through ContextBridge OAuth gateway.
2. Gateway and device independently validate CB identity/grant, authorization and replay-safe call binding; missing/forged/expired grant fails closed.
3. Two principals and two grants on one device share no cookies, storage or tabs; no fallback to `gateway:gw_…` identity.
4. An OmniLink forwarded call without verifiable CB principal/grant cannot create or reuse a browser instance.
5. Token/grant revocation during work cancels and terminates the associated browser instance; other principals/grants remain unaffected.
6. Crash/timeout/disconnect and reconnect do not restore revoked or out-of-policy state.
7. Unqualified routes/browser builds and unknown tools are withheld; old generic MCP federation continues unchanged.
8. Element references are isolated and invalidated on document change/handoff/reset; arbitrary script and non-HTTP(S) navigation refused.

B7a acceptance:
- Multiple direct clients, each with its own ContextBridge identity and grant, share no browser state on one device.
- One Linux and one Windows device pass their own N2 controls and multi-client isolation tests.
- No dependency on OmniLink, QuorumGit, InferenceDeck or RunnerPool.

B7b additional acceptance:
- Each routed OmniLink caller maps to ContextBridge-verifiable identity and grant; test denial at **both** authorization planes.
- OmniLink publishes only the explicitly approved contract version/tools in its pinned tool catalogue, never a blind pass-through of upstream tools.
- Direct-only operation remains functional if OmniLink is offline/uninstalled; no dependency on QuorumGit/InferenceDeck/RunnerPool.
- Browser execution remains on ContextBridge devices, never silently moves to the OmniLink VPS.

## 7. Review questions / unresolved engineering mechanisms

1. **Device-verifiable CB delegation:** define exact signed envelope or token verification, audience, issuer, expiry, nonce/replay key, canonical scope/grant representation, trusted gateway key rotation, offline revocation behavior and fail-closed legacy-agent feature negotiation. A hashed label alone is *not* proof. This is the B2-T deliverable. B2 cannot begin implementation without an accepted trust design.
2. **Principal mapping via OmniLink:** choose direct per-client CB OAuth registration or explicit verifiable delegation preserving the upstream actor; no opaque single shared OmniLink principal for separately isolated sessions.
3. **Native browser ownership [Decided for initial route]:** dedicated native Python Playwright/Node driver process tree for **each `(principal, CB grant)`**, no shared broker/driver. B1 and B2 must verify the boundary, descendants and termination. This guarantees neither OS-level security isolation nor containment if the OS account is compromised. A later shared-driver option requires a separate design, owner authorization and requalification.
4. **Snapshot/refs specification:** owner-defined minimal schema, versioning, content minimization, accessibility representation, reference lifetime and tool semantics.
5. **Windows non-root/sandbox/N2:** concrete platform mechanism and negative tests; do not assert Linux results carry to Windows.
6. **Automation transparency:** test native Playwright's exact Chromium flags and `navigator.webdriver`, with no browser fingerprint obfuscation.
7. **Migration acceptance:** the section-level migration matrix below must be reviewed, and the canonical `docs/browser-design.md` must be consolidated to remove contradictory federated-browser execution instructions **before B0 r3 acceptance**. Preserve every B0-01–10 and T1–T21 decision or explain its replacement. Historical PRs remain readable.

### Revision 2.1 section-by-section migration map (review required)

| B0 revision 2.1 section | B0 revision 3 disposition |
|---|---|
| Goal and two layers | **Replace** federated browser layer with native engine and direct CB MCP, optional OmniLink access; generic MCP federation remains separate |
| Architectural invariants | **Keep**, except replace preference for Playwright MCP runtime with native engine and explicit optional integration |
| What exists today | **Keep** as historical verified baseline; do not present older behavior as current implementation |
| Gaps G1–G9 | **Keep evidence; replace** browser remediation paths and gate references to B2-T/native B2 |
| Isolation guarantees (B0-01) | **Keep categories and limitations; replace** server-per-principal with driver-tree-per-(principal, grant) |
| Layer 1 principal-isolated federation (B0-04/B0-05) | **Replace for browser** with device-verifiable identity, native lifecycle and scopes; **keep existing generic federation** unchanged for non-browser servers |
| Layer 2 browser governance: scopes and tool mapping | **Keep policy semantics, replace** upstream Playwright MCP tool map with versioned built-in CB contract |
| Layer 2 network policy (N1–N3, B0-02) | **Keep N1/N2/N3 split**, add native N3 request governance and default blocked service workers; N2 remains authoritative for egress |
| Layer 2 consequential actions (B0-03) | **Keep** site classes and handoff fail-closed behavior, update tool-specific interception claims |
| Layer 2 sensitive content (B0-08) | **Keep taint and output-channel rules; strengthen** native field metadata; D16 pre-B4 screenshots withheld |
| Layer 2 approvals (B0-07) | **Keep** single-use, digest-bound owner approval semantics |
| Layer 2 human handoff (B0-10) | **Keep** owner-controlled state machine, references invalidated at handoff |
| Layer 2 profiles and lifecycle (B0-09) | **Keep** ephemeral-only and no secure erasure claim; adapt process ownership and cleanup to native driver |
| Cross-capability isolation / phase 2 question 6 (B0-06) | **Keep** and extend bypass tests for native browser paths and processes |
| Optional execution backends | **Keep optional**; process path is default; containers/external may be qualified separately |
| Threat model and control matrix T1–T21 | **Transpose every row** and retain residual threats; add gateway compromise as explicit non-protection |
| Phases/dependencies and all B1–B7 tests | **Replace browser-specific references**; introduce B2-T, native B1/B2, B7a direct and B7b optional OmniLink |
| Decision record | **Keep historical decisions with supersession notes**; D15 lapses on MCP route, D16 pre-B4 default closed |
| Review-resolution matrix B0-01–B0-10 | **Keep traceability** and update affected implementation/testing references |
| Remaining questions, limitations, blockers | **Update** stale MCP-specific blockers; preserve process-only security warning and production holds |
| Out of scope | **Keep** no autonomous browser agents, anti-bot evasion, everyday profiles, vault credential injection, etc. |

## 8. Release and authorization controls

- **B0 r3 acceptance condition:** the migration matrix is reviewed **and** a consolidated canonical `docs/browser-design.md` is accepted with all obsolete federated-browser instructions reconciled. The matrix documents intent but is **not a substitute** for an internally consistent canonical design. **Native B1 cannot be authorized until that gate is complete.**
- **No production enablement before B7a** for direct use, and before B7b for OmniLink routing.
- **PR #151** remains draft and unchanged at revision 2.1.
- **PR #152** remains draft and unchanged at `bcaf3f6`; no build-160 MCP rerun.
- This proposal must be published in a **separate draft PR**, not merged or interpreted as accepted.
- **B2 remains unauthorized.** No native Playwright installation, agent change, gateway change, grant change, host change, or production route is part of this PR.
- Only the owner can accept consolidated B0 r3, authorize B1 native, accept B2-T, subsequently authorize B2, and approve per-device B7a direct-mode production or separate B7b OmniLink routing.
