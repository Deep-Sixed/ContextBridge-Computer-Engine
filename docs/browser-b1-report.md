# B1 qualification report: Playwright MCP through today's federation

Status: **B1 qualification report, revision 3.1, for owner review. Not accepted.** Documentation and throwaway test harness only. Nothing under `src/` changed; no configuration, grants, OAuth registrations or browser deployments were touched.

Revision 3.1 (2026-12-19) applies the owner-authorized review of revision 3, with wording changes only:
- Screenshots: withholding them entirely until B4 becomes the default. The per-page check becomes a proposal for B4 to qualify, with its race and coverage limits stated.
- R17's reason is corrected: a `javascript:` URL runs in the current document's origin.
- The child environment gets a per-platform allowlist, including Windows.
- The screenshot policy is recorded as pending decision D16.
- The probe-page exemption from taint gets a mechanism.
- The Summary lists the two untested gaps.

Revision 3 (2026-12-19) applied the owner-authorized review of revision 2:
- Items 2 and 5 are regraded PARTIAL PASS, and item 9 is marked provisional.
- Change 2 states that N1 binding under a shared OS account is attribution only, not a security boundary.
- Fail-closed suppression (change 5) now covers screenshots.
- Navigation URLs are restricted to `http` and `https` (change 4, R17).
- The automation-transparency check gets a defined mechanism (change 3).
- The child environment's contents are specified (change 2).
- The `TMPDIR` test and the navigation-scheme probes move into the B1 rerun.
- The snapshot `depth` parameter is checked against the recorded schema.
- The open gate question is listed as a pending owner decision (D15).

No new measurements were made. The harness and results are unchanged from revision 1. Statements added in this revision that come from reading code or recorded schemas, not from a test, say so. Revision 3.1 adds no measurements either.

Revision 2 (2026-12-18) applied the owner's review of revision 1. It recorded the owner decisions, added the qualification matrix, added the snapshot field-type gap, and added the requirements for downloads, result sizes and page-opened tabs.

- Design baseline: `docs/browser-design.md`, revision 2.1, commit `4bcbea8` (B0 approved on PR #151).
- Authorization: B1 authorized by the owner on 2026-12-18, "as proposed": run in this disposable cloud container, local synthetic test sites only, no external sites, report in a new draft PR, harness scripts kept with the report.
- Gate (design, *Phases*): "Qualification report accepted". This report does not accept itself. B2 stays unauthorized until the owner accepts this report and separately authorizes B2.

Labels used below:

- **[Measured]**: observed in this run, with the result file that records it. Valid for the versions in [Environment and deviations](#environment-and-deviations) only.
- **[Confirmed] / [Refuted]**: a design [Unverified] item checked against the pinned Playwright MCP release (with the browser build actually used).
- **[Untested assumption]**: a statement this report relies on that no test here established.
- **[Not tested]**: could not be tested in this environment, with the reason.
- **[Deferred: gate]**: testing assigned to a later gate, with the reason it does not belong to B1.
- **[Required]**: a design requirement the owner decided on 2026-12-18 (see [Owner decisions](#owner-decisions)). It is a requirement for later phases, not something B1 verified.
- **[Proposed]**: a value or detail this report suggests and the owner has not decided.

The design document stays at the approved revision 2.1 until B1 is accepted; [Required] items are applied to it then, as a reviewed design revision.

This work adds no metered AI inference API and no external AI service: browser governance is MCP-native and runs entirely in ContextBridge and Playwright MCP.

## Contents

1. [Summary](#summary)
2. [Qualification matrix](#qualification-matrix)
3. [Remaining B1 blockers](#remaining-b1-blockers)
4. [Environment and deviations](#environment-and-deviations)
5. [Item 1: provenance](#item-1-provenance)
6. [Item 2: tools, schemas, annotations, configuration](#item-2-tools-schemas-annotations-configuration)
7. [Item 3: process and profile lifecycle](#item-3-process-and-profile-lifecycle)
8. [Item 4: filesystem and network](#item-4-filesystem-and-network)
9. [Item 5: snapshots, screenshots, artifacts, errors](#item-5-snapshots-screenshots-artifacts-errors)
10. [Item 6: compatibility with federation](#item-6-compatibility-with-federation)
11. [Item 7: resources and concurrency](#item-7-resources-and-concurrency)
12. [Item 8: G1 demonstration](#item-8-g1-demonstration)
13. [Item 9: requirements unmodified Playwright MCP cannot meet](#item-9-requirements-unmodified-playwright-mcp-cannot-meet)
14. [Resolution of every Unverified item](#resolution-of-every-unverified-item)
15. [Owner decisions](#owner-decisions)
16. [Required design changes](#required-design-changes)
17. [Additional requirements](#additional-requirements)
18. [Not tested and deferred](#not-tested-and-deferred)
19. [Reproducing](#reproducing)

## Summary

All nine report items were run. Six are graded PARTIAL PASS, mainly because the browser build differs from the intended one, and item 9 is PASS but provisional until the rerun (see [Qualification matrix](#qualification-matrix)). B1 is therefore not ready for acceptance. B2's first failing test (G1) fails exactly as expected. Findings that change or sharpen the design:

1. **G1 confirmed through the real gateway and agent.** Two clients the gateway audits as different principals (`client-alice`, `client-bob`) drive one browser on the device: the second sees the first's cookie and local storage, lists and controls its tabs. The agent's audit records every call as `gateway:gw_…`; the device cannot tell principals apart. (Item 8.)
2. **The default profile is persistent.** Without `--isolated`, Playwright MCP keeps a profile under `~/.cache/ms-playwright-mcp/` that survives the server. `--isolated` is required. Its on-disk skeleton is deleted on clean exit but left in `/tmp` after a SIGKILL (no site data found in it). (Item 3.)
3. **`--proxy-server` routes everything, loopback included.** With the flag, every connection we provoked (navigation, 302, meta refresh, script redirect, `window.open`, `fetch`, image, `sendBeacon`, WebSocket, service worker) went through the proxy; host-level capture saw no direct TCP and no UDP from the browser user. Playwright adds `--proxy-bypass-list=<-loopback>`, so loopback requests reach N1 too. (Item 4.)
4. **Proxy settings from the environment are honoured, but loopback then bypasses them.** Federation passes the device's environment (`policy.child_env()`, which keeps `*_PROXY` variables) to the server. With proxy variables and no flag, Chrome connected to loopback directly. (Item 4.)
5. **`--allowed-origins` is not a boundary**, as its own help says: a 302 redirect and a WebSocket reached the blocked host. (Item 4.)
6. **Per-user egress rules (N2 by owner match) worked as a backstop** in a short observation: a browser launched with no proxy reached nothing; 40 connection attempts were refused at the host. This is an observation for B3-E, not a qualification of it. (Item 4.)
7. **Snapshots carry field values**, including a password field's value and a card number, **and do not say which fields are sensitive**: the password field appears as `textbox "Password": pw-SECRET-123`, with no input type. A layer reading the snapshot cannot reliably tell a password or card field from any other text box. Typed text is echoed back in the result's "Ran Playwright code" section. `browser_evaluate` returns any field, hidden ones included. (Item 5.)
8. **Results are written to disk by default.** Navigation results link to snapshot and console files that Playwright MCP writes to `.playwright-mcp/` in its working directory (or `--output-dir`), mode 0644, kept after exit. Downloads are saved there automatically. (Item 5.)
9. **Playwright MCP hides the automation flag by default** (`--disable-blink-features=AutomationControlled`, so pages see `navigator.webdriver === false`). That conflicts with the design's "no anti-bot evasion" invariant. A configured `--disable-blink-features=…` switch suppresses it and pages then see `true`. (Item 2.)
10. **`browser_run_code_unsafe` and `browser_evaluate` are in the default tool set.** `browser_run_code_unsafe` runs in a VM without `require` or `process`, but with the full Playwright API: it opened a tab on the blocked host with no tool-level URL check. Both must be withheld (G7 confirmed). (Items 2, 5.)
11. **Playwright MCP's own file-root check works.** File arguments (screenshot names, uploads) outside the working directory and `--output-dir` are refused, `..` included; `file:` navigation is refused. (Item 5.)
12. **Federation fits**: 25 tools keep their names (`browser_*` under server `browser`), largest schema 1.6 KB of 64 KB, a 4.8 MB snapshot passes the 12 MB limit. A federation timeout does not stop the browser work it timed out on. (Item 6.)
13. **About 270 MiB PSS and 12 processes per instance** with four instances on 4 CPUs, 0.5 to 0.6 s from server start to the first finished navigation, on small synthetic pages. (Item 7.)
14. **[Untested assumption] Screenshots show field values.** Chrome masks password inputs on screen, but not card numbers, one-time codes or other values. Suppressing values in snapshots therefore does not protect screenshots (required change 5). (Item 5.)
15. **[Not tested] Navigation schemes other than `file:`.** Whether `browser_navigate` and `browser_tabs` accept `javascript:` or `data:` URLs was not probed. A `javascript:` URL would run client-written script in the current page's origin (R17). This is a B1 blocker. (Item 5.)

## Qualification matrix

Grades: **PASS** (the item's question is answered for the intended configuration), **PARTIAL PASS** (answered, but for a configuration that differs from the intended one, or with a listed part not tested), **FAIL** (the question could not be answered), **NOT TESTED**. A PASS describes the quality of the evidence, not that Playwright MCP meets the design: several PASS items record that it does not (item 9).

The intended configuration is Playwright MCP 0.0.88 with the browser build it pins (Chrome for Testing 160.0.8195.19, revision 1259). Every browser-dependent result here was measured with Chrome for Testing 158.0.8127.88.

| Item | Grade | Evidence | Environment and version limits | Retest needed | Gate for the retest |
|---|---|---|---|---|---|
| 1. Provenance | **PARTIAL PASS** | Versions, integrity hashes and dependency tree recorded (`harness/package-lock.json`); expected browser build read from `browsers.json` | Registry signatures and provenance attestations not verified (Sigstore host unreachable); intended browser build not obtained | `npm audit signatures`; obtain and record the hash of the intended browser build | **B1** (blocker) |
| 2. Tools, schemas, flags | **PARTIAL PASS** | `results/item2_tools.json`, `--help` of 0.0.88, `item_webdriver.json` | Tool list and flags come from Playwright MCP, not the browser. The `navigator.webdriver` result, which is the evidence for mandatory decision D3, is browser-dependent and was measured on build 158 | `navigator.webdriver` on build 160: default, with the measured switch, and with the switch chosen under required change 3 | **B1** (blocker) |
| 3. Lifecycle | **PARTIAL PASS** | `results/item3_lifecycle.json`, `item3b_cmdline.json` | Linux only; build 158; headless only | Six lifecycle runs and command line on build 160; whether Chrome's profile skeleton follows `TMPDIR` (required change 1) | **B1** (blocker). Windows: [Deferred: B2] (design requires B2 on Linux and Windows CI) |
| 4. Filesystem and network | **PARTIAL PASS** | `results/item4_network.json`, `item4b_owner_egress.json`, host packet capture | Build 158; **QUIC not tested** (no HTTP/3 endpoint), although the item names it; short observation windows | All network scenarios on build 160; QUIC with a local HTTP/3 server, with and without the proxy flag | **B1** (blocker). Long soak: [Deferred: B3]. DNS rebinding: [Deferred: B3], since it tests N1's resolver, which B1 does not have |
| 5. Snapshots, screenshots, artifacts, errors | **PARTIAL PASS** | `results/item5_content.json`, `item5b.json` | Output formats come from Playwright MCP; rendering used build 158. Only `file:` navigation was probed; other URL schemes were not (R17) | Same probes on build 160; navigation-scheme probes (`javascript:`, `data:`, `blob:`, `chrome:`, `about:`, `view-source:`) through `browser_navigate` and `browser_tabs` | **B1** (blocker) |
| 6. Federation compatibility | **PASS** | `results/item68_federation.json`, real gateway and agent | Browser-independent; Linux only | None for B1 | Windows: [Deferred: B2] |
| 7. Resources and concurrency | **PARTIAL PASS** | `results/item7_resources.json` | Build 158; synthetic pages; instances started one after another | 1, 2 and 4 instances on build 160 | **B1** (blocker). Representative sites on the qualifying device: [Deferred: B2] (input to `max_instances`) |
| 8. G1 demonstration | **PASS** | `results/item68_federation.json`, both audit logs | Browser-independent (state sharing comes from one process per server) | None | — |
| 9. Unmet requirements | **PASS (provisional)** | R1 to R17 below | Complete for what was tested; R17 rests on an untested behaviour, and items graded PARTIAL PASS may add or change rows when rerun | Review after the rerun | **B1** |

No item is FAIL or NOT TESTED as a whole.

## Remaining B1 blockers

Under the gate rules (a partial pass blocks advancement and is retested within the same phase), **B1 cannot be accepted yet**. To close it:

1. **Rerun on the intended browser build.** Rerun items 2 (automation flag), 3, 4, 5 and 7 with Chrome for Testing 160.0.8195.19 (revision 1259), using the same harness. This container cannot download that build (`cdn.playwright.dev` is not reachable). The rerun needs either that host allowed for this environment or another disposable Linux machine with synthetic data only.
2. **Add three probes to the rerun.** They need no new infrastructure:
   - **Navigation schemes (item 5, R17):** check whether `browser_navigate` and `browser_tabs` `new` accept `javascript:`, `data:text/html,…`, `blob:`, `chrome:`, `about:` other than `about:blank`, and `view-source:` URLs, and whether any of them runs page script.
   - **`TMPDIR` (item 3, required change 1):** check whether Chrome's profile skeleton and artifacts directory follow `TMPDIR`. Do it with and without a SIGKILL.
   - **Transparency switch (item 2, required change 3):** confirm that the chosen switch yields `navigator.webdriver === true` and changes no other page-visible behaviour the harness can observe. Confirm that the probe-page check works.
3. **Verify registry signatures** with `npm audit signatures` (needs the Sigstore TUF host), and record the browser archive's hash.
4. **Test QUIC** (item 4) with a local HTTP/3 server: whether the browser sends any UDP with the proxy flag set, and without it.
5. **Re-grade the matrix** and finalize item 9.

**Pending owner decision (D15): when the rerun is due.** The owner's earlier instruction places the build rerun "before B3 authorization". The sequential gate rule places it before B1 acceptance. This report follows the stricter reading and lists the rerun as a B1 blocker until the owner rules. No retest is authorized by this revision.

## Environment and deviations

| Aspect | Value | Deviation from a real device |
|---|---|---|
| Host | Disposable cloud container, Linux 6.18, 4 CPUs, 16 GB, no display | No desktop session: headed mode and handoff not tested |
| Users | Harness as root; Playwright MCP and Chrome as an unprivileged account `b1user` (via `runuser`) | Chromium refuses to start its sandbox as root; Playwright MCP keeps the sandbox on by default, so the browser ran as a normal user, as on a device |
| Node | v22.23.5 | — |
| ContextBridge | this branch at `4bcbea8`, Python 3.13.18, fastmcp 3.4.16, mcp 1.30.0 (scratch venv) | — |
| Playwright MCP | `@playwright/mcp@0.0.88`, installed with `--ignore-scripts --save-exact` | — |
| Browser | **Chrome for Testing 158.0.8127.88** (Playwright revision 1243), the container's pre-installed build, launched directly (its wrapper script bypassed) | **Not the build 0.0.88 expects** (Chrome for Testing 160.0.8195.19, revision 1259): its download host is not reachable from this container. Results about Chrome's own network and profile behaviour are for build 158 |
| Network | Test sites on `allowed.b1.test` (10.77.0.1:8080), `blocked.b1.test` (10.77.0.2:8080, WebSocket :8090), loopback 127.0.0.1:8081; a logging forward proxy on 127.0.0.1:3128 whose upstream connections come from 10.77.0.9 | Addresses are extra loopback addresses (the container cannot create a dummy interface); names come from `/etc/hosts`, so no DNS rebinding test |
| Capture | Every packet sent by `b1user` copied by an iptables `owner` rule to NFLOG and recorded with tcpdump; the sites log each request's peer address | — |
| Data | Synthetic only: no accounts, credentials or external sites | — |

## Item 1: provenance

[Measured, `harness/package-lock.json`]

| Package | Version | npm integrity (sha512) |
|---|---|---|
| `@playwright/mcp` | 0.0.88 | `NvUihuqaANa3zfMz3wS5NmbqfgH+ZPEYOkdydz6fIeQaKXgzIZrxEE9tSjUl3JPeuLVwbo0s5LLPWPEDGjz3qQ==` |
| `playwright` | 1.67.0-alpha-2026-12-17 | `jj00ij7YPDBogv8AoxQwwf88fpXatfeDM/BJ3D7u+9i9/jQzvKJVvdqh7a8O7yQqmS2YpthvQRnwX2NPIKaYng==` |
| `playwright-core` | 1.67.0-alpha-2026-12-17 | `LymChEMSLzy078m76/4pJppfkzZvLmxzh/B0HGxWD/c5sKZgFidW+FWrKTZLhgws1l+83xIWSbbBuKeoZ9bzgA==` |

- Dependency tree: those three packages, nothing else (`npm ls --all`).
- 0.0.88 was published 2026-12-17. **Every release checked depends on an alpha Playwright build** (0.0.80, 0.0.82, 0.0.84 to 0.0.88); none of them pins a stable Playwright. Provenance policy has to accept pre-release dependencies or wait.
- Expected browser (from `playwright-core/browsers.json`): Chromium revision 1259, Chrome for Testing 160.0.8195.19. Used: revision 1243, 158.0.8127.88 (see deviations).
- **[Not tested]** `npm audit signatures` (registry signatures and provenance attestations): the Sigstore host it needs is not reachable from this container. A B1 blocker (see [Remaining B1 blockers](#remaining-b1-blockers)).

## Item 2: tools, schemas, annotations, configuration

[Measured, `results/item2_tools.json`]

**Default tool set (25):** `browser_click`, `browser_close`, `browser_console_messages`, `browser_drag`, `browser_drop`, `browser_emulate_media`, `browser_evaluate`, `browser_file_upload`, `browser_fill_form`, `browser_find`, `browser_handle_dialog`, `browser_hover`, `browser_navigate`, `browser_navigate_back`, `browser_network_request`, `browser_network_requests`, `browser_press_key`, `browser_resize`, `browser_run_code_unsafe`, `browser_select_option`, `browser_snapshot`, `browser_tabs`, `browser_take_screenshot`, `browser_type`, `browser_wait_for`.

**With `--caps vision,pdf,devtools` (45):** adds coordinate mouse tools (`browser_mouse_*_xy`, `browser_mouse_down/up/wheel`), `browser_pdf_save`, tracing, video and recording tools, highlight and annotate tools, and `browser_resume`.

Against the design's tool map (*Scopes*):

| Design scope | Tools (default set) | Notes |
|---|---|---|
| `browser:observe` | `browser_snapshot`, `browser_take_screenshot`, `browser_find`, `browser_tabs` (list only) | `browser_tabs` also creates, selects and closes tabs, and `new` takes a `url`: one tool spans observe and act, so the governance layer must check its `action` argument and apply the navigation rules to `url` |
| `browser:act` | `browser_navigate`, `browser_navigate_back`, `browser_click`, `browser_type`, `browser_fill_form`, `browser_select_option`, `browser_press_key`, `browser_hover`, `browser_drag`, `browser_handle_dialog`, `browser_wait_for`, `browser_resize`, `browser_close`, `browser_emulate_media` | — |
| `browser:transfer` | `browser_file_upload`, `browser_drop` (takes `paths`) | Downloads have no tool: they happen on click and are saved automatically (item 5) |
| `browser:script` | `browser_evaluate`, `browser_run_code_unsafe` | Withheld until B5 (design). `browser_run_code_unsafe` gives the whole Playwright API, so even under `browser:script` it can bypass tool-level URL checks |
| Withheld (no scope) | `browser_console_messages`, `browser_network_requests`, `browser_network_request` | Page-controlled text and URLs with tokens (item 5); the design already withholds console and network lists |

**Annotations cannot drive scopes.** Every tool has `openWorldHint: true`; every non-read-only tool has `destructiveHint: true` (including `browser_resize` and `browser_press_key`). The built-in tool map the design proposes is needed; annotations are not a substitute.

**Schemas:** largest 1,566 bytes (`browser_take_screenshot`); several take free-form `filename`, `paths`, `code` or `function` arguments.

**Configuration flags relevant to isolation** (from `--help`, 0.0.88):

| Flag | Relevance | Observed |
|---|---|---|
| `--isolated` | Profile in memory | Context data stayed in memory; a profile skeleton is still written to `/tmp` (item 3) |
| `--user-data-dir` | Profile location | Persistent profile there |
| `--output-dir` | Where automatic files go | Honoured; also becomes an allowed file root |
| `--proxy-server`, `--proxy-bypass` | N1 | All traffic through the proxy, loopback included (item 4) |
| `--allowed-origins`, `--blocked-origins` | In-browser filtering | Not a boundary: redirects and WebSockets bypass (item 4) |
| `--block-service-workers` | Service workers | Not exercised; with the proxy flag, service-worker traffic went through N1 anyway |
| `--headless` | Display | Only headless tested |
| `--image-responses omit` | Screenshot channel | Image dropped from the result, file still written |
| `--snapshot-mode none` | Snapshots in responses | Not exercised |
| `--secrets` | Values replaced in output | Not exercised (no credentials in B1) |
| `--redact-url-params` | URL parameters redacted in responses | Not exercised |
| `--cdp-endpoint`, `--extension`, `--bind`, `--endpoint`, `--port`, `--host`, `--shared-browser-context` | Attach to or expose a browser, or serve over HTTP | Must never be set by ContextBridge: they replace the pipe with a network channel or share a context |
| `--allow-unrestricted-file-access` | Disables the file-root check | Must never be set |
| `--init-script`, `--init-page` | Code run in every page | Must not be client-controlled |
| `--no-sandbox` | Disables Chromium's sandbox | Must never be set (item 3) |
| `--config` | JSON configuration incl. `browser.launchOptions.args` | Used to pass `--disable-blink-features` (below) |

**Automation flag hidden by default.** For Chromium, Playwright MCP adds `--disable-blink-features=AutomationControlled` unless another `--disable-blink-features` switch is present (`playwright-core/lib/coreBundle.js`, around line 76853). Measured (`results/item_webdriver.json`): default `navigator.webdriver === false`; with `--disable-blink-features=XSLT` in `launchOptions.args`, `true`. The user agent says `HeadlessChrome` either way.

## Item 3: process and profile lifecycle

[Measured, `results/item3_lifecycle.json`, `results/item3b_cmdline.json`]

- **Start:** the server answers `initialize` in about 0.25 s; the browser starts lazily on the first tool call. One instance is 12 to 14 processes: Node, the browser process, zygote, GPU, network and storage utility processes, renderers.
- **Control channel:** the browser runs with `--remote-debugging-pipe`; its file descriptors 3 and 4 are socket pairs to the server. No browser process listened on any TCP port in any mode. **[Confirmed]** for this configuration (design *Network policy*: pipe, not a TCP port). The flags in item 2 that attach or bind would change this.
- **Browser switches added by Playwright** (excerpt): `--disable-background-networking`, `--disable-component-update`, `--disable-field-trial-config`, `--disable-popup-blocking`, `--password-store=basic`, `--use-mock-keychain`, `--disable-extensions`, `--no-first-run`, `--proxy-bypass-list=<-loopback>` (with a proxy), `--user-data-dir=…`, `--remote-debugging-pipe`.
- **Sandbox:** Playwright MCP keeps Chromium's sandbox on. As root it failed to start ("Chromium sandboxing failed!"); as `b1user` it started with the sandbox. The browser must run under a normal account; `--no-sandbox` must not be used to work around this.

**Profiles and leftovers, by mode and ending** (3 s after the server ended):

| Mode | Profile location | Clean client disconnect | SIGKILL of the server |
|---|---|---|---|
| Default (no flag) | `~/.cache/ms-playwright-mcp/mcp-chrome-<hash>/`, a different hash per working directory | **Profile kept**, cookies included | **Profile kept** |
| `--isolated` | Context in memory; profile skeleton in `/tmp/playwright_chromiumdev_profile-*` | Skeleton deleted | **Skeleton (1.2 MB) and `/tmp/playwright-artifacts-*` left behind.** A byte search found no trace of the test host in it; cookies table empty |
| `--user-data-dir <dir>` | That directory | Kept (persistent by design) | Kept |

- No browser process outlived the server in any of the six runs, including SIGKILL: the browser exits when its pipe closes.
- In every mode the server also wrote to `~/.config/google-chrome-for-testing*/` (crash-report settings) and, without `--output-dir`, to `.playwright-mcp/` in its working directory (item 5).
- Persistent profiles store cookies with prefix `v10` (Chrome's Linux "basic" password store, a fixed key, `--password-store=basic`): **not a protection** against anyone who can read the file. This settles the design's *Profiles* [Unverified detail] for Linux; other platforms not tested.

## Item 4: filesystem and network

[Measured, `results/item4_network.json`, `results/item4b_owner_egress.json`]

Each scenario navigated to pages that trigger, towards the blocked host: a 302, a meta refresh, a script redirect, `window.open`, `fetch` (no-cors), an image and `sendBeacon`, and a WebSocket; and requests to `127.0.0.1` and `localhost`; then 12 s idle. The service worker needs a secure origin, so it was tested in a separate run (`item3b_cmdline.py`) with the test origin treated as secure. The `target=_blank` link on the pop-up page was not clicked.

| Scenario | Blocked host reached | Through the proxy | Direct (host capture) | UDP |
|---|---|---|---|---|
| `--proxy-server` | Yes, all eight request types (the proxy allowed everything) | **All**, loopback included | **None**: every TCP SYN went to 127.0.0.1:3128 | None |
| `--proxy-server` + `--proxy-bypass "<-loopback>"` | Same | All | None | None |
| `--allowed-origins http://allowed.b1.test:8080`, no proxy | **302 and WebSocket reached it**; others blocked | — | Yes | None |
| Proxy only in environment variables (`HTTP(S)_PROXY`), no flag | Yes | All except loopback | **Loopback direct** (127.0.0.1:8081, 2 connections) | None |
| No proxy | Yes | — | Everything direct | None |
| No proxy + per-user firewall (only the proxy port allowed) | **Nothing** | — | 40 SYNs, all refused at the host | None |

- **Service workers:** with the proxy flag, the worker's `activate` fetch went through the proxy. After the page closed, its 3 s timer produced no further requests in 10 s.
- **Background traffic:** none observed from the browser user in any scenario (no TCP except the above, no DNS, no UDP). Playwright's `--disable-background-networking` and related switches are the likely reason. Observation windows were short (about 30 s per scenario); a longer soak belongs to B3.
- **Pop-ups:** allowed (`--disable-popup-blocking`): `window.open` created a second tab. N1 still saw its connection.
- **QUIC:** **[Not tested]** as such: no HTTP/3 endpoint was available. No UDP was sent in any scenario, including without a proxy.
- **WebSockets:** went through the proxy as `CONNECT` with the proxy flag; bypassed `--allowed-origins`.
- **Filesystem outside the profile:** `/tmp/playwright-artifacts-*`, `/tmp/org.chromium.Chromium.*` (singleton socket and cookie, removed on exit), `~/.config/google-chrome-for-testing*`, `.playwright-mcp/` or `--output-dir`, and Node's `/tmp/node-compile-cache/` (mode 0600). The default profile is under `~/.cache` (item 3).

## Item 5: snapshots, screenshots, artifacts, errors

[Measured, `results/item5_content.json`, `results/item5b.json`]

| Channel | What it carries | Measured |
|---|---|---|
| `browser_snapshot` (inline YAML) | Accessible names and **current field values** | Password field value `pw-SECRET-123` and card number present; hidden inputs absent |
| `browser_navigate` and other action results | Page URL, title, console counts, and a **link** to a snapshot file, not the snapshot itself | Remote clients cannot open that link; observation must use `browser_snapshot` |
| Typing | "Ran Playwright code" echoes the call, **including the typed text** | `fill('typed-SECRET-789')` in the result |
| `browser_evaluate` | Anything the page's JavaScript can read | Every input including the hidden one |
| `browser_take_screenshot` | Inline PNG **and** a file in the output directory | 15 KB image; file kept. `--image-responses omit` drops the image, keeps the file. A full-page screenshot of a very tall page failed ("Unable to capture screenshot") |
| `browser_console_messages` | Page-controlled text, including thrown errors | `SECRET-in-console`, `SECRET-in-exception` |
| `browser_network_requests` | Every URL including query strings, cross-host requests and methods | URL token present with `all: true`; default hides some static requests |
| Errors | Playwright's message and call log | e.g. `net::ERR_UNSAFE_PORT at http://…`; error text quotes the URL |
| Automatic files | `page-*.yml` (snapshots) and `console-*.log` written on every navigation; downloads saved on click | In `.playwright-mcp/` of the working directory, or `--output-dir`; **mode 0644**; kept after exit; a `.gitignore` is added |
| Downloads | Saved automatically | `Downloaded file b1-file.bin to ".playwright-mcp/b1-file.bin"` |

**Field types are not in snapshots** [Measured]. The form's password input (`type=password`) and card input (`autocomplete=cc-number`) appear as `textbox "Password" [ref=e6]: pw-SECRET-123` and `textbox "Card" [ref=e8]: "4111111111111111"`: the same role as the plain name field, with no input type and no autocomplete hint. A governance layer that sees only tool results **cannot reliably identify sensitive fields**; identifying them would need a page query (`browser_evaluate`, withheld) or an integration change in Playwright MCP. Revision 2.1's rule "redacted where the governance layer can identify them" therefore protects little in practice (see [Required design changes](#required-design-changes), section 5).

File and URL restrictions built into Playwright MCP:

- File arguments are limited to "allowed roots": the working directory and `--output-dir`. The server can also take workspace roots from the MCP client; the MCP Python `ClientSession`, which both this harness and ContextBridge's federation use, advertises no roots unless given a callback, and federation gives none (from the code; not exercised through federation). `/tmp/b1-outside.png`, `../escape.png` and `browser_file_upload` of `/etc/passwd` were refused.
- `file:` navigation is refused ("Access to "file:" protocol is blocked").
- **[Not tested]** Other URL schemes: no probe sent `javascript:`, `data:`, `blob:`, `chrome:`, `about:` or `view-source:` URLs to `browser_navigate` or `browser_tabs`. If `javascript:` URLs are accepted, they run client-written script in the current document's origin, with access to that page's DOM and storage, which is what the withheld script tools would give. If `data:` URLs are accepted, they run client-written script in an opaque origin. This is a B1 blocker (R17).
- **[Untested assumption]** Screenshots show field values visually. Chrome masks `type=password` inputs on screen, but not card numbers, one-time codes or other values. No screenshot of the form page was analysed for this, so required change 5 treats screenshots as carrying field values.
- `browser_run_code_unsafe` runs without `require`, `process` or dynamic `import` (each refused), but **with the full Playwright API**: `page.context().newPage()` opened and loaded `http://blocked.b1.test:8080/via-run-code`.

## Item 6: compatibility with federation

[Measured through ContextBridge's gateway and an enrolled agent from the repository's own test helpers, `results/item68_federation.json`]

| Check | Result |
|---|---|
| Names under `exposed_name` | Server named `browser`: the 25 tools keep their names (`browser_*` already has the prefix); none collides with `RESERVED_TOOL_NAMES` |
| `device` argument | Added to every schema |
| Schemas vs `MAX_SCHEMA_BYTES` (64 KB) | Largest 1,658 bytes after federation adds `device` |
| Tools vs `MAX_TOOLS_PER_DEVICE` (256) | 25 (45 with all capabilities) |
| Results vs `MAX_RESULT_BYTES` (12 MB) | A snapshot of a 4.8 MB page passed (4,818,107 bytes, 0.75 s). Larger pages would be refused by federation, not truncated |
| Screenshot | Image content passed through |
| Timeout | Federation `timeout_seconds: 20`, `browser_wait_for` 40 s: the client got "Timed out while waiting for response… 20.0 seconds" after 20 s. The next call, from the other client, answered at once. The timed-out work was not cancelled in the browser (it is not observable through federation whether Playwright MCP received a cancellation) |
| Scope | One scope for all tools today (`computer:execute`, the federation default) |
| Environment | Federation passes `policy.child_env()`, which strips only ContextBridge tokens and `env_strip` patterns: device proxy variables reach the server (item 4) |

## Item 7: resources and concurrency

[Measured, `results/item7_resources.json`; 4 CPUs, 16 GB; small synthetic pages]

| Instances | Processes each | PSS each (MiB) | Total PSS (MiB) | Start to first finished navigation (s) | All navigate at once (s) |
|---|---|---|---|---|---|
| 1 | 12 | 438 | 438 | 0.54 | 0.06 |
| 2 | 12 | 326, 328 | 654 | 0.54 to 0.60 | 0.06 |
| 4 | 12 | 268 to 271 | 1,077 | 0.53 to 0.63 | 0.11 |

- PSS divides shared pages between instances, so the per-instance figure falls as instances are added; the marginal cost of one more instance here is about 210 MiB.
- Instances were started one after another (a limitation of the harness), so these are not concurrent start times.
- Real sites will use much more memory and CPU than these pages. Input to design decision 8 (`max_instances`): measure again on the qualifying device with representative sites.

## Item 8: G1 demonstration

[Measured, `results/item68_federation.json`] This is B2's first failing test.

Setup: ContextBridge gateway and an enrolled agent (unchanged code), the agent's `mcp_servers` running Playwright MCP 0.0.88 (`--isolated --headless`, proxy flag). Two MCP clients through the gateway whose authorizers return different client ids, `client-alice` and `client-bob`.

1. Alice navigates to `/state?v=alice-private` (sets a cookie and local storage).
2. Bob navigates to `/state`: his snapshot shows `cookie=b1=alice-private local=alice-private`.
3. Alice opens a new tab; Bob's tab list shows it.
4. Bob navigates; Alice's next snapshot shows Bob's page.

Audit: the gateway records `client-alice` and `client-bob` on `started` and `completed`; the agent records every call as `client: gateway:gw_…`. **Expected result (shared state) confirmed.**

## Item 9: requirements unmodified Playwright MCP cannot meet

Each requirement of the design that 0.0.88, used unmodified, cannot meet by itself, and the integration it needs. "Configuration" means ContextBridge can meet it by how it launches the server.

| # | Requirement (design section) | Unmodified Playwright MCP | Integration needed |
|---|---|---|---|
| R1 | Separate state per (principal, grant) (*Layer 1*) | One browser per server process; every caller shares it | **B2**: one server per (principal, grant), identity passed to the device (`principal_v1`) |
| R2 | Ephemeral profiles only (*Profiles*) | Default is persistent | Configuration: always `--isolated`; governance owns a per-instance `TMPDIR` and deletes it on stop, including after a crash (SIGKILL leaves the skeleton) |
| R3 | Artifacts only inside the instance namespace, owner-only, deleted with it (*Sensitive content*) | Writes snapshots, console logs, screenshots and downloads to the working directory or `--output-dir`, mode 0644, kept | Configuration plus governance: `cwd` and `--output-dir` inside the namespace, umask 077, deletion on stop; never return paths |
| R4 | N1 for every connection (*Network policy*) | Met by `--proxy-server` (loopback included) | Configuration: always pass the flag; strip `*_PROXY` variables from the server's environment so nothing depends on them |
| R5 | No anti-bot evasion (*Invariants*) | Hides `navigator.webdriver` by default | Configuration: a `--disable-blink-features=…` launch argument through `--config`; a B3 test asserts `navigator.webdriver === true` |
| R6 | Built-in tool map, one scope per tool, argument checks (*Scopes*) | Annotations are uniform; `browser_tabs` mixes observe and act and takes a URL | Governance: tool allowlist, per-tool scope map, `browser_tabs` `action` and `url` checks |
| R7 | Script tools withheld until B5 (*Scopes*) | `browser_evaluate` and `browser_run_code_unsafe` are default tools | Configuration: `tools` allowlist (`McpServerConfig.tools`) excludes them |
| R8 | Password, one-time-code and card values redacted in observation (*Sensitive content*) | Snapshots include field values and carry no input type, so sensitive fields cannot be identified from them. Typed text is echoed in results. Screenshots render the page, field values included [Untested assumption] | Governance: suppress **all** form-field values in snapshots; withhold screenshots until B4 by default (required change 5, D16); remove the "Ran Playwright code" section from every result. Selective disclosure needs an integration that exposes field types (B4 question) |
| R9 | Console and network lists withheld (*Sensitive content*) | Offered as tools | Configuration: `tools` allowlist |
| R10 | Errors replaced by a category (*Sensitive content*) | Raw Playwright errors with URLs and call logs | Governance |
| R11 | Downloads into quarantine, released by approval (*Approvals*) | Saved automatically into the output directory on any click; no tool involved | Governance: the instance's output directory is the quarantine, nothing is returned by path, everything is deleted with the instance. Release flow is B5 (see [Additional requirements](#additional-requirements)) |
| R12 | Taint and handoff_sites by connection (*Sensitive content*, *Consequential actions*) | No notion of either | Governance using N1 events (B3/B4); not Playwright |
| R13 | N3 per-request interception | Not available through tools; `--allowed-origins` / `--blocked-origins` explicitly not a boundary (confirmed bypass) | Out of scope for unmodified Playwright MCP, as the design already states |
| R14 | Cancellation when a grant is revoked or the gateway disconnects (B2 tests 8, 10) | A federation timeout does not stop the work in the browser | B2: terminate the instance's process tree on revocation and on confirmed disconnect; do not rely on MCP cancellation (required change 6) |
| R15 | Pipe, never a TCP control port | Met by default | Configuration: never set `--cdp-endpoint`, `--extension`, `--bind`, `--endpoint`, `--port`, `--host`, `--shared-browser-context` |
| R16 | Chromium sandbox on | Met by default; needs a non-root account | Deployment: the agent must not run the browser as root; never `--no-sandbox` |
| R17 | Client-written script runs only under `browser:script` (*Scopes*) | **[Not tested]** Whether `browser_navigate` and `browser_tabs` accept `javascript:` or `data:` URLs (only `file:` was probed) | Governance: navigation URLs limited to `http` and `https` (required change 4), whatever the probe shows. The B1 rerun records what unmodified Playwright MCP does |

## Resolution of every Unverified item

| Design statement | Result | Design change |
|---|---|---|
| Client ids reach `register_client` already set by the MCP SDK; random per registration? (*What exists today*) | **[Confirmed]** for mcp 1.30.0: `uuid4()` per registration (`mcp/server/auth/handlers/register.py`) | None required; keep `registration_id` as defence in depth against SDK changes |
| `registration_id` needed in case the SDK reuses ids (*Layer 1*) | Same: not reused by 1.30.0 | Same |
| G7: tools that reach outside the browser (file upload, script evaluation) | **[Confirmed]**: `browser_file_upload`, `browser_drop` (paths), `browser_evaluate`, `browser_run_code_unsafe` (full Playwright API); file arguments limited to roots by Playwright MCP | Withhold by allowlist (R7); see R6 for `browser_tabs` |
| Windows Filtering Platform / AppContainer for N2 | **[Not tested]**: Linux container | Remains for B3-E on Windows |
| N3 not available through unmodified Playwright MCP | **[Confirmed]**: the only in-browser filters (`--allowed-origins`, `--blocked-origins`) are documented and measured as not a boundary | None |
| Browser control channel is a pipe | **[Confirmed]**: `--remote-debugging-pipe`, no listening port | Add the list of forbidden flags (R15) |
| N1 by launch configuration ("[Unverified flags]") | **[Confirmed]**: `--proxy-server` routes all observed traffic, loopback included (`<-loopback>`) | State that env proxy variables are not sufficient (loopback bypass) and must be stripped (R4) |
| Frame-level attribution needs N3 integration | **[Confirmed]** by absence: nothing in the tool set attributes requests to frames for policy | None |
| Snapshots carry field values | **[Confirmed]**, including passwords and card numbers; plus the typed-text echo | R8 |
| Cookie encryption detail per browser (*Profiles*, future persistent profiles) | **[Confirmed] for Linux Chrome under Playwright**: `--password-store=basic`, `v10` fixed key, no protection. Other platforms **[Not tested]** | Note in the persistent-profile section |
| Windows on a shared X11 display can observe each other | **[Not tested]**: no display in this environment | Remains open |

## Owner decisions

Recorded from the owner's review of revision 1 (2026-12-18). They settle the architectural questions B1 raised, so that B2 does not inherit them. Each is a requirement for later phases; none is implemented, and none is verified by B1.

| # | Decision | Disposition |
|---|---|---|
| D1 | Per-instance filesystem environment | Approved |
| D2 | Minimal child-process environment | Approved |
| D3 | Automation transparency | Mandatory |
| D4 | Explicit browser tool allowlist | Approved |
| D5 | `browser_run_code_unsafe` | Prohibited in governed browser sessions |
| D6 | Form-field value suppression | Fail closed until B4 qualification |
| D7 | Process termination on revocation | Mandatory |
| D8 | Process termination on gateway disconnect | Approved |
| D9 | Dedicated governed browser server type | Approved as a design direction, extending the existing federation architecture (not replacing it, not a parallel execution engine) |
| D10 | ContextBridge-controlled launch arguments | Mandatory |
| D11 | Runtime and dependency provenance | Mandatory |
| D12 | Download quarantine | Required before governed transfers are enabled |
| D13 | Snapshot size limits | Required |
| D14 | Page-opened tab governance | Required |
| D15 | Whether the intended-build rerun is due before B1 acceptance or before B3 authorization | **Pending**. This report treats it as a B1 blocker until the owner rules (see [Remaining B1 blockers](#remaining-b1-blockers)) |
| D16 | Screenshot policy until B4 | **Pending**, to be decided before B3. Default: screenshots withheld entirely until B4. Alternative, [Proposed]: withhold per page, by a check that B4 must qualify (required change 5) |

The revision 2 and revision 3 reviews authorized amendments to required changes 1 to 5, and to the result-size requirement, which revisions 3 and 3.1 apply. They make decisions D1 to D14 enforceable. The only new decision points they raise are D15 and D16, both pending.

## Required design changes

[Required] by the decisions above, as amended in the owner's review. They are applied to `docs/browser-design.md` only after B1 is accepted. Each names the evidence behind it and the phase that qualifies it.

### 1. Profiles and filesystem isolation (D1; R2, R3)

- Playwright MCP runs with `--isolated`. The default persistent profile is never used [Measured: item 3].
- Each instance gets its own **HOME, temporary, working, configuration, cache and output directories** inside its namespace, owner-only (0700, umask 077), deleted on stop and, for instances that did not stop cleanly, at agent start. HOME is included because Chrome wrote to `~/.config/google-chrome-for-testing*` in every mode and the default profile lives under `~/.cache` [Measured: item 3].
- [Untested assumption] Chrome's profile skeleton follows `TMPDIR`. Node's temporary directory does; Chrome's was not tested. Cleanup after a crash depends on this. If the skeleton ignores `TMPDIR`, a SIGKILLed instance leaves it in the shared `/tmp`, where cleanup at agent start would not look. The test is therefore part of the B1 rerun, not deferred to B2.
- Qualification: a B2 test compares the filesystem before and after an instance's life and finds nothing written outside its namespace, **on Linux and on Windows** (`TEMP`, `TMP`, `%LOCALAPPDATA%`).
- **Directory separation is not a security boundary.** Every instance runs as the same OS account, so any process of that account can read another instance's directories. Separation keeps state apart and makes deletion complete; isolation against a hostile process needs the dedicated-account or backend mechanisms of the design's *Isolation guarantees*.

### 2. Network and environment (D2; R4)

- N1 is configured only by `--proxy-server`. `--proxy-bypass` is never set (Playwright's own `<-loopback>` stays, so loopback reaches N1) [Measured: item 4].
- The browser server runs with a **minimal, allowlisted environment** built by ContextBridge, not `policy.child_env()`: no `*_PROXY` variable in any case (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and lower-case forms), and no other inherited variable. Today federation passes `policy.child_env()`: the device's whole environment except ContextBridge's own tokens and any configured `env_strip` patterns (from the code: `dispatch.build_federation`, `ComputerPolicy.child_env`), so an API key in the agent's environment would reach the browser server unless stripped.
- **Environment contents.** The allowlist depends on the platform. Every directory variable points inside the instance's namespace (required change 1).
  - **Linux and other POSIX systems:**
    - a fixed `PATH`;
    - `HOME` and `TMPDIR`;
    - `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME` and `XDG_RUNTIME_DIR`;
    - a fixed locale (`LANG`).
  - **Windows:**
    - a fixed `PATH`;
    - `SystemRoot`, `windir`, `PATHEXT` and `ComSpec`, with the system's values;
    - `TEMP`, `TMP`, `USERPROFILE`, `LOCALAPPDATA` and `APPDATA`, inside the namespace.

    [Untested assumption] Node and Chrome start on Windows with only these variables. B2's Windows CI establishes the minimal working set and records any variable it has to add.

  Nothing else is passed on any platform. `DISPLAY`, `WAYLAND_DISPLAY` and `XAUTHORITY` are absent until B5 qualifies headed mode, because a shared X11 display is an open isolation question. A B2 test asserts the browser server's environment is exactly this set.
- **N1 binding to its instance.** N1 must not accept connections from other local processes. Otherwise they could use the instance's network policy, or have their connections attributed to the instance, which would set or pollute its taint and handoff state. How strong the binding is depends on the isolation model:
  - **Dedicated OS account or network namespace per instance** (the design's *Isolation guarantees*): N2 rules or the namespace bind N1 to the instance. This is a security boundary.
  - **Shared OS account** (all instances under the agent's account, as in change 1): binding is **for attribution only, not a security boundary**. Account-based N2 rules cannot tell instances of one account apart. A per-instance proxy credential would sit in the instance's configuration, which any process of the same account can read (change 1). It separates instances that behave correctly; it does not stop a hostile process running under that account.
  - [Untested assumption] Per-instance proxy credentials can be passed to the browser. Playwright MCP's configuration type takes Playwright's `launchOptions`, whose `proxy` option has `username` and `password` fields (from `@playwright/mcp` `config.d.ts`; not exercised). B3 qualifies the chosen binding.
- **N2 is enforced independently** of the browser (per-account firewall rules, a network namespace or a backend). The B1 observation that an owner-match rule stopped a proxy-less browser [Measured: item 4] supports the approach; B3-E qualifies it.
- **Launch flags are not a security boundary.** `--proxy-server` routed all observed traffic, but a browser flag is enforced by the browser; only N2 holds if the browser misbehaves.
- B3 test: with proxy variables in the agent's environment, the browser server's environment contains none, and the browser makes no direct connection.

### 3. Automation transparency (D3; R5)

- A derived requirement of design invariant 5 ("No anti-bot evasion"), not a new invariant.
- ContextBridge launches Chromium so that pages see `navigator.webdriver === true`. With 0.0.88 that is done by passing any `--disable-blink-features` switch, which stops Playwright MCP adding `AutomationControlled` [Measured: item 2, build 158]. This depends on an implementation detail that can change in any release.
- **The switch's value is chosen to have no side effects.** B1 measured `--disable-blink-features=XSLT`, which also disables a real Blink feature (XSLT). [Proposed] Use a feature name that Blink does not define, so that the switch disables nothing. [Untested assumption] Blink ignores unknown names in that list and Playwright MCP still detects the switch. The B1 rerun confirms both on the intended build (see [Remaining B1 blockers](#remaining-b1-blockers)). The chosen value and the reason for it are recorded in the launch configuration.
- **Fail closed:** each instance checks the property after launch and does not serve if it does not hold. Qualified against the pinned browser build at every qualification.
- **How the check runs.** `browser_evaluate` is withheld, so the check cannot rely on it. [Proposed] Before the instance serves its first client call:
  1. The governance layer navigates the instance to a probe page that the agent serves on loopback, through N1 like any other connection.
  2. The page writes `navigator.webdriver` into its own text.
  3. The governance layer reads it with `browser_snapshot`.
  4. Any result other than `true`, including a failed navigation or an unreadable snapshot, stops the instance.

  The probe navigation is audited as the governance layer's, not as a client's, and it does not count towards taint. N1 attributes connections per instance, not per caller, so the exemption needs a mechanism. [Proposed] Two parts:
  - The probe page is served on a **reserved loopback origin**, a port chosen per instance and known only to the agent. N1 exempts that origin from taint and handoff rules.
  - N1 refuses that origin to the instance once the probe is done, so a later client navigation to it fails instead of being exempted.

  The probe runs before the instance is attached to any client, so no client call can overlap it. B3 qualifies the mechanism.
- No setting that hides automation or headless mode: no `--user-agent` override, no device emulation for that purpose.

### 4. Tool governance (D4, D5; R6, R7, R9)

- An **explicit allowlist** of tools, each with its scope (item 2 table). A tool not on the list, including any tool a newer release adds, is withheld.
- **`browser_run_code_unsafe` is prohibited** in governed sessions, under every scope. It exposes the whole Playwright API and bypassed tool-level checks in B1 (opened a tab on the blocked host) [Measured: item 5].
- `browser:script` means `browser_evaluate` only, withheld until B5 qualifies its approval flow.
- `browser_file_upload` and `browser_drop` are held until B5's quarantine is qualified.
- `browser_console_messages`, `browser_network_requests` and `browser_network_request` are withheld.
- Every `filename` argument is refused (screenshot, snapshot, console, network, evaluate); file placement belongs to the governance layer.
- `browser_tabs` is checked by `action`, and its `url` follows the navigation rules.
- **Navigation URLs are `http` or `https` only** (R17). This applies to `browser_navigate` `url`, `browser_tabs` `url`, and any other tool argument that names a page. Refused: `javascript:`, `data:`, `blob:`, `file:`, `chrome:` and other browser-internal schemes, `view-source:`, and `about:` except `about:blank`. Why the rule is needed:
  - Any `http` page also runs script, so script as such is not the risk.
  - A `javascript:` URL runs **client-written script in the current document's origin**, with access to that page's DOM and storage. That is exactly what the withheld script tools would give, here reached under `browser:act`.
  - A `data:` URL runs client-written script in an opaque origin. That is less, but it can still send requests through N1 under the instance's policy.
  - Page-initiated navigations to these schemes run the page's own code, not the client's, so they are a separate B3 test, not part of this rule. The check runs on the parsed URL, after normalization (case, whitespace, embedded control characters), not on a string prefix. The rule applies whatever the B1 probe shows; the probe records what unmodified Playwright MCP does. Redirects and page-initiated navigations to such schemes are a B3 test.
- `--caps` capabilities (coordinate input, PDF, devtools, tracing, video) are out of scope through B7; each needs its own review.

### 5. Sensitive content (D6; R8, R10)

- **Snapshots do not identify sensitive fields** [Measured: item 5]. The design must not assume they do.
- **Fail closed until B4:** all form-field values are suppressed in snapshots (names and roles kept). When a result cannot be filtered safely, it is withheld, not passed through.
- **Screenshots are covered by the same rule.** A screenshot renders the page, so text suppression in snapshots does not protect what it shows. Chrome masks password inputs on screen, but not card numbers, one-time codes or other field values [Untested assumption: not analysed in B1].
  - **Default until B4: `browser_take_screenshot` is withheld entirely.** This is the only option that is fail closed without further qualification.
  - [Proposed] Alternative: withhold a screenshot only when the page has a form field holding a value. The governance layer would establish that from an unsuppressed snapshot, taken for the purpose and never returned. This check is **not fail closed as stated**, for two reasons:
    - **Race:** page script can fill a field, or display a value, between the snapshot and the screenshot.
    - **Coverage:** values in custom widgets, `contenteditable` regions, canvas-drawn inputs or cross-origin frames may not appear as fields in the snapshot. B1 tested none of these.

    B4 qualifies it before it can replace the default. The owner decides between the two before B3 (D16).
  - Either way, a screenshot is never returned with field values masked by image editing: the layer cannot identify reliably which pixels to mask.
- Results lose the **"Ran Playwright code" section** (it echoes typed text), the **"Events" section** (console excerpts, download paths) and **every link to a file** the server wrote.
- Errors are replaced by a category, as revision 2.1 already requires.
- Selective disclosure of field values remains a **B4 design question** (options: an integration that exposes input types, `--secrets` for known values, or none).

### 6. Cancellation (D7, D8; R14)

- On **grant revocation** and on **confirmed gateway disconnect**, the agent terminates the instance's whole process tree. MCP cancellation is not relied on: a federation timeout left the browser working [Measured: item 6], and whether cancellation reaches Playwright MCP is untested.
- **No silent resumption.** After reconnection, an interrupted call is not replayed or continued; a new instance starts with a new profile.
- **Uncertain outcomes are recorded.** A call cut off by termination is audited as `outcome_unknown`, not as failed. Terminating the process does not reverse an external action the page had already sent (a form submitted, a request made); the audit and the client's error say so.
- B2 tests 8 and 10 qualify this; a B2 test also measures whether MCP cancellation reaches the server, for the record.

### 7. Launch configuration (D9, D10; R15, R16)

- A **dedicated governed browser server type** within the existing federation: the same `Federation` process management, tool listing, scopes and audit, with ContextBridge (not the operator) building the command line from explicitly supported settings (for example headless or headed, site policy, limits). Generic `mcp_servers` entries are unchanged for other integrations.
- **Arbitrary operator-supplied browser arguments are not accepted** in governed mode. This replaces revision 1's forbidden-flag list as the control: a deny list goes stale as new flags ship.
- The command line always includes `--isolated`, `--proxy-server` (the instance's N1), `--output-dir` (its namespace), `--executable-path` (the pinned browser), and a configuration file with the automation-transparency switch; it never includes the flags item 2 marks as attaching, exposing or widening (`--cdp-endpoint`, `--extension`, `--bind`, `--endpoint`, `--port`, `--host`, `--shared-browser-context`, `--allow-unrestricted-file-access`, `--init-script`, `--init-page`, `--no-sandbox`, `--user-data-dir`, `--storage-state`, `--save-session`, `--ignore-https-errors`, `--grant-permissions`, `--user-agent`, `--cdp-header`, `--caps`). A test asserts the generated command line contains none of them.
- The browser runs under a non-root account with Chromium's sandbox on [Measured: item 3].

### 8. Provenance (D11)

- Pinned: `@playwright/mcp` (with `package-lock.json` integrity hashes), Node, and the browser build Playwright expects. Each artifact's hash and source are recorded.
- Registry signatures are verified on the qualifying machine.
- Recent releases depend on alpha Playwright builds [Measured: item 1]; accepting that is the owner's risk decision.
- **The browser-dependent scenarios are rerun against the intended build** (see [Remaining B1 blockers](#remaining-b1-blockers)).

## Additional requirements

### Automatic downloads (D12; R11)

[Measured: item 5] Playwright MCP saves a download automatically when a click triggers one; no tool call asks for it and no tool result returns the file. Requirements:

- Until B5 qualifies quarantine and release, downloads land only in the instance's output directory, are never returned or referenced by path, and are deleted with the instance. `browser:transfer` is not offered.
- [Untested assumption] Downloads cannot be turned off through a Playwright MCP flag (none is listed in `--help`). B3 tests whether they can be refused, for example by the browser's download behaviour or N1; if they can, governed mode refuses them until B5.
- B5 defines the quarantine (scanning is out of scope unless the owner adds it) and the approval flow that releases a file.

### Bounded result sizes (D13)

[Measured: item 6] A 4.8 MB snapshot passed federation's 12 MB limit; larger results are refused by federation with a generic error. Requirements:

- Each observation result has a size limit below `MAX_RESULT_BYTES`. [Proposed] default 1 MiB for snapshots and 4 MiB for screenshots, owner-configurable within that ceiling.
- **On overflow, the call fails with a `result_too_large` category; nothing is truncated or partially returned**, since a cut can fall inside content the redaction layer would have removed. The client may retry with a viewport screenshot, or with a smaller `depth`: `browser_snapshot` takes a `depth` argument, per the schema recorded in `results/item2_tools.json`. [Untested assumption] A smaller `depth` reduces the result's size; the B3 limit tests confirm it.
- Full-page screenshots of very tall pages can fail in the browser ("Unable to capture screenshot") [Measured: item 5]; that failure is returned as a category, without the browser's text.
- B3 acceptance includes one test at, just below and above each limit.

### Page-opened tabs and pop-ups (D14)

[Measured: items 4 and 5] Pop-ups are allowed (`--disable-popup-blocking`): `window.open` created a tab, and `browser_run_code_unsafe` could open one. N1 saw their connections.

- Tabs a page opens are governed like tabs the client opens: same site policy, same taint, same observation rules, listed by `browser_tabs`.
- [Proposed] a per-instance tab limit; tabs beyond it are closed by the governance layer and the event is audited.
- B3 acceptance adds: a page-opened tab to an allowed site is listed and governed; a page-opened tab to a refused host makes no connection to it (N1, packet capture); a page-opened tab to a `handoff_sites` host moves the instance to `handoff_pending` exactly as a client navigation would; `target=_blank`, `window.open` and a redirect inside a pop-up are each covered.

## Not tested and deferred

| Item | Reason | Classification |
|---|---|---|
| Intended browser build (Chrome for Testing 160, revision 1259) | Download host not reachable | **B1 blocker** (rerun items 2–5 and 7) |
| Navigation schemes other than `file:` (R17) | Not probed in revision 1 | **B1 blocker** (added to the rerun) |
| Side-effect-free transparency switch and probe-page check (required change 3) | Proposed in revision 3 | **B1 blocker** (added to the rerun) |
| Screenshots showing field values | Not analysed | Treated as carrying values: withheld by default (required change 5, D16); confirmed in B4 |
| Per-instance proxy credentials | From code only | [Deferred: B3] (N1 binding) |
| npm registry signatures and provenance | Sigstore host not reachable | **B1 blocker** |
| QUIC / HTTP/3 | No HTTP/3 endpoint here | **B1 blocker** (item 4 names it) |
| Windows: process tree, profile and temporary locations, WFP | Linux container | [Deferred: B2] for lifecycle and filesystem (B2 requires Linux and Windows CI); [Deferred: B3-E] for WFP |
| Headed mode, handoff, shared X11 display | No display | [Deferred: B5] on a desktop device (handoff is B5) |
| DNS rebinding | Names from `/etc/hosts`; N1's resolver does not exist yet | [Deferred: B3] |
| Long-running background traffic | Short observation windows | [Deferred: B3] soak |
| Cancellation reaching Playwright MCP | Not observable through federation | [Deferred: B2] (required change 6 does not depend on it) |
| Chrome profile skeleton honouring `TMPDIR` | Not exercised | **B1 blocker** (added to the rerun; required change 1 depends on it). The full filesystem comparison stays in B2 |
| Refusing downloads | Not exercised | [Deferred: B3] |
| `--secrets`, `--redact-url-params`, `--snapshot-mode none`, `--block-service-workers` | Not needed for the nine items | [Deferred: B4] (redaction design) |
| Resource use on representative sites | Synthetic pages only | [Deferred: B2] on the qualifying device (`max_instances`) |

## Reproducing

`docs/browser-b1/harness/` holds the scripts as run; `docs/browser-b1/results/` the JSON each produced (paths in them are this container's). They are test scaffolding for this report, not part of ContextBridge, and expect the environment above: `@playwright/mcp@0.0.88` installed from `package-lock.json` under a world-readable path, the test user `b1user`, the extra loopback addresses and `/etc/hosts` entries, and `site.py` and `proxy.py` running. `item68_federation.py` imports the repository's test helpers (`tests/test_remote.py`).

| Script | Item |
|---|---|
| `site.py`, `proxy.py`, `pwmcp.py` | Test sites, logging proxy, MCP client helper |
| `item2_tools.py` | 2 |
| `item3_lifecycle.py`, `item3b_cmdline.py` | 3, control channel, service worker |
| `item4_network.py`, `item4b_owner_egress.py` | 4 |
| `item5_content.py`, `item5b.py` | 5 |
| `item68_federation.py` | 6, 8 |
| `item7_resources.py` | 7 |
| `item_webdriver.py` | Automation flag |

Packet captures (`net-*.pcap`) were not kept in the repository.
