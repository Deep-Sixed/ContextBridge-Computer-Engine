# B1 qualification report: Playwright MCP through today's federation

Status: **B1 qualification report, for owner review.** Documentation and throwaway test harness only. Nothing under `src/` changed; no configuration, grants or production device was touched.

- Design baseline: `docs/browser-design.md`, revision 2.1, commit `4bcbea8` (B0 approved on PR #151).
- Authorization: B1 authorized by the owner on 2026-12-18, "as proposed": run in this disposable cloud container, local synthetic test sites only, no external sites, report in a new draft PR, harness scripts kept with the report.
- Gate (design, *Phases*): "Qualification report accepted". This report does not accept itself. B2 stays unauthorized until the owner accepts this report and separately authorizes B2.

Labels used below:

- **[Measured]**: observed in this run, with the result file that records it.
- **[Confirmed] / [Refuted]**: a design [Unverified] item checked against the pinned release.
- **[Not tested]**: could not be tested in this environment, with the reason.
- **[Proposed change]**: a change to the design this report recommends. None is applied; each needs review.

## Contents

1. [Summary](#summary)
2. [Environment and deviations](#environment-and-deviations)
3. [Item 1: provenance](#item-1-provenance)
4. [Item 2: tools, schemas, annotations, configuration](#item-2-tools-schemas-annotations-configuration)
5. [Item 3: process and profile lifecycle](#item-3-process-and-profile-lifecycle)
6. [Item 4: filesystem and network](#item-4-filesystem-and-network)
7. [Item 5: snapshots, screenshots, artifacts, errors](#item-5-snapshots-screenshots-artifacts-errors)
8. [Item 6: compatibility with federation](#item-6-compatibility-with-federation)
9. [Item 7: resources and concurrency](#item-7-resources-and-concurrency)
10. [Item 8: G1 demonstration](#item-8-g1-demonstration)
11. [Item 9: requirements unmodified Playwright MCP cannot meet](#item-9-requirements-unmodified-playwright-mcp-cannot-meet)
12. [Resolution of every Unverified item](#resolution-of-every-unverified-item)
13. [Proposed design changes](#proposed-design-changes)
14. [Not tested](#not-tested)
15. [Reproducing](#reproducing)

## Summary

All nine report items were run. B2's first failing test (G1) fails exactly as expected. Findings that change or sharpen the design:

1. **G1 confirmed through the real gateway and agent.** Two clients the gateway audits as different principals (`client-alice`, `client-bob`) drive one browser on the device: the second sees the first's cookie and local storage, lists and controls its tabs. The agent's audit records every call as `gateway:gw_…`; the device cannot tell principals apart. (Item 8.)
2. **The default profile is persistent.** Without `--isolated`, Playwright MCP keeps a profile under `~/.cache/ms-playwright-mcp/` that survives the server. `--isolated` is required. Its on-disk skeleton is deleted on clean exit but left in `/tmp` after a SIGKILL (no site data found in it). (Item 3.)
3. **`--proxy-server` routes everything, loopback included.** With the flag, every connection we provoked (navigation, 302, meta refresh, script redirect, `window.open`, `fetch`, image, `sendBeacon`, WebSocket, service worker) went through the proxy; host-level capture saw no direct TCP and no UDP from the browser user. Playwright adds `--proxy-bypass-list=<-loopback>`, so loopback requests reach N1 too. (Item 4.)
4. **Proxy settings from the environment are honoured, but loopback then bypasses them.** Federation passes the device's environment (`policy.child_env()`, which keeps `*_PROXY` variables) to the server. With proxy variables and no flag, Chrome connected to loopback directly. (Item 4.)
5. **`--allowed-origins` is not a boundary**, as its own help says: a 302 redirect and a WebSocket reached the blocked host. (Item 4.)
6. **Per-user egress rules (N2 by owner match) worked as a backstop** in a short observation: a browser launched with no proxy reached nothing; 40 connection attempts were refused at the host. This is an observation for B3-E, not a qualification of it. (Item 4.)
7. **Snapshots carry field values**, including a password field's value and a card number. Typed text is echoed back in the result's "Ran Playwright code" section. `browser_evaluate` returns any field, hidden ones included. (Item 5.)
8. **Results are written to disk by default.** Navigation results link to snapshot and console files that Playwright MCP writes to `.playwright-mcp/` in its working directory (or `--output-dir`), mode 0644, kept after exit. Downloads are saved there automatically. (Item 5.)
9. **Playwright MCP hides the automation flag by default** (`--disable-blink-features=AutomationControlled`, so pages see `navigator.webdriver === false`). That conflicts with the design's "no anti-bot evasion" invariant. A configured `--disable-blink-features=…` switch suppresses it and pages then see `true`. (Item 2.)
10. **`browser_run_code_unsafe` and `browser_evaluate` are in the default tool set.** `browser_run_code_unsafe` runs in a VM without `require` or `process`, but with the full Playwright API: it opened a tab on the blocked host with no tool-level URL check. Both must be withheld (G7 confirmed). (Items 2, 5.)
11. **Playwright MCP's own file-root check works.** File arguments (screenshot names, uploads) outside the working directory and `--output-dir` are refused, `..` included; `file:` navigation is refused. (Item 5.)
12. **Federation fits**: 25 tools keep their names (`browser_*` under server `browser`), largest schema 1.6 KB of 64 KB, a 4.8 MB snapshot passes the 12 MB limit. A federation timeout does not stop the browser work it timed out on. (Item 6.)
13. **About 270 MiB PSS and 12 processes per instance** with four instances on 4 CPUs, 0.5 to 0.6 s from server start to the first finished navigation, on small synthetic pages. (Item 7.)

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
- **[Not tested]** `npm audit signatures` (registry signatures and provenance attestations): the Sigstore host it needs is not reachable from this container. To be done on the qualifying device.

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

File and URL restrictions built into Playwright MCP:

- File arguments are limited to "allowed roots": the working directory and `--output-dir`. The server can also take workspace roots from the MCP client; the MCP Python `ClientSession`, which both this harness and ContextBridge's federation use, advertises no roots unless given a callback, and federation gives none (from the code; not exercised through federation). `/tmp/b1-outside.png`, `../escape.png` and `browser_file_upload` of `/etc/passwd` were refused.
- `file:` navigation is refused ("Access to "file:" protocol is blocked").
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
| R8 | Password, one-time-code and card values redacted in observation (*Sensitive content*) | Snapshots include field values; typed text is echoed in results | Governance: redact snapshot values by role/autocomplete and redact the "Ran Playwright code" echo of `browser_type` / `browser_fill_form`; or `--secrets` for known values. Needs a design decision on how redaction identifies fields |
| R9 | Console and network lists withheld (*Sensitive content*) | Offered as tools | Configuration: `tools` allowlist |
| R10 | Errors replaced by a category (*Sensitive content*) | Raw Playwright errors with URLs and call logs | Governance |
| R11 | Downloads into quarantine, released by approval (*Approvals*) | Saved automatically into the output directory | Governance: output directory is the quarantine; nothing returned by path. Release flow is B5 |
| R12 | Taint and handoff_sites by connection (*Sensitive content*, *Consequential actions*) | No notion of either | Governance using N1 events (B3/B4); not Playwright |
| R13 | N3 per-request interception | Not available through tools; `--allowed-origins` / `--blocked-origins` explicitly not a boundary (confirmed bypass) | Out of scope for unmodified Playwright MCP, as the design already states |
| R14 | Cancellation when a grant is revoked or the gateway disconnects (B2 tests 8, 10) | A federation timeout does not stop the work in the browser | B2: stop the instance (kill its process tree) to cancel; do not rely on MCP cancellation |
| R15 | Pipe, never a TCP control port | Met by default | Configuration: never set `--cdp-endpoint`, `--extension`, `--bind`, `--endpoint`, `--port`, `--host`, `--shared-browser-context` |
| R16 | Chromium sandbox on | Met by default; needs a non-root account | Deployment: the agent must not run the browser as root; never `--no-sandbox` |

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

## Proposed design changes

[Proposed change] None is applied to `docs/browser-design.md`, which stays at the approved revision 2.1 until the owner decides. Each item references item 9.

1. *Profiles*: Playwright MCP must run with `--isolated`; the governance layer creates a per-instance `TMPDIR`, `cwd` and `--output-dir` inside the instance namespace (0700, umask 077) and deletes them on stop and at agent start for crashed instances (R2, R3).
2. *Network policy*: N1 is configured only by `--proxy-server`; the server's environment has every `*_PROXY` variable removed. Add a B3 test: with proxy variables set in the agent's environment and no flag, the browser makes no direct connection (R4).
3. *Invariants*: add "the browser does not hide that it is automated": ContextBridge launches with a `--disable-blink-features` argument so `navigator.webdriver` is `true`; add a B3 test (R5).
4. *Scopes*: map the 25 default tools explicitly (item 2 table); withhold `browser_evaluate`, `browser_run_code_unsafe`, `browser_console_messages`, `browser_network_requests`, `browser_network_request`; split `browser_tabs` by `action`; apply navigation rules to `browser_tabs` `url`; never enable `--caps` (R6, R7, R9).
5. *Sensitive content*: the redaction rule covers the code echo in action results, not only snapshots; navigation results drop links to files (R8, R10).
6. *Layer 1* lifecycle: revocation and disconnect cancel by stopping the instance's process tree (R14).
7. New *Launch configuration* subsection listing required flags (`--isolated`, `--headless` or headed by policy, `--proxy-server`, `--output-dir`, `--executable-path` to a pinned browser, `--config` with the blink switch) and forbidden ones (R15, R16, `--allow-unrestricted-file-access`, `--init-script`, `--init-page`, `--no-sandbox`).
8. *Provenance* (B7 or deployment notes): pin `@playwright/mcp` with its lockfile hashes, verify registry signatures on the device, and pin the browser build Playwright expects; record that releases depend on alpha Playwright builds.

## Not tested

| Item | Reason | Where it should be done |
|---|---|---|
| Expected browser build (Chrome for Testing 160, revision 1259) | Download host not reachable | On the qualifying device before B3 |
| npm registry signatures / provenance | Sigstore host not reachable | Same |
| Headed mode, handoff, shared display | No display | B5 on a desktop device |
| Windows (process tree, profile location, WFP) | Linux container | B2/B3 on Windows CI and a Windows device |
| QUIC / HTTP/3 | No HTTP/3 endpoint | B3 with an h3 test server |
| DNS rebinding | Names from `/etc/hosts` | B3 (N1's resolver) |
| `--secrets`, `--redact-url-params`, `--snapshot-mode none`, `--block-service-workers` | Not needed to answer the nine items | B4 when redaction is designed |
| Long-running background traffic | Short windows | B3 soak |
| Cancellation delivered to Playwright MCP | Not observable through federation | B2 |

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
