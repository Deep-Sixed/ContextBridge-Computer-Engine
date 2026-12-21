# Native B1 qualification report: Playwright for Python inside ContextBridge

**Status: CONDITIONALLY ACCEPTED as a qualification record; the native B1 gate is NOT closed.** Owner decision, 2026-12-21, recorded in revision 1.1.4:

- Native B1 report revision 1.1.2 at commit `35a036f` is accepted as an accurate qualification record, subject to completion of its CI checks.
- Design changes C1–C10 are approved for incorporation into a separately reviewed amendment to the ContextBridge browser design. C4 remains option C: the interim fail-closed rule applies to managed instances, with a narrowly scoped exception for authorized disposable qualification runs. Approval is of the proposed design direction; it does not establish that any change is effective.
- This is **not** a PASS for every B1 item. The five PARTIAL PASS findings (items 1, 3, 4, 5 and 12) stay open. Under the sequential gate policy they must be resolved and retested within native B1 before the gate can be declared complete or advancement authorized.
- Next, for separate review: the design amendment, and a corrective-test plan for the remaining B1 findings. Branch `claude/browser-native-b1`, based on the accepted B0 design (revision 3.0.2 with the revision 3.1.3 amendment, `docs/browser-design.md` at `54fccfc`).

Native B1 was authorized by the owner on 2026-12-21, and revision 1.1 (with four re-measurements) on the same day. Every result file was produced by one run of every item at harness commit `462d982` and records that commit. This decision authorizes nothing further: B2-T, B2 and production enablement are **not** authorized, no production device is modified, and C1–C10 reach `docs/browser-design.md` only by a separately reviewed design amendment. Nothing here implements the design, enables Playwright on any device, or changes configuration, grants, OAuth registrations or deployments.

## Contents

1. [Summary](#summary)
2. [Environment and acquisition](#environment-and-acquisition)
3. [Results by item](#results-by-item)
4. [Design changes required](#design-changes-required)
5. [Resolution of every Unverified and B1-F statement](#resolution-of-every-unverified-and-b1-f-statement)
6. [Item 10: Windows planning](#item-10-windows-planning)
7. [Item 11: Inventory of requirements the native engine cannot meet as planned](#item-11-inventory-of-requirements-the-native-engine-cannot-meet-as-planned)
8. [Not tested and deferred](#not-tested-and-deferred)
9. [Wording corrections carried from the federation-path report](#wording-corrections-carried-from-the-federation-path-report)
10. [Harness and reproduction](#harness-and-reproduction)
11. [Revision history](#revision-history)

## Summary

The native route is qualified on Linux for B2 to build on, subject to ten design changes (**C1–C10**). C4 was an owner decision, now taken: option C (2026-12-21). None of them changes the architecture. Five items pass, five pass partially, one (the inventory) is done and one (Windows) is a plan. Every [Unverified] and [Evidence: B1-F] statement in the design is resolved below as confirmed, refuted or not testable.

The findings that change the design:

- **Playwright turns Chromium's sandbox off by default.** It passes `--no-sandbox` unless `chromium_sandbox=True` is set. With that option, the renderer ran as the non-root account under a seccomp filter (`Seccomp: 2`, `NoNewPrivs: 1`) in this container. The launch must set it, and the engine must check that the flag is absent (C1).
- **The temporary profile follows the driver's environment, not the browser's.** Playwright's Node driver creates `playwright_chromiumdev_profile-*` and `playwright-artifacts-*` in its own temporary directory. Giving only the browser the namespace environment left 48 entries in the shared `/tmp` after a SIGKILL. Starting the driver process itself with the namespace environment left nothing outside the namespace (C2). With the driver in the namespace, a refused download wrote nothing anywhere scanned, but its request still reached the server (C9).
- **The engine navigates to `file:` URLs and returns their content.** `page.goto("file:///etc/hostname")` succeeded and the body text was the file's contents. `data:`, `about:` and `view-source:` also navigated; `javascript:` and `chrome:` did not. The scheme check must run in ContextBridge before every navigation the tools request (C3, which confirms the design's rule).
- **Not every permission or prompt kind can be denied per context.** A CDP `Browser.setPermission` deny, scoped to one context, held for most permission names in the build and did not affect a second context. It could not be set for `fullscreen`, and full screen, pointer lock and keyboard lock still succeeded after the deny. (Storage access was granted too, but only on a same-site page, where no prompt exists; the cross-site case is untested.) Some probes neither resolve nor reject and only end at the harness timeout. The accepted fail-closed rule says such a capability is unavailable; the owner chose option C on 2026-12-21: a suppression mechanism is to be qualified in B2, and until it is, the fail-closed rule applies as accepted to managed instances (**C4**). C5 covers the handling.
- **Playwright disables popup blocking by default** (`--disable-popup-blocking`); `window.open` opened new pages. `--block-new-web-contents` blocked them in the headless shell but **not** in full Chromium (C6).
- **A second `--disable-features` switch replaces Playwright's own list** instead of adding to it. Passing `--disable-features=FedCm` disabled FedCM but turned third-party storage partitioning back on, which Playwright disables by default. Merging into Playwright's list kept both (C6).
- **`navigator.webdriver` is already `true`** under native Playwright with the pinned build, and the user agent says `HeadlessChrome`. This refutes the B1-F hypothesis for the native route: no extra switch is needed. The engine checks the value at instance start (C7).
- Accessibility snapshots contain password and card values and do not mark the password field. This confirms D6's rule of suppressing every field value (no change).
- With an owner-match nftables rule confining the qualification account to loopback, the rule counted 8 rejected packets from that account, and no packet to the probe destinations, or DNS, left the host. A capture of all outbound traffic saw only one HTTPS destination, which carried traffic in both phases and which the confined account could not reach. Without the rule, the probes' TCP SYN, UDP datagram and DNS queries appeared on the wire. With QUIC forced by switches, the browser sent QUIC datagrams without the proxy and none through the proxy setting.

Partial results and why: provenance has no signature check and pins single binaries (item 1); profiles and files were measured on Linux only, in the usual writable locations (item 3); network has no HTTP/3 or WebSocket server (item 4); content left `blob:`, other internal schemes and redirects untested (item 5); keys and prompts are Linux and headless only, with some probes inconclusive (item 12). Windows is planned (item 10), not qualified; the design assigns it to B2 and B3-E.

## Environment and acquisition

| | |
|---|---|
| Host | Disposable cloud container, Linux 6.18, x86-64; not a production device |
| Account | Every item runs as the dedicated non-root account `b1run` (uid 30033), with `env -i` and a minimal environment (`run.sh`) |
| Python | 3.13.18 in a dedicated virtual environment `/opt/nb1/venv` |
| Sites and data | Synthetic only: a local HTTP server on 127.0.0.1 (`nb1lib.start_site`) with synthetic credentials and a test card number. No external site, personal profile, production credential or authenticated production service was used. |
| Network | The environment allowed the Playwright browser download hosts (`cdn.playwright.dev`, `playwright.download.prss.microsoft.com`). This is the acquisition route the design names. Package registries were reachable. |

**Acquisition and provenance (item 1).**

| Component | Version | Source | SHA-256 |
|---|---|---|---|
| `playwright` wheel | 1.66.1 (`manylinux1_x86_64`) | PyPI; pip verified the index hash | `e7914239af3b60589b8f6c19ee6fb04a9d65ee094d1be30e7e839f5e71440aa7` |
| `greenlet` wheel | 3.5.6 (cp313) | PyPI; pip verified the index hash | `f98e8215e172f567ce80eeaed9107fb4d32b6c44f26983d9b8334658136a205a` |
| `pyee` wheel | 16.1.1 | PyPI; pip verified the index hash | `0cc6a84ae263b0ab00fa1694580f4839608aaa5e413758f3de067cfa6bd6a02d` |
| Bundled Node driver (`driver/node`) | driver package 1.66.1 | inside the wheel | `6ed25b3b5f44fc7cc4802bd4e71535b0a55a0b693f4d60c7f134b0ee06042a33` |
| Driver `package/package.json` | 1.66.1 | inside the wheel | `c3cc0e3f4ceb2608406d2a0905599093eded1edf75c8b7072a06e836533392d8` |
| Chrome headless shell, build 1260 | 161.0.8219.4 | Playwright's browser download host, via `playwright install` | `f97d08df3502f909fdcaec1d608ae12b3e0e9b461aa9414e6335a43aa1c764ad` |
| Chromium, build 1260 | 161.0.8219.4 | same | `845dfc68a3c00704d449ff4073a2ac633603fc02348d841f6130b56bc4e442ee` |
| ffmpeg, build 1013 | | same | `e829f7f8c497178109f4a388247b778a86637bf075d7bba5834c797a9d61a269` |

- Playwright 1.66.1 expects Chromium build 1260. The pre-installed Node Playwright in this container uses build 1243; it was **not** used. No build was substituted.
- `chromium.launch()` with default options (headless) starts the **headless shell**, although `chromium.executable_path` reports the full Chromium binary (`item1_provenance.json`, `binary_launched_by_default`). The pin check must hash the binary that is actually launched, and treat the launch mode as part of the pin (C8).
- The table pins single files. The browser also loads shared libraries and resource packs from its directory, which are not hashed here; a release pin needs the whole browser directory or the downloaded archive (C8).
- **Not checked:** registry signatures or attestations for the wheels, and whether any signature exists for the browser archives. Item 1 is therefore PARTIAL PASS.

## Results by item

Evidence files are under `qualification/native-b1/results/`. Every item ran on Linux in headless mode, in one run at harness commit `462d982` (`runall.sh`).

| Item | Status | Evidence | What was measured | Gap |
|---|---|---|---|---|
| 1. Provenance | **PARTIAL PASS** | `item1_provenance.json`; table above | Versions, sources and hashes of the wheels, driver and browser binaries; which binary the default launch starts | No signature or attestation check; single files, not the browser directory |
| 2. Process and control channel | **PASS** (with C1) | `item2_3_process_files.json` | Tree: Python → Node driver → headless shell → two zygotes, GPU process, network-service utility process, renderer (6 at `about:blank`, 8 with a page). Control channel `--remote-debugging-pipe`; no `--remote-debugging-port`; no listening socket in the tree. Default launch passes `--no-sandbox`; with `chromium_sandbox=True` the renderer has `Seccomp: 2`, `NoNewPrivs: 1` and no `--no-sandbox`. SIGKILL of the process group: no survivors. SIGKILL of the Python parent only: the driver and browser exited by themselves. | Linux only |
| 3. Profiles and files | **PARTIAL PASS** (with C2) | `item2_3_process_files.json`, `item3_storage.json` | Locations scanned: `/tmp`, `/var/tmp`, `/dev/shm`, the account's home and the namespace. Clean close: nothing written outside the namespace. SIGKILL with the namespace environment given only to the browser: 48 entries left in `/tmp` (temporary profile and artifacts directory). SIGKILL with the driver also started in the namespace environment: nothing outside the namespace, 27 files left inside it (removed with it). Cookies in a persistent profile are stored encrypted (a `v10` or `v11` version prefix, no plaintext in the file) under `--password-store=basic`, whose key is fixed. `navigator.credentials.store` resolved in full Chromium, but no row was written to `Login Data`; the headless shell has no credential service. | Linux only; other locations not scanned; persistent profiles are not authorized and were measured only for storage format |
| 4. Network | **PARTIAL PASS** | `item4_network.json`, `item4_egress_open.json`, `item4_egress_confined.json`, `capture_open.txt`, `capture_confined.txt`, `capture_all_summary.json`, `nft_counters.txt`, `item4_quic.json` | With the launch proxy and `bypass: "<-loopback>"`, loopback requests went through the proxy. With proxy variables in the environment only, loopback requests went direct and a non-loopback name went through the proxy. Owner-match rule (`meta skuid 30033 oifname != lo reject`, which allows all of loopback, not only the proxy port): the rule counted 8 packets; the capture filtered to the probe destination was empty; the capture of all outbound traffic on `eth0` saw 16 packets, all to one HTTPS destination, attributed to the cloud session's own outbound proxy (the confined account could not reach it), which also carried traffic in the open phase (its address is replaced by a label in the summary). Without the rule, the probes' TCP SYN and UDP datagram and two DNS queries appeared on the wire. With QUIC forced by switches (`--origin-to-force-quic-on`), a loopback UDP listener received 6 datagrams without the proxy and none with it. `service_workers="block"`: the registration promise resolved, but `/sw.js` was never fetched and the page had no controller after a reload. A WebSocket handshake through the launch proxy appeared as a `CONNECT`. Context request routing saw the navigation request. | No HTTP/3 server (QUIC measured as datagrams, forced by switches; normal QUIC discovery not tested); no WebSocket server, so an open connection and WebSocket routing were not exercised; the all-traffic capture includes other processes, so the per-account evidence is the rule's counter; short observation windows |
| 5. Content channels | **PARTIAL PASS** (with C3, C9) | `item5_content.json`, `item5_download.json`, `item3_storage.json` | Field metadata (`type`, `autocomplete`) is readable. The accessibility snapshot (default and `ai` modes) contained the synthetic password and card number and did not mark the password field. Engine navigation: `file:` navigated and returned the file's text; `data:`, `about:blank` and `view-source:` navigated; `javascript:` failed (`net::ERR_ABORTED`); `chrome://version` failed (`net::ERR_INVALID_URL`). With `accept_downloads=False`, a clicked download fired the event and the server **received the request**; `Download.path()` raised an error. With the driver in the namespace environment, no new path appeared outside the namespace and no file anywhere scanned contained the download's body; with the driver in the default environment, the only new paths were the temporary profile and artifacts directory in `/tmp`, and no file contained the body. Snapshot `depth` reduces size (187, 507 and 1,607 bytes at depths 1, 2 and 4 against 13,407 in full, on a nested synthetic page). Errors carry `net::ERR_*` codes and Playwright call logs. | `blob:`, internal schemes other than `chrome:`, `about:` pages other than `about:blank`, and a redirect from `http:` to `file:` not tested; screenshots withheld (D16), not measured |
| 6. Automation transparency | **PASS** (with C7) | `item6_transparency.json`, launch flags in `item2_3_process_files.json` | `navigator.webdriver === true` and the user agent contains `Headless` with Playwright's default arguments, in the headless shell. `--enable-automation` is not among them. | Full Chromium and headed mode not measured (B5) |
| 7. Cancellation | **PASS** | `item7_cancellation.json`, `item2_3_process_files.json` | A call on a page whose script spins forever returned `TimeoutError` after its 2 s timeout. `page.close(run_before_unload=False)` ended that page's renderer within 1 s. Process-group termination left no survivors (item 2). | None for B1 |
| 8. Resources | **PASS** | `item8_resources.json` | Per instance (one Python process, driver and browser tree each), proportional set size (PSS) was 333 MiB with 1 instance, 248–253 MiB with 2 and 205–207 MiB with 4; the browser processes alone were 177, 118 and 86–87 MiB. Each tree had 8 processes. Starting all instances concurrently to a loaded synthetic form took 0.62 s for 1, 0.65 s for 2 and 0.78 s for 4. RSS sums (575–590 MiB per instance) count shared pages repeatedly and overstate memory. | Synthetic pages only; one Python process per instance, so an upper bound if one engine process runs several drivers; representative sites on the qualifying device are B2's |
| 9. G1 baseline | **PASS** (baseline fails as intended) | `item9_g1.json` | Two pages in one context shared a cookie (`who=alice`); a page in a second context saw none. This is B2's first failing test. | None |
| 10. Windows planning | **PLAN** | [Item 10](#item-10-windows-planning) | Documentation | Qualified in B2 and B3-E |
| 11. Inventory | **DONE** | [Item 11](#item-11-inventory-of-requirements-the-native-engine-cannot-meet-as-planned) | Documentation | None |
| 12. Keys and prompts | **PARTIAL PASS** (with C4, C5, C6) | `item12_keys.json`, `item12_prompts.json`, `item12_deny.json`, `item12_deny_context.json`, `item12_switches.json`, `item12_features.json` | See below | Linux and headless only; WebAuthn and payments inconclusive |

### Item 12 in detail

**Keys.** Every allowlisted key reached the focused element as one key event (`Tab` moved focus forward, `Shift+Tab` backward). Each excluded combination and function key tested (`F5`, `F11`, `F12`, `Control+r`, `Control+l`, `Control+t`, `Control+w`, `Control+a`, `Control+c`, `Control+v`, `Meta+v`, `Control+p`, `Control+s`, `Control+Shift+i`, `Alt+ArrowLeft`) reached the page only as key events. No reload, navigation, new page, paste or change to the field followed. The headless shell has no browser interface, so this says nothing about headed mode, where several of these are browser commands. The design's refusal does not depend on the answer, and stands.

**Permission kinds in the build.** `navigator.permissions.query` recognized 26 of the 33 names tried. It rejected `ambient-light-sensor`, `fullscreen`, `nfc`, `speaker-selection`, `system-wake-lock` and `top-level-storage-access` with `TypeError`, and `push` with `NotSupportedError`. Default states differ between the binaries: in the headless shell every recognized name was `prompt`, but in full Chromium (new headless) several were already `granted`: `accelerometer`, `gyroscope`, `magnetometer`, `background-fetch`, `background-sync`, `clipboard-write`, `keyboard-lock`, `payment-handler`, `pointer-lock`, `screen-wake-lock` and `storage-access`, and `periodic-background-sync` was already `denied`. This list is the input to B2 test 26 for Linux.

**Denial by CDP.** `Browser.setPermission` with `denied` was tried two ways: on a persistent profile's default context (`item12_deny.json`), and scoped by `browserContextId` to one new context in a running browser, with a second context alongside (`item12_deny_context.json`). Both gave the same results. The deny was accepted for every recognized name except `fullscreen` ("only supports allowWithoutGesture:true"), `push` (needs `userVisibleOnly`) and `top-level-storage-access` (unknown name). Afterwards every recognized name queried as `denied` except `midi` and `storage-access`, which stayed `prompt`. The second context's states were unchanged from the defaults: the deny is per context.

**Behaviour after the deny**, probed with transient user activation (the context-scoped results; the persistent-profile results matched):

| Kind | Result | Meets "denied"? |
|---|---|---|
| Geolocation, notifications, camera and microphone, clipboard read and write, MIDI, persistent storage, screen wake lock, sensors, idle detection, window management, protocol handlers | Rejected or denied | Yes |
| File pickers (open, save, directory) | Rejected with `AbortError` (intercepted by Playwright); the file input raised a `filechooser` event and selected nothing | Yes |
| JavaScript dialogs | Dismissed (`alert`, `confirm` → `false`, `prompt` → `null`), **but only if the engine's handler answers**. A handler that only observes leaves the page blocked; one harness run stalled for over ten minutes. | Yes, with C5 |
| `beforeunload` | Dismissing the dialog cancelled the navigation (`net::ERR_ABORTED`) | Yes; navigation then fails, as it should |
| HTTP authentication | Headless shell: the 401 page loaded. Full Chromium: navigation failed with `net::ERR_INVALID_AUTH_CREDENTIALS`. No prompt either way. | Yes |
| Popups (`window.open`) | **Opened** (Playwright passes `--disable-popup-blocking`). `--block-new-web-contents` blocked them in the headless shell; in full Chromium they still opened. | Headless shell only, with C6 |
| FedCM | Neither resolved nor rejected within 3 s in most runs; `NotSupportedError` with FedCM disabled | Only with C6 |
| Full screen | **Succeeded**, with and without the deny and the tested switches | **No** |
| Pointer lock | **Succeeded** in the headless shell; varied between runs in full Chromium | **No** |
| Keyboard lock | **Succeeded** | **No** |
| Storage access | **Granted** on a same-site page, where the browser grants it without a prompt | Not tested: only the cross-site case is meaningful (B2 test 26) |
| `print()` | Returned at once; no dialog event | Not a prompt in headless; output not checked |
| Password saving (`credentials.store`) | Resolved in full Chromium, nothing saved; unavailable in the headless shell | Nothing saved; no explicit off switch tested |
| Local fonts | Resolved with 0 fonts | No data disclosed; not denied |
| HID | Resolved with 0 devices; after the deny some runs gave no answer within 3 s | No data disclosed; not denied |
| USB, serial, EyeDropper, display capture | Rejected, or no answer within 3 s depending on the binary and the run | Inconclusive; time-boxed by C5 |
| Speech recognition | Rejected (`not-allowed`) in full Chromium; no answer within 3 s in the headless shell, in every case | Inconclusive in the headless shell; time-boxed by C5 |
| WebAuthn create and get | `SecurityError` ("invalid domain") on an IP-literal origin | Not tested on a valid relying party |
| Payment Request | Unsupported method (full Chromium) or lost IPC connection (headless shell) | Not tested with an installed payment handler |
| Bluetooth, Web Share, Contacts, NFC | API absent | Yes (not available) |
| Autofill | Not exercised | Not tested |

Some probe results changed between runs on the same binary (pointer lock and full screen in full Chromium; HID, USB, serial and EyeDropper answering or not). The table reports what was observed; B2 test 26 must repeat each probe.

**Switches.** `item12_switches.json` applied `--deny-permission-prompts`, `--block-new-web-contents` and `--disable-features=FedCm,WebAuthentication` together, so their effects are not attributed one switch each. FedCM became unsupported in both binaries and popups were blocked in the headless shell only. `--deny-permission-prompts` changed nothing that was visible. That run's `--disable-features` replaced Playwright's own list (see below), so its other results are not representative of the managed configuration.

**Duplicate feature switches** (`item12_features.json`). Playwright already passes `--disable-features=…` with a list that includes `ThirdPartyStoragePartitioning`. A probe in which a `localhost` frame inside a `127.0.0.1` page writes local storage, read back by a top-level `localhost` page, showed:

| Launch | Frame storage visible at top level (partitioning off) | FedCM API present |
|---|---|---|
| Playwright defaults | Yes | Yes |
| Plus `--disable-features=FedCm` | **No** (partitioning back on) | No |
| Plus `--disable-features=<Playwright's list>,FedCm` | Yes | No |

A second `--disable-features` switch replaces the first. Any feature change must be merged into Playwright's list (C6).

## Design changes required

The owner approved C1–C10 on 2026-12-21 (C4 as option C) for incorporation into a separately reviewed design amendment. Approval does not establish their effectiveness. None is implemented, and none is in `docs/browser-design.md` yet.

| | Change | Evidence | Design section affected |
|---|---|---|---|
| **C1** | Launch with `chromium_sandbox=True`, and refuse to start if `--no-sandbox` is in the browser command line. A platform where the sandbox cannot start does not run managed browsers. | Item 2 | Process isolation (sandbox line); fail-closed rule |
| **C2** | Start the **driver process** (the Python engine's Playwright connection, and so the Node driver) with the namespace's minimal environment, not only the browser. At stop and at agent start, delete the whole namespace, which then holds the temporary profile and artifacts. | Item 3 | Process isolation (namespace and environment lines); ephemeral profiles |
| **C3** | Keep the scheme allowlist in ContextBridge before every navigation, and add `file:` explicitly to the B2 negative tests, since the engine itself navigates to and reads it. | Item 5 | Navigation rule; B2 tests |
| **C4** | **[Decided] option C** (owner, 2026-12-21). Full screen, pointer lock and keyboard lock could not be denied per context on Linux (nor popups in full Chromium). Storage access is not in this list: it was tested only on a same-site page, where no prompt exists; test 26 covers the cross-site case. B2 qualifies a suppression mechanism (for example an init script, run in every frame before page script, that makes these calls fail), verified per kind and per platform by test 26. Until that mechanism is qualified, the accepted fail-closed rule applies unchanged to **managed** instances: a capability that can trigger an undeniable kind is unavailable, so managed browsers do not start. Qualification runs on disposable hosts with synthetic data, as in native B1 and B2 test 26, are outside the rule; they are how the mechanism is qualified. Rejected: (A) the fail-closed rule alone with no mechanism planned; (B) a headless-only exception resting on the unmeasured assumption that these have no effect outside the page. Nothing extends to headed mode (B5) without its own qualification. | Item 12 | Keys and browser-raised prompts (fail-closed rule); B2 test 26; B5 |
| **C5** | The engine answers every dialog (dismiss) and never only observes one. Every browser operation that can wait on a prompt is bounded by the call's timeout and then cancelled (item 7's mechanism), so a prompt that neither resolves nor rejects cannot hold an instance. | Item 12 | Keys and browser-raised prompts; timeouts |
| **C6** | Deny every permission name the build recognizes through CDP, scoped to the instance's context at creation; name `midi` and `storage-access`, which stay `prompt`, in test 26. Add `--block-new-web-contents` (effective in the headless shell only), and disable FedCM by **merging** `FedCm` into Playwright's `--disable-features` list, never by a second switch. Any other feature change follows the same rule, and the engine checks that the browser's main process command line carries a single `--disable-features` (Chromium passes its own copies to child processes). B2 test 26 verifies each kind. | Item 12 | Keys and browser-raised prompts; launch configuration |
| **C7** | No automation switch is needed for `navigator.webdriver`: native Playwright already exposes it. Keep the start-up probe (`navigator.webdriver === true`), and refuse the instance if it fails. | Item 6 | Automation transparency |
| **C8** | The pin covers the browser actually launched (the headless shell for headless instances), as a hash of its whole directory or of the downloaded archive, not a single binary, and the launch mode. `executable_path` is not used as the pin source. | Item 1 | Pinned build |
| **C9** | A download request is **sent** even when downloads are refused; with C2 nothing is written. Treat a refused download as an outbound request for N1 and taint purposes, and state that refusal prevents storage, not transmission. | Item 5 | Downloads (D12) |
| **C10** | Use PSS, not RSS, for resource figures. Measured cost: about 205 MiB and 8 processes per instance at 4 instances, counting one Python process and one driver per instance (an upper bound if one engine process runs several drivers). Input to decision 8 and the `max_instances` overflow rule. | Item 8 | Resource cost |

## Resolution of every Unverified and B1-F statement

Line numbers refer to `docs/browser-design.md` at `54fccfc`.

| Line | Statement | Resolution |
|---|---|---|
| 91 | Playwright for Python starts a bundled Node.js driver and Chromium child processes [Unverified] | **Confirmed** (item 2) |
| 131 | Two clients through one gateway were indistinguishable on the device [Evidence: B1-F] | **Not testable in native B1**: the behaviour is the gateway's and agent's, not the browser's. It stands as B1-F evidence; B2-T and B2 address it. |
| 137 | MCP SDK generates client ids with `uuid4()` [Evidence: B1-F] | **Not testable in native B1** (browser-independent); stands as B1-F evidence |
| 162 | G1: a shared browser shares state [Evidence: B1-F] | **Confirmed** for the native engine (item 9) |
| 168 | G7: Playwright MCP's default tools include upload and script evaluation [Evidence: B1-F] | **Not applicable** to the native route: the native contract has no such tools before B5. It remains B1-F evidence about Playwright MCP. |
| 189 | Shared display server on Linux X11 [Unverified] | **Not testable** here (no display); [Deferred: B5] |
| 282 | Chrome writes outside its profile; per-instance HOME and temporary directory keep the writes inside [Evidence: B1-F] / [Unverified] | **Confirmed only with C2.** Native: a clean close wrote nothing outside. After a kill, writes stay inside only if the driver also runs with the namespace environment. |
| 283 | Proxy variables let loopback bypass the proxy [Evidence: B1-F]; Windows variable set [Unverified] | **Confirmed** for Linux (item 4). Windows set: **not testable** here; [Deferred: B2] Windows CI. |
| 285 | Control channel is a pipe [Evidence: B1-F] | **Confirmed** (item 2) |
| 286 | Sandbox on, non-root, never `--no-sandbox` [Evidence: B1-F] | **Refuted as a default**: native Playwright passes `--no-sandbox`. **Confirmed as achievable** with `chromium_sandbox=True` as non-root. Requires C1. |
| 288 | About 270 MiB and 12 processes per instance [Evidence: B1-F] | **Refuted** for the native tree: about 205 MiB PSS (an upper bound) and 8 processes per instance at 4 instances (C10) |
| 298 | A federation timeout left browser work running [Evidence: B1-F] | **Resolved for the native route**: a timed-out call can be followed by closing the page, which ended the renderer (item 7). The design's rule is met by the engine, with C5. |
| 386 | Whether simulated shortcuts reach browser menus or the system clipboard [Unverified] | **Confirmed not, in headless** (item 12). Headed mode: **not testable** here; [Deferred: B5]. |
| 440 | Windows Filtering Platform or firewall rules for a dedicated account or AppContainer [Unverified] | **Not testable** here; [Deferred: B3-E]. nftables owner match **confirmed** on Linux (item 4). |
| 441, 472 | Extent of N3 request routing [Unverified] | **Partly confirmed**: context routing sees navigations and page requests; service workers can be blocked. WebSocket routing was not exercised. It remains "never a boundary". |
| 445 | With the proxy setting all traffic, loopback included, went through the proxy; with variables only, loopback went direct; owner-match stopped a browser with no proxy [Evidence: B1-F] | **Confirmed** for the native build (item 4); the owner-match evidence is the rule's per-account counter and the probe captures |
| 459 | QUIC and UDP: whether the browser sends any | **Confirmed it does** without the proxy when QUIC is forced by switches, and **does not** through the proxy setting; N2 blocked UDP (item 4). Not measured against a real HTTP/3 server or with normal QUIC discovery. |
| 471 | N1 destination policy by launch configuration [Unverified] | **Confirmed** as routing: with the launch proxy every observed request reached the proxy. Enforcement still needs N2. |
| 490 | Frame-level attribution through N3 [Unverified] | **Not tested**; [Deferred: B3] (taint rule stays per instance) |
| 492 | Snapshots carry password and card values and do not mark sensitive fields [Evidence: B1-F] | **Confirmed** for native snapshots, default and `ai` modes (item 5) |
| 506 | Snapshot depth reduces size [Unverified] | **Confirmed** (item 5) |
| 512 | Per-context download setting off writes nothing [Unverified] | **Confirmed**: with the driver in the namespace environment (C2), nothing new outside the namespace and no file with the download's body in any location scanned. **Refined**: the download request is still sent (C9). |
| 568 | Playwright MCP's profile was persistent; an ephemeral profile left a skeleton in the temporary directory after a kill [Evidence: B1-F] | **Confirmed** for the native default (48 entries in `/tmp`). **Resolved** by C2. The native default is ephemeral. |
| 571 | Chrome used the `basic` password store with a fixed key [Evidence: B1-F] | **Confirmed**: Playwright passes `--password-store=basic`; cookies are stored with a `v10` or `v11` prefix and no plaintext in the file (item 3) |
| 577 | Playwright MCP hid `navigator.webdriver` [Evidence: B1-F] | **Refuted** for native Playwright: `true` by default (C7) |
| 964 | X11 windows can observe each other [Unverified] | **Not testable** here; [Deferred: B5] |

## Item 10: Windows planning

Windows is qualified in B2 (criterion 20) and B3-E, not assumed from Linux. What differs, and what those gates must test:

| Area | Linux result | Windows question | Gate and test |
|---|---|---|---|
| Driver and browser tree | Python → Node → Chromium; dies with its parent | Job objects: the tree must sit in a job with kill-on-close so a crash of the engine ends it | B2: kill the engine; no browser process remains |
| Temporary profile (C2) | Follows the driver's `TMPDIR` | Follows the driver's `TEMP`/`TMP`; `%LOCALAPPDATA%` writes by Chrome components | B2: driver started with the namespace environment; no writes outside the namespace after a kill |
| Minimal environment | `PATH`, `HOME`, `TMPDIR`, `XDG_*`, `PLAYWRIGHT_BROWSERS_PATH` were enough | Plus `SystemRoot`, `windir`, `PATHEXT`, `ComSpec`, `TEMP`, `TMP`, `USERPROFILE`, `LOCALAPPDATA`, `APPDATA` [Unverified] | B2 Windows CI establishes the set |
| Owner-only namespace | Mode 0700, umask 077 | Owner-only ACL with inheritance removed | B2: another account cannot list or read the namespace |
| Sandbox (C1) | `chromium_sandbox=True` gives a seccomp renderer as non-root | Chromium's Windows sandbox (restricted token, job, integrity level) under a dedicated account | B2: renderer integrity level is Untrusted or Low; no `--no-sandbox` |
| Egress (N2) | nftables owner match blocked everything off loopback | Windows Filtering Platform or firewall rules for the dedicated account or an AppContainer | B3-E: packet capture shows no traffic off loopback except to N1 |
| Prompts and permissions (C4–C6) | Listed in item 12 | Differences in the Windows build: Windows Hello for WebAuthn, the system print dialog in headed mode, password saving through DPAPI | B2 test 26 on Windows CI |
| Password store | `basic`, fixed key | DPAPI under the instance's account | B2: recorded; persistent profiles stay unauthorized |

## Item 11: Inventory of requirements the native engine cannot meet as planned

| Requirement | Why the engine alone cannot meet it | Integration needed |
|---|---|---|
| Sandbox on, never `--no-sandbox` | Playwright's default turns it off | C1 launch option and a start-up check |
| Writes stay in the namespace after a crash | The driver chooses the temporary profile location | C2: the driver runs in the namespace environment; namespace deletion |
| Every prompt kind denied per context | Full screen, pointer lock and keyboard lock (and popups in full Chromium) are not deniable by CDP or by the switches tested; cross-site storage access is untested | C4 (decided, option C): a suppression mechanism qualified in B2; the fail-closed rule for managed instances until then |
| Prompts never hold an instance | Some APIs neither resolve nor reject | C5: dialog handler and time-bounded calls with cancellation |
| Popups refused | Playwright disables popup blocking; `--block-new-web-contents` works only in the headless shell | C6 for the headless shell; C4 (option C) for full Chromium |
| Launch-switch changes keep Playwright's defaults | A second `--disable-features` replaces Playwright's list | C6: merge into the list; check the command line |
| Downloads refused | The request is sent before the download is refused | C9: N1 sees and governs the request; the refusal covers storage only |
| Navigation-scheme policy | The engine navigates to `file:`, `data:`, `about:` and `view-source:` | ContextBridge's check before navigation (C3) |
| Network policy as a boundary | Launch proxy settings are routing, not enforcement | N2 (OS egress rules), B3-E |
| Field values withheld | Snapshots include values | ContextBridge suppresses all values (D6) until B4 |
| `navigator.webdriver` visible | Already met | Start-up probe (C7) |

## Not tested and deferred

| What | Why not here | Where |
|---|---|---|
| Signature or attestation checks for wheels and browser archives | Not examined | Before B2's pin is fixed in a release |
| QUIC against a real HTTP/3 server | No HTTP/3 server in the harness | B3-E, with N2 |
| WebSocket open connection and routing | No WebSocket server in the harness | B3 (N1) |
| `blob:` navigation, other internal schemes, `about:` pages other than `about:blank`, redirect from `http:` to `file:` | Not included in the scheme loop | B2 negative tests (C3) |
| Normal QUIC discovery (Alt-Svc) | QUIC was forced by switches | B3-E |
| Whole browser directory hash; full Chromium transparency | Single binaries hashed; transparency probed in the headless shell | B2 (C8, C7) |
| Effects of each switch on its own | The three switches were applied together | B2 test 26 |
| WebAuthn with a valid relying party; payments with an installed handler; autofill | Synthetic origin was an IP literal; no handler; not exercised | B2 test 26 |
| Cross-site storage access (same-site grants without a prompt) | Single-site harness | B2 test 26 |
| Headed mode, key combinations in browser interface, X11 | No display | B5 |
| Windows | Linux container | B2 (criterion 20) and B3-E |
| Representative-site resources; one engine process with several drivers | Synthetic pages only; one Python process per instance | B2 on the qualifying device |
| Screenshots | Withheld by default until B4 (D16) | B4 |

## Wording corrections carried from the federation-path report

The four drafting corrections deferred from the federation-path report (PR #152) apply to this report's wording as follows:

1. **Navigation rule stated once.** URL normalization belongs to the main navigation rule. This report states the native scheme results in one place (item 5 and C3) and does not repeat the rule elsewhere.
2. **Screenshot size limits and retry behaviour** apply only once screenshots are enabled (B4). This report measured no screenshots and sets no screenshot limit.
3. **`browser_screenshot` is withheld until B4 by default** (D16). Native B1 did not exercise it.
4. **Revision history** says "no new measurements" where a revision changes only wording, never "wording changes only".

## Harness and reproduction

The harness is in `qualification/native-b1/` and stays in the repository:

- `nb1lib.py`: synthetic site, logging proxy, per-instance namespace, process helpers.
- `items.py`: one function per item. Run `run.sh <item>` as root on a disposable host. It runs the item as `b1run` with `env -i` and the minimal environment, and records the harness commit (with `-dirty` if the harness has uncommitted changes) in every result. Items: `provenance`, `process_files`, `storage`, `network`, `egress`, `quic`, `content`, `download`, `transparency`, `cancellation`, `resources`, `g1`, `keys`, `prompts`, `deny`, `deny_context`, `switches`, `features`.
- `egress.sh`: runs the `egress` item twice, without and with a temporary owner-match nftables table. In each phase it captures the probe destination (kept as text) and all outbound traffic on the host interface (kept as a summary by destination, with addresses outside the documentation ranges replaced by a label). The table is deleted afterwards.
- `runall.sh`: runs every item, then `egress.sh`. The results in this report come from one such run at `462d982`.
- `results/`: the JSON, capture and counter files cited above.

The harness stores no real secret. Synthetic values (a test card number and fixed strings) exist only to detect whether a channel carries them; results record booleans, never the values.

## Revision history

| Revision | Date | Change |
|---|---|---|
| 1.0 | 2026-12-21 | First native B1 report, with the harness and results |
| 1.1 | 2026-12-21 | Owner-authorized review of 1.0. New measurements: downloads checked in every writable location and the namespace; all-traffic capture on the host interface; deny scoped to one context, with isolation from a second; duplicate `--disable-features` check. All items re-run at one recorded harness commit (`462d982`); figures updated from that run. C4 becomes an owner decision; C6 merges feature switches and limits popup blocking to the headless shell; C1, C8, C10 corrected; item 5 becomes PARTIAL PASS; counts and scope limits corrected. |
| 1.1.1 | 2026-12-21 | Records the owner's decision on C4: option C. No new measurements. |
| 1.1.2 | 2026-12-21 | Owner-authorized review of 1.1.1. C4's interim rule applies to managed instances, not to qualification runs; storage access removed from the undeniable kinds (same-site only; cross-site to test 26); speech recognition moved to the inconclusive kinds; C6's single-switch check is on the browser's main process; the session proxy's address in the all-traffic summary replaced by a label after the run, and `egress.sh` now does so itself. `docs/browser-design.md` is unchanged: C1–C10 reach it only by a design amendment after acceptance. No new measurements. |
| 1.1.3 | 2026-12-21 | Recorded the owner's acceptance of revision 1.1.2 and of C1–C10, worded as full acceptance. Superseded by 1.1.4. No new measurements. |
| 1.1.4 | 2026-12-21 | Corrects 1.1.3 to the owner's conditional decision: report accepted as an accurate record subject to CI; C1–C10 approved for a separately reviewed design amendment; native B1 gate not closed, five PARTIAL PASS findings open. No new measurements. |
