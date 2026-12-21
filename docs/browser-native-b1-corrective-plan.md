# Native B1 corrective-test plan (draft 0.1)

**Status: DRAFT for owner review. Nothing in this plan has been run.** Running it needs separate authorization.

- **Scope.** This plan covers the five PARTIAL PASS findings that stay open after the owner's conditional acceptance of native B1 report revision 1.1.2 (commit `35a036f`): items 1, 3, 4, 5 and 12. Under the sequential gate policy, these findings must be resolved and retested within native B1 before the gate can be declared complete.
- **Not in scope.** Items 2 and 6 to 9 passed. Item 10 (Windows) is a plan and item 11 is done. The design amendment, revision 3.2, is reviewed separately on PR #155. This plan does not authorize B2-T or B2, changes to production devices, or a merge.
- **Report.** The results will go into native B1 report revision 1.2, from one full re-run at one recorded harness commit.

## Contents

- [Rules for every run](#rules-for-every-run)
- [What "resolved" means](#what-resolved-means)
- [Item 1: Provenance](#item-1-provenance)
- [Item 3: Profiles and files](#item-3-profiles-and-files)
- [Item 4: Network](#item-4-network)
- [Item 5: Content channels](#item-5-content-channels)
- [Item 12: Keys and prompts](#item-12-keys-and-prompts)
- [Decisions needed from the owner](#decisions-needed-from-the-owner)
- [Execution and recording](#execution-and-recording)
- [Effect on the deferred table and on revision 3.2](#effect-on-the-deferred-table-and-on-revision-32)

## Rules for every run

These rules carry over from native B1 unchanged:

- **Host.** A disposable, non-production host. Sites and data are synthetic only. No personal profile, production credential or authenticated production service is used.
- **Account and environment.** Every item runs as the dedicated non-root account `b1run`, with `env -i` and the minimal environment (`run.sh`).
- **Build.** Playwright for Python 1.66.1 with Chromium build 1260, exactly as pinned in the report. No other build is substituted.
- **What results may record.** Booleans and counts only for synthetic secrets. No infrastructure IP address; any address outside the documentation ranges is replaced by a label before it is committed.
- **Harness.** It stays in the repository and in CodeQL's scope. No test is removed or weakened to get a green result.
- **New dependencies.** Each is pinned with hashes and used only on the qualification host: `aioquic` for the HTTP/3 server, `websockets` for the WebSocket server, and `cryptography` for a throwaway test CA. None becomes a ContextBridge dependency. No external AI service and no metered API is used.

## What "resolved" means

Each open limit ends in one of three ways:

1. **Retested.** It was measured within B1, and the result is recorded as PASS or FAIL against the criterion in this plan.
2. **Measured, and the design answers it.** The measurement shows the engine cannot meet the requirement alone. Either an approved design change covers it (C1–C10, or revision 3.2), or the owner records a new change.
3. **Moved out of B1 by the owner.** This is for limits that this host cannot measure: they need Windows, or a step that the design ties to a later gate. The owner records a decision that names the gate which now carries the limit. This plan does not move anything on its own. Each candidate is listed under [Decisions needed](#decisions-needed-from-the-owner).

An item becomes PASS when every limit listed for it is closed by route 1 or 2, or by an owner decision under route 3. A FAIL that no design change answers keeps the gate blocked.

## Item 1: Provenance

**Open limits.** There was no signature or attestation check, and the pin covers single files rather than the browser directory.

**Already known.** A preliminary look at the PyPI JSON API during drafting showed `provenance: null` for all three pinned wheel files (`playwright` manylinux1, `greenlet` cp313, `pyee`). So no PEP 740 attestation is published for them. This will be confirmed in the run.

| Test | Method | Pass criterion |
|---|---|---|
| 1a. Wheel attestations | For each pinned wheel file, query PyPI's integrity API. If an attestation exists, verify it with `pypi-attestations` against the expected publisher (the project's GitHub repository and workflow). | Every attestation that exists verifies. Where none exists, the result says so plainly. |
| 1b. Second-source comparison for wheels | Compare each wheel's SHA-256 with the same artifact from an independent source, if one is published. For Playwright, that is the GitHub release assets of `microsoft/playwright-python`. For `greenlet` and `pyee`, PyPI is the only source, which is recorded. | The hashes match wherever a second source exists. |
| 1c. Browser archive signatures | Check whether the download host publishes a signature, checksum file or attestation for the build 1260 archives (`chromium-headless-shell`, `chromium`, `ffmpeg`). | Any published signature verifies. Where none is published, the result says so. |
| 1d. Second-source comparison for browser archives | Download each archive from both hosts Playwright uses (`cdn.playwright.dev` and `playwright.download.prss.microsoft.com`) and compare the archives' SHA-256. | Both hosts serve identical bytes. |
| 1e. Whole-directory pin (C8) | Hash the whole installed directory of each browser: a sorted manifest of relative path, mode and SHA-256, plus one hash of the manifest. Also hash the archive itself. Then show that the pin detects a change: on a copy, change one shared library and one `.pak` file, and confirm the manifest hash changes. | The manifest is reproducible across two hashes. Both changes are detected. The launched binary from item 1 is inside the pinned directory. |
| 1f. Launch mode | Re-confirm which binary each launch mode starts (default headless, `channel="chromium"`) against the pinned directories. | Each mode starts a binary from its pinned directory. |

**If no signature exists anywhere (expected).** Item 1 can only pass on hash pinning with a recorded basis of trust: the index hash, the second-source match and a reproducible whole-directory manifest. Accepting that basis is an owner decision ([D-1](#decisions-needed-from-the-owner)).

## Item 3: Profiles and files

**Open limits.** The run was Linux only, and only some locations were scanned.

| Test | Method | Pass criterion |
|---|---|---|
| 3a. Whole-filesystem scan, clean close | Take a marker timestamp, then run one instance through the item 3 workload. Afterwards, list every file and directory changed after the marker, on every writable mount except `/proc`, `/sys` and the run's own results directory. Repeat with a baseline run that has no browser, and subtract its changes (system noise). | Nothing changed outside the namespace that the baseline does not also show. |
| 3b. Whole-filesystem scan, SIGKILL | Same as 3a, but with SIGKILL of the engine, of the driver and of the browser main process in turn, with the driver started in the namespace environment (C2). | As 3a. Leftovers inside the namespace are listed, and are removed when the namespace is deleted. |
| 3c. Named locations | Report explicitly on `~/.cache`, `~/.config`, `~/.local`, `~/.pki`, `~/.fontconfig`, `/run/user/30033`, `/dev/shm`, `/var/tmp`, `/tmp`, and any `crashpad` or `Crash Reports` directory, inside and outside the namespace. | Nothing is written outside the namespace. Any crash dump inside it is recorded, by count and size only. |
| 3d. Headed mode under Xvfb | Repeat 3a and 3b with `headless=False` on a virtual X display (Xvfb, already installed on the qualification image). | As 3a. Any X11 or D-Bus side effects are listed. |
| 3e. Windows | Not measurable on this host. | See [D-2](#decisions-needed-from-the-owner). |

## Item 4: Network

**Open limits:**

- There was no HTTP/3 server: QUIC was forced by switches, and normal discovery was not tested.
- There was no WebSocket server.
- The all-traffic capture included other processes.
- Observation windows were short.

| Test | Method | Pass criterion |
|---|---|---|
| 4a. Isolated capture | Run the browser account inside its own network namespace (`ip netns`), with a veth pair to the host, so that a capture on the namespace's interface sees only that account's traffic. Keep the owner-match nftables rule as the enforcement under test. | The capture shows only the qualification account's traffic. |
| 4b. Real HTTP/3 server | Serve the synthetic site over HTTPS on TCP and HTTP/3 (`aioquic`) on loopback-reachable names, with a certificate from a throwaway CA. Trust is given to the browser by `--ignore-certificate-errors-spki-list` scoped to that key only, or by the CA in the instance's own NSS database inside the namespace. Measure three cases: without the proxy; with the launch proxy; and with the launch proxy plus the owner-match rule. | With the proxy configured, no UDP datagram reaches the HTTP/3 port, and the page loads over the proxy (HTTP/1.1 or HTTP/2 via `CONNECT`). Without the proxy, QUIC use is recorded as observed. |
| 4c. Normal QUIC discovery | Same server, advertising `Alt-Svc: h3=":<port>"`. Load twice, and record from the response's protocol and the server's log whether the second load used HTTP/3. No `--origin-to-force-quic-on`. | As 4b: no QUIC when a proxy is set. If Chromium does not take up Alt-Svc for a test-CA origin, the run records that, and 4b's forced case stands as the evidence. |
| 4d. WebSocket | A WebSocket echo server, both `ws:` and `wss:`. Open a connection, exchange 10 messages and close, with the launch proxy and with context routing (`context.route_web_socket`). | Every WebSocket goes through the proxy as `CONNECT` (or as an HTTP upgrade through the proxy for `ws:`). Context routing sees and can refuse the connection. No direct connection appears in 4a's capture. |
| 4e. Idle observation | Keep an instance open and idle on a static page for 10 minutes. Then, separately, start the browser with no page for 10 minutes. Capture as in 4a. | No outbound traffic other than to the configured proxy. Any background service requests (component updater, safe browsing, variations, DNS) are listed by host name. Any such request, even through the proxy, is a finding for C6 (switches) or N1. |
| 4f. DNS | During 4b to 4e, capture DNS in the namespace. | No DNS query leaves the namespace when a proxy is set. |

## Item 5: Content channels

**Open limits:**

- `blob:` was not tested.
- Internal schemes other than `chrome:` were not tested.
- `about:` pages other than `about:blank` were not tested.
- The redirect from `http:` to `file:` was not tested.
- Screenshots were withheld under D16.

| Test | Method | Pass criterion |
|---|---|---|
| 5a. Engine navigation by scheme | `page.goto` to each of: `blob:` (a URL created on the synthetic page, and one from another origin), `filesystem:`, `chrome-untrusted:`, `chrome-extension:`, `devtools:`, `chrome-search:`, `chrome-error:`, `about:version`, `about:settings`, `about:srcdoc`, `about:blank#x`, and `view-source:file:///…`. Record success or failure, the error code and whether content was returned. | Every scheme the engine opens is recorded. This is measurement: the requirement is met by C3, ContextBridge's allowlist before every tool navigation. The list feeds the B2 negative tests. |
| 5b. Redirects | Synthetic server responses that redirect to `file:///etc/hostname`, `data:`, `view-source:` and `chrome://version`: by HTTP 301, 302, 307 and 308, by `<meta http-equiv=refresh>`, and by `location.href` in page script. | No redirect or page-initiated navigation reaches `file:` or `chrome:`; Chromium is expected to block them. Anything that succeeds is a finding: C3 must then also check the committed URL after every navigation, which is a change to the design's navigation rule. |
| 5c. Page-opened `file:` | `window.open("file:///…")` and `<a href="file:///…" target=_blank>` from an `http:` page, with popups allowed (to see the engine's behaviour) and with C6's switches. | No page opens with `file:` content. |
| 5d. Screenshots | Not measured. Screenshots are withheld before B4 (D16), so no B1 behaviour depends on them. | See [D-3](#decisions-needed-from-the-owner). |

## Item 12: Keys and prompts

**Open limits:**

- The run was Linux and headless only.
- WebAuthn and payments were inconclusive.
- Autofill and cross-site storage access were not tested.
- The switches were applied together.
- Some probes varied between runs.
- No suppression mechanism was measured.

| Test | Method | Pass criterion |
|---|---|---|
| 12a. Each switch alone | Re-run the prompt probes with each of `--deny-permission-prompts`, `--block-new-web-contents` and merged `--disable-features=<Playwright's list>,FedCm`, one switch at a time and then all together, in both binaries. Each run checks for a single `--disable-features` on the main process. | Each switch's effect is attributed. The partitioning probe stays unchanged in every run. |
| 12b. Repeat runs | Every probe in the item 12 table, 10 times per binary, with the C6 configuration. | Each kind's result is reported as a count out of 10. A kind that gives different answers across runs counts as not reliably denied. |
| 12c. Cross-site storage access | `localhost` page framing a `127.0.0.1` frame (two sites), plus a third name through the HTTPS server from 4b. Call `document.requestStorageAccess()` with and without user activation, with and without the deny. | It is rejected or denied after the C6 deny. If it is granted, `storage-access` joins C4's list of undeniable kinds. |
| 12d. WebAuthn on a valid relying party | On `https://localhost` (a secure context and a valid RP ID): `navigator.credentials.create` and `get`. Run once with no authenticator, and once with a CDP virtual authenticator (`WebAuthn.addVirtualAuthenticator`), with and without the deny and with `WebAuthentication` merged into the disabled features. | No prompt is shown and no credential is created with the managed configuration. Results are recorded for each setup. |
| 12e. Payment handler | Install a synthetic payment handler (service worker) on the HTTPS origin, then call `PaymentRequest.show()`. Run with service workers allowed, to see the engine's behaviour, and with `service_workers="block"`, the managed setting. | No payment sheet opens and nothing resolves with the managed configuration. |
| 12f. Autofill | Seed a persistent synthetic profile with one synthetic address and card through Chromium's own path (filling a form and accepting save in the engine). Then open a form on a fresh page and check, through CDP `Autofill` events and field values, whether suggestions or fills occur. Repeat in an ephemeral managed-configuration profile. | No suggestion or fill in the ephemeral managed profile. Results record booleans only. |
| 12g. Headed mode under Xvfb | Repeat the key tests (the item 12 excluded combinations, including `Control+l`, `Control+t`, `Control+w`, `F11` and `Control+p`) and the prompt probes with `headless=False` on Xvfb. Record whether each key reaches the page or acts as a browser command (new tab, closed tab, address bar, full screen, print dialog), and whether any prompt bubble appears (from the page count and a CDP check for dialogs and `Browser.downloadWillBegin`). | This is measurement for B5. Every browser command that fires is listed. The design already refuses these keys, so a key that acts as a browser command is a finding for B5, not a B1 failure. Prompts behave as in headless, or each difference is listed. |
| 12h. Candidate suppression (C4 option C) | An init script added with `context.add_init_script`, and also with CDP `Page.addScriptToEvaluateOnNewDocument` with `runImmediately`. It replaces `Element.prototype.requestFullscreen`, `requestPointerLock`, `navigator.keyboard.lock` and `window.open` with functions that reject. Then attack it from synthetic pages: restore the originals from a fresh `about:blank` iframe or a `srcdoc` iframe; call them from a worker where applicable; run before the script (a `data:` child frame or a `document.write` frame); and use `Function.prototype.toString` and `Reflect`. | Measurement only. It does **not** close C4, which the owner placed in B2. It records which attacks defeat each candidate, so that B2 test 26 starts from evidence. |
| 12i. Windows | Not measurable on this host. | See [D-2](#decisions-needed-from-the-owner). |

**How item 12 can close.** Full screen, pointer lock, keyboard lock and (in full Chromium) popups are already known to be undeniable. Under C4 option C, the fail-closed rule applies to managed instances until B2 qualifies a suppression mechanism. Whether that rule counts as resolving these limits for B1 is [D-4](#decisions-needed-from-the-owner).

## Decisions needed from the owner

These are open until the owner decides. None is assumed.

| | Question | Recommendation |
|---|---|---|
| **D-1** | If no signature or attestation exists for the pinned wheels and browser archives (1a, 1c), does item 1 pass on hash pinning plus a second-source match and a whole-directory manifest? Or is a signed source required before the gate closes? | Accept hash pinning with the recorded trust basis for B1. Re-examine at B2's release pin. |
| **D-2** | The Windows parts of items 3 and 12 cannot run on this host. Either the owner provides a disposable Windows host for native B1, or the owner formally moves them to B2 (criterion 20) and B3-E, where the design and item 10's plan already put them. | Move them formally to B2 and B3-E. Item 10's table already defines the tests there, and Linux is the qualified platform for B1. |
| **D-3** | Screenshots (item 5) are withheld until B4 (D16). Does item 5 close without a screenshot measurement, with the screenshot content channel assigned to B4? | Yes. No behaviour before B4 depends on it. |
| **D-4** | For the kinds already known to be undeniable, does the C4 option C interim fail-closed rule for managed instances resolve item 12 for B1, with the suppression mechanism qualified in B2 as decided? Or must a suppression mechanism be qualified within B1? | Accept the fail-closed rule as the B1 resolution, as C4 option C decided. Run 12h in B1 as measurement, so B2 starts from evidence. |
| **D-5** | Headed mode (3d, 12g) can be measured on Linux under Xvfb. Is that enough for B1, with real displays, Windows and macOS headed mode left to B5? | Yes. Headed use is not authorized before B5. |

## Execution and recording

1. **Harness changes.**
   - Add items `provenance2`, `fs_scan`, `h3`, `websocket`, `idle`, `schemes`, `redirects`, `switch_each`, `repeat`, `storage_access`, `webauthn`, `payment`, `autofill`, `headed` and `suppress`.
   - Add a `netns.sh` root wrapper for 4a, built like `egress.sh`: it creates the namespace and rules, and removes them afterwards.
   - Commit all harness changes before the run.
2. **Host.** A fresh disposable container on the qualification environment ("ContextBridge browser qualification"), which allows the two browser download hosts. No change to that environment is expected. If the run needs another host, I ask before proposing a change.
3. **One run.**
   - `runall.sh` runs every item, old and new, at one recorded commit, so revision 1.2's figures all come from that commit.
   - A failure suspected to depend on timing gets one retry. If it passes, it is recorded as intermittent and kept as a reliability concern. If it fails again, it is recorded as FAIL.
4. **Redaction check.** Before committing results, a script checks that no file contains a non-documentation IP address or a synthetic secret value.
5. **Report.**
   - Native B1 report revision 1.2 records each test against its criterion.
   - It updates items 1, 3, 4, 5 and 12 to PASS, FAIL or PARTIAL PASS.
   - It records the owner's D-1 to D-5 decisions.
   - Its revision history lists the new measurements.
   - The gate is declared complete only by the owner after review.
6. **CI.** CI runs on the result commit. CodeQL is not re-run on the same commit, and no alert is dismissed to get green.

## Effect on the deferred table and on revision 3.2

The report's "Not tested and deferred" table assigns several of these limits to B2, B3 and B3-E. The owner's decision brings them back into B1. Once this plan's results exist, revision 1.2 replaces those rows: each row is either a B1 result or an owner decision under D-1 to D-5.

Revision 3.2 of the design (PR #155, draft) currently gives some of these checks to B2, in tests 18, 26 and 28 to 31. Those B2 tests stay as regression tests for the implementation. After this plan runs, revision 3.2's B1 status paragraph and its open questions need updating to cite revision 1.2. That update goes into 3.2 before it is accepted, not as a separate amendment.
