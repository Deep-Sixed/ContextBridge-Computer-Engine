# Remote desktop for people (design)

Status: **design for review, revision 2.** Decisions D1 and D2 are accepted by the owner (2026-12-24), which authorized R0 only. R0 has run on Thanatos except for a stream over a real network; see [R0 results](#r0-results). Nothing is implemented. Implementation, permission changes, agent upgrades and deployment each need separate approval, milestone by milestone.

## Goal

Let a device's owner see and operate that device's whole desktop from a browser, live, the way Parsec does: open the dashboard, pick a device, click **Connect**.

This reverses one line of [`phase-2-desktop-design.md`](phase-2-desktop-design.md), which puts "remote desktop replacement (continuous control like RDP or VNC)" and "streaming or video" out of scope. It reverses it **for a person signed in to the dashboard only**. Phase 2's rules for AI clients do not change: no streaming, no unattended capture, and consent before anything is seen.

### What "like Parsec" means here

| Parsec | This design |
|---|---|
| Live video, mouse and keyboard | Yes |
| Works in a browser, nothing to install on the viewing side | Yes, the only viewer |
| Direct peer-to-peer connection with a relay as fallback | The other way round: relay through the gateway first, direct connection later (R4) |
| Reaches the lock screen and UAC prompts | Later (R3), through a separate service the owner installs |
| Hosts on Windows and macOS only; Linux can only connect | Windows first, then Linux on X11 |
| Gaming: up to 4K at 60 fps, 4:4:4 colour, controllers | **No.** The target is comfortable desktop work at 1080p and 30 fps |
| Sharing with friends or a team, sound, microphone, USB | Out of scope |

For games or video editing, keep using Parsec, or Sunshine with Moonlight. Matching them is years of tuning and brings no governance benefit.

## Principles

Phase 1's principles hold: nothing gained by default, no elevation by the agent, fail closed. In addition:

1. **For people, never for AI clients.** There is no MCP tool, no scope and no grant for it. No OAuth or static token can open a stream, so no existing or future AI grant includes it.
2. **It is as powerful as sitting at the computer.** Opening a session asks for the authenticator code again, even in a signed-in dashboard.
3. **The device decides.** It is off in the device's own config by default. A gateway cannot turn it on.
4. **Visible and stoppable at the device.** A banner shows for the whole session, and the person there can end it.
5. **Nothing is recorded.** Frames, keystrokes and typed text are never stored or logged, on the device, the gateway or in the browser.
6. **Latest frame wins.** Video that cannot be delivered in time is dropped, never queued.

## Options considered

| | Option | For | Against |
|---|---|---|---|
| **A** | **Build it into the agent, using PyAV (FFmpeg) for capture and encoding** | One sign-in, one device list, one audit log, one policy; works through the existing outbound connection, with no open ports; browser viewer | We own a video path and its bugs |
| B | Install and manage Sunshine, viewed with Moonlight | Excellent quality; Windows, Linux, macOS and FreeBSD hosts; hardware encoding on AMD, Intel and Nvidia | GPL-3.0, so run as a separate program and not bundled; its own pairing and accounts sit outside ContextBridge's policy and audit; needs ports reachable from the viewer; needs the Moonlight app |
| C | Launch Parsec from the dashboard | Almost no work; already in use | Proprietary, depends on Parsec's own service and accounts, which conflicts with ContextBridge having no hosted dependency; no policy or audit |

**Recommended: A**, limited to desktop work, with B or C staying available to the owner for games.

## Architecture

```
 Browser (viewer page)            Gateway                         Device
 ┌────────────────────┐   WSS   ┌──────────────────┐   WSS   ┌──────────────────────┐
 │ decode (WebCodecs) │◀────────│ authorize, relay │◀────────│ agent                │
 │ draw on a canvas   │  video  │ audit, lease     │  video  │  └─ stream worker    │
 │ mouse and keyboard │────────▶│ (never decodes)  │────────▶│     capture, encode, │
 └────────────────────┘  input  └──────────────────┘  input  │     input, banner    │
                                                             └──────────────────────┘
```

- **A second connection for video.** The agent's existing connection carries JSON calls. Video on it would delay tool calls and heartbeats, so the agent dials a second outbound WebSocket to the same agent listener when a session starts, and closes it when the session ends. The device still opens no port.
- **A separate worker process on the device**, supervised like the browser worker (`browser_worker.py` under `proctree.ProcessTree`). A crash in a graphics driver or encoder ends the session, not the agent. The worker holds no device key and no gateway connection; the agent passes it the frames and input.
- **The gateway relays opaque bytes.** It never decodes a frame. It does read message types and sizes, to enforce limits and count input for the audit.

### Why relay first

The relay works wherever the dashboard works. A direct connection needs WebRTC, address discovery and a fallback path anyway, so the relay must exist first.

Its cost is delay: every frame crosses the gateway, over TCP, where one lost packet holds up everything behind it. Two deployments have a further limit:

- **Cloudflare Tunnel** ([`vps-gateway.md`](vps-gateway.md)). Cloudflare ends TLS, so it can see the screen and the keystrokes, passwords included, as it already can for other agent and dashboard traffic. Its CDN terms also restrict serving video through the CDN without a paid product. Whether that covers a private WebSocket stream is unclear, so the setting stays off for such a gateway until the owner accepts both points (decision D5).
- **Tailscale Funnel** has bandwidth limits that cannot be configured and whose size is not published.

A gateway reached over the owner's own tailnet or LAN has neither problem.

Encrypting between browser and device would not fix the Cloudflare case: the viewer's own script arrives through the same path, so whoever can change it can read the screen.

### Direct connection (R4)

WebRTC between browser and device, used when both are on the same LAN or tailnet, with the relay as fallback. `aiortc` provides it in Python and already depends on PyAV. The gateway carries the offer and answer, and stays in charge: the lease below applies to a direct stream too. There are no public STUN or TURN servers, so devices on unrelated networks keep using the relay. The rules in [`p2p-transfers.md`](p2p-transfers.md) apply: private addresses only, opt-in per device, and a fallback only after a network failure, never after a failed identity check.

## The video path

| Stage | Windows | Linux (R5) |
|---|---|---|
| Capture | Desktop Duplication, through FFmpeg's `ddagrab` filter | X11 through FFmpeg's `x11grab`; Wayland waits for the portal decision in phase 2 (open question 4) |
| Encode | H.264: `h264_nvenc`, `h264_qsv` or `h264_amf` on the GPU, else `libx264` on the processor | H.264: `libx264` first |
| Send | Low-latency settings: no B-frames, a keyframe only on request | same |
| Decode | Browser WebCodecs `VideoDecoder`, in a worker, drawn to a canvas | same |

- **Desktop Duplication is new.** Phase 2 chose GDI `BitBlt` for single screenshots and says adopting anything else is a design change. This is that change, for streaming only; `capture_screen` keeps GDI. `ddagrab` needs no new native code from us, and its frames stay on the GPU for a GPU encoder.
- **H.264 only at first.** H.265 has large gaps in browser support, and AV1 hardware is not common enough.
- **The browser must support WebCodecs** and use HTTPS. Chromium browsers and current Safari do; Firefox for Android does not. Without it the page says so instead of falling back to something slower.
- **PyAV is an optional extra**, `pip install contextbridge[remote-desktop]`. The base install gains nothing.

**Measured for this design** (PyAV 19.1.0):

- The Windows wheel (30 MB) contains `ddagrab`, all three GPU encoders and `libx264`.
- Encoding synthetic 1920×1080 text frames with `libx264` (`ultrafast`, `zerolatency`), colour conversion included, on a 4-core Linux cloud machine:

| Content | Median | 95th percentile | Bitrate at 30 fps |
|---|---|---|---|
| Something small moving, like typing | 5.2 ms | 6.8 ms | 3.4 Mbit/s |
| Scrolling a page of text | 5.3 ms | 7.2 ms | 3.9 Mbit/s |

The first keyframe was 650 KB. So processor encoding looked affordable without a GPU. [R0](#r0-results) then measured real capture on Windows.

### Keeping it responsive

- **Latest frame wins, end to end.** The browser acknowledges frames. The device keeps at most two unacknowledged; beyond that it skips capturing. A skipped capture is never encoded, so the stream stays decodable.
- **The bitrate follows the acknowledgements,** between a floor and `max_bitrate_mbit`. The frame rate drops before the text becomes unreadable.
- **A still screen sends nothing.** Desktop Duplication reports changes, so an idle desktop costs almost no bandwidth.
- **The pointer is drawn by the browser** from its position and shape, not baked into the video, so it moves without waiting for a round trip.

## Mouse and keyboard

- **Positions** are sent as fractions of the streamed monitor. The device maps them to physical pixels itself, per-monitor DPI aware, as `capture.py` already does.
- **Keys** are sent as physical key codes (`KeyboardEvent.code`) and injected as scan codes, so the device's own keyboard layout applies. A separate **Type text** box sends Unicode, for phones and for characters the layout lacks.
- **No stuck keys.** The device tracks what is held down and releases all of it when the viewer loses focus, disconnects or goes quiet for 2 seconds.
- **Keys the browser keeps for itself** (`Ctrl+W`, `Alt+Tab`, the Windows key) are captured in full screen on browsers that offer the Keyboard Lock API, and are also buttons on the viewer's toolbar. `Ctrl+Alt+Del` needs R3.
- **Windows running as administrator ignore a normal agent's input, silently.** Windows blocks input from a lower integrity level and reports no error. The viewer detects such a window in front and says so, rather than appearing broken.

## Who may connect

1. **Device config.** Off unless the owner turns it on:

   ```yaml
   remote_desktop:
     mode: off                  # off | view | control
     unattended: false          # false: someone at the device must click Allow each time
     max_minutes: 240           # the longest session, at most 480
     max_bitrate_mbit: 12
     allow_third_party_relay: false   # true: allowed even when Cloudflare or similar can see the traffic (D5)
   ```

2. **The dashboard session.** Only the device's owner, signed in.
3. **A fresh authenticator code** for each session. The code opens one device, in one mode, once.
4. **At the device.** With `unattended: false`, a prompt asks the person there: "**A person** signed in as this device's owner is asking to see your screen and control it." It says a person because, for once, it is one. With `unattended: true`, the banner appears without a prompt.

**Unattended access on a machine you are away from needs `unattended: true`,** set on the device beforehand.

### The session

- Opening it returns a ticket: random, single-use, valid for 30 seconds, bound to the dashboard session, device and mode. The browser sends it as the first message on the WebSocket, never in the address. The gateway also checks the `Origin` header, because browsers let any site open a WebSocket.
- **A lease, not a login check.** Dashboard sign-in lasts 15 minutes, which is too short here, so a remote desktop session is its own record. The gateway renews the device's lease every few seconds. A device whose lease lapses for 10 seconds stops by itself, as with direct transfers.
- **It ends at once** on: **Disconnect**; Stop or `Ctrl+Alt+Shift+S` at the device; signing out of the dashboard; a passphrase change; removing the device; the policy being turned off; `max_minutes`; or 15 minutes without input.
- **After Stop at the device,** a new session to it is refused for 5 minutes.
- **One session per device,** at most three per gateway. Connecting from a second browser asks whether to take over.

### Accounts

[`accounts-plan.md`](accounts-plan.md) gives each user their own devices. Remote desktop follows it: only the account that owns a device can connect. A site admin's **admin session does not include it**, not even as an extra tick.

## Living alongside AI access

This is where a person's remote session and phase 2 meet, and it needs explicit rules:

- **A remote person cannot approve an AI's request.** The phase 2 consent prompt accepts "Allow" only from physical input. Remote input is injected, so it can refuse but not allow. That is already true over Parsec and stays true here. Off-device approval in the dashboard (phase 2, open question 8, option B) is the right way to solve it.
- **An AI must not be able to use the viewer.** Every other protection here fails if an AI drives a browser that is signed in to the dashboard.
  - The authenticator code per session is the main defence.
  - The viewer's title always contains "ContextBridge", which phase 2's built-in sensitive list already hides from `capture_screen`.
  - The managed browser (`browser.*`) must refuse the dashboard's own address. It has no such rule today, so R1 adds one.
  - A third-party browser extension on the owner's own computer can still act in an open session. The page says so; it cannot prevent it.
- **The person wins.** Remote input pauses any AI control session on that device (phase 2.4). The AI's call reports `indeterminate` with the number of events sent.
- **AI access never starts video.** An AI access session gives single captures as before.
- **`sensitive_windows` does not apply to the owner's view.** Those rules hide the owner's windows from AI clients, not from the owner. Hiding them here would also mean copying each frame off the GPU.

## Locked screens and UAC (R3)

Without this, a session sees the desktop only while it is unlocked and no UAC prompt is up. For a computer nobody is at, that is a serious limit: after a restart there is no signed-in user, so there is no agent to connect to at all.

Windows lets only SYSTEM capture the secure desktop. The answer is the same shape as phase 2's option A: a small service, installed once by an administrator, that starts a worker on the secure desktop. The agent itself still does not elevate.

It would be the most privileged component ContextBridge has: whoever controls it can operate the sign-in screen. So:

- it is installed separately, never by an agent upgrade;
- it accepts only a session ticket **signed by the gateway** and checked by the service itself, against a key fixed when it was installed. The agent, and anything else running as the user, cannot open it;
- it does two things only, video and input for the secure desktop, and has no other commands;
- it needs its own design document and an independent security review before it is built.

Until then the viewer shows "This computer is locked" or "Windows is asking for administrator approval" instead of a black picture.

## Audit

Each session records: who and from which address, the device, the mode, whether someone at the device allowed it, start, end and the reason it ended, bytes sent, and counts of clicks and key presses. It never records keys, text, positions, window titles or pictures.

## Threats

| Threat | Mitigation |
|---|---|
| Stolen dashboard cookie | Useless without a fresh authenticator code; an open stream is not tied to the cookie alone |
| Another website opens the WebSocket | `Origin` check and a single-use ticket from a CSRF-protected request |
| An AI client opens or watches a session | No tool or scope exists; see "Living alongside AI access" |
| An AI with `computer:execute` on the device | It can already act as that user. The worker accepts frames and input only over the pipe it was started with, so it adds no way in |
| A compromised gateway | It could open a session on any device with `unattended: true`. That is no more than a compromised gateway can do today on a device that allows commands, but **more** on a device that only allows files. The config's comment says so |
| A malicious device sends broken video to the owner's browser | Decoded only by the browser's sandboxed decoder. The gateway parses nothing but message headers, with size and rate limits |
| Someone at the device watches the remote session | Not prevented. Blanking the local screen is out of scope, and the page says the screen is visible there |
| A stream starves the gateway | Session and bitrate limits, bounded buffers, frames dropped rather than queued |

## Milestones

| | Milestone | Needs |
|---|---|---|
| **R0** | **Measure, ship nothing.** A throwaway script on Thanatos: capture, each encoder, and a browser page over the LAN and through the real gateway route. Record delay, processor load, bitrate and text sharpness. | D1, D2 |
| **R1** | View only, Windows, through the relay: config, sign-in step, ticket, lease, worker, viewer page, prompt, banner, Stop, audit | R0 meets its targets; phase 2.3c merged, for its prompt and banner |
| **R2** | Mouse and keyboard; more than one monitor | R1, D3 |
| **R3** | Locked screen, UAC and sign-in, through the separate service | its own design and review, D4 |
| **R4** | Direct connection on a LAN or tailnet | R2 |
| **R5** | Linux on X11; then text clipboard, off by default | R2 |

One pull request per milestone, each with its own approval.

**Targets for R0** at 1080p, from a click to the changed picture appearing in the browser. They are goals, not predictions:

| Route | Target |
|---|---|
| Relay on the same LAN | under 100 ms |
| Relay over the internet | under 100 ms plus the network round trip |
| Agent and worker, processor encoding while scrolling | under one processor core |

If the LAN target is missed by more than half, stop and choose option B or C instead.

## R0 results

Measured on Thanatos on 2026-12-24 (Windows 10, 6-core i7-6850K, RTX 4070 Ti, one 1920×1080 monitor), with throwaway scripts and PyAV 19.1.0, while someone was using the computer. The whole screen was captured with `ddagrab`; a 900×560 test window changed colour on each click and scrolled text. Everything ran on Thanatos itself: the stream went over a loopback WebSocket to headless Edge, which decoded it with WebCodecs and looked for the new colour.

**From click to changed picture,** 25 clicks each:

| Encoder | Rate | Still: median / 95th | Scrolling: median / 95th | Capture and encode, share of one core |
|---|---|---|---|---|
| Processor (`libx264`) | 30 fps | 57 / 73 ms | 61 / 91 ms | 87% |
| GPU (`h264_nvenc`) | 30 fps | 50 / 71 ms | 62 / 85 ms | 19% |
| Processor | 60 fps | 51 / 62 ms | 67 / 108 ms | 183% |
| GPU | 60 fps | 50 / 60 ms | 46 / 69 ms | 32% |

This excludes the network, real mouse input and the viewer's own monitor. Bitrate was 7 to 8 Mbit/s, which is the 8 Mbit/s it was allowed.

**Text sharpness** (one frame of scrolling 10-point text): brightness, which carries the letter shapes, was 34.8 dB PSNR on the processor and 39.3 dB on the GPU. Colour was about 25 dB on both. That is the limit of H.264's half-resolution colour, not the encoder: ClearType's coloured edges lose their tint. Nobody has judged it by eye yet.

**The network.** Thanatos reaches its gateway through Cloudflare, so in this deployment **no relay stays on the LAN**, even with the viewer in the same room. Measured round trips: Thanatos to its Cloudflare site 23 ms, the gateway to its own 15 ms. The two sites differ (Newark and Toronto), and the distance between them was not measured; assuming 5 to 20 ms, home to gateway and back is about 45 to 60 ms. A click and its picture make that trip twice, so the relay would add roughly 90 to 120 ms, for an **estimated 140 to 180 ms in total**. A direct LAN connection would add about one round trip between the two computers (8 ms on average from Thanatos to the P70).

**What this means:**

1. **Option A stays viable.** Capture, encoding and decoding take well under the 100 ms target, and the processor target (one core at 30 fps) is met, narrowly.
2. **The GPU encoder should be the default** where there is one: a quarter of the processor time, and sharper text.
3. **30 fps is the right start.** 60 fps on the processor needs about two cores.
4. **D5 must be decided before R1, not later.** Without streaming through Cloudflare, R1 has no route to Thanatos at all.
5. **The direct connection matters more than planned.** It roughly halves the delay at home and keeps the picture away from Cloudflare. Recommended: move R4 ahead of R2 (D6).

**Found on the way:**

- One process cannot capture the same screen twice at once. A restarted stream must release the old capture first; the separate worker process does this by exiting.
- Thanatos's agent runs as administrator, so its worker would too. Input would then reach administrator windows, but a flaw in the worker would be worse. R1 should start the worker without those rights where it can.

**Not done:** a stream over the LAN or through the real gateway (it needs a listener or gateway change, which R0 does not include), a full screen of motion, real mouse input, a second monitor, and `ddagrab`'s behaviour on an unchanged screen.

## Acceptance criteria (R1 and R2)

1. With `remote_desktop` absent, the device refuses a session even when the gateway asks for one, and the dashboard shows no Connect button.
2. No MCP tool list, scope list or consent page mentions remote desktop. No OAuth or static token opens a stream.
3. A session needs a fresh authenticator code. A used, expired or mismatched ticket, a wrong `Origin`, or a ticket for another device is refused and audited.
4. With `unattended: false`, no answer, a locked screen or Deny is a refusal.
5. With `mode: view`, the device itself drops every input message, with the gateway bypassed.
6. Each event listed under "It ends at once" stops video and input within 1 second. A killed gateway stops them within 10 seconds.
7. No key or button stays down after a disconnect in the middle of a drag or a key press.
8. With the viewer's network stalled for 10 seconds, memory on the device and gateway stays bounded, and the picture is current within 1 second of recovery.
9. During a full-rate stream, tool calls and heartbeats to the same device still work normally.
10. Killing the worker ends the session with a reason, and the agent stays connected.
11. The audit log contains the session record and none of the keys, text or pictures.
12. A click on a scaled second monitor left of the primary one lands on the right pixel.
13. An AI's consent prompt cannot be allowed from the viewer.
14. Under accounts, another account and an admin session are both refused.

The rules that need no screen (tickets, leases, limits, key release, coordinates, policy) are tested in CI on Ubuntu and Windows with a fake frame source. Real capture and input are manual checks on Thanatos.

## Out of scope

Recording; sound, microphone and camera; controllers and USB; file drag-and-drop (the Files page does this); sharing a session with someone else; blanking the local screen; creating a virtual display for a computer with no monitor; macOS; phone apps.

## Decisions

D1 and D2 are accepted. The rest are open.

| | Question | Recommended |
|---|---|---|
| **D1** | Reverse phase 2's "no remote desktop, no streaming", for a signed-in person only? | **Accepted** (2026-12-24) |
| **D2** | Build it in (A), or manage Sunshine (B) or Parsec (C)? | **A accepted** (2026-12-24), with R0 as the test of whether it is good enough |
| **D3** | Allow unattended control at all? | Yes, off by default and set on the device |
| **D4** | Build the SYSTEM service for locked screens and UAC? | Decide after R2 has been used; it is the largest risk here |
| **D5** | Allow streams through Cloudflare? | Off by default; the owner opts in per device after reading what Cloudflare can see. **Needed before R1** (see R0 results) |
| **D6** | Build the direct connection (R4) before mouse and keyboard (R2)? | Yes |

Accepting D1 and D2 authorized nothing but R0. R1 needs its own approval.

## To verify

- **License of the PyAV wheels.** They report LGPL version 3 but contain `libx264`, which is GPL. ContextBridge is MIT and would list PyAV as an optional dependency rather than ship it, but check this before R1. GPU encoders avoid `libx264` in use, not in the wheel. H.264 patent terms need the same check.
- Whether `ddagrab` exposes pointer shape and "nothing changed" to PyAV. If not, that part needs a small amount of our own code.
- Whether the dashboard's `connect-src 'self'` policy covers `wss:` in every supported browser.
- What Cloudflare's current terms say about WebSocket traffic through a tunnel.
- Whether Desktop Duplication keeps working after an RDP session reconnects; users report failures.

## Sources

[Parsec overview](https://support.parsec.app/hc/en-us/articles/32361354307348-Overview) ·
[Parsec technology](https://parsec.app/technology) ·
[Parsec feature matrix](https://support.parsec.app/hc/en-us/articles/4407194154253-Feature-Matrix) ·
[Parsec for Linux](https://support.parsec.app/hc/en-us/articles/32381494397332-Parsec-App-for-Linux) ·
[Sunshine](https://github.com/LizardByte/Sunshine) ·
[FFmpeg filters (`ddagrab`)](https://www.ffmpeg.org/ffmpeg-filters.html) ·
[`DuplicateOutput`](https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutput1-duplicateoutput) ·
[`SendInput`](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-sendinput) ·
[Desktop Duplication after an RDP reconnect](https://learn.microsoft.com/en-us/answers/questions/1068807/desktop-duplication-api-doesnt-work-over-remote-de) ·
[`VideoDecoder`](https://developer.mozilla.org/en-US/docs/Web/API/VideoDecoder) ·
[WebCodecs](https://developer.mozilla.org/en-US/docs/Web/API/WebCodecs_API) ·
[aiortc](https://pypi.org/project/aiortc/) ·
[Cloudflare service-specific terms](https://www.cloudflare.com/service-specific-terms-application-services) ·
[Cloudflare on video](https://developers.cloudflare.com/fundamentals/reference/policies-compliances/delivering-videos-with-cloudflare/) ·
[Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel)
