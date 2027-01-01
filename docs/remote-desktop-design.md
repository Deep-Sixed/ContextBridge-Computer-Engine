# Remote desktop for people (design)

Status: **revision 5.** R1 (view only) and [R2a](#r2-mouse-keyboard-and-signing-in-once) (mouse and keyboard) are merged, in use on Thanatos and confirmed by the owner on 2026-12-25. R2b (signing in once) is implemented and not deployed. Merging, agent upgrades and deployment each need separate approval.

## Goal

Let a device's owner see and operate that device's whole desktop from a browser, live, the way Parsec does: open the dashboard, pick a device, click **Connect**.

This reverses one line of [`phase-2-desktop-design.md`](phase-2-desktop-design.md), which puts "remote desktop replacement (continuous control like RDP or VNC)" and "streaming or video" out of scope. It reverses it **for a person signed in to the dashboard only**. Phase 2's rules for AI clients do not change: no streaming, no unattended capture, and consent before anything is seen.

### What "like Parsec" means here

| Parsec | This design |
|---|---|
| Live video, mouse and keyboard | Yes |
| Works in a browser, nothing to install on the viewing side | Yes, the only viewer |
| Direct peer-to-peer connection with a relay as fallback | Yes, through Tailscale: direct where possible, else its encrypted relays |
| Reaches the lock screen and UAC prompts | Later (R3), through a separate service the owner installs |
| Hosts on Windows and macOS only; Linux can only connect | Windows first, then Linux on X11 |
| Gaming: up to 4K at 60 fps, 4:4:4 colour, controllers | **No.** The first target is comfortable desktop work at 1080p and 30 fps; 1080p at 60 fps is a later objective |
| Sharing with friends or a team, sound, microphone, USB | Out of scope |

For games or video editing, keep using Parsec, or Sunshine with Moonlight. Matching them is years of tuning and brings no governance benefit.

## Principles

Phase 1's principles hold: nothing gained by default, no elevation by the agent, fail closed. In addition:

1. **For people, never for AI clients.** There is no MCP tool, no scope and no grant for it. No OAuth or static token can open a stream, so no existing or future AI grant includes it. A live view for AI clients is a separate proposal with its own scope and prompt ([`webrtc-desktop-design.md`](webrtc-desktop-design.md)); it does not open these sessions to them.
2. **It is as powerful as sitting at the computer.** In R1, opening a session asks for the authenticator code again. The owner found that too much for reaching their own computers; [R2](#r2-mouse-keyboard-and-signing-in-once) replaces it with a trusted computer.
3. **The device decides.** It is off in the device's own config by default. A gateway cannot turn it on.
4. **Visible and stoppable at the device.** A banner shows for the whole session, and the person there can end it.
5. **Nothing is recorded.** Frames, keystrokes and typed text are never stored or logged, on the device, the gateway or in the browser.
6. **Video never touches Cloudflare or the gateway.** It goes between the two computers over Tailscale, or not at all. There is no other route to fall back to.
7. **Latest frame wins.** Video that cannot be delivered in time is dropped, never queued.

## Options considered

| | Option | For | Against |
|---|---|---|---|
| **A** | **Build it into the agent, using PyAV (FFmpeg) for capture and encoding** | One sign-in, one device list, one audit log, one policy; works over the existing Tailscale network; browser viewer | We own a video path and its bugs |
| B | Install and manage Sunshine, viewed with Moonlight | Excellent quality; Windows, Linux, macOS and FreeBSD hosts; hardware encoding on AMD, Intel and Nvidia | GPL-3.0, so run as a separate program and not bundled; its own pairing and accounts sit outside ContextBridge's policy and audit; needs ports reachable from the viewer; needs the Moonlight app |
| C | Launch Parsec from the dashboard | Almost no work; already in use | Proprietary, depends on Parsec's own service and accounts, which conflicts with ContextBridge having no hosted dependency; no policy or audit |

**Chosen: A** (D2), limited to desktop work, with B or C staying available to the owner for games.

## Architecture

```
                    ContextBridge gateway
              sign-in, authorization, ticket,
                 lease, stop, audit (control)
                 ▲                      ▲
   existing HTTPS│                      │existing agent connection
   (Cloudflare)  │                      │(Cloudflare)
                 │                      │
 Viewing computer│                      │Device
 ┌───────────────┴────┐          ┌──────┴───────────────┐
 │ browser            │ Tailscale│ Tailscale Serve      │
 │  dashboard page    │◀════════▶│  └─ stream worker    │
 │  viewer page       │  video   │     capture, encode, │
 │  decode, draw      │  input   │     banner           │
 └────────────────────┘  (R2)    └──────────────────────┘
       WireGuard, end to end: direct, else peer relay, else DERP
```

Two separate paths:

- **Control** stays in ContextBridge, on the connections that exist today, Cloudflare included: signing in, deciding who may connect, issuing the ticket, renewing the lease, stopping, and the audit log. None of it carries pictures or input.
- **Video and input** go straight from the device to the viewing browser over the tailnet. The gateway has no route, setting or code that accepts a stream, so falling back to Cloudflare is not possible rather than merely switched off.

**Both computers must be on the owner's tailnet.** If they can't reach each other over Tailscale, connecting fails and says why.

### Tailscale carries it

The existing Tailscale installation is reused as it is. It finds the route, crosses NAT and encrypts end to end, so ContextBridge needs no WebRTC, STUN, TURN or relay of its own. It tries, in order: a direct connection, a peer relay if the tailnet has one, then Tailscale's DERP relays, which forward WireGuard packets they cannot read. It moves to a better route by itself while the stream runs.

DERP is a fallback, not a target: it is slower and shared. The stream lowers its bitrate and frame rate to fit, and the viewer shows that it is relayed.

### How the browser reaches the device

WebCodecs works only on an HTTPS page, so the device needs a certificate the browser trusts. **Tailscale Serve** provides it: Serve answers `https://<device>.<tailnet>.ts.net:8443`, only for the tailnet, and passes requests to a listener on the device's own `127.0.0.1`. ContextBridge never listens on a network address.

- **The owner sets it up once per device.** The agent never changes Tailscale's configuration:

  ```sh
  tailscale serve --bg --https=8443 http://127.0.0.1:8796
  ```

  `contextbridge-doctor` reports whether it is there, whether the tailnet has HTTPS on, and whether **Funnel**, which would publish it to the internet, is off for that port.
- **The local listener exists only while a session is open or about to open.** The rest of the time that address answers with an error.
- **The viewer page itself comes from the device,** over the tailnet. If the gateway served it, its script would arrive through Cloudflare, and whoever can change that script can read the screen.
- **Certificates are public records.** Enabling HTTPS on a tailnet publishes machine names in the certificate transparency log. The owner's tailnet has HTTPS on already; a device's name appears there when Serve first requests its certificate.

**Not used:** Funnel, which is public; binding to the Tailscale address directly, which would mean handling certificates ourselves; and a plain LAN address, because Tailscale already goes direct on a LAN.

### Opening a session

1. In the dashboard the owner clicks **Connect** on a device and enters an authenticator code.
2. The gateway checks the owner and device, and sends the device a hash of a new random ticket, the mode and the limits, over the existing agent connection.
3. The device checks its own policy, asks the person there, and starts the listener and the worker.
4. The dashboard sends the browser to the device's Tailscale address, with the ticket after the `#`, which browsers do not send to servers or put in logs. The viewer page removes it from the address and sends it as the first message on its WebSocket.
5. The device accepts the connection only if **all** of these hold:
   - the ticket matches, is unused, and is less than 30 seconds old, counted from when the person allowed the session;
   - Serve's identity header names the **same Tailscale user that the device itself is signed in as**. A shared-in user, a tagged machine or a Funnel request is refused;
   - the `Origin` is the device's own Serve address.
6. The gateway renews the lease every few seconds. If the gateway or the agent's connection to it is lost, the stream stops within 10 seconds, even though the video path still works.

Tailscale identity is an extra check, never a substitute: being on the tailnet gives nobody a session.

### On the device

**A separate worker process**, supervised like the browser worker (`browser_worker.py` under `proctree.ProcessTree`), captures and encodes. A crash in a graphics driver or encoder ends the session, not the agent. The worker holds no device key and no gateway connection. Where the agent runs as administrator, the worker is started without those rights if R1 can show that capture still works.

### What the viewer shows

A status line, always visible, updated every second:

| Item | Where it comes from |
|---|---|
| **Connection**: `Direct`, `Peer relay` or `DERP (New York)` | The device's own `tailscale status --json`, for the viewing computer |
| **Latency**: round trip, and age of the newest frame when shown | Timestamps echoed over the stream |
| **Bitrate** | Bytes received by the browser |
| **FPS** | Frames actually drawn, not frames sent |

Changes of connection type during a session are kept in the session's audit record.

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
- **The bitrate follows the acknowledgements,** between a floor and `max_bitrate_mbit`, so a move from direct to DERP slows the stream instead of stalling it. The frame rate drops before the text becomes unreadable.
  - `libx264` follows a change within about a second, without a keyframe; a test measures it.
- **A still screen sends nothing.** Desktop Duplication reports changes, so an idle desktop costs almost no bandwidth.
- **The pointer is drawn by the browser** from its position and shape, not baked into the video, so it moves without waiting for a round trip.

## Mouse and keyboard

- **Positions** are sent as fractions of the streamed monitor. The device maps them to physical pixels itself, per-monitor DPI aware, as `capture.py` already does.
- **Keys** are sent as physical key codes (`KeyboardEvent.code`) and injected as scan codes, so the device's own keyboard layout applies. A separate **Type text** box sends Unicode, for phones and for characters the layout lacks.
- **No stuck keys.** The device tracks what is held down and releases all of it when the viewer loses focus, disconnects or goes quiet for 2 seconds.
- **Keys the browser keeps for itself** (`Ctrl+W`, `Alt+Tab`, the Windows key) are captured in full screen on browsers that offer the Keyboard Lock API, and are also buttons on the viewer's toolbar. `Ctrl+Alt+Del` needs R3.
- **A locked mouse** (the **Lock mouse** button) sends how far it moved, for 3D and design programs that turn a view past the edge of the screen. The device adds up fractions and drops no step, where a later position simply replaces an earlier one. A press lands where the pointer is, and only on the monitor being shown. While locked, the viewer follows the program: when it shows its pointer the lock is lifted, and when it hides it the lock returns. This does not reopen D2: games stay with Parsec or Sunshine. The movement is ordinary `SendInput`, which programs can tell from a real mouse, and it is not to be disguised.
- **Windows running as administrator ignore a normal agent's input, silently.** Windows blocks input from a lower integrity level and reports no error. The viewer detects such a window in front and says so, rather than appearing broken.

## Who may connect

1. **Device config.** Off unless the owner turns it on:

   ```yaml
   remote_desktop:
     mode: off                  # off | view (control arrives with R2)
     port: 8796                 # local listener that Tailscale Serve points to
     max_minutes: 240           # the longest session, at most 480
     max_fps: 30
     max_bitrate_mbit: 12
   ```

2. **The dashboard session.** Only the device's owner, signed in.
3. **A fresh authenticator code** for each session. The code opens one device, in one mode, once.
4. **At the device.** A prompt asks the person there: "**A person** signed in as this device's owner is asking to see your screen." It says a person because, for once, it is one. Like the AI prompt, it accepts "Allow" only from the computer's own mouse or keyboard.
5. **On the tailnet.** The viewing computer must be signed in to Tailscale as the same user (see [Opening a session](#opening-a-session)).

**R1 always asks at the device,** so someone must be there. Connecting to a computer nobody is at needs an `unattended` setting, which waits for decision D3.

### The session

- **A lease, not a login check.** Dashboard sign-in lasts 15 minutes, which is too short here, so a remote desktop session is its own record. The gateway renews the device's lease, and a device whose lease lapses for 10 seconds stops by itself, as with direct transfers.
- **It ends at once** on: **Disconnect**; Stop or `Ctrl+Alt+Shift+S` at the device; signing out of the dashboard; a passphrase change; removing the device; the policy being turned off; `max_minutes`; or, from R2, 15 minutes without input.
- **After Stop at the device,** a new session to it is refused for 5 minutes.
- **One session per device.** Connecting from a second browser asks whether to take over. A dropped connection may resume within 10 seconds from the same viewing computer, without a new prompt.

### Accounts

[`accounts-plan.md`](accounts-plan.md) gives each user their own devices. Remote desktop follows it: only the account that owns a device can connect. A site admin's **admin session does not include it**, not even as an extra tick.

## Living alongside AI access

This is where a person's remote session and phase 2 meet, and it needs explicit rules:

- **A remote person cannot approve an AI's request.** The phase 2 consent prompt accepts "Allow" only from physical input. Remote input is injected, so it can refuse but not allow. That is already true over Parsec and stays true here. Off-device approval in the dashboard (phase 2, open question 8, option B) is the right way to solve it.
- **An AI must not be able to use the viewer.** Every other protection here fails if an AI drives a browser that is signed in to the dashboard.
  - The authenticator code per session is the main defence.
  - The viewer's title always contains "ContextBridge", which phase 2's built-in sensitive list already hides from `capture_screen`.
  - The managed browser (`browser.*`) must refuse the dashboard's address and every device's Tailscale viewer address. It has no such rule today, so R1 adds one.
  - A third-party browser extension on the owner's own computer can still act in an open session. The page says so; it cannot prevent it.
- **The person wins.** Remote input pauses any AI control session on that device (phase 2.4). The AI's call reports `indeterminate` with the number of events sent.
- **AI access never starts video.** An AI access session gives single captures as before.
- **`sensitive_windows` does not apply to the owner's view.** Those rules hide the owner's windows from AI clients, not from the owner. Hiding them here would also mean copying each frame off the GPU.

## R2: mouse, keyboard and signing in once

**Approved by the owner on 2026-12-25.** Deployment is approved separately. The owner's requirement: "once you auth on the dashboard you shouldn't need to reauth to get into the remote machines", as in Parsec.

### Signing in once

1. The owner signs in on a computer with passphrase and authenticator code, and ticks **Trust this computer for remote desktop**.
2. From then on, that browser opens a **My computers** page directly. **Connect** goes straight to the picture: no code, and no Allow on a computer that permits it.
3. Trust lasts 30 days from the last use. The owner sees every trusted computer in the dashboard and can remove one, which ends its session at once. A passphrase change removes all of them.

**What trust does not open.** The rest of the dashboard keeps its 15-minute sign-in: files, permissions, assistants, devices and settings. A trusted computer can connect to screens and nothing else.

**As built (R2b).** Three details differ from the first plan:

- **One computer can have several Tailscale names.** The owner's P70 connected once as `lenovop70` and once as `p70-wsl`. A trusted computer therefore keeps a list of machines, by Tailscale's own machine ID. A machine joins the list only when it connects within the 15 minutes of a full sign-in on that browser; otherwise the device refuses it and the owner is asked to sign in once more.
- **An older device keeps asking for the code.** Skipping it relies on the device refusing other machines, so the gateway does that only for devices that say they do (`remote_desktop_trust_v1`).
- **The page knows which computer it is on.** Each device with remote desktop tells the gateway its own Tailscale machine ID (`remote_desktop_machine_v1`), and the trust record has the machines that browser connected from. Where they match, the page says **This computer** and leaves out **Connect**. This is for display only: a device that names another machine hides its own button and gains nothing, and what a trusted computer may open doesn't change. A device asked to show itself anyway refuses and says why.
- **Stop pressed through the viewer is a disconnect.** It used to count as a refusal by the person there and locked the owner out for 5 minutes. Pressed at the device it still does.

### What protects it, without a click

| Protection | How |
|---|---|
| **The trust works only from that computer** | On first use the device reports which Tailscale machine connected, and the trust is tied to it. The device refuses a session opened with that trust from any other machine, so a copied cookie is useless elsewhere |
| **Only the owner's Tailscale user** | As in R1: another user, a tagged machine and Funnel are refused |
| **Each device decides** | `mode: control` and `unattended: true` are set in the device's own config. Without `unattended`, someone there still has to click Allow. The gateway cannot change either |
| **Visible and stoppable** | A bar stays for the whole session, naming the viewing computer. Stop and the hotkey work, and block new sessions for 5 minutes |
| **It is recorded** | Every session is in the audit log, and the dashboard shows the latest ones |

### What this gives up

Stated plainly, because the authenticator code was R1's main defence against software acting as the owner:

- **Whoever uses the unlocked, trusted computer can reach the others,** as with Parsec.
- **So can a program on it,** including an AI assistant that can run commands there or drive its browser. On this owner's computers such assistants can already run commands on the same machines through ContextBridge, so this adds a screen and a mouse, not a new machine. For anyone who gives an assistant one computer only, trusting that computer would widen its reach. The checkbox says so.

The managed browser keeps refusing the dashboard.

### Mouse and keyboard

As described in [Mouse and keyboard](#mouse-and-keyboard): positions as fractions of the picture, physical key codes, everything held down released when the viewer loses focus or goes quiet for 2 seconds. In addition:

- **Input travels on the stream's own connection,** so it takes the same direct route and never crosses the gateway.
- **The device checks each message itself** and drops all input with `mode: view`.
- **The pointer is drawn by the browser,** so it doesn't lag behind the hand.
- **The person at the computer wins:** their own mouse or keyboard pauses remote input until a second after they stop. Windows raw input tells a real device from input a program sent; if it can't be read, control doesn't start.
- **The bar on the device is only for the person there.** Windows leaves it out of every capture (`WDA_EXCLUDEFROMCAPTURE`), so it doesn't cover part of the viewer's picture. An invisible Stop button would then be a trap, so clicks from the viewer pass through the bar. It takes clicks again as soon as someone uses the device's own mouse or keyboard, and otherwise 0.4 to 0.6 seconds after the last remote click or move. Before Windows 10 2004 the viewer sees the bar and can press Stop, as before. The banner of an AI's access is unchanged.
- **An AI's consent prompt still can't be allowed remotely.** ContextBridge refuses to send input while one is open.

### Your own computers, and someone else's

R2 is for **personal use**: one owner reaching their own computers (the owner's decision, 2026-12-25). Trust and unattended access exist for that case only.

Helping a client is a different case, where the person at the computer is not the owner and their privacy comes first. There the client would see a short code on their screen and read it out, and nothing would be shown until then; there would be no trust, no unattended access, and a new code each time. **This is not planned or built.** It would need its own design, and it must not be reached by loosening or reusing the personal settings. Until it exists, a device without `unattended: true` keeps asking for Allow, which is the closest thing to it.

### Limits to expect

- **Windows of programs running as administrator can't be controlled,** because the desktop agent runs without those rights. Windows blocks it silently, so the viewer says so. Running that agent as administrator would lift this, and would let a flaw in it do far more damage; not recommended.
- **The computer must be signed in and unlocked.** A locked screen ends the session, as in R1, and unattended access can't unlock it. That is R3.

### Order of work

| | Part | Why this order |
|---|---|---|
| **R2a** | Mouse, keyboard, more than one monitor. Code and Allow stay as they are | Proves control while the strict rules still hold |
| **R2b** | Trusted computers and `unattended` | Then relaxes them, as a change that can be reviewed by itself |

### Acceptance criteria for R2

1. From a trusted computer, Connect reaches the picture with no code and no prompt, on a device with `unattended: true`. Without it, the prompt appears.
2. The same trust, copied to another browser on another Tailscale machine, is refused by the device.
3. A trusted computer gets nothing else: every other dashboard page and action asks for a sign-in.
4. Removing the trust ends its session within 1 second. 30 unused days, and a passphrase change, end the trust.
5. With `mode: view` the device drops all input, with the gateway bypassed.
6. No key or button stays down after a disconnect in the middle of a drag or a key press.
7. A click on a scaled second monitor left of the primary one lands on the right pixel.
8. From a click on the viewer to the changed picture: median under 100 ms on a direct connection.
9. While an AI's consent prompt is open, no remote input reaches the device.
10. The person's own mouse pauses remote input.
11. The audit log holds counts of clicks and keys, never which keys.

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

The gateway writes the record, from what it decided and what the device reports. Each session records: who, the viewing computer's Tailscale name, the device, the connection types used, the mode, whether someone at the device allowed it, start, end and the reason it ended, bytes sent, and counts of clicks and key presses. It never records keys, text, positions, window titles or pictures.

## Threats

| Threat | Mitigation |
|---|---|
| Stolen dashboard cookie | R1: useless without a fresh authenticator code. R2: a trusted-computer cookie works only from the Tailscale machine it was tied to |
| Another website opens the WebSocket | `Origin` check and a single-use ticket from a CSRF-protected request |
| Someone else on the tailnet connects | Refused without a ticket, and refused with one unless signed in to Tailscale as the device's own user |
| Cloudflare reads or alters the control path | It can see the ticket, as it can already see the dashboard, but a ticket works only from the owner's own tailnet. It never sees video or input |
| Tailscale's relays read the stream | They forward WireGuard packets they cannot decrypt |
| Tailscale's control service is compromised | It could add a machine to the tailnet, but that machine still needs a ticket |
| Another program on the device calls the local listener and forges Serve's headers | It still needs the ticket, which only the browser and the gateway hold |
| An AI client opens or watches a session | No tool or scope exists; see "Living alongside AI access" |
| An AI with `computer:execute` on the device | It can already act as that user. The worker accepts frames and input only over the pipe it was started with, so it adds no way in |
| A compromised gateway | It could ask for a session, but the person at the device must allow it and the viewer must be on the owner's tailnet. Unattended access (D3) would remove the first of those |
| A malicious device sends broken video to the owner's browser | Decoded only by the browser's sandboxed decoder. The gateway sees none of it |
| Someone at the device watches the remote session | Not prevented. Blanking the local screen is out of scope, and the page says the screen is visible there |
| A stream starves other traffic | It never crosses the gateway. On the device: bitrate and frame limits, bounded buffers, frames dropped rather than queued |

## Milestones

| | Milestone | Needs |
|---|---|---|
| **R0** | Measure on Thanatos, ship nothing. **Done**, except over a network, which R1 covers | D1, D2 |
| **R1** | **Approved.** View only, Windows, over Tailscale: config, sign-in step, ticket, lease, Serve listener, worker, viewer page with the status line, prompt, banner, Stop, audit, doctor check | D5, D6; phase 2.3c's prompt and banner (merged, Deep-Sixed/ContextBridge-Computer-Engine#167) |
| **R2** | Mouse, keyboard and more than one monitor (R2a), then signing in once and unattended access (R2b). **Approved 2026-12-25** | R1 accepted by the owner; the owner's go-ahead |
| **R3** | Locked screen, UAC and sign-in, through the separate service | its own design and review, D4 |
| **R4** | 1080p at 60 fps | R2 |
| **R5** | Linux on X11; then text clipboard, off by default | R2 |

Direct connection used to be R4. Tailscale provides it, so it is part of R1.

One pull request per milestone, each with its own approval.

## R0 results

Measured on Thanatos on 2026-12-24 (Windows 10, 6-core i7-6850K, RTX 4070 Ti, one 1920×1080 monitor), with throwaway scripts and PyAV 19.1.0, while someone was using the computer. The whole screen was captured with `ddagrab`; a 900×560 test window changed colour on each click and scrolled text. Everything ran on Thanatos itself: the stream went over a loopback WebSocket to headless Edge, which decoded it with WebCodecs and looked for the new colour.

**From click to changed picture,** 25 clicks each:

| Encoder | Rate | Still: median / 95th | Scrolling: median / 95th | Capture and encode, share of one core |
|---|---|---|---|---|
| Processor (`libx264`) | 30 fps | 57 / 73 ms | 61 / 91 ms | 87% |
| GPU (`h264_nvenc`) | 30 fps | 50 / 71 ms | 62 / 85 ms | 19% |
| Processor | 60 fps | 51 / 62 ms | 67 / 108 ms | 183% |
| GPU | 60 fps | 50 / 60 ms | 46 / 69 ms | 32% |

These runs used the full 8 Mbit/s and exclude the network, real mouse input and the viewer's own monitor.

**Text sharpness** (one frame of scrolling 10-point text): brightness, which carries the letter shapes, was 34.8 dB PSNR on the processor and 39.3 dB on the GPU. Colour was about 25 dB on both. That is the limit of H.264's half-resolution colour, not the encoder: ClearType's coloured edges lose their tint. Nobody has judged it by eye yet.

**The network.** Thanatos reaches its gateway through Cloudflare, so in this deployment **no relay stays on the LAN**, even with the viewer in the same room. Measured round trips: Thanatos to its Cloudflare site 23 ms, the gateway to its own 15 ms. The two sites differ (Newark and Toronto), and the distance between them was not measured; assuming 5 to 20 ms, home to gateway and back is about 45 to 60 ms. A click and its picture make that trip twice, so the relay would add roughly 90 to 120 ms, for an **estimated 140 to 180 ms in total**. A direct LAN connection would add about one round trip between the two computers (8 ms on average from Thanatos to the P70).

**What this means:**

1. **Option A stays viable.** Capture, encoding and decoding take well under the 100 ms target, and the processor target (one core at 30 fps) is met, narrowly.
2. **The GPU encoder should be the default** where there is one: a quarter of the processor time, and sharper text.
3. **30 fps is the right start.** 60 fps on the processor needs about two cores.
4. **The relay through Cloudflare was the weak part**, for delay and for privacy. The owner has since declined it (D5) and chosen Tailscale (D6).

**Found on the way:**

- One process cannot capture the same screen twice at once. A restarted stream must release the old capture first; the separate worker process does this by exiting.
- Thanatos's agent runs as administrator, so its worker would too. Input would then reach administrator windows, but a flaw in the worker would be worse. R1 should start the worker without those rights where it can.

**Tailscale, checked afterwards** (read-only): Thanatos and the P70 both run Tailscale 1.106 under the same user, and reach each other directly in 1 to 2 ms. A first contact with the P70's Linux side went through DERP in New York at 34 to 40 ms, then became direct on the fourth ping. HTTPS is enabled on the tailnet, and neither computer uses Serve yet. So about 50 to 65 ms from change to picture is a reasonable expectation on the direct route; R1 measures it.

**Not done:** a stream over a real network, a full screen of motion, real mouse input, a second monitor, and `ddagrab`'s behaviour on an unchanged screen.

## R1 implementation notes

- **Code.** `computer/remote_desktop.py` (rules, listener, streaming), `computer/stream_worker.py` (capture and encoding, its own process), `computer/tailnet_serve.py` (reads Tailscale's state), `computer/static/viewer.*`, `remote/desktop_sessions.py` (the gateway's side) and the dashboard's `/devices/desktop` pages.
- **Its own message, not a tool.** The gateway and agent exchange `remote_desktop` messages. An agent announces `remote_desktop_v1` only where its policy turns it on, and drops a gateway that sends one otherwise.
- **The viewer's machine is checked twice:** Serve's login header, and `tailscale status`, which must list the address Serve reports as an untagged machine of the same user. It is looked up again every second, so removing a machine from the tailnet ends its session.
- **Frames in flight.** Up to 3, or more on a slow route (enough to cover the round trip, at most 10), rather than the fixed 2 first planned: 2 would hold a DERP route well below 30 fps.
- **An unchanged screen is still sent,** as very small frames, instead of nothing. A viewer that reconnects gets a picture at once, and FPS means the same thing all the time.
- **The pointer is part of the picture** in R1. Drawing it in the browser matters once there is control, so it moves to R2.
- **DERP regions** are shown by Tailscale's code, for example `DERP (NYC)`.
- **The managed browser** always refuses the dashboard's host, which the gateway now tells each agent, and any `*.ts.net` address on port 8443. A viewer served on another port is protected by its ticket only.
- **Not done:** starting the worker without administrator rights when the agent has them.

## Acceptance criteria for R1

R2 does not start until all of these pass and the results are recorded here.

**Over Tailscale, between Thanatos and the P70.** Thanatos is the device and Edge on the P70 is the viewer; then once the other way round, for criteria 1 and 2.

1. **1080p at 30 fps, direct:** over 10 minutes with moving content, at least 28 frames per second drawn on average, and no freeze longer than 1 second.
2. **Delay, direct:** from a change on the screen to its picture in the browser, median under 100 ms and 95th percentile under 150 ms.
3. **DERP:** with direct connections blocked for the test, the stream still opens and stays readable, the viewer says DERP and names the region, and no freeze lasts longer than 3 seconds. When direct returns, the stream continues without reconnecting and the label changes.
4. **The status line is right:** connection type matches `tailscale status`; bitrate and FPS are within 10% of an independent count; latency is within 10 ms.
5. **Nothing goes through Cloudflare:** during a stream, the agent's and browser's traffic to Cloudflare stays at its idle level. With Tailscale stopped on either computer, connecting fails with a clear reason, and nothing else is tried.
6. **Text is readable,** judged by the owner.
7. During a full-rate stream, tool calls and heartbeats to the same device work normally.

**Access**

8. With `remote_desktop` absent, the device refuses a session even when the gateway asks for one, and the dashboard shows no Connect button.
9. No MCP tool list, scope list or consent page mentions remote desktop. No OAuth or static token opens a stream.
10. A session needs a fresh authenticator code. A used, expired or mismatched ticket, a wrong `Origin`, a missing identity header, another Tailscale user, a tagged machine and a Funnel request are each refused and audited.
11. No answer, a locked screen or Deny is a refusal.
12. The device drops every input message, since R1 is view only.
13. The local listener is on `127.0.0.1` only, and closed when no session is open or pending.
14. Under accounts, another account and an admin session are both refused.

**Ending and failing**

15. Each event listed under "It ends at once" stops video within 1 second. A lost gateway stops it within 10 seconds while Tailscale still works.
16. With the viewer stalled for 10 seconds, memory on the device stays bounded, and the picture is current within 1 second of recovery.
17. Killing the worker ends the session with a reason, and the agent stays connected.
18. The audit log contains the session record and none of the text or pictures.

The rules that need no screen or tailnet (tickets, leases, identity checks, limits, policy, reading Tailscale's status) are tested in CI on Ubuntu and Windows with a fake frame source and a fake Serve. The rest are checked by hand on the two computers.

R2's criteria are in [its own section](#acceptance-criteria-for-r2).

## R1 test results

**The tests on real computers have passed; the limits are noted per row.** 2026-12-24 and 25, a temporary gateway and agent on Thanatos (Windows 10, RTX 4070 Ti), separate from production; the viewer was headless Edge on the P70; Tailscale Serve set up by the owner.

| # | Test | Result |
|---|---|---|
| 1 | 1080p at 30 fps, direct | **Passed** from Thanatos: 18,432 frames in 614 s (30.0 fps), longest gap 151 ms, with a 900×560 window scrolling. With the P70 as the device (Quadro M3000M, Intel encoder): 30.0 fps over 82 s, longest gap 100 ms, 15 ms capture to drawn |
| 2 | Delay, direct | Capture to drawn: 17 ms median, 20 ms 95th percentile. The wait from a screen change to the next capture, at most about 33 ms, is not included |
| 3 | DERP | **Passed.** With direct traffic blocked, the stream opened over DERP (NYC): 27.0 fps on average over 66 s, 8.5 Mbit/s, about 60 ms capture to drawn. When the block was lifted it went direct within seconds, in the same connection, and the label changed. Longest gap in the whole run: 410 ms. Readability over DERP was not judged by eye |
| 4 | Status line | Bitrate (11.9 shown, 12.0 counted) and FPS (30.0 and 30.0) agree. Direct and DERP agree with `tailscale status`. Latency was not compared with an independent measurement |
| 5 | Nothing through Cloudflare | The stream's processes connected only to `127.0.0.1`. Without Serve, connecting failed with the reason and nothing else was tried. With Tailscale stopped on the device, refused with "Tailscale is not connected on the device" and no prompt. Not run with it stopped on the viewer |
| 6 | Text readable | **Passed.** The owner looked at 8 to 14 point text, light and dark, in Edge on the P70's 1080p screen and judged it easy to read |
| 7 | Other calls during a stream | **Passed.** 20 file listings through the test gateway during the DERP stream: none failed, 47 ms median, 111 ms slowest |
| 8–10, 12–14, 16, 17 | Access and failure rules | In CI, with Tailscale and the prompt faked |
| 11 | Deny is a refusal | **Passed** on the device. A locked screen and no answer are in CI only |
| 18 | Audit | Records on both sides agree with the viewer (18,433 frames, route, reason) and hold no text or pictures |
| 15 | What ends a session | **Passed** on the device: Stop, locking, the dashboard's Disconnect, the viewer leaving. After Stop, a new request was refused without a prompt, also after restarting the agent |

Load on Thanatos: capture and encoding 28% of one core, the agent 4%.

**Found and fixed during the tests:**

- The person at the computer did not notice the banner, a slim grey bar. It is now larger and red.
- A refusal was forgotten when the agent restarted. It is now saved.
- The P70 managed 27 fps, because capturing and encoding took turns. They now overlap, and it holds 30.

**Also seen:** during Ctrl+Alt+Del the viewer explained that the screen can't be shown, and the picture came back by itself. UAC could not be tested, because both computers approve administrator requests without asking. PyAV 19.1 could not use the P70's NVIDIA encoder with driver 537.70, and used the Intel one.

## Encoder qualification

An encoder is qualified on real hardware with `scripts/qualify_encoder.py <encoder>`: the bitrate that comes out, keyframes, latency and decoding across 4 → 12 → 2 → 8 → 1.5 Mbit/s, and with the rate moving every second as `Flow.adjust` moves it. An encoder that can only change its rate with a keyframe may use one when the rate has moved by a quarter, or when a smaller change has lasted two seconds by the clock; small changes to and fro excuse none. Both are also tried at 10 pictures a second. The owner accepted these two exceptions on 2026-12-31. An encoder with no hardware to test it on stays unqualified.

2026-12-31, PyAV 19.1.0 (FFmpeg 9.1), 1080p at 30 fps, a generated picture; no screen was captured and no network used:

| Encoder | Hardware | Result |
|---|---|---|
| `h264_nvenc` | Thanatos, RTX 4070 Ti, driver 621.47 | **Failed** as it was: the bitrate follows, but every change forces a keyframe, 8% ones included. **Passed** once small changes wait: one keyframe 2.0 to 2.1 s after a small lasting change, at 30 and at 10 pictures a second, and none for changes to and fro |
| `h264_nvenc` | Friday, RTX 3060 Ti, driver 610.43.02 | The same, before and after |
| `h264_qsv` | P70, HD Graphics 530, driver 31.0.101.2111 | **Passed** unchanged |
| `h264_amf` | None | **Unqualified.** By FFmpeg's source it reads the bitrate only when opened, so a change would have no effect |

## Out of scope

Recording; sound, microphone and camera; controllers and USB; file drag-and-drop (the Files page does this); sharing a session with someone else; blanking the local screen; creating a virtual display for a computer with no monitor; macOS; phone apps.

## Decisions

| | Question | Decision |
|---|---|---|
| **D1** | Reverse phase 2's "no remote desktop, no streaming", for a signed-in person only? | **Accepted** (2026-12-24) |
| **D2** | Build it in (A), or manage Sunshine (B) or Parsec (C)? | **A accepted** (2026-12-24), with R0 as the test of whether it is good enough |
| **D3** | Allow unattended access at all? | **Yes, in the owner's words: no signing in again to reach the remote machines** (2026-12-25). Off by default and set on each device |
| **D7** | Drop the per-session code from trusted computers? | Follows from D3; how is proposed in [R2](#r2-mouse-keyboard-and-signing-in-once) |
| **D4** | Build the SYSTEM service for locked screens and UAC? | Open. Decide after R2 has been used; it is the largest risk here |
| **D5** | Allow streams through Cloudflare? | **Declined** (2026-12-24). Cloudflare stays for existing gateway connections only, with no automatic fallback |
| **D6** | Build the direct connection before mouse and keyboard? | **Approved** (2026-12-24), using Tailscale: direct preferred, encrypted DERP allowed |

**R1** was approved with this scope on 2026-12-24.

## To verify

- **License of the PyAV wheels.** They report LGPL version 3 but contain `libx264`, which is GPL. ContextBridge is MIT and would list PyAV as an optional dependency rather than ship it, but check this before R1. GPU encoders avoid `libx264` in use, not in the wheel. H.264 patent terms need the same check.
- Whether `ddagrab` exposes pointer shape and "nothing changed" to PyAV. If not, that part needs a small amount of our own code.
- That Tailscale Serve passes WebSockets at full rate without buffering frames. Its documentation doesn't say.
- Which header marks a Funnel request, so it can be refused by name as well as by its missing identity.
- Whether `connect-src 'self'` covers `wss:` in every supported browser.
- How to block direct connections on one computer for the DERP test, and undo it afterwards, without disturbing its other Tailscale use.
- Whether capture works from a worker without administrator rights when the agent has them.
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
[Tailscale connection types](https://tailscale.com/docs/reference/connection-types) ·
[Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) ·
[Tailscale HTTPS certificates](https://tailscale.com/docs/how-to/set-up-https-certificates) ·
[Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel)
