# Live desktop over WebRTC, for AI and for people (design)

Status: **revision 4; W1 (viewing) is implemented** and [tried on a real screen](#w1-trial-on-a-real-screen), not yet between a device and a gateway over the internet. On 2026-12-29 the owner allowed live viewing by an AI with its own permission and prompt, then set the goal: an AI such as Claude or ChatGPT sees **the whole desktop** live and can **take control**, like a live technician (Q1, Q2, Q6). W0 is done. **On 2026-12-30 the owner chose WebRTC (Q7):** an established, tested protocol rather than one of our own. The other [decisions](#decisions-for-the-owner) are open and nothing is implemented. Each milestone needs its own approval.

## Goal

One live, two-way connection to a device's desktop: the screen flows out while mouse and keyboard flow in, at the same time. The other end is either:

- **Peer2AI:** a program that acts for an AI model, or
- **Peer2Peer:** a person's browser.

Today an AI works in turns: it asks for a screenshot, waits, acts, and asks again. With a live connection its peer always holds the newest picture, and an action's effect arrives without being asked for.

## What it changes

| Accepted rule | Where | This proposal |
|---|---|---|
| Remote desktop is "for people, never for AI clients" | [`remote-desktop-design.md`](remote-desktop-design.md), principle 1 | **Reversed**, for a separate AI session with its own scope. A person's session stays closed to AI |
| "No unattended capture": no streaming to AI clients | [`phase-2-desktop-design.md`](phase-2-desktop-design.md), principle 7 | **Reversed** for a live session a human authorized; still nothing recorded |
| ContextBridge "needs no WebRTC, STUN, TURN or relay of its own" | `remote-desktop-design.md` | Still true between two computers on the tailnet. WebRTC is for peers that aren't |
| No stream through Cloudflare or the gateway (D5) | `remote-desktop-design.md` | Kept for people. An AI peer placed on the gateway needs an exception (Q3) |

## What WebRTC does and doesn't bring

**It brings reach.** It finds a route through NAT, encrypts every session, and is built into browsers and at least one AI service. The other end needs no Tailscale.

**It doesn't bring speed here.** Measured for this design with this repository's own `stream_worker` (generated 1080p picture, 30 fps, `libx264`), sent by [aiortc](https://pypi.org/project/aiortc/) 1.18.0 with PyAV 19.1.0. Both ends ran on one 4-core Linux machine, one 10-second run per row. "Delay" is capture to decoded picture.

| 4 Mbit/s | Delay, median / 95th | Longest gap | Input there and back, median / 95th |
|---|---|---|---|
| WebRTC, clean | 12 / 14 ms | 39 ms | 1.1 / 2.2 ms |
| One TCP connection, clean | 11 / 13 ms | 37 ms | not measured |
| WebRTC, 1% of packets dropped | 12 / 47 ms | 247 ms | 1.1 / 103 ms |
| One TCP connection, 1% dropped | 11 / 12 ms | 68 ms | not measured |

- Sending cost 4% of a core besides encoding; receiving and decoding cost 14%. The first picture came 0.2 s after the offer arrived.
- **The loss rows had no added network delay,** which favours TCP: it repairs a loss almost at once. Over a long route the result may turn around. The test machine could not simulate delay, so W0 measured a real long route [below](#w0-second-part-from-home-to-the-gateways-server).
- Not tested there: Windows (see below), a browser as the viewer, NAT, TURN, changing bitrate.

### W0, first part: two real computers

Measured on 2026-12-29 from Thanatos (Windows 11, `h264_nvenc`) to the P70 (Windows 11, software decoding), on one home network. The picture was generated, not the screen; 30 fps, 10 seconds per row, no STUN or TURN. The delay runs from capture to decoded picture, across two clocks matched over the connection, so it is good to about 1 ms.

| Route | Bitrate | Delay, median / 95th / worst | Longest gap | Input there and back, median / 95th |
|---|---|---|---|---|
| Tailscale, direct | 4 Mbit/s | 20 / 26 / 53 ms | 66 ms | 2.5 / 8.9 ms over both rates |
| Tailscale, direct | 12 Mbit/s | 24 / 31 / 34 ms | 47 ms | |
| Home network, no Tailscale | 4 Mbit/s | 21 / 26 / 40 ms | 49 ms | 2.1 / 9.4 ms over both rates |
| Home network, no Tailscale | 12 Mbit/s | 23 / 31 / 39 ms | 45 ms | |

- **No frame was lost, and no keyframe had to be asked for.** The first picture came within 50 ms of connecting. The peer used 33 to 37% of one core, the device's sending 11 to 12%.
- **WebRTC connected; the TCP comparison did not.** The likely reason is the P70's firewall, which already blocked incoming connections to Python and wasn't changed. WebRTC gets past such a rule because both sides send first. ContextBridge was being updated on both computers around then, so the reason isn't certain, and a TCP comparison between them is still missing.

### W0, second part: from home to the gateway's server

Measured on 2026-12-30 from Thanatos to the server the gateway runs on, over the internet. Same generated picture, 30 fps, 10 seconds per row; the server decoded in software. One run.

| WebRTC, direct | Delay, median / 95th / worst | Longest gap | Frames lost |
|---|---|---|---|
| 2 Mbit/s | 51 / 58 / 75 ms | 53 ms | none |
| 4 Mbit/s | 51 / 58 / 63 ms | 46 ms | none |
| 8 Mbit/s | 66 / 79 / 104 ms | 59 ms | none |

| Compared with the existing agent connection | WebRTC, direct | Through Cloudflare |
|---|---|---|
| Small message there and back, median / 95th | 40 / 53 ms | 65 / 103 ms (HTTPS requests to the agents' address) |
| Carries at least | 8 Mbit/s, the most tried | 12.5 Mbit/s (a 10 MB file, one checked chunk at a time) |

- **It connected without STUN, TURN or a firewall change,** although the server refuses incoming traffic. Both sides sent first. That needed Thanatos's outside address, which its Tailscale already knew, and a router that keeps port numbers. Other networks may need STUN.
- **WebRTC saves about 25 ms per round trip.** A model takes seconds to look at a picture and decide, so an AI would not notice.
- **It would not keep pictures from Cloudflare.** Claude and ChatGPT reach the gateway through Cloudflare, so every picture they are given passes it anyway, as `capture_screen` pictures do today.
- **Not measured:** pictures actually streamed over the agent connection. Its two figures show there is room, not how a live view behaves.

### Conclusion of W0

WebRTC works on every route measured, and is a little faster than the existing agent connection. The saving is too small for a model to notice, so speed doesn't decide it. The first recommendation was to send pictures over the existing connection. **The owner decided for WebRTC:** it is a finished, widely tested standard, and a live view of our own would be a new protocol to design, prove and maintain. It also serves the later cases, an AI program that isn't on the gateway (A) and a browser without Tailscale (W4).

### What an AI takes in

**An AI doesn't watch video.** It is given pictures, a few per second at most:

- Claude's [computer use](https://platform.claude.com/docs/en/agents-and-tools/tool-use/computer-use-tool) works from screenshots returned as tool results.
- Gemini's Live API takes [one frame per second](https://firebase.google.com/docs/ai-logic/live-api/limits-and-specs).
- OpenAI's Realtime API accepts a [WebRTC video track](https://developers.openai.com/api/docs/guides/realtime-webrtc), and is [reported](https://webrtchacks.com/how-openai-does-webrtc-in-the-new-gpt-realtime/) to turn it into snapshots.

So for AI the gain is a picture that is already there, not 30 fps.

## Architecture

```
                     ContextBridge gateway
          authorization, signalling, lease, stop, audit
                ▲                          ▲
                │ existing connections     │
                ▼                          ▼
 ┌────────────────────────┐        ┌──────────────────────────┐
 │ Device                 │ WebRTC │ Peer                     │
 │  stream worker         │═══════▶│  AI: newest picture only,│
 │   capture, hide, encode│ video  │      tools for the model │
 │  input thread          │◀══════▶│  Person: browser viewer  │
 │  prompt, banner, Stop  │ data   │                          │
 └────────────────────────┘        └──────────────────────────┘
        direct on LAN or tailnet, else hole-punched, else relay
```

| Channel | Direction | Carries |
|---|---|---|
| Video track, H.264 | device → peer | The encoded frames `stream_worker` already makes, not encoded again |
| `input`, reliable and ordered | peer → device | Actions, each with a number; answered with its outcome |
| `status`, reliable and ordered | both | Frame details, monitors, locked, paused by the person, route |

### Where the AI peer runs

A chat service such as claude.ai can't open a WebRTC connection; it calls ContextBridge's tools over MCP. Something must hold the connection for it.

| | Placement | For | Against |
|---|---|---|---|
| **A** | **Next to the owner's own agent program** (`contextbridge-peer`, a local MCP server) | Pictures go straight from device to that computer; the gateway sees none | Only for agents the owner runs |
| B | On the gateway | Works with every connected assistant, claude.ai included | The gateway sees decrypted pictures, as it already does with `capture_screen`. The agent's existing connection reaches the gateway anyway, so WebRTC only saves the trip through Cloudflare |
| C | The AI service itself, for example OpenAI Realtime | No program in between | One vendor; the screen goes to it continuously; the model's actions would bypass the gateway's checks unless the device repeats all of them |

**B is needed for the goal,** because the Claude and ChatGPT apps reach ContextBridge only through the gateway. A can follow for agents the owner runs. C is out of scope for now.

With B, how the pictures reach the gateway is a separate choice: WebRTC, or changed pictures on the existing agent connection. W0 decides it. The tools the model gets are the same either way.

### What the model gets

The AI peer decodes the video, keeps only the newest picture, and offers:

- `live_view`: the newest picture with its frame number. It can wait for a change, up to a limit, which replaces repeated screenshots.
- `live_act`: one complete action (click, drag, text, key combination, scroll) naming the frame it was decided on.

**Actions are complete in themselves.** A model may think for many seconds, and the device lets go of held keys after 2 seconds of silence. So a drag is one message, never "button down" now and "button up" later.

**An action is tied to what the model saw.** The device refuses it if the frame is older than a limit, or if the window under the target has changed since. This is phase 2's capture id, applied to frames.

### Finding a route

Tried in this order, each step off unless the device's config allows it:

1. **Direct** on a private network or the tailnet. No outside service.
2. **STUN**, which tells an outside server the device's public address.
3. **TURN**, a relay the owner runs. It forwards encrypted packets it can't read.

No public STUN or TURN server is built in. Addresses go only to the authorized peer, and only from the networks the config lists.

## Security

### Who is at the other end

WebRTC encrypts to whoever's certificate fingerprint arrives in signalling. **Whoever controls signalling can therefore sit in the middle.** The Tailscale design doesn't have this weakness.

- **AI peer (A):** it is enrolled like a device, with its own Ed25519 key. Both sides sign both fingerprints and the session id, as [direct transfers](p2p-transfers.md) do. The key must be confirmed on the device itself when the peer is first paired; otherwise the gateway could name a false one.
- **Browser:** it has no enrolled key, and its page comes from the gateway through Cloudflare. A compromised gateway, or whoever alters that page, could watch. This is why Tailscale stays the default for people (Q4).

The gateway still issues a single-use ticket and renews a lease; the stream stops 10 seconds after the lease is lost.

### Rules for an AI session

| Rule | How |
|---|---|
| Separate permission | New scope `desktop:live`, never in `LEGACY_SCOPES`, **in addition to** `desktop:app_capture` and `desktop:capture`; for control also `desktop:app_act`, `desktop:act` and `computer:execute` |
| A human authorizes it | The prompt says an AI will see **everything on the screen, continuously**, and whether it may control the computer. A grant for `capture_screen` doesn't cover it |
| All applications, except sensitive windows | Password managers and the owner's other `sensitive_windows` are blanked **before encoding**, in every frame, and refuse input |
| Visible, stoppable | Red banner naming the AI client, Stop, the hotkey, time limit, one session per device |
| The person wins | Their mouse or keyboard pauses the AI's input; the model is told |
| Locked screen, UAC, open consent prompt | No picture and no input. Programs running as administrator can be seen but not controlled. A technician's work often needs these; they wait for the separate service in `remote-desktop-design.md` (R3) |
| Audit | Counts and outcomes of actions, route and duration. Never pictures or typed text |

**Blanking is the hardest part.** `capture_screen` reads the window list before and after copying, and retries if anything moved. A live session must check every frame too. The current worker captures the whole screen and never blanks, so it **can't be reused as it is for AI**. A low frame rate (up to 5 fps) makes the check affordable.

**Text on the screen can instruct the model.** A live view gives a hostile page more chances. ContextBridge can't prevent that; and with the whole desktop under control there is no confinement to limit the damage: what remains is the person watching, Stop, the time limit and the audit log.

## What can be reused

| Part | State |
|---|---|
| Encoding, separate worker process (`stream_worker.py`) | Reusable. aiortc accepts its H.264 frames |
| Mouse and keyboard (`remote_input.py`) | Reusable underneath; the AI's complete actions and frame checks are new |
| Ticket, lease, session record (`desktop_sessions.py`) | Reusable pattern; signalling messages are new |
| AI consent prompt and banner | Needs the text for continuous viewing, and control, which is phase 2.4 and not built |
| Hiding windows (`capture.py`) | The rules are reusable; doing it per frame is new |

aiortc would be an optional extra (BSD-3-Clause). Two gaps found in its code: when given finished frames it doesn't pass on the receiver's request for a **keyframe**, nor its **bitrate** estimate. Our worker sends keyframes only when asked, so without the first a lost frame could spoil the picture for good. Both must be handled before anything ships.

## Milestones

| | Milestone | Needs |
|---|---|---|
| **W0** | Measure between two real computers, ship nothing: delay, loss, LAN, tailnet, NAT. Compare with pictures over the existing agent connection | Q1 and Q2 |
| **W1** | Peer2AI, view only, whole desktop: scope, prompt, signed signalling, per-frame blanking of sensitive windows, `live_view`, direct routes only | W0 |
| **W2** | Peer2AI control: `live_act` | W1; phases 2.4 and 2.6 (consent for control, whole desktop) |
| **W3** | STUN and an owner-run TURN relay | W1 |
| **W4** | Peer2Peer: a browser without Tailscale | W3 and its own security review |

W0 stops WebRTC if it isn't clearly better than the simple alternative.

## W1 implementation notes

- **Code.** `computer/live_worker.py` (both ends of the connection, each in its own process), `computer/live.py` (their supervisors on the device and the gateway), `WholeScreen` in `computer/capture.py`.
- **Signalling is one tool call.** The gateway's `live_view` sends its offer in a device call of the same name and gets the answer back, so scopes, consent, revocation and audit apply as to any tool.
- **Not signed.** The AI's end is the gateway, which the agent already trusts: whoever could change the signalling on that connection could also send the agent commands. Signed fingerprints matter once the AI's end is another program (A).
- **Finding a route without STUN.** The gateway adds the address the agent connects from to the device's answer, with the same port number. That works with routers that keep ports. `desktop.live.stun_servers` is for the others.
- **Only a picture less than a second old is given out,** and the device sends all the time while it may, so the view ends within about a second of the access.
- **Hiding for every frame.** The window list is read before and after each copy. When windows change, pictures go on but hide more for half a second, because Windows may still be drawing the old state: every sensitive window in full, also where another window covers it, and a moving one along its whole recent way. The first version dropped such frames instead, and a trial on Thanatos (2026-12-31) showed that a single moving window then froze the view.
- **Video only.** W1's connection has no channel for input; W2 adds one.
- **Not done:** lowering the bitrate on a slow route.

### W2 implementation notes

- **Code.** `computer/live_input.py` (what an action is, and every check on it), the `input` channel in `live_worker.py`, `LiveViews.act` in `live.py`. The input itself goes through the owner's remote desktop's `WindowsBackend`.
- **Over the live connection.** The gateway checks the caller's scopes for each `live_act`, then sends the action on the WebRTC connection's `input` channel. The device's worker plays nothing: it hands the action to the agent, which checks it, writes the audit log and plays it. The device listens on that channel only in a session the person allowed for control, and that session needed every control scope, on the gateway and on the device.
- **Losing a scope ends it.** That includes `computer:execute` for a client that holds `desktop:act`.
- **Tied to a picture.** The gateway keeps the last 32 pictures it gave out, at quarter size, and compares 128 by 128 pixels around each target. A change in over a quarter of them refuses the action.
- **The person goes first.** The listener for this computer's own mouse and keyboard is opened for each action, 0.2 s before it, because only one part of a program can listen at a time and the owner's remote desktop needs it too.
- **Which window, before every step.** Each step looks again, right before it is sent, at which window would receive it: the one the action began with, still one the AI may see, and not one that runs as administrator. A drag is looked at along its whole way before it starts, and the window being dragged may come along. With modifiers or the wheel the window in front counts too: it must also stay the same one, though a click may bring its own window there. If any of this can't be told, the action stops. Until 2026-12-31 the window was judged only once, before the first step, and only typing noticed another one in front.
- **What remains.** Windows has no way to check and send in one go. A window that comes to the front, or becomes sensitive, in the moment between the two is missed. Each check costs a few milliseconds (reading the window list took 2.5 ms on the P70) and covers one step: one mouse event, one key, or up to 10 characters. What a program does with input it already has is outside this too. Letting go is never held back, so a drag stopped by a change still drops where the pointer is; the action then says it was interrupted.
- **Letting go.** An action checks between its steps, about every 20 ms, and always lets go of what it holds. A release that fails is tried once more by itself, and if it fails again the AI and the audit log are told that something may still be held down. Typed text is a press and a release for each character, made below the layer that knows what is held. So when Windows takes a press but not its release, `WindowsBackend` releases it at once, types nothing more, and tries again before it plays anything else and when it closes.
- **What Windows doesn't say.** Windows gives the same answer for a window without a title and for a title it could not read, unless the error number is cleared first and read after. A window whose title can't be read counts as sensitive, in captures and live views too. A window list that Windows broke off, or that reached 1,024 windows, is not used at all. Programs that run as administrator are refused also where the agent does so itself.
- **Not done:** control confined to chosen applications (phase 2.4), per-action confirmation (2.5).

### W2 trial on a real computer

2026-12-31, Thanatos, with a temporary gateway and agent there. The owner clicked Allow control and Stop, twice. A script stood in for the AI and used the mouse and keyboard only in its own test window, which recorded what reached it.

| | Result |
|---|---|
| Click, right click, double click, Ctrl+click | Each arrived once |
| Text with German and Chinese letters and symbols; Shift+Home, then typing over it | Arrived exactly |
| Drag | Began and ended on the exact pixel |
| Scrolling three notches down | Arrived |
| A click on, and a drag onto, a sensitive window | Refused; nothing reached it |
| A click decided on a picture from before the button changed colour | Let through at first; refused after the fix below |
| The owner moving the mouse while 1,999 characters were being typed | Typing stopped, and the next action was refused until the mouse was still |
| Stop | The next action was refused; no key or button stayed down |
| Audit logs | None of the typed text |
| Time for one action, with the picture that follows | 0.9 to 1.0 s median, 1.9 s at most |

- **Blue turning red went unnoticed,** because pictures were compared by brightness only. They are now compared in colour as well.
- **A slow program shows text later than it is sent.** The test window took over 3 s to catch up with 1,999 characters; all arrived. Typing is now slower, about 250 characters a second, so that less is on its way when someone stops it.
- **Not tried:** a program running as administrator, a second monitor, and the owner's remote desktop at the same time.

### Qualification with ChatGPT: viewing

Agreed with the owner on 2026-12-31. After deployment, ChatGPT itself watches Thanatos through the real gateway, with `desktop.live.control: false`, `desktop.observe: false`, and only the viewing scopes and `desktop:observe`. **All seven must pass before AI control is enabled.**

| | Qualification | Required result |
|---|---|---|
| 1 | Consent | Viewing is refused until the person clicks Allow viewing |
| 2 | Live desktop | ChatGPT correctly names something on the screen it wasn't told about |
| 3 | Change detection | It correctly names a visible change, from a look that waited for it |
| 4 | View only | `live_act` is not in its tool list, and asking for `mode: control` is refused without a prompt |
| 5 | Human Stop | No newly captured frame after Stop. One already on its way may still arrive |
| 6 | Privacy masking | A test window with dummy content and a title on the sensitive list stays hidden |
| 7 | AI disconnect | ChatGPT ends its access, and the next look is refused until a person allows it again |

### W1 trial on a real screen

2026-12-31, Thanatos (Windows 11, 1920×1080), with a temporary gateway and agent both on Thanatos. The owner clicked Allow and Stop. For 40 seconds a client looked at the live screen while one test window changed colour every second and a magenta one, listed as sensitive, moved all the time. Only counts and times were kept, no pictures.

| | Result |
|---|---|
| Before Allow | Refused with `consent_required` |
| First look, connection included | 2.8 s |
| "What is on the screen now?" | 23 ms median, 40 ms at most |
| From a change on the screen to the client having the picture | 0.26 s median, 0.42 s at most (39 changes) |
| Pictures looked at | 211, each about 150 KB |
| The sensitive window | In none of the 211 pictures. It was on the real screen in all 15 checks |
| Load, of one core | Device 44%, gateway 32% |
| Stop | The next look was refused, and no sending process was left |
| Audit logs | No picture in them |

- **The first attempt gave no picture at all,** because the moving window froze the view. That is fixed (see "Hiding for every frame").
- **The device's load is higher than expected.** Copying the screen takes about 45 ms a picture. Desktop Duplication, which the owner's remote desktop uses, could lower it.

### Large pictures over the internet

2026-12-31, Thanatos to the gateway's server over the direct route, with a generated 1920×1080 page full of small text, replaced every 3 seconds, at 5 pictures a second and 4 Mbit/s. That is harder than ordinary use. When the page changed, the picture stood still for up to 1.7 seconds. There were two reasons, and a third showed once those were gone:

1. **The gateway's receive buffer overflowed.** aiortc sends all the packets of a picture at once, up to 870 here. Linux gave the socket 416 KB, enough for about 180. With nothing changed but that buffer, on one computer, about 17,600 packets were dropped at 64 KB, 490 at 416 KB and none at 2 MB. The device now spreads a picture out: 64 KB at once, then 25 Mbit/s, or three times the bitrate if that is more.
2. **aiortc can't put a picture of more than 512 packets together.** It threw such pictures away although nothing was lost, and asked for another as large. The gateway now holds 4,096.
3. **aiortc went through the whole unfinished picture for each packet:** 40 ms for 870 packets, during which the buffer filled again. It now waits for a picture's last packet: 1.5 ms.

| 35 seconds a run | Before (3 runs) | After (3 runs) |
|---|---|---|
| Packets the gateway's computer dropped | 3,968 to 4,419 | 0 to 25 |
| Packets never received | 235 to 439 | 0 |
| Pictures that arrived | 475 of 517 | 530 of 530 |
| Longest time without a new picture | 1.25 to 1.68 s | 0.62 to 0.70 s |
| Times over 1 second | 11 | 0 |
| Delay above the fastest picture: middle, slowest | 45 ms, 1,102 ms | 42 ms, 715 ms |
| Memory, gateway's worker | 184 to 230 MB | 182 to 217 MB |
| Memory, device's worker | 301 to 302 MB | 302 to 303 MB |

What is left is mostly the time one such picture takes to send. No server setting was changed.

An independent review (2026-12-31) found that the gateway's version of 3 could hold a picture back when packet numbers jump, as when the sender starts again. That is corrected. The figures above were measured before the correction, which changes only that case. These points stay open:

- **Before AI control, measure how long an action takes to reach the device while a large picture is being sent and packets are lost.** The device sends lost packets again from the same loop that receives actions, and those now wait their turn as well (about 0.3 s for the largest pictures). Read from aiortc's code, not measured.
- **With a gap in a picture whose last packet is there,** the gateway goes through all its packets for each new one again, as aiortc does.
- **The last packet of a picture must be marked as such.** aiortc's sender, which the device uses, does that.
- **An uplink slower than 25 Mbit/s** can still lose packets, at the home router.

## Acceptance criteria for W1

1. No existing grant, and no grant without `desktop:live`, can open a session.
2. The device refuses when its own config doesn't allow it, whatever the gateway says.
3. A client that wasn't allowed, or was allowed only the chosen applications, is refused, and the refusal is audited.
4. While a sensitive window is dragged across the screen for a minute, no decoded frame shows any of it.
5. Stop, locking the screen and removing the grant end the picture within 1 second; a lost gateway within 10.
6. After lost packets the picture recovers within 1 second.
7. With no `stun_servers`, no packet goes to anyone but the gateway.
8. The peer never holds more than the newest picture, and writes none to disk.

## Decisions for the owner

| | Question | Decision or recommendation |
|---|---|---|
| **Q1** | Allow continuous viewing by an AI at all? | **Accepted** (2026-12-29): yes, as a separate scope with its own prompt, showing **the whole desktop** |
| **Q2** | Where does the AI peer run first? | **B, on the gateway,** follows from the owner's goal of using Claude and ChatGPT |
| **Q3** | May the gateway see the pictures? | Follows from Q2: needed for it. Stated to the owner; pictures stay in memory only |
| **Q4** | Replace Tailscale for people? | Recommended: no. Keep it, and add WebRTC only for a computer without it |
| **Q5** | Allow outside STUN or TURN servers? | Recommended: not built in; the owner names any server in the device's config |
| **Q6** | May the AI control mouse and keyboard, in all applications? | **Accepted as the goal** (2026-12-29). Built after viewing, in W2 |
| **Q7** | Carry the AI's live view on the existing agent connection, or WebRTC? | **WebRTC** (2026-12-30) |

## Out of scope

Sound, recording, several viewers of one session, helping someone else's computer, and connecting a device straight to an AI service.
