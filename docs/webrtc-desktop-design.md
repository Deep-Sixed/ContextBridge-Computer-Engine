# Live desktop over WebRTC, for AI and for people (design)

Status: **proposal, revision 2.** The owner has allowed live viewing by an AI, with its own permission and prompt (Q1, 2026-12-29). The other [decisions](#decisions-for-the-owner) are open and nothing is implemented. Each milestone needs its own approval.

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
- **The loss rows had no added network delay,** which favours TCP: it repairs a loss almost at once. Over a long route the result may turn around. The test machine could not simulate delay, so W0 measures it.
- Not tested: Windows, a browser as the viewer, NAT, TURN, changing bitrate.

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

**Recommended: A first.** B only if W0 shows a clear gain over sending changed pictures on the existing agent connection. C is out of scope for now.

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
| Separate permission | New scope `desktop:live`, never in `LEGACY_SCOPES`, **in addition to** the capture scopes; for control also `desktop:app_act` and `computer:execute` |
| A human authorizes it | The prompt says an AI will see the screen **continuously**. A grant for `capture_screen` doesn't cover it |
| Chosen applications only | Other windows and sensitive windows are blanked **before encoding**, in every frame |
| Visible, stoppable | Red banner naming the AI client, Stop, the hotkey, time limit, one session per device |
| The person wins | Their mouse or keyboard pauses the AI's input; the model is told |
| Locked screen, UAC, open consent prompt | No picture and no input |
| Audit | Counts and outcomes of actions, route and duration. Never pictures or typed text |

**Blanking is the hardest part.** `capture_screen` reads the window list before and after copying, and retries if anything moved. A live session must do that for every frame and drop any frame in between. The current worker captures the whole screen and never blanks, so it **can't be reused as it is for AI**. A low frame rate (up to 5 fps) makes the check affordable.

**Text on the screen can instruct the model.** A live view gives a hostile page more chances. ContextBridge can't prevent that; confinement, scopes and Stop limit the damage.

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
| **W1** | Peer2AI, view only: scope, prompt, signed signalling, per-frame blanking, `live_view`, direct routes only | W0 |
| **W2** | Peer2AI control: `live_act` | W1; phase 2.4 |
| **W3** | STUN and an owner-run TURN relay | W1 |
| **W4** | Peer2Peer: a browser without Tailscale | W3 and its own security review |

W0 stops the project if a live connection isn't clearly better than the simple alternative.

## Acceptance criteria for W1

1. No existing grant, and no grant without `desktop:live`, can open a session.
2. The device refuses when its own config doesn't allow it, whatever the gateway says.
3. A changed fingerprint, a wrong signature, and a used or expired ticket are each refused and audited.
4. While a sensitive window is dragged across the screen for a minute, no decoded frame shows any of it.
5. Stop, locking the screen and removing the grant end the picture within 1 second; a lost gateway within 10.
6. After lost packets the picture recovers within 1 second.
7. With STUN and TURN off, no packet leaves the listed networks.
8. The peer never holds more than the newest picture, and writes none to disk.

## Decisions for the owner

| | Question | Decision or recommendation |
|---|---|---|
| **Q1** | Allow continuous viewing by an AI at all? | **Accepted** (2026-12-29): yes, as a separate scope with its own prompt, chosen applications only. This covers viewing; control (W2) is approved separately |
| **Q2** | Where does the AI peer run first? | Recommended: A, beside the owner's own agent |
| **Q3** | Allow it on the gateway later, which then sees the pictures? | Recommended: decide after W0 |
| **Q4** | Replace Tailscale for people? | Recommended: no. Keep it, and add WebRTC only for a computer without it |
| **Q5** | Allow outside STUN or TURN servers? | Recommended: not built in; the owner names any server in the device's config |

## Out of scope

Sound, recording, several viewers of one session, helping someone else's computer, and connecting a device straight to an AI service.
