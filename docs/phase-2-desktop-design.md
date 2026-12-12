# Phase 2 — Desktop interaction (design)

Status: **design for review, revision 2** (Windows capture decided: GDI `BitBlt`). This document sets the design and acceptance criteria only. Implementation, permission changes, agent upgrades and deployment each need separate approval. It expands [`phase-2-desktop-plan.md`](phase-2-desktop-plan.md), whose milestone 1 (`list_windows` under `desktop:observe`) is implemented.

## Goal

Let an AI client see a computer's screen and operate its desktop (read text, click, type, switch windows) when the device's owner allows it, on Windows and Linux. Every request is authorized at the gateway and again on the device, audited, bounded, and interruptible by the person at the computer.

Desktop control is the most powerful capability ContextBridge has offered. Typing `Win+R`, `powershell`, `Enter` runs any command. A screenshot shows whatever is open: messages, documents, a password being typed. The design treats both accordingly.

Background:

- **winremote-mcp** (v0.4.24) is a functional reference and a security case study, as in phase 1. Its desktop tools taught five things:
  - its element detection (`EnumChildWindows`) finds nothing in Electron, Chromium, Flutter and Qt apps;
  - screenshots can be downscaled while clicks are not, so clicks land in the wrong place;
  - one tool can hold the desktop lock indefinitely;
  - it disables pyautogui's emergency stop;
  - its "read-only" Tier 1 treats screen capture and clipboard reading as harmless.
- **agent-sh/computer-use-linux** (Rust, MIT) is reviewed in `docs/computer-use-linux-review.pdf` as a strong Linux engine (AT-SPI, Wayland portals, compositor backends) that has no authorization of its own.

## Principles

Phase 1's principles hold unchanged: AND-combined scopes, nothing gained by default, no shell, no elevation, fail closed. In addition:

1. **Acting on the desktop is executing.** Every input tool needs `desktop:act` **and** `computer:execute`. Keyboard input can start any program, so it is never available to a caller who could not run a command.
2. **Seeing the screen is a separate permission from listing windows.** `desktop:observe` (window titles) is in `LEGACY_SCOPES`, so every existing grant holds it. Screen content (pixels, recognized text, accessibility trees) gets a new scope, `desktop:capture`, that no existing grant has.
3. **Semantic first, coordinates second.** The agent addresses UI elements by the platform accessibility API (UI Automation on Windows, AT-SPI on Linux), which also covers Electron and Chromium. Coordinates are the fallback, and are bound to the screenshot they came from.
4. **The person at the computer stays in charge.**
   - Any desktop activity shows a visible indicator.
   - A local hotkey stops it.
   - The screen can be locked remotely; nothing can unlock it.
   - Input is refused while the screen is locked or the secure desktop is showing (UAC, sign-in).
5. **Owner-configured sensitive windows are never seen or touched.** Windows matching the owner's patterns (a password manager, a banking site) are blanked in captures, left out of trees and text, and refuse input.
6. **One desktop operation at a time, for a bounded time.** A per-device desktop lock serializes calls; no call holds it longer than its deadline.
7. **No unattended capture.** Nothing is captured except to answer a call: no recording, streaming or background sampling.

## Scope model

Two new scopes, added to `ALL_SCOPES` with their first tools, never to `LEGACY_SCOPES`:

| Scope | Consent-screen description |
|---|---|
| `desktop:capture` | See what is on the screen: screenshots, on-screen text and window contents. **Includes anything open, such as messages, documents and passwords being typed** |
| `desktop:act` | Control the mouse and keyboard and switch windows. **As powerful as running commands**, and needs "Run commands" too |

`desktop:act` was already reserved by the phase 1 design (principle 4, scope table). `desktop:capture` is new here, for the reason in principle 2. `desktop:observe` keeps its current meaning: window titles and ids only.

## Authorization matrix

| Operation | Tool | Required scopes (all) |
|---|---|---|
| Describe the desktop session (interactive or not, locked, console or RDP, X11 or Wayland, which backends work) | `get_desktop_session` | `desktop:observe` |
| List windows (implemented) | `list_windows` | `desktop:observe` |
| Screenshot of one monitor or one window | `capture_screen` | `desktop:capture` |
| On-screen text (OCR) of a monitor or window | `read_screen_text` | `desktop:capture` |
| Accessibility tree of a window, with element ids | `get_ui_elements` | `desktop:capture` |
| Click, double-click, right-click (element id or screenshot coordinates) | `click` | `desktop:act` + `computer:execute` |
| Type text | `type_text` | `desktop:act` + `computer:execute` |
| Press a key combination | `press_keys` | `desktop:act` + `computer:execute` |
| Scroll | `scroll` | `desktop:act` + `computer:execute` |
| Invoke an element's accessibility action (press, toggle, select, set value) | `invoke_element` | `desktop:act` + `computer:execute` |
| Focus, minimize, restore a window | `focus_window` | `desktop:act` + `computer:execute` |
| Lock the screen | `lock_screen` | `desktop:observe` |

`lock_screen` needs only `desktop:observe` because it can only take access away. Locking is never paired with unlocking: no tool unlocks a screen or types into a sign-in prompt.

## Host policy

Everything defaults to off. The section sits beside `admin:` in `agent.yaml` / `computer.yaml`:

```yaml
desktop:
  observe: true                 # existing: list_windows; also get_desktop_session, lock_screen
  capture: false                # capture_screen, read_screen_text, get_ui_elements
  act: false                    # input tools; also needs capture (an agent must see what it acts on)
  approval: per_session         # act only: off | per_session | per_call (milestone 2.5)
  sensitive_windows:            # never captured, read or acted on; matched on process name or title
    - process: KeePassXC
    - process: 1Password
    - title_contains: "Online Banking"
  indicator: true               # show the on-screen indicator while capture or act is in use (cannot be turned off while act is on)
  stop_hotkey: ctrl+alt+shift+s # the person at the computer ends all desktop activity
  max_capture_pixels: 3686400   # e.g. 2560x1440 after scaling
  max_text_chars: 20000
```

- `act: true` without `capture: true` is a configuration error. An agent acting blind cannot be checked against what it saw.
- `sensitive_windows` is add-only over a built-in list: system credential prompts, ContextBridge's own dashboard and consent pages, and the Windows secure desktop, which cannot be captured anyway.

## Coordinates and screenshots

1. **Bound coordinates.** `capture_screen` returns an opaque `capture_id`, the image, and the image-to-screen scale and monitor origin. `click` and `scroll` by coordinates take a `capture_id` plus image coordinates; the agent maps them to screen coordinates itself.
2. **Stale captures are refused.** A capture is too old after a set age (default 30 s), or when the target window has moved, resized or closed since it was taken. The caller re-captures.
3. **DPI.** The agent declares per-monitor DPI awareness on Windows, so captures and input use physical pixels. Scale and origin are reported per monitor.
4. **Element ids.** Element ids from `get_ui_elements` are scoped to the window and capture they came from. An id from another window, or a window that has since changed, is refused rather than guessed.
5. **Sensitive windows.** A sensitive window's region is filled before the image is encoded, never after. Text and trees leave it out entirely, and coordinates that fall inside it refuse input.

## Platform mapping

| Capability | Windows | Linux |
|---|---|---|
| Session | `WTSQuerySessionInformation`, `OpenInputDesktop` (secure desktop detection), lock state | `XDG_SESSION_TYPE`, `loginctl show-session`, compositor detection |
| Capture | GDI `BitBlt` via ctypes (decided; see below) | X11: XGetImage via xlib; Wayland: screenshot portal / compositor API (engine choice below) |
| OCR | `Windows.Media.Ocr` (built in, no download) | Tesseract if installed, otherwise not offered |
| Accessibility | UI Automation (dependency choice below) | AT-SPI over D-Bus |
| Input | `SendInput` via ctypes | X11: XTest; Wayland: RemoteDesktop portal or `ydotool` (engine choice below) |
| Lock | `LockWorkStation` | `loginctl lock-session` |
| Indicator | Topmost click-through window | Tray/notification or overlay, compositor-dependent |

**Windows capture: GDI `BitBlt` (decided).** It needs no new dependency and runs in-process through `ctypes`, like phase 1's native calls.

- **How a capture is taken:**
  - Copy from the screen device context (`GetDC(NULL)`) into a compatible bitmap, with `SRCCOPY | CAPTUREBLT` so layered windows are included.
  - Read the pixels with `GetDIBits` as 32-bit top-down rows.
  - Encode as PNG with the standard library (`zlib`); Pillow, already installed through `reportlab`, may be used for JPEG and scaling.
  - Every GDI handle is released in a `finally` block.
- **Monitors.** Monitor bounds come from `EnumDisplayMonitors` and `GetMonitorInfoW`, in virtual-screen coordinates, which can be negative left of or above the primary monitor. The process is per-monitor DPI aware, so the bitmap holds physical pixels. Scale and origin are returned per capture (see "Coordinates and screenshots").
- **One window.** A window is captured as the window's on-screen rectangle cropped from a screen capture, not by rendering the window itself. The image therefore shows exactly what the person sees, including anything covering the window. Redaction is applied to that image, so a sensitive window overlapping the target is blanked too.
- **Known limits, reported rather than worked around:**
  - Capture works only in the interactive desktop session the agent runs in (Thanatos's agent starts at logon); a service session cannot capture.
  - The lock screen and the secure desktop come back black, and input is refused there anyway.
  - Copy-protected video, and some full-screen exclusive-mode games, come back black.

  A capture that is entirely black, or a call made while the session is locked, returns `capture_unavailable` with the reason instead of an image.
- **Not used:** `PrintWindow`, which renders hidden or covered windows the person cannot see. Also not used: Desktop Duplication and Windows.Graphics.Capture. Adopting any of them is a design change, not an implementation detail.

Two engine questions need the owner's decision (see Open questions 3 and 4):

- **Windows UI Automation.** Its COM interface is impractical through raw ctypes. Options:
  - `comtypes`, pure Python, offered as an optional extra;
  - a small bundled .NET helper;
  - coordinates and OCR only at first.
- **Linux.** Options:
  - bundle computer-use-linux as a locally supervised stdio subprocess behind ContextBridge's own typed tools, so authorization, redaction, coordinates and audit stay in ContextBridge;
  - build natively in Python (python-xlib, AT-SPI via `gi`) and support X11 only at first.

**Federated desktop servers.** The README's agent-desktop federation example maps its tools to `desktop:observe`. Federation keeps a single configured scope per tool and bypasses this design's sensitive-window redaction, coordinate binding and indicator. Once phase 2's native tools exist, the docs will:

- recommend them over federating a desktop-control server;
- warn that a federated screenshot tool should map to `desktop:capture`, and an input tool to `computer:execute` at least.

## Human interruption, approval and indicator

- **Indicator.** While a capture or input call runs, an always-on-top marker shows on the target monitor. While `act` is enabled it cannot be turned off.
- **Stop hotkey.** It ends the running desktop call and refuses further desktop calls for a cool-down (default 5 minutes). The refusal names the reason.
- **Approval** (milestone 2.5), owner-selected:
  - `off`: host policy alone gates input.
  - `per_session`: the first input call opens a prompt on the computer: "Allow <client> to control this computer for 15 minutes?"
  - `per_call`: each input call shows what it will do and waits for a click.

  An unanswered prompt times out as a refusal, and approval prompts are themselves sensitive windows. When nobody is at the computer, the prompt refuses; ContextBridge never treats silence as consent.
- **Lock and secure desktop.** Input is refused while the session is locked, the secure desktop (UAC, Ctrl+Alt+Del) is showing, or a ContextBridge approval prompt is open.

## Limits, cancellation and audit

| Limit | Value |
|---|---|
| Capture size | `max_capture_pixels`, downscaled to fit; JPEG or PNG; ≤ 2 MB per image |
| Text | `max_text_chars` per call; element trees capped at 2,000 elements, depth 30 |
| `type_text` | ≤ 2,000 characters per call; non-ASCII typed by Unicode input (Windows `KEYEVENTF_UNICODE`), never dropped |
| `press_keys` | one combination per call, from a validated key vocabulary |
| Desktop lock | one desktop call at a time per device; each call's deadline bounds how long it holds the lock |

- **Cancellation.** Phase 1's outcomes apply to input. An input call cancelled before any event is sent is `cancelled`; one with some events sent is `indeterminate`, with the count sent. Input is sent in small batches so a cancel stops it promptly. (Caller-initiated cancellation still depends on the gateway-to-agent cancel channel tracked in #98.)
- **Audit.** Each call records its target (window title bounded to 256 characters, element role and name, capture id) and its outcome. `type_text` content is recorded only as length and SHA-256, never as text. Images and recognized text are never written to the audit log.

## Milestones

| | Milestone | Depends on |
|---|---|---|
| 2.2 | `get_desktop_session` and `lock_screen`; a read-only readiness report (`contextbridge-doctor desktop`) on each target machine | — |
| 2.3 | `desktop:capture`: `capture_screen`, `read_screen_text`, `get_ui_elements`; sensitive-window redaction; capture ids | 2.2 |
| 2.4 | `desktop:act`: input tools bound to capture ids and element ids; indicator; stop hotkey; locked and secure-desktop refusal; desktop lock | 2.3 |
| 2.5 | Approval prompts; per-session and per-call modes; cross-host acceptance tests | 2.4 |

Each milestone is a separate PR with its own approval, as in phase 1. Milestone 2.2 changes nothing on screen except a lock the caller asks for, so it is the safe first step. Its readiness report also answers which Linux path Friday can use.

## Acceptance criteria

1. With the host policy absent, no capture or input tool is advertised or callable, for any caller.
2. `desktop:capture` and `desktop:act` are not in `LEGACY_SCOPES` and are never granted by default. An existing grant holding `desktop:observe` cannot capture.
3. Every input tool is denied with `desktop:act` alone, and with `computer:execute` alone, at the gateway and again by the device with the gateway bypassed.
4. `act: true` without `capture: true` fails to load.
5. A sensitive window is blank in every capture (checked by pixel), absent from every text and tree result, and refuses input by element id and by coordinates inside it. No setting removes a built-in entry.
6. Coordinates are mapped through the capture's scale and origin: a click at image (x, y) on a downscaled multi-monitor capture lands on the right physical pixel. A stale capture id, or one from a moved or closed window, is refused.
7. Input is refused while the session is locked or the secure desktop is showing, and while an approval prompt is open.
8. The stop hotkey ends a running input call within 250 ms and refuses desktop calls for the cool-down.
9. An unanswered or dismissed approval prompt is a refusal. No path treats a timeout as approval.
10. Two concurrent desktop calls to one device are serialized; a call never holds the desktop lock past its deadline.
11. `type_text` content never appears in either audit log; its length and hash do.
12. Non-ASCII text typed by `type_text` arrives intact (tested with a non-Latin script).
13. `lock_screen` works with `desktop:observe` alone; no tool unlocks a session or types into a sign-in prompt.
14. Capture and text sizes are bounded and marked when truncated.
15. On Windows, a capture of a window covered by another window shows the covering window, not the hidden content; a capture while the session is locked returns `capture_unavailable`.
16. CI covers the platform-independent rules (scope matrix, coordinate mapping, redaction geometry, policy validation) on Ubuntu and Windows. Real capture and input run in a Windows CI job with an interactive desktop where available, and are otherwise listed as manual acceptance steps.

## Out of scope for phase 2

- Screen recording, streaming or video, and unattended background capture.
- Reading or writing the clipboard. If wanted later, that is a separate scope; copied passwords are the reason.
- Camera, microphone and audio (`media:discover` stays inventory only).
- Unlocking a session, entering credentials, and interacting with the secure desktop.
- Remote desktop replacement (continuous control like RDP or VNC).
- Reconnecting a disconnected RDP session to the console (`tscon`). It needs administrator rights, which the agent does not hold (phase 1 principle 7). It could be proposed later as an owner-run action.

## Open questions

1. **`desktop:capture` as a new scope** (recommended, principle 2), or reuse `desktop:observe`? Reuse would silently give every existing grant screenshot access.
2. **Input needs `desktop:act` AND `computer:execute`** (recommended, principle 1), or `desktop:act` alone with a strong consent warning?
3. **Windows UI Automation:** `comtypes` as an optional extra (recommended: pure Python, maintained), a bundled .NET helper, or coordinates and OCR only at first?
4. **Linux engine:** bundle computer-use-linux behind ContextBridge's typed tools (recommended in its review for Wayland and compositor coverage), or native Python and X11 only at first? Milestone 2.2's readiness report on Friday should come first either way.
5. **Default approval mode for input:** `per_session` (recommended), `per_call`, or `off`?
6. **First target machine:** Thanatos (Windows; the agent already runs in the interactive session at logon), Friday (Linux; session type unknown), or both together?
