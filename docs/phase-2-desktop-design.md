# Phase 2 — Desktop interaction (design)

Status: **design for review, revision 5** (Windows capture decided: GDI `BitBlt`; two access levels with separate permissions; locking the screen has its own scope, `desktop:lock`; human authorization with AI disclosure, and owner-accepted Advanced Authorization modes; the limits of an on-screen prompt stated). This document sets the design and acceptance criteria only. Implementation, permission changes, agent upgrades and deployment each need separate approval. It expands [`phase-2-desktop-plan.md`](phase-2-desktop-plan.md), whose milestone 1 (`list_windows` under `desktop:observe`) is implemented.

## Goal

Let an AI client see a computer's screen and operate its desktop (read text, click, type, switch windows) when the device's owner allows it, on Windows and Linux. Every request is authorized at the gateway and again on the device, audited, bounded, and interruptible by the person at the computer.

Access comes at two levels, each with its own permissions:

- **Chosen applications.** The client sees and operates only the applications the device's owner listed, for example Excel and Notepad. Everything else on the screen is hidden from it and out of its reach.
- **The whole desktop.** The client sees the full screen and can use the taskbar, the Start menu, the file manager and any application.

The application level is the default and the recommended starting point. The whole desktop is a separate, additional grant.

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

1. **Acting on the desktop is executing.** Every input call needs `computer:execute` as well as its input scope (`desktop:app_act`, plus `desktop:act` for the whole desktop). Keyboard input can start programs, even inside many ordinary applications, so it is never available to a caller who could not run a command.
2. **Seeing the screen is a separate permission from listing windows.** `desktop:observe` (window titles) is in `LEGACY_SCOPES`, so every existing grant holds it. Screen content (pixels, recognized text, accessibility trees) gets new scopes that no existing grant has: `desktop:app_capture` for the chosen applications, plus `desktop:capture` for the whole desktop.
3. **Semantic first, coordinates second.** The agent addresses UI elements by the platform accessibility API (UI Automation on Windows, AT-SPI on Linux), which also covers Electron and Chromium. Coordinates are the fallback, and are bound to the screenshot they came from.
4. **The person at the computer stays in charge.**
   - Any desktop activity shows a visible indicator.
   - A local hotkey stops it.
   - The screen can be locked remotely; nothing can unlock it.
   - Input is refused while the screen is locked or the secure desktop is showing (UAC, sign-in).
5. **Owner-configured sensitive windows are never seen or touched.** Windows matching the owner's patterns (a password manager, a banking site) are blanked in captures, left out of trees and text, and refuse input.
6. **One desktop operation at a time, for a bounded time.** A per-device desktop lock serializes calls; no call holds it longer than its deadline.
7. **No unattended capture.** Nothing is captured except to answer a call: no recording, streaming or background sampling. The owner has since accepted one exception: a live view of the whole desktop, and control of it, each with its own scope and prompt ([`webrtc-desktop-design.md`](webrtc-desktop-design.md), Q1).
8. **Two levels, separate permissions.** Application-level access is confined to the owner's chosen applications by the device itself, not by the client's good behaviour. Whole-desktop access needs its own scopes in addition to the application-level ones, so a client's grant alone shows which level it has.
9. **Human authorization is mandatory, and the human is told it is an AI.** Permissions say what a client *may* be allowed. A human must also authorize the access itself, in one of two ways:
   - **Per request**, the default. The person at the computer sees a prompt saying an AI assistant is asking to view or control the computer, and clicks to agree. This mirrors remote-support tools (Quick Assist, TeamViewer), except that the prompt says plainly the "technician" is an AI, because the person may not know.
   - **Standing authorization.** The owner waives repeated prompts for named AI clients and devices through Advanced Authorization (see below). That needs an authenticated human, in the protected owner dashboard, to read a warning and explicitly accept it.

   An AI client can never grant, extend or modify its own authorization, or answer its own prompt. An authorization covers what was shown (view or control, which level and applications, how long) and nothing more.

## Scope model

Six new scopes, added to `ALL_SCOPES` with their first tools, never to `LEGACY_SCOPES`:

| Scope | Level | Consent-screen description |
|---|---|---|
| `desktop:app_capture` | chosen applications | See the windows of the applications this device's owner has chosen, and nothing else on the screen |
| `desktop:app_act` | chosen applications | Use the mouse and keyboard in the applications this device's owner has chosen. **Some applications can run programs**, so this needs "Run commands" too |
| `desktop:capture` | whole desktop | See everything on the screen. **Includes anything open, such as messages, documents and passwords being typed**. Needs the application-level permission too |
| `desktop:act` | whole desktop | Control the mouse and keyboard anywhere on the desktop, including the taskbar, Start menu and every application. **As powerful as running commands**. Needs "Run commands" and the application-level permission too |
| `desktop:consent_request` | — | Ask the person at the computer for desktop access (shows a prompt on their screen) |
| `desktop:lock` | — | Lock the computer's screen |

- **`desktop:consent_request`** lets the owner decide which AI clients may put a prompt on someone's screen at all, separately from what those clients could be granted.
- **`desktop:lock`** replaces milestone 2.2's use of `desktop:observe` for `lock_screen`. Every existing grant holds `desktop:observe`, so under 2.2 any client the owner had approved before could lock the screen. That broke "nothing gained by default". Locking also needs the host's `desktop.observe: true` and `desktop:lock` in the device's own `scopes`, which is never granted by default. Done in Deep-Sixed/ContextBridge-Computer-Engine#143.

- **Whole-desktop access adds to application access; it doesn't replace it.** A whole-desktop call needs the application-level scope and the desktop scope, so every client using a desktop tool holds the application-level scope. The consent screen shows the whole desktop as an extra tick.
- **Existing scopes.** `desktop:act` was already reserved by the phase 1 design (principle 4, scope table). The other three are new here, for the reason in principle 2. `desktop:observe` keeps its current meaning: window titles and ids only.

## Authorization matrix

Every capture and input tool takes a `level` argument, `application` (the default) or `desktop`. The required scopes depend on it, using the argument-dependent mechanism phase 1 built for `read_logs` (`log` = `security`):

- The value is normalized (case and surrounding space ignored).
- Any other value is denied.
- The tool is listed to a caller holding its application-level scopes, and its schema is the same for every caller.
- A `desktop` call without the desktop scope is refused at the gateway with the missing scope named, and again by the device.

| Operation | Tool | `level: application` (all of) | `level: desktop` (all of) |
|---|---|---|---|
| Describe the desktop session (interactive or not, locked, console or RDP, X11 or Wayland, which backends work) | `get_desktop_session` | `desktop:observe` (no level) | — |
| List windows (implemented) | `list_windows` | `desktop:observe` (no level) | — |
| Screenshot of a monitor or a window | `capture_screen` | `desktop:app_capture` | `desktop:app_capture` + `desktop:capture` |
| On-screen text (OCR) of a monitor or window | `read_screen_text` | `desktop:app_capture` | `desktop:app_capture` + `desktop:capture` |
| Accessibility tree of a window, with element ids | `get_ui_elements` | `desktop:app_capture` | `desktop:app_capture` + `desktop:capture` |
| Click, double-click, right-click (element id or screenshot coordinates) | `click` | `desktop:app_act` + `computer:execute` | `desktop:app_act` + `desktop:act` + `computer:execute` |
| Type text | `type_text` | same as `click` | same as `click` |
| Press a key combination | `press_keys` | same as `click` | same as `click` |
| Scroll | `scroll` | same as `click` | same as `click` |
| Invoke an element's accessibility action (press, toggle, select, set value) | `invoke_element` | same as `click` | same as `click` |
| Focus, minimize, restore a window | `focus_window` | same as `click` | same as `click` |
| Lock the screen | `lock_screen` | `desktop:lock` (no level) | — |
| Ask the person at the computer for access (shows the consent prompt) | `request_desktop_access` | `desktop:consent_request` + the scopes of the access asked for: `desktop:app_capture` to view; also `desktop:app_act` + `computer:execute` to control | as `application`, plus `desktop:capture` (view) or `desktop:act` (control) |
| End an access session early | `end_desktop_access` | `desktop:consent_request` (no level) | — |

- **Every capture and input call also needs a live authorization:** an access session granted through `request_desktop_access`, or a standing authorization the owner accepted (see "Consent from the person at the computer" and "Advanced Authorization"). Scopes are checked first, at the gateway and on the device; the session is checked on the device. A call outside a live session, or beyond what the session covers, is refused with `consent_required`.
- **Why `lock_screen` has its own scope, `desktop:lock`:** it can only take access away, and locking is never paired with unlocking: no tool unlocks a screen or types into a sign-in prompt. But it interrupts the person at the computer, and a client allowed to read window titles could otherwise lock the screen repeatedly. So locking needs `desktop:lock`, which is not in `LEGACY_SCOPES` (changed after review of milestone 2.2). It needs no access session.
- **Why input still needs `computer:execute` at application level:** many applications can run programs (a browser that opens downloads, an office suite with macros, a code editor), so confining input to them narrows where it reaches, not how powerful it can be.

## Host policy

Everything defaults to off. The section sits beside `admin:` in `agent.yaml` / `computer.yaml`:

```yaml
desktop:
  observe: true                 # existing: list_windows; also get_desktop_session, and lock_screen with desktop:lock
  capture: off                  # off | application | desktop: the highest level capture may use
  act: off                      # off | application | desktop: the highest level input may use
  applications:                 # the chosen applications, by full executable path
    - path: C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE
    - path: C:\Windows\System32\notepad.exe
  consent:                      # how human authorization may be given on this device
    allowed_modes: [per_action, per_session]   # the device's own ceiling; add persistent / unrestricted to allow them
    prompt_timeout_seconds: 60  # an unanswered prompt is a refusal
    max_minutes: 60             # the longest session a person can grant (they pick 15, 30 or 60, up to this)
    confirm_each_action: false  # true: during a control session, each input call also shows what it will do and waits for a click
    prompt_cooldown_minutes: 10 # after Deny, the same client may not prompt again for this long
    max_prompts_per_hour: 6     # per client; if left out, the owner can change it on the dashboard
  sensitive_windows:            # never captured, read or acted on; matched on process name or title
    - process: KeePassXC
    - process: 1Password
    - title_contains: "Online Banking"
  indicator: true               # show the on-screen indicator while capture or act is in use (cannot be turned off while act is on)
  stop_hotkey: ctrl+alt+shift+s # the person at the computer ends all desktop activity
  max_capture_pixels: 3686400   # e.g. 2560x1440 after scaling
  max_text_chars: 20000
```

- **Levels.** `desktop` also allows `application`. `act` may not be higher than `capture`: an agent acting blind can't be checked against what it saw, so `act: application` with `capture: off`, or `act: desktop` with `capture: application`, is a configuration error.
- **The application list.** Application-level capture and input with an empty `applications` list are refused with that reason. Rules for listing an application:
  - Paths are absolute and compared case-insensitively on Windows, after resolving links.
  - A listed program in a folder the agent's own account can write to is a configuration error. Otherwise a client with `computer:write` could replace the program with another one.
  - **Some programs can't be listed.** Listing them would amount to whole-desktop control or a command line. Refused at application level, whatever the config says:
    - Windows: `explorer.exe` (the desktop, taskbar and file manager), `cmd.exe`, `powershell.exe`, `pwsh.exe`, `WindowsTerminal.exe`, `conhost.exe`, `mmc.exe`, `regedit.exe`, `taskmgr.exe`, `control.exe`, `rundll32.exe`;
    - Linux: the desktop shell (for example `gnome-shell`, `plasmashell`, `cinnamon`), terminal emulators, and shells.

    Using them needs the whole-desktop level.
- `sensitive_windows` is add-only over a built-in list: system credential prompts, ContextBridge's own dashboard and consent pages, and the Windows secure desktop, which cannot be captured anyway.

## Chosen applications: how the device confines access

The device enforces application-level confinement itself, on every call, from the operating system's own record of which program owns each window:

- **Which windows belong to an application.** Its top-level windows are those owned by a process whose executable is on the list, plus the dialogs those windows own (`GetWindow(GW_OWNER)`). A window from any other process doesn't count, even one that appears on behalf of the application (an out-of-process print or credential dialog, say). Process ownership comes from:
  - Windows: `GetWindowThreadProcessId` and `QueryFullProcessImageNameW`;
  - Linux on X11: `_NET_WM_PID` and `/proc/<pid>/exe`;
  - Linux on Wayland: from the engine; see Open question 4.
- **Capture.** An application-level capture shows only the visible parts of the chosen applications' windows. Everything else is filled before encoding: the desktop, the taskbar, other windows, and any window lying on top of a chosen one. Text and element trees come only from the chosen applications' windows.
- **Input.** Before every small batch of input events (at most 16), the device checks two things, and stops the call before the batch if either fails:
  - the foreground window belongs to a chosen application;
  - for clicks and scrolls, the target point lies in a visible part of a chosen application's window (`WindowFromPoint`, then its root owner).

  It also watches for foreground changes (`SetWinEventHook(EVENT_SYSTEM_FOREGROUND)` on Windows) and stops the call as soon as focus leaves a chosen application. A stopped call reports `indeterminate` with the number of events sent.
- **Keys that leave the application** are refused at application level: any combination with the Windows key, `Alt+Tab`, `Alt+Esc`, `Ctrl+Esc` and `Ctrl+Shift+Esc`. `focus_window` at application level accepts only a chosen application's window. There is no tool that starts an application: the person at the computer opens it.
- **Remaining risk, stated plainly.** Another window can take focus in the instant between the device's check and an input event being delivered, for example a pop-up or a notification. Small batches, the re-check and the foreground watch keep this to at most one batch, but no user-mode check can close the gap entirely. The docs say so, and recommend `consent.confirm_each_action` for machines where that matters.

## Coordinates and screenshots

1. **Bound coordinates.** `capture_screen` returns an opaque `capture_id`, the image, and the image-to-screen scale and monitor origin. `click` and `scroll` by coordinates take a `capture_id` plus image coordinates; the agent maps them to screen coordinates itself.
2. **Stale captures are refused.** A capture is too old after a set age (default 30 s), or when the target window has moved, resized or closed since it was taken. The caller re-captures.
3. **DPI.** The agent declares per-monitor DPI awareness on Windows, so captures and input use physical pixels. Scale and origin are reported per monitor.
4. **Element ids.** Element ids from `get_ui_elements` are scoped to the window and capture they came from. An id from another window, or a window that has since changed, is refused rather than guessed.
5. **Sensitive windows.** A sensitive window's region is filled before the image is encoded, never after. Text and trees leave it out entirely, and coordinates that fall inside it refuse input. This applies at both levels. At application level it also covers a chosen application's own window if it matches a sensitive pattern.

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

## Consent from the person at the computer

Scopes and host policy decide what a client *may* ask for. The person at the computer decides whether it actually happens, each time. Like a remote-support session (Quick Assist, TeamViewer), access starts with a request that a human at the machine must accept. Unlike those tools, the requester is an AI, and the person may not know it.

**The request.** The client calls `request_desktop_access` with:
- `mode`: `view` or `control`;
- `level`: `application` or `desktop`;
- `minutes`: 15, 30 or 60, no more than `consent.max_minutes`;
- `reason`: up to 200 characters, plain text.

The call returns `granted` (with an access id and its expiry), `view_only` (the person allowed viewing but not control), `denied`, or `no_one_answered`.

**The prompt.** It opens on the computer's screen, in front of everything, and says:

> **An AI assistant is asking to [see your screen | control your mouse and keyboard].**
>
> This is an AI system, not a person, connected through ContextBridge on behalf of **<device owner>**. The client calls itself "**<client name>**".
>
> It will be able to: [see only **Excel, Notepad** | see everything on your screen] [and type and click in them | and type and click anywhere], for **15 minutes**.
>
> The AI's reason (written by the AI): "<reason>"
>
> You can stop it at any time with **Ctrl+Alt+Shift+S** or the Stop button on the banner.
>
> [ Deny ] [ Allow viewing only ] [ Allow control ]

- **It always says "AI".** The wording "AI assistant" and "not a person" is fixed. The client's name appears only in quotes, after "calls itself", so a client named "Help Desk Technician" can't pass as a human.
- **The reason is shown, not trusted.** It is the AI's own text, bounded to 200 characters, stripped of control characters, and labelled as written by the AI.
- **Only what can be granted is offered.** For a view request, the "control" button is absent. "Deny" is focused by default, and Enter alone does nothing: a deliberate click or Tab-and-Space is needed.
- **The AI cannot answer its own prompt.** While a prompt is open:
  - every ContextBridge input tool is refused, and the prompt is a sensitive window, never captured;
  - only physical input can allow: on Windows, a click on Allow counts only if `GetCurrentInputMessageSource` reports hardware, not injected input; on Linux X11, events from the XTEST virtual device are ignored. Refusing is always safe, so Deny, "Don't ask again today" and closing the prompt accept any input. Remote-control programs inject their clicks, so a person using one can refuse but not allow, and the prompt tells them why.
- **Nobody there means no.** Each of these is a refusal, never consent:
  - no answer within `prompt_timeout_seconds`;
  - a locked session;
  - the secure desktop showing;
  - no interactive session at all.
- **Prompts can't be used to nag.** After a Deny, the same client may not prompt again for `prompt_cooldown_minutes`, and no client may prompt more than `max_prompts_per_hour` times. The prompt also offers "Don't ask again today" for that client. Refused requests return `prompt_limited`.
- **The prompt can be waived only by the owner,** through Advanced Authorization (below). No device setting, tool or client can waive it.

**The session.** A granted session is bound to:
- the device, and the operating-system session it was granted in (a different signed-in user, or a reconnect into another session, does not inherit it);
- the client (OAuth client or token);
- the mode and level;
- the chosen applications at that moment;
- its expiry.

While it is live:
- **Banner.** A banner stays on screen naming the AI client, the mode and the time left, with a Stop button, and the stop hotkey works as before.
- **Ending it.** These end the session at once: Stop, the hotkey, locking the screen, signing out, `end_desktop_access`, the client's grant being revoked, or the gateway connection dropping. A running input call stops at its next batch, not at its next call.
- **Expiry.** When it expires, the next call needs a new prompt.
- **Changes need a new prompt.** Any wider ask needs a new prompt: control after view, desktop after application, or more time.
- **Per-action confirmation.** With `consent.confirm_each_action: true`, each input call in a control session also shows a small "The AI wants to: type 42 characters into Excel — Allow / Stop" confirmation.

**Who answers.** The prompt can't tell who is sitting at the computer, only that someone with physical access clicked. That is the same standard as Quick Assist. The audit log records what can be known:
- the signed-in user of the session;
- the decision and the button pressed;
- the mode, level, applications and duration granted;
- the client.

### Who can end access, and who can restore it

**A person's authorization grants access. An AI or a person can give it up. Only a person's authorization can restore it.** (Owner's decision, 2026-12-31.) This holds for every assistant alike, whichever company makes it.

An AI should end its own session, with `end_desktop_access`, as soon as one of these is true. It names which as `reason`:

| `reason` | When |
|---|---|
| `task_complete` | The assigned task is done |
| `no_longer_needed` | It can go on without the desktop |
| `sensitive_information` | It came across something it should not see |
| `cannot_continue_safely` | It can't go on safely |
| `user_request` | The user asked it to disconnect |

- **Only its own.** A session belongs to one client's grant. Another client's call ends nothing and answers `ended: false`.
- **Without approval, and always possible.** It needs only `desktop:consent_request`, which every client that could ask for access holds. An unknown `reason` is logged as `unspecified`; it never keeps the session open.
- **At once, for viewing and control.** The gateway drops its live view first, so nothing more is given out even if the device can't be reached. Then the device ends the session: capture stops, and a running action stops at its next step and lets go.
- **Coming back needs a new authorization.** Nothing is remembered from the ended session. Giving access back starts no cooldown, unlike Deny and Stop, so leaving early costs an assistant nothing. (Under Advanced Authorization, not built yet, the owner's standing authorization is that authorization.)
- **On the record.** The device's `desktop_access_ended` entry holds when, which client (its key and what it calls itself), `reason: client` and the AI's own reason as `why`.
- **What it can't do.** Ending access doesn't undo what the AI has already seen. Whether an AI leaves when it should is up to the AI; the time limit, the banner and Stop don't depend on it.

### What the on-screen prompt can and cannot guarantee

Stated plainly, because this design requires `computer:execute` for any input (principle 1): **any program running as the signed-in user can answer a prompt that runs as that same user.** A client that can run commands could therefore approve its own request without ContextBridge's input tools:
- by pressing "Allow" through the accessibility interface (UI Automation `Invoke`);
- by sending the button a message (`BM_CLICK`);
- or, on X11, by injecting input from an ordinary client, since X11 isolates nothing.

The hardware-input check and the XTEST filter stop the obvious route, not these.

So the on-screen prompt, as specified above, guarantees disclosure and consent from a client that uses ContextBridge as designed. It is **not** a security boundary against a client trying to bypass it. Two ways to make it one, for the owner to choose (Open question 8):

| | How | Boundary | Cost |
|---|---|---|---|
| **A. Consent service** (Windows) | An owner-installed ContextBridge consent service runs as SYSTEM and shows the prompt on the secure desktop, the way UAC's `consent.exe` does | Real on Windows: user-level code, including anything the AI runs, cannot reach it | One-time admin install. The agent itself still does not elevate. A new privileged component to build and review |
| **B. Owner approval off the device** | The request is approved in the owner dashboard (passphrase and authenticator code) or by a push to the owner's phone, not on the controlled computer | Real on every platform: nothing on the device can reach the gateway's approval record | The owner approves, not the person at the computer, so the on-screen prompt is kept for disclosure |

Advanced Authorization (below) is approval of type B. Until A or B is in place for a request, the docs describe the on-screen prompt as disclosure and consent, not enforcement.

## Advanced Authorization

Under **Advanced Settings → Desktop Authorization** in the owner dashboard, the owner chooses how often a human must authorize desktop access. This follows the permission modes of AI coding agents such as Claude Code and Codex: the human deliberately relaxes the checks, and the AI never can.

| Mode | Behavior | How it is enabled |
|---|---|---|
| **Per action** | Every input action needs a click on the computer (viewing still needs a per-session prompt) | Dashboard, no acknowledgment needed |
| **Per session** (default) | One prompt on the computer per time-limited session | Default |
| **Persistent** | Named AI clients may start sessions on named devices without a prompt, within the limits below, while the authorization lasts | Dashboard, with the acknowledgment |
| **Unrestricted** | Named AI clients may view and operate named devices without a prompt, including while nobody is at the computer | Dashboard, with the stronger acknowledgment |

**The acknowledgment.** Enabling Persistent or Unrestricted shows a dialog in the dashboard that must be read and accepted. For Unrestricted:

> **Advanced Desktop Authorization**
> **Warning:** you are reducing the security restrictions for AI-controlled desktop access.
> By enabling Unrestricted Authorization, you acknowledge that the authorized AI assistants may:
> - view your desktop without asking again;
> - operate your mouse and keyboard;
> - use applications within their assigned permissions;
> - do all of this while you are away.
>
> Individual actions may happen without human confirmation, and AI systems can make mistakes. Your device policies, application restrictions and assigned permissions stay in effect.
>
> ☐ I understand the capabilities and the security risks.
> ☐ I explicitly authorize this access.
>
> [ Cancel ] [ Accept and Enable ]

Both boxes must be ticked. "Accept and Enable" also asks for the authenticator code again, like other dashboard changes.

**What an authorization names.** Each standing authorization records exactly what it covers:

| Setting | Options |
|---|---|
| AI clients | individual client identities (each OAuth client or token), never "all clients" |
| Devices | individually selected devices |
| Access | view or control; chosen applications or the whole desktop |
| Unattended operation | allowed or not (Unrestricted only) |
| Expiration | 24 hours, 7 days or 30 days. "Until revoked" is offered only for Persistent and is an open question for Unrestricted (Open question 9) |

**What no mode turns off:**
- the activity indicator, the emergency stop hotkey and its banner's Stop button;
- audit logging, including of the authorization itself;
- immediate revocation, which also stops running operations at their next batch;
- sensitive-window protection, application confinement, scopes and the device's host policy;
- the rule that input is refused on a locked screen or the secure desktop. Unattended means an unlocked computer with nobody at it, never unlocking one.

**Security requirements:**
- **Who can change it.** Only an authenticated human using the owner dashboard (passphrase and authenticator code) can create, change or revoke an authorization. No MCP tool, agent call or client can, and no ContextBridge tool can write the gateway's authorization store.
- **Where it is kept.** Authorizations live on the gateway and are sent with each desktop call. The device also requires the mode in its own `consent.allowed_modes` (off for Persistent and Unrestricted by default), so a gateway alone cannot enable unattended control of a computer.
- **What is recorded.** Each acceptance records who accepted (the dashboard session), when, the exact acknowledgment text shown (its hash), and everything the authorization names. Later changes and revocations are recorded too.
- **The protected store.** The gateway's own machine is a device too. A client with `computer:execute` or `computer:write` on the gateway's host could change its files, so the dashboard docs say so, and recommend not granting those scopes on the gateway host to any client that also holds desktop scopes.

**Two ways ContextBridge is used.** The modes serve both:
- **Commercial technical support:** per-session prompts. The customer approves the AI technician each time.
- **Personal AI infrastructure:** the owner sets standing authorization for their own trusted agents to do unattended work on their own machines.

## Human interruption and indicator

- **Indicator.** While a capture or input call runs, an always-on-top marker shows on the target monitor. While `act` is enabled it cannot be turned off.
- **Stop hotkey.** It ends the running desktop call and refuses further desktop calls for a cool-down (default 5 minutes). The refusal names the reason.
- **Consent** comes first. See "Consent from the person at the computer": every capture and input call needs a live access session the person granted.
- **Lock and secure desktop.** Input is refused while the session is locked, the secure desktop (UAC, Ctrl+Alt+Del) is showing, or a ContextBridge consent prompt is open. Locking ends any access session.

## Limits, cancellation and audit

| Limit | Value |
|---|---|
| Capture size | `max_capture_pixels`, downscaled to fit; JPEG or PNG; ≤ 2 MB per image |
| Text | `max_text_chars` per call; element trees capped at 2,000 elements, depth 30 |
| `type_text` | ≤ 2,000 characters per call; non-ASCII typed by Unicode input (Windows `KEYEVENTF_UNICODE`), never dropped |
| `press_keys` | one combination per call, from a validated key vocabulary |
| Desktop lock | one desktop call at a time per device; each call's deadline bounds how long it holds the lock |

- **Cancellation.** Phase 1's outcomes apply to input. An input call cancelled before any event is sent is `cancelled`; one with some events sent is `indeterminate`, with the count sent. Input is sent in small batches so a cancel stops it promptly. (Caller-initiated cancellation still depends on the gateway-to-agent cancel channel tracked in #98.)
- **Audit.** Each call records its level, its target (application path, window title bounded to 256 characters, element role and name, capture id) and its outcome. `type_text` content is recorded only as length and SHA-256, never as text. Images and recognized text are never written to the audit log.

## Milestones

| | Milestone | Depends on |
|---|---|---|
| 2.2 | `get_desktop_session` and `lock_screen`; a read-only readiness report (`contextbridge-doctor desktop`) on each target machine | — |
| 2.3 | Consent for viewing (`request_desktop_access` with `mode: view`, the AI-disclosure prompt, banner, `end_desktop_access`), then application-level capture (`desktop:app_capture`): `capture_screen`, `read_screen_text`, `get_ui_elements` confined to the chosen applications; sensitive-window redaction; capture ids | 2.2 |
| 2.4 | Consent for control (`mode: control`), then application-level input (`desktop:app_act`): input tools bound to capture ids and element ids; foreground confinement; indicator; stop hotkey; locked and secure-desktop refusal; desktop lock | 2.3 |
| 2.5 | Per-action confirmation (`consent.confirm_each_action`); Advanced Authorization (dashboard modes, acknowledgment, standing authorizations, device ceiling); cross-host acceptance tests | 2.4 |
| 2.6 | Whole-desktop level (`desktop:capture`, `desktop:act`), on top of everything above | 2.5 |

- **One PR per milestone,** each with its own approval, as in phase 1.
- **2.2 is the safe first step.** It changes nothing on screen except a lock the caller asks for, and its readiness report also answers which Linux path Friday can use.
- **Consent for viewing is the next milestone, 2.3c, ahead of 2.3b** (owner's decision, December 2026). Revision 5 meant the prompt to ship with the first capture, but `capture_screen` (2.3a) was merged first, so today it is controlled by scope and host policy alone, without the person's authorization. 2.3b, which adds more ways to read the screen, waits for 2.3c.
  - 2.3c covers `request_desktop_access` with `mode: view`, the AI-disclosure prompt, the banner with Stop, `end_desktop_access`, the prompt limits, and the `desktop:consent_request` scope. Windows comes first, because `capture_screen` is Windows-only.
  - From 2.3c, `capture_screen` is refused with `consent_required` outside a live access session. This changes a shipped tool: a client that captures today will have to ask first.
  - Control, per-action confirmation and Advanced Authorization stay in 2.4 and 2.5.
- **Whole-desktop access comes last** (2.6), after confinement, interruption and consent are proven at application level.

### Milestone 2.2 implementation notes

Implemented for Thanatos (Windows) first; Linux reports its session but cannot lock yet.

- **Tools.** Both need the host's `desktop.observe: true`. `get_desktop_session` needs `desktop:observe`, like `list_windows`; it is a new tool needing only a legacy scope, so a device runs it only for a gateway that sends the scopes it authorized (`EXPLICIT_LEGACY_SCOPE_TOOLS`). `lock_screen` needs `desktop:lock`, a scope of its own that no existing grant or device ceiling has (changed after review: it was first under `desktop:observe`).
- **Windows session state** comes from `ProcessIdToSessionId`, the window station's name (`WinSta0` and a session other than 0 means interactive), `WTSQuerySessionInformationW` (connection state, client protocol, and the lock flag from `WTSSessionInfoEx`, which is not trusted before Windows 8 because Windows 7 reports it reversed), and `OpenInputDesktop`: a desktop other than `Default`, or one the agent cannot open, means the lock screen or the secure desktop is showing. Monitors come from `EnumDisplayMonitors` and `GetDpiForMonitor`, read with the thread made per-monitor DPI aware (V2) for the call (milestone 2.3), so sizes are physical pixels when `dpi_aware` is true. The awareness is set per thread and restored afterwards, never for the whole agent process.
- **Linux session state** comes from the environment (`XDG_SESSION_TYPE`, `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_CURRENT_DESKTOP`) and `loginctl show-session` from a fixed path, with the session id from `XDG_SESSION_ID` only when it looks like one and cannot be read as an option.
- **Backends** are reported, never enabled: capture (GDI; Xlib on X11), input (`SendInput`; XTest), OCR (`Windows.Media.Ocr` from Windows 10; Tesseract), accessibility (UI Automation through `comtypes`; AT-SPI through PyGObject). Wayland reports capture and input as waiting for open question 4.
- **`lock_screen`** checks the session first: it refuses outside an interactive session, leaves a locked session alone, and otherwise records the call as started and calls `LockWorkStation`. No tool unlocks.
- **`contextbridge-doctor desktop`** reports the session the doctor runs in, each backend, whether the agent's startup task or unit puts it in the user's session (a Windows task must use the Interactive logon type), and whether `desktop.observe` is on. It never captures, sends input, lists windows or locks.

### Milestone 2.3a implementation notes (capture)

**Checked on Thanatos** (Windows 10 19044, 1920×1080 at 96 DPI, console session 1, agent started at sign-in). The capture code ran as the agent's own user in its session. Notepad was the chosen program, and a red window from another program was placed over part of it. Seven pixel checks passed:
- Notepad's visible area is shown.
- The covering window is filled, and no red pixel survives anywhere.
- The desktop and the taskbar are filled.
- Everything outside Notepad is filled.
- Notepad is listed in the result.

200,298 of 2,073,600 pixels were shown: Notepad's frame minus the covering window. A Notepad window lying under maximized windows was correctly not shown.

Two findings from that run:
- **The lock flag was read from the wrong offset** in 2.2. Every active session was reported as locked, which would have refused every capture. It is fixed in Deep-Sixed/ContextBridge-Computer-Engine#145.
- **An elevated agent can't choose programs.** Thanatos's agent runs as an elevated administrator, and administrators can add files to `C:\Windows\System32` and Program Files, so the writability check refuses every program there. This works as designed: an agent that can replace a program can't promise to show only that program. Running application-level capture on such a machine needs either a non-elevated agent for the desktop, or an explicit owner opt-out. **Decided: a second, non-elevated agent**, a device of its own with only the desktop scopes (`configs/agent.desktop.windows.yaml`; "Two agents on one Windows machine" in the README). Checked on Thanatos on 2026-12-24: run without elevation, the writability check accepts Office, Notepad, Firefox, Edge, Acrobat and VLC, and still refuses a program in the user's own AppData. It confines only a client that does not also hold the elevated agent's device. The opt-out is not built.

### Milestone 2.3c implementation notes (consent for viewing)

- **Device owner.** ContextBridge doesn't store the owner's name, so the prompt says "on behalf of this device's owner".
- **The Allow rule is stricter than specified.** The window's message loop takes each click or key from the queue and checks its source itself; button notifications are ignored. So `BM_CLICK` and UI Automation's `Invoke` don't answer the prompt either. The prompt is still not a boundary, for the reasons above.
- **One access session per device at a time.** A second client is refused with `prompt_limited`.
- **Asking again while access is live** returns the same session without a prompt or more time, because many clients stop waiting for a tool call after about a minute.
- **Stop starts the same cooldown as Deny.** The stop key combination is fixed (Ctrl+Alt+Shift+S) and ends the access session; `stop_hotkey` and its own cool-down stay in 2.4.
- **Prompt limits count per client,** not per grant, and are kept in the agent's state folder.
- **Older peers fail closed.** Both sides announce `desktop_consent_v1`; without it the access tools, `capture_screen` included, are refused.
- **Federated tools.** Where `desktop.capture` is on, an MCP server whose tools map to `desktop:app_capture` or `desktop:consent_request` is a configuration error (acceptance criterion 27).

Milestone 2.3 is split like 1.7. **2.3a** is `capture_screen` at application level, which the design fully decides. **2.3b** is `read_screen_text` and `get_ui_elements`; their engines are decided (open question 3), and they wait for **2.3c**, consent for viewing, which comes first.

- **Scope and policy.** Adds `desktop:app_capture` to `ALL_SCOPES` (never to `LEGACY_SCOPES`) and `desktop.capture: off | application`, `applications`, `sensitive_windows` and `max_capture_pixels`.
  - `capture: desktop` fails to load until 2.6. So do `act`, `approval`, `indicator`, `stop_hotkey` and `max_text_chars` set to anything but off, naming the milestone that brings each.
  - `level` is not an argument yet: every capture is application level, and 2.6 adds `level` with `application` as its default.
- **Load-time checks on `applications`.**
  - Paths must be absolute and are resolved through links.
  - The built-in refusal list is checked against both the given and the resolved name.
  - The program, its folder and every folder above it must not be changeable by the agent's account. On Windows this is checked by opening each one with `CreateFileW` for one kind of change at a time and closing it again: write, append, delete, `WRITE_DAC` and `WRITE_OWNER` on the file; adding a file, deleting a child, delete, `WRITE_DAC` and `WRITE_OWNER` on its folder; and deleting a child, delete, `WRITE_DAC` and `WRITE_OWNER` above it. A sharing violation counts as writable. Elsewhere the check uses `os.access`.
- **Confinement.**
  - `EnumWindows` gives the z-order. Each window's program comes from `GetWindowThreadProcessId` and `QueryFullProcessImageNameW`; a window whose program can't be read counts as another program's.
  - Painting bottom to top, a chosen window adds its DWM extended frame bounds, and any other window removes its whole window rectangle. An error therefore hides more, never less.
  - Cloaked and minimized windows are not drawn, so they are skipped.
  - The result is a list of disjoint rectangles, and Pillow copies only those from the GDI capture into an image filled with dark grey.
- **Race.** The window list is read before and after the pixels. If any window, rectangle, program or sensitive match changed in between, the capture is retried, up to three tries, and then refused. Confinement uses the list taken after the copy.
- **DPI.** The capture thread is made per-monitor DPI aware (V2) for the call, so window rectangles and pixels are both physical. Before Windows 10 1703 capture is refused.
- **Capture ids** (`cap_` and 16 random characters) are kept on the device for 30 seconds, at most 64 of them, with the area, scale and target window. 2.4 binds input to them.
- **Encoding.** Images are scaled to `max_capture_pixels` with Lanczos. They are encoded as PNG, or JPEG (quality 85) when PNG exceeds 2 MB, and scaled down further if JPEG is still too big.
- **Gateway.** The gateway returns the image as MCP image content, with the details as text and structured content. The audit records the target, `capture_id`, the chosen programs shown and the number of sensitive windows hidden. The gateway's audit never sees image data.

## Acceptance criteria

1. With the host policy absent, no capture or input tool is advertised or callable, for any caller.
2. The four new scopes are not in `LEGACY_SCOPES` and are never granted by default. An existing grant holding `desktop:observe` cannot capture.
3. Every input tool is denied with `desktop:act` alone, and with `computer:execute` alone, at the gateway and again by the device with the gateway bypassed.
4. `act` set higher than `capture` fails to load. So does an `applications` entry that is the desktop shell, a command line or terminal, or in a folder the agent's account can write to.
5. A sensitive window is blank in every capture (checked by pixel), absent from every text and tree result, and refuses input by element id and by coordinates inside it. No setting removes a built-in entry.
6. Coordinates are mapped through the capture's scale and origin: a click at image (x, y) on a downscaled multi-monitor capture lands on the right physical pixel. A stale capture id, or one from a moved or closed window, is refused.
7. Input is refused while the session is locked or the secure desktop is showing, and while a consent prompt is open.
8. The stop hotkey ends a running input call within 250 ms and refuses desktop calls for the cool-down.
9. An unanswered or dismissed consent prompt is a refusal, as is a prompt on a locked session or with nobody at the computer. No path treats a timeout as consent.
10. Two concurrent desktop calls to one device are serialized; a call never holds the desktop lock past its deadline.
11. `type_text` content never appears in either audit log; its length and hash do.
12. Non-ASCII text typed by `type_text` arrives intact (tested with a non-Latin script).
13. `lock_screen` needs `desktop:lock`, and is denied with `desktop:observe` alone; no tool unlocks a session or types into a sign-in prompt.
14. Capture and text sizes are bounded and marked when truncated.
15. On Windows, a capture of a window covered by another window shows the covering window, not the hidden content; a capture while the session is locked returns `capture_unavailable`.
16. Every capture and input tool is denied at `level: desktop` without the desktop scope (`desktop:capture` or `desktop:act`), and at any level without the application-level scope, at the gateway naming the missing scope and again by the device. Every spelling of `level` is normalized; any other value is denied.
17. An application-level capture shows nothing outside the chosen applications' visible windows (checked by pixel), including a non-chosen window placed over a chosen one. Text and element results come only from the chosen applications.
18. Application-level input is refused when the foreground window isn't a chosen application, when a click or scroll target lies outside one, and for keys that leave the application. When focus moves to another program during `type_text`, the call stops within one batch and reports `indeterminate` with the count sent.
19. Every capture and input call outside a live access session, or beyond what it covers (control in a view session, the desktop in an application session, after expiry or after Stop), is refused with `consent_required`. A session ends when the screen locks.
20. The consent prompt always contains the fixed AI disclosure ("an AI assistant", "not a person"). The client's name appears only after "calls itself". The AI's reason is bounded, stripped of control characters and labelled as the AI's. No device setting removes the prompt or its wording; only an owner-accepted standing authorization waives it.
21. Injected input cannot allow anything; it can only refuse. A click on Allow sent by ContextBridge's own input tools (and by `SendInput` from any process, on Windows) is ignored, and ContextBridge input tools are refused while it is open. A physical click works.
22. Each consent decision is audited with the session's signed-in user, the button pressed, the mode, level, applications and duration, and the client.
23. Without `desktop:consent_request` no prompt is shown. After a Deny the same client is refused (`prompt_limited`) for the cooldown, and no client exceeds `max_prompts_per_hour`.
24. A standing authorization can be created, changed or revoked only through the authenticated dashboard. No MCP tool or agent call can, and Persistent or Unrestricted needs both acknowledgment boxes and a fresh authenticator code. A mode outside the device's `consent.allowed_modes` is refused on the device even if the gateway sends it.
25. Revocation, expiry, a dropped gateway connection or the stop hotkey stops a running input call at its next batch. Every authorization change is audited with who made it and the acknowledgment text's hash.
26. A session granted in one operating-system session is not honored in another (a different user, or a reconnect into another session).
27. On a device where desktop authorization is configured, a federated MCP tool mapped to a desktop scope also needs a live authorization, or federating it is refused.
28. CI covers the platform-independent rules (scope matrix for both levels, coordinate mapping, redaction and confinement geometry, consent-session and authorization rules, prompt wording, policy validation) on Ubuntu and Windows. Real capture and input run in a Windows CI job with an interactive desktop where available, and are otherwise listed as manual acceptance steps.

## Out of scope for phase 2

- Screen recording, streaming or video, and unattended background capture.
- Reading or writing the clipboard. It has its own scopes, because of copied passwords, and its own design: [`clipboard-design.md`](clipboard-design.md).
- Camera, microphone and audio (`media:discover` stays inventory only).
- Unlocking a session, entering credentials, and interacting with the secure desktop.
- Remote desktop replacement (continuous control like RDP or VNC). A separate proposal, for a signed-in person and never for an AI client, is in [`remote-desktop-design.md`](remote-desktop-design.md).
- Reconnecting a disconnected RDP session to the console (`tscon`). It needs administrator rights, which the agent does not hold (phase 1 principle 7). It could be proposed later as an owner-run action.

## Open questions

1. **Decided (revision 3):** two levels with separate permissions. `desktop:app_capture` and `desktop:app_act` cover the chosen applications; `desktop:capture` and `desktop:act` cover the whole desktop, in addition to them. `desktop:observe` is not reused for screen content.
2. **Input needs `computer:execute` at both levels** (recommended, principle 1), or should application-level input (`desktop:app_act`) be allowed without it when the owner's application list contains no program that can run others? Recommended: keep it, because few everyday applications are truly unable to (browsers, office suites, editors all can).
3. **Decided (after 2.3a):** Windows UI Automation through `comtypes`, as an optional extra (`pip install contextbridge[desktop]`). It is pure Python and maintained. Without it, `get_ui_elements` is not offered and `get_desktop_session` says why. On-screen text uses the built-in `Windows.Media.Ocr` through the `winrt-Windows.Media.Ocr` package family, in the same optional extra, so the base install gains no dependency. Both are for milestone 2.3b.
4. **Linux engine:** bundle computer-use-linux behind ContextBridge's typed tools (recommended in its review for Wayland and compositor coverage), or native Python and X11 only at first? Milestone 2.2's readiness report on Friday should come first either way.
5. **Decided (revision 5):** human authorization is mandatory, either per request on the computer or as an owner-accepted standing authorization (Advanced Authorization). Remaining choice: should `confirm_each_action` default to on for whole-desktop control sessions (recommended), and off at application level?
6. **Programs that can't be listed at application level:** the built-in refusal list (desktop shell, command lines, terminals, system consoles) is recommended. Should browsers be on it too, since they can download and open files, or left to the owner with a warning (recommended)?
7. **Test machines:**
   - Thanatos and the P70's Windows side: native Windows desktops; each needs the Windows agent.
   - P70-WSL: its XRDP Linux desktop (X11), not the Windows desktop.
   - Friday: native Linux, while it is in service.

   Which comes first?
8. **Making the on-screen prompt a real boundary:** A (a consent service on the secure desktop, Windows), B (owner approval off the device), or both? Recommended: B now, since Advanced Authorization already builds it; A for commercial-support use on Windows.
9. **"Until revoked" for Unrestricted:** offer it, or cap Unrestricted at 30 days so it must be renewed? Recommended: cap it.
