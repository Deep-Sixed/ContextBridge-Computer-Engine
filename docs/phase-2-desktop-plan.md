# Phase 2 — Desktop interaction

> The detailed design for milestones 2–5, for review, is in [phase-2-desktop-design.md](phase-2-desktop-design.md).

ContextBridge remains a transport and enforcement layer. AI clients may request explicitly authorized desktop capabilities; the host agent executes and audits them.

## Phase 2a: window inventory foundation (implemented)

- Add `contextbridge.computer.desktop.list_windows(authorized=False)`.
- Deny by default. The host must opt in before invoking discovery.
- Read only bounded window titles and IDs; no screenshots, keystrokes, clipboard access, focus changes, camera, or microphone.
- Windows uses visible top-level window enumeration; Linux currently supports `wmctrl -l` when a graphical session is available. Headless machines fail closed.
- The module is exposed as an audited `list_windows` MCP/engine tool only when the host enables `desktop.observe: true` **and** the client is granted `desktop:observe`. This does not grant screenshots or input.

## Delivery milestones

1. Host-policy permission `desktop:observe`; include window inventory in the audited engine and MCP surface. **Implemented.**
2. OS-aware session discovery: Windows interactive desktop vs service session; Linux Wayland/X11 with explicit user-session authorization. **Implemented as milestone 2.2 of [`phase-2-desktop-design.md`](phase-2-desktop-design.md)** (`get_desktop_session`, `lock_screen`, `contextbridge-doctor desktop`).
3. Screen capture with permission controls, bounded data size and no unattended capture by default.
4. Input interaction (`desktop:act`) separately authorized for cursor/keyboard and window controls, requiring an interactive session.
5. Per-request approval, sensitive-window redaction, human interruption, auditable operations, and cross-host acceptance tests.

Do not interpret the presence of a callable Python module as production desktop control. The remote enrollment this plan builds on is in place: devices enroll with a one-time code or browser activation, authenticate with an Ed25519 device key, and on a tailnet listener must also come from a node listed in `agents.tailnet_node_ids` (see the README's [Remote devices](../README.md#remote-devices)). This plan's phase numbers are its own and don't match the README's roadmap.
