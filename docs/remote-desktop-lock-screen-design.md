# Remote desktop: lock screen and administrator windows (R3, design)

Status: **proposal; L1 (the prototype) was approved and run on 2026-12-31, nothing else is authorized.** Continues [`remote-desktop-design.md`](remote-desktop-design.md). Building, installing and turning on each need the owner's separate approval.

## What is really missing

R3 was planned for "a computer nobody is at". Read-only checks of the owner's two computers on 2026-12-31 show that they need less of it than assumed:

| Situation | Thanatos today | Works without R3? |
|---|---|---|
| **After a restart** | Windows signs in by itself (automatic sign-in is on). On 2026-12-29 the desktop agent was connected 17 seconds after boot | **Expected yes.** Connecting then has not been tried yet |
| **Administrator (UAC) prompts** | Never shown: this account is approved silently | **Nothing to do** |
| **Locks by itself** | No timeout, screen saver lock or policy found | Rarely happens |
| **Locked with Win+L** | The session ends, and connecting is refused until someone unlocks it there | **No** |
| **Windows of programs running as administrator** | Visible, but clicks and keys are ignored | **No** |

The P70 has the same two settings (automatic sign-in, silent approval). It has no desktop agent yet.

So R3 is worth building for two things: **unlocking after Win+L**, and **controlling administrator windows**. Both need the same component. Computers with a normal sign-in and UAC prompts would gain all five.

## Steps

| | Step | Changes on the computer | Decision after it |
|---|---|---|---|
| **L0** | Restart Thanatos from the P70 and connect again with nobody touching it | None | Is what's left worth L1? |
| **L1** | Prototype on Thanatos, by hand and temporary: capture and input on the lock screen, speed, what happens at the switch | A temporary task, removed afterwards | Does it work well enough? |
| **L2** | Build the service, for lock screen and administrator windows | None (code only) | |
| **L3** | A review by someone who didn't build it, against the rules below | None | Fix or stop |
| **L4** | The owner installs it on Thanatos and tests | The service | Keep it? |

L0 costs nothing and could make the rest unnecessary.

## L1 results

Measured on Thanatos (Windows 11, RTX 4070 Ti) on 2026-12-31 with a temporary program running as SYSTEM in the screen's session. It had no network connection, kept numbers and no pictures, and has been removed.

| Question | Result |
|---|---|
| Can SYSTEM capture the locked screen? | **Yes,** with the same method as today, at 28 to 30 frames a second |
| Does the encoder survive the switch? | **Yes.** The same NVIDIA encoder ran on through locking, both lock screens and unlocking |
| How long is the gap when the screen changes? | Capture has to start again each time; the first picture came 0.1 seconds after that |
| Does a key press reach it? | **Yes.** An Up key on the clock page brought up the sign-in page within 0.1 seconds |

**Windows 11 has two lock screens, on different desktops.** After about a second on the secure desktop (`Winlogon`), the clock page is shown on the *normal* one (`Default`), and the sign-in page on `Winlogon` again. The name of the desktop therefore doesn't say whether the computer is locked; Windows' session flag does. The broker has to follow both.

**Not tested:** mouse input there, typing a PIN, administrator windows, the sign-in screen with nobody signed in, and whether the picture looks right (nobody has seen it: only brightness was measured, and one reading of the clock page was completely dark).

## How it would work

Windows shows the lock screen on a separate, secure desktop that only SYSTEM can see or type into. Programs without administrator rights can't send input to those that have them. Both are deliberate protections, so getting past them takes a component with SYSTEM rights. Parsec and Tailscale install one too.

```
P70 browser ── Tailscale ──> front (own low-rights service account: web page, video out, input in)
                                │ named pipe, fixed message types
                                ▼
                             broker (SYSTEM, no network) ── checks the ticket, starts and stops workers
                                ├── worker on the user's desktop
                                └── worker on the secure desktop, only while it is showing
```

- **The part with SYSTEM rights has no network.** The broker checks a ticket, starts workers and stops them. It has no command to run a program, read a file or change a setting.
- **The part that faces the network has no rights.** It runs under its own service account. If it were taken over between sessions, it could open nothing: the broker wants a new ticket every time.
- **One connection.** When the screen locks, the broker swaps workers and the same viewer goes on. Today's agent keeps its AI features and stops serving the remote desktop on that computer.

## Rules it must meet

1. **Installed by hand, by an administrator, never by an agent upgrade.** It lives in `C:\Program Files`, which only administrators can change. `C:\ContextBridge` can't be used: on Thanatos every signed-in account may change files there.
2. **A ticket is signed by the gateway, used once and valid for 30 seconds.** The broker checks it against a public key fixed at installation. The agent only carries it and can't make one.
3. **The computer names who may connect.** The Tailscale machine IDs allowed are stored at installation, for example the P70 alone. Neither the gateway nor a stolen sign-in can add one.
4. **Windows still asks for its PIN or password.** ContextBridge never stores, fills in or logs it. It goes from the browser to the computer over Tailscale, encrypted, and never through the gateway. On the lock screen not even the number of keys is logged, because that would show its length.
5. **Visible and stoppable there.** The banner and Stop are shown on the lock screen too, and the computer's own mouse and keyboard come first.
6. **Never for AI clients.** No tool, scope or grant, as in R1.
7. **Off by default, and removed by one command.**

## What it can't protect against

- **The trusted computer.** Whoever controls the unlocked P70 can reach Thanatos's lock screen. The Windows PIN or password is then the last barrier, so an account without one has none.
- **Someone who already has administrator rights there.** They can replace the service or its key. On Thanatos that includes AI assistants granted the main agent, which runs with those rights. R3 gives them nothing new.
- **Automatic sign-in.** Anyone who can switch Thanatos on is signed in. That is today's setting and not part of R3, but it means locking protects it only until the next restart.

## Alternatives

| | For | Against |
|---|---|---|
| **Don't lock Thanatos; do only L0** | Free, today | Administrator windows stay out of reach; anyone in the room can use it |
| **Keep Parsec for these two cases** | Already installed on Thanatos with its own SYSTEM service | A second program, with its own account and servers |
| **Run today's desktop agent as administrator** | Small change; fixes administrator windows | Not the lock screen. The part that talks to the network gets full rights, and AI screen capture stops, because that agent refuses to work elevated |
| **Build R3** | One tool for everything | The most powerful and riskiest part of ContextBridge, to be maintained for good |

## Acceptance criteria

1. Lock with Win+L during a session: the lock screen appears in the viewer within 2 seconds. Signing in there brings the desktop back in the same session.
2. Connect while it is already locked, and at the sign-in screen after a restart with automatic sign-in off.
3. A click and a key press work in an administrator window, and in a UAC prompt on a computer that shows them.
4. Refused by the broker itself: no ticket, an expired, used or altered one, one signed by another key, one for another computer, and a viewer machine that isn't on its list.
5. A process running as the signed-in user can't talk to the broker, change its files or key, or open a session.
6. Nothing typed on the lock screen, and no count of it, is in any log, on either side.
7. Stop on the lock screen's banner ends the session within 1 second.
8. With the service removed, nothing of it is left: no files, account, task or open port.

## Decisions for the owner

| | Question | Recommendation |
|---|---|---|
| **L-D1** | Do L0 first? | Yes |
| **L-D2** (was D4) | Build R3 after L0? | Only if you really lock Thanatos, or need its administrator windows, while away. Otherwise wait |
| **L-D3** | Which computers may reach the lock screen? | The P70 only |
| **L-D4** | Ask for an authenticator code for the lock screen? | No: Windows asks for its own PIN or password. Yes, if the account has none |

## Still to verify, in L2

- **By eye, that the lock screen's picture is right.** L1 measured only numbers.
- Mouse input on the sign-in page, and input to administrator windows.
- Whether Tailscale stays connected at the sign-in screen when nobody is signed in. On Windows that may need its "run unattended" setting.
- `Ctrl+Alt+Del`: Windows accepts it from a service only with a policy that is not set on Thanatos. It isn't needed to unlock there.
