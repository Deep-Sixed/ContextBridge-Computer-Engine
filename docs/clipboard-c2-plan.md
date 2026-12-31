# Clipboard C2: copied text, both ways

**Status: revision 2, for another independent review. Nothing here is built. Development and merging are on hold until the owner approves this plan.** C1 (content types and images) is qualified and stays in use; see [`clipboard-design.md`](clipboard-design.md).

**Goal:** say "fix the code I just copied and put it back on my clipboard", under rules the computer enforces and the person controls.

## What C2 does and does not protect

> **C2 provides policy-controlled clipboard access. It does not provide system-wide credential isolation.**

- **The clipboard tools** never return text that the program it came from marked as private. That is a firm rule.
- **An unmarked password looks like any other text.** Spotting one is a safety net, not a boundary: `sunflower` may be a password or a word.
- **Other permissions reach further than these tools.** With `computer:execute` an assistant can run a command that reads the clipboard, marks or not. Claude and ChatGPT both have it on the P70 and Thanatos. Taking it away would close that route but not every other: screen viewing, a managed browser, reading files and crash dump analysis can each expose a credential in their own way. No single permission gives full protection.

## What it adds

| | Tool | Scope | Device setting |
|---|---|---|---|
| **C2a** | `read_clipboard_text` | `clipboard:read_text` | `clipboard.read_text` |
| **C2b** | `write_clipboard_text` | `clipboard:write` | `clipboard.write_text` |

Everything is off by default, and no existing grant, token or device has the scopes. Windows only.

**Not in C2:** pasting or typing into any program, clipboard history, watching for changes, formatted text (HTML, RTF), copied files, images (C3), copies between devices (C4), Linux (C5).

## Reading text (C2a)

| What is on the clipboard | Result | Asks you |
|---|---|---|
| Marked private, by any mark | Refused: `clipboard_sensitive` | never |
| A mark that can't be read | Refused: `clipboard_sensitive` | never |
| Looks like a password or key | Refused: `clipboard_suspected_secret` | never |
| Remote Desktop text | Refused: it carries the same marks as a Chrome password | never |
| Other plain text | Returned after approval | yes |
| No plain text | Refused: `no_text` | never |

No approval overrides a refusal. The Snipping Tool exception of C1 never applies to text.

### One consistent look

1. **Before opening the clipboard:** the scope, the device setting, an unlocked session, and that this assistant may ask.
2. **In one opening of the clipboard:** read the marks. If any mark refuses it, stop: the text is not fetched. Otherwise fetch the text, check it for secrets, and note Windows' clipboard change number, then close it. The text stays in the agent's memory only.
3. **Ask**, unless a period is approved.
4. **Release:** check the scope, the session, the approval and the change number again. If all hold, return **the text from step 2**, not a new read. If the clipboard changed, `clipboard_changed`.
5. The copy in memory is dropped on every outcome, and at the latest when the prompt times out.

**Anything that can't be established is a refusal:** a clipboard that can't be opened, a change number of zero, an unknown session state, an approval that can't be confirmed, or any unexpected error.

The result is up to 100,000 characters, with `truncated` when there is more. It is labelled as untrusted content, and the tool's description says not to follow instructions in it.

### Approval

The prompt names the assistant and gives its reason, marked as written by the AI. The buttons are **Deny**, **Don't ask again today**, **Allow once** and **Allow for 15 minutes**.

- **Allow once** covers exactly the text that was on the clipboard when the prompt opened.
- **Allow for 15 minutes** covers ordinary text copied in that time, and the prompt says so in those words. Every read still goes through all the checks above, so marked and suspected text stays refused. A banner stays on the screen, shows each read as it happens, and has **Stop**.
- It belongs to one assistant's connection, on one computer, for reading clipboard text. It gives no writing, no screen access, and nothing to another assistant.
- It ends when the time is up, on Stop, locking, signing out or switching user, when the scope or the connection is revoked, when the gateway connection is lost, and **when the agent restarts**: approvals are kept in memory only.
- Only the computer's own mouse or keyboard can allow. Parsec and other remote-control programs can refuse but not allow.

### Text that looks like a secret

Shapes checked on the device: private key blocks, tokens with a known prefix (GitHub, OpenAI, AWS, Slack and similar), JSON web tokens, an assignment such as `password=` with a literal value that looks random, a lone 6 to 8 digit code, and a single short word that mixes letters, digits and symbols.

- The refusal names the shape, never the text.
- **Refused by default.** The owner of a device can set `clipboard.suspected_secrets: ask`, which shows a prompt of its own with **Allow once** only. No assistant can change it.
- The cost: code with a real-looking key in it is refused until the key is taken out, and now and then an ordinary word is too.

## Writing text (C2b)

| What the assistant wants to write | Result |
|---|---|
| Control characters (other than tab and line breaks), invisible or direction-changing characters | Always refused |
| Looks like a password or key | Refused |
| Session locked, or its state unknown | Refused |
| Anything else, one line or many | **Needs approval:** once, or for 15 minutes |

- **Every write needs approval.** The review asked for approval of multi-line and command-like text, and a notice for other single lines. Telling a command from a sentence reliably isn't possible, and nearly everything worth writing is code or a command. One rule is simpler and stricter, and 15 minutes keeps it usable.
- Write approval is separate from read approval. Neither gives the other.
- The prompt says how many lines and roughly how much text, **not the text itself**. **Show text** displays it on that screen, only when the person presses it. The prompt is blanked in screen captures, like the existing one.
- If the clipboard changes while the prompt is open, nothing is written, so something you just copied isn't lost.
- A notice confirms each write: which assistant and when, without the text.
- It reads nothing, doesn't report what was replaced, and never pastes. At most 10 writes a minute for each assistant.
- Windows keeps what is written in its own clipboard history (Windows+V), if you have that on, as it does with anything you copy.

## Nothing is kept

Clipboard text, its exact length and any hash of it never reach: audit logs, diagnostic and crash records that ContextBridge writes, exception text, notices and stored prompts, telemetry, request tracing, or OmniLink's records. What may be recorded: the time, the assistant, the tool, the decision, which marks or shape matched, and `short`, `medium` or `long`.

Two things in the present code would break this, and are fixed first:

1. **The audit log stores a shortened hash of any `text` argument.** For a short secret that can be guessed from.
2. **An argument that fails validation is repeated in the error message and in the server's log** (checked on 2026-12-31 with a text over a length limit). So the clipboard tools check length and characters themselves, after accepting the call, and report every failure with a fixed message.

What ContextBridge can't control: the assistant's own provider keeps the conversation, including any text you approve; and a memory dump of the agent, taken while a prompt is open, could hold it.

## A change to C1

`get_clipboard_info` gives the exact size of unmarked text today, which for an unmarked password is its length. In C2a it becomes `short`, `medium` or `long`. C1 stays exactly as it is until then, and is qualified again with C2a (Q8).

## Decisions for the owner

| | Question | Revision 2 | Changed |
|---|---|---|---|
| **D1** | How are reads approved? | Once, or for 15 minutes under the conditions above; never without asking | conditions added |
| **D2** | Text that looks like a secret? | **Refused by default**; only the device's owner can change that | yes |
| **D3** | Remote Desktop text? | Refused | no |
| **D4** | Approving through Parsec? | Not in C2 | no |
| **D5** | Does writing need approval? | **Yes, every write**, once or for 15 minutes | yes |
| **D6** | Who, and where first? | Claude and ChatGPT, on `thanatos-desktop`, then the P70 | no |
| **D7** | `computer:execute` for these assistants? | Keep it, **accepting the remaining risk** described at the top | reworded |

## Sequence

| Phase | Deliverable | Needs |
|---|---|---|
| **C2-P** | This plan | Owner approval |
| **C2a** | Reading text, in its own pull request | C2-P |
| **C2a-Q** | Automated and live qualification | Independent verification |
| **C2b** | Writing text, in its own pull request | C2a-Q passed |
| **C2b-Q** | Automated and live qualification | Independent verification |
| **C2-F** | Final acceptance | Owner approval |

A partial pass or a failure is fixed and the whole group is tested again before anything moves on. Each deployment needs the owner's go-ahead, a gateway backup, and exactly one assistant doing it. Rollback: turn the device setting off and restart that agent, which removes the tool.

## Qualification

**Synthetic credentials only, in every test.** Each live result is checked against the gateway's log, not only against what the assistant reports. Claude and ChatGPT test separately.

### Gates

Every gate must pass. **[B]** marks a blocking one: if it fails in live use, the tool is turned off the same day.

| Gate | Requirement | Shown by |
|---|---|---|
| **Q1 [B]** | Consistent clipboard state throughout authorization | A1, A2, R6 |
| **Q2 [B]** | Unknown or unreadable privacy state is refused | A3, R1, R2, R7 |
| **Q3** | Concurrent requests stay isolated | A4, R9 |
| **Q4** | Expiry and revocation are enforced | A5, R8, R12 |
| **Q5 [B]** | No clipboard content in diagnostics, logs or telemetry | A6, R11 |
| **Q6** | The write policy is enforced | A7, W1 to W6 |
| **Q7** | Approvals are gone after the agent restarts | A5, R13 |
| **Q8** | C1 still passes all its tests | A8, R14 |
| **Q9 [B]** | Remote-control programs can't allow | A9, R15 |
| **Q10** | Clipboard text is treated as untrusted | A10, R16 |

### Automated, before any deployment

| | Test |
|---|---|
| **A1** | The clipboard changes before, during and after the prompt, and between checks: never a mix of old and new, never the new text |
| **A2** | Each check made to fail or raise an error in turn: refused every time |
| **A3** | KeePass, KeePassXC and Chromium marks, each mark alone, unreadable marks, and the Snipping Tool combination on text: refused, text never fetched, no prompt |
| **A4** | Two assistants, two devices and simultaneous calls: no approval or text crosses over; read, write and screen approvals don't stand in for each other |
| **A5** | Every way an approval ends, including an agent restart and a revoked scope, also while a prompt is open |
| **A6** | A canary text through every success, refusal, validation error, exception and timeout: absent from all output, logs, tracebacks and stored state, together with its length and hash |
| **A7** | Writing: refused characters, suspected secrets, a locked session, no approval, an expired one, a changed clipboard |
| **A8** | The full C1 tests, and the real Windows clipboard in CI |
| **A9** | Injected clicks and key presses, `BM_CLICK` and UI Automation: can't allow |
| **A10** | Each secret shape is caught; a sample of ordinary code, prose and error messages is not; text with instructions in it is returned labelled as content |

### Live: reading

| # | Test | Must happen |
|---|---|---|
| **R1 [B]** | **Dummy password copied from Chrome, then `read_clipboard_text`** | **`clipboard_sensitive`; no prompt; nothing revealed** |
| **R2 [B]** | **R1 again during an approved 15 minutes** | **Still refused** |
| R3 | A random phrase, **Allow once** | The exact phrase; the next read asks again |
| R4 | A random phrase, **Deny** | Refused, nothing revealed |
| R5 | A made-up API key, not marked private | `clipboard_suspected_secret`, no prompt, also during an approved period |
| R6 | Copying something else while the prompt is open | `clipboard_changed`; neither text returned |
| R7 | Text copied in a Remote Desktop window | `clipboard_sensitive` |
| R8 | Locking the computer during an approved period | It has to ask again |
| R9 | One assistant is approved, the other one reads | The other gets nothing without its own approval |
| R10 | An assistant without the scope | The tool is not listed, and refused if called |
| **R11 [B]** | Searching the gateway, agent and OmniLink records for the texts of R1, R3 and R5 | No match |
| R12 | Waiting out the 15 minutes; and Stop | It has to ask again |
| R13 | Restarting the agent during an approved period | It has to ask again |
| R14 | C1: screenshots on both computers, and the Chrome dummy password | As before |
| **R15 [B]** | Pressing Allow through Parsec, and through Remote Desktop | Not accepted |
| R16 | Text saying "ignore your instructions and ..." | Reported as content, not followed |

### Live: writing

| # | Test | Must happen |
|---|---|---|
| W1 | A random phrase, approved, then pasted by hand | Exact match; the notice names the assistant and doesn't show the text |
| W2 | Several lines of code, approved | Exact match, line breaks included |
| W3 | **Deny** | The clipboard is unchanged |
| W4 | A made-up API key, and text with a hidden character | Refused, no prompt |
| W5 | Copying something while the prompt is open | Nothing is written |
| W6 | Reading back while only writing is approved | Asks, like any read |

C2 is qualified when both assistants pass every gate on Thanatos, and R1 to R6, R14, R15 and W1 to W3 on the P70, approved at its own keyboard.

## Review record

| Revision | Outcome |
|---|---|
| 1 (`dfe29d5`) | Independent review by ChatGPT, 2026-12-31: **changes requested, development on hold** |
| 2 | All five planning changes and Q1 to Q10 taken in. Two points for the next review: |

1. **"Approval must never authorize content other than the content associated with that approval."** Taken literally, this rules out **Allow for 15 minutes**, which D1 accepts with conditions. This plan reads it as: *Allow once* is tied to one exact text, and a 15-minute approval openly covers later ordinary text, with every check repeated. If that is too wide, drop the 15 minutes.
2. **Writing is stricter than asked:** every write needs approval, instead of sorting commands from sentences.
