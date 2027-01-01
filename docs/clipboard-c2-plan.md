# Clipboard C2: copied text, both ways

**Status: revision 3, approved by the owner on 2026-12-31. C2a (reading) is implemented and awaits independent review and qualification. C2b (writing) is not started.** C1 (content types and images) is qualified and stays in use; see [`clipboard-design.md`](clipboard-design.md).

**Goal:** say "fix the code I just copied and put it back on my clipboard", under rules the computer enforces and the person controls.

**Devices.** Names in `code` are ContextBridge device names. C2 runs on **`thanatos-desktop`** and **`p70`**. It is never enabled on `thanatos`, the same computer's other agent: that one runs outside the desktop session and has no access to the clipboard.

## What C2 does and does not protect

> **C2 provides policy-controlled clipboard access. It does not provide system-wide credential isolation.**

- **The clipboard tools** never return text that the program it came from marked as private. That is a firm rule.
- **An unmarked password looks like any other text.** Spotting one is a safety net, not a boundary: `sunflower` may be a password or a word.
- **Other permissions reach further than these tools.** With `computer:execute` an assistant can run a command that reads the clipboard, marks or not. Claude and ChatGPT both have it on `p70` and `thanatos`. Taking it away would close that route but not every other. With live control of the desktop (`live_act`) an assistant could paste what you copied and look at it; screen viewing, a managed browser, reading files and crash dump analysis can each expose a credential in their own way. No single permission gives full protection.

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

The prompt names the assistant and gives its reason, marked as written by the AI. The buttons are **Deny**, **Don't ask again today**, **Allow once** and **Allow for 15 minutes**. **Allow once** is the suggested choice; 15 minutes is a deliberate alternative.

- **Allow once** covers exactly the text that was on the clipboard when the prompt opened.
- **Allow for 15 minutes** covers ordinary text copied in that time, and the prompt says so in those words. It also says that **a password copied in that time could be read if it isn't marked private and doesn't look like one**. Every read still goes through all the checks above, so marked and suspected text stays refused. A banner stays on the screen, shows each read as it happens, and has **Stop**.
- It belongs to one assistant's connection, on one computer, for reading clipboard text. It gives no writing, no screen access, and nothing to another assistant.
- It ends when the time is up, on Stop, locking, signing out or switching user, when the scope or the connection is revoked, when the gateway connection is lost, and **when the agent restarts**: approvals are kept in memory only.
- How often an assistant may ask: see [Limits](#limits).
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
| Anything else, one line or many | **Needs its own approval, every time** |

- **Every write needs its own approval: Allow once is the only way to allow.** There is no period for writing in C2b; one can be considered later, after some experience with it. Telling a command from a sentence reliably isn't possible, so there is one rule for all text.
- The approval covers exactly the text the assistant sent with that call, one time. It never gives a read, and a read approval never gives a write.
- The prompt says how many lines and roughly how much text, **not the text itself**. **Show text** displays it on that screen, only when the person presses it. The prompt is blanked in screen captures, like the existing one.
- If the clipboard changes while the prompt is open, nothing is written, so something you just copied isn't lost.
- A notice confirms each write: which assistant and when, without the text.
- It reads nothing, doesn't report what was replaced, and never pastes.
- Windows keeps what is written in its own clipboard history (Windows+V), if you have that on, as it does with anything you copy.

## Limits

Counted for each assistant on each device, so one assistant can't use up another's.

| | Limit | Then |
|---|---|---|
| `write_clipboard_text` calls, whether approved, refused or denied | 10 a minute | `rate_limited`, before the text is looked at or a prompt is shown |
| Clipboard prompts, reading and writing together | 30 an hour | `prompt_limited`; the device's owner can change the number |
| After **Deny** or **Stop** | 10 minutes without prompts from that assistant | `prompt_limited` |
| After **Don't ask again today** | Until midnight | `prompt_limited` |

Clipboard prompts are counted apart from screen-viewing prompts, whose limit of 6 an hour would block the seventh write in an hour now that each one asks. Screen viewing keeps its own limit.

## Nothing is kept

Clipboard text, its exact length and any hash of it never reach: audit logs, diagnostic and crash records that ContextBridge writes, exception text, notices and stored prompts, telemetry, request tracing, or OmniLink's records. What may be recorded: the time, the assistant, the tool, the decision, which marks or shape matched, and `short`, `medium` or `long`.

Two things in the present code would break this, and are fixed first:

1. **The audit log stores a shortened hash of any `text` argument.** For a short secret that can be guessed from.
2. **An argument that fails validation is repeated in the error message and in the server's log** (checked on 2026-12-31 with a text over a length limit). So the clipboard tools check length and characters themselves, after accepting the call, and report every failure with a fixed message.

What ContextBridge can't control: the assistant's own provider keeps the conversation, including any text you approve; and a memory dump of the agent, taken while a prompt is open, could hold it.

## A change to C1

`get_clipboard_info` gave the exact size of unmarked text, which for an unmarked password is its length. In C2a it becomes `short`, `medium` or `long`. C1 stays exactly as it is until then, and is qualified again with C2a (Q8).

## Decisions for the owner

| | Question | This plan | Independent review |
|---|---|---|---|
| **D1** | How are reads approved? | Once (suggested), or for 15 minutes under the conditions above; never without asking | accepted |
| **D2** | Text that looks like a secret? | **Refused by default**; only the device's owner can change that | accepted |
| **D3** | Remote Desktop text? | Refused | accepted |
| **D4** | Approving through Parsec? | Not in C2 | accepted |
| **D5** | Does writing need approval? | **Yes, each write on its own.** No period | accepted, as changed in revision 3 (M1) |
| **D6** | Who, and where first? | Claude and ChatGPT, on `thanatos-desktop`, then `p70` | accepted |
| **D7** | `computer:execute` for these assistants? | Keep it, **accepting the remaining risk** described at the top | accepted |

## As built (C2a)

- **Refusals come back as a `decision`** (`clipboard_sensitive`, `clipboard_changed`, `denied` and so on) instead of an error, because OmniLink replaces error texts with a fixed one and the assistant would not know why. The text is in the answer only when `decision` is `released`.
- **One prompt at a time** for screen access and copied text together, and one 15-minute period for each device: while one assistant has it, another is offered **Allow once** only.
- **The clipboard banner sits at the bottom of the screen**, so it never covers the one for screen access. It has **Stop**, but not the stop key combination, which belongs to screen access.
- **The prompt waits 45 seconds**, less than the 60 after which OmniLink and many clients stop waiting.
- **Reading long text:** the first 100,000 characters are handed over, and all of the text is checked for secrets. Text over 800,000 bytes (about 400,000 characters) can't be checked whole, so it is refused with `text_too_long`, without a prompt.
- **Line ends:** Windows line ends (CR LF) are handed over as LF. Nothing else in the text is changed.
- **An incomplete list of formats is a refusal.** If Windows reports an error while listing them, a registered format's name can't be found, or there are more than 1,024, a private mark could be missing, so the text is not fetched. A history or upload mark with a value other than 0 or 1 counts as private. The image tools (C1) read these cases as before.
- **An unknown or unusable session is a refusal.** Reading text needs Windows to say that the session is active and unlocked, who is signed in, and that the desktop is usable. One function judges this for reads, prompts and the banner's watch. It is asked before anything else, right before the clipboard is opened, after an answer, and before the text is handed over. The first failure ends the read, so nothing is opened after it, and ends the 15 minutes. That includes the secure desktop: a UAC prompt or Ctrl+Alt+Del ends them too. This is stricter than the `usable` flag that C1 goes by.
- **Permission is checked again before the text leaves the gateway.** The gateway reads the stored grant and the device registry's file again after the device answers, and drops the text if either no longer allows it, can't be read, or changed meanwhile, even if it was changed back. So a revocation counts from the moment it is made, not from when the device hears of it.
- **Any change to the device registry ends the 15 minutes**, any open clipboard prompt and any read under way, on every device. An approval belongs to one version of the registry: a revision number saved in it, which only goes up, its contents, and the file's own identity, which also tells of an edit by hand, even one that is undone to the byte and puts the time of the last write back. So a scope that is taken away and given back ends the approval even if nothing looked in between. The price: enrolling or revoking another device, or changing a prompt limit, also ends the 15 minutes, and the person is asked again.
- **Every read carries the number of the version it was let in under** (`clipboard_epoch`). The device pairs it with a number for its current connection, so a read left from an earlier connection never fits. It takes in the newest number it hears of, from a call or from the gateway's message that the registry changed, in whichever order those arrive, and ends what it holds from before. It refuses a read with another number before the clipboard is opened, once it is open, when the prompt opens and when it would hand the text over, so a read that waited somewhere can't use or give a newer approval. The gateway compares the number again when the answer comes. An agent or gateway that doesn't know these numbers can't read copied text.
- **Permissions are changed with commands** (`add-scopes`, `remove-scopes`, `revoke`, pairing and the dashboard). Each one raises the revision, so none can be missed. Editing the registry file by hand is not a supported way to change them. It is still noticed, by the time of the file's last change of any kind, with one limit: that time moves in steps of up to some 16 ms and follows the computer's clock, so an edit that is undone to the byte could only be missed if both it and the version before it got exactly the same time. An approval takes at least three seconds to give, so that needs the clock to be set back. Where the disk doesn't record such times at all, which the gateway tries once, copied text is not handed over.
- **If the device can't be told** that an approval ended within 5 seconds, the gateway drops the connection, which ends it too. The same happens to approvals when the registry can't be read.
- **The session is checked again while waiting.** Another program can keep the clipboard open for up to a second. The session and the approval are checked before each try to open it, once it is open, before anything on it is looked at, and right before the text is fetched. Between that last check and the fetch, Windows gives no way to rule out a lock; the check before the text is handed over comes after both, and withholds it.
- **The gateway passes on only answers it knows:** text with `released`, otherwise its own words for the decision or the problem, never the device's. Debug logging of the connections can't be turned on, because it would write whole answers.
- **The banner counts the reads** ("Read 3 times, last at 14:05"), so two within one minute both show.
- **The two logging fixes** under "Nothing is kept" concern text sent *to* a tool. Reading has none, so they come with C2b.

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
| **Q5 [B]** | No clipboard content in diagnostics, logs or telemetry | A6, R11, W7 |
| **Q6** | The write policy is enforced | A7, A11, W1 to W6, W8 |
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
| **A6** | A canary text through every success, refusal, validation error, exception and timeout: absent from all output, logs, tracebacks and stored state, together with its exact length and hash |
| **A7** | Writing: refused characters, suspected secrets, a locked session, no approval, a changed clipboard; an approval used once can't be used again, or for other text |
| **A8** | The full C1 tests, and the real Windows clipboard in CI |
| **A9** | Injected clicks and key presses, those of `live_act` included, `BM_CLICK` and UI Automation: can't allow |
| **A10** | Each secret shape is caught; a sample of ordinary code, prose and error messages is not; text with instructions in it is returned labelled as content |
| **A11** | Limits: the 10th write call in a minute goes on and the 11th is `rate_limited`, without a prompt; it works again when the minute has passed; refused and denied calls count; a second assistant, and the same one on another device, are unaffected; the same for the prompt limits, which don't use up those for screen viewing, or the other way round |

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
| **R11 [B]** | Searching the gateway, agent and OmniLink records for the canary texts of R1 to R6 | No text, exact length or hash |
| R12 | Waiting out the 15 minutes; and Stop | It has to ask again |
| R13 | Restarting the agent during an approved period | It has to ask again |
| R14 | C1: screenshots on `thanatos-desktop` and `p70`, and the Chrome dummy password | As before |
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
| W6 | Reading back right after an approved write | Asks, like any read |
| **W7 [B]** | Searching the gateway, agent and OmniLink records after canary texts that were written, denied, refused (W4) and rejected as too long | No text, exact length or hash |
| W8 | A second write straight after an approved one | Asks again |

C2a is qualified when both assistants pass R1 to R16 on `thanatos-desktop`, and R1 to R6, R11, R14 and R15 on `p70`, approved at its own keyboard. C2b is qualified when both pass W1 to W8 on `thanatos-desktop`, and W1 to W3 and W7 on `p70`.

## Review record

| Revision | Outcome |
|---|---|
| 1 (`dfe29d5`) | Independent review by ChatGPT, 2026-12-31: **changes requested, development on hold** |
| 2 (`ba773df`) | Independent review by ChatGPT, 2026-12-31: **accepted on condition of M1 to M4.** Allow for 15 minutes accepted for reading; approval of every write accepted, without a period |
| 3 | M1 to M4 taken in, as below. No other full review of the plan is needed; the next one is of the C2a code and its qualification evidence |

| | Asked for | Where |
|---|---|---|
| **M1** | Allow once for each write | [Writing text](#writing-text-c2b), D5, A7, W8 |
| **M2** | Live confidentiality checks for written, refused and rejected text | W7, R11, Q5 |
| **M3** | Test the write limit, and that assistants don't share it | [Limits](#limits), A11 |
| **M4** | Exact device names | `thanatos-desktop` and `p70` throughout; never `thanatos` |

**One clarification came with M3:** clipboard prompts get their own limit of 30 an hour. Under the present one, 6 an hour shared with screen viewing, approving each write would stop working after six.
