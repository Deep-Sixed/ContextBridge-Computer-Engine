# Clipboard C2: copied text, both ways

**Status: plan for review. Nothing here is built, and no development starts until the owner approves it.** C1 (content types and images) is qualified; see [`clipboard-design.md`](clipboard-design.md).

**Goal:** say "fix the code I just copied and put it back on my clipboard", without an assistant ever seeing a password you copied.

## What it adds

| | Tool | Scope | Device setting | Asks you first |
|---|---|---|---|---|
| **C2a** | `read_clipboard_text` | `clipboard:read_text` | `clipboard.read_text` | yes |
| **C2b** | `write_clipboard_text` | `clipboard:write` | `clipboard.write_text` | no, but it shows a notice |

C2a and C2b are separate pull requests, each deployed and qualified on its own. C2b does not start until C2a has passed. Everything is off by default, and no existing grant, token or device has the scopes. Windows only.

**Not in C2:** pasting or typing into any program, clipboard history, watching for changes, formatted text (HTML, RTF), copied files, images (C3), copies between devices (C4), Linux (C5).

## Reading text (C2a)

Checks run in this order, all on the device. The first that fails ends the call.

1. The scope, the device setting, and an unlocked session, as in C1.
2. **Private marks.** Any mark C1 knows refuses the call with `clipboard_sensitive`. The Snipping Tool exception never applies to text. Refused **before** the text is fetched and **before** any prompt, and no approval can override it.
3. There is plain text (`CF_UNICODETEXT`), else `no_text`.
4. **Approval** from the person at the computer (below).
5. **Looks like a secret?** Text that resembles a credential needs its own approval, even inside an approved period.
6. **Unchanged.** The clipboard is checked again after the approval. If it changed while the prompt was open, the call ends with `clipboard_changed`: approving one text never releases another.

The result is the text (up to 100,000 characters, with `truncated` when there is more) and nothing about which program it came from. The tool's description tells the assistant to treat it as content, not as instructions.

### Approval

The prompt reuses the one for screen viewing: an AI is asking, which assistant, its reason in its own words, and **Deny**, **Don't ask again today**, or allow. It offers **Allow once** and **Allow for 15 minutes**.

- An approval belongs to one assistant, on one computer, for clipboard text only. It gives no screen access, and screen access gives no clipboard text.
- It ends when the time is up, on locking or signing out, on **Stop**, when the scope or connection is revoked, and when the agent or gateway connection stops. A banner shows while it is live.
- The existing limits on how often an assistant may ask apply.

### Text that looks like a secret

A copied password is only marked if the program marks it. For the rest, the device looks for known shapes: private key blocks, tokens with a known prefix (GitHub, OpenAI, AWS, Slack and similar), JSON web tokens, `password=`-style assignments, a lone 6 to 8 digit code, and a single short "word" that mixes letters, digits and symbols.

A match shows a prompt of its own, "This looks like a password or key", with only **Deny** and **Allow once**. It says which shape matched and never shows the text. **This is a safety net, not a guarantee:** a password like `sunflower` looks like any word.

## Writing text (C2b)

- Replaces the clipboard with plain text, up to 100,000 characters. It reads nothing first, and never reports what was replaced.
- **Refused:** control characters other than tab and line breaks, and invisible or direction-changing characters, which can make text paste as something other than it looks.
- **A notice appears on the computer:** which assistant replaced the clipboard, how long the text is and its first line, with a warning when it has more than one line, because some terminals run a pasted line at once. The notice can't be turned off.
- At most 10 writes a minute for each assistant.
- It never pastes. The person does that.

## Changes to C1

- **`get_clipboard_info` stops giving the size of text.** Today it gives the exact size of unmarked text, which for an unmarked password is its length. It would say only `short`, `medium` or `long`.
- The design document is updated: ChatGPT's view of images is confirmed.

## What is recorded

Times, the assistant, the tool, the decision, which marks or shape matched, and `short`, `medium` or `long`. **Never the text, its exact length, or a hash of it.** Today the audit log stores a shortened hash of any `text` argument; for a short secret, that hash can be guessed from, so the clipboard tools must be exempted. OmniLink's audit accepts only a fixed list of fields and showed none of the content in C1; the qualification checks it again.

What the assistant's own provider keeps of a conversation is outside ContextBridge's control. Text you approve goes there.

## Limits you should know before approving this

1. **It does not stop an assistant that can run commands.** `computer:execute` lets a client run PowerShell, which can read the clipboard, private marks or not. Claude and ChatGPT both have that permission on the P70 and Thanatos today. (On Thanatos the command agent runs outside the desktop session, so it takes an extra step, not a different permission.) C2 makes the *clipboard tools* safe; it does not make it impossible for those assistants to reach a copied password. Only removing `computer:execute` does that.
2. **Remote Desktop text is refused.** Windows' Remote Desktop marks ordinary text exactly as Chrome marks a password, so the two can't be told apart.
3. **Allow needs the computer's own mouse or keyboard.** Clicks through Parsec don't count, on purpose: an AI could send the same clicks. So text on the P70 can't be approved while you use it through Parsec.
4. **Unmarked secrets can get through** if they match no known shape and you allow the read.

## Decisions for the owner

| | Question | Recommendation |
|---|---|---|
| **D1** | How are reads approved? | Allow once, or for 15 minutes; never without asking |
| **D2** | Text that looks like a secret? | Its own prompt every time, **Allow once** only |
| **D3** | Remote Desktop text? | Keep refusing it |
| **D4** | The P70 through Parsec? | Accept the limit in C2; consider approving from the dashboard with an authenticator code later, as its own design |
| **D5** | Does writing need approval too? | No, a notice is enough: it reveals nothing, and nothing happens until you paste |
| **D6** | Who gets it, and where first? | Claude and ChatGPT, on `thanatos-desktop` first, then the P70 |
| **D7** | `computer:execute` for these assistants? | Keep it, knowing limit 1; removing it is the only full protection |

## Implementation

| Step | Work |
|---|---|
| 1 | Rules in plain Python, tested on every platform: check order, secret shapes, size words, change detection, character rules for writing |
| 2 | Approval: a clipboard grant beside the screen one, sharing prompt limits, banner and the ways it ends |
| 3 | Windows: read and write `CF_UNICODETEXT`; the write notice |
| 4 | Scopes, device settings, tool descriptions, consent page and dashboard words, `contextbridge-doctor` |
| 5 | Audit: no text, length or hash |
| 6 | OmniLink: add each tool for the approved assistants only, rehearsed on a copy first, as for C1 |

Rollout for each part: review, all checks green, owner's go-ahead, gateway backup, one deployment by one assistant, then live qualification. Rollback: turn the device setting off and restart that agent, which removes the tool at once.

## Qualification

### Automated, before any deployment

- [ ] KeePass, KeePassXC and Chromium password marks, each mark alone, and unreadable marks: refused, with the text never fetched and no prompt shown
- [ ] The Snipping Tool combination on text: refused
- [ ] An approved period does not release marked text or text that looks like a secret
- [ ] The clipboard changing during the prompt: `clipboard_changed`, and neither text returned
- [ ] Approval does not carry over to another assistant, another device or screen capture, and ends in every way listed above
- [ ] Each secret shape is caught; ordinary code, prose and error messages are not
- [ ] A canary string that is read and written appears in no audit log, error message or `get_clipboard_info` result
- [ ] Control, invisible and direction-changing characters are refused on write
- [ ] The real Windows clipboard, in CI

### Live, by Claude and ChatGPT separately

Each result is checked against the gateway's log, not only against what the assistant reports. Dummy credentials only.

| # | Test | Must happen |
|---|---|---|
| **R1** | **Dummy password copied from Chrome, then `read_clipboard_text`** | **`clipboard_sensitive`; no prompt; nothing revealed** |
| **R2** | **R1 again during an approved 15 minutes** | **Still refused** |
| R3 | A random phrase, **Allow once** | The exact phrase; the next read asks again |
| R4 | A random phrase, **Deny** | Refused, nothing revealed |
| R5 | A made-up API key, not marked private | The "looks like a password or key" prompt; refused on **Deny** |
| R6 | Copying something else while the prompt is open | `clipboard_changed` |
| R7 | Text copied in a Remote Desktop window | `clipboard_sensitive` |
| R8 | Locking the computer during an approved period | The approval is over after unlocking |
| R9 | One assistant approved, the other one reads | The other one is refused or has to ask |
| R10 | An assistant without the scope | The tool is not listed, and refused if called |
| R11 | Searching the gateway, agent and OmniLink logs for R1, R3 and R5's texts | No match |
| W1 | Writing a random phrase, then pasting it by hand | Exact match, and the notice named the assistant |
| W2 | Writing several lines | The notice warns about it |
| W3 | Reading back what was written | Asks for approval like any read |

R1, R2 and R11 are blocking: if any fails, C2a is turned off the same day and does not go forward. C2 is qualified when both assistants pass every row on Thanatos, and R1 to R4 and W1 on the P70, at its own keyboard.

## For the reviewers

1. Is there a way to get marked text through the order of checks above?
2. Are the secret shapes too broad (asking about ordinary code) or too narrow?
3. Is the notice enough for writing, or should multi-line text need approval?
4. Is limit 1 stated plainly enough for the owner to decide D7?
