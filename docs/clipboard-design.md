# Clipboard

Lets an assistant look at what you just copied. You press Windows+Shift+S on Thanatos and say "look at my clipboard on Thanatos, what's causing this error?": no saving, uploading or pasting. It works without the screen capture and remote desktop systems.

Status: **C1 is implemented.** The later milestones are a plan.

## Milestones

| | What | Tools | Scope |
|---|---|---|---|
| **C1** | Windows: what kind of content is there, and images | `get_clipboard_info`, `read_clipboard_image` | `clipboard:observe`, `clipboard:read_image` |
| **C2** | Text, both ways | `read_clipboard_text`, `write_clipboard_text` | `clipboard:read_text`, `clipboard:write` |
| **C3** | Putting an image on the clipboard | `write_clipboard_image` | `clipboard:write` |
| **C4** | From one device to another | `copy_clipboard` | the read scope on the source, `clipboard:write` on the destination |
| **C5** | Linux (X11, Wayland) and WSL | all of them | the same |

A scope is added to the code with the first tool that needs it.

## Decisions

1. **Reading images and reading text are separate scopes**, not one `clipboard:read`. People copy passwords, API keys and sign-in codes as text all the time. An assistant trusted with screenshots gets none of that, and approving it shows one plain line for each.
2. **Off twice by default.** The device's `clipboard` settings turn each tool on, and the scopes are in no existing grant, token or device ceiling.
3. **One look per call.** No watching, no history (Windows+V), and no counter or time that would tell a client when something new was copied. A client could still call repeatedly; every call is in the audit log.
4. **Content marked private is never read.** Password managers mark what they copy with `ExcludeClipboardContentFromMonitorProcessing`, `Clipboard Viewer Ignore`, or a zero in `CanIncludeInClipboardHistory` or `CanUploadToCloudClipboard`. One exception: a zero in `CanIncludeInClipboardHistory` alone does not count when the same program sets `CanUploadToCloudClipboard` to 1, that is, says the content may go to other devices. Windows 11's Snipping Tool marks its screenshots like that (seen 2026-12-30). The exception covers a picture on its own, never text. KeePass, KeePassXC and Chromium's password fields set both markers to 0 in their source code, so they stay refused. For marked content `get_clipboard_info` reports only `sensitive: true` and the names of the marks: not the type, and not the size, which would give away a password's length. There is no setting to turn this off.
5. **Only the pixels leave the device.** The image is decoded and encoded again on the device, so metadata and the colors under transparent areas are dropped.
6. **Copied files are not opened.** Their contents are for the file tools and their folder rules.
7. **Nothing while the session is locked.**
8. **The audit log never holds content:** only the content types and an image's size.

## Known limits

- **There is no prompt in C1.** An assistant with `clipboard:read_image` can look whenever it chooses, not only when you ask. Grant it only where that is acceptable. A prompt for each read would undo the point for screenshots; C2 needs local approval designed for text, where the risk is higher.
- **Marking is up to the program that copied.** A password copied from a plain text file is not marked. C1 returns no text, but a *picture* of a password is an image like any other.
- **Some programs copy a picture of text.** Spreadsheet cells arrive as both, so an image-only client can see them.
- **`computer:execute` reaches the clipboard anyway:** a command can read it. These scopes limit clients that don't have it.
- **The agent must run in the signed-in user's session** (`install-agent.ps1 -AtLogOn`): each session has its own clipboard.

- **Seeing the image depends on the client.** Claude sees it. In a test on 2026-12-29 ChatGPT got the image's details but not the picture, though it was sent the same result. Image results now carry their details as text only, in case ChatGPT preferred the structured copy; whether that helps has to be tested in ChatGPT itself, with a picture whose contents it can't have learned elsewhere.

## For C2 to decide

- How a person approves a text read (once, or for some minutes), and whether anything skips it.
- What to do about ordinary text marked private: Remote Desktop (`mstsc.exe`) puts a zero in both markers on text copied in its window, so C2 as designed would refuse it.
- Whether text that looks like a key or a sign-in code is refused, or needs approval each time.
- Writing: text put on the clipboard is one paste away from a terminal, so the person should be able to see that it was replaced, and by which client.
