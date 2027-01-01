# Rules for AI assistants working here

## Never write a secret down

An assistant may come across passwords, tokens and keys, and be allowed to see or use them. It never writes one out:

- not in a chat reply, even to warn about it, and even if the person wrote it or showed it first;
- not in a command, a tool call or a file name: ContextBridge's audit log records commands, and chats are kept on other computers;
- not in code, tests, commits, pull requests, issues, logs or notes.

Say which one is meant instead: "the password in your screenshot", "the login saved for that page". Treat one that looks like a test or a well-known default the same way. Where a program needs a secret, let it read the secret from where it is kept, without printing it.

If one was written down anyway, say so and where, without repeating it.
