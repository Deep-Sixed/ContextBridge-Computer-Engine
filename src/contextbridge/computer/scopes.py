"""The scopes a caller's token, a device grant, and a federated MCP server can name."""

from __future__ import annotations

SCOPE_READ = "computer:read"
SCOPE_WRITE = "computer:write"
SCOPE_EXECUTE = "computer:execute"
SCOPE_PROCESS = "computer:process"
SCOPE_DESKTOP_OBSERVE = "desktop:observe"
SCOPE_MEDIA_DISCOVER = "media:discover"
# Phase 1 (docs/phase-1-system-admin-design.md). A scope is added here with the first tool that needs it.
SCOPE_ADMIN_WRITE = "admin:write"
SCOPE_LOGS_READ = "logs:read"
SCOPE_LOGS_SECURITY = "logs:security"
SCOPE_REGISTRY_READ = "registry:read"
SCOPE_DIAGNOSTICS_CRASH = "diagnostics:crash"
# Phase 2 (docs/phase-2-desktop-design.md): screen content at application level (milestone 2.3).
SCOPE_DESKTOP_APP_CAPTURE = "desktop:app_capture"
# Whole-desktop level (milestone 2.6), and seeing it live rather than one picture per call (docs/webrtc-desktop-design.md).
SCOPE_DESKTOP_CAPTURE = "desktop:capture"
SCOPE_DESKTOP_LIVE = "desktop:live"
# Using the mouse and keyboard: in the chosen applications, and anywhere. Both always with computer:execute.
SCOPE_DESKTOP_APP_ACT = "desktop:app_act"
SCOPE_DESKTOP_ACT = "desktop:act"
# Locking the screen changes the person's session, so it has a scope of its own rather than riding on
# desktop:observe.
SCOPE_DESKTOP_LOCK = "desktop:lock"
# Showing the consent prompt on someone's screen (milestone 2.3c); what may then be seen needs its own scopes.
SCOPE_DESKTOP_CONSENT_REQUEST = "desktop:consent_request"
# Native browser automation (disabled by default; never added to LEGACY_SCOPES).
SCOPE_BROWSER_OBSERVE = "browser:observe"
SCOPE_BROWSER_ACT = "browser:act"
# Checking for and listing disk backups (docs/disk-backup-design.md, milestone S2); never their contents.
SCOPE_BACKUP_READ = "backup:read"
# Starting and cancelling a disk backup (milestone S3). The image holds files no file tool may read.
SCOPE_BACKUP_CREATE = "backup:create"
# Starting, resuming and stopping a duplicate scan (duplicates.py): it only reads, but can keep a disk busy for hours.
SCOPE_DUPLICATE_SCAN = "computer:duplicate_scan"
# The clipboard (docs/clipboard-design.md). Images have a scope of their own: copied text is often a password, so
# a client that may see screenshots gets no text with them.
SCOPE_CLIPBOARD_OBSERVE = "clipboard:observe"
SCOPE_CLIPBOARD_READ_IMAGE = "clipboard:read_image"
# Searching a ledger a device offers through one of its own MCP servers. No built-in tool uses it: the device's
# owner names it as that server's `scope`, so reading files never implies reading the ledger.
SCOPE_LEDGER_READ = "ledger:read"
# RunnerPool's read-only status tools (`runnerpoold mcp`), offered by a device that runs it. Like ledger:read, no
# built-in tool uses it: reading files never implies seeing the runner pool, or the other way round.
SCOPE_RUNNERPOOL_READ = "runnerpool:read"
ALL_SCOPES = (
    SCOPE_READ, SCOPE_WRITE, SCOPE_EXECUTE, SCOPE_PROCESS, SCOPE_DESKTOP_OBSERVE, SCOPE_MEDIA_DISCOVER,
    SCOPE_ADMIN_WRITE, SCOPE_LOGS_READ, SCOPE_LOGS_SECURITY, SCOPE_REGISTRY_READ, SCOPE_DIAGNOSTICS_CRASH,
    SCOPE_DESKTOP_LOCK, SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST, SCOPE_BROWSER_OBSERVE,
    SCOPE_BROWSER_ACT, SCOPE_BACKUP_READ, SCOPE_BACKUP_CREATE, SCOPE_DUPLICATE_SCAN,
    SCOPE_CLIPBOARD_OBSERVE, SCOPE_CLIPBOARD_READ_IMAGE, SCOPE_DESKTOP_CAPTURE, SCOPE_DESKTOP_LIVE,
    SCOPE_DESKTOP_APP_ACT, SCOPE_DESKTOP_ACT, SCOPE_LEDGER_READ,
    SCOPE_RUNNERPOOL_READ,
)

# The scopes that existed before phase 1 (docs/phase-1-system-admin-design.md). Every default that once
# meant "all scopes" uses this instead, so a scope added to ALL_SCOPES later is never granted to an
# existing config, pairing or client without being asked for. It is a literal on purpose: it must not be
# derived from ALL_SCOPES, and it never changes when scopes are added.
LEGACY_SCOPES: tuple[str, ...] = (
    "computer:read",
    "computer:write",
    "computer:execute",
    "computer:process",
    "desktop:observe",
    "media:discover",
)
