# Accounts: site admin and user accounts (plan)

Status: PR 1 (accounts and sign-in) is implemented; see "User accounts" in the [README](../README.md#user-accounts) and [how it differs](#pr-1-as-built). PR 2 is implemented too; see [how it differs](#pr-2-as-built). PR 3 is a proposal. Statements about current behaviour were first checked against `main` at commit `8bb244d` and re-checked at `525d7ea` (2026-12-23); anything described as new still needs building and testing.

Today a ContextBridge gateway has exactly one person behind it, the **owner**. `contextbridge-admin owner-init` creates a passphrase and an authenticator (TOTP) secret, and every page that approves something checks for them: the consent page, `/activate`, and the `/devices` dashboard, whose Files page also reads and writes files on every device. Every device and every assistant grant belongs to that one owner.

This plan adds **user accounts**, so that one gateway can serve several people, each controlling only their own devices and assistants, while the person who runs the gateway keeps a separate **site admin** role.

The working example: one gateway, two people. The operator (DeepSixed) has `friday`, `thanatos`, `hermes`, `omnilink` and `p70`. Raven has `raven`. Each signs in to their own dashboard and sees only their own machines. Today `raven` is on the operator's dashboard and his assistants can reach it.

## Two ways to install

| | Standalone | Hosted (VPS) |
|---|---|---|
| Who it is for | One person, on the computer they work on | An operator serving several people, around the clock |
| Gateway runs on | The user's own computer, only while it is on | A small always-on Linux server ([vps-gateway.md](vps-gateway.md)) |
| Accounts | One: the site admin is also the only user | A site admin plus user accounts |
| Local MCP clients (Claude Code, desktop agents) | Work with no extra setup | Connect through the remote endpoint |
| ChatGPT and Claude on the web | Still need a public HTTPS URL, so a tunnel such as Cloudflare's running on that computer | The VPS's tunnel |

A standalone install is today's setup with accounts switched off: nothing in this plan changes it.

**Moving from standalone to hosted** follows the existing migration in [vps-gateway.md](vps-gateway.md#6-migrate-from-an-existing-gateway): copy `devices.json` and `oauth.json` to the VPS, keep the same `remote.public_url`, and point each agent's `gateway.url` at the VPS. The gateway id and every enrolled device key carry over, so remote agents are not reinstalled or re-enrolled, and assistant approvals keep working. One machine is the exception: the computer that ran the standalone gateway served its own files as the `local` device, which has no device key. It becomes an ordinary agent, enrolled once, and assistants are approved for it again. The hosted setup guide should script this move. The setup guide should ask which one you want first, and list the VPS requirements (Linux server, a domain on Cloudflare, outbound HTTPS) before the hosted steps.

## Roles

### Site admin (root)

- **Created at first setup, on the server.** Setup runs `owner-init` and will not finish without it: a passphrase plus an authenticator code, typed back before anything is saved. The gateway already refuses to open the remote endpoint until this exists.
  - First setup stays a command on the server, never a web page. A "first visitor becomes admin" web page can be claimed by a stranger if the site goes live before setup is done.
- **Signs in with the passphrase and authenticator only**, never Google, so the admin account and recovery never depend on an outside provider. The passphrase is changed on the Settings page, as now.
- **Sees the admin console:** **Settings** (as now) and a new **Accounts** page.
- **Accounts page:** every user account (name, email, how it signs in, last seen, number of devices and assistants). Opening one shows that account's devices, endpoints and grants, and call counts per device and assistant, read-only. Individual calls (tool, device, time) are visible only inside an admin session (below).
- **Being site admin grants no access to users' devices.** Signing in to the admin console lets the admin manage accounts and read metadata (device names, online status, usage counts). It does not let the admin, or the admin's assistants, list files, run commands or do anything else on a device the admin does not own.
- **Root access is a separate, explicit step.** To troubleshoot a user's device, the admin chooses **Open as admin** on that account and:
  - enters the passphrase and a fresh authenticator code again, even if already signed in;
  - names the device or devices and gives a reason;
  - ticks screen capture or managed-browser access separately if it is needed; both are off by default (see Decisions);
  - gets a time-limited admin session, usable only from the admin console, never by an assistant's OAuth token;
  - every call in it is audited with the session id and reason, and the user sees it on their own dashboard ("The site admin accessed `raven` on Nov 19 for: …").

  Each admin session is a server-side record bound to the admin account, the browser session that opened it, the device ids it names, and a fixed expiry: 30 minutes by default, at most 4 hours from the moment it opened, never extended. It can be ended early by the admin, by the user (**End admin access** on their dashboard) or by the admin signing out. Every admin action is a POST carrying the session's CSRF token, as dashboard changes are now.

  The user is told after the fact, not asked first, so the admin can troubleshoot a device whose owner is unavailable. A user may switch on **Require my approval for admin access** in their Settings; the admin's request then waits until they approve it. With that switched on there is no override in the application. An emergency override, if ever wanted, is a separate feature with its own design.

  This is a guarantee about the application, not about the machine it runs on. Someone with root on the gateway server can read the state files, change the code or edit the audit log, so the hosted privacy notice says that the operator of the server holds that power (see Decisions).
- **Account lifecycle:** invite, suspend, remove.
  - **Suspend** blocks sign-in, ends the account's dashboard sessions and any admin session on its devices, and makes every call on its devices refuse, including calls with OAuth access or refresh tokens that have not expired: the check is made on every request, not when a token is issued. The devices stay connected but serve no calls. Unsuspending restores the retained grants unchanged.
  - **Remove** revokes every OAuth client grant, access token and refresh token the account approved, ends its sessions and any admin session on its devices, and quarantines its devices: they stay enrolled (same device keys) but refuse every call until the admin transfers them to another account or deletes them. Nothing is restored if the same person is invited again.

### User accounts (seats)

- **Created only by invitation** at first. The admin issues an invite for an email address; the link (`https://invite.<your domain>/…`, single use, expires in 7 days) leads to account creation. Before the account is created, the page shows a short privacy notice that the user must accept (see Decisions). Sign-in is either:
  - **Continue with Google** (OpenID Connect: scopes `openid email` only, no offline access, so the gateway stores no Google tokens). The Google account's verified email must match the invite, so a forwarded link is useless to anyone else. The account is keyed on Google's permanent user id (`sub`), not the email, which can change.
  - **Email and password.** Here the invite link is a bearer credential: whoever opens it first can create the account, and possessing it does not prove the email address belongs to them. Until the gateway can send mail, the admin delivers it over a channel they trust (in person, or a message the invitee alone reads), and the account is marked *email unverified*. When mail sending exists, a password account must confirm a code sent to the address before it is verified. Passwords are stored as scrypt hashes, as the owner passphrase is now. A forgotten password is reset by the admin issuing a new reset link, also a bearer credential.
- **Sees the dashboard that exists today**, scoped to their account: Devices, Endpoints (assistant access), Files, Usage and Settings, showing only their own devices, files, assistants, copies and calls.
- **Adds devices** with the existing one-command installers and `/activate`, signing in with their own account instead of the owner passphrase. The device belongs to whoever approves it.
- **Approves assistants** (ChatGPT, Claude) on the consent page by signing in with their own account, and can only tick their own devices.

Open public sign-up (no invite) can come later, only after everything in PR 2 is in place.

## What stays the same

- **Device identity and pairing.** Ed25519 device keys, the agent connection, heartbeats, revocation and `contextbridge-admin pair` are unchanged. Accounts change only *who approves*, not how devices authenticate.
- **Device policy wins.** A device's own `agent.yaml` still caps what anyone, admin included, can do on it.
- **OAuth for assistants.** Same endpoint, same tokens, same per-device grants; each grant now also records which account approved it.
- **Existing state is kept.** Devices, enrolled keys, OAuth clients, grants and tokens all survive the upgrade (see Migration).

## Building it in three PRs

The order matters for safety. Today, anyone who passes the approval check can approve access to every device the config allows. If a second person could sign in before devices belong to accounts, they could approve access to the operator's machines.

### PR 1: accounts and sign-in, no change to device access

- Account records in the OAuth state file: id, kind (`admin` / `user`), email, email verified or not, Google `sub` or password hash, created, last sign-in, suspended, and the version of the privacy notice the user accepted with the time they accepted it. When the notice changes, users accept the new version at their next sign-in.
- `owner-init` creates the admin account. Existing installs: the current owner becomes the admin on first start.
- Invites, Google sign-in, email-and-password sign-in, the privacy notice with its recorded acceptance, and the Accounts page (list only).
- Audit log retention: `audit.retention_days`, with old entries pruned on rotation. The Usage page counts calls by reading that log and shows six months, so pruning at 90 days would silently shrink its totals. PR 1 therefore stores daily counts separately, without paths or commands, before it prunes anything.
- **User accounts can sign in but approve nothing yet.** Consent, `/activate` and the whole device dashboard, Files page and its JSON requests included, still require the admin. A signed-in user sees "Your account is ready; devices come in the next release."
- Acceptance tests:
  - migration of a real single-owner state file, and of a file with several clients and grants, is idempotent and leaves a backup;
  - a user account cannot approve consent or activation, or list, read or upload a file, by page or by direct request;
  - user sessions are counted apart from the admin's: today at most 10 dashboard sessions exist and a new sign-in drops the oldest, so a shared limit would let users sign the admin out;
  - pruning the audit log leaves the Usage totals unchanged;
  - invites expire, work once, and are invalidated by a newer one; a Google sign-in whose verified email differs from the invite is refused; a password account created from an invite is marked *email unverified*;
  - Google ID token checks: bad signature, wrong `iss` or `aud`, expired, wrong nonce, and `email_verified: false` are each refused;
  - sessions expire, are revoked by password change and **Sign out everywhere**, and user sign-in failures never lock the admin out.

#### PR 1 as built

- Accounts are off until `remote.accounts.enabled` is set, so a standalone gateway shows nothing new.
- Invite links are `<public_url>/account/invite?token=…`, not a separate `invite.` hostname, so they need no extra DNS or tunnel route. The access log leaves the token out.
- PR 1 rewrites only `oauth.json`, in one rename, so it needs no `migration.json` marker. PR 2, which changes two files, adds it.
- Adding Google to a password account, or a password to a Google account, came with PR 2.
- Old audit entries are pruned at startup and then daily.

### PR 2: ownership and enforcement

- Every device in the registry gets an `owner` (account id); every grant gets the account that approved it.
- **Authorization uses the device id, never its name.** Each device already has a permanent id in the registry (`dev_…`). Today OAuth grants list devices by name; PR 2 stores device ids in grants, admin sessions, ownership records and audit events, and treats names only as labels. Renaming a device changes nothing about who may use it, and a new device given an old device's name inherits nothing.
- Consent, `/activate` and the dashboard work for user accounts, each limited to the signed-in account's devices.
- Every tool call checks that the grant's account owns the device. Admin-session calls are checked against the session's devices and expiry instead. Calls to a quarantined or suspended device are refused.
- **Every path that reaches a device goes through the same ownership check**, not only MCP tool calls. These exist on `main` today and each needs it:
  - **Files page.** It calls devices as `owner_dashboard` and sees every copy job. It must act as the signed-in account, on that account's devices and copies only.
  - **Copies, folder syncs and direct transfers** (`copy_file`, `sync_folders`, [direct transfers](p2p-transfers.md)). Source and destination must belong to the caller's account, checked again before each chunk as the grant is now. Copying between two accounts is refused.
  - **Wake-on-LAN** (`wake_device`). The gateway sends the packet through a relay on its own authority, so the caller's grant is never checked against the relay. The computer being woken and its relay must belong to the same account.
  - **Managed browser.** Browser instances are kept apart by client and grant. A device leaving an account ends them (see the transfer steps).
  - **Upload sessions and sync records.** `transfer-owners.json` and `sync-state/` are keyed by device name. They move to device ids.
- **Config that names devices.** `remote.allow_devices` and `wake.targets` list names, which stop being unique. A bare name means the admin's device, and `account/name` means a user's. `remote.allow_devices` and `remote.allow_scopes` stay gateway-wide ceilings set by the operator: no account can exceed them.
- **An OAuth client belongs to one account**, the one that first approves it. Another account trying to approve the same client is refused and told to connect again, which registers a new client. Without this, a re-authorization, which today finds the grant to replace by client id alone, could revoke another account's grant.
- **Limits are per account.** The gateway keeps at most 50 registered clients and never evicts one with a working grant, so one account could use up every slot. Each account gets its own cap, below the total.
- **Gateways that connect for several assistants**, such as OmniLink ([gateway-federation.md](gateway-federation.md)), register one client per assistant. Each belongs to the account that approves it, and the Endpoints page's gateway groups and **bulk revoke** cover only the signed-in account's grants. ContextBridge cannot see which person is behind such a gateway, so approving one means trusting everyone it lets in; the consent page says so.
- The admin's **Open as admin** session, quarantine, and **Transfer device** (moving `raven` to Raven's account is the first real use).
- **A transfer never carries permissions across, and the device stays blocked until it is complete.** The registry lock makes the gateway's own state change atomic, but it cannot stop a process on the agent; that needs the agent's confirmation. The gateway:
  1. marks the device *in transfer*, so every new call to it is refused;
  2. cancels calls waiting on it, and sends the agent a new `release` message asking it to end everything it is running for that device's current owner: commands and sessions (`start_process`), managed browser instances, and unfinished uploads and direct transfers, whose partial files it deletes. The gateway stops its own copy jobs that involve the device. Each transfer attempt gets a fresh random operation id, carried in `release` and echoed in `released`; the gateway accepts a `released` only if its id matches the attempt now in progress, so a late reply to an earlier or cancelled attempt can never complete a retry. The agent replies `released` once all of that has ended. Today's protocol has no such message. The closest, `revoke_owner`, ends only browser instances, goes only to agents connected at that moment, and is never confirmed. So PR 2 adds `release` as a feature the agent announces, like `browser_revoke_v1`;
  3. removes the device from every grant that names it (access and refresh tokens stay valid for the client's other devices, but no longer reach this one; a grant that loses a browser scope gets a new revision, as it does now) and ends any admin session on it;
  4. sets the new owner and clears *in transfer*.

  The transfer completes only after `released` arrives. If the agent is offline, too old to support `release`, or does not answer, the transfer stays *pending*: the device refuses every call, the console shows why, and the transfer finishes when the agent next connects and confirms, or when the admin cancels it or deletes the device. It is never reported as done without that confirmation. If any gateway step fails, the device likewise stays *in transfer* until the admin retries or the startup check reconciles it. The device starts with no assistant access under its new owner, who approves their own assistants. Only the device's identity (its key, name and registry scopes) moves. A command already running on the device when step 2 runs is killed, not allowed to finish.
- **Device names become unique per account**, not per gateway: two people may each have a `laptop`. Tools address a device by name within the caller's account; the admin addresses `account/name`.
- **The local static token** (`CONTEXTBRIDGE_COMPUTER_TOKEN` on 127.0.0.1:8791) reaches every device today. On a hosted gateway it is limited to the admin's own devices; it never reaches a user's device, and suspension or quarantine applies to it like any other caller. `contextbridge-update-fleet` and `contextbridge-failover` work through that token, so they too reach only the admin's devices. A user updates their own agent by running the installer again, which upgrades it in place and keeps its identity. The fleet update lists users' devices as skipped, with their agent versions, so the operator can see who is behind.
- Acceptance tests:
  - **isolation:** one account can never list, call, approve or see usage for another's device, by name, by id or by a crafted request;
  - **other paths:** the isolation tests also cover the Files page, copies and syncs with one end in each account, direct transfers, waking through another account's relay, another account's upload and copy ids, and a client id already bound to another account;
  - **limits:** one account at its client cap cannot stop another from connecting an assistant;
  - **immutable ids:** two accounts each with a `laptop` never reach each other's; renaming a device leaves its grants unchanged; a device enrolled with a removed device's name gets none of its grants;
  - **admin role:** without an admin session the admin's console, assistants and local token cannot call a user's device;
  - **admin sessions:** a session reaches only its named device ids; screen capture and browser tools are refused unless they were ticked when it opened, and the user's notice names them; it ends at its expiry and cannot be extended; it ends when the user or admin ends it; a POST without its CSRF token is refused; with **Require my approval** on, no session opens until the user approves;
  - **transfer:** a call waiting during the transfer fails; a `released` carrying a previous attempt's operation id is ignored and the transfer stays pending; a running `start_process` session, a browser instance and an unfinished upload of the old owner are gone before `released` is accepted; afterwards the old owner's access and refresh tokens are refused on that device but still work on their other devices; the new owner has no grant until approving one; a transfer interrupted after step 1 leaves the device refusing calls, and the startup check reconciles it;
  - **suspend and remove:** an unexpired access token and a refresh token are both refused while the account is suspended and work again after unsuspending; after removal they never work again; an admin session on the account's devices ends; quarantine refuses calls without deleting the device.

#### PR 2 as built

Built first, because everything else depends on it. Then what users need to use their own devices.

- **State.** Devices have an `owner` and grants an `account`. The admin is written as `admin` in both, not as the admin's account id, because there is exactly one. Grants and pending approvals name devices by id. Both files are upgraded with the marker described under Migration.
- **Enforcement.** Every call says whose it is, and a device name is looked up only among that account's devices. The gateway refuses a call that does not say. This covers assistants, the local token, copies, syncs, direct transfers, uploads and the Files page. Tool-call events in the audit log carry the account and the device id.
- **Clients** belong to the first account that approves them, and each Endpoints page and its bulk revoke cover one account's only. A user account may have 10, apart from the 50 shared by the admin and clients nobody has approved.
- **Suspended accounts'** access and refresh tokens are refused, and work again after unsuspending.
- **`transfer-owners.json` and `sync-state/`** are not emptied. Their old entries are under device names and are no longer matched, except for the gateway's own computer, whose id is unchanged.
- **Consent** first asks who is approving, and names no device until they have signed in. This also ends today's exposure of the admin's device names on that page, when accounts are on. The admin's passphrase and code are checked once, for that one request.
- **`/activate`** gives the device to whoever approves it. With accounts on, the installer is no longer told at the start that a name is taken, because that would reveal another account's devices; the approval page says so instead.
- **Pages.** `/account/devices` is the same dashboard, made for one account on each request. Usage counts calls per account, also after old audit entries are deleted.
- **The privacy notice** changed, so each user accepts it again.
- **Transfer device** works as step by step above, from the admin's Devices page and for the admin's own devices only; a user cannot transfer theirs. The gateway asks again on every new connection, with a fresh operation id, and takes the device out of the old owner's grants and unused authorization codes before the new owner gets it. Three additions to the plan: sessions that already ended are forgotten too, because the new owner could otherwise read their output; an active screen access session ends; and the name is reserved in the new account meanwhile. MCP servers the agent runs are the device's, not a caller's, and are not restarted.
- **Removing an account** quarantines its devices first and then deletes the account, its clients, grants, codes, links and sync records in one write, so an interruption leaves the devices blocked and removal can be repeated. A quarantined device lets go of what was running through the same `release`. It can be transferred to a user or to the admin, or deleted. The transfer page warns that it may still be the person's own computer, and the privacy notice says this can happen. Log entries and daily counts stay under the account's id.
- **Open as admin** opens the Files page, which is all the admin console can do on a device today. Commands, screens and the managed browser are not offered, so there is nothing to tick for them yet; when the console gets one of these, decisions 6 and 7 apply to it. Changing files needs its own tick. The session has its own cookie, so the dashboard's 15-minute sign-in can be renewed without ending it, and both are needed for every page. The account page shows devices, assistants and past sessions; call counts per device and assistant are not built, and neither is a view of individual calls. **Require my approval** has one way past it: the admin can make a password reset link and use it to sign in as the user. This cannot be prevented while the admin delivers those links, so the user's Settings lists each one, and all their pages show for 30 days that one was used.
- **Remote desktop** is only on the admin's own dashboard, for the admin's own devices. Its session is ended, and gone from the device, before a transfer is confirmed. A user's dashboard has only the pages named in its list, so a new admin page is not offered to users by accident.
- **Waking** works within one account. `wake.targets` takes `<account id>/<name>`, whose relays are that account's devices.
- **Sign-in methods.** Connecting Google takes the current password and the Google account of the same address. Adding a password takes a new Google sign-in. The last method cannot be removed.
- **The fleet update** lists users' devices as skipped, with owner and version, and refuses a fleet file that names a transferred device. For this the gateway now saves an agent's version whenever it connects; before, it kept the one from enrollment.

PR 2 is complete, apart from what the points above say is not built.

### PR 3: installation and onboarding

- First-run setup asks **Standalone or Hosted**. Hosted lists the VPS requirements (Linux server, a domain on Cloudflare, outbound HTTPS) before any step that depends on them.
- A scripted standalone-to-hosted move (above).
- Customer onboarding: invite email or link text, the first sign-in, adding the first device, connecting an assistant.
- Updates to `README.md`, `docs/vps-gateway.md` and the installers.

## Migration

On first start of PR 1, and again on PR 2, the gateway upgrades its state files in place, once:

1. The existing owner (passphrase hash and TOTP secret) becomes the admin account. Nothing about signing in changes for the operator.
2. PR 2: every existing device is assigned to the admin account, and every existing client and grant to the admin. Device names in grants, including per-device scopes and pending re-authorization requests, become device ids. A name that matches no active device is dropped and logged, never guessed. `local` keeps its reserved id. Assistants keep working with no reconnect.
3. The admin then invites Raven, and transfers `raven` to her account. The operator's grants on `raven` are revoked at that moment, and Raven approves her own assistants.

**How the migration protects the state:**
- Before changing anything it copies `oauth.json` and `devices.json` to timestamped backups, mode 0600, in the same `state` folder.
- Each file is rewritten to a temporary file and renamed into place, so a crash leaves either the old or the new version of that file, never half of one. A version number in each file records which migrations have run, so a second run changes nothing.
- The two files are not replaced together, so a crash between them could leave one migrated and one not. Before writing either, the migration writes a marker file (`state/migration.json`) naming the migration, the target versions and the backups. It removes the marker only after both files are in place. On start, a gateway that finds the marker finishes the migration if both backups are intact and each file is at either its old or its new version, and otherwise refuses to start and says which backups to restore. Tests crash the migration after the first file and after the second, and check both recover.
- If the migration fails, the gateway refuses to start and names the backups to restore. Restoring them and starting the previous release must work; the tests cover that rollback.
- `transfer-owners.json` and `sync-state/` are not migrated: PR 2 starts them empty. Unfinished uploads start again, and the next sync of each folder pair compares file contents once. Neither holds a permission.
- Today the state files are locked only during each write; a second gateway process on the same `state` folder is not stopped, and the dashboard merely warns about it. PR 1 adds a single-instance lock on the folder, held for the gateway's lifetime, so a second process refuses to start, and the migration takes it before running. Copied state is a different risk: two servers started from copies of the same files share a gateway id and would both accept the same devices and tokens. The VPS guide's rule stands: stop the old gateway before starting the new one, and never run both.

The migration is tested on a single-owner state file like today's and on one with several clients, grants and devices.

## Sign-in security

These apply to user accounts; the admin keeps today's passphrase-and-authenticator rules.

- **Sessions.** A signed-in session lasts 15 minutes of activity and at most 12 hours, in an `HttpOnly`, `SameSite=Strict`, `__Host-` cookie as now. Sessions are stored server-side so they can be revoked. Changing a password, resetting it, suspending the account or the user choosing **Sign out everywhere** ends every session of that account.
- **Rate limits.** Password sign-in failures are limited per account and per client address (for example 5 per 15 minutes), counted separately from the admin's lockout so a stranger cannot lock the admin out of recovery. A locked account says so without revealing whether the email exists.
- **Passwords.** At least 12 characters, checked against a list of common passwords, stored as scrypt hashes.
- **Invite and reset links.** Random 256-bit tokens, stored only as hashes, single use, short-lived (invites 7 days, password resets 1 hour), invalidated when a newer one is issued. They are delivered by the admin (copied link) until the gateway can send mail.
- **Google sign-in.** Authorization code flow with PKCE, a `state` value and a nonce. The ID token's signature, `iss`, `aud`, `exp` and `nonce` are checked, and `email_verified` must be true.
- **Account linking.** An account is tied to one Google `sub` at creation, through an invite whose email matches the verified Google email. A later sign-in matches on `sub` only, never on email, so a changed or reassigned Gmail address cannot take over an account. Adding Google to a password account, or a password to a Google account, needs the user signed in to the account first. The admin can unlink a sign-in method but cannot sign in as the user.

## Audit

New events, in the computer audit log with the existing ones: `account_invited`, `account_created`, `account_signed_in`, `account_sign_in_failed`, `account_suspended`, `account_removed`, `device_quarantined`, `device_transferred`, `admin_session_started`, `admin_session_ended`. Tool-call events also record the `account` that owns the grant.

Sign-in failures for user accounts are counted separately from the admin's lockout, so a stranger failing Google or password sign-in cannot lock the admin out of recovery.

## Decisions

1. **Name.** The product stays **ContextBridge** (`contextbridge.app`). A commercial brand, if ever needed, is a separate legal exercise and outside this plan.
2. **Admin sessions.** 30 minutes by default, at most 4 hours. The user is told afterwards on their dashboard; a user can require approval in advance instead.
3. **Usage the admin sees.** Call counts per account, device and assistant. Individual calls are visible only inside an audited admin session, like any other root access.
4. **Who may invite.** The site admin only, while ownership enforcement (PR 2) is new. Invites are single use and expire after 7 days. Users inviting others to share a device can be considered later.
5. **Privacy notice.** Shown on the invite page and accepted before an account is created. It states:
   - that on a hosted gateway the user's commands and file contents pass through the operator's server and Cloudflare;
   - what the gateway stores about them: account details, device names and system information, assistant approvals and the history of changes to them, daily call counts, and an audit log of every call (tool, device, time, and paths or commands as sent, but file contents only as a size and hash), kept for 90 days by default (`audit.retention_days` in the config, which hosted setup requires to be set before the first invite, and which the notice quotes);
   - that the site admin sees call counts, and can open an audited admin session on their devices that they see on their dashboard, or must approve if they choose;
   - that whoever has root access to the server itself is not bound by the application's controls and could read or alter its data and logs.
6. **Screens and browsers in an admin session.** Off by default. `desktop:app_capture`, `browser:observe` and `browser:act` are left out unless the admin ticks them separately when opening the session, and the user's notice names the ones that were ticked.
7. **Consent at the computer.** If the design in [#142](https://github.com/Deep-Sixed/ContextBridge/pull/142), where the person at the computer agrees before an AI sees or controls the screen, is adopted, it applies to admin sessions too. Only the account that owns a device can set its standing authorizations.

## Related pull requests

- [#30](https://github.com/Deep-Sixed/ContextBridge/pull/30) lets the single owner approve clients by signing in with Google. This plan keeps the admin on passphrase and authenticator, so it replaces #30.
- [#91](https://github.com/Deep-Sixed/ContextBridge/pull/91) names connections, so two people's ChatGPT can be told apart under one owner. Accounts separate people instead. If #91 merges first, its connection names, and its "reconnecting replaces the earlier grant" matching, must work within one account only.
