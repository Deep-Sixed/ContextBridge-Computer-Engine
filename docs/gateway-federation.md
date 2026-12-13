# Milestone 7b: gateway federation visibility

Status: design and implementation, draft. Counterpart of OmniLink ACP milestone 7a
(Deep-Sixed/OmniLink PR #58, `docs/phase-7.md`), which is the integration contract this note relies on.

## Problem

ContextBridge and OmniLink ACP are independent gateways. Some AI clients reach ContextBridge
*through* OmniLink: for each OmniLink principal (`chatgpt`, `claude`, `claude-2`, `claude-code`, `owner`)
OmniLink registers its own OAuth client with ContextBridge (RFC 7591) and the owner approves it on
ContextBridge's consent page. Until now the dashboard's Endpoints page listed those delegations in the same list as
direct assistant connections (ChatGPT, Claude, Codex, OpenCode...). On 2026-12-12 that mixture led the owner
to revoke OmniLink's grants while meaning to clean up direct ones.

7b makes the relationship visible on ContextBridge's side. It adds **no** dependency on OmniLink: nothing is
pushed to OmniLink, no OmniLink endpoint is required, and ContextBridge works the same without it.

## Non-goals and invariants

- **Gateway identification grants nothing.** Grouping is a presentation of the OAuth state. It never changes a
  scope, a device, a token, a consent decision or a policy check. No code on the authorization path
  (`provider.py`, `authz.py`, the scope checks) reads anything this milestone adds. A test proves that grouping
  leaves the stored state byte-for-byte identical.
- Consent, token, refresh, revocation (RFC 7009) and device enrollment behave exactly as before.
  `_check_redirect` and `remote.allowed_redirect_hosts` are unchanged. Registration also behaves as before, with one
  owner-approved exception: when the client table is full, a registration with no remaining access can now make
  room (see "Client capacity" below). That decision reads only stored grants and codes, never the gateway grouping.
- No new public endpoint. The new routes are dashboard routes: behind the owner's passphrase and authenticator
  session, POST-only, CSRF-checked, like every other dashboard change.
- No credentials or tokens are ever shown. The view reads client metadata and grant summaries; token hashes are
  never copied into anything it renders or into the new ended-grant records.

## What OmniLink sends (7a contract)

| Field | Value |
| --- | --- |
| `client_name` | `OmniLink for <principal>` |
| `software_id` | `omnilink-acp` |
| `software_version` | OmniLink's version, e.g. `0.1.0a1` |
| `client_uri` | OmniLink's public origin, e.g. `https://acp.omnilinkacp.com` (hosted links only) |
| `redirect_uris` | hosted: `<origin>/delegation/callback`; offline CLI: `http://127.0.0.1:<port>/callback`, no `client_uri` |

`register_client` already stores the registration with `model_dump(mode="json", exclude_none=True)`, so these
fields are on disk unchanged (pydantic may add a trailing `/` to `client_uri`). No protocol change is needed.

## Trust model: claimed versus verified

Anyone can register a client and put anything in `client_name`, `software_id`, `software_version` and
`client_uri`. Those fields are **claims**. They are displayed as such and never decide anything.

The **redirect origin** is the one thing ContextBridge verifies itself:

1. ContextBridge only accepts redirect URIs on hosts in `remote.allowed_redirect_hosts` (`_check_redirect`).
2. It only ever sends authorization codes to a registered redirect URI.
3. Clients are public (PKCE), so a code is only useful to whoever receives it at that redirect URI.

So whatever a client claims, the tokens of a client whose redirect URIs are all on one origin can only end up with
whoever operates that origin. That is why the **group key is the verified redirect origin**, never a claimed field,
and why a client's claims are only accepted as a *label* when they agree with that origin.

## Classification

Each stored client is classified by `oauth/gateways.py` (pure functions, no I/O):

**Gateway member (verified grouping)**, when all of:
- `software_id == "omnilink-acp"`;
- it has at least one redirect URI, and every redirect URI is `https` on one and the same origin;
- that origin's host is in `allowed_redirect_hosts` *today* (the list may have shrunk since registration);
- `client_uri` is present and has that same origin (scheme, host, port; trailing `/` and path ignored).

`client_uri` is required for grouping, not just compared when present: by contract, hosted OmniLink links always
send it, and the only registrations without it are offline CLI links on loopback, which have no public
endpoint to group under (see below). Requiring it means a client that only claims `software_id` and redirects to,
say, `chatgpt.com` cannot appear as a gateway.

**Spoof indicators (never grouped, flagged)**: a client that claims `software_id: omnilink-acp` but fails
the rule above: `client_uri` disagrees with the redirect origin, redirect URIs span several origins, a redirect
host is no longer allowed, a redirect is not https, or a non-loopback registration lacks `client_uri`. It is
listed with direct connections, with a warning tag naming the mismatch.

**Offline CLI link**: `software_id: omnilink-acp`, every redirect on loopback, no `client_uri`. This is what 7a's
CLI link sends. It has no public endpoint, so it is not grouped; it is listed with direct connections with a neutral
"claims OmniLink CLI link" tag. (Loopback redirects are only possible if the owner allowed `127.0.0.1`.)

**Possible gateway delegation (legacy, unverified)**, when all of:
- no `software_id`;
- `client_name` is `OmniLink for <principal>`;
- every redirect URI is exactly `https://<host>/delegation/callback` on one origin whose host is allowed.

**Direct**: everything else, exactly as listed before.

### Legacy registrations: decision

Every OmniLink delegation in production today is legacy (made before 7a, so no `software_id`, `software_version`
or `client_uri`). If they stayed in the direct list, 7b would not help with the very situation that caused the
incident until every principal is re-linked.

So legacy registrations matching the rule above are shown in the **Connected gateways** section, but in their own
clearly separate sub-list, labelled *"Possible gateway delegations — unverified, registered before gateway
metadata"*. Justification:

- The redirect origin is verified (allowed host, code only usable there), so "these tokens go to
  `acp.omnilinkacp.com`" is a true statement whatever the client is; only the OmniLink attribution is a guess
  from `client_name`.
- They are **not** gateway members: they do not count toward the gateway's principal list, are not covered by
  the gateway-wide revocation, and carry no verification badge.
- Nothing about authority changes: they keep exactly their grants, managed with the same per-grant controls.

The rule does not pin a host: a legacy-shaped registration on another allowed host (say `chatgpt.com`) becomes a
possible delegation *of that origin*, in its own card marked unverified. It is never merged with
`acp.omnilinkacp.com`, because the group key is always the redirect origin.

Once a principal is re-linked under 7a, the new registration is a verified member; the legacy client's grant is
revoked by OmniLink (RFC 7009) and the legacy entry shows as revoked/superseded.

## What the dashboard shows

Endpoints page, between the remote endpoint and the direct list:

**Connected gateways** — one card per verified redirect origin:
- **Public endpoint**: the verified origin (verified: it is the redirect origin on an allowed host).
- **Claims** (marked "self-reported"): product (`software_id`), versions (`software_version`), `client_uri`.
- **Discovery check** (optional, see below): not checked / issuer matches / failed, with when.
- **Delegated principals**: the part of `client_name` after `OmniLink for `, shown as a claim. For each principal,
  each of its clients and grants, newest first:
  - status: **active**, **revoked**, **superseded** (replaced by a re-authorization of the same client, or by a
    newer registration for the same principal in the same group that holds an active grant), **expired**;
  - devices and scopes (per device);
  - authorization history (the grant's change history: paired, re-authorized, owner changes, revocation).
  Active grants use the same per-grant panel as direct assistants: per-device permissions, re-authorization and
  individual revocation, through the existing routes and checks.
- **Revoke all of this gateway's access**: confirmed, see below.
- **Possible gateway delegations** for that origin (legacy, unverified), if any; a legacy-only origin gets a card
  with only this sub-list and no gateway-wide action.

**Direct assistant access** — the existing list, minus gateway members and possible delegations, plus spoof and
CLI-link tags where they apply.

### Ended grants

The store drops a grant from the state file at the next write once it is revoked or expired, so before 7b a
revoked OmniLink grant simply vanished. To show status and history, `OAuthStore._prune` now keeps a short
**ended-grant record** on the client (`ended_grants`, at most 5 per client): grant id, created, ended at, why
(revoked / superseded / expired), by whom when known, devices, per-device scopes, and the last 10 history entries.
It contains no token hash. It is informational: nothing reads it on the authorization path. Clients that ended
before 7b show "no grant history kept" and are still classified.

`revoke_grant` gains an optional `by` (owner dashboard, client RFC 7009, refresh-token reuse) stored with the
revocation; `create_grant(supersedes=...)` marks the replaced grant `superseded_by`. Both are additive fields.

## Gateway-wide revocation

`POST /devices/gateways/revoke` with the gateway's origin:
1. First POST shows a confirmation page listing every principal and grant that will be revoked, and states that
   possible legacy delegations and direct connections are not affected. It carries a fingerprint of that exact
   set of grant ids.
2. The confirming POST recomputes the set; if it changed (a grant appeared, ended, or a client changed group)
   the owner is shown the confirmation again instead of revoking a set they did not see.
3. Each grant is revoked with `revoke_grant(by="owner")`, the same as an individual revocation. Clients are kept
   (not forgotten), so the dashboard keeps showing them as revoked and OmniLink sees `invalid_grant` on its next
   refresh, which it shows as "revoked upstream". Getting access back needs a new consent.

Audit: one `oauth_grant_revoked` per grant (`by=owner_dashboard`, `via=gateway`, `gateway=<origin>`), then one
`oauth_gateway_revoked` with the origin and the grant and client ids. Individual revocations and permission
changes keep their existing audit events.

## Optional verification: discovery check

A verified group can be checked against `<origin>/.well-known/oauth-authorization-server`, which OmniLink serves
publicly. The check passes when the document's `issuer` equals the origin. This shows the origin runs an OAuth
authorization server that names itself that origin; it is still not proof that it is OmniLink, and it changes
nothing about authority. It is shown separately from the claims.

It runs **only when the owner presses "Check discovery"** (a CSRF-checked POST), in the background, and the
page never waits for it: the POST returns immediately and the result appears on the next load. Rationale: the
gateway makes no outbound request the owner did not ask for.

Protections (`gateways.fetch_discovery`):
- https only; the host must be in `allowed_redirect_hosts` *and* be the origin of a verified group;
- the host is resolved once; every address must be globally routable (no private, loopback, link-local,
  reserved, multicast or unspecified), unless `allow_private` is set (tests only; there is no config knob);
- the request goes to the checked address with the host name as `Host` and TLS SNI, so certificate validation
  still applies to the name and DNS cannot be rebound between check and connect;
- no redirects followed, environment proxies ignored, 3 s total deadline, 64 KiB response limit, JSON only;
- one check at a time per origin, results cached in memory only.

## Compatibility

- Pre-7a OmniLink registrations: handled as possible delegations or direct, never as members; nothing breaks.
- Pre-7b state files: no migration; `ended_grants`, `revoked_by`, `superseded_by` are optional.
- Other clients: unchanged. The direct list shows the same entries as before minus gateway/possible ones.
- OmniLink releases with and without 7a keep working: the protocol is unchanged.

## Open decisions for the owner

1. Showing legacy registrations as "possible gateway delegations" (this note) versus listing them with direct
   connections until re-linked.
2. Whether the gateway-wide revocation should optionally include the possible legacy delegations of the same
   origin. It does not today, so on production, until re-linking, there is nothing for it to revoke.
3. Whether the discovery check should also run automatically in the background (with a cache) instead of only
   on request.
4. *Decided 2026-12-12:* registrations with no remaining access are evicted when the table is full (see
   "Client capacity" above). Still open within it: whether grants that merely expired should count as ended
   (they do now), and the trade-off of protecting never-approved clients with a consent request in progress
   (open consent requests can hold slots; see above).
5. Whether legacy matching should be pinned to a configured gateway origin (for example a new
   `remote.gateway_origins` setting), so that a legacy-shaped registration on another host stays with direct
   connections. Not done, to keep 7b free of new configuration.
6. Draft PR #91: which merges first, and whether to adopt the proposal above (7b's classification first, #91's
   connection panels and "Revoke idle connections" only within direct access, and the principal as the
   connection name for gateway delegations).
7. Whether other gateways than OmniLink (another `software_id`) should be recognised; today only `omnilink-acp`.

## Client capacity: evicting registrations with no remaining access (owner decision)

**Decided by the owner on 2026-12-12** (formerly open decision 4). Every OmniLink re-link registers a new client
and ends the old one's grant; ChatGPT and Claude do the same when a connector is added again. Ended clients stayed
`authorized` forever, and `_make_room` could only evict never-approved clients, so after enough re-links the
table (`MAX_CLIENTS`, 50) filled and every registration was refused ("the upstream refused the registration").

`OAuthStore._make_room` now frees **one** slot, only when the table is full, choosing in this order and oldest
registration first within each step:

1. clients the owner never approved (unchanged);
2. approved clients whose newest ended grant was **superseded** (`superseded_by`, or #91's `replaced`) and
   that hold no usable grant;
3. any other approved client with no usable grant: all its grants revoked or expired, or none recorded
   (clients that ended before 7b).

Never evicted:
- a client with a usable grant (not revoked, refresh token not expired);
- a client with an authorization code issued but not yet exchanged;
- a client with a consent request in progress (an unexpired request awaiting the owner), **approved or not**.
  The provider passes these as `protect`.

If nothing qualifies, registration is refused as before. The cap is unchanged.

**Ordering, not privilege.** Steps 2 and 3 apply the same eligibility rule; preferring superseded clients only
decides which of several eligible clients goes first. A client whose access was replaced is the most clearly
obsolete. The order is kept because it is deterministic and does not depend on what a client claims to be.

- **Facts only.** Eligibility comes from the stored grants and codes alone. Names, claimed metadata
  (`software_id`, `client_uri`, ...) and 7b's gateway grouping play no part, so direct, gateway, legacy and
  spoofed clients are treated the same way. 7b's display-only "superseded by a newer registration" label is *not*
  used.
- **Under the lock.** Eligibility is decided inside the same exclusive state-file lock as the write, so a
  concurrent approval, code exchange, refresh or revocation is seen as it is at that moment. Approval (`save_code`)
  marks the client approved and stores its code in one locked step, after which the code protects it. An approval
  whose client was evicted meanwhile puts it back (`client=` snapshot), as it already did for never-approved clients.
- **A consent request in progress protects even a never-approved client** (owner requirement). Before, such a
  client could be evicted and the owner's approval put it back; that reinstatement remains as a fallback.
  *Trade-off for the owner:* `/authorize` needs no credentials, so someone could register up to 50 clients and keep
  a consent request open on each (requests last 10 minutes; at most 3 per client and 100 in all). While they keep
  that up, new registrations are refused until a request expires or the owner revokes something. Before, the
  oldest never-approved client simply made room. A possible mitigation is to protect never-approved clients only
  while a consent page has actually been opened, or only the most recent few.
- **Expired grants count as ended.** A grant whose refresh token has expired carries no authority, and
  without this, a client whose last grant simply lapsed would hold its slot forever. This goes slightly beyond
  "revoked or superseded"; the owner may narrow it.
- **Old tokens never regain authority.** An evicted client holds only revoked or expired grants, and the
  store drops those from the grants table before it evicts anything (the prune runs first under the same lock).
  A refresh or token exchange that names an evicted client fails closed with `invalid_client`. A refresh that
  raced with the eviction finds its grant already revoked and fails (`invalid_grant`). Client ids are issued by
  the server, so a client cannot choose to re-register under an old one. Even a store-level re-registration under
  the same id is a new, unapproved client with no grants, ended-grant records or tokens. A client that returns with
  its old client id has to register again and be approved again. OmniLink already treats `invalid_client` as "revoked upstream", so
  OmniLink is unaffected.
- **Audit.** Each eviction is logged as `oauth_client_evicted` (client id, name, reason
  `never_approved` / `superseded` / `all_grants_ended`, the client it made room for, and its ended grant ids).
  Revocations keep their own `oauth_grant_revoked` events.
- **History is kept, not silently lost.** For an approved client, the eviction keeps a record in the state file
  (`evicted_clients`, newest 20): id, name, registration metadata (redirect URIs, `software_id`,
  `software_version`, `client_uri`; never `client_secret`), when it was registered and evicted, why, and its
  ended-grant records, which hold no tokens or hashes. The Endpoints page lists them under **Removed
  registrations**. Never-approved clients never held access, so no record is kept for them (as before).
- **#91.** #91's `replaced` grants count as superseded (step 2). #91 revokes at token issue, which only makes
  more clients eligible; it never makes a client with a usable grant eligible.

## Relationship to draft PR #91

Draft PR #91 ("One panel per assistant account; reconnecting replaces its old access", branch
`claude/dashboard-group-assistants`, last updated 2026-11-19, based on an older `main`) also touches client
grouping and replacing old access. 7b is **independent of it in design and compatible in behaviour, but the two
conflict textually**. 7b does not build on #91 and does not change or close it.

What #91 does: the consent page asks the owner to name the *connection* an approval is for; when the new token
is issued, every other active grant of the same **assistant** with the same connection name is revoked at once
(`replaced: true`). An assistant is identified by `assistant_key` = (lower-cased `client_name`, redirect hosts).
The Endpoints page then shows one panel per named connection.

Interactions checked:

- **OmniLink principals are not merged.** Each principal registers its own `client_name`
  (`OmniLink for chatgpt`, `OmniLink for claude`, ...), so they have different `assistant_key`s even though they
  share one redirect origin. #91 never replaces one principal's grant when another principal is approved.
- **#91 and OmniLink's re-link never revoke the new grant.** On re-link OmniLink registers a new client (same name,
  same host, so the same assistant for #91), the owner approves it, and then OmniLink revokes the old grant
  with RFC 7009 using the *old* refresh token. If the owner picked the existing connection on the consent page,
  #91 has already revoked the old grant; OmniLink's `/revoke` then finds nothing (`find_refresh` and
  `find_access` skip revoked grants) and is a no-op. If the owner named a new connection, #91 leaves the old
  grant and OmniLink's `/revoke` ends it. Either way the revocation is keyed by the old token, so it can only ever
  reach the old grant.
- **Legacy and 7a registrations of one principal** share an `assistant_key` (same name and host), so with #91 a
  re-link replaces the legacy grant at consent time, which is the intended outcome.
- **Statuses.** 7b reads #91's `replaced` flag as *superseded*, both live and in ended-grant records.

Where they conflict:

1. **Textual conflicts** in `store.create_grant`, `dashboard._grants` / `_endpoints_page`, and (for #91 only)
   the consent form. Whichever merges second has to be rebased.
2. **Two groupings on one page.** #91 groups the whole access list by named connection; 7b first separates
   gateway delegations from direct connections. Proposal: apply 7b's classification first, and #91's
   per-connection panels only inside **Direct assistant access**. Gateway delegations stay one entry per
   principal and registration, because the gateway already names the principal.
3. **"Revoke idle connections"** in #91 must be limited to the direct section, so it cannot reach a gateway's
   grants. This is the same mix-up as the 2026-12-12 incident.
4. **The consent question.** #91 asks the owner to pick a connection for every approval of an assistant that
   already has one. For a gateway delegation (classified `GATEWAY` by 7b's rule) the principal is the natural
   connection name, so the page could preselect it. Either way the owner still approves.
