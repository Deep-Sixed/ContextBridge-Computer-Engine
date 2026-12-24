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

## Trust model: what is claimed and what ContextBridge establishes

Anyone can register a client and put anything in `client_name`, `software_id`, `software_version` and
`client_uri`. Those fields are **claims**. They are displayed as such and never decide anything.

The **redirect origin** is the one thing ContextBridge's own policy establishes:

1. ContextBridge only accepts redirect URIs on hosts in `remote.allowed_redirect_hosts` (`_check_redirect`).
2. It only ever sends authorization codes to a registered redirect URI.
3. Clients are public (PKCE), so a code is only useful to whoever receives it at that redirect URI.

So whatever a client claims, the tokens of a client whose redirect URIs are all on one origin can only end up with
whoever operates that origin. That is why the **group key is the redirect origin**, never a claimed field,
and why a client's claims are only accepted as a *label* when they agree with that origin.

None of this proves a client *is* OmniLink: an allowed origin plus matching self-reported metadata is
consistent with OmniLink, not proof of it (review finding CB-04). The dashboard therefore states four separate
facts and never one "verified" label (see "What the dashboard shows").

## Classification

Each stored client is classified by `oauth/gateways.py` (pure functions, no I/O):

**Gateway member (gateway metadata matched)**, when all of:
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

**Possible gateway delegation (legacy, no gateway metadata)**, when all of:
- no `software_id`;
- `client_name` is `OmniLink for <principal>`;
- every redirect URI is exactly `https://<host>/delegation/callback` on one origin whose host is allowed.

**Direct**: everything else, exactly as listed before.

### Legacy registrations: decision

Every OmniLink delegation in production today is legacy (made before 7a, so no `software_id`, `software_version`
or `client_uri`). If they stayed in the direct list, 7b would not help with the very situation that caused the
incident until every principal is re-linked.

So legacy registrations matching the rule above are shown in the **Connected gateways** section, but in their own
clearly separate sub-list, labelled *"Possible gateway delegations · no gateway metadata"*. Justification:

- The redirect origin is allowed by ContextBridge's policy (and a code is only usable there), so "these tokens go to
  `acp.omnilinkacp.com`" is a true statement whatever the client is; only the OmniLink attribution is a guess
  from `client_name`.
- They are **not** gateway members: they do not count toward the gateway's principal list, are not covered by
  the gateway-wide revocation, and their card says "No gateway metadata".
- Nothing about authority changes: they keep exactly their grants, managed with the same per-grant controls.

The rule does not pin a host: a legacy-shaped registration on another allowed host (say `chatgpt.com`) becomes a
possible delegation *of that origin*, in its own card marked "No gateway metadata". It is never merged with
`acp.omnilinkacp.com`, because the group key is always the redirect origin.

Once a principal is re-linked under 7a, the new registration is a member (metadata matched); the legacy client's grant is
revoked by OmniLink (RFC 7009) and the legacy entry shows as revoked/superseded.

## What the dashboard shows

Endpoints page, between the remote endpoint and the direct list:

**Connected gateways** — one card per redirect origin. Each card states four facts **separately**, each with
its own label, and never merges them into one "verified" label (review finding CB-04):

| Fact | Shown when | What it rests on |
| --- | --- | --- |
| **Gateway metadata matched** (else "No gateway metadata") | the registrations satisfy the classification rules | the clients' own claims (`software_id`, `software_version`, `client_uri`), shown as self-reported |
| **Origin allowed** | the redirect origin passes ContextBridge's policy | `allowed_redirect_hosts`; codes go only to that origin |
| **Issuer verified** (else "Issuer not checked" / "Issuer not verified") | the HTTPS discovery check found `issuer` equal to the origin; shown with when it ran | the optional discovery check below |
| **Authorization active** (else "No active authorization") | an owner-approved grant of the card's registrations is active | the grants approved on the consent page |

Then:
- **Delegated principals**: the part of `client_name` after `OmniLink for `, shown as a claim. For each principal,
  each of its clients and grants, newest first:
  - status: **active**, **revoked**, **superseded** (replaced by a re-authorization of the same client, or by a
    newer registration for the same principal in the same group that holds an active grant), **expired**;
  - devices and scopes (per device);
  - authorization history (the grant's change history: paired, re-authorized, owner changes, revocation).
  Active grants use the same per-grant panel as direct assistants: per-device permissions, re-authorization and
  individual revocation, through the existing routes and checks.
- **Revoke all of this gateway's access**: confirmed, see below.
- **Possible gateway delegations** for that origin (legacy, no gateway metadata), if any; a legacy-only origin gets a
  card with only this sub-list and no gateway-wide action. Its "Authorization active" fact counts its own grants; on a
  card with members, the possible delegations' active grants are mentioned apart.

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
2. The confirming POST checks the fingerprint and revokes **in one store transaction**
   (`OAuthStore.revoke_selected`, under the state lock): the set is recomputed from the locked state, and either
   exactly the confirmed grants are revoked or nothing is, and the owner is shown the confirmation again ("changed
   since you opened the page"). A grant that appears, ends or changes group between the confirmation and the
   revocation cannot slip in or out (review finding CB-03).
3. Each grant is revoked as an individual revocation would be (`revoked_by: owner`). Clients are kept
   (not forgotten), so the dashboard keeps showing them as revoked and OmniLink sees `invalid_grant` on its next
   refresh, which it shows as "revoked upstream". Getting access back needs a new consent.

Audit: one `oauth_grant_revoked` per grant (`by=owner_dashboard`, `via=gateway`, `gateway=<origin>`), then one
`oauth_gateway_revoked` with the origin and the grant and client ids. Individual revocations and permission
changes keep their existing audit events.

## Profiles: one panel per delegated principal

Every re-link registers a new client, so a gateway's registrations pile up. The Endpoints page shows one **profile**
per principal instead, folded: name, device count, last use. Opened, it has an editable display name, each active
grant with its devices, permissions, current authorization and Revoke, and the registration history.

- **Display only.** A profile is keyed by redirect origin (ContextBridge's fact) *and* principal (the gateway's
  claim), and holds only registrations whose metadata matched. It is never a unit of access: no grant is merged
  with another, changed through another, or revoked with another. Two active grants of one principal are both shown,
  with a note, each with its own controls.
- **The display name** is kept in the state file under `gateway_profiles` (at most 200), apart from grants, so it
  outlives re-links. Nothing about access or consent reads it. Audit: `oauth_profile_renamed`.
- **Last activity** is the latest completed tool call of any of the profile's registrations, read from the audit log.
  A log that was rotated or pruned shows only what it still holds.
- **History is folded, not removed.** Principals with no active grant are under *Inactive profiles*. Possible
  delegations (no metadata) stay apart; they fold away once none has access, and stay open while one does.
- The gateway-wide revocation is unchanged and separate.

## Optional verification: discovery check

A gateway whose metadata matched can be checked against `<origin>/.well-known/oauth-authorization-server`, which OmniLink serves
publicly. The check passes when the document's `issuer` equals the origin. This shows the origin runs an OAuth
authorization server that names itself that origin; it is still not proof that it is OmniLink, and it changes
nothing about authority. It is shown as its own fact, "Issuer verified", with when it ran; a failed or
mismatched check reads "Issuer not verified".

It runs **only when the owner presses "Check discovery"** (a CSRF-checked POST), in the background, and the
page never waits for it: the POST returns immediately and the result appears on the next load. Rationale: the
gateway makes no outbound request the owner did not ask for.

Protections (`gateways.fetch_discovery`):
- https only; the host must be in `allowed_redirect_hosts` *and* be the origin of a group whose metadata matched;
- the host is resolved once; every address must be globally routable (no private, loopback, link-local,
  reserved, multicast or unspecified), unless `allow_private` is set (tests only; there is no config knob);
- the request goes to the checked address with the host name as `Host` and TLS SNI, so certificate validation
  still applies to the name and DNS cannot be rebound between check and connect;
- no redirects followed, environment proxies ignored, 3 s total deadline, 64 KiB response limit, JSON only.
  A well-formed `Content-Length` over the limit is refused before reading; a malformed one is ignored and the
  streaming cap still applies (CB-05: it used to raise instead of returning a failed check);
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
4. *Decided 2026-12-12, refined 2026-12-13:* registrations with no remaining access are evicted when the table is
   full (see "Client capacity" below). Pending authorizations are protected when the owner authenticated them
   (issued codes; approved clients' consent requests), not when they are unauthenticated (a never-approved
   client's open consent request), after review finding CB-01. Still open: whether grants that merely expired
   should count as ended (they do now).
5. Whether legacy matching should be pinned to a configured gateway origin (for example a new
   `remote.gateway_origins` setting), so that a legacy-shaped registration on another host stays with direct
   connections. Not done, to keep 7b free of new configuration.
6. ~~Draft PR #91: which merges first, and whether to adopt the proposal below.~~ Resolved: see
   [Relationship to PR #91](#relationship-to-pr-91).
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
- a client with an authorization code issued but not yet exchanged, approved or not. Codes exist only after the
  owner approved with passphrase and authenticator code;
- an **approved** client with a consent request in progress. The provider passes the clients with an unexpired
  consent request as `protect`.

A never-approved client whose only claim is an open consent request **is** evictable (owner decision after review
finding CB-01): see below.

**One policy for every path** (review finding CB-02). `OAuthStore.eviction_reason` is the single eligibility rule.
Registration (`save_client`) and the approval that puts a pushed-out client back (`save_code`) both call
`_make_room` with the same `protect` set, which the provider computes in one place (`_consent_in_progress`).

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
- **Requirement 3 ("protect pending authorizations") is met for owner-authenticated authorizations, and
  deliberately not for unauthenticated ones** (owner decision, 2026-12-13, after review finding CB-01).
  Owner-authenticated means: an issued, unexchanged code (it exists only after the owner approved with passphrase
  and authenticator code), or a consent request of a client the owner approved before. Those are protected.
  An open consent request of a never-approved client is not: starting `/authorize` needs no credentials, and the
  pending limits (100 in all, 3 per client, 600 s each) exceed the 50-client table, so protecting them let anyone
  hold every slot and block all registrations. Such a client can be pushed out; if the owner then approves it, the
  approval puts it back (the `client=` snapshot), so a legitimate approval still completes.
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

## Relationship to PR #91

**Resolved in PR #91 when it was brought up to date with `main` (2026-12-23)**, following the proposals below:

- 7b's classification runs first. Named connections, their panels and their bulk actions cover direct grants only;
  a gateway's delegations keep one entry per principal and registration, without Rename.
- "Revoke idle connections" and "Revoke access" cannot select a gateway's grant, and revoke exactly the set the
  owner confirmed, in one transaction (`revoke_selected`, as for CB-03).
- On the consent page a gateway delegation (`GATEWAY`) preselects the connection named after its principal. A
  direct client preselects nothing.
- A replaced grant gets `superseded_by` beside `replaced`, and the revoke listeners are told, so whatever it had
  running (browser instances) stops.
- The consent page asks which connection an approval is for even if the client was evicted while it was open.

The analysis below is from before that merge.

PR #91 ("One panel per assistant account; reconnecting replaces its old access", branch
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

## Security review of 8b3f8eb (2026-12-13)

An independent static review requested changes on four findings. Each was confirmed with a regression test that
failed on 8b3f8eb (`tests/test_security_review.py`) and is fixed:

| Finding | Result | Regression test | Fix |
| --- | --- | --- | --- |
| CB-01 (High): an unauthenticated `/register` + `/authorize` flood could hold every slot | confirmed (registration refused, 400) | `test_cb01_unauthenticated_register_and_authorize_flood_cannot_block_registration`; kept: `test_cb01_an_approved_clients_consent_request_and_issued_codes_still_protect` | an open consent request protects only approved clients; issued codes protect any client |
| CB-02 (Medium): approval-time restoration ignored the protection set | confirmed (restoration evicted an approved client with a consent request open) | `test_cb02_restoring_a_client_at_approval_respects_other_protected_authorizations` | one policy (`eviction_reason`); `save_code` takes the same `protect` as `save_client` |
| CB-03 (Medium): gateway-wide revocation checked, then revoked one by one | confirmed (a concurrent change after confirmation was revoked around, not refused) | `test_cb03_gateway_revocation_refuses_when_the_grants_change_between_confirmation_and_execution` | `revoke_selected`: check and revocations in one locked transaction, all or nothing |
| CB-04 (Low): "Redirect origin verified" merged origin and metadata into one trust label | confirmed (the merged label was shown; no separate issuer or authorization facts) | `test_cb04_the_dashboard_shows_four_separate_facts_never_one_verified_label`, `test_cb04_a_failed_or_mismatched_issuer_check_is_not_shown_as_verified` | four separate facts: metadata matched, origin allowed, issuer verified (with when), authorization active |
