# Direct device-to-device transfers

Status: **implemented (`computer/direct.py`), off by default, not yet independently reviewed.** It must
pass an independent security review before it is merged or deployed. Where the implementation differs
from the first draft of this design, this document describes the implementation; see
[Implementation notes](#implementation-notes).

## Goal

Today every byte of a device-to-device copy passes through the gateway: it reads chunks from the source
agent and writes them to the destination agent (see [binary-transfer.md](binary-transfer.md)). This design
lets the two agents move the bytes **directly** when they can reach each other, and falls back to the
gateway relay automatically when they can't. The gateway stays the **control plane**: it authorizes,
issues tickets, decides the transport, commits, and audits. The agents become a temporary **data plane**.

| Requirement | How it is met |
|---|---|
| Native LAN transfers | Direct TCP over the LAN; no Tailscale needed |
| Tailscale | Optional: Tailscale addresses are another allowed network, off unless enabled |
| Gateway fallback | Automatic, continuing the same upload session from the bytes already received |
| No permanent or public listeners | One listener per transfer, private addresses only, closed after one connection or 60 s |
| End-to-end encryption | TLS 1.3 between the agents, with mutual TLS on ephemeral certificates pinned on both sides |
| Mutual device authentication | Both agents sign both certificate hashes with their enrolled Ed25519 device keys |
| Single-use tickets | Random 128-bit ticket ids, accepted once, expiring in 60 s |
| Central authorization and audit | Only the gateway issues tickets, re-checks the caller, commits, and logs |
| No external services | No rendezvous, STUN, relay or port forwarding |

## Roles and trust boundaries

```
                 control plane (existing authenticated agent sessions)
   +-----------+  ticket, abort, status   +-----------+   ticket, abort, status  +-----------+
   |  Source   |<========================>|  Gateway  |<========================>|  Receiver |
   |  agent    |                          | (control) |                          |  agent    |
   +-----------+                          +-----------+                          +-----------+
         |                                                                             ^
         |                 data plane: TLS 1.3, one connection, one ticket            |
         +---------------------------------------------------------------------------+
                         (private network only; receiver listens)
```

Trust boundaries:

1. **Gateway ↔ agent.** This already exists. Agents authenticate to the gateway with their device key on
   every session; calls carry authorized scopes and are replay-protected (`seq`, `request_id`). The
   gateway is trusted to authorize, as it is today. Each device still enforces its own policy and scope
   ceiling.
2. **Agent ↔ agent (new).** Agents never trust each other on their own say-so. An agent accepts a peer
   only if:
   - (a) the peer completes TLS with the **ephemeral certificate the gateway delivered** for that ticket;
   - (b) the peer proves possession of the **enrolled device key the gateway named for that ticket**;
   - (c) that proof covers both pinned certificates, so it is bound to this connection.
3. **Device ↔ its filesystem.** Unchanged. The receiver writes only into an upload session the gateway
   already began, under the gateway's authorization, the device policy and the upload owner (PRs #109 and
   #110). The source reads only the authorized path, pinned to the version the gateway checksummed.

## Configuration (per device, off by default)

`agent.yaml` (and the gateway's own `local` policy):

```yaml
direct_transfers:
  enabled: false              # required: opt in per device
  networks: [192.168.1.0/24]  # private CIDRs this device may listen on and connect to
  tailscale: false            # also allow 100.64.0.0/10 and fd7a:115c:a1e0::/48
```

- The listener binds only to this device's own interface addresses that fall inside `networks` (or
  Tailscale's ranges, if enabled). It never binds `0.0.0.0` or `::`.
- Addresses outside private ranges (RFC 1918, RFC 4193, CGNAT 100.64/10 only with `tailscale`) are
  refused even if listed, so there is no public listener by construction.
- Both devices must enable direct transfers. An agent offers the `direct_*` tools only then (and
  `direct_listen` only if it can also write), and the gateway tries a direct transfer only when both
  devices offer them and both are enrolled with a device key. Otherwise every copy uses the relay,
  exactly as today.

## Protocol

For each file of a copy or sync job whose source and destination are different devices that both allow
direct transfers:

1. **Prepare (gateway).** Exactly as for the relay:
   - authorize the caller (read on the source, write on the destination);
   - `file_checksum` on the source gives size, `modified_ns` and SHA-256;
   - `upload_begin` on the receiver with that SHA-256, or `upload_status` when resuming, gives
     `transfer_id` and `received`.

   Ownership: the upload belongs to the job's owner on both layers.
2. **Ticket.** The gateway generates `ticket_id` (128-bit random) and a ticket record:

   ```
   {ticket_id, job, owner, expires_at: now+60s,
    source: {device_id, public_key, path, modified_ns, size, sha256},
    receiver: {device_id, public_key, transfer_id, offset: received}}
   ```

   The public keys come from the gateway's device registry. Nothing in the ticket comes from a tool
   argument except the already-authorized paths.
3. **Prepare the sender (source).** The gateway calls `direct_prepare(ticket)` on the source over the
   control channel. The source:
   - checks the ticket (not seen before, not expired, its own device id, the path still readable under its
     policy, the version still `modified_ns`);
   - generates an **ephemeral** TLS client key and self-signed certificate;
   - returns the certificate.
4. **Listen (receiver).** The gateway calls `direct_listen(ticket, source_certificate)` on the receiver.
   The receiver:
   - checks the ticket (not seen before, not expired, its own device id, an upload session owned by
     `owner` with matching `transfer_id` and size);
   - generates its own ephemeral TLS server key and self-signed certificate;
   - binds one ephemeral port on its allowed addresses;
   - returns `{addresses, port, certificate}`.

   The listener requires TLS 1.3 and a client certificate, and trusts **only** the source certificate it
   was given; it trusts no CAs. It accepts **one** connection, and closes after that connection or 60 s,
   whichever comes first.
5. **Connect and authenticate (both).** The gateway calls `direct_send(ticket, addresses, port,
   receiver_certificate)` on the source. The source connects to each address in turn, with a 3 s connect
   timeout each. It uses TLS 1.3 and presents its ephemeral certificate, and trusts **only** the
   receiver's certificate (pinned; no CAs, no host names).

   Both sides are now on a mutually authenticated, encrypted channel whose two keys were exchanged over
   the authenticated control plane. On top of it, each side proves it is the enrolled device the gateway
   named:
   - The source sends `{ticket_id, role: "source", signature}`, signing
     `"contextbridge-direct-v1" | ticket_id | "source" | sha256(source_cert) | sha256(receiver_cert)`
     with its **enrolled device key**.
   - The receiver verifies it with the source public key from **its own copy** of the ticket, then answers
     with role `"receiver"`, which the source verifies the same way.

   A man in the middle cannot complete either TLS side without the ephemeral private keys. The device
   signatures tie those keys to the enrolled devices, so even a peer that somehow obtained one ephemeral
   key can't pass as the other device. The receiver marks `ticket_id` as used on the **first** connection
   attempt, whether it succeeds or fails.

   In TLS 1.3 the server checks the client certificate after the client already considers the handshake
   done, so the source must treat the connection as authenticated only after it has verified the
   receiver's signed reply. It sends no file data before then. (Verified with Python 3.13's `ssl`: a
   client presenting any other certificate is dropped before the receiver's handler runs.)

   (The standard library's `ssl` module doesn't expose TLS 1.3 exporters, so binding the signatures to
   the session goes through the two pinned certificates instead. That relies on no third-party TLS
   stack.)
6. **Data.** The receiver tells the source where to start (`offset = received`). The source streams
   frames of `{offset, length, sha256}` followed by the bytes, reading the pinned version
   (`expect_modified_ns`). The receiver checks each frame's SHA-256 and feeds it to the **existing**
   `upload_chunk` logic: same owner, same offset rule, same size limits, same staging file. It
   acknowledges `received`. Memory stays bounded to one frame.
7. **Progress and revalidation (gateway).** While the data flows, the gateway polls
   `upload_status(transfer_id)` on the receiver, and `direct_status` on the source, every second. This shows progress in `copy_status` and on the
   dashboard. On every poll the gateway re-checks the caller's credential and grant, exactly as it does
   before each relay chunk. If the caller is no longer authorized, the job is cancelled, or the job's own
   checks fail, the gateway sends `direct_abort(ticket_id)` to both agents. Each closes the connection,
   and the receiver discards nothing it already verified.
8. **Finish (gateway).** When the source reports the stream complete and `upload_status` shows
   `received == size`, the **gateway** calls `upload_commit`, as for the relay. That single commit point
   verifies the whole file's SHA-256 and places it atomically.

### Fallback

Any failure before the stream completes triggers the fallback. Failures include: no allowed address, the
listen call failing, the connect timing out, a certificate or signature mismatch, the ticket being refused,
the stream breaking, or no progress for 15 s.

1. The gateway sends `direct_abort(ticket_id)` to both agents. Each marks the ticket dead, so a late
   frame can never be written.
2. The gateway continues the **same upload session** through the relay, from `upload_status().received`.
3. Commit happens once, by the gateway, regardless of which path delivered the bytes.

So there is never a second upload session for the same file, never a duplicate commit, and no window
in which both transports write.

The transport actually used is recorded per file and per job (`transport`): `direct_lan`,
`direct_tailscale` or `relay`. The fallback reason is kept too.

## Threat model

| Threat | Mitigation |
|---|---|
| A LAN host connects to an open listener | Its TLS handshake fails: the listener trusts only the source's pinned ephemeral certificate. Even past TLS it has no `ticket_id` and can't sign with the source's enrolled key. One connection only, then the listener closes |
| Man in the middle on the LAN | Both sides pin each other's ephemeral certificates, received over the authenticated control channel (mutual TLS 1.3). Without both ephemeral private keys a relay cannot terminate either side |
| Replay of a ticket or handshake | Tickets are single-use (marked on first attempt) and expire in 60 s. The device signatures cover this transfer's freshly generated certificate pair, so they are useless on any other connection |
| A compromised enrolled device pushes data to another device | It can only act on a ticket the gateway issued, naming it as the source. The receiver writes only into the gateway-begun session (fixed path, size, SHA-256, owner). Content must match the SHA-256 the gateway took from the real source, or the commit fails |
| A compromised device reads from another | Only the source sends. The receiver never serves file data, and the source sends only the ticket's path at the pinned version |
| Ticket theft (logs, memory) | Tickets aren't logged (only `ticket_id` digests). A stolen ticket is useless without the named device key |
| Port scanning or DoS on the listener | The listener exists for at most 60 s, on private addresses only, for one connection. Its port is random. A failed handshake ends the ticket and the copy falls back |
| Data corruption | Per-frame SHA-256, then the whole-file SHA-256 at the single gateway commit |
| Authorization revoked mid-transfer | The gateway re-checks every 2 s and aborts both sides |
| Duplicate commit during fallback | One upload session, one commit by the gateway, aborted tickets refuse late frames |
| Public exposure | No public or wildcard binds; non-private addresses are refused even if configured; no port forwarding |
| A malicious gateway | Out of scope, as today: the gateway is the root of authorization. Devices still enforce their own policy, scope ceiling and upload ownership |

Residual risks for the review to consider:
- A device's presence on the LAN is visible during the 60 s window.
- A compromised receiver can always refuse or stall, but that only causes fallback.
- An attacker with an enrolled device key **and** a stolen ticket within 60 s could impersonate that device
  for one transfer of a file it was already authorized to send.

## Auditing

- **Gateway:** `direct_ticket_issued` (job, file, devices), `direct_fallback` (reason), `direct_aborted`
  (why), `direct_completed` (transport, bytes), plus the existing copy and upload events. No contents or tickets are logged; ticket ids are logged as digests.
- **Agents:** `direct_prepared`, `direct_listen_opened` (bound endpoints), `direct_peer_authenticated`
  (transport) and `direct_peer_refused` (reason), `direct_bytes` totals, `direct_aborted`.

## Compatibility and rollout

- No new handshake feature: the `direct_*` tools in an agent's tool list are the capability. A gateway
  uses direct transfers only with two agents that both offer them. Older agents and gateways keep using
  the relay unchanged. `direct_listen` is an owned tool, so it also needs `transfer_owner_v1`.
- It is off by default per device. Enabling it is a device-owner decision in `agent.yaml`, like scopes.
- It requires the device-side ownership of PR #110, reconciled in PR #114, so the receiver can check the
  ticket owner against the upload record.

## Implementation plan (done in the P2P PR; kept for the review)

1. `computer/direct.py`: ticket model, private-address and interface selection, ephemeral certificates (the
   `cryptography` library is already a dependency), mutual TLS 1.3 with the standard library's `ssl`
   (pinned via `cadata`, `CERT_REQUIRED`, no host-name check), framing, and listener/sender coroutines.
2. Agent tools `direct_prepare`, `direct_listen`, `direct_send`, `direct_abort` (read scope on the
   source, write scope on the receiver), offered only when enabled. They are reached only from gateway
   copy jobs, never from MCP clients directly.
3. Copy jobs: choose the transport per file, poll and revalidate, fall back, record `transport`.
4. Dashboard: show the transport per file and per job (Direct LAN, Direct Tailscale, Gateway Relay) on
   Transfers.
5. Tests:
   - unit tests for tickets (single use, expiry, wrong device or owner), address selection (public and
     wildcard refused), pinning, and channel binding (a relayed handshake fails);
   - integration tests with two real agents on localhost for direct success, every fallback trigger,
     revocation mid-transfer, cancellation, resume, and no duplicate commit;
   - a failover-drill case with direct enabled.

## Implementation notes

- **Where it lives.** `computer/direct.py` (`DirectService`, one event-loop thread per agent),
  `dispatch.py` (`direct_*` handlers; `direct_listen` is an owned tool like `upload_*`),
  `copyjobs.py` (`_try_direct`: ticket, setup, monitor, fallback), `policy.py` (`direct_transfers`),
  `oauth/explorer.py` (transport labels).
- **Not MCP tools.** The `direct_*` tools are agent tools only. The gateway's MCP surface excludes them,
  so a client can never call them; only copy jobs do, through `authorized_call`.
- **Ticket checks on each agent:** id format, expiry no more than 65 s ahead, this device's id in its role,
  two different devices, and single use per role. The source checks the file's size and modification
  time against the ticket and refuses a changed file; the receiver checks the upload belongs to the
  caller (the owner key from the gateway).
- **Authentication order.** The receiver verifies the source's signature before replying. The source
  verifies the receiver's signed hello, which also carries the resume offset, before sending any data. A
  connection whose TLS certificate is not the pinned one fails the handshake; that does not use up the
  listener.
- **Abort** cancels the stream and waits for it, so once `direct_abort` returns on the receiver no more
  bytes are written. The gateway aborts the receiver first.
- **Tests:** `tests/test_direct.py` covers network rules, tickets and replay, impostor source and receiver,
  an unpinned client, endpoint filtering, abort stopping writes, listener expiry, and copy jobs going
  direct, falling back (no address, a broken stream) with one commit, revocation mid-transfer, and folder
  transport counts.
- **Not yet done:** a failover drill with direct enabled, and real-network testing on Windows and Linux
  LANs and Tailscale.
