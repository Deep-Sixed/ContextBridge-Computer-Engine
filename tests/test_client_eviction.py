"""Client-table capacity: approved registrations with no remaining access make room (owner decision, 7b).

Every OmniLink re-link (and every re-added ChatGPT or Claude connector) registers a new client and ends the
old one's grant. Before, ended clients stayed approved forever and only never-approved clients could make
room, so after enough re-links every registration was refused. These tests pin down what may be evicted,
in which order, and that nothing with access ever is.
"""

from __future__ import annotations

import asyncio
import json

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
import threading
import time
import types

import httpx
import pytest
from test_dashboard import sign_in
from test_gateways import ALLOWED, CALLBACK, OMNI, approve, direct, hosted, legacy, touch
from test_oauth import PASSPHRASE, PUBLIC

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.scopes import SCOPE_READ
from contextbridge.computer.server import build_router
from contextbridge.oauth import totp
from contextbridge.oauth.provider import ContextBridgeOAuthProvider, RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import MAX_CLIENTS, OAuthStateError, OAuthStore, token_hash


@pytest.fixture
def store(tmp_path) -> OAuthStore:
    s = OAuthStore(tmp_path / "state" / "oauth.json")
    s.set_owner(PASSPHRASE, totp.new_secret())
    return s


def register(store: OAuthStore, client_id: str, **extra) -> list[dict]:
    return store.save_client({"client_id": client_id, "redirect_uris": ["https://chatgpt.com/cb"], **extra})


def ended(store: OAuthStore, client_id: str, **extra) -> str:
    """An approved client whose only grant was revoked."""
    gid, _, _ = approve(store, direct(client_id=client_id, **extra))
    store.revoke_grant(gid, by="client")
    return gid


def superseded(store: OAuthStore, client_id: str) -> None:
    """An approved client whose newest grant was replaced by a re-authorization that was then revoked."""
    first, _, _ = approve(store, direct(client_id=client_id))
    second, _, _ = approve(store, direct(client_id=client_id), supersedes=first)
    touch(store)  # the superseded grant is recorded first ...
    store.revoke_grant(second)
    with store.update() as state:  # ... and is the newest ended record (as when #91 marks one replaced)
        records = state["clients"][client_id]["ended_grants"]
        records.sort(key=lambda r: r["reason"] != "superseded")


def active(store: OAuthStore, client_id: str) -> str:
    # Named apart: clients of one name would be reconnects of one assistant, each replacing the one before.
    return approve(store, direct(client_id, client_id=client_id))[0]


def fill(store: OAuthStore, n: int, make) -> None:
    for i in range(n):
        make(store, f"fill-{i:02d}")


def ids(store: OAuthStore) -> set[str]:
    return set(store.state["clients"])


# ------------------------------------------------------------------ order


def test_eviction_order_never_approved_then_superseded_then_ended_oldest_first(store):
    ended(store, "ended-old")
    superseded(store, "sup-old")
    register(store, "unapproved-old")
    ended(store, "ended-new")
    superseded(store, "sup-new")
    register(store, "unapproved-new")
    fill(store, MAX_CLIENTS - 6, active)
    assert len(ids(store)) == MAX_CLIENTS

    order = []
    for i in range(6):
        evicted = register(store, f"new-{i}", client_name=f"new-{i}")  # each its own assistant
        order.append((evicted[0]["client_id"], evicted[0]["reason"]))
        # Each new registration is protected only by being newest: give it access so it is not next.
        approve(store, direct(client_id=f"new-{i}"))
    assert order == [
        ("unapproved-old", "never_approved"), ("unapproved-new", "never_approved"),
        ("sup-old", "superseded"), ("sup-new", "superseded"),
        ("ended-old", "all_grants_ended"), ("ended-new", "all_grants_ended"),
    ]
    assert len(ids(store)) == MAX_CLIENTS  # exactly one slot reclaimed per registration, never more


def test_a_client_holding_an_active_grant_is_never_evicted(store):
    fill(store, MAX_CLIENTS, active)
    before = ids(store)
    with pytest.raises(OAuthStateError, match="too many registered clients"):
        register(store, "newcomer")
    assert ids(store) == before


def test_mixed_active_and_revoked_grants_keep_the_client(store):
    ended(store, "mixed")
    active(store, "mixed")  # a second, still active grant on the same client
    fill(store, MAX_CLIENTS - 1, active)
    with pytest.raises(OAuthStateError):
        register(store, "newcomer")
    assert "mixed" in ids(store)


def test_an_unexpired_authorization_code_keeps_the_client(store):
    ended(store, "exchanging")
    store.save_code("live-code", {"client_id": "exchanging", "expires_at": time.time() + 60})  # mid code exchange
    fill(store, MAX_CLIENTS - 1, active)
    with pytest.raises(OAuthStateError):
        register(store, "newcomer")
    assert "exchanging" in ids(store)


def test_nothing_evictable_still_refuses_and_changes_nothing(store):
    fill(store, MAX_CLIENTS, active)
    raw = store.path.read_bytes()
    with pytest.raises(OAuthStateError, match=f"limit {MAX_CLIENTS}"):
        register(store, "newcomer")
    assert store.path.read_bytes() == raw


def test_an_expired_grant_has_ended_too(store):
    gid = active(store, "lapsed")
    with store.update() as state:
        state["grants"][gid]["refresh_expires_at"] = time.time() - 1
    fill(store, MAX_CLIENTS - 1, active)
    assert register(store, "newcomer")[0]["client_id"] == "lapsed"


# ------------------------------------------------------------------ pending consent


def provider_for(store: OAuthStore, tmp_path) -> tuple[ContextBridgeOAuthProvider, str]:
    audit_path = tmp_path / "audit.jsonl"
    settings = RemoteSettings(public_url=PUBLIC, allow_scopes=(SCOPE_READ,), allow_devices=("*",), allowed_redirect_hosts=ALLOWED)
    return ContextBridgeOAuthProvider(settings, store, ComputerAuditLog(audit_path, echo=False), offered_devices=lambda: ["hermes"]), audit_path


def client_info(client_id: str):
    from mcp.shared.auth import OAuthClientInformationFull

    return OAuthClientInformationFull(
        client_id=client_id, client_name="OmniLink for chatgpt", redirect_uris=[CALLBACK], software_id="omnilink-acp",
        software_version="0.1.0a1", client_uri=OMNI, token_endpoint_auth_method="none",
    )


def test_an_approved_client_with_a_consent_page_open_is_not_evicted(store, tmp_path):
    ended(store, "reconnecting")
    ended(store, "idle")
    fill(store, MAX_CLIENTS - 2, active)
    provider, _ = provider_for(store, tmp_path)
    # The owner is looking at a consent page for "reconnecting" right now.
    provider._pending["req"] = types.SimpleNamespace(client_id="reconnecting", expires_at=time.time() + 600)
    asyncio.run(provider.register_client(client_info("newcomer")))
    assert "reconnecting" in ids(store) and "idle" not in ids(store)
    approve(store, direct(client_id="newcomer"))  # newcomer gets access, so it is not the next candidate
    # Once the page has expired it no longer protects the client.
    provider._pending["req"].expires_at = time.time() - 1
    asyncio.run(provider.register_client(client_info("another")))
    assert "reconnecting" not in ids(store)


def test_an_open_consent_request_does_not_protect_a_never_approved_client(store, tmp_path):
    """Opening a consent request needs no credentials (CB-01): only approved clients are protected by one."""
    register(store, "first-time")
    fill(store, MAX_CLIENTS - 1, active)
    provider, _ = provider_for(store, tmp_path)
    provider._pending["req"] = types.SimpleNamespace(client_id="first-time", expires_at=time.time() + 600)
    asyncio.run(provider.register_client(client_info("newcomer")))
    assert "first-time" not in ids(store)  # evictable despite its open consent request ...
    store.revoke_grant(next(g for g, v in store.state["grants"].items() if v["client_id"] == "fill-00"))  # frees a slot
    store.save_code("c", {"client_id": "first-time", "expires_at": time.time() + 60},
                    client={"client_id": "first-time", "redirect_uris": ["https://chatgpt.com/cb"]})
    assert store.get_client("first-time")["authorized"]  # ... and the owner's approval puts it back


# ------------------------------------------------------------------ audit and history


def test_evictions_are_audited_and_recorded_without_secrets(policy, tmp_path, store):
    old_gid, old_access, old_refresh = approve(store, {**hosted("chatgpt", client_id="old-link"), "client_secret": "s3cret"})
    store.revoke_grant(old_gid, by="client")
    fill(store, MAX_CLIENTS - 1, active)
    audit_path = tmp_path / "audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)
    settings = RemoteSettings(public_url=PUBLIC, allow_scopes=(SCOPE_READ,), allow_devices=("*",), allowed_redirect_hosts=ALLOWED)
    from contextbridge.remote.registry import DeviceRegistry

    registry = DeviceRegistry(tmp_path / "state" / "devices.json")
    registry.refresh()
    server = create_remote_server(build_router(policy, audit=audit), audit=audit, settings=settings, store=store, registry=registry)
    body = {
        "client_name": "OmniLink for chatgpt", "redirect_uris": [CALLBACK], "software_id": "omnilink-acp",
        "client_uri": OMNI, "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.http_app()), base_url=PUBLIC) as http:
            registered = await http.post("/register", json=body)
            await sign_in(http, store)
            page = await http.get("/devices/endpoints")
            # The evicted client comes back with its old registration: it has to register again.
            token = await http.post("/token", data={"grant_type": "refresh_token", "refresh_token": old_refresh, "client_id": "old-link"})
            return registered, page, token

    registered, page, token = asyncio.run(scenario())
    assert registered.status_code == 201 and store.get_client("old-link") is None
    events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    (event,) = [e for e in events if e["event"] == "oauth_client_evicted"]
    assert event["client"] == "old-link" and event["client_name"] == "OmniLink for chatgpt"
    assert event["reason"] == "all_grants_ended" and event["ended_grants"] == [old_gid]
    (record,) = store.evicted_clients()
    assert record["ended_grants"][0]["grant_id"] == old_gid and record["software_id"] == "omnilink-acp"
    raw = json.dumps(store.state)
    for secret in ("s3cret", old_access, old_refresh, token_hash(old_access), token_hash(old_refresh)):
        assert secret not in raw
    assert "Removed registrations (1)" in page.text and "OmniLink ACP delegation via https://acp.omnilinkacp.com" in page.text
    assert token.status_code == 401 and token.json()["error"] == "invalid_client"  # fails closed
    assert store.find_access(old_access) is None and store.find_refresh(old_refresh) is None


def test_never_approved_evictions_are_not_kept_as_records(store):
    register(store, "drive-by")
    fill(store, MAX_CLIENTS - 1, active)
    assert register(store, "newcomer")[0]["reason"] == "never_approved"
    assert store.evicted_clients() == []


def test_re_registering_an_evicted_client_id_revives_nothing(store):
    """Client ids are issued by the server, but even a store-level re-registration under the old id gets no access."""
    gid, access, refresh = approve(store, hosted("chatgpt", client_id="gone"))
    store.revoke_grant(gid, by="client")
    fill(store, MAX_CLIENTS - 1, active)
    assert register(store, "newcomer")[0]["client_id"] == "gone"
    approve(store, direct(client_id="newcomer"))
    store.revoke_grant(next(g for g, v in store.state["grants"].items() if v["client_id"] == "fill-00"))
    register(store, "gone")
    again = store.get_client("gone")
    assert again["authorized"] is False and "ended_grants" not in again  # a new, unapproved registration
    assert store.find_access(access) is None and store.find_refresh(refresh) is None
    assert gid not in store.state["grants"]
    with pytest.raises(OAuthStateError):
        store.rotate(gid, refresh, scopes=[SCOPE_READ], access_seconds=60, refresh_seconds=600)


def test_an_eviction_and_a_refresh_of_the_same_client_cannot_both_succeed(store):
    """Under the lock: either the refresh runs first (the client has a usable grant and is kept) or it fails."""
    gid, _, refresh = approve(store, direct(client_id="racer"))
    fill(store, MAX_CLIENTS - 1, active)
    store.revoke_grant(gid)  # its last grant ends ...
    assert register(store, "newcomer")[0]["client_id"] == "racer"  # ... so it may be evicted
    with pytest.raises(OAuthStateError, match="revoked"):
        store.rotate(gid, refresh, scopes=[SCOPE_READ], access_seconds=60, refresh_seconds=600)  # fails closed


# ------------------------------------------------------------------ re-links


def test_relinking_past_the_limit_always_succeeds_and_leaves_other_principals_alone(store):
    """OmniLink's re-link, many times over: register a new client, approve it, revoke the old grant."""
    principals = ["chatgpt", "claude", "claude-2", "claude-code", "owner"]
    current = {p: approve(store, hosted(p, client_id=f"{p}-0"))[0] for p in principals}
    approve(store, direct(client_id="direct-chatgpt"))
    fill(store, MAX_CLIENTS - len(principals) - 1 - 5, active)  # a nearly full table of other live clients
    for n in range(1, 3 * MAX_CLIENTS):
        p = principals[n % len(principals)]
        new_gid, _, _ = approve(store, hosted(p, client_id=f"{p}-{n}"))  # never refused
        store.revoke_grant(current[p], by="client")  # RFC 7009 from OmniLink
        current[p] = new_gid
        live = {g for g, v in store.state["grants"].items() if v["revoked_at"] is None}
        assert set(current.values()) <= live  # every principal's current grant survives every eviction
        assert len(store.state["clients"]) <= MAX_CLIENTS
    assert store.get_client("direct-chatgpt") is not None  # direct clients with access are never touched


def test_legacy_and_direct_clients_follow_the_same_rule(store):
    """Eligibility comes from grants alone: names, claims and grouping make no difference."""
    gid, _, _ = approve(store, legacy("chatgpt", client_id="legacy"))
    store.revoke_grant(gid)
    gid, _, _ = approve(store, direct("OmniLink for chatgpt", client_id="pretender", software_id="omnilink-acp"))  # spoof, active
    fill(store, MAX_CLIENTS - 2, active)
    assert register(store, "newcomer")[0]["client_id"] == "legacy"
    approve(store, direct(client_id="newcomer"))
    with pytest.raises(OAuthStateError):
        register(store, "another")
    assert "pretender" in ids(store)


# ------------------------------------------------------------------ concurrency


@pytest.mark.skipif(fcntl is None, reason="the state file lock is fcntl; the gateway runs on Linux")
def test_concurrent_registrations_never_evict_a_client_with_access(store):
    fill(store, MAX_CLIENTS - 10, ended)
    keep = [active(store, f"keep-{i}") for i in range(10)]
    errors: list[BaseException] = []
    approved: list[str] = []

    def registrations(prefix: str) -> None:
        try:
            for i in range(30):
                store.save_client({"client_id": f"{prefix}-{i}", "redirect_uris": ["https://chatgpt.com/cb"]})
        except OAuthStateError:
            pass  # a full table of protected clients may refuse; it must never evict them
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    def approvals_and_refreshes() -> None:
        try:
            for i in range(15):
                # As the consent page does: register, then approve with the registration in hand, so an
                # approval reinstates the client if a concurrent registration evicted it meanwhile.
                client = direct(f"live-{i}", client_id=f"live-{i}")
                store.save_client(client)
                code = f"code-{i}"
                store.save_code(code, {"client_id": client["client_id"], "expires_at": time.time() + 60}, client=client)
                gid, _, refresh = store.create_grant(
                    client_id=client["client_id"], scopes=[SCOPE_READ], devices=["hermes"], resource=PUBLIC + "/mcp",
                    code=code, access_seconds=60, refresh_seconds=600,
                )
                store.rotate(gid, refresh, scopes=[SCOPE_READ], access_seconds=60, refresh_seconds=600)
                approved.append(f"live-{i}")
        except OAuthStateError:
            pass  # the table may be full of protected clients
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=registrations, args=(f"r{t}",)) for t in range(3)]
    threads.append(threading.Thread(target=approvals_and_refreshes))
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    clients = ids(store)
    assert {f"keep-{i}" for i in range(10)} <= clients and set(approved) <= clients
    assert all(store.state["grants"][g]["revoked_at"] is None for g in keep)
    assert len(clients) <= MAX_CLIENTS

