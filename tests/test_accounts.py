"""User accounts (docs/accounts-plan.md, PR 1): invites, sign-in and sessions. What a user can reach: test_user_access.py."""

from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from test_dashboard import csrf, public_key, sign_in
from test_oauth import PASSPHRASE, PUBLIC

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.server import build_router
from contextbridge.oauth import accounts as accounts_module
from contextbridge.oauth import totp
from contextbridge.oauth.accounts import (
    AccountError,
    Accounts,
    Attempts,
    UserSessions,
    check_new_password,
)
from contextbridge.oauth.google import (
    KEYS_ENDPOINT,
    TOKEN_ENDPOINT,
    Challenge,
    GoogleLogin,
    GoogleLoginError,
)
from contextbridge.oauth.provider import RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import OAuthStore, hash_passphrase, token_hash
from contextbridge.remote.hub import AgentHub
from contextbridge.remote.registry import DeviceRegistry

EMAIL = "raven@example.com"
SETTINGS = "/account/devices/settings"
SIGNED_IN = "Signs in with"  # on that page, only for someone who is
PASSWORD = "a quiet river at dusk"
CLIENT_ID = "client-1.apps.googleusercontent.com"


def b64(data: bytes | dict) -> str:
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class FakeGoogle:
    """Google's token and key endpoints. ``claims`` and ``header`` override what the next ID token says."""

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def __init__(self) -> None:
        self.claims: dict = {}
        self.header: dict = {}
        self.signer = self.key
        self.posted: dict[str, list[str]] = {}
        self.key_requests = 0

    def token(self, nonce: str) -> str:
        now = time.time()
        claims = {
            "iss": "https://accounts.google.com", "aud": CLIENT_ID, "sub": "google-raven", "email": EMAIL,
            "email_verified": True, "nonce": nonce, "iat": now, "exp": now + 3600, **self.claims,
        }
        signed = f'{b64({"alg": "RS256", "kid": "k1", **self.header})}.{b64(claims)}'
        return f"{signed}.{b64(self.signer.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256()))}"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if str(request.url) == KEYS_ENDPOINT:
            self.key_requests += 1
            numbers = self.key.public_key().public_numbers()
            jwk = {"kty": "RSA", "use": "sig", "kid": "k1", "n": b64(numbers.n.to_bytes(256, "big")), "e": "AQAB"}
            return httpx.Response(200, json={"keys": [jwk]})
        assert str(request.url) == TOKEN_ENDPOINT
        self.posted = parse_qs(request.content.decode())
        return httpx.Response(200, json={"id_token": self.token(self.posted["code"][0])})  # the test's code is the nonce


@pytest.fixture
def site(policy, tmp_path):
    store = OAuthStore(tmp_path / "state" / "oauth.json")
    store.set_owner(PASSPHRASE, totp.new_secret())
    registry = DeviceRegistry(tmp_path / "state" / "devices.json")
    registry.refresh()
    registry.register("hermes", public_key(), [SCOPE_READ, SCOPE_WRITE])
    audit_path = tmp_path / "audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)
    settings = RemoteSettings(
        public_url=PUBLIC, allow_scopes=(SCOPE_READ, SCOPE_WRITE), allow_devices=("*",),
        allowed_redirect_hosts=("claude.ai", "chatgpt.com"), client_ip_header="CF-Connecting-IP",
    )
    fake = FakeGoogle()
    google = GoogleLogin(CLIENT_ID, "google-secret", PUBLIC, transport=httpx.MockTransport(fake))
    server = create_remote_server(
        build_router(policy, audit=audit, hub=AgentHub(registry, audit)), audit=audit, settings=settings, store=store,
        registry=registry, retention_days=90, google=google,
    )
    transport = httpx.ASGITransport(app=server.http_app())

    def client(address: str = "198.51.100.7") -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=transport, base_url=PUBLIC, headers={"CF-Connecting-IP": address})

    return SimpleNamespace(
        store=store, registry=registry, accounts=Accounts(store), client=client, google=fake, audit_path=audit_path
    )


def events(site, name: str) -> list[dict]:
    rows = [json.loads(line) for line in site.audit_path.read_text().splitlines()]
    return [r for r in rows if r["event"] == name]


async def join(http: httpx.AsyncClient, site, *, email: str = EMAIL, password: str = PASSWORD) -> httpx.Response:
    data = {"token": site.accounts.invite(email), "accept": "yes", "with": "password", "new": password, "repeat": password}
    return await http.post("/account/invite", data=data)


async def login(http: httpx.AsyncClient, password: str = PASSWORD, email: str = EMAIL) -> httpx.Response:
    return await http.post("/account/login", data={"email": email, "password": password})


async def with_google(http: httpx.AsyncClient, *, token: str | None = None) -> httpx.Response:
    if token is None:
        leave = await http.post("/account/google")
    else:
        leave = await http.post("/account/invite", data={"token": token, "accept": "yes", "with": "google"})
    assert leave.status_code == 303, leave.text
    query = parse_qs(urlsplit(leave.headers["location"]).query)
    assert query["scope"] == ["openid email"] and query["code_challenge_method"] == ["S256"]
    return await http.get("/account/google/callback", params={"state": query["state"][0], "code": query["nonce"][0]})


def test_accounts_off_means_no_account_pages(policy, tmp_path):
    store = OAuthStore(tmp_path / "oauth.json")
    store.set_owner(PASSPHRASE, totp.new_secret())
    registry = DeviceRegistry(tmp_path / "devices.json")
    audit = ComputerAuditLog(None, echo=False)
    settings = RemoteSettings(PUBLIC, (SCOPE_READ,), ("*",), ("claude.ai",))
    server = create_remote_server(
        build_router(policy, audit=audit, hub=AgentHub(registry, audit)), audit=audit, settings=settings, store=store,
        registry=registry,
    )

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.http_app()), base_url=PUBLIC) as http:
            signed_out = await http.get("/devices")
            await sign_in(http, store)
            return signed_out, await http.get("/devices"), [
                (await http.get(p)).status_code for p in ("/account", "/account/invite", "/devices/accounts")
            ]

    signed_out, home, codes = asyncio.run(scenario())
    assert codes == [404, 404, 404]
    assert "/account" not in signed_out.text and "/devices/accounts" not in home.text


# ------------------------------------------------------------------ invites


def test_an_invite_works_once_expires_and_is_replaced_by_a_newer_one(site, monkeypatch):
    first, second = site.accounts.invite(EMAIL), site.accounts.invite(" Raven@Example.com ")
    assert site.accounts.find_link(first, "invite") is None and site.accounts.find_link(second, "invite")
    assert second not in site.store.path.read_text() and token_hash(second) in site.store.path.read_text()
    created = site.accounts.create_with_password(second, hash_passphrase(PASSWORD), retention_days=90)
    assert created["email"] == EMAIL and created["email_verified"] is False and created["notice"]["version"] == accounts_module.NOTICE_VERSION
    with pytest.raises(AccountError, match="already used"):
        site.accounts.create_with_password(second, hash_passphrase(PASSWORD), retention_days=90)
    with pytest.raises(AccountError, match="already exists"):
        site.accounts.invite(EMAIL)

    late = site.accounts.invite("late@example.com")
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + accounts_module.INVITE_SECONDS + 1)
    assert site.accounts.find_link(late, "invite") is None
    with pytest.raises(AccountError, match="expired"):
        site.accounts.create_with_password(late, hash_passphrase(PASSWORD), retention_days=90)


def test_the_notice_must_be_accepted_and_the_password_must_be_good(site):
    async def scenario():
        async with site.client() as http:
            token = site.accounts.invite(EMAIL)
            page = await http.get("/account/invite", params={"token": token})
            good = {"token": token, "accept": "yes", "new": PASSWORD, "repeat": PASSWORD}
            refused = [
                await http.post("/account/invite", data={**good, **change})
                for change in ({"accept": ""}, {"new": "short", "repeat": "short"}, {"repeat": "something else entirely"},
                               {"new": "Password-1234", "repeat": "Password-1234"})
            ]
            return page, refused, await http.get("/account/invite", params={"token": "nope"})

    page, refused, unknown = asyncio.run(scenario())
    assert EMAIL in page.text and "about 90 days" in page.text and "Continue with Google" in page.text
    assert [r.status_code for r in refused] == [400] * 4 and unknown.status_code == 404
    assert not [a for a in site.accounts.all() if a["kind"] == "user"]


@pytest.mark.parametrize("password", ["elevenchars", "aaaaaaaaaaaaaa", "Correct Horse Battery Staple", EMAIL, "x" * 257])
def test_weak_passwords_are_refused(password):
    with pytest.raises(AccountError):
        check_new_password(password, EMAIL)


# ------------------------------------------------------------------ Google


def test_google_sign_up_needs_the_invited_address_and_sign_in_matches_the_google_id(site):
    async def scenario():
        async with site.client() as http:
            site.google.claims = {"email": "someone@else.com"}
            token = site.accounts.invite(EMAIL)
            other = await with_google(http, token=token)
            still_open = site.accounts.find_link(token, "invite") is not None
            site.google.claims = {"email": EMAIL.upper()}
            created = await with_google(http, token=token)
            home = await http.get(SETTINGS)
        async with site.client() as http:
            site.google.claims = {"email": "renamed@example.com"}  # same person, new address
            again = await with_google(http)
        async with site.client() as http:
            site.google.claims = {"sub": "someone-new"}  # the address was reassigned to another person
            stranger = await with_google(http)
            cookies = dict(http.cookies)
        return other, still_open, created, home, again, stranger, cookies

    other, still_open, created, home, again, stranger, cookies = asyncio.run(scenario())
    assert other.status_code == 403 and "not the one that was invited" in other.text and still_open
    assert created.status_code == 200 and created.headers["refresh"] == "0; url=/account" and SIGNED_IN in home.text
    assert again.status_code == 200 and stranger.status_code == 403 and "cb_user" not in cookies
    [account] = [a for a in site.accounts.all() if a["kind"] == "user"]
    assert account["google_sub"] == "google-raven" and account["email_verified"] and account["password"] is None
    assert site.google.posted["redirect_uri"] == [PUBLIC + "/account/google/callback"]
    assert "id_token" not in site.store.path.read_text()


@pytest.mark.parametrize(("claims", "header", "reason"), [
    ({"iss": "https://evil.example"}, {}, "invalid_id_token_claims"),
    ({"aud": "another-client"}, {}, "invalid_id_token_claims"),
    ({"aud": [CLIENT_ID, "another-client"]}, {}, "invalid_id_token_claims"),
    ({"azp": "another-client"}, {}, "invalid_id_token_claims"),
    ({"exp": 1_700_000_000}, {}, "invalid_id_token_claims"),
    ({"iat": 9_999_999_999}, {}, "invalid_id_token_claims"),
    ({"nonce": "wrong"}, {}, "invalid_id_token_claims"),
    ({"sub": ""}, {}, "invalid_id_token_claims"),
    ({"email_verified": False}, {}, "google_email_not_verified"),
    ({"email_verified": "true"}, {}, "google_email_not_verified"),
    ({}, {"alg": "none"}, "invalid_id_token_signature"),
    ({}, {"alg": "HS256"}, "invalid_id_token_signature"),
    ({}, {"kid": "unknown"}, "invalid_id_token_signature"),
])
def test_a_wrong_id_token_is_refused(site, claims, header, reason):
    token = site.accounts.invite(EMAIL)
    site.google.claims, site.google.header = claims, header

    async def scenario():
        async with site.client() as http:
            return await with_google(http, token=token)

    assert asyncio.run(scenario()).status_code == 502
    assert [e["reason"] for e in events(site, "account_sign_in_failed")] == [reason]
    assert site.accounts.find_link(token, "invite")


def test_an_id_token_signed_by_someone_else_or_altered_is_refused():
    fake = FakeGoogle()
    google = GoogleLogin(CLIENT_ID, "s", PUBLIC, transport=httpx.MockTransport(fake))
    good = fake.token("n")
    head, _, signature = good.split(".")
    altered = f'{head}.{b64({"sub": "x"})}.{signature}'
    fake.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for bad in (fake.token("n"), altered, "a.b", "..", "é.é.é"):
        with pytest.raises(GoogleLoginError):
            asyncio.run(google.check_id_token(bad, nonce="n"))
    assert asyncio.run(google.check_id_token(good, nonce="n"))["sub"] == "google-raven"
    assert fake.key_requests == 1  # cached, and a bad token cannot make us ask again and again


def test_the_answer_from_google_must_return_to_the_browser_that_left_and_only_once(site):
    async def scenario():
        async with site.client() as victim, site.client() as attacker:
            leave = await attacker.post("/account/invite", data={
                "token": site.accounts.invite(EMAIL), "accept": "yes", "with": "google",
            })
            query = parse_qs(urlsplit(leave.headers["location"]).query)
            answer = {"state": query["state"][0], "code": query["nonce"][0]}
            assert "samesite=lax" in leave.headers["set-cookie"].lower()
            planted = await victim.get("/account/google/callback", params=answer)
            replay = await attacker.get("/account/google/callback", params=answer)
            return planted, replay

    planted, replay = asyncio.run(scenario())
    assert planted.status_code == 400 and replay.status_code == 400
    assert not [a for a in site.accounts.all() if a["kind"] == "user"]


def test_pkce_challenge_matches_the_verifier_sent():
    challenge = Challenge()
    url = GoogleLogin(CLIENT_ID, "s", PUBLIC).authorization_url(challenge)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(challenge.verifier.encode())
    assert parse_qs(urlsplit(url).query)["code_challenge"] == [b64(digest.finalize())]


# ------------------------------------------------------------------ passwords, limits, sessions


def test_password_sign_in_and_its_cookie(site):
    async def scenario():
        async with site.client() as http:
            joined = await join(http, site)
        async with site.client() as http:
            return joined, await login(http, "wrong password here"), await login(http, email="RAVEN@example.com"), (
                await http.get(SETTINGS)
            )

    joined, wrong, right, home = asyncio.run(scenario())
    cookie = joined.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert wrong.status_code == 401 and right.status_code == 303 and SIGNED_IN in home.text


def test_too_many_failures_lock_that_email_and_address_but_never_the_admin(site):
    async def scenario():
        async with site.client() as http:
            await join(http, site)
        known, unknown = [], []
        for n in range(6):
            async with site.client(f"203.0.113.{n}") as http:
                known.append(await login(http, "wrong password here"))
                unknown.append(await login(http, "wrong password here", email="nobody@example.com"))
        async with site.client("203.0.113.99") as http:
            correct = await login(http)
        async with site.client("192.0.2.1") as http:  # one address, many emails
            sprayed = [(await login(http, "x", email=f"u{n}@example.com")).status_code for n in range(6)]
        async with site.client() as http:
            http.headers["CF-Connecting-IP"] = "192.0.2.1"
            return known, unknown, correct, sprayed, await http.post("/devices/login", data={
                "passphrase": PASSPHRASE,
                "totp": totp.code_at(site.store.state["owner"]["totp_secret"], totp.counter_at()),
            }, headers={"CF-Connecting-IP": "192.0.2.1"})

    known, unknown, correct, sprayed, admin = asyncio.run(scenario())
    assert [r.status_code for r in known] == [401] * 5 + [429] == [r.status_code for r in unknown]
    assert known[-1].text == unknown[-1].text and known[0].text == unknown[0].text  # says nothing about who exists
    assert correct.status_code == 429 and sprayed == [401] * 5 + [429]
    assert admin.status_code == 303
    assert not any(lock["failures"] for lock in site.store.state.get("lockouts", {}).values())


def test_attempts_running_at_once_cannot_exceed_the_limit():
    attempts = Attempts()
    assert [attempts.begin("a") for _ in range(6)] == [True] * 5 + [False]
    attempts.succeeded("a")
    assert attempts.begin("a") and not attempts.begin("a", "b")
    assert attempts.begin("b")


def test_changing_the_password_and_signing_out_everywhere_end_other_sessions(site):
    async def scenario():
        async with site.client() as one, site.client() as two:
            await join(one, site)
            await login(two)
            token = csrf((await one.get(SETTINGS)).text)
            new = "seventeen paper lanterns"
            form = {"csrf": token, "current": PASSWORD, "new": new, "repeat": new}
            forged = await one.post("/account/password", data={**form, "csrf": "x"})
            wrong = await one.post("/account/password", data={**form, "current": "not the password"})
            before = (await two.get(SETTINGS)).text
            changed = await one.post("/account/password", data=form)
            after = [(await c.get(SETTINGS)).text for c in (one, two)]
            old, fresh = await login(two), await login(two, new)
            await one.post("/account/logout-everywhere", data={"csrf": csrf(after[0])})
            return forged, wrong, before, changed, after, old, fresh, [(await c.get(SETTINGS)).text for c in (one, two)]

    forged, wrong, before, changed, after, old, fresh, last = asyncio.run(scenario())
    assert forged.status_code == 303 and wrong.status_code == 400 and SIGNED_IN in before
    assert changed.status_code == 303 and SIGNED_IN in after[0] and SIGNED_IN not in after[1]
    assert old.status_code == 401 and fresh.status_code == 303
    assert all(SIGNED_IN not in page for page in last)


def test_sessions_expire_when_idle_and_after_twelve_hours_and_are_limited(site, monkeypatch):
    created = site.accounts.create_with_password(site.accounts.invite(EMAIL), hash_passphrase(PASSWORD), retention_days=90)
    sessions, now = UserSessions(site.accounts), time.time()
    clock = SimpleNamespace(at=now)
    monkeypatch.setattr(time, "time", lambda: clock.at)
    ids = []
    for _ in range(6):
        clock.at += 1
        ids.append(sessions.start(created))
    assert [sessions.find(i) is not None for i in ids] == [False] + [True] * 5
    begun = clock.at
    while clock.at < begun + 12 * 3600 - 700:  # active all day
        clock.at += 600
        assert sessions.find(ids[-1])
    assert sessions.find(ids[1]) is None  # idle
    clock.at += 700
    assert sessions.find(ids[-1]) is None


def test_user_sessions_never_push_the_admin_out(site):
    async def scenario():
        async with site.client() as admin:
            await sign_in(admin, site.store)
            for n in range(12):
                async with site.client(f"203.0.113.{n}") as http:
                    assert (await join(http, site, email=f"user{n}@example.com")).status_code == 303
            return await admin.get("/devices")

    assert "hermes" in asyncio.run(scenario()).text


def test_a_changed_notice_or_longer_retention_must_be_accepted_again(site, monkeypatch):
    async def scenario():
        async with site.client() as http:
            await join(http, site)
            monkeypatch.setattr(accounts_module, "NOTICE_VERSION", accounts_module.NOTICE_VERSION + 1)
            asked = await http.get("/account")
            await http.post("/account/notice", data={"csrf": csrf(asked.text)})
            return asked, await http.get(SETTINGS)

    asked, after = asyncio.run(scenario())
    assert "privacy notice has changed" in asked.text and SIGNED_IN not in asked.text and SIGNED_IN in after.text
    [account] = [a for a in site.accounts.all() if a["kind"] == "user"]
    assert Accounts.notice_current(account, 90) and Accounts.notice_current(account, 30)
    assert not Accounts.notice_current(account, 91)


# ------------------------------------------------------------------ the admin's Accounts page


def test_the_admin_invites_resets_and_suspends(site):
    async def scenario():
        async with site.client() as admin, site.client() as raven:
            await sign_in(admin, site.store)
            token = csrf((await admin.get("/devices/accounts")).text)

            async def change(action, target, csrf_token=token):
                data = {"csrf": csrf_token, "action": action, "target": target}
                return await admin.post("/devices/accounts/change", data=data)

            forged = await change("invite", EMAIL, "x")
            nothing = site.accounts.pending_invites()
            invited = await change("invite", EMAIL)
            link = re.search(r'value="(http[^"]+/account/invite\?token=[^"]+)"', invited.text).group(1)
            joined = await raven.post("/account/invite", data={
                "token": link.split("token=")[1], "accept": "yes", "new": PASSWORD, "repeat": PASSWORD,
            })
            listed = await admin.get("/devices/accounts")
            account = next(a for a in site.accounts.all() if a["kind"] == "user")
            reset = await change("reset", account["id"])
            link = re.search(r'value="(http[^"]+/account/reset\?token=[^"]+)"', reset.text).group(1)
            await change("suspend", account["id"])
            suspended = [await raven.get(SETTINGS), await login(raven)]
            new = "seventeen paper lanterns"
            form = {"token": link.split("token=")[1], "new": new, "repeat": new}
            used = [await raven.post("/account/reset", data=form), await raven.post("/account/reset", data=form)]
            still_out = await login(raven, new)
            await change("unsuspend", account["id"])
            admin_target = next(a["id"] for a in site.accounts.all() if a["kind"] == "admin")
            return (forged, nothing, joined, listed, suspended, used, still_out, await login(raven, new),
                    await change("suspend", admin_target))

    forged, nothing, joined, listed, suspended, used, still_out, back, self_harm = asyncio.run(scenario())
    assert forged.status_code == 303 and nothing == [] and joined.status_code == 303
    assert EMAIL in listed.text and "email unverified" in listed.text and "Site admin" in listed.text
    assert SIGNED_IN not in suspended[0].text and suspended[1].status_code == 401
    assert [r.status_code for r in used] == [303, 404] and still_out.status_code == 401
    assert back.status_code == 303 and self_harm.status_code == 400
    log = site.audit_path.read_text()
    assert EMAIL not in log and "token=" not in log  # neither addresses nor links reach the audit log
    for name in ("account_invited", "account_created", "account_signed_in", "account_suspended", "account_unsuspended"):
        assert events(site, name), name


# ------------------------------------------------------------------ more than one way to sign in


async def change_method(http, site, action, *, current=PASSWORD, back=True, **extra):
    """A change on the Settings page, and the way through Google when it leads there."""
    page = await http.get(SETTINGS)
    done = await http.post("/account/methods", data={"csrf": csrf(page.text), "action": action, "current": current, **extra})
    if "Continue to Google" not in done.text or not back:
        return done
    assert done.status_code == 200 and "form-action" in done.headers["content-security-policy"]
    query = parse_qs(urlsplit(done.headers["refresh"].partition("url=")[2]).query)
    return await http.get("/account/google/callback", params={"state": query["state"][0], "code": query["nonce"][0]})


def test_a_password_account_connects_google_and_can_go_back(site):
    async def scenario():
        async with site.client() as http, site.client() as other:
            await join(http, site)
            await login(other)
            wrong = await change_method(http, site, "connect", current="not my password")
            site.google.claims = {"email": "someone@else.com"}
            stranger = await change_method(http, site, "connect")
            before = await with_google(other)
            site.google.claims = {}
            linked = await change_method(http, site, "connect")
            [account] = [a for a in site.accounts.all() if a["kind"] == "user"]
            async with site.client() as fresh:
                signed_in = await with_google(fresh)
                still = await login(fresh)
                again = await change_method(fresh, site, "connect")
                guess = await change_method(fresh, site, "disconnect", current="not my password")
                alone = await fresh.get(SETTINGS)
                gone = await change_method(fresh, site, "disconnect")
                stays = await fresh.get(SETTINGS)
                elsewhere = await other.get(SETTINGS)
                google_now = await with_google(other)
                last = await change_method(fresh, site, "drop_password")
        return wrong, stranger, before, linked, account, signed_in, still, again, guess, alone, gone, stays, elsewhere, google_now, last

    (wrong, stranger, before, linked, account, signed_in, still, again, guess, alone, gone, stays, elsewhere, google_now,
     last) = asyncio.run(scenario())
    assert wrong.status_code == 400 and "current password is wrong" in wrong.text
    assert stranger.status_code == 403 and "another email address" in stranger.text and before.status_code == 403
    assert "Google is connected" in linked.text and "cb_user" not in linked.headers.get("set-cookie", "")
    assert account["google_sub"] == "google-raven" and account["email_verified"] and account["password"]
    assert signed_in.status_code == 200 and still.status_code == 303 and again.status_code == guess.status_code == 400
    assert "Google or email and password" in alone.text
    assert gone.status_code == 303 and SIGNED_IN in stays.text and SIGNED_IN not in elsewhere.text  # others signed out
    assert google_now.status_code == 403 and last.status_code == 400  # never the last way in
    assert len(events(site, "account_sign_in_method_added")) == len(events(site, "account_sign_in_method_removed")) == 1


def test_a_google_account_adds_a_password_after_signing_in_with_google_again(site):
    async def scenario():
        async with site.client() as http:
            await with_google(http, token=site.accounts.invite(EMAIL))
            site.google.claims = {"sub": "someone-else"}
            other = await change_method(http, site, "add_password")
            site.google.claims = {}
            form = await change_method(http, site, "add_password")
            token = re.search(r'name="token" value="([^"]+)"', form.text).group(1)
            new = {"token": token, "new": PASSWORD, "repeat": PASSWORD}
            saved = await http.post("/account/reset", data=new)
            twice = await http.post("/account/reset", data=new)
            signed_in = await login(http)
            await change_method(http, site, "add_password")
            pending = site.accounts.reset_link(next(a["id"] for a in site.accounts.all() if a["kind"] == "user"))
            dropped = await change_method(http, site, "drop_password")
            return other, form, saved, twice, signed_in, dropped, await login(http), await http.get("/account/reset", params={"token": pending})

    other, form, saved, twice, signed_in, dropped, refused, link = asyncio.run(scenario())
    assert other.status_code == 403 and "not the Google account you sign in with" in other.text
    assert "Choose a new password" in form.text and saved.status_code == 303 and twice.status_code == 404
    assert signed_in.status_code == 303 and dropped.status_code == 303 and refused.status_code == 401
    assert link.status_code == 404  # an unused reset link must not bring the password back


def test_a_change_begun_before_signing_out_everywhere_does_not_finish(site):
    async def scenario():
        async with site.client() as http:
            await join(http, site)
            leave = await change_method(http, site, "connect", back=False)
            query = parse_qs(urlsplit(leave.headers["refresh"].partition("url=")[2]).query)
            account = next(a for a in site.accounts.all() if a["kind"] == "user")
            site.accounts.end_sessions(account["id"])
            params = {"state": query["state"][0], "code": query["nonce"][0]}
            async with site.client() as thief:
                stolen = await thief.get("/account/google/callback", params=params)
            leave = await http.post("/account/methods", data={"csrf": "x", "action": "connect", "current": PASSWORD})
            await login(http)
            page = await change_method(http, site, "connect", back=False)
            query = parse_qs(urlsplit(page.headers["refresh"].partition("url=")[2]).query)
            site.accounts.end_sessions(account["id"])
            late = await http.get("/account/google/callback", params={"state": query["state"][0], "code": query["nonce"][0]})
            return stolen, leave, late, site.accounts.get(account["id"])

    stolen, forged, late, account = asyncio.run(scenario())
    assert stolen.status_code == 400 and forged.status_code == 303 and late.status_code == 403
    assert "signed out meanwhile" in late.text and account["google_sub"] is None


def test_one_google_account_belongs_to_one_account(site):
    first = site.accounts.create_with_google(token_hash(site.accounts.invite("a@example.com")), "a@example.com", "g1", retention_days=90)
    second = site.accounts.create_with_password(site.accounts.invite("b@example.com"), "x", retention_days=90)
    with pytest.raises(AccountError, match="already connected"):
        site.accounts.link_google(second["id"], "b@example.com", "g1", epoch=second["epoch"])
    for method in ("google", "password"):
        with pytest.raises(AccountError):
            site.accounts.drop_method(first["id"], method, expected="")
        with pytest.raises(AccountError):
            site.accounts.drop_method(second["id"], method, expected="x")
