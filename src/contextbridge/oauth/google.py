"""Google sign-in for user accounts (OpenID Connect).

Authorization code flow with PKCE, ``state`` and ``nonce``. The only scopes are ``openid email``: no refresh
token, no access to Google data, and nothing Google issues is stored. The ID token's signature is checked
against Google's published keys, then its issuer, audience, times, nonce and verified email. Whether that
person has an account here is decided by the caller.

The site admin never signs in this way.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
KEYS_ENDPOINT = "https://www.googleapis.com/oauth2/v3/certs"
ORIGIN = "https://accounts.google.com"
ISSUERS = ("https://accounts.google.com", "accounts.google.com")
CALLBACK_PATH = "/account/google/callback"
CLIENT_SECRET_ENV = "CONTEXTBRIDGE_GOOGLE_CLIENT_SECRET"
CLOCK_SKEW_SECONDS = 60
TIMEOUT_SECONDS = 10.0
KEYS_SECONDS = 3600
KEYS_RETRY_SECONDS = 60


class GoogleLoginError(Exception):
    """Google did not prove who this is. ``reason`` goes to the audit log, not to the page."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Challenge:
    """The secrets of one sign-in, kept on the server between leaving for Google and coming back."""

    state: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    nonce: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    verifier: str = field(default_factory=lambda: secrets.token_urlsafe(48))


def _decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _json(segment: str) -> dict[str, Any]:
    value = json.loads(_decode(segment))
    if not isinstance(value, dict):
        raise ValueError("not a JSON object")
    return value


class GoogleLogin:
    def __init__(
        self, client_id: str, client_secret: str, public_url: str, *, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self.client_id = client_id
        self._client_secret = client_secret
        self.redirect_uri = public_url.rstrip("/") + CALLBACK_PATH
        self._transport = transport
        self._keys: dict[str, rsa.RSAPublicKey] = {}
        self._keys_at = float("-inf")

    def authorization_url(self, challenge: Challenge, *, login_hint: str = "") -> str:
        digest = hashlib.sha256(challenge.verifier.encode("ascii")).digest()
        params = {
            "client_id": self.client_id, "redirect_uri": self.redirect_uri, "response_type": "code",
            "scope": "openid email", "state": challenge.state, "nonce": challenge.nonce,
            "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii"),
            "code_challenge_method": "S256", "prompt": "select_account",
            **({"login_hint": login_hint} if login_hint else {}),
        }
        return f"{AUTH_ENDPOINT}?{urlencode(params)}"

    async def identify(self, code: str, challenge: Challenge) -> tuple[str, str]:
        """Exchange ``code``; the signed-in person's (lower-case verified email, permanent Google id)."""
        data = {
            "grant_type": "authorization_code", "code": code, "code_verifier": challenge.verifier,
            "redirect_uri": self.redirect_uri, "client_id": self.client_id, "client_secret": self._client_secret,
        }
        body = await self._fetch("POST", TOKEN_ENDPOINT, data=data)
        id_token = body.get("id_token")
        if not isinstance(id_token, str):
            raise GoogleLoginError("google_token_error")
        claims = await self.check_id_token(id_token, nonce=challenge.nonce)
        return claims["email"].strip().lower(), claims["sub"]

    async def _fetch(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(transport=self._transport, timeout=TIMEOUT_SECONDS) as http:
                response = await http.request(method, url, **kwargs)
            body = response.json()
        except (httpx.HTTPError, ValueError):
            raise GoogleLoginError("google_unreachable") from None
        if response.status_code != 200 or not isinstance(body, dict):
            raise GoogleLoginError("google_token_error")
        return body

    async def _key(self, kid: str) -> rsa.RSAPublicKey:
        age = time.monotonic() - self._keys_at
        # Google rotates its keys, so an unknown one is looked up again, but not on every bad token.
        if age > KEYS_SECONDS or (kid not in self._keys and age > KEYS_RETRY_SECONDS):
            body = await self._fetch("GET", KEYS_ENDPOINT)
            keys = {}
            try:
                for jwk in body["keys"]:
                    if jwk.get("kty") == "RSA" and jwk.get("use", "sig") == "sig":
                        n, e = (int.from_bytes(_decode(jwk[part]), "big") for part in ("n", "e"))
                        keys[jwk["kid"]] = rsa.RSAPublicNumbers(e, n).public_key()
            except (KeyError, TypeError, ValueError, AttributeError):
                raise GoogleLoginError("google_keys_unreadable") from None
            self._keys, self._keys_at = keys, time.monotonic()
        if kid not in self._keys:
            raise GoogleLoginError("invalid_id_token_signature")
        return self._keys[kid]

    async def check_id_token(self, id_token: str, *, nonce: str) -> dict[str, Any]:
        try:
            head, payload, signature = id_token.split(".")
            header, claims, signed = _json(head), _json(payload), _decode(signature)
        except (ValueError, UnicodeError):
            raise GoogleLoginError("invalid_id_token") from None
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise GoogleLoginError("invalid_id_token_signature")
        key = await self._key(header["kid"])
        try:
            key.verify(signed, f"{head}.{payload}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise GoogleLoginError("invalid_id_token_signature") from None
        now = time.time()

        def number(name: str) -> float | None:
            value = claims.get(name)
            return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None

        expires, issued = number("exp"), number("iat")
        good = (
            claims.get("iss") in ISSUERS
            and claims.get("aud") == self.client_id
            and claims.get("azp", self.client_id) == self.client_id
            and expires is not None and expires > now - CLOCK_SKEW_SECONDS
            and issued is not None and issued < now + CLOCK_SKEW_SECONDS
            and isinstance(claims.get("nonce"), str)
            and secrets.compare_digest(claims["nonce"].encode(), nonce.encode())
            and isinstance(claims.get("sub"), str) and claims["sub"]
            and isinstance(claims.get("email"), str) and claims["email"]
        )
        if not good:
            raise GoogleLoginError("invalid_id_token_claims")
        if claims.get("email_verified") is not True:
            raise GoogleLoginError("google_email_not_verified")
        return claims
