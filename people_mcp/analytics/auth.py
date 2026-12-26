"""Optional Google OpenID Connect (OIDC) sign-in with RS256 JWKS verification and signed session cookies.

Design rules:
  - 100% opt-in: when OAuth env vars are unset, auth is disabled and anonymous cookie visitors work normally.
  - Cryptographic verification: ID tokens are verified against the provider's RSA JWKS public keys
    (signature, iss, aud, exp, and nonce). Session cookies are HMAC-SHA256 signed with a server-only secret.
  - Constant-time checks: hmac.compare_digest() for signatures, CSRF state, and OIDC nonce.
  - Fail closed: any expired, malformed, or tampered cookie or token returns None / HTTP 401.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

import jwt
from jwt.algorithms import RSAAlgorithm

SESSION_COOKIE = "fb_session"
OAUTH_STATE_COOKIE = "fb_oauth_state"
SESSION_TTL_SECONDS = 14 * 24 * 3600
OAUTH_STATE_TTL_SECONDS = 600
_JWKS_TTL_SECONDS = 3600


@dataclass(frozen=True)
class AuthUser:
    sub: str
    email: str = ""
    name: str = ""
    picture: str = ""

    @property
    def visitor_id(self) -> str:
        """Stable, URL-safe, opaque per-account storage key."""
        digest = hashlib.sha256(f"oidc:{self.sub}".encode("utf-8")).hexdigest()[:24]
        return f"u_{digest}"

    def as_public_dict(self) -> dict[str, str]:
        return {
            "sub": self.sub,
            "name": self.name or self.email or "Signed-in user",
            "email": self.email,
            "picture": self.picture,
        }


@dataclass(frozen=True)
class AuthConfig:
    client_id: str = ""
    client_secret: str = ""
    session_secret: str = ""
    issuer: str = "https://accounts.google.com"
    public_base_url: str = ""

    @property
    def enabled(self) -> bool:
        return bool(self.client_id and self.client_secret and self.session_secret)

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"

    @classmethod
    def from_env(cls) -> "AuthConfig":
        return cls(
            client_id=os.environ.get("GOOGLE_OAUTH_CLIENT_ID", "").strip(),
            client_secret=os.environ.get("GOOGLE_OAUTH_CLIENT_SECRET", "").strip(),
            session_secret=os.environ.get("PEOPLE_ANALYTICS_SESSION_SECRET", "").strip(),
            issuer=os.environ.get("GOOGLE_OIDC_ISSUER", "https://accounts.google.com").strip() or "https://accounts.google.com",
            public_base_url=os.environ.get("PEOPLE_ANALYTICS_PUBLIC_URL", "").strip().rstrip("/"),
        )


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def sign_payload(payload: dict[str, Any], secret: str, *, ttl_seconds: int) -> str:
    body = {**payload, "exp": int(time.time()) + int(ttl_seconds)}
    data_b64 = _b64u_encode(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), data_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{data_b64}.{_b64u_encode(sig)}"


def verify_payload(token: str | None, secret: str) -> dict[str, Any] | None:
    if not token or not secret or "." not in token:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    data_b64, sig_b64 = parts
    expected = hmac.new(secret.encode("utf-8"), data_b64.encode("ascii"), hashlib.sha256).digest()
    try:
        actual = _b64u_decode(sig_b64)
    except Exception:
        return None
    if not hmac.compare_digest(expected, actual):
        return None
    try:
        obj = json.loads(_b64u_decode(data_b64).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(obj, dict) or int(obj.get("exp", 0)) < int(time.time()):
        return None
    return obj


def encode_session_cookie(user: AuthUser, secret: str, *, ttl_seconds: int = SESSION_TTL_SECONDS) -> str:
    return sign_payload(
        {"sub": user.sub, "email": user.email, "name": user.name, "picture": user.picture},
        secret,
        ttl_seconds=ttl_seconds,
    )


def decode_session_cookie(cookie_val: str | None, secret: str) -> AuthUser | None:
    obj = verify_payload(cookie_val, secret)
    if not obj or not isinstance(obj.get("sub"), str) or not obj["sub"].strip():
        return None
    return AuthUser(
        sub=obj["sub"].strip(),
        email=str(obj.get("email") or ""),
        name=str(obj.get("name") or ""),
        picture=str(obj.get("picture") or ""),
    )


class OIDCAuthenticator:
    """Zero-framework Google OIDC client with cached discovery & JWKS verification."""

    def __init__(self, config: AuthConfig, *, timeout: float = 8.0) -> None:
        self.config = config
        self.timeout = timeout
        self._lock = threading.Lock()
        self._discovery: dict[str, Any] | None = None
        self._discovery_exp: float = 0.0
        self._jwks: dict[str, Any] | None = None
        self._jwks_exp: float = 0.0

    def _get_json(self, url: str) -> dict[str, Any]:
        req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _post_form(self, url: str, form: dict[str, str]) -> dict[str, Any]:
        body = urllib.parse.urlencode(form).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_discovery(self, *, force_refresh: bool = False) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            if not force_refresh and self._discovery and now < self._discovery_exp:
                return self._discovery
            doc = self._get_json(self.config.discovery_url)
            self._discovery = doc
            self._discovery_exp = now + _JWKS_TTL_SECONDS
            return doc

    def get_jwks(self, *, force_refresh: bool = False) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            if not force_refresh and self._jwks and now < self._jwks_exp:
                return self._jwks
        jwks_uri = str(self.get_discovery(force_refresh=force_refresh)["jwks_uri"])
        jwks = self._get_json(jwks_uri)
        with self._lock:
            self._jwks = jwks
            self._jwks_exp = time.monotonic() + _JWKS_TTL_SECONDS
        return jwks

    def start_login(self, *, redirect_uri: str, return_to: str = "/") -> tuple[str, str]:
        """Return (authorization_redirect_url, signed_state_cookie_value)."""
        disc = self.get_discovery()
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        safe_return = return_to if (isinstance(return_to, str) and return_to.startswith("/") and not return_to.startswith("//")) else "/"
        state_cookie = sign_payload(
            {"state": state, "nonce": nonce, "return_to": safe_return},
            self.config.session_secret,
            ttl_seconds=OAUTH_STATE_TTL_SECONDS,
        )
        params = urllib.parse.urlencode({
            "client_id": self.config.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "prompt": "select_account",
        })
        return f"{disc['authorization_endpoint']}?{params}", state_cookie

    def verify_id_token(self, id_token: str, *, expected_nonce: str) -> AuthUser:
        header = jwt.get_unverified_header(id_token)
        if header.get("alg") != "RS256":
            raise ValueError(f"Unsupported ID token algorithm: {header.get('alg')!r}")
        kid = header.get("kid")

        def _pick_key(jwks: dict[str, Any]):
            keys = jwks.get("keys") or []
            if kid:
                for k in keys:
                    if k.get("kid") == kid:
                        return RSAAlgorithm.from_jwk(json.dumps(k))
            elif len(keys) == 1:
                return RSAAlgorithm.from_jwk(json.dumps(keys[0]))
            return None

        pub_key = _pick_key(self.get_jwks(force_refresh=False))
        if pub_key is None:
            # Handle key rotation cleanly with one refresh
            pub_key = _pick_key(self.get_jwks(force_refresh=True))
        if pub_key is None:
            raise ValueError("Matching JWKS signing key not found.")

        claims = jwt.decode(
            id_token,
            key=pub_key,
            algorithms=["RS256"],
            audience=self.config.client_id,
            issuer=self.config.issuer,
            options={"require": ["sub", "exp", "iat", "iss", "aud"]},
        )
        got_nonce = str(claims.get("nonce") or "")
        if not expected_nonce or not hmac.compare_digest(got_nonce, expected_nonce):
            raise ValueError("OIDC nonce mismatch.")

        return AuthUser(
            sub=str(claims["sub"]),
            email=str(claims.get("email") or ""),
            name=str(claims.get("name") or claims.get("email") or "Signed-in user"),
            picture=str(claims.get("picture") or ""),
        )

    def complete_callback(
        self,
        *,
        code: str,
        state: str,
        state_cookie: str | None,
        redirect_uri: str,
    ) -> tuple[AuthUser, str]:
        """Validate CSRF state, exchange code for ID token, verify JWT, and return (AuthUser, return_to)."""
        saved = verify_payload(state_cookie, self.config.session_secret)
        if not saved:
            raise ValueError("Missing or expired login state cookie.")
        if not state or not hmac.compare_digest(str(state), str(saved.get("state") or "")):
            raise ValueError("OAuth state mismatch.")
        disc = self.get_discovery()
        tok = self._post_form(
            str(disc["token_endpoint"]),
            {
                "code": code,
                "client_id": self.config.client_id,
                "client_secret": self.config.client_secret,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
        )
        id_token = str(tok.get("id_token") or "")
        if not id_token:
            raise ValueError("Token endpoint response missing id_token.")
        user = self.verify_id_token(id_token, expected_nonce=str(saved.get("nonce") or ""))
        return_to = str(saved.get("return_to") or "/")
        if not return_to.startswith("/") or return_to.startswith("//"):
            return_to = "/"
        return user, return_to
