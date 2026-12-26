"""End-to-end tests for GCS visitor state persistence (surviving cold starts) and Google OIDC sign-in."""
from __future__ import annotations

import copy
import json
import time
import urllib.parse
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from starlette.testclient import TestClient

from people_mcp.analytics.auth import (
    OAUTH_STATE_COOKIE,
    SESSION_COOKIE,
    AuthConfig,
    AuthUser,
    OIDCAuthenticator,
    decode_session_cookie,
    encode_session_cookie,
)
from people_mcp.analytics.synthetic_db import build_synthetic_analytics_db
from people_mcp.analytics.web_server import create_app


class _MemoryGCSVisitorStore:
    """In-memory stand-in for _GCSVisitorStateStore simulating durable GCS across Cloud Run restarts."""

    def __init__(self) -> None:
        self.objects: dict[str, dict[str, Any]] = {}

    def read_visitor(self, visitor_id: str) -> dict[str, Any] | None:
        snap = self.objects.get(visitor_id)
        return copy.deepcopy(snap) if snap is not None else None

    def write_visitor(self, visitor_id: str, snapshot: dict[str, Any]) -> None:
        self.objects[visitor_id] = copy.deepcopy(snapshot)


class _MockOIDCAuthenticator(OIDCAuthenticator):
    """Real RS256 JWT + JWKS authenticator backed by a generated RSA-2048 keypair (no external network)."""

    def __init__(self, config: AuthConfig) -> None:
        super().__init__(config)
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_jwk = json.loads(RSAAlgorithm.to_jwk(self.private_key.public_key()))
        pub_jwk["kid"] = "test-key-1"
        pub_jwk["use"] = "sig"
        pub_jwk["alg"] = "RS256"
        self.jwks_doc = {"keys": [pub_jwk]}
        self.next_id_token: str = ""
        self._discovery = {
            "authorization_endpoint": "https://mock-idp.example/authorize",
            "token_endpoint": "https://mock-idp.example/token",
            "jwks_uri": "https://mock-idp.example/jwks",
        }
        self._discovery_exp = time.monotonic() + 3600
        self._jwks = self.jwks_doc
        self._jwks_exp = time.monotonic() + 3600

    def mint_id_token(
        self,
        *,
        sub: str = "google-sub-12345",
        email: str = "cole@example.com",
        name: str = "Cole Monroe",
        nonce: str = "n1",
        aud: str | None = None,
        iss: str | None = None,
        exp_offset: int = 300,
        private_key=None,
    ) -> str:
        now = int(time.time())
        claims = {
            "sub": sub,
            "email": email,
            "name": name,
            "nonce": nonce,
            "aud": aud if aud is not None else self.config.client_id,
            "iss": iss if iss is not None else self.config.issuer,
            "iat": now,
            "exp": now + exp_offset,
        }
        return jwt.encode(
            claims,
            private_key or self.private_key,
            algorithm="RS256",
            headers={"kid": "test-key-1"},
        )

    def _post_form(self, url: str, form: dict[str, str]) -> dict[str, Any]:
        return {"id_token": self.next_id_token}


@pytest.fixture(autouse=True)
def _allow_synthetic_db(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PEOPLE_ANALYTICS_MADE_UP", "1")


@pytest.fixture(scope="module")
def synth_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("persist_auth_db")
    return build_synthetic_analytics_db(root / "analytics.duckdb")


def test_gcs_visitor_persistence_survives_cloud_run_cold_start(
    synth_db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sessions and pinned charts persist to GCS and hydrate cleanly into a fresh container SQLite DB."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("PEOPLE_ANALYTICS_PUBLIC_MODE", "1")
    gcs = _MemoryGCSVisitorStore()

    # Container 1: visitor starts a conversation and pins a chart
    app1 = create_app(
        db_path=synth_db,
        state_db_path=tmp_path / "container1.sqlite",
        audit_path=tmp_path / "audit1.jsonl",
        state_backend=gcs,
    )
    c1 = TestClient(app1)
    assert c1.get("/api/health").json()["state_persistence"] == "gcs"

    chat_r = c1.post(
        "/api/chat",
        json={"role_id": "enterprise_analyst", "message": "How did headcount change across departments?"},
    )
    assert chat_r.status_code == 200
    sid = chat_r.json()["session_id"]
    vid_cookie = c1.cookies.get("fb_vid")
    assert vid_cookie

    pin_r = c1.post(
        "/api/pins",
        json={
            "role_id": "enterprise_analyst",
            "title": "Headcount Change",
            "visual": {
                "kind": "chart",
                "title": "Headcount Change",
                "query_spec": {"tool": "workforce_summary", "args": {"group_by": "department", "window": "13m"}, "visual_kind": "chart"},
            },
        },
    )
    assert pin_r.status_code == 201
    pin_id = pin_r.json()["pin"]["id"]

    # Container 2: brand-new empty SQLite DB (simulating Cloud Run scale-to-zero wipe of /tmp)
    app2 = create_app(
        db_path=synth_db,
        state_db_path=tmp_path / "container2_fresh.sqlite",
        audit_path=tmp_path / "audit2.jsonl",
        state_backend=gcs,
    )
    c2 = TestClient(app2)
    c2.cookies.set("fb_vid", vid_cookie)

    sessions = c2.get("/api/sessions?role_id=enterprise_analyst").json()["sessions"]
    assert any(s["id"] == sid for s in sessions), f"Session {sid} lost across cold start!"
    restored = c2.get(f"/api/sessions/{sid}?role_id=enterprise_analyst").json()
    assert len(restored["session"]["messages"]) == 2

    pins = c2.get("/api/pins?role_id=enterprise_analyst").json()["pins"]
    assert any(p["id"] == pin_id for p in pins), f"Pin {pin_id} lost across cold start!"

    # Deleting on Container 2 syncs deletion to GCS so Container 3 doesn't resurrect it
    assert c2.delete(f"/api/pins/{pin_id}").status_code == 200
    app3 = create_app(
        db_path=synth_db,
        state_db_path=tmp_path / "container3_fresh.sqlite",
        audit_path=tmp_path / "audit3.jsonl",
        state_backend=gcs,
    )
    c3 = TestClient(app3)
    c3.cookies.set("fb_vid", vid_cookie)
    assert c3.get("/api/pins?role_id=enterprise_analyst").json()["pins"] == []


def test_oidc_rs256_verification_rejects_forged_expired_and_wrong_aud_tokens() -> None:
    cfg = AuthConfig(
        client_id="client-abc",
        client_secret="secret-xyz",
        session_secret="server-hmac-secret-32bytes-minimum!",
        issuer="https://accounts.google.com",
    )
    oidc = _MockOIDCAuthenticator(cfg)

    # Valid RS256 ID token succeeds
    good = oidc.mint_id_token(nonce="nonce-ok")
    user = oidc.verify_id_token(good, expected_nonce="nonce-ok")
    assert user.sub == "google-sub-12345" and user.email == "cole@example.com"

    # Forged signature (different RSA private key) MUST fail
    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = oidc.mint_id_token(nonce="nonce-ok", private_key=attacker_key)
    with pytest.raises(Exception):
        oidc.verify_id_token(forged, expected_nonce="nonce-ok")

    # Wrong audience, expired token, wrong nonce all MUST fail
    with pytest.raises(Exception):
        oidc.verify_id_token(oidc.mint_id_token(nonce="nonce-ok", aud="wrong-client"), expected_nonce="nonce-ok")
    with pytest.raises(Exception):
        oidc.verify_id_token(oidc.mint_id_token(nonce="nonce-ok", exp_offset=-60), expected_nonce="nonce-ok")
    with pytest.raises(ValueError, match="nonce"):
        oidc.verify_id_token(good, expected_nonce="wrong-nonce")

    # Tampered session cookie MUST fail closed
    cookie = encode_session_cookie(user, cfg.session_secret)
    assert decode_session_cookie(cookie, cfg.session_secret) == user
    tampered = "A" + cookie[1:]
    assert decode_session_cookie(tampered, cfg.session_secret) is None


def test_optional_google_signin_migrates_anonymous_progress_and_syncs_across_devices(
    synth_db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("PEOPLE_ANALYTICS_PUBLIC_MODE", "1")
    gcs = _MemoryGCSVisitorStore()
    cfg = AuthConfig(
        client_id="client-abc",
        client_secret="secret-xyz",
        session_secret="server-hmac-secret-32bytes-minimum!",
        issuer="https://accounts.google.com",
    )
    oidc = _MockOIDCAuthenticator(cfg)

    app1 = create_app(
        db_path=synth_db,
        state_db_path=tmp_path / "dev1.sqlite",
        audit_path=tmp_path / "a1.jsonl",
        state_backend=gcs,
        auth_config=cfg,
        authenticator=oidc,
    )
    dev1 = TestClient(app1, follow_redirects=False)

    # Signed-out status reports enabled=True, user=None
    st = dev1.get("/api/auth/status").json()
    assert st["enabled"] is True and st["user"] is None and st["state_persistence"] == "gcs"

    # Visitor builds anonymous conversation + pin BEFORE signing in
    r_chat = dev1.post(
        "/api/chat",
        json={"role_id": "enterprise_analyst", "message": "How many federal employees are there?"},
    )
    assert r_chat.status_code == 200
    anon_sid = r_chat.json()["session_id"]

    r_pin = dev1.post(
        "/api/pins",
        json={
            "role_id": "enterprise_analyst",
            "title": "Saved Before Login",
            "visual": {
                "kind": "chart",
                "title": "Saved Before Login",
                "query_spec": {"tool": "workforce_summary", "args": {"group_by": "department", "window": "13m"}, "visual_kind": "chart"},
            },
        },
    )
    assert r_pin.status_code == 201
    anon_pin_id = r_pin.json()["pin"]["id"]

    # Step 1: Start login -> 302 to IdP with signed CSRF state cookie
    login_r = dev1.get("/auth/login?next=/#chat")
    assert login_r.status_code == 302
    loc = urllib.parse.urlparse(login_r.headers["location"])
    qs = urllib.parse.parse_qs(loc.query)
    state_val = qs["state"][0]
    nonce_val = qs["nonce"][0]
    assert dev1.cookies.get(OAUTH_STATE_COOKIE)

    # Tampered state MUST be rejected (401)
    bad_cb = dev1.get("/auth/callback?code=fake&state=wrong-state")
    assert bad_cb.status_code == 401

    # Step 2: Complete callback with real RS256-signed ID token -> migrates anonymous chats & pins!
    oidc.next_id_token = oidc.mint_id_token(sub="cole-google-999", name="Cole Monroe", email="cole@example.com", nonce=nonce_val)
    cb_r = dev1.get(f"/auth/callback?code=valid-code&state={state_val}")
    assert cb_r.status_code == 302
    session_cookie = dev1.cookies.get(SESSION_COOKIE)
    assert session_cookie

    st_in = dev1.get("/api/auth/status").json()
    assert st_in["user"]["name"] == "Cole Monroe"

    # Device 2 (fresh container SQLite DB, NO anonymous cookie, ONLY signed session cookie) sees migrated progress!
    app2 = create_app(
        db_path=synth_db,
        state_db_path=tmp_path / "dev2_cold.sqlite",
        audit_path=tmp_path / "a2.jsonl",
        state_backend=gcs,
        auth_config=cfg,
        authenticator=oidc,
    )
    dev2 = TestClient(app2)
    dev2.cookies.set(SESSION_COOKIE, session_cookie)

    sessions_dev2 = dev2.get("/api/sessions?role_id=enterprise_analyst").json()["sessions"]
    assert any(s["id"] == anon_sid for s in sessions_dev2), "Migrated session missing on Device 2!"
    pins_dev2 = dev2.get("/api/pins?role_id=enterprise_analyst").json()["pins"]
    assert any(p["id"] == anon_pin_id for p in pins_dev2), "Migrated pin missing on Device 2!"

    # Logout clears session cleanly (verified on both dev1 where Set-Cookie came from /auth/callback and Set-Cookie header on dev2)
    out_r = dev1.post("/auth/logout")
    assert out_r.status_code == 200
    assert "Max-Age=0" in out_r.headers.get("set-cookie", "") or "expires=" in out_r.headers.get("set-cookie", "").lower()
    assert dev1.get("/api/auth/status").json()["user"] is None

    # Public privacy policy page linked from Google OAuth consent screen
    priv_r = dev1.get("/privacy")
    assert priv_r.status_code == 200
    assert "text/html" in priv_r.headers.get("content-type", "")
    assert "Privacy Policy" in priv_r.text and "Google" in priv_r.text
