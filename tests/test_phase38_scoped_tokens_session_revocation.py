from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient
import pytest
from starlette.websockets import WebSocketDisconnect

import api as soc_api
from auth import (
    SESSION_COOKIE_NAME,
    create_session_token,
    generate_api_key,
    hash_api_key,
    parse_api_key_id,
    verify_api_key_hash,
    verify_session_token,
)
from ledger import IncidentLedger


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}

    async def ping(self) -> bool:
        return True

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self.kv[key] = str(value)
        if ex is not None:
            self.ttls[key] = int(ex)
        return True

    async def setex(self, key: str, seconds: int, value: str) -> bool:
        self.kv[key] = str(value)
        self.ttls[key] = int(seconds)
        return True

    async def incr(self, key: str) -> int:
        val = int(self.kv.get(key, "0")) + 1
        self.kv[key] = str(val)
        return val

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hdel(self, key: str, field: str) -> int:
        if field in self.hashes.get(key, {}):
            del self.hashes[key][field]
            return 1
        return 0

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def hlen(self, key: str) -> int:
        return len(self.hashes.get(key, {}))

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def zremrangebyscore(self, key: str, min_score, max_score: float) -> int:
        return 0

    async def zcard(self, key: str) -> int:
        return len(self.zsets.get(key, {}))

    async def xlen(self, key: str) -> int:
        return len(self.streams.get(key, []))

    async def xrevrange(self, key: str, count: int = 50):
        return list(reversed(self.streams.get(key, [])))[:count]


def test_session_token_embeds_jti_and_epoch_and_api_key_helpers():
    tok = create_session_token("admin", "secret", ttl_seconds=600, role="admin", session_epoch=3)
    parsed = verify_session_token(tok, "secret")
    assert parsed is not None
    assert parsed["u"] == "admin"
    assert parsed["r"] == "admin"
    assert parsed["ep"] == 3
    assert isinstance(parsed["jti"], str) and len(parsed["jti"]) == 24

    key_id, plaintext, key_hash, prefix = generate_api_key()
    assert key_id.startswith("ak_")
    assert plaintext.startswith(f"aegis_{key_id}.")
    assert prefix == plaintext[:10]
    assert parse_api_key_id(plaintext) == key_id
    assert verify_api_key_hash(plaintext, key_hash) is True
    assert verify_api_key_hash(plaintext + "x", key_hash) is False
    assert hash_api_key(plaintext) == key_hash
    assert parse_api_key_id("invalid-key") is None


def _client_with_cookie(cookie_value: str) -> TestClient:
    c = TestClient(soc_api.app)
    c.cookies.set(SESSION_COOKIE_NAME, cookie_value)
    return c


def test_logout_revokes_jti_for_rest_and_websocket(tmp_path):
    soc_api._login_limiter._failures.clear()
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)

        login = client.post(
            "/api/auth/login",
            json={
                "username": soc_api.settings.admin_username,
                "password": soc_api.settings.admin_password,
            },
        )
        assert login.status_code == 200
        captured_cookie = client.cookies.get(SESSION_COOKIE_NAME)
        assert captured_cookie is not None
        parsed = verify_session_token(captured_cookie, soc_api.settings.session_secret)
        assert parsed is not None and parsed.get("jti")

        # Works before logout on REST and WS
        assert client.get("/api/metrics").status_code == 200
        with client.websocket_connect("/ws/events") as ws:
            snap = ws.receive_json()
            assert snap["type"] == "snapshot"

        # Cross-origin logout CSRF is rejected with 403 and preserves session
        csrf_out = client.post(
            "/api/auth/logout",
            headers={"Origin": "https://evil.example"},
        )
        assert csrf_out.status_code == 403
        assert client.get("/api/metrics").status_code == 200

        # Legitimate logout revokes the jti in Redis
        out = client.post("/api/auth/logout")
        assert out.status_code == 200
        revoked_key = f"{soc_api.settings.revoked_jti_prefix}:{parsed['jti']}"
        assert revoked_key in r.kv
        assert r.ttls.get(revoked_key, 0) >= 60

        # Replaying the logged-out cookie is rejected on REST, /me, mutations, and /ws/events
        replay = _client_with_cookie(captured_cookie)
        assert replay.get("/api/metrics").status_code == 401
        assert replay.post("/api/autopilot", json={"mode": "observe"}).status_code == 401
        me = replay.get("/api/auth/me").json()
        assert me["authenticated"] is False

        with pytest.raises(WebSocketDisconnect) as exc_info:
            with replay.websocket_connect("/ws/events"):
                pass
        assert exc_info.value.code == 1008
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_password_rotation_bumps_session_epoch_and_invalidates_old_sessions(tmp_path):
    soc_api._login_limiter._failures.clear()
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)
        login = client.post(
            "/api/auth/login",
            json={
                "username": soc_api.settings.admin_username,
                "password": soc_api.settings.admin_password,
            },
        )
        assert login.status_code == 200
        old_cookie = client.cookies.get(SESSION_COOKIE_NAME)
        assert old_cookie is not None

        # Rotate password -> bumps session_epoch to 1 and clears session cookie
        rot = client.post(
            "/api/auth/change-password",
            json={
                "current_password": soc_api.settings.admin_password,
                "new_password": "rotated-secret-password-38",
            },
        )
        assert rot.status_code == 200
        assert rot.json()["session_epoch"] == 1
        assert SESSION_COOKIE_NAME in rot.headers.get("set-cookie", "")

        # Existing cookie is immediately rejected on REST and WS
        stale = _client_with_cookie(old_cookie)
        assert stale.get("/api/metrics").status_code == 401
        assert stale.post("/api/autopilot", json={"mode": "observe"}).status_code == 401
        assert stale.get("/api/auth/me").json()["authenticated"] is False

        with pytest.raises(WebSocketDisconnect) as exc_info:
            with stale.websocket_connect("/ws/events"):
                pass
        assert exc_info.value.code == 1008

        # Fresh login with new password gets epoch 1 and succeeds
        fresh_client = TestClient(soc_api.app)
        relogin = fresh_client.post(
            "/api/auth/login",
            json={
                "username": soc_api.settings.admin_username,
                "password": "rotated-secret-password-38",
            },
        )
        assert relogin.status_code == 200
        new_cookie = fresh_client.cookies.get(SESSION_COOKIE_NAME)
        assert new_cookie is not None
        assert verify_session_token(new_cookie, soc_api.settings.session_secret)["ep"] == 1
        assert fresh_client.get("/api/metrics").status_code == 200
        assert fresh_client.post("/api/autopilot", json={"mode": "observe"}).status_code == 200
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_revoke_all_sessions_invalidates_admin_and_viewer_sessions(tmp_path):
    soc_api._login_limiter._failures.clear()
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    prev_vu = soc_api.settings.viewer_username
    prev_vp = soc_api.settings.viewer_password
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    soc_api.settings.viewer_username = "auditor38"
    soc_api.settings.viewer_password = "viewer-secret-38"
    try:
        admin_client = TestClient(soc_api.app)
        viewer_client = TestClient(soc_api.app)

        assert admin_client.post(
            "/api/auth/login",
            json={
                "username": soc_api.settings.admin_username,
                "password": soc_api.settings.admin_password,
            },
        ).status_code == 200
        admin_cookie = admin_client.cookies.get(SESSION_COOKIE_NAME)
        assert admin_cookie is not None

        assert viewer_client.post(
            "/api/auth/login",
            json={"username": "auditor38", "password": "viewer-secret-38"},
        ).status_code == 200
        viewer_cookie = viewer_client.cookies.get(SESSION_COOKIE_NAME)
        assert viewer_cookie is not None

        # Viewer cannot call revoke-all -> 403
        assert viewer_client.post("/api/auth/revoke-all").status_code == 403

        # Admin revokes all sessions -> epoch bumped
        rev = admin_client.post("/api/auth/revoke-all")
        assert rev.status_code == 200
        assert rev.json()["status"] == "revoked"
        assert rev.json()["session_epoch"] == 1

        # Both cookies are now invalid
        assert _client_with_cookie(admin_cookie).get("/api/metrics").status_code == 401
        assert _client_with_cookie(viewer_cookie).get("/api/metrics").status_code == 401

        actions = [row["action"] for row in ledger.recent(10)]
        assert "SESSIONS_REVOKED" in actions
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
        soc_api.settings.viewer_username = prev_vu
        soc_api.settings.viewer_password = prev_vp


def test_scoped_api_key_lifecycle_expiry_revocation_and_storage_safety(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    admin_hdr = {"X-API-Key": soc_api.settings.soc_api_key}
    try:
        client = TestClient(soc_api.app)

        # Validation edge cases
        assert client.post("/api/auth/tokens", json={"name": "   ", "role": "viewer"}, headers=admin_hdr).status_code == 400
        assert client.post("/api/auth/tokens", json={"name": "x" * 65, "role": "viewer"}, headers=admin_hdr).status_code == 400
        assert client.post("/api/auth/tokens", json={"name": "bad-exp", "role": "viewer", "expires_in_days": 0}, headers=admin_hdr).status_code == 400
        assert client.post("/api/auth/tokens", json={"name": "bad-exp", "role": "viewer", "expires_in_days": 366}, headers=admin_hdr).status_code == 400

        # 1. Create viewer token
        v_res = client.post(
            "/api/auth/tokens",
            json={"name": "siem-reader", "role": "viewer", "expires_in_days": 7},
            headers=admin_hdr,
        )
        assert v_res.status_code == 200
        v_data = v_res.json()
        v_token = v_data["token"]
        v_id = v_data["id"]
        assert v_token.startswith(f"aegis_{v_id}.")
        assert v_data["prefix"] == v_token[:10]
        assert v_data["role"] == "viewer"
        assert v_data["expires_at"] is not None
        assert "key_hash" not in v_data

        # Plaintext token must NEVER be stored in Redis
        raw_stored = r.hashes[soc_api.settings.api_keys_key][v_id]
        assert v_token not in raw_stored
        assert hash_api_key(v_token) in raw_stored

        # Listing tokens never leaks secret or key_hash
        listed = client.get("/api/auth/tokens", headers=admin_hdr)
        assert listed.status_code == 200
        assert listed.json()["count"] == 1
        item = listed.json()["items"][0]
        assert "token" not in item
        assert "key_hash" not in item
        assert item["id"] == v_id

        # Viewer token works on read endpoints, /api/auth/me, and /ws/events
        v_hdr = {"X-API-Key": v_token}
        assert client.get("/api/metrics", headers=v_hdr).status_code == 200
        me = client.get("/api/auth/me", headers=v_hdr).json()
        assert me == {"authenticated": True, "username": "token:siem-reader", "role": "viewer"}
        with client.websocket_connect("/ws/events", headers=v_hdr) as ws:
            assert ws.receive_json()["type"] == "snapshot"

        # Viewer token is blocked with 403 on mutations and token management
        assert client.post("/api/autopilot", json={"mode": "observe"}, headers=v_hdr).status_code == 403
        assert client.get("/api/auth/tokens", headers=v_hdr).status_code == 403
        assert client.post("/api/auth/tokens", json={"name": "nope", "role": "viewer"}, headers=v_hdr).status_code == 403
        assert client.delete(f"/api/auth/tokens/{v_id}", headers=v_hdr).status_code == 403

        # last_used_at was updated on use
        listed_after_use = client.get("/api/auth/tokens", headers=admin_hdr).json()["items"][0]
        assert listed_after_use["last_used_at"] is not None

        # Tampered secret with valid key_id -> 401
        assert client.get("/api/metrics", headers={"X-API-Key": v_token + "tamper"}).status_code == 401

        # 2. Create admin token
        a_res = client.post(
            "/api/auth/tokens",
            json={"name": "ci-deployer", "role": "admin"},
            headers=admin_hdr,
        )
        assert a_res.status_code == 200
        a_data = a_res.json()
        a_token = a_data["token"]
        a_id = a_data["id"]
        a_hdr = {"X-API-Key": a_token}
        assert a_data["expires_at"] is None

        # Admin token succeeds on mutations and records attribution
        ap = client.post("/api/autopilot", json={"mode": "strict_auto"}, headers=a_hdr)
        assert ap.status_code == 200
        assert ap.json()["mode"] == "strict_auto"
        assert client.get("/api/auth/me", headers=a_hdr).json() == {
            "authenticated": True,
            "username": "token:ci-deployer",
            "role": "admin",
        }

        # 3. Expired token rejected (401 on REST, 1008 on WS)
        stored_v = json.loads(r.hashes[soc_api.settings.api_keys_key][v_id])
        stored_v["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
        r.hashes[soc_api.settings.api_keys_key][v_id] = json.dumps(stored_v)
        assert client.get("/api/metrics", headers=v_hdr).status_code == 401
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/ws/events", headers=v_hdr):
                pass
        assert exc_info.value.code == 1008

        # 4. Revoke admin token -> immediately rejected (401)
        del_res = client.delete(f"/api/auth/tokens/{a_id}", headers=admin_hdr)
        assert del_res.status_code == 200
        assert del_res.json() == {"status": "revoked", "id": a_id}
        assert client.get("/api/metrics", headers=a_hdr).status_code == 401
        assert client.post("/api/autopilot", json={"mode": "observe"}, headers=a_hdr).status_code == 401
        assert client.delete(f"/api/auth/tokens/{a_id}", headers=admin_hdr).status_code == 404

        # Legacy SOC_API_KEY continues to work
        assert client.get("/api/auth/me", headers=admin_hdr).json() == {
            "authenticated": True,
            "username": "api-key",
            "role": "admin",
        }

        # Ledger recorded token create & revoke events
        actions = [row["action"] for row in ledger.recent(20)]
        assert "API_TOKEN_CREATED" in actions
        assert "API_TOKEN_REVOKED" in actions
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_concurrent_revoke_cannot_resurrect_api_token(tmp_path):
    """Deleting a token while _authenticate_api_key is in-flight must never resurrect it."""

    class _RacingRedis(_FakeRedis):
        async def hget(self, key: str, field: str) -> str | None:
            val = await super().hget(key, field)
            # Simulate concurrent DELETE /api/auth/tokens/{id} right after HGET
            if key == soc_api.settings.api_keys_key and val is not None:
                await self.hdel(key, field)
            return val

    r = _RacingRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    admin_hdr = {"X-API-Key": soc_api.settings.soc_api_key}
    try:
        client = TestClient(soc_api.app)
        created = client.post(
            "/api/auth/tokens",
            json={"name": "race-token", "role": "viewer"},
            headers=admin_hdr,
        ).json()
        tok = created["token"]
        tid = created["id"]

        # Request completes using the pre-delete HGET, writing last_used_at to separate hash
        assert client.get("/api/metrics", headers={"X-API-Key": tok}).status_code == 200
        # The deleted token must NOT have been resurrected in soc:auth:api_keys
        assert tid not in r.hashes.get(soc_api.settings.api_keys_key, {})
        assert client.get("/api/metrics", headers={"X-API-Key": tok}).status_code == 401
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_active_websocket_terminates_on_revoke_all_and_token_revocation(tmp_path, monkeypatch):
    """Already-open /ws/events connections must close with 1008 when revoked mid-stream."""
    soc_api._login_limiter._failures.clear()
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    admin_hdr = {"X-API-Key": soc_api.settings.soc_api_key}

    real_sleep = asyncio.sleep

    async def _fast_sleep(_seconds: float) -> None:
        await real_sleep(0.01)

    monkeypatch.setattr(soc_api.asyncio, "sleep", _fast_sleep)
    try:
        # 1. Session cookie WebSocket closes after revoke-all
        client = TestClient(soc_api.app)
        assert client.post(
            "/api/auth/login",
            json={
                "username": soc_api.settings.admin_username,
                "password": soc_api.settings.admin_password,
            },
        ).status_code == 200

        with client.websocket_connect("/ws/events") as ws:
            assert ws.receive_json()["type"] == "snapshot"
            # Revoke all sessions while WS is open
            assert TestClient(soc_api.app).post(
                "/api/auth/revoke-all", headers=admin_hdr
            ).status_code == 200
            with pytest.raises(WebSocketDisconnect) as exc_info:
                ws.receive_json()
            assert exc_info.value.code == 1008

        # 2. Scoped API key WebSocket closes after DELETE /api/auth/tokens/{id}
        created = TestClient(soc_api.app).post(
            "/api/auth/tokens",
            json={"name": "ws-viewer", "role": "viewer"},
            headers=admin_hdr,
        ).json()
        tok = created["token"]
        tid = created["id"]

        with TestClient(soc_api.app).websocket_connect(
            "/ws/events", headers={"X-API-Key": tok}
        ) as ws:
            assert ws.receive_json()["type"] == "snapshot"
            assert TestClient(soc_api.app).delete(
                f"/api/auth/tokens/{tid}", headers=admin_hdr
            ).status_code == 200
            with pytest.raises(WebSocketDisconnect) as exc_info:
                ws.receive_json()
            assert exc_info.value.code == 1008
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
