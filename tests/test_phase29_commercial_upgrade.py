from __future__ import annotations

import json

from fastapi.testclient import TestClient
import httpx
import pytest

import api as soc_api
from auth import hash_password, verify_password
from guard_app import create_guard_app
from guard_middleware import (
    AdaptiveTarpit,
    AsyncRedisLogShipper,
    FailOpenBlocklist,
    FailOpenDeceptionStore,
    FailOpenPolicyStore,
)
from ledger import IncidentLedger


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}
        self.shipped: list[dict] = []

    async def ping(self) -> bool:
        return True

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def set(self, key: str, value: str) -> bool:
        self.kv[key] = str(value)
        return True

    async def delete(self, *keys: str) -> int:
        deleted = 0
        for k in keys:
            if k in self.kv:
                del self.kv[k]
                deleted += 1
            if k in self.streams:
                del self.streams[k]
                deleted += 1
        return deleted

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

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def zremrangebyscore(self, key: str, min_score, max_score: float) -> int:
        return 0

    async def zcard(self, key: str) -> int:
        return len(self.zsets.get(key, {}))

    async def xadd(self, key: str, fields: dict[str, str], maxlen=None, approximate=True):
        self.shipped.append(json.loads(fields["payload"]))
        entries = self.streams.setdefault(key, [])
        sid = f"{len(entries) + 1}-0"
        entries.append((sid, fields))
        return sid

    async def xlen(self, key: str) -> int:
        return len(self.streams.get(key, []))

    async def xrevrange(self, key: str, count: int = 50):
        return list(reversed(self.streams.get(key, [])))[:count]

    async def aclose(self) -> None:
        return None


def test_pbkdf2_password_hashing():
    hashed = hash_password("strong-secret-pass", salt_hex="0102030405060708090a0b0c0d0e0f10", iterations=1000)
    assert hashed.startswith("pbkdf2_sha256$")
    assert verify_password("strong-secret-pass", "", hashed) is True
    assert verify_password("wrong", "", hashed) is False


def test_operator_auth_lifecycle_and_lockout(tmp_path):
    soc_api._login_limiter._failures.clear()
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)

        assert client.get("/api/auth/me").json()["authenticated"] is False

        # Login succeeds and sets HttpOnly session cookie
        ok = client.post(
            "/api/auth/login",
            json={
                "username": soc_api.settings.admin_username,
                "password": soc_api.settings.admin_password,
            },
        )
        assert ok.status_code == 200
        assert ok.json()["authenticated"] is True
        assert "aegis_session" in client.cookies

        me = client.get("/api/auth/me")
        assert me.json()["authenticated"] is True

        # Session cookie authorizes mutation without X-API-Key
        ap = client.post("/api/autopilot", json={"mode": "observe"})
        assert ap.status_code == 200
        assert ap.json()["mode"] == "observe"

        # Logout clears cookie
        assert client.post("/api/auth/logout").status_code == 200
        assert client.get("/api/auth/me").json()["authenticated"] is False

        # Brute-force lockout after 5 wrong attempts -> 429
        for _ in range(5):
            bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
            assert bad.status_code == 401
        locked = client.post(
            "/api/auth/login",
            json={
                "username": soc_api.settings.admin_username,
                "password": soc_api.settings.admin_password,
            },
        )
        assert locked.status_code == 429
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_route_policies_api_and_guard_proxy_enforcement(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        api_client = TestClient(soc_api.app)
        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}

        # Create bypass & observe policies
        assert (
            api_client.post(
                "/api/policies",
                json={"path_prefix": "/webhooks/stripe", "mode": "bypass", "note": "Stripe webhook"},
                headers=hdrs,
            ).status_code
            == 200
        )
        assert (
            api_client.post(
                "/api/policies",
                json={"path_prefix": "/api/beta", "mode": "observe", "note": "Canary rollout"},
                headers=hdrs,
            ).status_code
            == 200
        )
        assert api_client.get("/api/policies", headers=hdrs).json()["count"] == 2

        # Enforce inside guard-proxy against a blocked IP
        blocked_ip = "198.51.100.200"
        r.hashes["soc:blocklist"] = {blocked_ip: json.dumps({"client_ip": blocked_ip})}
        upstream_hits: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            upstream_hits.append(req.url.path)
            return httpx.Response(200, json={"ok": True})

        proxy_app = create_guard_app(
            upstream_url="http://any-app:8080",
            upstream_transport=httpx.MockTransport(handler),
            trusted_proxy_cidrs="*",
        )
        shipper = AsyncRedisLogShipper("redis://unused:6379/0")
        shipper._client = r
        blocklist = FailOpenBlocklist("redis://unused:6379/0")
        blocklist._client = r
        deception = FailOpenDeceptionStore("redis://unused:6379/0")
        deception._client = r
        policies = FailOpenPolicyStore("redis://unused:6379/0")
        policies._client = r
        tarpit = AdaptiveTarpit(enabled=False)
        proxy_app.state.shipper = shipper
        proxy_app.state.blocklist = blocklist
        proxy_app.state.deception = deception
        proxy_app.state.policies = policies
        proxy_app.state.tarpit = tarpit

        with TestClient(proxy_app) as pc:
            # bypass skips 403 block and does NOT log
            assert pc.post("/webhooks/stripe", headers={"X-Forwarded-For": blocked_ip}).status_code == 200
            # observe skips 403 block AND logs with x-route-policy=observe
            assert pc.get("/api/beta/test", headers={"X-Forwarded-For": blocked_ip}).status_code == 200
            # standard enforces 403 block
            assert pc.get("/api/v1/customers", headers={"X-Forwarded-For": blocked_ip}).status_code == 403

        assert upstream_hits == ["/webhooks/stripe", "/api/beta/test"]
        # Drain queue to inspect logged events
        queued = []
        while not shipper._queue.empty():
            queued.append(shipper._queue.get_nowait())
            shipper._queue.task_done()
        all_logs = list(r.shipped) + queued
        endpoints = {item["endpoint"]: item for item in all_logs}
        assert "/webhooks/stripe" not in endpoints
        assert endpoints["/api/beta/test"]["headers"]["x-route-policy"] == "observe"

        # Delete policy
        assert (
            api_client.delete("/api/policies?path_prefix=/webhooks/stripe", headers=hdrs).status_code
            == 200
        )
        assert api_client.get("/api/policies", headers=hdrs).json()["count"] == 1
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_runtime_settings_webhook_test_reports_and_dlq_clear(tmp_path):
    r = _FakeRedis()
    r.streams["soc:dlq"] = [("1-0", {"payload": "{}"})]
    r.streams["soc:alerts"] = [
        (
            "1-0",
            {
                "payload": json.dumps(
                    {
                        "request_id": "a1",
                        "timestamp": "2026-12-29T08:00:00Z",
                        "client_ip": "203.0.113.5",
                        "mitre_attack_id": "T1190",
                        "advice": {"harm_level": "CONFIRMED_HARM"},
                    }
                )
            },
        )
    ]
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    ledger.record(
        {
            "request_id": "a1",
            "client_ip": "203.0.113.5",
            "action": "BLOCK_IP",
            "ttl_seconds": 300,
            "offense_count": 1,
            "risk_score": 95,
            "mitre_attack_id": "T1190",
            "attack_type": "SQL Injection",
            "reason": "AUTO_CONTAINED",
            "autopilot_mode": "guarded_auto",
        }
    )

    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    prev_transport = getattr(soc_api.app.state, "webhook_test_transport", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    soc_api.app.state.webhook_test_transport = httpx.MockTransport(
        lambda req: httpx.Response(200, json={"ok": True})
    )
    try:
        client = TestClient(soc_api.app)
        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}

        upd = client.put(
            "/api/settings",
            json={
                "webhook_url": "https://hooks.local/test",
                "webhook_cooldown_seconds": 120,
                "deceive_ttl_seconds": 900,
                "auto_containment_max_per_5m": 15,
            },
            headers=hdrs,
        )
        assert upd.status_code == 200
        assert upd.json()["webhook_url_configured"] is True
        assert upd.json()["deceive_ttl_seconds"] == 900

        test_res = client.post("/api/settings/webhook/test", headers=hdrs)
        assert test_res.status_code == 200
        assert test_res.json()["ok"] is True

        summary = client.get("/api/reports/summary", headers=hdrs)
        assert summary.status_code == 200
        assert summary.json()["harm_breakdown"]["CONFIRMED_HARM"] == 1
        assert summary.json()["top_mitre"][0]["id"] == "T1190"

        csv_exp = client.get("/api/reports/export?format=csv", headers=hdrs)
        assert csv_exp.status_code == 200
        assert "text/csv" in csv_exp.headers["content-type"]
        assert "203.0.113.5" in csv_exp.text

        json_exp = client.get("/api/reports/export?format=json", headers=hdrs)
        assert json_exp.status_code == 200
        assert json_exp.json()["count"] == 1

        clr = client.post("/api/dlq/clear", headers=hdrs)
        assert clr.status_code == 200
        assert "soc:dlq" not in r.streams
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
        soc_api.app.state.webhook_test_transport = prev_transport
