from __future__ import annotations

import json

from fastapi.testclient import TestClient
import httpx

import api as soc_api
from guard_app import create_guard_app
from guard_middleware import (
    AdaptiveTarpit,
    AsyncRedisLogShipper,
    FailOpenBlocklist,
    FailOpenCanaryStore,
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

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def incrby(self, key: str, amount: int) -> int:
        val = int(self.kv.get(key, "0")) + int(amount)
        self.kv[key] = str(val)
        return val

    async def expire(self, key: str, seconds: int) -> bool:
        return True

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def sadd(self, key: str, member: str) -> int:
        self.sets.setdefault(key, set()).add(member)
        return 1

    async def srem(self, key: str, member: str) -> int:
        self.sets.setdefault(key, set()).discard(member)
        return 1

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


def test_self_test_endpoint_4_of_4_and_rbac(tmp_path):
    soc_api._login_limiter._failures.clear()
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    prev_vu = soc_api.settings.viewer_username
    prev_vp = soc_api.settings.viewer_password
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    soc_api.settings.viewer_username = "auditor"
    soc_api.settings.viewer_password = "viewer-secret"
    try:
        client = TestClient(soc_api.app)

        # Unauthenticated -> 401
        assert client.post("/api/diagnostics/self-test").status_code == 401

        # Viewer -> 403
        assert (
            client.post(
                "/api/auth/login", json={"username": "auditor", "password": "viewer-secret"}
            ).status_code
            == 200
        )
        assert client.post("/api/diagnostics/self-test").status_code == 403

        # Admin / X-API-Key -> 4/4 passed
        res = client.post(
            "/api/diagnostics/self-test",
            headers={"X-API-Key": soc_api.settings.soc_api_key},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["passed"] == 4
        assert body["total"] == 4
        assert body["all_passed"] is True
        assert ledger.summary()["SELF_TEST"] == 1
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.settings.viewer_username = prev_vu
        soc_api.settings.viewer_password = prev_vp
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_dynamic_canary_paths_api_and_guard_proxy_short_circuit(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        api_client = TestClient(soc_api.app)
        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}

        # Reject invalid or /guard/health
        assert api_client.post("/api/canaries", json={"path": "/guard/health"}, headers=hdrs).status_code == 400
        assert api_client.post("/api/canaries", json={"path": "no-slash"}, headers=hdrs).status_code == 400

        add = api_client.post("/api/canaries", json={"path": "/.env"}, headers=hdrs)
        assert add.status_code == 200
        assert "/.env" in add.json()["custom"]

        upstream_hits = 0

        def handler(req: httpx.Request) -> httpx.Response:
            nonlocal upstream_hits
            upstream_hits += 1
            return httpx.Response(200, json={"real": True})

        proxy_app = create_guard_app(
            upstream_url="http://any-app:8080",
            upstream_transport=httpx.MockTransport(handler),
        )
        shipper = AsyncRedisLogShipper("redis://unused:6379/0")
        shipper._client = r
        blocklist = FailOpenBlocklist("redis://unused:6379/0")
        blocklist._client = r
        deception = FailOpenDeceptionStore("redis://unused:6379/0")
        deception._client = r
        policies = FailOpenPolicyStore("redis://unused:6379/0")
        policies._client = r
        canaries = FailOpenCanaryStore("redis://unused:6379/0")
        canaries._client = r
        tarpit = AdaptiveTarpit(enabled=False)
        proxy_app.state.shipper = shipper
        proxy_app.state.blocklist = blocklist
        proxy_app.state.deception = deception
        proxy_app.state.policies = policies
        proxy_app.state.canaries = canaries
        proxy_app.state.tarpit = tarpit

        with TestClient(proxy_app) as pc:
            assert pc.get("/.env", headers={"X-Forwarded-For": "198.51.100.66"}).status_code == 404
            assert upstream_hits == 0

            # Delete custom canary -> passes through after cache invalidation
            del_r = api_client.delete("/api/canaries?path=/.env", headers=hdrs)
            assert del_r.status_code == 200
            canaries.invalidate_cache()
            assert pc.get("/.env", headers={"X-Forwarded-For": "198.51.100.66"}).status_code == 200
            assert upstream_hits == 1
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_executive_digest_send_posts_summary_and_logs(tmp_path):
    r = _FakeRedis()
    r.hashes["soc:settings"] = {"webhook_url": "https://hooks.local/digest"}
    r.streams["soc:alerts"] = [
        (
            "1-0",
            {
                "payload": json.dumps(
                    {
                        "request_id": "d1",
                        "timestamp": "2026-12-29T08:30:00Z",
                        "client_ip": "203.0.113.5",
                        "mitre_attack_id": "T1190",
                        "advice": {"harm_level": "CONFIRMED_HARM"},
                    }
                )
            },
        )
    ]
    delivered: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        delivered.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    prev_transport = getattr(soc_api.app.state, "webhook_test_transport", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    soc_api.app.state.webhook_test_transport = httpx.MockTransport(handler)
    try:
        client = TestClient(soc_api.app)
        resp = client.post(
            "/api/reports/digest/send",
            headers={"X-API-Key": soc_api.settings.soc_api_key},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert "[AEGIS DIGEST]" in body["summary_text"]
        assert len(delivered) == 1
        assert delivered[0]["event"] == "AEGIS_EXECUTIVE_DIGEST"
        assert ledger.summary()["DIGEST_SENT"] == 1
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
        soc_api.app.state.webhook_test_transport = prev_transport
