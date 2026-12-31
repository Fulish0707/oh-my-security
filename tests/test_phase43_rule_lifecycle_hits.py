from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi.testclient import TestClient
import httpx
import pytest

import api as soc_api
from guard_app import create_guard_app
from guard_middleware import FailOpenCustomRuleStore, evaluate_custom_rules
from ledger import IncidentLedger


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.fail_hincrby: bool = False

    async def ping(self) -> bool:
        return True

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self.kv[key] = str(value)
        return True

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hdel(self, key: str, *fields: str) -> int:
        bucket = self.hashes.get(key, {})
        removed = 0
        for f in fields:
            if f in bucket:
                del bucket[f]
                removed += 1
        return removed

    async def hincrby(self, key: str, field: str, amount: int = 1) -> int:
        if self.fail_hincrby:
            raise RuntimeError("redis write failed")
        bucket = self.hashes.setdefault(key, {})
        val = int(bucket.get(field, "0") or 0) + int(amount)
        bucket[field] = str(val)
        return val

    async def hlen(self, key: str) -> int:
        return len(self.hashes.get(key, {}))

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def xlen(self, key: str) -> int:
        return 0

    async def xpending(self, stream: str, group: str) -> dict[str, int]:
        return {"pending": 0}

    async def zcard(self, key: str) -> int:
        return 0

    async def zremrangebyscore(self, key: str, min_score, max_score) -> int:
        return 0


class _NoOpStore:
    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    async def is_blocked(self, ip: str) -> bool:
        return False

    async def is_allowlisted(self, ip: str) -> bool:
        return False

    async def get_active(self, ip: str):
        return None

    async def match_detail(self, path: str) -> dict[str, str]:
        return {"mode": "standard", "path_prefix": ""}

    async def check(self, prefix: str, ip: str, rpm: int, burst=None):
        return (True, 0)

    async def is_canary(self, path: str) -> bool:
        return False

    async def maybe_delay(self, ip: str, path: str = "") -> float:
        return 0.0

    def enqueue_nowait(self, record: dict) -> None:
        return None


def _setup_api_env(tmp_path: Path):
    fake_redis = _FakeRedis()
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = fake_redis
    soc_api.app.state.ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    admin_hdr = {"X-API-Key": soc_api.settings.soc_api_key}
    return fake_redis, prev_redis, prev_ledger, admin_hdr


def test_patch_reorder_hits_reset_delete_metrics_and_export(tmp_path: Path):
    fake_redis, prev_redis, prev_ledger, admin_hdr = _setup_api_env(tmp_path)
    try:
        client = TestClient(soc_api.app)

        # Create a viewer token to verify RBAC enforcement
        tok_resp = client.post(
            "/api/auth/tokens",
            headers=admin_hdr,
            json={"name": "ops-viewer", "role": "viewer"},
        )
        assert tok_resp.status_code == 200
        viewer_hdr = {"X-API-Key": tok_resp.json()["token"]}

        # Create two overlapping UA rules: allow first, block second
        r1 = client.post(
            "/api/rules",
            headers=admin_hdr,
            json={
                "name": "Allow Scanner QA",
                "field": "user_agent",
                "match_type": "contains",
                "pattern": "qa-scanner",
                "action": "allow",
                "enabled": True,
                "note": "QA allow",
            },
        )
        assert r1.status_code == 200
        r1_id = r1.json()["id"]
        assert r1.json()["hits"] == 0

        r2 = client.post(
            "/api/rules",
            headers=admin_hdr,
            json={
                "name": "Block Scanner",
                "field": "user_agent",
                "match_type": "contains",
                "pattern": "scanner",
                "action": "block",
                "enabled": True,
                "note": "General block",
            },
        )
        assert r2.status_code == 200
        r2_id = r2.json()["id"]

        # Initially r1 (allow) wins in simulate
        sim1 = client.post(
            "/api/access/simulate",
            headers=admin_hdr,
            json={
                "client_ip": "203.0.113.55",
                "path": "/api/v1/customers",
                "method": "GET",
                "user_agent": "my-qa-scanner/1.0",
            },
        )
        assert sim1.status_code == 200
        assert sim1.json()["decision"] == "CUSTOM_RULE_ALLOW"

        # Viewer cannot PATCH, reorder, or reset hits
        assert (
            client.patch(
                f"/api/rules/{r1_id}",
                headers=viewer_hdr,
                json={"enabled": False},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/rules/reorder",
                headers=viewer_hdr,
                json={"rule_ids": [r2_id, r1_id]},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/rules/{r1_id}/reset-hits",
                headers=viewer_hdr,
            ).status_code
            == 403
        )

        # Validation errors on PATCH
        assert (
            client.patch(
                f"/api/rules/{r1_id}",
                headers=admin_hdr,
                json={"action": "hackback"},
            ).status_code
            == 400
        )
        assert (
            client.patch(
                f"/api/rules/{r1_id}",
                headers=admin_hdr,
                json={"order": 0},
            ).status_code
            == 400
        )
        assert (
            client.patch(
                "/api/rules/cr_missing",
                headers=admin_hdr,
                json={"enabled": False},
            ).status_code
            == 404
        )

        # Simulate hit counts recorded in separate Redis hash
        fake_redis.hashes[soc_api.settings.custom_rules_hits_key] = {
            r1_id: "7",
            r2_id: "3",
        }

        # Reorder so block rule precedes allow rule
        ro = client.post(
            "/api/rules/reorder",
            headers=admin_hdr,
            json={"rule_ids": [r2_id, r1_id]},
        )
        assert ro.status_code == 200
        items = ro.json()["items"]
        assert [x["id"] for x in items] == [r2_id, r1_id]
        assert [x["order"] for x in items] == [1, 2]
        assert [x["hits"] for x in items] == [3, 7]

        # Reordered: now r2 (block) wins in both evaluate_custom_rules and simulate
        sim2 = client.post(
            "/api/access/simulate",
            headers=admin_hdr,
            json={
                "client_ip": "203.0.113.55",
                "path": "/api/v1/customers",
                "method": "GET",
                "user_agent": "my-qa-scanner/1.0",
            },
        )
        assert sim2.status_code == 200
        assert sim2.json()["decision"] == "CUSTOM_RULE_BLOCK_403"

        matched = evaluate_custom_rules(
            items,
            method="GET",
            path="/api/v1/customers",
            headers={"user-agent": "my-qa-scanner/1.0"},
        )
        assert matched is not None and matched["id"] == r2_id

        # Disable r2 via PATCH -> r1 (allow) wins again, updated_at set, hits preserved
        patched = client.patch(
            f"/api/rules/{r2_id}",
            headers=admin_hdr,
            json={"enabled": False, "name": "Block Scanner (Paused)"},
        )
        assert patched.status_code == 200
        p_body = patched.json()
        assert p_body["enabled"] is False
        assert p_body["name"] == "Block Scanner (Paused)"
        assert p_body["updated_at"].endswith("Z")
        assert p_body["hits"] == 3

        # Ensure raw Redis JSON in soc:custom_rules does NOT persist transient 'hits'
        stored_raw = json.loads(fake_redis.hashes[soc_api.settings.custom_rules_key][r2_id])
        assert "hits" not in stored_raw

        sim3 = client.post(
            "/api/access/simulate",
            headers=admin_hdr,
            json={
                "client_ip": "203.0.113.55",
                "path": "/api/v1/customers",
                "method": "GET",
                "user_agent": "my-qa-scanner/1.0",
            },
        )
        assert sim3.status_code == 200
        assert sim3.json()["decision"] == "CUSTOM_RULE_ALLOW"

        # Prometheus /metrics exposes ohmysec_custom_rule_hits_total
        m_resp = client.get("/metrics", headers=viewer_hdr)
        assert m_resp.status_code == 200
        m_text = m_resp.text
        assert (
            f'ohmysec_custom_rule_hits_total{{rule_id="{r1_id}",name="Allow Scanner QA",action="allow",enabled="true"}} 7'
            in m_text
        )
        assert (
            f'ohmysec_custom_rule_hits_total{{rule_id="{r2_id}",name="Block Scanner (Paused)",action="block",enabled="false"}} 3'
            in m_text
        )

        # Config export strips transient 'hits'
        exp = client.get("/api/config/export", headers=admin_hdr)
        assert exp.status_code == 200
        for exported_rule in exp.json()["custom_rules"]:
            assert "hits" not in exported_rule

        # Reset hits on r1
        rst = client.post(f"/api/rules/{r1_id}/reset-hits", headers=admin_hdr)
        assert rst.status_code == 200
        assert rst.json() == {"status": "reset", "id": r1_id, "hits": 0}
        assert r1_id not in fake_redis.hashes.get(soc_api.settings.custom_rules_hits_key, {})
        assert (
            client.post("/api/rules/cr_missing/reset-hits", headers=admin_hdr).status_code
            == 404
        )

        # Delete r2 cleans up both rule record and hit counter
        d_resp = client.delete(f"/api/rules/{r2_id}", headers=admin_hdr)
        assert d_resp.status_code == 200
        assert r2_id not in fake_redis.hashes.get(soc_api.settings.custom_rules_key, {})
        assert r2_id not in fake_redis.hashes.get(soc_api.settings.custom_rules_hits_key, {})
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_guard_proxy_custom_rule_store_record_hit_and_fail_open():
    fake_redis = _FakeRedis()
    store = FailOpenCustomRuleStore(
        redis_url="redis://unused:6379/0",
        rules_key="soc:custom_rules",
        hits_key="soc:custom_rules:hits",
        cache_ttl_seconds=0.0,
    )
    store._client = fake_redis

    # Populate one enabled block rule and one disabled rule
    fake_redis.hashes["soc:custom_rules"] = {
        "cr_block": json.dumps(
            {
                "id": "cr_block",
                "order": 1,
                "name": "Block BadBot",
                "field": "user_agent",
                "header_name": "",
                "match_type": "contains",
                "pattern": "badbot",
                "action": "block",
                "enabled": True,
            }
        ),
        "cr_off": json.dumps(
            {
                "id": "cr_off",
                "order": 0,
                "name": "Disabled Allow",
                "field": "user_agent",
                "header_name": "",
                "match_type": "contains",
                "pattern": "badbot",
                "action": "allow",
                "enabled": False,
            }
        ),
    }

    async def _upstream_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    app = create_guard_app(
        upstream_url="http://upstream.test",
        upstream_transport=httpx.MockTransport(_upstream_handler),
        whitelist_cidrs=[],
    )
    app.state.shipper = _NoOpStore()
    app.state.allowlist = _NoOpStore()
    app.state.blocklist = _NoOpStore()
    app.state.deception = _NoOpStore()
    app.state.policies = _NoOpStore()
    app.state.custom_rules = store
    app.state.rate_limiter = _NoOpStore()
    app.state.canaries = _NoOpStore()
    app.state.tarpit = _NoOpStore()

    with TestClient(app) as tc:
        # Matches enabled cr_block (disabled cr_off skipped) -> 403 and hit incremented
        resp1 = tc.get("/api/v1/items", headers={"User-Agent": "BadBot/2.0"})
        assert resp1.status_code == 403
        assert fake_redis.hashes["soc:custom_rules:hits"]["cr_block"] == "1"

        # Allow action also records hit and forwards to upstream
        fake_redis.hashes["soc:custom_rules"]["cr_block"] = json.dumps(
            {
                "id": "cr_block",
                "order": 1,
                "name": "Allow BadBot",
                "field": "user_agent",
                "header_name": "",
                "match_type": "contains",
                "pattern": "badbot",
                "action": "allow",
                "enabled": True,
            }
        )
        resp2 = tc.get("/api/v1/items", headers={"User-Agent": "BadBot/2.0"})
        assert resp2.status_code == 200
        assert fake_redis.hashes["soc:custom_rules:hits"]["cr_block"] == "2"

        # Redis failure on hincrby fails open without breaking request
        fake_redis.fail_hincrby = True
        resp3 = tc.get("/api/v1/items", headers={"User-Agent": "BadBot/2.0"})
        assert resp3.status_code == 200

    # Direct record_hit with broken client also never raises
    asyncio.run(store.record_hit("cr_block"))
