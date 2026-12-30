from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

import api as soc_api
from containment import AutoContainmentGuard
from ledger import IncidentLedger
from models import (
    ExtractedFeatures,
    SlidingWindowFeatures,
    Tier1Event,
    ValidatedAlert,
)
from validator import PolicyValidator

GUARD_PROXY_DIR = str(Path(__file__).resolve().parent.parent / "guard-proxy")
if GUARD_PROXY_DIR not in sys.path:
    sys.path.insert(0, GUARD_PROXY_DIR)

from guard_middleware import FailOpenBlocklist  # noqa: E402


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}

    async def ping(self) -> bool:
        return True

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def set(self, key: str, value: str) -> bool:
        self.kv[key] = str(value)
        return True

    async def delete(self, *keys: str) -> int:
        cnt = 0
        for k in keys:
            if k in self.kv:
                del self.kv[k]
                cnt += 1
        return cnt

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

    async def sadd(self, key: str, member: str) -> int:
        self.sets.setdefault(key, set()).add(member)
        return 1

    async def srem(self, key: str, member: str) -> int:
        s = self.sets.get(key, set())
        if member in s:
            s.remove(member)
            return 1
        return 0

    async def sismember(self, key: str, member: str) -> bool:
        return member in self.sets.get(key, set())

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def xlen(self, key: str) -> int:
        return 0


def _sqli_event(ip: str) -> Tier1Event:
    return Tier1Event(
        request_id="p34-1",
        timestamp="2026-12-29T12:00:00Z",
        client_ip=ip,
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=512,
        features=ExtractedFeatures(
            query_length=25,
            body_length=0,
            entropy=3.8,
            url_decode_depth=0,
            suspicious_tokens=["union_select"],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>x</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=1,
            req_count_5m=1,
            cumulative_pii_bytes_5m=512,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=["suspicious_tokens:union_select"],
        triage_priority="P0",
    )


def _sqli_alert(ip: str) -> ValidatedAlert:
    return ValidatedAlert(
        request_id="p34-1",
        timestamp="2026-12-29T12:00:00Z",
        client_ip=ip,
        endpoint="/api/v1/customers",
        risk_score=95,
        is_malicious=True,
        attack_type="SQL Injection",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="union select",
        recommended_action="BLOCK_IP",
        proposed_rule=f"deny {ip};",
        validator_decision="APPROVED",
        validator_reason="ok",
    )


@pytest.mark.asyncio
async def test_cidr_blocklist_guard_proxy_and_allowlist_containment(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)
        headers = {"X-API-Key": soc_api.settings.soc_api_key}

        # Whitelist overlapping CIDR must be rejected with 400
        bad = client.post(
            "/api/blocklist/approve",
            headers=headers,
            json={"client_ip": "127.0.0.0/24", "reason": "bad"},
        )
        assert bad.status_code == 400

        # Valid external CIDR block succeeds and can be deleted via :path
        ok = client.post(
            "/api/blocklist/approve",
            headers=headers,
            json={"client_ip": "203.0.113.0/24", "reason": "botnet subnet"},
        )
        assert ok.status_code == 200
        assert ok.json()["client_ip"] == "203.0.113.0/24"
        assert ok.json()["is_cidr"] is True

        # FailOpenBlocklist matches IP inside CIDR subnet
        blk = FailOpenBlocklist(redis_url="redis://unused", cache_ttl_seconds=0.0)
        blk._client = r
        assert await blk.is_blocked("203.0.113.77") is True
        assert await blk.is_blocked("198.51.100.5") is False

        # Delete CIDR block
        deleted = client.delete("/api/blocklist/203.0.113.0/24", headers=headers)
        assert deleted.status_code == 200
        assert await blk.is_blocked("203.0.113.77") is False

        # Allowlist CIDR exempts IP in AutoContainmentGuard
        al = client.post(
            "/api/allowlist",
            headers=headers,
            json={"client_ip": "198.51.100.0/24", "reason": "office egress"},
        )
        assert al.status_code == 200
        assert al.json()["is_cidr"] is True

        guard = AutoContainmentGuard(autopilot_mode="guarded_auto", settings_cache_ttl=0.0)
        validator = PolicyValidator(["127.0.0.0/8"])
        res = await guard.maybe_respond(
            r, "soc:blocklist", _sqli_event("198.51.100.42"), _sqli_alert("198.51.100.42"), validator
        )
        assert res["action"] == "NONE"
        assert res["reason"] == "DYNAMIC_ALLOWLISTED"

        # Delete allowlist CIDR
        al_del = client.delete("/api/allowlist/198.51.100.0/24", headers=headers)
        assert al_del.status_code == 200
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_access_simulator_precedence(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)
        headers = {"X-API-Key": soc_api.settings.soc_api_key}

        # Seed rules
        assert client.post(
            "/api/allowlist",
            headers=headers,
            json={"client_ip": "198.51.100.0/24", "reason": "partner"},
        ).status_code == 200
        assert client.post(
            "/api/policies",
            headers=headers,
            json={"path_prefix": "/webhooks/stripe", "mode": "bypass", "note": "stripe"},
        ).status_code == 200
        assert client.post(
            "/api/canaries",
            headers=headers,
            json={"path": "/.env"},
        ).status_code == 200
        assert client.post(
            "/api/blocklist/approve",
            headers=headers,
            json={"client_ip": "203.0.113.0/24", "reason": "attack subnet"},
        ).status_code == 200
        assert client.post(
            "/api/deceive",
            headers=headers,
            json={"client_ip": "192.0.2.55", "reason": "scraper"},
        ).status_code == 200

        # 1. Internal whitelist
        s1 = client.post("/api/access/simulate", headers=headers, json={"client_ip": "127.0.0.1", "path": "/.env"}).json()
        assert s1["decision"] == "ALLOW"
        assert s1["matched_rule"] == "WHITELIST_INTERNAL"

        # 2. Dynamic CIDR allowlist
        s2 = client.post("/api/access/simulate", headers=headers, json={"client_ip": "198.51.100.99", "path": "/.env"}).json()
        assert s2["decision"] == "ALLOW"
        assert s2["matched_rule"] == "DYNAMIC_ALLOWLIST:198.51.100.0/24"

        # 3. Route policy bypass
        s3 = client.post("/api/access/simulate", headers=headers, json={"client_ip": "203.0.113.10", "path": "/webhooks/stripe/event"}).json()
        assert s3["decision"] == "BYPASS"
        assert s3["matched_rule"] == "ROUTE_POLICY:/webhooks/stripe"

        # 4. Canary trap
        s4 = client.post("/api/access/simulate", headers=headers, json={"client_ip": "192.0.2.10", "path": "/.env"}).json()
        assert s4["decision"] == "CANARY"
        assert s4["matched_rule"] == "CANARY_TRAP:/.env"

        # 5. Blocked CIDR
        s5 = client.post("/api/access/simulate", headers=headers, json={"client_ip": "203.0.113.88", "path": "/api/v1/customers"}).json()
        assert s5["decision"] == "BLOCK_403"
        assert s5["matched_rule"] == "BLOCKLIST:203.0.113.0/24"

        # 6. Decoy sandbox
        s6 = client.post("/api/access/simulate", headers=headers, json={"client_ip": "192.0.2.55", "path": "/api/v1/customers"}).json()
        assert s6["decision"] == "DECOY"
        assert s6["matched_rule"].startswith("DECOY_SANDBOX:htk-")

        # 7. Default protected
        s7 = client.post("/api/access/simulate", headers=headers, json={"client_ip": "192.0.2.77", "path": "/api/v1/products"}).json()
        assert s7["decision"] == "PROTECTED"
        assert s7["matched_rule"] == "DEFAULT_GUARD"
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_config_export_and_import_round_trip(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)
        headers = {"X-API-Key": soc_api.settings.soc_api_key}

        # Requires admin auth
        assert client.get("/api/config/export").status_code == 401
        assert client.post("/api/config/import", json={}).status_code == 401

        # Seed state and export
        r.hashes[soc_api.settings.runtime_settings_key] = {
            "webhook_url": "https://secret.example.com/hook",
            "webhook_cooldown_seconds": "120",
            "deceive_ttl_seconds": "900",
            "auto_containment_max_per_5m": "15",
            "digest_interval_hours": "12",
        }
        client.post("/api/autopilot", headers=headers, json={"mode": "strict_auto"})
        client.post("/api/policies", headers=headers, json={"path_prefix": "/healthz", "mode": "bypass", "note": "k8s"})
        client.post("/api/canaries", headers=headers, json={"path": "/wp-admin"})
        client.post("/api/allowlist", headers=headers, json={"client_ip": "198.51.100.0/24", "reason": "vpn"})
        client.post("/api/blocklist/approve", headers=headers, json={"client_ip": "203.0.113.0/24", "reason": "bad net"})

        exp = client.get("/api/config/export", headers=headers)
        assert exp.status_code == 200
        backup = json.loads(exp.content.decode("utf-8"))
        assert backup["version"] == "1.4"
        assert "webhook_url" not in backup["settings"]
        assert backup["settings"]["digest_interval_hours"] == 12

        # Inject a whitelisted IP into backup to confirm import skips it
        backup["blocklist"].append({"client_ip": "127.0.0.0/24", "reason": "should be skipped"})

        # Wipe Redis and import
        r.kv.clear()
        r.hashes.clear()
        r.sets.clear()

        imp = client.post("/api/config/import", headers=headers, json=backup)
        assert imp.status_code == 200
        restored = imp.json()["restored"]
        assert restored["policies"] == 1
        assert restored["canaries"] == 1
        assert restored["allowlist"] == 1
        assert restored["blocklist"] == 1
        assert restored["autopilot_mode"] == "strict_auto"
        assert "127.0.0.0/24" not in r.hashes.get(soc_api.settings.blocklist_key, {})
        assert "203.0.113.0/24" in r.hashes.get(soc_api.settings.blocklist_key, {})
        assert "CONFIG_IMPORTED" in {row["action"] for row in ledger.recent(10)}
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
