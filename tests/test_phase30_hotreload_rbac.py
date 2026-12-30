from __future__ import annotations

import json

from fastapi.testclient import TestClient
import httpx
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
from notifier import WebhookNotifier
from validator import PolicyValidator


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def set(self, key: str, value: str) -> bool:
        self.kv[key] = str(value)
        return True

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

    async def hdel(self, key: str, field: str) -> int:
        if field in self.hashes.get(key, {}):
            del self.hashes[key][field]
            return 1
        return 0

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def zremrangebyscore(self, key: str, min_score, max_score: float) -> int:
        return 0

    async def zcard(self, key: str) -> int:
        return len(self.zsets.get(key, {}))

    async def zadd(self, key: str, mapping: dict[str, float]) -> int:
        self.zsets.setdefault(key, {}).update(mapping)
        return len(mapping)

    async def xlen(self, key: str) -> int:
        return 0

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))


def _event(ip: str = "198.51.100.30", reasons=None) -> Tier1Event:
    return Tier1Event(
        request_id="p30-1",
        timestamp="2026-12-29T08:25:00Z",
        client_ip=ip,
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=512,
        features=ExtractedFeatures(
            query_length=20,
            body_length=0,
            entropy=3.8,
            url_decode_depth=0,
            suspicious_tokens=[],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>x</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=10,
            req_count_5m=10,
            cumulative_pii_bytes_5m=5000,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=6,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=reasons if reasons is not None else ["pagination_scraping:6"],
        triage_priority="P0",
    )


def _alert(ip: str = "198.51.100.30", risk: int = 78, mitre: str = "T1213") -> ValidatedAlert:
    return ValidatedAlert(
        request_id="p30-1",
        timestamp="2026-12-29T08:25:00Z",
        client_ip=ip,
        endpoint="/api/v1/customers",
        risk_score=risk,
        is_malicious=True,
        attack_type="Scraping",
        prompt_injection_detected=False,
        mitre_attack_id=mitre,
        evidence="offset scan",
        recommended_action="ALERT_ONLY",
        proposed_rule="",
        validator_decision="APPROVED",
        validator_reason="ok",
    )


@pytest.mark.asyncio
async def test_containment_hot_reloads_runtime_settings():
    r = _FakeRedis()
    r.hashes["soc:settings"] = {
        "deceive_ttl_seconds": "1200",
        "auto_containment_max_per_5m": "25",
    }
    guard = AutoContainmentGuard(
        enable_deception=True,
        deceive_ttl_seconds=600,
        max_per_5m=10,
        settings_cache_ttl=0.0,
    )
    validator = PolicyValidator(["127.0.0.0/8"])
    res = await guard.maybe_respond(r, "soc:blocklist", _event(), _alert(), validator)
    assert res["action"] == "DECEIVE"
    assert res["ttl_seconds"] == 1200
    assert guard.max_per_5m == 25


@pytest.mark.asyncio
async def test_webhook_notifier_hot_reloads_from_disabled_state():
    delivered: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        delivered.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    r = _FakeRedis()
    notifier = WebhookNotifier(
        webhook_url="",
        cooldown_seconds=300.0,
        transport=httpx.MockTransport(handler),
        settings_cache_ttl=0.0,
    )
    try:
        # Initially disabled -> does not send
        assert (
            await notifier.maybe_notify(
                _event(), _alert(risk=95), {"action": "OBSERVE"}, redis_client=r
            )
            is False
        )
        # Operator configures webhook URL dynamically in Redis soc:settings
        r.hashes["soc:settings"] = {
            "webhook_url": "https://hooks.local/live",
            "webhook_cooldown_seconds": "60",
        }
        assert (
            await notifier.maybe_notify(
                _event(), _alert(risk=95), {"action": "OBSERVE"}, redis_client=r
            )
            is True
        )
        assert len(delivered) == 1
        assert delivered[0]["event"] == "UNCONTAINED_P0"
        assert notifier.cooldown_seconds == 60.0
    finally:
        await notifier.aclose()


def test_viewer_rbac_read_only_and_admin_audit_attribution(tmp_path):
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

        # Viewer login succeeds with role="viewer"
        v_login = client.post(
            "/api/auth/login",
            json={"username": "auditor", "password": "viewer-secret"},
        )
        assert v_login.status_code == 200
        assert v_login.json()["role"] == "viewer"
        assert client.get("/api/reports/summary").status_code == 200

        # Viewer MUST get 403 on mutations
        assert client.post("/api/autopilot", json={"mode": "observe"}).status_code == 403
        assert (
            client.post("/api/blocklist/approve", json={"client_ip": "198.51.100.9"}).status_code
            == 403
        )

        # Switch to admin -> mutation succeeds and logs operator attribution
        assert client.post("/api/auth/logout").status_code == 200
        a_login = client.post(
            "/api/auth/login",
            json={
                "username": soc_api.settings.admin_username,
                "password": soc_api.settings.admin_password,
            },
        )
        assert a_login.status_code == 200
        assert a_login.json()["role"] == "admin"

        assert (
            client.post("/api/blocklist/approve", json={"client_ip": "198.51.100.9"}).status_code
            == 200
        )
        assert client.post("/api/autopilot", json={"mode": "guarded_auto"}).status_code == 200

        rows = ledger.recent(10)
        reasons = [row["reason"] for row in rows]
        assert any(f"by={soc_api.settings.admin_username}" in txt for txt in reasons)
        actions = {row["action"] for row in rows}
        assert "MANUAL_BLOCK" in actions
        assert "AUTOPILOT_CHANGE" in actions
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.settings.viewer_username = prev_vu
        soc_api.settings.viewer_password = prev_vp
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
