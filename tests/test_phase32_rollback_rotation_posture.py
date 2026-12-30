from __future__ import annotations

from fastapi.testclient import TestClient
import pytest

import api as soc_api
from containment import AutoContainmentGuard
from ledger import IncidentLedger
from models import (
    DecisionAdvice,
    ExtractedFeatures,
    SlidingWindowFeatures,
    Tier1Event,
    ValidatedAlert,
)
from notifier import classify_notification
from validator import PolicyValidator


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

    async def xlen(self, key: str) -> int:
        return 0

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))


def _mixed_event(ip: str, req_id: str) -> Tier1Event:
    return Tier1Event(
        request_id=req_id,
        timestamp="2026-12-29T10:00:00Z",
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
            req_count_1m=12,
            req_count_5m=30,
            cumulative_pii_bytes_5m=4000,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=5,
            benign_count_5m=20,
            suspicious_count_5m=1,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=["pagination_scraping:5"],
        triage_priority="P1",
    )


def _mixed_alert(ip: str, req_id: str) -> ValidatedAlert:
    return ValidatedAlert(
        request_id=req_id,
        timestamp="2026-12-29T10:00:00Z",
        client_ip=ip,
        endpoint="/api/v1/customers",
        risk_score=78,
        is_malicious=True,
        attack_type="Scraping",
        prompt_injection_detected=False,
        mitre_attack_id="T1213",
        evidence="offset scan",
        recommended_action="ALERT_ONLY",
        proposed_rule="",
        validator_decision="APPROVED",
        validator_reason="ok",
        advice=DecisionAdvice(
            verdict_tier="NEEDS_REVIEW",
            traffic_profile="MIXED_TRAFFIC",
            harm_level="PROBE",
            headline="Shared NAT scraping probe",
            impact="Mixed traffic observed",
            normal_user_likelihood="POSSIBLE",
            recommended_step="Review before blocking",
            needs_attention=True,
            benign_count_5m=20,
            suspicious_count_5m=1,
        ),
    )


@pytest.mark.asyncio
async def test_auto_rollback_on_mixed_traffic_spike_and_critical_notification(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    guard = AutoContainmentGuard(
        autopilot_mode="guarded_auto",
        auto_rollback_mixed_threshold=3,
        settings_cache_ttl=0.0,
        ledger=ledger,
    )
    validator = PolicyValidator(["127.0.0.0/8"])

    # First two distinct MIXED_TRAFFIC IPs do NOT trigger rollback
    res1 = await guard.maybe_respond(
        r, "soc:blocklist", _mixed_event("198.51.100.1", "r1"), _mixed_alert("198.51.100.1", "r1"), validator
    )
    assert res1["reason"] != "AUTO_ROLLBACK_MIXED_TRAFFIC_SPIKE"
    res2 = await guard.maybe_respond(
        r, "soc:blocklist", _mixed_event("198.51.100.2", "r2"), _mixed_alert("198.51.100.2", "r2"), validator
    )
    assert res2["reason"] != "AUTO_ROLLBACK_MIXED_TRAFFIC_SPIKE"

    # Repeating the same IP still counts as only 2 distinct IPs
    res2b = await guard.maybe_respond(
        r, "soc:blocklist", _mixed_event("198.51.100.2", "r2b"), _mixed_alert("198.51.100.2", "r2b"), validator
    )
    assert res2b["reason"] != "AUTO_ROLLBACK_MIXED_TRAFFIC_SPIKE"

    # Third distinct MIXED_TRAFFIC IP triggers blast-radius auto-rollback to observe
    ev3 = _mixed_event("198.51.100.3", "r3")
    al3 = _mixed_alert("198.51.100.3", "r3")
    res3 = await guard.maybe_respond(r, "soc:blocklist", ev3, al3, validator)
    assert res3["action"] == "OBSERVE"
    assert res3["reason"] == "AUTO_ROLLBACK_MIXED_TRAFFIC_SPIKE"
    assert r.kv.get("soc:autopilot_mode") == "observe"
    assert guard.autopilot_mode == "observe"

    actions = [row["action"] for row in ledger.recent(10)]
    assert "AUTO_ROLLBACK_OBSERVE" in actions
    assert classify_notification(ev3, al3, res3) == ("AUTO_ROLLBACK", "CRITICAL")


def test_in_app_password_rotation_and_posture_score_and_digest_interval(tmp_path, monkeypatch):
    soc_api._login_limiter._failures.clear()
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger

    async def _all_up(_url: str) -> bool:
        return True

    monkeypatch.setattr(soc_api, "_probe_http_ok", _all_up)
    try:
        client = TestClient(soc_api.app)

        # Initially default password -> score is 85 (4*15 + 15 autopilot + 0 default pw + 10 dlq=0)
        h_before = client.get("/api/health/stack", headers={"X-API-Key": soc_api.settings.soc_api_key})
        assert h_before.status_code == 200
        hb = h_before.json()
        assert hb["using_default_password"] is True
        assert hb["posture_score"] == 85
        assert hb["posture_grade"] == "A"
        assert any("default admin password" in rec.lower() for rec in hb["posture_recommendations"])

        # Sign in with default password
        login = client.post(
            "/api/auth/login",
            json={"username": soc_api.settings.admin_username, "password": "aegis-admin"},
        )
        assert login.status_code == 200

        # Short new password -> 400
        short = client.post(
            "/api/auth/change-password",
            json={"current_password": "aegis-admin", "new_password": "short"},
        )
        assert short.status_code == 400

        # Wrong current password -> 401
        wrong = client.post(
            "/api/auth/change-password",
            json={"current_password": "wrong-password", "new_password": "super-secret-new-pw"},
        )
        assert wrong.status_code == 401

        # Valid rotation -> 200 and stores PBKDF2 hash in Redis
        ok = client.post(
            "/api/auth/change-password",
            json={"current_password": "aegis-admin", "new_password": "super-secret-new-pw"},
        )
        assert ok.status_code == 200
        assert ok.json()["status"] == "updated"
        assert r.kv[soc_api.settings.admin_hash_key].startswith("pbkdf2_sha256$")

        # Old password now rejected; new password works
        assert client.post("/api/auth/logout").status_code == 200
        old_try = client.post(
            "/api/auth/login",
            json={"username": soc_api.settings.admin_username, "password": "aegis-admin"},
        )
        assert old_try.status_code == 401
        new_try = client.post(
            "/api/auth/login",
            json={"username": soc_api.settings.admin_username, "password": "super-secret-new-pw"},
        )
        assert new_try.status_code == 200

        # Posture score jumps to 100 (A+) with no recommendations
        h_after = client.get("/api/health/stack").json()
        assert h_after["using_default_password"] is False
        assert h_after["posture_score"] == 100
        assert h_after["posture_grade"] == "A+"
        assert h_after["posture_recommendations"] == []

        # digest_interval_hours persists via /api/settings
        s_put = client.put("/api/settings", json={"digest_interval_hours": 24})
        assert s_put.status_code == 200
        assert s_put.json()["digest_interval_hours"] == 24
        assert s_put.json()["using_default_password"] is False
        s_get = client.get("/api/settings").json()
        assert s_get["digest_interval_hours"] == 24

        assert "PASSWORD_CHANGED" in {row["action"] for row in ledger.recent(10)}
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
