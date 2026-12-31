from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient
import httpx
import pytest

from advisor import build_decision_advice, classify_harm_level
import api as soc_api
from containment import AutoContainmentGuard
from guard_app import create_guard_app
from guard_middleware import (
    AdaptiveTarpit,
    AsyncRedisLogShipper,
    FailOpenBlocklist,
    FailOpenDeceptionStore,
)
from ledger import IncidentLedger
from models import ExtractedFeatures, SlidingWindowFeatures, Tier1Event, ValidatedAlert
from validator import PolicyValidator


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.shipped: list[dict] = []

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def incr(self, key: str) -> int:
        val = int(self.kv.get(key, "0")) + 1
        self.kv[key] = str(val)
        return val

    async def incrby(self, key: str, amount: int) -> int:
        val = int(self.kv.get(key, "0")) + int(amount)
        self.kv[key] = str(val)
        return val

    async def expire(self, key: str, seconds: int) -> bool:
        return True

    async def delete(self, *keys: str) -> int:
        n = 0
        for k in keys:
            if k in self.kv:
                del self.kv[k]
                n += 1
        return n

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
        self.sets.setdefault(key, set()).discard(member)
        return 1

    async def sismember(self, key: str, member: str) -> bool:
        return member in self.sets.get(key, set())

    async def zremrangebyscore(self, key: str, min_score, max_score: float) -> int:
        return 0

    async def zcard(self, key: str) -> int:
        return len(self.zsets.get(key, {}))

    async def zadd(self, key: str, mapping: dict[str, float]) -> int:
        self.zsets.setdefault(key, {}).update(mapping)
        return len(mapping)

    async def xadd(self, key: str, fields: dict[str, str], maxlen=None, approximate=True):
        self.shipped.append(json.loads(fields["payload"]))
        return f"{len(self.shipped)}-0"

    async def aclose(self) -> None:
        return None


def _event(
    *,
    ip: str = "198.51.100.40",
    req_id: str = "p28-1",
    status: int = 200,
    size: int = 512,
    reasons: list[str] | None = None,
) -> Tier1Event:
    return Tier1Event(
        request_id=req_id,
        timestamp="2026-12-29T07:50:00Z",
        client_ip=ip,
        method="GET",
        endpoint="/api/v1/customers",
        status_code=status,
        response_size_bytes=size,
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
            req_count_1m=8,
            req_count_5m=10,
            cumulative_pii_bytes_5m=5000,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=6,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=reasons if reasons is not None else ["pagination_scraping:6"],
    )


def _alert(
    ip: str = "198.51.100.40",
    risk_score: int = 78,
    mitre: str = "T1213",
    action: str = "ALERT_ONLY",
) -> ValidatedAlert:
    return ValidatedAlert(
        request_id="p28-1",
        timestamp="2026-12-29T07:50:00Z",
        client_ip=ip,
        endpoint="/api/v1/customers",
        risk_score=risk_score,
        is_malicious=True,
        attack_type="Low-and-Slow Scraping",
        prompt_injection_detected=False,
        mitre_attack_id=mitre,
        evidence="scraping",
        recommended_action=action,  # type: ignore[arg-type]
        proposed_rule="",
        validator_decision="APPROVED",
        validator_reason="ok",
    )


def test_harm_level_classification():
    # Large 200 PII response -> CONFIRMED_HARM
    assert (
        classify_harm_level(
            status_code=200,
            response_size_bytes=12000,
            validator_decision="APPROVED",
            tier1_reasons=["large_pii_response:12000"],
            is_never_benign=True,
        )
        == "CONFIRMED_HARM"
    )
    # SQLi causing HTTP 500 -> CONFIRMED_HARM
    assert (
        classify_harm_level(
            status_code=500,
            response_size_bytes=128,
            validator_decision="APPROVED",
            tier1_reasons=["suspicious_tokens:union_select"],
            is_never_benign=True,
        )
        == "CONFIRMED_HARM"
    )
    # Prompt injection bypass override -> CONFIRMED_HARM
    assert (
        classify_harm_level(
            status_code=200,
            response_size_bytes=200,
            validator_decision="OVERRIDDEN_INJECTION_BYPASS",
            tier1_reasons=["Prompt Injection Attempt (High Risk)"],
            is_never_benign=True,
        )
        == "CONFIRMED_HARM"
    )
    # Bounced 401/403/404 -> PROBE
    assert (
        classify_harm_level(
            status_code=404,
            response_size_bytes=64,
            validator_decision="APPROVED",
            tier1_reasons=["canary_trap_hit:/api/v1/debug/config"],
            is_never_benign=True,
        )
        == "PROBE"
    )
    # Standard 200 exploit without confirmed exfil -> LIKELY_HARM
    assert (
        classify_harm_level(
            status_code=200,
            response_size_bytes=256,
            validator_decision="APPROVED",
            tier1_reasons=["suspicious_tokens:union_select"],
            is_never_benign=True,
        )
        == "LIKELY_HARM"
    )


@pytest.mark.asyncio
async def test_autonomous_deceive_engages_on_scraping_and_records_ledger(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    validator = PolicyValidator(["127.0.0.0/8"])
    guard = AutoContainmentGuard(
        enable_deception=True,
        deceive_ttl_seconds=600,
        ledger=ledger,
    )

    ev = _event(ip="198.51.100.40", reasons=["pagination_scraping:6"])
    al = _alert(ip="198.51.100.40", risk_score=78, mitre="T1213", action="ALERT_ONLY")
    al.advice = build_decision_advice(ev, al, is_whitelisted=False)

    res = await guard.maybe_respond(r, "soc:blocklist", ev, al, validator)
    assert res["action"] == "DECEIVE"
    assert res["honey_token"].startswith("htk-")
    assert "198.51.100.40" in r.hashes["soc:deceive"]
    stored = json.loads(r.hashes["soc:deceive"]["198.51.100.40"])
    assert stored["honey_token"] == res["honey_token"]
    assert stored["auto_deceived"] is True
    assert ledger.summary()["DECEIVE"] == 1


def test_guard_proxy_serves_synthetic_decoy_without_hitting_upstream():
    upstream_hits = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal upstream_hits
        upstream_hits += 1
        return httpx.Response(200, json={"real_data": True})

    app = create_guard_app(
        upstream_url="http://real-app:8000",
        upstream_transport=httpx.MockTransport(handler),
        trusted_proxy_cidrs="*",
    )
    fake_redis = _FakeRedis()
    now = datetime.now(timezone.utc)
    fake_redis.hashes["soc:deceive"] = {
        "203.0.113.9": json.dumps(
            {
                "client_ip": "203.0.113.9",
                "honey_token": "htk-deadbeef1234",
                "expires_at": (now + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
            }
        ),
        "203.0.113.10": json.dumps(
            {
                "client_ip": "203.0.113.10",
                "honey_token": "htk-expired",
                "expires_at": (now - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
            }
        ),
    }

    shipper = AsyncRedisLogShipper("redis://unused:6379/0")
    shipper._client = fake_redis
    blocklist = FailOpenBlocklist("redis://unused:6379/0")
    blocklist._client = fake_redis
    deception = FailOpenDeceptionStore("redis://unused:6379/0")
    deception._client = fake_redis
    tarpit = AdaptiveTarpit(enabled=False)
    app.state.shipper = shipper
    app.state.blocklist = blocklist
    app.state.deception = deception
    app.state.tarpit = tarpit

    with TestClient(app) as client:
        # Trapped scraper gets fake customers with honey token, ZERO upstream calls
        r_col = client.get(
            "/api/v1/customers?limit=3&offset=10",
            headers={"X-Forwarded-For": "203.0.113.9"},
        )
        assert r_col.status_code == 200
        body = r_col.json()
        assert body["count"] == 3
        assert body["audit_ref"] == "htk-deadbeef1234"
        assert all(item["email"].endswith("@example.invalid") for item in body["items"])
        assert upstream_hits == 0

        # Trapped admin probe gets fake staging status with decoy canary token
        r_adm = client.get(
            "/api/v1/admin/export",
            headers={"X-Forwarded-For": "203.0.113.9"},
        )
        assert r_adm.status_code == 200
        assert r_adm.json()["canary_token"] == "sk_decoy_htk-deadbeef1234"
        assert upstream_hits == 0

        # Expired decoy TTL passes through to real upstream
        r_exp = client.get(
            "/api/v1/customers",
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        assert r_exp.status_code == 200
        assert r_exp.json() == {"real_data": True}
        assert upstream_hits == 1


def test_deceive_api_lifecycle_and_allowlist_clears_deception(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    ip = "198.51.100.88"
    r.hashes["soc:blocklist"] = {ip: json.dumps({"client_ip": ip})}

    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)

        # Auth required
        assert client.post("/api/deceive", json={"client_ip": ip}).status_code == 401

        # Whitelisted IP refused
        assert (
            client.post(
                "/api/deceive",
                json={"client_ip": "127.0.0.1"},
                headers={"X-API-Key": soc_api.settings.soc_api_key},
            ).status_code
            == 400
        )

        # Trap IP -> clears blocklist and populates soc:deceive
        post_resp = client.post(
            "/api/deceive",
            json={"client_ip": ip, "reason": "Trap recon bot"},
            headers={"X-API-Key": soc_api.settings.soc_api_key},
        )
        assert post_resp.status_code == 200
        assert post_resp.json()["honey_token"].startswith("htk-")
        assert ip not in r.hashes["soc:blocklist"]
        assert client.get("/api/deceive", headers={"X-API-Key": soc_api.settings.soc_api_key}).json()["count"] == 1

        # Allowlisting clears deception too
        al_resp = client.post(
            "/api/allowlist",
            json={"client_ip": ip, "reason": "Internal test"},
            headers={"X-API-Key": soc_api.settings.soc_api_key},
        )
        assert al_resp.status_code == 200
        assert client.get("/api/deceive", headers={"X-API-Key": soc_api.settings.soc_api_key}).json()["count"] == 0

        # Re-trap and release via DELETE
        assert (
            client.post(
                "/api/deceive",
                json={"client_ip": ip},
                headers={"X-API-Key": soc_api.settings.soc_api_key},
            ).status_code
            == 200
        )
        assert (
            client.delete(
                f"/api/deceive/{ip}",
                headers={"X-API-Key": soc_api.settings.soc_api_key},
            ).status_code
            == 200
        )
        assert client.get("/api/deceive", headers={"X-API-Key": soc_api.settings.soc_api_key}).json()["count"] == 0
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
