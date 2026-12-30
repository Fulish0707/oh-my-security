from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient
import pytest

import api as soc_api
from containment import AutoContainmentGuard
from ledger import IncidentLedger
from llm.client import LLMClientError
from models import (
    ExtractedFeatures,
    SLMVerdict,
    SlidingWindowFeatures,
    Tier1Event,
    ValidatedAlert,
)
from validator import PolicyValidator
from worker import _handle_tier2_tier3


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def set(self, key: str, value: str) -> bool:
        self.kv[key] = str(value)
        return True

    async def incr(self, key: str) -> int:
        val = int(self.kv.get(key, "0")) + 1
        self.kv[key] = str(val)
        return val

    async def incrby(self, key: str, amount: int) -> int:
        val = int(self.kv.get(key, "0")) + int(amount)
        self.kv[key] = str(val)
        return val

    async def expire(self, key: str, seconds: int) -> bool:
        self.ttls[key] = int(seconds)
        return True

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def zremrangebyscore(self, key: str, min_score, max_score: float) -> int:
        z = self.zsets.setdefault(key, {})
        drop = [m for m, s in z.items() if s <= max_score]
        for m in drop:
            del z[m]
        return len(drop)

    async def zcard(self, key: str) -> int:
        return len(self.zsets.get(key, {}))

    async def zadd(self, key: str, mapping: dict[str, float]) -> int:
        self.zsets.setdefault(key, {}).update(mapping)
        return len(mapping)

    async def xadd(self, key: str, fields: dict[str, str], maxlen=None, approximate=True):
        entries = self.streams.setdefault(key, [])
        sid = f"{len(entries) + 1}-0"
        entries.append((sid, fields))
        return sid

    async def xlen(self, key: str) -> int:
        return len(self.streams.get(key, []))


class _FailingLLMClient:
    async def analyze(self, event, rag_chunks):
        raise LLMClientError("llama-server warming up")


def _make_event(
    client_ip: str = "203.0.113.50",
    req_id: str = "p24-1",
    tokens: list[str] | None = None,
    reasons: list[str] | None = None,
    pi: bool = False,
    priority: str = "P1",
) -> Tier1Event:
    return Tier1Event(
        request_id=req_id,
        timestamp="2026-12-29T04:00:00Z",
        client_ip=client_ip,
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=2048,
        features=ExtractedFeatures(
            query_length=24,
            body_length=0,
            entropy=3.8,
            url_decode_depth=0,
            suspicious_tokens=tokens if tokens is not None else [],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>payload</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=10,
            req_count_5m=10,
            cumulative_pii_bytes_5m=5000,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=pi,
        injection_reasons=["direct_override"] if pi else [],
        tier1_reasons=reasons if reasons is not None else [],
        triage_priority=priority,  # type: ignore[arg-type]
    )


def _make_alert(
    client_ip: str = "203.0.113.50",
    req_id: str = "p24-1",
    risk_score: int = 92,
    action: str = "BLOCK_IP",
    is_malicious: bool = True,
    mitre: str = "T1190",
    attack_type: str = "SQL Injection",
) -> ValidatedAlert:
    return ValidatedAlert(
        request_id=req_id,
        timestamp="2026-12-29T04:00:00Z",
        client_ip=client_ip,
        endpoint="/api/v1/customers",
        risk_score=risk_score,
        is_malicious=is_malicious,
        attack_type=attack_type,
        prompt_injection_detected=False,
        mitre_attack_id=mitre,
        evidence="test evidence",
        recommended_action=action,  # type: ignore[arg-type]
        proposed_rule=f"deny {client_ip};" if action == "BLOCK_IP" else "",
        validator_decision="APPROVED",
        validator_reason="ok",
    )


@pytest.mark.asyncio
async def test_level1_shadow_tarpit_and_whitelist_exemption(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    validator = PolicyValidator(["127.0.0.0/8", "10.0.0.0/24"])
    guard = AutoContainmentGuard(tarpit_strikes=2, tarpit_ttl_seconds=120, ledger=ledger)

    # Medium-confidence scraping -> Level 1 shadow tarpit (not hard 403 block)
    ev = _make_event(client_ip="198.51.100.20", reasons=["low_and_slow_pagination_scraping"])
    al = _make_alert(
        client_ip="198.51.100.20",
        risk_score=74,
        action="ALERT_ONLY",
        mitre="T1213",
        attack_type="Low-and-Slow Scraping",
    )
    res = await guard.maybe_respond(r, "soc:blocklist", ev, al, validator)
    assert res["action"] == "TARPIT"
    assert r.kv["soc:tarpit:strikes:198.51.100.20"] == "2"
    assert r.ttls["soc:tarpit:strikes:198.51.100.20"] == 120
    assert "198.51.100.20" not in r.hashes.get("soc:blocklist", {})

    # Whitelisted IP must never be tarpitted or blocked
    wl_ev = _make_event(client_ip="127.0.0.1", tokens=["union_select"])
    wl_al = _make_alert(client_ip="127.0.0.1", risk_score=95, action="BLOCK_IP")
    wl_res = await guard.maybe_respond(r, "soc:blocklist", wl_ev, wl_al, validator)
    assert wl_res["action"] == "NONE"
    assert wl_res["reason"] == "WHITELISTED_IP"
    assert "soc:tarpit:strikes:127.0.0.1" not in r.kv

    recent = ledger.recent(10)
    assert len(recent) == 1
    assert recent[0]["action"] == "TARPIT"


@pytest.mark.asyncio
async def test_recidivism_ttl_escalation_and_no_double_escalation(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    validator = PolicyValidator(["127.0.0.0/8"])
    guard = AutoContainmentGuard(
        ttl_ladder=[300, 1800, 21600, 86400],
        max_per_5m=20,
        ledger=ledger,
    )
    ip = "203.0.113.77"
    ev = _make_event(client_ip=ip, tokens=["union_select"])
    al = _make_alert(client_ip=ip, risk_score=95, action="BLOCK_IP")

    # 1st offense -> 300s
    res1 = await guard.maybe_respond(r, "soc:blocklist", ev, al, validator)
    assert res1["action"] == "BLOCK_IP"
    assert res1["offense_count"] == 1
    assert res1["ttl_seconds"] == 300

    # Burst hit while STILL actively blocked -> MUST NOT double-escalate
    res_dup = await guard.maybe_respond(r, "soc:blocklist", ev, al, validator)
    assert res_dup["action"] == "BLOCK_IP"
    assert res_dup["offense_count"] == 1
    assert res_dup["ttl_seconds"] == 300

    # Expire previous block -> 2nd offense escalates to 1800s
    expired_entry = json.loads(r.hashes["soc:blocklist"][ip])
    expired_entry["expires_at"] = (
        (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat().replace("+00:00", "Z")
    )
    r.hashes["soc:blocklist"][ip] = json.dumps(expired_entry)

    res2 = await guard.maybe_respond(r, "soc:blocklist", ev, al, validator)
    assert res2["offense_count"] == 2
    assert res2["ttl_seconds"] == 1800

    # Expire again -> 3rd (21600s) and 4th (86400s) and 5th (capped at 86400s)
    for expected_offense, expected_ttl in [(3, 21600), (4, 86400), (5, 86400)]:
        entry = json.loads(r.hashes["soc:blocklist"][ip])
        entry["expires_at"] = (
            (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat().replace("+00:00", "Z")
        )
        r.hashes["soc:blocklist"][ip] = json.dumps(entry)
        res_n = await guard.maybe_respond(r, "soc:blocklist", ev, al, validator)
        assert res_n["offense_count"] == expected_offense
        assert res_n["ttl_seconds"] == expected_ttl


@pytest.mark.asyncio
async def test_circuit_breaker_open_falls_back_to_shadow_tarpit(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    validator = PolicyValidator(["127.0.0.0/8"])
    guard = AutoContainmentGuard(max_per_5m=1, tarpit_strikes=3, ledger=ledger)

    ev1 = _make_event(client_ip="198.51.100.1", req_id="cb-1", tokens=["union_select"])
    al1 = _make_alert(client_ip="198.51.100.1", req_id="cb-1", risk_score=95)
    assert await guard.maybe_contain(r, "soc:blocklist", ev1, al1, validator) is True

    ev2 = _make_event(client_ip="198.51.100.2", req_id="cb-2", tokens=["union_select"])
    al2 = _make_alert(client_ip="198.51.100.2", req_id="cb-2", risk_score=95)
    res2 = await guard.maybe_respond(r, "soc:blocklist", ev2, al2, validator)
    assert res2["action"] == "TARPIT"
    assert res2["reason"] == "CIRCUIT_BREAKER_OPEN_TARPIT_FALLBACK"
    assert r.kv["soc:tarpit:strikes:198.51.100.2"] == "3"
    assert "198.51.100.2" not in r.hashes["soc:blocklist"]
    assert ledger.summary()["CB_OPEN_TARPIT"] == 1


@pytest.mark.asyncio
async def test_autopilot_modes_observe_and_strict_auto_via_redis(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    validator = PolicyValidator(["127.0.0.0/8"])
    guard = AutoContainmentGuard(autopilot_mode="guarded_auto", ledger=ledger)

    # Runtime Redis override to observe: no block, no tarpit, logged as OBSERVE_SKIPPED
    r.kv["soc:autopilot_mode"] = "observe"
    ev_obs = _make_event(client_ip="198.51.100.90", tokens=["union_select"])
    al_obs = _make_alert(client_ip="198.51.100.90", risk_score=95, action="BLOCK_IP")
    res_obs = await guard.maybe_respond(r, "soc:blocklist", ev_obs, al_obs, validator)
    assert res_obs["action"] == "OBSERVE"
    assert "198.51.100.90" not in r.hashes.get("soc:blocklist", {})
    assert "soc:tarpit:strikes:198.51.100.90" not in r.kv
    assert ledger.summary()["OBSERVE_SKIPPED"] == 1

    # Behavioral alert (no deterministic token) risk=86: guarded_auto tarpits, strict_auto blocks
    ev_beh = _make_event(
        client_ip="198.51.100.91",
        tokens=[],
        reasons=["low_and_slow_pagination_scraping"],
    )
    al_beh = _make_alert(client_ip="198.51.100.91", risk_score=86, action="BLOCK_IP", mitre="T1213")
    r.kv["soc:autopilot_mode"] = "guarded_auto"
    assert (await guard.maybe_respond(r, "soc:blocklist", ev_beh, al_beh, validator))["action"] == "TARPIT"

    r.kv["soc:autopilot_mode"] = "strict_auto"
    assert (await guard.maybe_respond(r, "soc:blocklist", ev_beh, al_beh, validator))["action"] == "BLOCK_IP"
    assert "198.51.100.91" in r.hashes["soc:blocklist"]


def test_validator_clears_false_positive_slm_pi_on_deterministic_sqli():
    validator = PolicyValidator(["127.0.0.0/8"])
    ev = _make_event(
        client_ip="203.0.113.10",
        tokens=["union_select"],
        reasons=["suspicious_tokens:union_select"],
        pi=False,
    )
    slm_verdict = SLMVerdict(
        risk_score=92,
        is_malicious=True,
        attack_type="SQL Injection",
        prompt_injection_detected=True,  # SLM self-flagged PI erroneously
        mitre_attack_id="AML.T0051",
        evidence="UNION SELECT detected",
        recommended_action="BLOCK_IP",
        proposed_rule="deny 203.0.113.10;",
    )
    validated = validator.validate(ev, slm_verdict)
    assert validated.prompt_injection_detected is False
    assert validated.mitre_attack_id == "T1190"


@pytest.mark.asyncio
async def test_worker_warmup_fallback_blocks_deterministic_and_dlqs_behavioral(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    validator = PolicyValidator(["127.0.0.0/8"])
    guard = AutoContainmentGuard(ledger=ledger)
    llm = _FailingLLMClient()

    # Deterministic SQLi during GPU warmup -> fallback verdict, alert published, auto-contained, NOT DLQ'd
    det_ev = _make_event(
        client_ip="203.0.113.200",
        req_id="warmup-sqli",
        tokens=["union_select"],
        reasons=["suspicious_tokens:union_select"],
        priority="P1",
    )
    alerted, dlqed = await _handle_tier2_tier3(r, det_ev, None, llm, validator, guard)  # type: ignore[arg-type]
    assert alerted is True and dlqed is False
    assert "203.0.113.200" in r.hashes["soc:blocklist"]
    assert len(r.streams.get("soc:dlq", [])) == 0

    # Non-deterministic behavioral event during GPU warmup -> still routed to DLQ
    beh_ev = _make_event(
        client_ip="203.0.113.201",
        req_id="warmup-beh",
        tokens=[],
        reasons=["low_and_slow_pagination_scraping"],
        priority="P1",
    )
    alerted2, dlqed2 = await _handle_tier2_tier3(r, beh_ev, None, llm, validator, guard)  # type: ignore[arg-type]
    assert alerted2 is False and dlqed2 is True
    assert len(r.streams["soc:dlq"]) == 1


def test_ledger_retention_cap_and_api_endpoints(tmp_path):
    db_file = str(tmp_path / "ledger_api.db")
    ledger = IncidentLedger(db_path=db_file, max_rows=3)
    for i in range(5):
        ledger.record(
            {
                "request_id": f"r-{i}",
                "client_ip": f"198.51.100.{i}",
                "action": "BLOCK_IP" if i % 2 == 0 else "TARPIT",
                "ttl_seconds": 300,
                "offense_count": 1,
                "risk_score": 90,
                "mitre_attack_id": "T1190",
                "attack_type": "SQLi",
                "reason": "AUTO_CONTAINED",
                "autopilot_mode": "guarded_auto",
            }
        )
    rows = ledger.recent(10)
    assert len(rows) == 3
    assert rows[0]["request_id"] == "r-4"
    assert ledger.summary()["total"] == 3

    fake_redis = _FakeRedis()
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = fake_redis
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)

        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}

        # GET /api/ledger
        resp = client.get("/api/ledger?limit=5", headers=hdrs)
        assert resp.status_code == 200
        body = resp.json()
        assert len(body["items"]) == 3
        assert body["summary"]["total"] == 3

        # GET /api/autopilot
        ap_get = client.get("/api/autopilot", headers=hdrs)
        assert ap_get.status_code == 200
        assert ap_get.json()["mode"] in {"observe", "guarded_auto", "strict_auto"}

        # POST /api/autopilot without API key -> 401
        ap_unauth = client.post("/api/autopilot", json={"mode": "strict_auto"})
        assert ap_unauth.status_code == 401

        # POST /api/autopilot with invalid mode -> 400
        ap_bad = client.post(
            "/api/autopilot",
            json={"mode": "turbo"},
            headers={"X-API-Key": soc_api.settings.soc_api_key},
        )
        assert ap_bad.status_code == 400

        # POST /api/autopilot valid
        ap_ok = client.post(
            "/api/autopilot",
            json={"mode": "strict_auto"},
            headers={"X-API-Key": soc_api.settings.soc_api_key},
        )
        assert ap_ok.status_code == 200
        assert ap_ok.json()["mode"] == "strict_auto"
        assert fake_redis.kv[soc_api.settings.autopilot_mode_key] == "strict_auto"

        # Metrics includes autopilot_mode
        metrics = client.get("/api/metrics", headers=hdrs)
        assert metrics.status_code == 200
        assert metrics.json()["autopilot_mode"] == "strict_auto"
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
