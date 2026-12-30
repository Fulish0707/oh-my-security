import pytest

from advisor import build_decision_advice
from config import Settings
from containment import AutoContainmentGuard
from models import (
    ExtractedFeatures,
    RawLogEvent,
    SLMVerdict,
    SlidingWindowFeatures,
    Tier1Event,
    ValidatedAlert,
)
from tier1_filter import Tier1Filter
from validator import PolicyValidator


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}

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

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def sismember(self, key: str, member: str) -> bool:
        return False

    async def zremrangebyscore(self, key: str, min_score, max_score: float) -> int:
        return 0

    async def zcard(self, key: str) -> int:
        return len(self.zsets.get(key, {}))

    async def zadd(self, key: str, mapping: dict[str, float]) -> int:
        self.zsets.setdefault(key, {}).update(mapping)
        return len(mapping)


def _make_event(
    *,
    client_ip: str = "203.0.113.55",
    tokens: list[str] | None = None,
    reasons: list[str] | None = None,
    pi: bool = False,
    benign_5m: int = 0,
    susp_5m: int = 1,
) -> Tier1Event:
    return Tier1Event(
        request_id="p27-1",
        timestamp="2026-12-29T07:35:00Z",
        client_ip=client_ip,
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=512,
        features=ExtractedFeatures(
            query_length=20,
            body_length=0,
            entropy=3.8,
            url_decode_depth=0,
            suspicious_tokens=tokens if tokens is not None else [],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>x</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=benign_5m + susp_5m,
            req_count_5m=benign_5m + susp_5m,
            cumulative_pii_bytes_5m=1000,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
            benign_count_5m=benign_5m,
            suspicious_count_5m=susp_5m,
        ),
        prompt_injection_detected=pi,
        injection_reasons=["direct_override"] if pi else [],
        tier1_reasons=reasons if reasons is not None else [],
    )


def _make_alert(
    *,
    client_ip: str = "203.0.113.55",
    risk_score: int = 92,
    mitre: str = "T1190",
    decision: str = "APPROVED",
    reason: str = "ok",
    pi: bool = False,
    action: str = "BLOCK_IP",
) -> ValidatedAlert:
    return ValidatedAlert(
        request_id="p27-1",
        timestamp="2026-12-29T07:35:00Z",
        client_ip=client_ip,
        endpoint="/api/v1/customers",
        risk_score=risk_score,
        is_malicious=True,
        attack_type="Test Alert",
        prompt_injection_detected=pi,
        mitre_attack_id=mitre,
        evidence="test",
        recommended_action=action,  # type: ignore[arg-type]
        proposed_rule=f"deny {client_ip};" if action == "BLOCK_IP" else "",
        validator_decision=decision,  # type: ignore[arg-type]
        validator_reason=reason,
    )


def test_tier1_tracks_per_ip_benign_vs_suspicious_counts():
    t1 = Tier1Filter(Settings())
    ip = "198.51.100.77"
    for i in range(6):
        ev = RawLogEvent(
            request_id=f"b-{i}",
            timestamp=f"2026-12-29T07:35:0{i}Z",
            client_ip=ip,
            method="GET",
            endpoint="/api/v1/products",
            query_params=f"page={i}",
            status_code=200,
            response_size_bytes=200,
        )
        assert t1.evaluate(ev) is None

    attack = RawLogEvent(
        request_id="a-1",
        timestamp="2026-12-29T07:35:10Z",
        client_ip=ip,
        method="GET",
        endpoint="/api/v1/customers",
        query_params="id=1'/**/UNION/**/SELECT/**/1,2,3--",
        status_code=200,
        response_size_bytes=400,
    )
    res = t1.evaluate(attack)
    assert res is not None
    assert res.window.benign_count_5m == 6
    assert res.window.suspicious_count_5m == 1


def test_advisor_verdicts_across_all_decision_tiers():
    # 1. Pure attacker SQLi -> SAFE_TO_BLOCK, IMPOSSIBLE, needs_attention=False
    adv_sqli = build_decision_advice(
        _make_event(tokens=["union_select"], benign_5m=0, susp_5m=3),
        _make_alert(mitre="T1190"),
        is_whitelisted=False,
    )
    assert adv_sqli.verdict_tier == "SAFE_TO_BLOCK"
    assert adv_sqli.traffic_profile == "PURE_ATTACKER"
    assert adv_sqli.normal_user_likelihood == "IMPOSSIBLE"
    assert adv_sqli.needs_attention is False

    # 2. Pure attacker scraping -> SLOW_DOWN_ONLY, POSSIBLE, needs_attention=False
    adv_scrape = build_decision_advice(
        _make_event(reasons=["pagination_scraping:6"], benign_5m=1, susp_5m=2),
        _make_alert(mitre="T1213", risk_score=78, action="ALERT_ONLY"),
        is_whitelisted=False,
    )
    assert adv_scrape.verdict_tier == "SLOW_DOWN_ONLY"
    assert adv_scrape.normal_user_likelihood == "POSSIBLE"
    assert adv_scrape.needs_attention is False

    # 3. Shared NAT / mixed traffic -> NEEDS_REVIEW, MIXED_TRAFFIC, needs_attention=True
    adv_mixed = build_decision_advice(
        _make_event(reasons=["pagination_scraping:6"], benign_5m=20, susp_5m=1),
        _make_alert(mitre="T1213", risk_score=78, action="ALERT_ONLY"),
        is_whitelisted=False,
    )
    assert adv_mixed.verdict_tier == "NEEDS_REVIEW"
    assert adv_mixed.traffic_profile == "MIXED_TRAFFIC"
    assert adv_mixed.needs_attention is True

    # 4. Internal/whitelisted IP -> DO_NOT_BLOCK, INTERNAL_OR_SPOOFED, needs_attention=True
    adv_int = build_decision_advice(
        _make_event(client_ip="127.0.0.1", tokens=["union_select"]),
        _make_alert(
            client_ip="127.0.0.1",
            decision="REJECTED_TO_ALERT",
            reason="INTERNAL_COMPROMISE_OR_SPOOFING: whitelisted IP",
            action="ALERT_ONLY",
        ),
        is_whitelisted=True,
    )
    assert adv_int.verdict_tier == "DO_NOT_BLOCK"
    assert adv_int.traffic_profile == "INTERNAL_OR_SPOOFED"
    assert adv_int.normal_user_likelihood == "INTERNAL_SYSTEM"
    assert adv_int.needs_attention is True


def test_validator_attaches_advice_automatically():
    validator = PolicyValidator(["127.0.0.0/8"])
    ev = _make_event(client_ip="203.0.113.99", tokens=["cmd_injection"], benign_5m=0, susp_5m=2)
    verdict = SLMVerdict(
        risk_score=95,
        is_malicious=True,
        attack_type="OS Command Injection",
        prompt_injection_detected=False,
        mitre_attack_id="T1059",
        evidence="cmd payload",
        recommended_action="BLOCK_IP",
        proposed_rule="deny 203.0.113.99;",
    )
    validated = validator.validate(ev, verdict)
    assert validated.advice is not None
    assert validated.advice.verdict_tier == "SAFE_TO_BLOCK"
    assert "operating system commands" in validated.advice.headline


@pytest.mark.asyncio
async def test_strict_auto_tarpits_mixed_traffic_behavioral_alert_instead_of_blocking():
    r = _FakeRedis()
    validator = PolicyValidator(["127.0.0.0/8"])
    guard = AutoContainmentGuard(autopilot_mode="strict_auto")

    mixed_ev = _make_event(
        client_ip="198.51.100.123",
        tokens=[],
        reasons=["pagination_scraping:6"],
        benign_5m=25,
        susp_5m=1,
    )
    mixed_al = _make_alert(
        client_ip="198.51.100.123",
        risk_score=86,
        mitre="T1213",
        action="BLOCK_IP",
    )
    mixed_al.advice = build_decision_advice(mixed_ev, mixed_al, is_whitelisted=False)
    assert mixed_al.advice.traffic_profile == "MIXED_TRAFFIC"

    res = await guard.maybe_respond(r, "soc:blocklist", mixed_ev, mixed_al, validator)
    assert res["action"] == "TARPIT"
    assert "198.51.100.123" not in r.hashes.get("soc:blocklist", {})
    assert "soc:tarpit:strikes:198.51.100.123" in r.kv
