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
    SLMVerdict,
    SlidingWindowFeatures,
    Tier1Event,
    ValidatedAlert,
)
from notifier import WebhookNotifier
from validator import PolicyValidator
from worker import _handle_tier2_tier3


class _FakeRedisFull:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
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

    async def delete(self, *keys: str) -> int:
        deleted = 0
        for key in keys:
            if key in self.kv:
                del self.kv[key]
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

    async def sadd(self, key: str, member: str) -> int:
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.add(member)
        return len(s) - before

    async def srem(self, key: str, member: str) -> int:
        s = self.sets.setdefault(key, set())
        if member in s:
            s.remove(member)
            return 1
        return 0

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def sismember(self, key: str, member: str) -> bool:
        return member in self.sets.get(key, set())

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


class _StaticLLM:
    def __init__(self, verdict: SLMVerdict) -> None:
        self._verdict = verdict

    async def analyze(self, event, rag_chunks):
        return self._verdict


def _event(ip: str = "203.0.113.5", priority: str = "P1", tokens=None) -> Tier1Event:
    return Tier1Event(
        request_id="p26-1",
        timestamp="2026-12-29T05:30:00Z",
        client_ip=ip,
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=1024,
        features=ExtractedFeatures(
            query_length=20,
            body_length=0,
            entropy=3.7,
            url_decode_depth=0,
            suspicious_tokens=tokens if tokens is not None else ["union_select"],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>x</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=5,
            req_count_5m=5,
            cumulative_pii_bytes_5m=4000,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=["suspicious_tokens:union_select"],
        triage_priority=priority,  # type: ignore[arg-type]
    )


def _alert(
    ip: str = "203.0.113.5",
    risk_score: int = 92,
    decision: str = "APPROVED",
    reason: str = "ok",
) -> ValidatedAlert:
    return ValidatedAlert(
        request_id="p26-1",
        timestamp="2026-12-29T05:30:00Z",
        client_ip=ip,
        endpoint="/api/v1/customers",
        risk_score=risk_score,
        is_malicious=True,
        attack_type="SQL Injection",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="test",
        recommended_action="BLOCK_IP" if decision == "APPROVED" else "ALERT_ONLY",
        proposed_rule=f"deny {ip};" if decision == "APPROVED" else "",
        validator_decision=decision,  # type: ignore[arg-type]
        validator_reason=reason,
    )


@pytest.mark.asyncio
async def test_webhook_notifier_signal_filtering_dedup_and_fail_open():
    delivered: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        delivered.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    notifier = WebhookNotifier(
        webhook_url="https://hooks.local/soc",
        cooldown_seconds=300.0,
        transport=httpx.MockTransport(handler),
    )

    try:
        ev = _event("198.51.100.10", priority="P0")
        al = _alert("198.51.100.10", risk_score=95)

        # Routine 1st-offense auto-block & shadow tarpit stay silent
        assert await notifier.maybe_notify(ev, al, {"action": "BLOCK_IP", "offense_count": 1}, now=10.0) is False
        assert await notifier.maybe_notify(ev, al, {"action": "TARPIT", "offense_count": 0}, now=11.0) is False
        assert len(delivered) == 0

        # High-signal events DO fire
        spoof_al = _alert(
            "127.0.0.1",
            decision="REJECTED_TO_ALERT",
            reason="INTERNAL_COMPROMISE_OR_SPOOFING: whitelisted IP",
        )
        assert await notifier.maybe_notify(_event("127.0.0.1"), spoof_al, {"action": "NONE"}, now=20.0) is True
        # Deduped inside 300s cooldown
        assert await notifier.maybe_notify(_event("127.0.0.1"), spoof_al, {"action": "NONE"}, now=60.0) is False
        # Fires again after cooldown
        assert await notifier.maybe_notify(_event("127.0.0.1"), spoof_al, {"action": "NONE"}, now=400.0) is True

        # Circuit breaker open, recidivism >= 2, uncontained P0
        assert await notifier.maybe_notify(
            ev, al, {"action": "TARPIT", "reason": "CIRCUIT_BREAKER_OPEN_TARPIT_FALLBACK"}, now=21.0
        ) is True
        assert await notifier.maybe_notify(
            ev, al, {"action": "BLOCK_IP", "offense_count": 2, "ttl_seconds": 1800}, now=22.0
        ) is True
        assert await notifier.maybe_notify(
            ev, al, {"action": "OBSERVE", "reason": "OBSERVE_MODE"}, now=23.0
        ) is True
        categories = [d["event"] for d in delivered]
        assert categories == [
            "INTERNAL_SPOOFING",
            "INTERNAL_SPOOFING",
            "CIRCUIT_BREAKER_OPEN",
            "RECIDIVISM_ESCALATION",
            "UNCONTAINED_P0",
        ]
    finally:
        await notifier.aclose()

    # Fail-open on HTTP 500
    def fail_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    failing = WebhookNotifier(
        webhook_url="https://hooks.local/fail",
        transport=httpx.MockTransport(fail_handler),
    )
    try:
        assert await failing.maybe_notify(
            _event("198.51.100.10", priority="P0"),
            _alert("198.51.100.10", risk_score=95),
            {"action": "OBSERVE"},
            now=10.0,
        ) is False
    finally:
        await failing.aclose()


@pytest.mark.asyncio
async def test_dynamic_allowlist_api_clears_state_and_restores_on_delete(tmp_path):
    r = _FakeRedisFull()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    ip = "203.0.113.88"
    r.hashes["soc:blocklist"] = {ip: json.dumps({"client_ip": ip})}
    r.kv[f"soc:tarpit:strikes:{ip}"] = "4"
    r.kv[f"soc:recidivism:{ip}"] = "2"

    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)

        # Auth required on mutation
        assert client.post("/api/allowlist", json={"client_ip": ip}).status_code == 401

        # Add false-positive allowlist entry
        add_resp = client.post(
            "/api/allowlist",
            json={"client_ip": f"::ffff:{ip}", "reason": "Trusted QA scanner"},
            headers={"X-API-Key": soc_api.settings.soc_api_key},
        )
        assert add_resp.status_code == 200
        assert add_resp.json()["client_ip"] == ip
        assert ip not in r.hashes["soc:blocklist"]
        assert f"soc:tarpit:strikes:{ip}" not in r.kv
        assert f"soc:recidivism:{ip}" not in r.kv
        assert ledger.summary()["FALSE_POSITIVE_ALLOWLIST"] == 1

        list_resp = client.get("/api/allowlist", headers={"X-API-Key": soc_api.settings.soc_api_key})
        assert list_resp.status_code == 200
        assert list_resp.json()["count"] == 1

        # AutoContainmentGuard must skip allowlisted IP
        validator = PolicyValidator(["127.0.0.0/8"])
        guard = AutoContainmentGuard(ledger=ledger)
        res = await guard.maybe_respond(r, "soc:blocklist", _event(ip), _alert(ip, 95), validator)
        assert res["action"] == "NONE"
        assert res["reason"] == "DYNAMIC_ALLOWLISTED"

        # Delete restores enforcement
        del_resp = client.delete(
            f"/api/allowlist/{ip}",
            headers={"X-API-Key": soc_api.settings.soc_api_key},
        )
        assert del_resp.status_code == 200
        res2 = await guard.maybe_respond(r, "soc:blocklist", _event(ip), _alert(ip, 95), validator)
        assert res2["action"] == "BLOCK_IP"
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


@pytest.mark.asyncio
async def test_worker_triggers_webhook_on_internal_ip_spoofing(tmp_path):
    r = _FakeRedisFull()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    validator = PolicyValidator(["127.0.0.0/8", "10.0.0.0/24"])
    guard = AutoContainmentGuard(ledger=ledger)
    delivered: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        delivered.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    notifier = WebhookNotifier(
        webhook_url="https://hooks.local/soc",
        transport=httpx.MockTransport(handler),
    )
    llm = _StaticLLM(
        SLMVerdict(
            risk_score=95,
            is_malicious=True,
            attack_type="Internal SQLi Attempt",
            prompt_injection_detected=False,
            mitre_attack_id="T1190",
            evidence="union select",
            recommended_action="BLOCK_IP",
            proposed_rule="deny 127.0.0.1;",
        )
    )
    try:
        alerted, dlqed = await _handle_tier2_tier3(
            r,  # type: ignore[arg-type]
            _event("127.0.0.1", priority="P1"),
            None,
            llm,  # type: ignore[arg-type]
            validator,
            guard,
            notifier,
        )
        assert alerted is True and dlqed is False
        assert len(delivered) == 1
        assert delivered[0]["event"] == "INTERNAL_SPOOFING"
        assert delivered[0]["severity"] == "CRITICAL"
    finally:
        await notifier.aclose()
