from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import time

from fastapi.testclient import TestClient
import httpx

from config import Settings
from guard_app import AsyncTelemetryDispatcher, create_guard_app
from guard_middleware import FailOpenCustomRuleStore
from models import (
    ExtractedFeatures,
    RawLogEvent,
    SLMVerdict,
    SlidingWindowFeatures,
    Tier1Event,
)
from tier1_filter import (
    Tier1Filter,
    extract_resource_id,
    is_auth_endpoint,
    is_pii_endpoint,
    normalize_endpoint_template,
)
from validator import PolicyValidator
from worker import SLMVerdictCache, _handle_tier2_tier3


def _iso(base: datetime, offset_s: int = 0) -> str:
    return (base + timedelta(seconds=offset_s)).isoformat().replace("+00:00", "Z")


def test_generic_endpoint_normalization_and_classification():
    assert normalize_endpoint_template("/api/v2/users/42") == "/api/v2/users/{id}"
    assert (
        normalize_endpoint_template("/orders/550e8400-e29b-41d4-a716-446655440000")
        == "/orders/{uuid}"
    )
    assert (
        normalize_endpoint_template("/records/507f1f77bcf86cd799439011/details")
        == "/records/{id}/details"
    )
    assert normalize_endpoint_template("/") == "/"
    assert normalize_endpoint_template("") == "/"

    assert is_pii_endpoint("/users") is True
    assert is_pii_endpoint("/api/v2/accounts/101") is True
    assert is_pii_endpoint("/api/v1/products/42") is False
    assert is_pii_endpoint("/health") is False

    assert extract_resource_id("/api/v2/users/101") == 101
    assert extract_resource_id("/orders/9") == 9
    assert extract_resource_id("/api/v1/products/42") is None

    assert is_auth_endpoint("/api/v1/auth/login") is True
    assert is_auth_endpoint("/oauth/token") is True
    assert is_auth_endpoint("/v2/signin") is False
    assert is_auth_endpoint("/api/v2/signin") is True
    assert is_auth_endpoint("/api/v1/products") is False


def test_tier1_catches_generic_enum_and_auth_spray():
    cfg = Settings()
    cfg.enable_semantic_pi_guard = False
    t1 = Tier1Filter(cfg)
    base = datetime(2026, 12, 31, 10, 0, 0, tzinfo=timezone.utc)

    # Sequential ID enumeration on non-demo route /api/v2/users/101..105
    enum_hit = None
    for i in range(5):
        ev = RawLogEvent(
            request_id=f"u-{i}",
            timestamp=_iso(base, i),
            client_ip="203.0.113.10",
            method="GET",
            endpoint=f"/api/v2/users/{101 + i}",
            query_params="",
            headers={},
            body_preview="",
            status_code=200,
            response_size_bytes=512,
        )
        res = t1.evaluate(ev)
        if res is not None:
            enum_hit = res
    assert enum_hit is not None
    assert any(r.startswith("sequential_id_enum:") for r in enum_hit.tier1_reasons)

    # Credential brute force on non-demo route /oauth/token
    auth_hit = None
    for i in range(cfg.auth_401_1m_threshold):
        ev = RawLogEvent(
            request_id=f"a-{i}",
            timestamp=_iso(base, 10 + i),
            client_ip="203.0.113.20",
            method="POST",
            endpoint="/oauth/token",
            query_params="",
            headers={},
            body_preview="",
            status_code=401,
            response_size_bytes=64,
        )
        res = t1.evaluate(ev)
        if res is not None:
            auth_hit = res
    assert auth_hit is not None
    assert any(r.startswith("auth_bruteforce_1m:") for r in auth_hit.tier1_reasons)


def _sample_tier1_event(
    *,
    client_ip: str = "203.0.113.50",
    endpoint: str = "/api/v2/users/42",
    tokens: list[str] | None = None,
    pi: bool = False,
) -> Tier1Event:
    toks = ["union_select"] if tokens is None else tokens
    return Tier1Event(
        request_id=f"req-{client_ip}",
        timestamp="2026-12-31T10:00:00Z",
        client_ip=client_ip,
        method="GET",
        endpoint=endpoint,
        status_code=200,
        response_size_bytes=256,
        features=ExtractedFeatures(
            query_length=24,
            body_length=0,
            entropy=3.8,
            url_decode_depth=0,
            suspicious_tokens=toks,
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>q</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=2,
            req_count_5m=2,
            cumulative_pii_bytes_5m=256,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=pi,
        injection_reasons=["pi"] if pi else [],
        tier1_reasons=["suspicious_tokens:union_select"] if toks else ["high_req_rate_1m:40"],
        triage_priority="P1",
    )


def test_slm_verdict_cache_safety_ttl_and_lru():
    cache = SLMVerdictCache(ttl_seconds=0.2, maxsize=2)
    base_verdict = SLMVerdict(
        risk_score=90,
        is_malicious=True,
        attack_type="SQL Injection",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="union select",
        recommended_action="BLOCK_IP",
        proposed_rule="deny 203.0.113.50;",
    )

    ev_ip1 = _sample_tier1_event(client_ip="203.0.113.50", endpoint="/api/v2/users/42")
    ev_ip2 = _sample_tier1_event(client_ip="203.0.113.99", endpoint="/api/v2/users/77")

    cache.put(ev_ip1, base_verdict)
    hit = cache.get(ev_ip2)
    assert hit is not None
    # Proposed rule must be rewritten to the NEW attacker's IP
    assert hit.proposed_rule == "deny 203.0.113.99;"
    assert cache.hits == 1

    # Never cache PI events or tokenless behavioral events
    pi_ev = _sample_tier1_event(pi=True)
    cache.put(pi_ev, base_verdict)
    assert cache.get(pi_ev) is None

    beh_ev = _sample_tier1_event(tokens=[])
    cache.put(beh_ev, base_verdict)
    assert cache.get(beh_ev) is None

    # LRU eviction with maxsize=2
    ev_other_a = _sample_tier1_event(endpoint="/api/v2/orders/1", tokens=["xss_script_payload"])
    ev_other_b = _sample_tier1_event(endpoint="/api/v2/items/2", tokens=["cmd_injection"])
    cache.put(ev_other_a, base_verdict)
    cache.put(ev_other_b, base_verdict)
    assert cache.get(ev_ip1) is None

    # TTL expiry
    time.sleep(0.25)
    assert cache.get(ev_other_b) is None


class _FakeRedisStreams:
    def __init__(self) -> None:
        self.alerts: list[dict] = []
        self.hashes: dict[str, dict[str, str]] = {}

    async def xadd(self, stream: str, fields: dict, **kwargs) -> str:
        self.alerts.append(fields)
        return "1-0"

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hincrby(self, key: str, field: str, amount: int = 1) -> int:
        b = self.hashes.setdefault(key, {})
        v = int(b.get(field, "0") or 0) + amount
        b[field] = str(v)
        return v


class _CountingLLM:
    def __init__(self) -> None:
        self.calls = 0

    async def analyze(self, event: Tier1Event, rag_chunks: list) -> SLMVerdict:
        self.calls += 1
        return SLMVerdict(
            risk_score=91,
            is_malicious=True,
            attack_type="SQL Injection",
            prompt_injection_detected=False,
            mitre_attack_id="T1190",
            evidence="union select",
            recommended_action="BLOCK_IP",
            proposed_rule=f"deny {event.client_ip};",
        )


def test_handle_tier2_tier3_reuses_cached_verdict_per_ip():
    fake_redis = _FakeRedisStreams()
    llm = _CountingLLM()
    validator = PolicyValidator(["127.0.0.0/8", "::1/128", "10.0.0.0/24"])
    cache = SLMVerdictCache(ttl_seconds=60.0, maxsize=64)

    async def _run() -> None:
        a1 = await _handle_tier2_tier3(
            fake_redis,
            _sample_tier1_event(client_ip="203.0.113.11", endpoint="/api/v2/users/10"),
            None,
            llm,
            validator,
            verdict_cache=cache,
        )
        a2 = await _handle_tier2_tier3(
            fake_redis,
            _sample_tier1_event(client_ip="203.0.113.22", endpoint="/api/v2/users/20"),
            None,
            llm,
            validator,
            verdict_cache=cache,
        )
        assert a1 == (True, False)
        assert a2 == (True, False)

    asyncio.run(_run())
    assert llm.calls == 1
    assert cache.hits == 1
    assert len(fake_redis.alerts) == 2
    p2 = json.loads(fake_redis.alerts[1]["payload"])
    assert p2["client_ip"] == "203.0.113.22"
    assert p2["proposed_rule"] == "deny 203.0.113.22;"


def test_async_telemetry_dispatcher_and_guard_proxy_drain():
    async def _unit() -> None:
        disp = AsyncTelemetryDispatcher(maxsize=2, drain_timeout=0.5)
        ran: list[int] = []
        await disp.start()
        assert disp.enqueue_nowait(lambda: _append(ran, 1)) is True
        assert disp.enqueue_nowait(lambda: _append(ran, 2)) is True
        # Third item drops cleanly when queue full (maxsize=2)
        assert disp.enqueue_nowait(lambda: _append(ran, 3)) is False
        assert disp.dropped == 1
        await disp.stop()
        assert ran == [1, 2]

    async def _append(target: list[int], val: int) -> None:
        await asyncio.sleep(0.01)
        target.append(val)

    asyncio.run(_unit())

    # End-to-end guard-proxy test: record_hit fires off hot path and drains on shutdown
    class _NoOp:
        async def start(self) -> None:
            return None

        async def stop(self) -> None:
            return None

        async def is_blocked(self, ip: str) -> bool:
            return False

        async def is_allowlisted(self, ip: str) -> bool:
            return False

        async def get_entry(self, ip: str):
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

    class _HitRedis:
        def __init__(self) -> None:
            self.hits: dict[str, int] = {}

        async def hgetall(self, key: str) -> dict[str, str]:
            return {
                "cr_1": json.dumps(
                    {
                        "id": "cr_1",
                        "order": 1,
                        "name": "Block Bad",
                        "field": "user_agent",
                        "header_name": "",
                        "match_type": "contains",
                        "pattern": "slowbot",
                        "action": "block",
                        "enabled": True,
                    }
                )
            }

        async def hincrby(self, key: str, field: str, amount: int = 1) -> int:
            self.hits[field] = self.hits.get(field, 0) + amount
            return self.hits[field]

    hit_redis = _HitRedis()
    store = FailOpenCustomRuleStore(
        redis_url="redis://unused:6379/0",
        cache_ttl_seconds=0.0,
    )
    store._client = hit_redis

    app = create_guard_app(
        upstream_url="http://upstream.test",
        upstream_transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"ok": True})
        ),
        whitelist_cidrs=[],
    )
    app.state.shipper = _NoOp()
    app.state.allowlist = _NoOp()
    app.state.blocklist = _NoOp()
    app.state.deception = _NoOp()
    app.state.policies = _NoOp()
    app.state.custom_rules = store
    app.state.rate_limiter = _NoOp()
    app.state.canaries = _NoOp()
    app.state.tarpit = _NoOp()

    with TestClient(app) as tc:
        r = tc.get("/api/v1/items", headers={"User-Agent": "slowbot/1.0"})
        assert r.status_code == 403
    assert hit_redis.hits.get("cr_1") == 1
