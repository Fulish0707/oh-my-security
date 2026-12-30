from datetime import datetime, timedelta, timezone
import json

import pytest

import api as soc_api
from models import ExtractedFeatures, SlidingWindowFeatures, Tier1Event
from validator import PolicyValidator
from worker import _handle_tier2_tier3


class _FakeRedisFull:
    def __init__(self) -> None:
        self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}

    async def xadd(self, key: str, fields: dict[str, str], maxlen=None, approximate=True):
        entries = self.streams.setdefault(key, [])
        sid = f"{len(entries) + 1}-0"
        entries.append((sid, fields))
        return sid

    async def xlen(self, key: str) -> int:
        return len(self.streams.get(key, []))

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


class _SpyLLMClient:
    def __init__(self) -> None:
        self.calls = 0

    async def analyze(self, event, rag_chunks):
        self.calls += 1
        raise AssertionError("LLM should NOT be called for P2 fast-path events!")


def _make_p2_event(client_ip: str = "198.51.100.44") -> Tier1Event:
    return Tier1Event(
        request_id="p21-p2-1",
        timestamp="2026-12-27T20:00:00Z",
        client_ip=client_ip,
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=512,
        features=ExtractedFeatures(
            query_length=28,
            body_length=0,
            entropy=3.9,
            url_decode_depth=0,
            suspicious_tokens=["union_select"],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>x</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=25,
            req_count_5m=25,
            cumulative_pii_bytes_5m=12800,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=["suspicious_tokens:union_select", "high_req_rate_1m:25"],
        triage_priority="P2",
    )


@pytest.mark.asyncio
async def test_p2_flood_fast_path_skips_gpu_but_keeps_validator():
    redis_client = _FakeRedisFull()
    spy_llm = _SpyLLMClient()
    validator = PolicyValidator(["127.0.0.0/8", "10.0.0.0/24"])

    alerted, dlqed = await _handle_tier2_tier3(
        redis_client,  # type: ignore[arg-type]
        _make_p2_event("198.51.100.44"),
        None,
        spy_llm,  # type: ignore[arg-type]
        validator,
    )
    assert alerted is True and dlqed is False
    assert spy_llm.calls == 0
    payload = json.loads(redis_client.streams["soc:alerts"][-1][1]["payload"])
    assert payload["triage_priority"] == "P2"
    assert payload["mitre_attack_id"] == "T1190"
    assert payload["recommended_action"] == "BLOCK_IP"

    # Whitelisted IP on P2 must STILL be downgraded by PolicyValidator
    await _handle_tier2_tier3(
        redis_client,  # type: ignore[arg-type]
        _make_p2_event("127.0.0.1"),
        None,
        spy_llm,  # type: ignore[arg-type]
        validator,
    )
    wl_payload = json.loads(redis_client.streams["soc:alerts"][-1][1]["payload"])
    assert wl_payload["validator_decision"] == "REJECTED_TO_ALERT"
    assert wl_payload["recommended_action"] == "ALERT_ONLY"
    assert spy_llm.calls == 0


@pytest.mark.asyncio
async def test_api_metrics_cb_and_blocklist_filters_expired_ttl():
    fake = _FakeRedisFull()
    now = datetime.now(timezone.utc)
    future = (now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    past = (now - timedelta(seconds=10)).isoformat().replace("+00:00", "Z")
    fake.hashes["soc:blocklist"] = {
        "198.51.100.1": json.dumps({"client_ip": "198.51.100.1", "auto_contained": True, "expires_at": future}),
        "198.51.100.2": json.dumps({"client_ip": "198.51.100.2", "auto_contained": True, "expires_at": past}),
        "198.51.100.3": json.dumps({"client_ip": "198.51.100.3"}),
    }
    fake.zsets["soc:auto_contain_cb"] = {
        "a": now.timestamp(),
        "b": now.timestamp() - 10,
        "expired": now.timestamp() - 400,
    }

    bl = await soc_api.fetch_blocklist(fake)  # type: ignore[arg-type]
    ips = {item["client_ip"] for item in bl}
    assert ips == {"198.51.100.1", "198.51.100.3"}

    metrics = await soc_api.fetch_metrics(fake)  # type: ignore[arg-type]
    assert metrics["blocked_ips"] == 2
    assert metrics["auto_contain_cb_5m"] == 2
    assert metrics["auto_contain_cb_limit"] == soc_api.settings.auto_containment_max_per_5m
