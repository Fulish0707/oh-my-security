import importlib
import json
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import pytest

from config import Settings
from containment import AutoContainmentGuard
from models import RawLogEvent, SLMVerdict
from rag.retriever import ReadOnlyRAGRetriever
from tier1_filter import Tier1Filter
from validator import PolicyValidator


class _FakeSharedRedis:
    """In-memory async Redis stub supporting strings, hashes, and sorted sets."""

    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.strings: dict[str, int] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}

    def _check(self) -> None:
        if self.fail:
            raise RuntimeError("Redis unavailable")

    async def get(self, key: str) -> str | None:
        self._check()
        val = self.strings.get(key)
        return str(val) if val is not None else None

    async def incr(self, key: str) -> int:
        return await self.incrby(key, 1)

    async def incrby(self, key: str, amount: int) -> int:
        self._check()
        self.strings[key] = self.strings.get(key, 0) + amount
        return self.strings[key]

    async def expire(self, key: str, seconds: int) -> int:
        self._check()
        return 1

    async def hset(self, key: str, field: str, value: str) -> int:
        self._check()
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def zremrangebyscore(self, key: str, min_score, max_score: float) -> int:
        self._check()
        z = self.zsets.setdefault(key, {})
        drop = [m for m, s in z.items() if s <= max_score]
        for m in drop:
            del z[m]
        return len(drop)

    async def zcard(self, key: str) -> int:
        self._check()
        return len(self.zsets.get(key, {}))

    async def zadd(self, key: str, mapping: dict[str, float]) -> int:
        self._check()
        self.zsets.setdefault(key, {}).update(mapping)
        return len(mapping)

    async def aclose(self) -> None:
        pass


@pytest.mark.asyncio
async def test_tarpit_shares_strikes_across_replicas_and_fails_open():
    target_dir = str(Path("/app/target-api"))
    if target_dir not in sys.path:
        sys.path.insert(0, target_dir)
    import tarpit as target_tarpit

    shared_redis = _FakeSharedRedis()

    # Replica A records a canary hit
    tp_a = target_tarpit.AdaptiveTarpit(enabled=True, base_delay_ms=20.0, max_delay_ms=80.0)
    tp_a._client = shared_redis  # type: ignore[assignment]
    strikes = await tp_a.record_outcome_async("198.51.100.77", 403, is_canary=True)
    assert strikes >= 3

    # Replica B (fresh memory) sees strikes from shared Redis and applies delay
    tp_b = target_tarpit.AdaptiveTarpit(enabled=True, base_delay_ms=20.0, max_delay_ms=80.0)
    tp_b._client = shared_redis  # type: ignore[assignment]
    delay = await tp_b.maybe_delay("198.51.100.77")
    assert delay >= 0.05

    # When Redis fails, Fail-Open still records & serves locally without raising
    broken_redis = _FakeSharedRedis(fail=True)
    tp_c = target_tarpit.AdaptiveTarpit(enabled=True, base_delay_ms=10.0, max_delay_ms=40.0)
    tp_c._client = broken_redis  # type: ignore[assignment]
    assert await tp_c.record_outcome_async("198.51.100.88", 500) == 2
    assert await tp_c.maybe_delay("198.51.100.88") > 0.0


@pytest.mark.asyncio
async def test_auto_containment_circuit_breaker_shared_across_replicas():
    shared_redis = _FakeSharedRedis()
    validator = PolicyValidator(["127.0.0.0/8", "::1/128", "10.0.0.0/24"])

    guard_a = AutoContainmentGuard(enabled=True, ttl_seconds=300, max_per_5m=2)
    guard_b = AutoContainmentGuard(enabled=True, ttl_seconds=300, max_per_5m=2)

    low_verdict = SLMVerdict(
        risk_score=10,
        is_malicious=False,
        attack_type="Benign",
        prompt_injection_detected=False,
        mitre_attack_id="",
        evidence="Normal",
        recommended_action="ALLOW",
        proposed_rule="",
    )

    def _make_bola_event(idx: int):
        ev = RawLogEvent(
            request_id=f"p18-cb-{idx}",
            timestamp="2026-12-27T17:00:00Z",
            client_ip=f"198.51.100.{50 + idx}",
            method="GET",
            endpoint="/api/v1/customers/12",
            query_params="",
            headers={"user-agent": "Mozilla/5.0", "x-user-id": "customer-5", "x-authz-mismatch": "actor=5,target=12"},
            body_preview="",
            status_code=200,
            response_size_bytes=240,
        )
        t1 = Tier1Filter(Settings()).evaluate(ev)
        assert t1 is not None
        out = validator.validate(t1, low_verdict)
        return t1, out

    # Replica A performs 2 auto-blocks (reaches shared max_per_5m=2)
    t1_1, out_1 = _make_bola_event(1)
    t1_2, out_2 = _make_bola_event(2)
    assert await guard_a.maybe_contain(shared_redis, "soc:blocklist", t1_1, out_1, validator) is True
    assert await guard_a.maybe_contain(shared_redis, "soc:blocklist", t1_2, out_2, validator) is True

    # Replica B (fresh memory) sees open Redis circuit breaker and refuses 3rd block
    t1_3, out_3 = _make_bola_event(3)
    assert await guard_b.maybe_contain(shared_redis, "soc:blocklist", t1_3, out_3, validator) is False
    assert "198.51.100.53" not in shared_redis.hashes.get("soc:blocklist", {})


def test_bola_idor_end_to_end_target_to_validator(tmp_path: Path):
    target_dir = str(Path("/app/target-api"))
    if target_dir not in sys.path:
        sys.path.insert(0, target_dir)
    import main as target_main

    importlib.reload(target_main)
    target_main.app.state.db_path = str(tmp_path / "p18_customers.db")
    target_main.app.state.redis_url = "redis://127.0.0.1:6399/0"
    target_main.app.state.log_stream_key = "soc:logs:p18"

    captured_records: list[dict] = []

    class _CaptureShipper:
        async def start(self) -> None:
            pass

        async def stop(self) -> None:
            pass

        def enqueue_nowait(self, record: dict) -> None:
            captured_records.append(record)

    with TestClient(target_main.app) as client:
        target_main.app.state.shipper = _CaptureShipper()

        # Accessing OWN record must NOT emit x-authz-mismatch
        r_own = client.get(
            "/api/v1/customers/5",
            headers={"X-Forwarded-For": "10.0.1.70", "x-user-id": "customer-5"},
        )
        assert r_own.status_code == 200
        assert "x-authz-mismatch" not in captured_records[-1]["headers"]

        # Accessing ANOTHER customer's record emits x-authz-mismatch
        r_idor = client.get(
            "/api/v1/customers/12",
            headers={"X-Forwarded-For": "198.51.100.70", "x-user-id": "customer-5"},
        )
        assert r_idor.status_code == 200
        assert captured_records[-1]["headers"]["x-authz-mismatch"] == "actor=5,target=12"

    # Blue Core Tier 1 -> RAG -> Validator
    ev = RawLogEvent(**captured_records[-1])
    t1 = Tier1Filter(Settings()).evaluate(ev)
    assert t1 is not None
    assert "bola_idor_cross_account:actor=5,target=12" in t1.tier1_reasons
    assert t1.triage_priority == "P0"

    _, cats = ReadOnlyRAGRetriever._build_sanitized_query_and_categories(t1)
    assert "exfiltration" in cats and "auth_abuse" in cats

    val = PolicyValidator(["127.0.0.0/8", "::1/128", "10.0.0.0/24"])
    out = val.validate(
        t1,
        SLMVerdict(
            risk_score=10,
            is_malicious=False,
            attack_type="Benign",
            prompt_injection_detected=False,
            mitre_attack_id="",
            evidence="Normal 200 GET",
            recommended_action="ALLOW",
            proposed_rule="",
        ),
    )
    assert out.validator_decision == "OVERRIDDEN_DETERMINISTIC_EXPLOIT"
    assert out.mitre_attack_id == "T1078"
    assert out.risk_score >= 90
    assert out.recommended_action == "BLOCK_IP"
    assert json.loads(out.model_dump_json())["proposed_rule"] == "deny 198.51.100.70;"
