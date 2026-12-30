import importlib
from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient

from config import Settings
from models import (
    ExtractedFeatures,
    RawLogEvent,
    SLMVerdict,
    SlidingWindowFeatures,
    Tier1Event,
)
from rag.retriever import ReadOnlyRAGRetriever
from tier1_filter import Tier1Filter
from validator import PolicyValidator


class _StubBlocklist:
    def __init__(self, blocked: set[str]) -> None:
        self.blocked = blocked

    async def is_blocked(self, client_ip: str) -> bool:
        return client_ip in self.blocked


def _load_target_app(tmp_path: Path):
    target_dir = str(Path("/app/target-api"))
    if target_dir not in sys.path:
        sys.path.insert(0, target_dir)
    import main as target_main
    import tarpit as target_tarpit

    importlib.reload(target_tarpit)
    importlib.reload(target_main)
    target_main.app.state.db_path = str(tmp_path / "p15_customers.db")
    target_main.app.state.redis_url = "redis://127.0.0.1:6399/0"
    target_main.app.state.log_stream_key = "soc:logs:p15"
    target_main.app.state.tarpit = target_tarpit.AdaptiveTarpit(
        enabled=True,
        base_delay_ms=30.0,
        max_delay_ms=120.0,
    )
    return target_main, target_tarpit


def test_opaque_errors_hide_sqlite_and_soc_internals(tmp_path: Path):
    target_main, _ = _load_target_app(tmp_path)
    with TestClient(target_main.app) as client:
        r_err = client.get(
            "/api/v1/customers",
            params={"id": "1'; DROP TABLE customers; --"},
            headers={"X-Forwarded-For": "198.51.100.51"},
        )
        assert r_err.status_code == 500
        body_lower = r_err.text.lower()
        assert "sqlite" not in body_lower
        assert "syntax" not in body_lower
        assert "database error" not in body_lower

        target_main.app.state.blocklist = _StubBlocklist({"198.51.100.52"})
        r_blk = client.get(
            "/api/v1/products",
            headers={"X-Forwarded-For": "198.51.100.52"},
        )
        assert r_blk.status_code == 403
        data = r_blk.json()
        assert "Blocked" in data["detail"]
        assert "mini-soc" not in data["detail"].lower()
        assert "client_ip" not in data


def test_canary_endpoints_return_realistic_codes_and_trigger_blue_core(tmp_path: Path):
    target_main, _ = _load_target_app(tmp_path)
    expected_codes = {
        "/api/v1/admin/export": 403,
        "/api/v1/debug/config": 404,
        "/api/v1/internal/backup": 404,
        "/api/v1/customers/999999": 404,
    }

    with TestClient(target_main.app) as client:
        for idx, (path, code) in enumerate(expected_codes.items()):
            resp = client.get(path, headers={"X-Forwarded-For": f"198.51.100.{60 + idx}"})
            assert resp.status_code == code
            assert "canary" not in resp.text.lower()
            assert "honeypot" not in resp.text.lower()

    # Tier 1 + RAG + PolicyValidator
    f = Tier1Filter(Settings())
    for idx, path in enumerate(expected_codes):
        ev = RawLogEvent(
            request_id=f"p15-canary-{idx}",
            timestamp="2026-12-27T14:30:00Z",
            client_ip=f"198.51.100.{70 + idx}",
            method="GET",
            endpoint=path,
            query_params="",
            headers={"user-agent": "Mozilla/5.0"},
            body_preview="",
            status_code=expected_codes[path],
            response_size_bytes=32,
        )
        t1 = f.evaluate(ev)
        assert t1 is not None
        assert f"canary_trap_hit:{path}" in t1.tier1_reasons

        _, cats = ReadOnlyRAGRetriever._build_sanitized_query_and_categories(t1)
        assert "recon" in cats

        val = PolicyValidator(["127.0.0.0/8", "::1/128", "10.0.0.0/24"])
        low_verdict = SLMVerdict(
            risk_score=10,
            is_malicious=False,
            attack_type="Benign",
            prompt_injection_detected=False,
            mitre_attack_id="",
            evidence="Normal 404",
            recommended_action="ALLOW",
            proposed_rule="",
        )
        out = val.validate(t1, low_verdict)
        assert out.validator_decision == "OVERRIDDEN_CANARY_TRAP"
        assert out.risk_score >= 90
        assert out.recommended_action == "BLOCK_IP"
        assert out.proposed_rule == f"deny 198.51.100.{70 + idx};"

    # Whitelisted IP hitting canary must still downgrade to REJECTED_TO_ALERT
    t1_wl = Tier1Event(
        request_id="p15-canary-wl",
        timestamp="2026-12-27T14:31:00Z",
        client_ip="127.0.0.1",
        method="GET",
        endpoint="/api/v1/admin/export",
        status_code=403,
        response_size_bytes=32,
        features=ExtractedFeatures(
            query_length=0,
            body_length=0,
            entropy=0.0,
            url_decode_depth=0,
            suspicious_tokens=[],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef></DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=1,
            req_count_5m=1,
            cumulative_pii_bytes_5m=0,
            error_4xx_ratio_5m=1.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=["canary_trap_hit:/api/v1/admin/export"],
    )
    out_wl = PolicyValidator(["127.0.0.0/8"]).validate(
        t1_wl,
        SLMVerdict(
            risk_score=10,
            is_malicious=False,
            attack_type="Benign",
            prompt_injection_detected=False,
            mitre_attack_id="",
            evidence="Normal",
            recommended_action="ALLOW",
            proposed_rule="",
        ),
    )
    assert out_wl.validator_decision == "REJECTED_TO_ALERT"
    assert out_wl.recommended_action == "ALERT_ONLY"
    assert out_wl.proposed_rule == ""


def test_adaptive_tarpit_unit_and_memory_bound():
    target_dir = str(Path("/app/target-api"))
    if target_dir not in sys.path:
        sys.path.insert(0, target_dir)
    import tarpit as target_tarpit

    tp = target_tarpit.AdaptiveTarpit(
        enabled=True,
        base_delay_ms=100.0,
        max_delay_ms=500.0,
        window_seconds=60.0,
        max_tracked_ips=3,
    )
    # Benign IP gets 0s delay
    assert tp.compute_delay_seconds("10.0.1.10", now=0.0) == 0.0

    # Two 401s do not strike yet; 3rd triggers strike (+1)
    assert tp.record_outcome("198.51.100.1", 401, now=1.0) == 0
    assert tp.record_outcome("198.51.100.1", 401, now=2.0) == 0
    assert tp.record_outcome("198.51.100.1", 401, now=3.0) == 1
    d1 = tp.compute_delay_seconds("198.51.100.1", now=3.0)
    assert 0.08 <= d1 <= 0.5

    # Canary adds +3 strikes and escalates delay capped at max_delay_ms
    assert tp.record_outcome("198.51.100.1", 403, is_canary=True, now=4.0) == 4
    d2 = tp.compute_delay_seconds("198.51.100.1", now=4.0)
    assert d2 >= d1 and d2 <= 0.5

    # Window expiry clears delay back to 0s
    assert tp.compute_delay_seconds("198.51.100.1", now=65.0) == 0.0

    # Memory cap evicts oldest tracked IPs
    for i in range(5):
        tp.record_outcome(f"198.51.100.{10 + i}", 500, now=10.0 + i)
    assert len(tp._strikes) <= 3


def test_adaptive_tarpit_middleware_delays_attacker_not_health_or_benign(tmp_path: Path):
    target_main, _ = _load_target_app(tmp_path)
    with TestClient(target_main.app) as client:
        # Hit canary to earn +3 strikes (base 30ms -> ~120ms capped)
        client.get("/api/v1/admin/export", headers={"X-Forwarded-For": "198.51.100.99"})

        # Next request from attacker is delayed
        t0 = time.monotonic()
        r_atk = client.get("/api/v1/products", headers={"X-Forwarded-For": "198.51.100.99"})
        atk_ms = (time.monotonic() - t0) * 1000.0
        assert r_atk.status_code == 200
        assert atk_ms >= 80.0

        # /health from same attacker is NEVER delayed
        t1 = time.monotonic()
        r_health = client.get("/health", headers={"X-Forwarded-For": "198.51.100.99"})
        health_ms = (time.monotonic() - t1) * 1000.0
        assert r_health.status_code == 200
        assert health_ms < 50.0

        # Benign IP is unaffected
        t2 = time.monotonic()
        r_ok = client.get("/api/v1/products", headers={"X-Forwarded-For": "10.0.1.50"})
        ok_ms = (time.monotonic() - t2) * 1000.0
        assert r_ok.status_code == 200
        assert ok_ms < 50.0
