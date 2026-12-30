from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
import httpx
import pytest

import api as soc_api
from ledger import IncidentLedger
from metrics_exporter import render_prometheus_metrics
from models import (
    DecisionAdvice,
    ExtractedFeatures,
    SlidingWindowFeatures,
    Tier1Event,
    ValidatedAlert,
)
from siem import SIEMSink, format_cef, format_jsonl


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

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self.kv[key] = str(value)
        return True

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hlen(self, key: str) -> int:
        return len(self.hashes.get(key, {}))

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def xlen(self, key: str) -> int:
        return 120 if key == soc_api.settings.log_stream_key else 12 if key == soc_api.settings.tier1_stream_key else 0

    async def xpending(self, stream: str, group: str) -> dict[str, int]:
        return {"pending": 7}

    async def zcard(self, key: str) -> int:
        return 2

    async def zremrangebyscore(self, key: str, min_score, max_score) -> int:
        return 0


def _sample_event_and_alert() -> tuple[Tier1Event, ValidatedAlert]:
    ev = Tier1Event(
        request_id="siem-req-1",
        timestamp="2026-12-30T10:00:00Z",
        client_ip="203.0.113.44",
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=2048,
        features=ExtractedFeatures(
            query_length=32,
            body_length=0,
            entropy=4.1,
            url_decode_depth=0,
            suspicious_tokens=["union_select"],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>x</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=5,
            req_count_5m=5,
            cumulative_pii_bytes_5m=2048,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=["suspicious_tokens:union_select"],
        triage_priority="P0",
    )
    al = ValidatedAlert(
        request_id="siem-req-1",
        timestamp="2026-12-30T10:00:00Z",
        client_ip="203.0.113.44",
        endpoint="/api/v1/customers",
        risk_score=92,
        is_malicious=True,
        attack_type="SQL|Injection\\Test",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="union=select\nline2\\end",
        recommended_action="BLOCK_IP",
        proposed_rule="deny 203.0.113.44;",
        validator_decision="APPROVED",
        validator_reason="ok",
        advice=DecisionAdvice(
            verdict_tier="SAFE_TO_BLOCK",
            traffic_profile="PURE_ATTACKER",
            harm_level="CONFIRMED_HARM",
            headline="SQL injection attempt",
            impact="Database read risk",
            normal_user_likelihood="IMPOSSIBLE",
            recommended_step="Block IP",
            needs_attention=False,
            benign_count_5m=0,
            suspicious_count_5m=1,
        ),
    )
    return ev, al


def test_format_cef_escaping_and_format_jsonl_schema():
    ev, al = _sample_event_and_alert()
    cef = format_cef(ev, al, {"action": "BLOCK_IP", "ttl_seconds": 300})
    assert cef.startswith("CEF:0|oh-my-security|Mini-SOC|2.1.0|T1190|SQL\\|Injection\\\\Test|9|")
    assert "src=203.0.113.44" in cef
    assert "act=BLOCK_IP" in cef
    assert "msg=union\\=select line2\\\\end" in cef
    assert "\n" not in cef

    raw_json = format_jsonl(ev, al, {"action": "BLOCK_IP", "ttl_seconds": 300, "offense_count": 2})
    assert "\n" not in raw_json
    parsed = json.loads(raw_json)
    assert parsed["schema"] == "oh-my-security.siem.v1"
    assert parsed["mitre_attack_id"] == "T1190"
    assert parsed["harm_level"] == "CONFIRMED_HARM"
    assert parsed["action"] == "BLOCK_IP"
    assert parsed["offense_count"] == 2


@pytest.mark.asyncio
async def test_siem_sink_http_hot_reload_ssrf_and_rotating_file(tmp_path: Path):
    received: list[tuple[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        received.append((req.headers.get("content-type", ""), req.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    r = _FakeRedis()
    r.hashes["soc:settings"] = {
        "siem_sink_url": "https://siem.public.example/ingest",
        "siem_format": "cef",
    }
    log_file = tmp_path / "siem.log"
    sink = SIEMSink(
        sink_url="",
        siem_format="jsonl",
        file_path=str(log_file),
        settings_cache_ttl=0.0,
        transport=httpx.MockTransport(handler),
    )
    ev, al = _sample_event_and_alert()
    try:
        ok = await sink.emit(ev, al, {"action": "BLOCK_IP", "ttl_seconds": 300}, redis_client=r)
        assert ok is True
        assert len(received) == 1
        assert "text/plain" in received[0][0]
        assert received[0][1].startswith("CEF:0|oh-my-security|")
        assert log_file.exists()
        assert "CEF:0|oh-my-security|" in log_file.read_text(encoding="utf-8")

        # SSRF guard blocks private loopback sink URL without failing/crashing
        r.hashes["soc:settings"]["siem_sink_url"] = "http://127.0.0.1:9999/ingest"
        ok_ssrf = await sink.emit(ev, al, {"action": "BLOCK_IP"}, redis_client=r)
        assert ok_ssrf is True  # local file still wrote fail-open
        assert len(received) == 1  # HTTP call was blocked
    finally:
        await sink.aclose()


def test_prometheus_metrics_endpoint_auth_and_siem_settings_api(tmp_path: Path, monkeypatch):
    r = _FakeRedis()
    r.hashes[soc_api.settings.telemetry_key] = {
        "slm_last_latency_ms": "1842.5",
        "slm_warmup_fallbacks_total": "3",
    }
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    ledger.record(
        {
            "request_id": "m1",
            "client_ip": "198.51.100.1",
            "action": "BLOCK_IP",
            "ttl_seconds": 300,
            "offense_count": 1,
            "risk_score": 95,
            "mitre_attack_id": "T1190",
            "attack_type": "SQLi",
            "reason": "test",
            "autopilot_mode": "guarded_auto",
        }
    )

    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    prev_transport = getattr(soc_api.app.state, "webhook_test_transport", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger

    delivered: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        delivered.append(req.content.decode("utf-8"))
        return httpx.Response(200, json={"ok": True})

    soc_api.app.state.webhook_test_transport = httpx.MockTransport(handler)

    async def _all_up(_url: str) -> bool:
        return True

    monkeypatch.setattr(soc_api, "_probe_http_ok", _all_up)
    try:
        client = TestClient(soc_api.app)
        admin_hdr = {"X-API-Key": soc_api.settings.soc_api_key}

        # /metrics requires auth
        assert client.get("/metrics").status_code == 401

        # Create a scoped viewer token and confirm it can scrape /metrics
        tok_resp = client.post(
            "/api/auth/tokens",
            headers=admin_hdr,
            json={"name": "prom-scraper", "role": "viewer"},
        )
        assert tok_resp.status_code == 200
        viewer_hdr = {"X-API-Key": tok_resp.json()["token"]}

        m_resp = client.get("/metrics", headers=viewer_hdr)
        assert m_resp.status_code == 200
        assert "text/plain" in m_resp.headers["content-type"]
        body = m_resp.text
        assert "ohmysec_logs_total 120" in body
        assert "ohmysec_noise_cut_ratio 0.9" in body
        assert "ohmysec_consumer_group_pending 7" in body
        assert "ohmysec_slm_latency_ms_last 1842.5" in body
        assert "ohmysec_slm_warmup_fallbacks_total 3" in body
        assert 'ohmysec_component_up{component="redis"} 1' in body
        assert 'ohmysec_ledger_actions_total{action="BLOCK_IP"} 1' in body

        # /api/health/stack exposes consumer_pending & slm_last_latency_ms
        health = client.get("/api/health/stack", headers=viewer_hdr).json()
        assert health["consumer_pending"] == 7
        assert health["slm_last_latency_ms"] == 1842.5

        # Reject private SIEM URL via SSRF validator
        bad_siem = client.put(
            "/api/settings",
            headers=admin_hdr,
            json={"siem_sink_url": "http://127.0.0.1:8080/ingest"},
        )
        assert bad_siem.status_code == 400

        # Save valid SIEM settings + format
        saved = client.put(
            "/api/settings",
            headers=admin_hdr,
            json={"siem_sink_url": "https://siem.public.example/events", "siem_format": "cef"},
        )
        assert saved.status_code == 200
        assert saved.json()["siem_sink_url_configured"] is True
        assert saved.json()["siem_format"] == "cef"
        assert "siem_sink_url" not in saved.json()

        # Viewer cannot trigger /api/settings/siem/test
        assert client.post("/api/settings/siem/test", headers=viewer_hdr).status_code == 403

        # Admin test delivers CEF line
        t_resp = client.post("/api/settings/siem/test", headers=admin_hdr)
        assert t_resp.status_code == 200
        assert t_resp.json()["ok"] is True
        assert delivered[0].startswith("CEF:0|oh-my-security|")
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger
        soc_api.app.state.webhook_test_transport = prev_transport


def test_metrics_exporter_label_escaping_and_grafana_json_valid():
    text = render_prometheus_metrics(
        {"ledger_summary": {'BLOCK "QUOTE"\nLINE\\X': 4, "total": 4}}
    )
    assert 'ohmysec_ledger_actions_total{action="BLOCK \\"QUOTE\\"\\nLINE\\\\X"} 4' in text

    dash_path = Path(__file__).resolve().parent.parent / "deploy" / "grafana-dashboard.json"
    dash = json.loads(dash_path.read_text(encoding="utf-8"))
    assert dash["title"] == "oh-my-security Overview"
    exprs = [t["expr"] for p in dash["panels"] for t in p.get("targets", [])]
    assert "ohmysec_posture_score" in exprs
    assert "ohmysec_consumer_group_pending" in exprs
    assert "ohmysec_slm_latency_ms_last" in exprs
