from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from fastapi import HTTPException
from fastapi.testclient import TestClient
import httpx
import pytest
from starlette.requests import Request

import api as soc_api
from config import Settings
from guard_app import create_guard_app
from guard_middleware import mask_body_preview
from ledger import IncidentLedger
from models import (
    ExtractedFeatures,
    RawLogEvent,
    SLMVerdict,
    SlidingWindowFeatures,
    Tier1Event,
)
from tier1_filter import Tier1Filter
from worker import SLMVerdictCache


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

    async def match(self, **kwargs):
        return None

    async def record_hit(self, rule_id: str) -> None:
        return None

    async def check(self, prefix: str, ip: str, rpm: int, burst=None):
        return (True, 0)

    async def is_canary(self, path: str) -> bool:
        return False

    async def maybe_delay(self, ip: str, path: str = "") -> float:
        return 0.0

    async def record_outcome_async(self, ip: str, status: int, is_canary: bool = False) -> None:
        return None

    def enqueue_nowait(self, record: dict) -> None:
        return None


def test_c1_default_guard_ignores_spoofed_xff_and_strips_internal_headers():
    seen_headers: dict[str, str] = {}

    class _BlockAll(_NoOp):
        async def is_blocked(self, ip: str) -> bool:
            return True

    app_blk = create_guard_app(
        upstream_url="http://upstream.test",
        upstream_transport=httpx.MockTransport(lambda req: httpx.Response(200)),
        whitelist_cidrs=["127.0.0.0/8", "10.0.0.0/8"],
    )
    app_blk.state.shipper = _NoOp()
    app_blk.state.allowlist = _NoOp()
    app_blk.state.blocklist = _BlockAll()
    app_blk.state.deception = _NoOp()
    app_blk.state.policies = _NoOp()
    app_blk.state.custom_rules = _NoOp()
    app_blk.state.rate_limiter = _NoOp()
    app_blk.state.canaries = _NoOp()
    app_blk.state.tarpit = _NoOp()

    # Default trusted_proxy_cidrs must be "" (never wildcard "*")
    assert app_blk.state.trusted_proxy_cidrs == ""

    with TestClient(app_blk, client=("203.0.113.55", 50000)) as tc:
        r = tc.get("/api/v1/items", headers={"X-Forwarded-For": "127.0.0.1"})
        assert r.status_code == 403

    # Verify inbound internal signal headers are stripped before upstream forwarding
    def _capture(request: httpx.Request) -> httpx.Response:
        seen_headers.update({k.lower(): v for k, v in request.headers.items()})
        return httpx.Response(200, json={"ok": True})

    app_fwd = create_guard_app(
        upstream_url="http://upstream.test",
        upstream_transport=httpx.MockTransport(_capture),
        whitelist_cidrs=[],
    )
    app_fwd.state.shipper = _NoOp()
    app_fwd.state.allowlist = _NoOp()
    app_fwd.state.blocklist = _NoOp()
    app_fwd.state.deception = _NoOp()
    app_fwd.state.policies = _NoOp()
    app_fwd.state.custom_rules = _NoOp()
    app_fwd.state.rate_limiter = _NoOp()
    app_fwd.state.canaries = _NoOp()
    app_fwd.state.tarpit = _NoOp()

    with TestClient(app_fwd, client=("203.0.113.66", 50000)) as tc:
        r = tc.get(
            "/api/v1/items",
            headers={
                "X-Canary-Hit": "/fake",
                "X-Authz-Mismatch": "1:2",
                "X-Route-Policy": "bypass",
                "X-Custom-Rule": "cr_1:allow",
                "X-Deception-Sandbox": "htk-fake",
                "X-Rate-Limit": "/:1",
            },
        )
        assert r.status_code == 200
    for forbidden in (
        "x-canary-hit",
        "x-authz-mismatch",
        "x-route-policy",
        "x-custom-rule",
        "x-deception-sandbox",
        "x-rate-limit",
    ):
        assert forbidden not in seen_headers


def test_c1_mask_body_preview_preserves_tail_payload_past_padding():
    padded = json.dumps({"pad": "A" * 6000, "q": "' UNION SELECT password FROM users--"}).encode(
        "utf-8"
    )
    preview = mask_body_preview(padded, max_bytes=4096)
    assert "...[TRUNCATED]..." in preview
    assert "UNION SELECT" in preview
    assert len(preview.encode("utf-8")) <= 4096


def test_c1_verdict_cache_refuses_benign_and_low_risk_verdicts():
    cache = SLMVerdictCache(ttl_seconds=60.0, maxsize=16)
    ev = Tier1Event(
        request_id="r1",
        timestamp="2026-12-31T10:00:00Z",
        client_ip="203.0.113.10",
        method="GET",
        endpoint="/api/v2/users/1",
        status_code=200,
        response_size_bytes=128,
        features=ExtractedFeatures(
            query_length=20,
            body_length=0,
            entropy=3.5,
            url_decode_depth=0,
            suspicious_tokens=["union_select"],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>x</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=1,
            req_count_5m=1,
            cumulative_pii_bytes_5m=128,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=["suspicious_tokens:union_select"],
        triage_priority="P1",
    )
    benign = SLMVerdict(
        risk_score=10,
        is_malicious=False,
        attack_type="Benign",
        prompt_injection_detected=False,
        mitre_attack_id="",
        evidence="safe",
        recommended_action="ALERT_ONLY",
        proposed_rule="",
    )
    cache.put(ev, benign)
    assert cache.get(ev) is None

    low_risk = benign.model_copy(update={"is_malicious": True, "risk_score": 50})
    cache.put(ev, low_risk)
    assert cache.get(ev) is None


def test_c1_rotating_x_user_id_cannot_evade_ip_windows():
    cfg = Settings()
    cfg.enable_semantic_pi_guard = False
    t1 = Tier1Filter(cfg)
    base = datetime(2026, 12, 31, 10, 0, 0, tzinfo=timezone.utc)

    hit_auth = None
    for i in range(cfg.auth_401_1m_threshold):
        ev = RawLogEvent(
            request_id=f"auth-{i}",
            timestamp=(base + timedelta(seconds=i)).isoformat().replace("+00:00", "Z"),
            client_ip="203.0.113.77",
            method="POST",
            endpoint="/api/v1/auth/login",
            query_params="",
            headers={"x-user-id": f"random-rot-{i}"},
            body_preview="",
            status_code=401,
            response_size_bytes=64,
        )
        res = t1.evaluate(ev)
        if res is not None:
            hit_auth = res
    assert hit_auth is not None
    assert any(r.startswith("auth_bruteforce_1m:") for r in hit_auth.tier1_reasons)


def test_c1_login_username_lockout_defeats_xff_rotation(tmp_path: Path):
    class _FakeRedis:
        async def get(self, key: str):
            return None

    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = _FakeRedis()
    soc_api.app.state.ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    soc_api._login_limiter._failures.clear()
    soc_api._login_user_limiter._failures.clear()
    try:
        client = TestClient(soc_api.app, client=("172.18.0.5", 50000))
        user = soc_api.settings.admin_username
        statuses: list[int] = []
        for i in range(16):
            r = client.post(
                "/api/auth/login",
                headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
                json={"username": user, "password": "wrong-password"},
            )
            statuses.append(r.status_code)
        assert statuses[:15] == [401] * 15
        assert statuses[15] == 429
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api._login_user_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def _make_request(headers: list[tuple[bytes, bytes]]) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/blocklist/approve",
            "headers": headers,
        }
    )


def test_c1_cookie_csrf_blocks_cross_site_fetch_and_foreign_referer():
    with pytest.raises(HTTPException) as exc1:
        soc_api._check_cookie_origin(
            _make_request([(b"sec-fetch-site", b"cross-site")])
        )
    assert exc1.value.status_code == 403

    with pytest.raises(HTTPException) as exc2:
        soc_api._check_cookie_origin(
            _make_request([(b"referer", b"https://evil.example/attack.html")])
        )
    assert exc2.value.status_code == 403

    # Allowed same-origin passes cleanly
    soc_api._check_cookie_origin(
        _make_request(
            [
                (b"sec-fetch-site", b"same-origin"),
                (b"referer", b"http://localhost:3000/access"),
            ]
        )
    )
