from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest
from starlette.websockets import WebSocketDisconnect

import api as soc_api
from auth import LoginRateLimiter, hash_password, verify_password
from config import Settings
from containment import AutoContainmentGuard
from guard_app import create_guard_app
from guard_middleware import (
    AdaptiveTarpit,
    AsyncRedisLogShipper,
    FailOpenAllowlistStore,
    FailOpenBlocklist,
    FailOpenCanaryStore,
    FailOpenDeceptionStore,
    FailOpenPolicyStore,
    is_trusted_proxy,
    normalize_and_validate_path,
)
from ledger import IncidentLedger
from models import (
    DecisionAdvice,
    ExtractedFeatures,
    RawLogEvent,
    SLMVerdict,
    SlidingWindowFeatures,
    Tier1Event,
    ValidatedAlert,
)
from notifier import WebhookNotifier
from tier1_filter import SlidingWindowTracker, Tier1Filter
from url_safety import validate_webhook_url
from validator import PolicyValidator


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.shipped: list[dict[str, Any]] = []

    async def ping(self) -> bool:
        return True

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def set(self, key: str, value: str) -> bool:
        self.kv[key] = str(value)
        return True

    async def delete(self, *keys: str) -> int:
        removed = 0
        for k in keys:
            for store in (self.kv, self.hashes, self.sets, self.streams):
                if k in store:
                    del store[k]
                    removed += 1
        return removed

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hdel(self, key: str, field: str) -> int:
        return 1 if self.hashes.get(key, {}).pop(field, None) is not None else 0

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def sadd(self, key: str, *members: str) -> int:
        s = self.sets.setdefault(key, set())
        before = len(s)
        for m in members:
            s.add(m)
        return len(s) - before

    async def srem(self, key: str, *members: str) -> int:
        s = self.sets.setdefault(key, set())
        removed = 0
        for m in members:
            if m in s:
                s.remove(m)
                removed += 1
        return removed

    async def sismember(self, key: str, member: str) -> bool:
        return member in self.sets.get(key, set())

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def xlen(self, key: str) -> int:
        return len(self.streams.get(key, []))

    async def xrevrange(self, key: str, count: int = 50) -> list[tuple[str, dict[str, str]]]:
        return list(reversed(self.streams.get(key, [])))[:count]

    async def xadd(self, stream_key: str, fields: dict[str, str], **_kwargs: Any) -> str:
        self.shipped.append(json.loads(fields["payload"]))
        self.streams.setdefault(stream_key, []).append(("1-0", fields))
        return "1-0"

    async def zremrangebyscore(self, key: str, _min: Any, max_score: float) -> int:
        z = self.zsets.setdefault(key, {})
        drop = [m for m, s in z.items() if s <= float(max_score)]
        for m in drop:
            del z[m]
        return len(drop)

    async def zcard(self, key: str) -> int:
        return len(self.zsets.get(key, {}))

    async def zadd(self, key: str, mapping: dict[str, float]) -> int:
        self.zsets.setdefault(key, {}).update(mapping)
        return len(mapping)

    async def expire(self, _key: str, _ttl: int) -> bool:
        return True

    async def incr(self, key: str) -> int:
        val = int(self.kv.get(key, "0")) + 1
        self.kv[key] = str(val)
        return val

    async def incrby(self, key: str, amount: int) -> int:
        val = int(self.kv.get(key, "0")) + amount
        self.kv[key] = str(val)
        return val

    async def aclose(self) -> None:
        return None


def _attach_proxy_fakes(app: Any, fake_redis: _FakeRedis) -> AsyncRedisLogShipper:
    shipper = AsyncRedisLogShipper("redis://unused:6379/0")
    shipper._client = fake_redis
    allowlist = FailOpenAllowlistStore("redis://unused:6379/0", cache_ttl_seconds=0.0)
    allowlist._client = fake_redis
    blocklist = FailOpenBlocklist("redis://unused:6379/0", cache_ttl_seconds=0.0)
    blocklist._client = fake_redis
    deception = FailOpenDeceptionStore("redis://unused:6379/0")
    deception._client = fake_redis
    policies = FailOpenPolicyStore("redis://unused:6379/0", cache_ttl_seconds=0.0)
    policies._client = fake_redis
    canaries = FailOpenCanaryStore(
        "redis://unused:6379/0",
        base_paths=app.state.canary_paths,
        cache_ttl_seconds=0.0,
    )
    canaries._client = fake_redis
    tarpit = AdaptiveTarpit(enabled=False)

    app.state.shipper = shipper
    app.state.allowlist = allowlist
    app.state.blocklist = blocklist
    app.state.deception = deception
    app.state.policies = policies
    app.state.canaries = canaries
    app.state.tarpit = tarpit
    return shipper


def _make_features(suspicious_tokens: list[str] | None = None) -> ExtractedFeatures:
    return ExtractedFeatures(
        query_length=10,
        body_length=0,
        entropy=3.0,
        suspicious_tokens=suspicious_tokens or [],
        url_decode_depth=0,
        delimiter_tag="test",
        isolated_payload="",
    )


def _make_window(benign_5m: int = 0, susp_5m: int = 0) -> SlidingWindowFeatures:
    return SlidingWindowFeatures(
        req_count_1m=1,
        req_count_5m=1,
        cumulative_pii_bytes_5m=0,
        error_4xx_ratio_5m=0.0,
        unique_offsets_5m=0,
        benign_count_5m=benign_5m,
        suspicious_count_5m=susp_5m,
    )


def _drain_shipper(shipper: AsyncRedisLogShipper, fake_redis: _FakeRedis) -> list[dict[str, Any]]:
    queued: list[dict[str, Any]] = []
    while not shipper._queue.empty():
        queued.append(shipper._queue.get_nowait())
        shipper._queue.task_done()
    return list(fake_redis.shipped) + queued


# ---------------------------------------------------------------------------
# F-01: Read-endpoint & WebSocket authentication + Origin check
# ---------------------------------------------------------------------------
def test_f01_read_endpoints_and_websocket_require_auth(tmp_path, monkeypatch):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger

    async def _all_up(_url: str) -> bool:
        return True

    monkeypatch.setattr(soc_api, "_probe_http_ok", _all_up)
    monkeypatch.setattr(soc_api.settings, "viewer_username", "auditor")
    monkeypatch.setattr(soc_api.settings, "viewer_password", "viewer-pass-123")
    monkeypatch.setattr(soc_api.settings, "viewer_password_hash", "")
    try:
        client = TestClient(soc_api.app)
        read_gets = [
            "/api/metrics",
            "/api/alerts",
            "/api/blocklist",
            "/api/ledger",
            "/api/autopilot",
            "/api/allowlist",
            "/api/deceive",
            "/api/policies",
            "/api/settings",
            "/api/health/stack",
            "/api/reports/summary",
            "/api/reports/export?format=csv",
            "/api/canaries",
        ]
        # Unauthenticated -> 401 on all 14 read/simulate endpoints
        for ep in read_gets:
            assert client.get(ep).status_code == 401, f"Expected 401 for unauth GET {ep}"
        assert (
            client.post(
                "/api/access/simulate",
                json={"client_ip": "198.51.100.1", "path": "/api/v1/customers"},
            ).status_code
            == 401
        )

        # /health and /api/auth/me remain accessible
        assert client.get("/health").status_code == 200
        assert client.get("/api/auth/me").status_code == 200

        # WebSocket rejects unauthenticated and bad Origin with 1008
        with pytest.raises(WebSocketDisconnect) as exc_unauth:
            with client.websocket_connect("/ws/events"):
                pass
        assert exc_unauth.value.code == 1008

        with pytest.raises(WebSocketDisconnect) as exc_origin:
            with client.websocket_connect(
                "/ws/events",
                headers={
                    "X-API-Key": soc_api.settings.soc_api_key,
                    "Origin": "https://evil.example",
                },
            ):
                pass
        assert exc_origin.value.code == 1008

        # WebSocket succeeds with API key + allowed Origin
        with client.websocket_connect(
            "/ws/events",
            headers={
                "X-API-Key": soc_api.settings.soc_api_key,
                "Origin": "http://localhost:3000",
            },
        ) as ws:
            snap = ws.receive_json()
            assert snap["type"] == "snapshot"

        # Viewer session can read all 14 endpoints
        login = client.post(
            "/api/auth/login",
            json={"username": "auditor", "password": "viewer-pass-123"},
        )
        assert login.status_code == 200
        for ep in read_gets:
            assert client.get(ep).status_code == 200, f"Viewer should read {ep}"
        assert (
            client.post(
                "/api/access/simulate",
                json={"client_ip": "198.51.100.1", "path": "/api/v1/customers"},
            ).status_code
            == 200
        )
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


# ---------------------------------------------------------------------------
# F-02: Deterministic exploits never trigger MIXED_TRAFFIC auto-rollback
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_f02_deterministic_exploits_do_not_trigger_mixed_traffic_rollback():
    r = _FakeRedis()
    validator = PolicyValidator(["127.0.0.0/8"])
    guard = AutoContainmentGuard(
        autopilot_mode="guarded_auto",
        auto_rollback_mixed_threshold=3,
    )

    for idx in range(5):
        ip = f"198.51.100.{10 + idx}"
        ev = Tier1Event(
            request_id=f"sqli-{idx}",
            timestamp="2026-12-29T12:00:00Z",
            client_ip=ip,
            method="GET",
            endpoint="/api/v1/customers",
            status_code=200,
            response_size_bytes=512,
            features=_make_features(["union_select"]),
            window=_make_window(benign_5m=30, susp_5m=1),
            prompt_injection_detected=False,
            tier1_reasons=["suspicious_tokens:union_select"],
            triage_priority="P0",
        )
        alert = ValidatedAlert(
            request_id=ev.request_id,
            timestamp=ev.timestamp,
            client_ip=ip,
            endpoint=ev.endpoint,
            risk_score=95,
            is_malicious=True,
            attack_type="SQL Injection",
            prompt_injection_detected=False,
            mitre_attack_id="T1190",
            evidence="UNION SELECT",
            recommended_action="BLOCK_IP",
            proposed_rule=f"deny {ip};",
            validator_decision="APPROVED",
            validator_reason="ok",
            triage_priority="P0",
            advice=DecisionAdvice(
                verdict_tier="NEEDS_REVIEW",
                traffic_profile="MIXED_TRAFFIC",
                harm_level="CONFIRMED_HARM",
                headline="SQLi",
                impact="Data theft",
                normal_user_likelihood="UNLIKELY",
                recommended_step="Review",
                needs_attention=True,
                benign_count_5m=30,
                suspicious_count_5m=1,
            ),
        )
        res = await guard.maybe_respond(r, "soc:blocklist", ev, alert, validator)
        assert res["action"] == "BLOCK_IP"
        assert res["reason"] == "AUTO_CONTAINED"

    # Autopilot must NOT have rolled back to observe
    assert guard.autopilot_mode == "guarded_auto"
    assert r.kv.get("soc:autopilot_mode") != "observe"


# ---------------------------------------------------------------------------
# F-03: Path canonicalization, traversal rejection, segment-boundary & case-insensitive canary
# ---------------------------------------------------------------------------
def test_f03_path_smuggling_and_segment_boundary_matching():
    upstream_paths: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        upstream_paths.append(req.url.path)
        return httpx.Response(200, json={"ok": True})

    fake_redis = _FakeRedis()
    fake_redis.hashes["soc:route_policies"] = {
        "/api/admin": json.dumps({"path_prefix": "/api/admin", "mode": "bypass"}),
    }
    fake_redis.hashes["soc:blocklist"] = {
        "203.0.113.50": json.dumps({"client_ip": "203.0.113.50"}),
    }
    fake_redis.sets["soc:canary_paths"] = {"/.env"}

    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
        trusted_proxy_cidrs="*",
    )
    _attach_proxy_fakes(app, fake_redis)

    # Unit-level traversal & encoded-slash checks (httpx client normalizes literal '..' pre-send)
    assert normalize_and_validate_path("/api/v1/../../etc/passwd") is None
    assert normalize_and_validate_path("/api/v1/%2e%2e/secret") is None
    assert normalize_and_validate_path("/api/v1/customers%2fadmin") is None
    assert normalize_and_validate_path("/api/v1/customers%5cadmin") is None

    with TestClient(app) as client:
        # Encoded traversal & encoded slashes -> 400 over ASGI
        assert client.get("/api/v1/%2e%2e/secret").status_code == 400
        assert client.get("/api/v1/customers%2fadmin").status_code == 400
        assert client.get("/api/v1/customers%5cadmin").status_code == 400

        # Segment-boundary policy: /api/admin bypasses, /api/admin2 does NOT bypass (blocked IP -> 403)
        assert (
            client.get("/api/admin/users", headers={"X-Forwarded-For": "203.0.113.50"}).status_code
            == 200
        )
        assert (
            client.get("/api/admin2/users", headers={"X-Forwarded-For": "203.0.113.50"}).status_code
            == 403
        )

        # Case-insensitive & slash-normalized canary matching
        r_can1 = client.get("/.ENV/", headers={"X-Forwarded-For": "198.51.100.5"})
        assert r_can1.status_code == 404
        r_can2 = client.get("/api/./v1//ADMIN/EXPORT/", headers={"X-Forwarded-For": "198.51.100.6"})
        assert r_can2.status_code == 403

        # Percent-encoded ASCII canary & policy smuggling must be canonicalized before matching
        r_can3 = client.get("/%61pi/v1/admin/export", headers={"X-Forwarded-For": "198.51.100.8"})
        assert r_can3.status_code == 403
        r_can4 = client.get("/%2eenv", headers={"X-Forwarded-For": "198.51.100.9"})
        assert r_can4.status_code == 404
        r_pol_enc = client.get("/%61pi/admin2/users", headers={"X-Forwarded-For": "203.0.113.50"})
        assert r_pol_enc.status_code == 403

        # Collapsed slashes forwarded cleanly
        r_ok = client.get("/api//v1/./products/", headers={"X-Forwarded-For": "198.51.100.7"})
        assert r_ok.status_code == 200

    assert upstream_paths == ["/api/admin/users", "/api/v1/products"]


# ---------------------------------------------------------------------------
# F-04: SSRF protection for webhook URLs
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_f04_ssrf_webhook_validation_and_enforcement(tmp_path):
    blocked_urls = [
        "http://127.0.0.1:8001/api/metrics",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/health",
        "http://[::ffff:127.0.0.1]/secret",
        "http://10.0.0.5/hook",
        "http://192.168.1.10/hook",
        "http://100.64.0.1/hook",
        "http://100.100.100.200/latest/meta-data/",
        "http://127.1/hook",
        "http://2130706433/hook",
        "http://0x7f000001/hook",
        "http://0177.0.0.1/hook",
        "http://redis:6379/",
        "http://llama-server:8080/v1/chat",
        "http://localhost:8001/",
        "ftp://hooks.example.com/alert",
    ]
    for bad in blocked_urls:
        with pytest.raises(ValueError):
            validate_webhook_url(bad, resolve_dns=False)

    # Explicitly allowlisted private CIDR passes (including IPv4-mapped IPv6 CIDR)
    assert (
        validate_webhook_url(
            "http://10.20.30.40/hook",
            allow_private_cidrs=["10.20.30.0/24"],
            resolve_dns=False,
        )
        == "http://10.20.30.40/hook"
    )
    assert (
        validate_webhook_url(
            "http://10.20.30.40/hook",
            allow_private_cidrs=["::ffff:10.20.30.0/120"],
            resolve_dns=False,
        )
        == "http://10.20.30.40/hook"
    )

    # API endpoints reject SSRF targets with 400
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)
        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}
        assert (
            client.put(
                "/api/settings",
                headers=hdrs,
                json={"webhook_url": "http://169.254.169.254/latest/meta-data/"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/settings/webhook/test",
                headers=hdrs,
                json={"webhook_url": "http://redis:6379/"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/reports/digest/send",
                headers=hdrs,
                json={"webhook_url": "http://127.0.0.1:8001/health"},
            ).status_code
            == 400
        )
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger

    # WebhookNotifier blocks SSRF target cleanly (fail-open returns False)
    called = 0

    def _handler(_req: httpx.Request) -> httpx.Response:
        nonlocal called
        called += 1
        return httpx.Response(200)

    notifier = WebhookNotifier(
        webhook_url="http://169.254.169.254/latest/meta-data/",
        transport=httpx.MockTransport(_handler),
    )
    ev = Tier1Event(
        request_id="ssrf-1",
        timestamp="2026-12-29T12:00:00Z",
        client_ip="127.0.0.1",
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=100,
        features=_make_features(),
        window=_make_window(),
        prompt_injection_detected=False,
        tier1_reasons=["suspicious_tokens:union_select"],
    )
    al = ValidatedAlert(
        request_id="ssrf-1",
        timestamp=ev.timestamp,
        client_ip="127.0.0.1",
        endpoint=ev.endpoint,
        risk_score=95,
        is_malicious=True,
        attack_type="SQLi",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="test",
        recommended_action="ALERT_ONLY",
        proposed_rule="",
        validator_decision="REJECTED_TO_ALERT",
        validator_reason="INTERNAL_COMPROMISE_OR_SPOOFING",
    )
    sent = await notifier.maybe_notify(ev, al, {"action": "NONE"})
    assert sent is False
    assert called == 0
    await notifier.aclose()


# ---------------------------------------------------------------------------
# F-05 & F-15: XFF injection defense, right-to-left parsing & IPv6 ip6tables
# ---------------------------------------------------------------------------
def test_f05_f15_xff_validation_and_ipv6_rules(tmp_path):
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    fake_redis = _FakeRedis()
    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
        trusted_proxy_cidrs="*",
    )
    shipper = _attach_proxy_fakes(app, fake_redis)

    with TestClient(app) as client:
        # Injected non-IP XFF must NOT be accepted as client_ip
        r = client.get("/api/ping", headers={"X-Forwarded-For": "1.2.3.4; allow all;"})
        assert r.status_code == 200

    logs = _drain_shipper(shipper, fake_redis)
    assert len(logs) == 1
    assert ";" not in logs[0]["client_ip"]

    # Right-to-left multi-hop XFF skips trusted proxy hops & unwraps IPv4-mapped trusted CIDRs
    assert is_trusted_proxy("10.0.0.5", "::ffff:10.0.0.0/104") is True
    fake_redis_rtl = _FakeRedis()
    app_rtl = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
        trusted_proxy_cidrs="127.0.0.0/8,10.0.0.0/8",
    )
    shipper_rtl = _attach_proxy_fakes(app_rtl, fake_redis_rtl)
    with TestClient(app_rtl) as client_rtl:
        # TestClient peer is "testclient" (not an IP), so test via ASGI scope client=("10.0.0.2", 1234)
        pass
    from guard_app import _resolve_client_ip
    from starlette.requests import Request as StarletteRequest

    fake_req = StarletteRequest(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/ping",
            "client": ("10.0.0.2", 12345),
            "headers": [(b"x-forwarded-for", b"1.1.1.1, 198.51.100.42, 10.0.0.5")],
        }
    )
    assert _resolve_client_ip(fake_req, "10.0.0.0/8") == "198.51.100.42"
    _drain_shipper(shipper_rtl, fake_redis_rtl)

    # PolicyValidator must refuse to generate deny rule for non-IP client_ip
    validator = PolicyValidator(["127.0.0.0/8"])
    bad_ev = Tier1Event(
        request_id="bad-ip-1",
        timestamp="2026-12-29T12:00:00Z",
        client_ip="1.2.3.4; allow all;",
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=100,
        features=_make_features(["union_select"]),
        window=_make_window(),
        prompt_injection_detected=False,
        tier1_reasons=["suspicious_tokens:union_select"],
    )
    verdict = SLMVerdict(
        risk_score=95,
        is_malicious=True,
        attack_type="SQLi",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="sqli",
        recommended_action="BLOCK_IP",
        proposed_rule="deny 1.2.3.4; allow all;;",
    )
    validated = validator.validate(bad_ev, verdict)
    assert validated.recommended_action == "ALERT_ONLY"
    assert validated.proposed_rule == ""
    assert validated.validator_decision == "REJECTED_TO_ALERT"
    assert "Invalid client_ip" in validated.validator_reason

    # IPv6 blocklist rule emits ip6tables (F-15)
    r_api = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r_api
    soc_api.app.state.ledger = ledger
    try:
        api_client = TestClient(soc_api.app)
        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}
        res = api_client.post(
            "/api/blocklist/approve",
            headers=hdrs,
            json={"client_ip": "2001:db8::42"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["iptables_rule"] == "ip6tables -A INPUT -s 2001:db8::42 -j DROP"
        assert body["nginx_rule"] == "deny 2001:db8::42;"
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


# ---------------------------------------------------------------------------
# F-06: Bounded LoginRateLimiter & change-password rate limiting
# ---------------------------------------------------------------------------
def test_f06_login_rate_limiter_lru_bound_and_change_password_lockout(tmp_path):
    limiter = LoginRateLimiter(max_attempts=3, window_seconds=300.0, max_keys=16)
    for i in range(40):
        limiter.record_failure(f"198.51.100.{i}:admin", now=1000.0 + i)
    assert len(limiter._failures) == 16
    assert "198.51.100.0:admin" not in limiter._failures
    assert "198.51.100.39:admin" in limiter._failures

    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    soc_api._login_limiter._failures.clear()
    try:
        client = TestClient(soc_api.app)
        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}
        for _ in range(5):
            resp = client.post(
                "/api/auth/change-password",
                headers=hdrs,
                json={"current_password": "wrong", "new_password": "new-password-123"},
            )
            assert resp.status_code == 401
        locked = client.post(
            "/api/auth/change-password",
            headers=hdrs,
            json={"current_password": "wrong", "new_password": "new-password-123"},
        )
        assert locked.status_code == 429
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


# ---------------------------------------------------------------------------
# F-07: IPv4-mapped IPv6 CIDR unwrapping & prefix-length floors
# ---------------------------------------------------------------------------
def test_f07_ipv4_mapped_cidr_unwrap_and_prefix_floors(tmp_path):
    validator = PolicyValidator(["127.0.0.0/8", "10.0.0.0/24"])
    assert validator.is_network_whitelisted("::ffff:127.0.0.0/120") is True
    assert validator.is_network_whitelisted("::ffff:10.0.0.0/120") is True
    assert validator.is_network_whitelisted("::ffff:203.0.113.0/120") is False

    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)
        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}
        # IPv4-mapped whitelist CIDR rejected
        assert (
            client.post(
                "/api/blocklist/approve",
                headers=hdrs,
                json={"client_ip": "::ffff:10.0.0.0/120"},
            ).status_code
            == 400
        )
        # Overbroad CIDRs rejected (/8 IPv4, /32 IPv6)
        assert (
            client.post(
                "/api/blocklist/approve",
                headers=hdrs,
                json={"client_ip": "198.0.0.0/8"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/allowlist",
                headers=hdrs,
                json={"client_ip": "2001:db8::/32"},
            ).status_code
            == 400
        )
        # Valid /16 IPv4 and /48 IPv6 accepted
        assert (
            client.post(
                "/api/blocklist/approve",
                headers=hdrs,
                json={"client_ip": "198.51.0.0/16"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/allowlist",
                headers=hdrs,
                json={"client_ip": "2001:db8:abcd::/48"},
            ).status_code
            == 200
        )
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


# ---------------------------------------------------------------------------
# F-08 & F-09: Fail-closed malformed hash, CSPRNG salt, strict cookie & CSRF Origin check
# ---------------------------------------------------------------------------
def test_f08_f09_auth_fail_closed_and_cookie_csrf(tmp_path):
    # F-08: Malformed non-empty hash must fail closed (never fall back to plain_password)
    assert verify_password("aegis-admin", "aegis-admin", password_hash="corrupt-hash") is False
    assert verify_password("aegis-admin", "aegis-admin", password_hash="sha256$1$aa$bb") is False

    # F-09: CSPRNG salt differs across consecutive calls
    h1 = hash_password("same-secret")
    h2 = hash_password("same-secret")
    assert h1.split("$")[2] != h2.split("$")[2]

    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    soc_api._login_limiter._failures.clear()
    try:
        client = TestClient(soc_api.app, base_url="https://testserver")
        login = client.post(
            "/api/auth/login",
            headers={"X-Forwarded-Proto": "https"},
            json={"username": soc_api.settings.admin_username, "password": soc_api.settings.admin_password},
        )
        assert login.status_code == 200
        set_cookie = login.headers.get("set-cookie", "").lower()
        assert "samesite=strict" in set_cookie
        assert "secure" in set_cookie

        # Cookie-authenticated mutation with evil Origin -> 403
        evil = client.post(
            "/api/autopilot",
            headers={"Origin": "https://evil.example"},
            json={"mode": "observe"},
        )
        assert evil.status_code == 403

        # Allowed Origin succeeds
        ok = client.post(
            "/api/autopilot",
            headers={"Origin": "http://localhost:3000"},
            json={"mode": "observe"},
        )
        assert ok.status_code == 200
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


# ---------------------------------------------------------------------------
# F-10: Custom canary propagation to Tier1Filter & untrusted header stripping
# ---------------------------------------------------------------------------
def test_f10_custom_canary_propagates_to_tier1_and_strips_spoofed_header():
    seen_headers: list[dict[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(req.headers))
        return httpx.Response(200, json={"ok": True})

    fake_redis = _FakeRedis()
    fake_redis.sets["soc:canary_paths"] = {"/secret-backup.sql"}
    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
    )
    shipper = _attach_proxy_fakes(app, fake_redis)

    with TestClient(app) as client:
        # 1. Spoofed x-canary-hit on normal route is stripped
        r1 = client.get(
            "/api/v1/products",
            headers={"X-Forwarded-For": "198.51.100.31", "X-Canary-Hit": "/.env"},
        )
        assert r1.status_code == 200
        assert "x-canary-hit" not in seen_headers[0]

        # 2. Real custom canary hit sets x-canary-hit in shipped log
        r2 = client.get(
            "/secret-backup.sql",
            headers={"X-Forwarded-For": "198.51.100.32"},
        )
        assert r2.status_code == 404

    logs = _drain_shipper(shipper, fake_redis)
    t1 = Tier1Filter(Settings())
    ev1 = t1.evaluate(RawLogEvent.model_validate(logs[0]))
    assert ev1 is None  # spoofed header did not trigger canary

    ev2 = t1.evaluate(RawLogEvent.model_validate(logs[1]))
    assert ev2 is not None
    assert any(r.startswith("canary_trap_hit:") for r in ev2.tier1_reasons)


# ---------------------------------------------------------------------------
# F-11: Body size limit (413), dynamic Connection stripping, Tier1 LRU bounds
# ---------------------------------------------------------------------------
def test_f11_body_limit_hop_by_hop_and_tier1_lru_bounds():
    received_headers: list[dict[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        received_headers.append(dict(req.headers))
        return httpx.Response(200, json={"ok": True})

    fake_redis = _FakeRedis()
    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
        max_body_bytes=1024,
    )
    _attach_proxy_fakes(app, fake_redis)

    with TestClient(app) as client:
        # Oversized body -> 413 (with Content-Length and via streaming without Content-Length)
        big = client.post("/api/upload", content=b"A" * 2048)
        assert big.status_code == 413

        def _gen_chunks():
            for _ in range(4):
                yield b"B" * 512

        chunked_big = client.post("/api/upload", content=_gen_chunks())
        assert chunked_big.status_code == 413

        # Dynamic Connection hop-by-hop header stripped
        ok = client.get(
            "/api/ping",
            headers={
                "Connection": "x-strip-me",
                "X-Strip-Me": "secret-hop",
                "X-Keep-Me": "hello",
            },
        )
        assert ok.status_code == 200
        assert "x-strip-me" not in received_headers[0]
        assert received_headers[0].get("x-keep-me") == "hello"

    # Tier1 SlidingWindowTracker bounds tracked keys
    tracker = SlidingWindowTracker(max_tracked_keys=64)
    for i in range(100):
        tracker.record_trust_outcome(f"198.51.100.{i}", 1000.0 + i, is_suspicious=False)
        tracker.update_actor_risk(f"198.51.100.{i}", 1000.0 + i, 5.0, 600.0)
    assert len(tracker._trust_history) == 64
    assert len(tracker._actor_risk) == 64


# ---------------------------------------------------------------------------
# F-12: Guard-proxy allowlist precedence, CIDR eviction & simulator alignment
# ---------------------------------------------------------------------------
def test_f12_allowlist_precedence_cidr_eviction_and_simulator_alignment(tmp_path):
    fake_redis = _FakeRedis()
    fake_redis.hashes["soc:blocklist"] = {
        "198.51.100.77": json.dumps({"client_ip": "198.51.100.77"}),
    }
    fake_redis.sets["soc:allowlist"] = {"198.51.100.0/24"}

    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={"ok": True})),
    )
    _attach_proxy_fakes(app, fake_redis)

    # Allowlisted IP bypasses blocklist in guard-proxy
    with TestClient(app) as client:
        r = client.get("/api/v1/customers", headers={"X-Forwarded-For": "198.51.100.77"})
        assert r.status_code == 200

    # API: adding CIDR to allowlist evicts covered blocked & deceived IPs, and simulator matches guard-proxy
    r_api = _FakeRedis()
    r_api.hashes["soc:blocklist"] = {
        "198.51.100.10": json.dumps({"client_ip": "198.51.100.10"}),
        "203.0.113.5": json.dumps({"client_ip": "203.0.113.5"}),
    }
    r_api.hashes["soc:deceive"] = {
        "198.51.100.20": json.dumps({"client_ip": "198.51.100.20", "honey_token": "htk-1"}),
        "192.0.2.9": json.dumps({"client_ip": "192.0.2.9", "honey_token": "htk-2"}),
    }
    r_api.sets["soc:canary_paths"] = {"/.env"}
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r_api
    soc_api.app.state.ledger = ledger
    try:
        api_client = TestClient(soc_api.app)
        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}
        res = api_client.post(
            "/api/allowlist",
            headers=hdrs,
            json={"client_ip": "198.51.100.0/24", "reason": "corp vpn"},
        )
        assert res.status_code == 200
        assert "198.51.100.10" not in r_api.hashes["soc:blocklist"]
        assert "198.51.100.20" not in r_api.hashes["soc:deceive"]
        assert "203.0.113.5" in r_api.hashes["soc:blocklist"]

        # Blocked IP hitting canary -> BLOCK_403 (matching guard-proxy)
        sim_blk = api_client.post(
            "/api/access/simulate",
            headers=hdrs,
            json={"client_ip": "203.0.113.5", "path": "/.env"},
        ).json()
        assert sim_blk["decision"] == "BLOCK_403"

        # Deceived IP hitting canary -> DECOY (matching guard-proxy)
        sim_dec = api_client.post(
            "/api/access/simulate",
            headers=hdrs,
            json={"client_ip": "192.0.2.9", "path": "/.env"},
        ).json()
        assert sim_dec["decision"] == "DECOY"
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


# ---------------------------------------------------------------------------
# F-13: Root path rejection, strict config import validation & CSV formula neutralization
# ---------------------------------------------------------------------------
def test_f13_root_rejection_strict_import_and_csv_formula_neutralization(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    ledger.record(
        {
            "request_id": "csv-1",
            "client_ip": "198.51.100.5",
            "action": "BLOCK_IP",
            "ttl_seconds": 300,
            "offense_count": 1,
            "risk_score": 95,
            "mitre_attack_id": "T1190",
            "attack_type": "=CMD|' /C calc'!A0",
            "reason": "+1+1",
            "autopilot_mode": "guarded_auto",
        }
    )
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)
        hdrs = {"X-API-Key": soc_api.settings.soc_api_key}

        # Root '/' rejected for canary and bypass policy
        assert client.post("/api/canaries", headers=hdrs, json={"path": "/"}).status_code == 400
        assert (
            client.post(
                "/api/policies",
                headers=hdrs,
                json={"path_prefix": "/", "mode": "bypass"},
            ).status_code
            == 400
        )

        # Invalid config import fails BEFORE mutating Redis
        bad_imp = client.post(
            "/api/config/import",
            headers=hdrs,
            json={
                "autopilot_mode": "strict_auto",
                "custom_canaries": ["/"],
            },
        )
        assert bad_imp.status_code == 400
        assert "soc:autopilot_mode" not in r.kv

        # Oversized policies list rejected
        huge = client.post(
            "/api/config/import",
            headers=hdrs,
            json={"policies": [{"path_prefix": f"/p/{i}", "mode": "observe"} for i in range(205)]},
        )
        assert huge.status_code == 400

        # CSV export neutralizes leading formula chars
        csv_resp = client.get("/api/reports/export?format=csv", headers=hdrs)
        assert csv_resp.status_code == 200
        assert "'=CMD|" in csv_resp.text
        assert "'+1+1" in csv_resp.text
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


# ---------------------------------------------------------------------------
# F-14: Security headers in nginx.conf.template & docker-compose cleanup
# ---------------------------------------------------------------------------
def test_f14_infra_hardening_invariants():
    root = Path(__file__).resolve().parents[1]
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    # soc-dashboard block must not inject SOC_API_KEY
    dash_block = compose.split("  soc-dashboard:", 1)[1].split("  red-agent:", 1)[0]
    assert "SOC_API_KEY" not in dash_block

    # Legacy nginx.conf deleted (if soc-dashboard is mounted in test context, check when present)
    dash_dir = root / "soc-dashboard"
    if dash_dir.exists():
        assert not (dash_dir / "nginx.conf").exists()
        tmpl = (dash_dir / "nginx.conf.template").read_text(encoding="utf-8")
        assert "Content-Security-Policy" in tmpl
        assert "X-Frame-Options" in tmpl
        assert "X-Content-Type-Options" in tmpl
        assert "Referrer-Policy" in tmpl
        assert "$forwarded_proto" in tmpl
        assert "map $http_x_forwarded_proto $forwarded_proto" in tmpl
