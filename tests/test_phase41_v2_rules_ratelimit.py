"""Phase 41 — Commercial v2.0 tests:
Per-Route Rate Limiting, Custom Header/UA/Method/Path Rule Engine,
Enhanced Access Simulator, and v2.0 Config Export/Import (with v1.4 backward-compat).
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "blue-core"))
sys.path.insert(0, str(ROOT / "guard-proxy"))

import api as soc_api  # noqa: E402
from guard_app import create_guard_app  # noqa: E402
from guard_middleware import (  # noqa: E402
    FailOpenAllowlistStore,
    FailOpenBlocklist,
    FailOpenCanaryStore,
    FailOpenCustomRuleStore,
    FailOpenDeceptionStore,
    FailOpenPolicyStore,
    FailOpenRouteRateLimiter,
    evaluate_custom_rules,
)
from ledger import IncidentLedger  # noqa: E402


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}

    async def ping(self) -> bool:
        return True

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self.kv[key] = str(value)
        if ex is not None:
            self.ttls[key] = int(ex)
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

    async def ttl(self, key: str) -> int:
        return self.ttls.get(key, -1)

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def hset(self, key: str, field: str, value: str) -> int:
        bucket = self.hashes.setdefault(key, {})
        existed = field in bucket
        bucket[field] = value
        return 0 if existed else 1

    async def hdel(self, key: str, *fields: str) -> int:
        bucket = self.hashes.get(key, {})
        removed = 0
        for f in fields:
            if f in bucket:
                del bucket[f]
                removed += 1
        return removed

    async def hexists(self, key: str, field: str) -> bool:
        return field in self.hashes.get(key, {})

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def sadd(self, key: str, *values: str) -> int:
        bucket = self.sets.setdefault(key, set())
        before = len(bucket)
        bucket.update(values)
        return len(bucket) - before

    async def srem(self, key: str, *values: str) -> int:
        bucket = self.sets.get(key, set())
        removed = 0
        for v in values:
            if v in bucket:
                bucket.remove(v)
                removed += 1
        return removed

    async def xadd(self, key: str, fields: dict[str, str], **kwargs: Any) -> str:
        bucket = self.streams.setdefault(key, [])
        sid = f"{len(bucket) + 1}-0"
        bucket.append((sid, dict(fields)))
        return sid

    async def aclose(self) -> None:
        return None


class _FailingRedis:
    async def incr(self, key: str) -> int:
        raise RuntimeError("redis down")

    async def hgetall(self, key: str) -> dict[str, str]:
        raise RuntimeError("redis down")

    async def aclose(self) -> None:
        return None


class _CapturingShipper:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    def enqueue_nowait(self, record: dict[str, Any]) -> None:
        self.records.append(record)


def _build_guard_test_app(fake_redis: _FakeRedis, upstream_hits: list[str]) -> tuple[Any, _CapturingShipper]:
    def _upstream_handler(request: httpx.Request) -> httpx.Response:
        upstream_hits.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, json={"ok": True, "path": request.url.path})

    guard_app = create_guard_app(
        upstream_url="http://upstream.test",
        upstream_transport=httpx.MockTransport(_upstream_handler),
        redis_url="redis://127.0.0.1:6399/0",
        enable_tarpit=False,
        trusted_proxy_cidrs="*",
        whitelist_cidrs="127.0.0.0/8,::1/128,10.0.0.0/24",
    )
    shipper = _CapturingShipper()
    guard_app.state.shipper = shipper

    allowlist = FailOpenAllowlistStore("redis://unused", cache_ttl_seconds=0.0)
    allowlist._client = fake_redis
    guard_app.state.allowlist = allowlist

    blocklist = FailOpenBlocklist("redis://unused", cache_ttl_seconds=0.0)
    blocklist._client = fake_redis
    guard_app.state.blocklist = blocklist

    deception = FailOpenDeceptionStore("redis://unused")
    deception._client = fake_redis
    guard_app.state.deception = deception

    policies = FailOpenPolicyStore("redis://unused", cache_ttl_seconds=0.0)
    policies._client = fake_redis
    guard_app.state.policies = policies

    custom_rules = FailOpenCustomRuleStore("redis://unused", cache_ttl_seconds=0.0)
    custom_rules._client = fake_redis
    guard_app.state.custom_rules = custom_rules

    rate_limiter = FailOpenRouteRateLimiter("redis://unused")
    rate_limiter._client = fake_redis
    guard_app.state.rate_limiter = rate_limiter

    canaries = FailOpenCanaryStore("redis://unused", cache_ttl_seconds=0.0)
    canaries._client = fake_redis
    guard_app.state.canaries = canaries

    return guard_app, shipper


@pytest.mark.asyncio
async def test_route_rate_limiter_fail_open_and_local_fallback():
    # 1. Redis error fails open cleanly
    rl_fail = FailOpenRouteRateLimiter(redis_url="redis://unused")
    rl_fail._client = _FailingRedis()
    allowed, retry = await rl_fail.check("/api/v1/login", "203.0.113.10", limit_rpm=2)
    assert allowed is True
    assert retry == 0

    # 2. Local fallback when no Redis client is configured + bounded eviction
    rl_local = FailOpenRouteRateLimiter(redis_url=None, max_tracked_keys=100, window_seconds=60)
    assert (await rl_local.check("/api/v1/login", "203.0.113.10", limit_rpm=2))[0] is True
    assert (await rl_local.check("/api/v1/login", "203.0.113.10", limit_rpm=2))[0] is True
    ok3, retry3 = await rl_local.check("/api/v1/login", "203.0.113.10", limit_rpm=2)
    assert ok3 is False
    assert retry3 >= 1


def test_guard_proxy_per_route_rate_limit_enforcement():
    r = _FakeRedis()
    r.hashes["soc:route_policies"] = {
        "/api/v1/login": json.dumps(
            {
                "path_prefix": "/api/v1/login",
                "mode": "standard",
                "rate_limit_rpm": 2,
                "note": "login throttle",
            }
        ),
        "/api/v1/legacy": json.dumps({"path_prefix": "/api/v1/legacy", "mode": "standard"}),
    }
    r.sets["soc:allowlist"] = {"198.51.100.50"}

    hits: list[str] = []
    guard_app, shipper = _build_guard_test_app(r, hits)

    with TestClient(guard_app) as client:
        # 1st & 2nd requests succeed; 3rd breaches rate_limit_rpm=2 -> 429 + Retry-After + shipped
        r1 = client.post("/api/v1/login", headers={"X-Forwarded-For": "203.0.113.10"})
        r2 = client.post("/api/v1/login", headers={"X-Forwarded-For": "203.0.113.10"})
        r3 = client.post("/api/v1/login", headers={"X-Forwarded-For": "203.0.113.10"})
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
        assert r3.json() == {"detail": "Rate limit exceeded"}
        assert int(r3.headers["retry-after"]) >= 1
        assert any(rec["status_code"] == 429 and rec["client_ip"] == "203.0.113.10" for rec in shipper.records)

        # Allowlisted IP & internal whitelisted IP are exempt
        for _ in range(5):
            assert client.post("/api/v1/login", headers={"X-Forwarded-For": "198.51.100.50"}).status_code == 200
            assert client.post("/api/v1/login", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 200
            assert client.post("/api/v1/login", headers={"X-Forwarded-For": "::ffff:127.0.0.1"}).status_code == 200

        # /guard/health is always exempt
        for _ in range(5):
            assert client.get("/guard/health", headers={"X-Forwarded-For": "203.0.113.10"}).status_code == 200

        # Legacy route policy without rate_limit_rpm is unaffected
        for _ in range(5):
            assert client.get("/api/v1/legacy", headers={"X-Forwarded-For": "203.0.113.10"}).status_code == 200


def test_guard_proxy_custom_rules_and_precedence():
    r = _FakeRedis()
    r.hashes["soc:custom_rules"] = {
        "cr_allow": json.dumps(
            {
                "id": "cr_allow",
                "order": 1,
                "name": "Allow health bot",
                "field": "header",
                "header_name": "x-trusted-monitor",
                "match_type": "exact",
                "pattern": "aegis-probe",
                "action": "allow",
                "enabled": True,
                "note": "monitor bypass",
            }
        ),
        "cr_block_ua": json.dumps(
            {
                "id": "cr_block_ua",
                "order": 2,
                "name": "Block sqlmap",
                "field": "user_agent",
                "header_name": "",
                "match_type": "contains",
                "pattern": "sqlmap",
                "action": "block",
                "enabled": True,
                "note": "scanner",
            }
        ),
        "cr_decoy_method": json.dumps(
            {
                "id": "cr_decoy_method",
                "order": 3,
                "name": "Decoy DELETE admin",
                "field": "method",
                "header_name": "",
                "match_type": "exact",
                "pattern": "DELETE",
                "action": "decoy",
                "enabled": True,
                "note": "trap deletes",
            }
        ),
        "cr_block_path": json.dumps(
            {
                "id": "cr_block_path",
                "order": 4,
                "name": "Block secret prefix",
                "field": "path",
                "header_name": "",
                "match_type": "prefix",
                "pattern": "/api/v1/secret",
                "action": "block",
                "enabled": True,
                "note": "prefix block",
            }
        ),
    }
    # Also block 203.0.113.55 in blocklist to prove custom `allow` rule short-circuits blocklist
    r.hashes["soc:blocklist"] = {
        "203.0.113.55": json.dumps({"client_ip": "203.0.113.55", "reason": "blocked"})
    }

    hits: list[str] = []
    guard_app, shipper = _build_guard_test_app(r, hits)

    with TestClient(guard_app) as client:
        # 1. Custom `allow` rule (case-insensitive header value) short-circuits blocklist!
        res_allow = client.get(
            "/api/v1/customers",
            headers={
                "X-Forwarded-For": "203.0.113.55",
                "X-Trusted-Monitor": "AEGIS-PROBE",
            },
        )
        assert res_allow.status_code == 200

        # 2. Custom `block` rule on User-Agent (case-insensitive) -> 403 without hitting upstream
        before_hits = len(hits)
        res_ua = client.get(
            "/api/v1/customers",
            headers={"X-Forwarded-For": "203.0.113.20", "User-Agent": "Mozilla/5.0 SQLMAP/1.8"},
        )
        assert res_ua.status_code == 403
        assert res_ua.json() == {"detail": "Blocked"}
        assert len(hits) == before_hits

        # 3. Internal whitelisted IP is NEVER blocked by custom rule
        res_internal = client.get(
            "/api/v1/customers",
            headers={"X-Forwarded-For": "127.0.0.1", "User-Agent": "sqlmap/1.8"},
        )
        assert res_internal.status_code == 200

        # 4. Custom `decoy` rule on HTTP Method -> synthetic decoy sandbox without hitting upstream
        before_hits = len(hits)
        res_decoy = client.delete(
            "/api/v1/customers",
            headers={"X-Forwarded-For": "203.0.113.21", "User-Agent": "normal-client"},
        )
        assert res_decoy.status_code == 200
        assert len(hits) == before_hits
        assert any(
            rec["headers"].get("x-deception-sandbox", "").startswith("htk-rule-")
            for rec in shipper.records
        )

        # 5. Custom `block` rule on normalized path prefix
        res_path = client.get(
            "/api/v1/secret/keys",
            headers={"X-Forwarded-For": "203.0.113.22", "User-Agent": "normal-client"},
        )
        assert res_path.status_code == 403


def test_custom_rules_zero_regex_linear_redos_safety():
    # Adversarial regex-like pattern + massive input executes in linear time (zero ReDoS)
    rules = [
        {
            "id": "cr_redos",
            "name": "Adversarial pattern",
            "field": "user_agent",
            "header_name": "",
            "match_type": "contains",
            "pattern": "(a+)+$",
            "action": "block",
            "enabled": True,
        }
    ]
    huge_ua = "a" * 50_000 + "!"
    t0 = time.monotonic()
    matched = evaluate_custom_rules(rules, method="GET", path="/", headers={"User-Agent": huge_ua})
    elapsed = time.monotonic() - t0
    assert matched is None
    assert elapsed < 0.1


def test_api_rules_crud_rbac_simulator_and_v2_backup(tmp_path):
    r = _FakeRedis()
    ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = r
    soc_api.app.state.ledger = ledger
    try:
        client = TestClient(soc_api.app)
        admin_hdr = {"X-API-Key": soc_api.settings.soc_api_key}

        # Create a scoped viewer API token to test RBAC
        tok_resp = client.post(
            "/api/auth/tokens",
            headers=admin_hdr,
            json={"name": "v2-viewer", "role": "viewer"},
        )
        assert tok_resp.status_code == 200
        viewer_hdr = {"X-API-Key": tok_resp.json()["token"]}

        # Validation checks
        assert (
            client.post(
                "/api/rules",
                headers=admin_hdr,
                json={"name": "bad", "field": "user_agent", "match_type": "contains", "pattern": "   ", "action": "block"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/rules",
                headers=admin_hdr,
                json={"name": "bad-hdr", "field": "header", "header_name": "bad header!", "match_type": "exact", "pattern": "x", "action": "block"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/policies",
                headers=admin_hdr,
                json={"path_prefix": "/api/v1/login", "mode": "standard", "rate_limit_rpm": 0},
            ).status_code
            == 400
        )

        # Create route policy with rate_limit_rpm
        pol_resp = client.post(
            "/api/policies",
            headers=admin_hdr,
            json={
                "path_prefix": "/api/v1/login",
                "mode": "strict",
                "rate_limit_rpm": 30,
                "note": "auth limit",
            },
        )
        assert pol_resp.status_code == 200
        assert pol_resp.json()["rate_limit_rpm"] == 30

        # Create custom rules via POST /api/rules
        r_block = client.post(
            "/api/rules",
            headers=admin_hdr,
            json={
                "name": "Block sqlmap",
                "field": "user_agent",
                "match_type": "contains",
                "pattern": "sqlmap",
                "action": "block",
                "note": "no scanners",
            },
        )
        assert r_block.status_code == 200
        rule_block_id = r_block.json()["id"]
        assert rule_block_id.startswith("cr_")

        r_decoy = client.post(
            "/api/rules",
            headers=admin_hdr,
            json={
                "name": "Decoy scraper header",
                "field": "header",
                "header_name": "X-Scraper",
                "match_type": "exact",
                "pattern": "true",
                "action": "decoy",
            },
        )
        assert r_decoy.status_code == 200
        rule_decoy_id = r_decoy.json()["id"]

        r_allow = client.post(
            "/api/rules",
            headers=admin_hdr,
            json={
                "name": "Allow OPTIONS",
                "field": "method",
                "match_type": "exact",
                "pattern": "options",
                "action": "allow",
            },
        )
        assert r_allow.status_code == 200
        assert r_allow.json()["pattern"] == "OPTIONS"

        # RBAC: viewer gets 200 on GET /api/rules, 403 on POST and DELETE
        assert client.get("/api/rules", headers=viewer_hdr).status_code == 200
        assert client.get("/api/rules", headers=viewer_hdr).json()["count"] == 3
        assert (
            client.post(
                "/api/rules",
                headers=viewer_hdr,
                json={"name": "nope", "field": "user_agent", "match_type": "contains", "pattern": "x", "action": "block"},
            ).status_code
            == 403
        )
        assert client.delete(f"/api/rules/{rule_block_id}", headers=viewer_hdr).status_code == 403

        # Simulator evaluates custom rules + reports rate_limit_rpm
        sim_block = client.post(
            "/api/access/simulate",
            headers=viewer_hdr,
            json={
                "client_ip": "203.0.113.77",
                "path": "/api/v1/login",
                "method": "POST",
                "user_agent": "sqlmap/1.7",
            },
        ).json()
        assert sim_block["decision"] == "CUSTOM_RULE_BLOCK_403"
        assert sim_block["rate_limit_rpm"] == 30

        sim_decoy = client.post(
            "/api/access/simulate",
            headers=viewer_hdr,
            json={
                "client_ip": "203.0.113.77",
                "path": "/api/v1/customers",
                "method": "GET",
                "headers": {"X-Scraper": "TRUE"},
            },
        ).json()
        assert sim_decoy["decision"] == "CUSTOM_RULE_DECOY"

        sim_allow = client.post(
            "/api/access/simulate",
            headers=viewer_hdr,
            json={
                "client_ip": "203.0.113.77",
                "path": "/api/v1/login",
                "method": "OPTIONS",
            },
        ).json()
        assert sim_allow["decision"] == "CUSTOM_RULE_ALLOW"

        sim_default = client.post(
            "/api/access/simulate",
            headers=viewer_hdr,
            json={
                "client_ip": "203.0.113.77",
                "path": "/api/v1/login",
                "method": "POST",
                "user_agent": "Chrome/120",
            },
        ).json()
        assert sim_default["decision"] == "PROTECTED"
        assert sim_default["rate_limit_rpm"] == 30
        assert "30 req/min" in sim_default["explanation"]

        # v2.0 Export includes custom_rules & rate_limit_rpm
        exp = client.get("/api/config/export", headers=admin_hdr)
        assert exp.status_code == 200
        backup_v2 = json.loads(exp.content.decode("utf-8"))
        assert backup_v2["version"] == "2.0"
        assert len(backup_v2["custom_rules"]) == 3
        assert backup_v2["policies"][0]["rate_limit_rpm"] == 30

        # Delete a rule + check 404 on repeat delete + check audit ledger
        assert client.delete(f"/api/rules/{rule_decoy_id}", headers=admin_hdr).status_code == 200
        assert client.delete(f"/api/rules/{rule_decoy_id}", headers=admin_hdr).status_code == 404
        actions = {row["action"] for row in ledger.recent(20)}
        assert "CUSTOM_RULE_CREATED" in actions
        assert "CUSTOM_RULE_DELETED" in actions

        # Wipe & import v2.0 backup
        r.hashes.clear()
        r.sets.clear()
        imp_v2 = client.post("/api/config/import", headers=admin_hdr, json=backup_v2)
        assert imp_v2.status_code == 200
        assert imp_v2.json()["restored"]["custom_rules"] == 3
        assert imp_v2.json()["restored"]["policies"] == 1
        assert client.get("/api/rules", headers=admin_hdr).json()["count"] == 3
        assert client.get("/api/policies", headers=admin_hdr).json()["items"][0]["rate_limit_rpm"] == 30

        # Backward-compatible v1.4 import (no custom_rules, no rate_limit_rpm)
        v14_backup = {
            "version": "1.4",
            "autopilot_mode": "guarded_auto",
            "policies": [{"path_prefix": "/healthz", "mode": "bypass", "note": "legacy"}],
            "custom_canaries": ["/.env"],
            "allowlist": [],
            "blocklist": [],
        }
        imp_v14 = client.post("/api/config/import", headers=admin_hdr, json=v14_backup)
        assert imp_v14.status_code == 200
        assert imp_v14.json()["restored"]["policies"] == 1
        assert imp_v14.json()["restored"]["custom_rules"] == 0

        # Sanitization: malformed rule id and boolean order in v2.0 import
        r.hashes.clear()
        malformed_v2 = {
            "version": "2.0",
            "custom_rules": [
                {
                    "id": "cr_../evil",
                    "order": True,
                    "name": "Sanitized rule",
                    "field": "user_agent",
                    "match_type": "contains",
                    "pattern": "badbot",
                    "action": "block",
                }
            ],
        }
        imp_san = client.post("/api/config/import", headers=admin_hdr, json=malformed_v2)
        assert imp_san.status_code == 200
        rules_after = client.get("/api/rules", headers=admin_hdr).json()["items"]
        assert len(rules_after) == 1
        assert rules_after[0]["id"] != "cr_../evil"
        assert rules_after[0]["id"].startswith("cr_")
        assert rules_after[0]["order"] == 1
        assert not isinstance(rules_after[0]["order"], bool)
    finally:
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_custom_rules_multi_value_headers_cannot_bypass_block():
    from starlette.datastructures import Headers

    rules = [
        {
            "id": "cr_hdr",
            "name": "Block evil scanner header",
            "field": "header",
            "header_name": "x-scanner",
            "match_type": "contains",
            "pattern": "evil-bot",
            "action": "block",
            "enabled": True,
        }
    ]
    # Duplicate header where second value is benign must NOT bypass the block rule
    multi_hdrs = Headers(raw=[(b"x-scanner", b"evil-bot/2.0"), (b"x-scanner", b"benign")])
    matched = evaluate_custom_rules(rules, method="GET", path="/api/v1/customers", headers=multi_hdrs)
    assert matched is not None
    assert matched["id"] == "cr_hdr"


@pytest.mark.asyncio
async def test_rate_limiter_atomic_lua_and_orphaned_ttl_self_heal():
    # 1. Orphaned key (count already > cap, ttl == -1) gets self-healed with EXPIRE
    r_orphan = _FakeRedis()
    r_orphan.kv["soc:rl:/api/v1/login:203.0.113.10"] = "5"
    # Note: no TTL set in r_orphan.ttls -> ttl() returns -1
    rl_fallback = FailOpenRouteRateLimiter(redis_url="redis://unused", window_seconds=60)
    rl_fallback._client = r_orphan
    allowed, retry = await rl_fallback.check("/api/v1/login", "203.0.113.10", limit_rpm=2)
    assert allowed is False
    assert retry == 60
    assert r_orphan.ttls["soc:rl:/api/v1/login:203.0.113.10"] == 60

    # 2. Atomic Lua eval path (1 round-trip) when Redis client supports eval()
    class _LuaFakeRedis:
        def __init__(self) -> None:
            self.calls: list[tuple[Any, ...]] = []
            self.count = 0

        async def eval(self, script: str, numkeys: int, key: str, window: int) -> list[int]:
            self.calls.append((numkeys, key, window))
            self.count += 1
            return [self.count, 42]

    lua_redis = _LuaFakeRedis()
    rl_lua = FailOpenRouteRateLimiter(redis_url="redis://unused", window_seconds=60)
    rl_lua._client = lua_redis
    assert await rl_lua.check("/api/v1/login", "203.0.113.11", limit_rpm=1) == (True, 0)
    assert await rl_lua.check("/api/v1/login", "203.0.113.11", limit_rpm=1) == (False, 42)
    assert len(lua_redis.calls) == 2


def test_compose_files_propagate_whitelist_cidrs_to_guard_proxy():
    for fname in ("docker-compose.yml", "docker-compose.prod.yml"):
        text = (ROOT / fname).read_text(encoding="utf-8")
        guard_section = text.split("guard-proxy:", 1)[1].split("blue-core:", 1)[0]
        assert "WHITELIST_CIDRS" in guard_section, f"{fname} guard-proxy missing WHITELIST_CIDRS"
        assert "CUSTOM_RULES_KEY" in guard_section, f"{fname} guard-proxy missing CUSTOM_RULES_KEY"
