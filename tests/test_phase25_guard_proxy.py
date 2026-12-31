from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient
import httpx
import pytest

from config import Settings
from containment import AutoContainmentGuard
from guard_app import create_guard_app
from guard_middleware import AdaptiveTarpit, AsyncRedisLogShipper, FailOpenBlocklist
from models import RawLogEvent, SLMVerdict
from tier1_filter import Tier1Filter
from validator import PolicyValidator


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.ttls: dict[str, int] = {}
        self.shipped: list[dict] = []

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
        self.ttls[key] = int(seconds)
        return True

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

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
        self.shipped.append(json.loads(fields["payload"]))
        return f"{len(self.shipped)}-0"

    async def aclose(self) -> None:
        return None


class _DownRedis:
    async def hget(self, *args, **kwargs):
        raise ConnectionError("redis unreachable")

    async def hexists(self, *args, **kwargs):
        raise ConnectionError("redis unreachable")

    async def get(self, *args, **kwargs):
        raise ConnectionError("redis unreachable")

    async def incrby(self, *args, **kwargs):
        raise ConnectionError("redis unreachable")

    async def expire(self, *args, **kwargs):
        raise ConnectionError("redis unreachable")

    async def xadd(self, *args, **kwargs):
        raise ConnectionError("redis unreachable")

    async def aclose(self) -> None:
        return None


def _attach_fakes(app, fake_redis, *, enable_blocklist=True, enable_tarpit=True):
    shipper = AsyncRedisLogShipper(redis_url="redis://unused:6379/0")
    shipper._client = fake_redis
    blocklist = FailOpenBlocklist(redis_url="redis://unused:6379/0", enabled=enable_blocklist)
    blocklist._client = fake_redis
    tarpit = AdaptiveTarpit(enabled=enable_tarpit, base_delay_ms=1.0, max_delay_ms=5.0)
    tarpit._client = fake_redis
    app.state.shipper = shipper
    app.state.blocklist = blocklist
    app.state.tarpit = tarpit
    return shipper


def _drain_shipper_records(shipper: AsyncRedisLogShipper) -> list[dict]:
    records = []
    while not shipper._queue.empty():
        records.append(shipper._queue.get_nowait())
        shipper._queue.task_done()
    return records


def test_guard_proxy_forwards_get_post_and_redacts_secrets():
    seen_requests: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen_requests.append(req)
        return httpx.Response(
            200,
            json={"ok": True, "path": req.url.path, "q": req.url.query.decode("utf-8")},
        )

    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
        trusted_proxy_cidrs="*",
    )
    fake_redis = _FakeRedis()
    shipper = _attach_fakes(app, fake_redis)

    with TestClient(app) as client:
        r_get = client.get(
            "/api/items?page=2&sort=asc",
            headers={"X-Forwarded-For": "198.51.100.10", "User-Agent": "pytest-agent"},
        )
        assert r_get.status_code == 200
        assert r_get.json()["path"] == "/api/items"
        assert r_get.json()["q"] == "page=2&sort=asc"
        assert r_get.headers.get("x-request-id")

        r_post = client.post(
            "/api/login",
            json={"username": "alice", "password": "super-secret-password", "api_key": "tok-123"},
            headers={"X-Forwarded-For": "198.51.100.10"},
        )
        assert r_post.status_code == 200

        r_form = client.post(
            "/api/form",
            data={"user": "bob", "token": "secret-form-token"},
            headers={
                "X-Forwarded-For": "198.51.100.10",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        assert r_form.status_code == 200

    assert len(seen_requests) == 3
    all_logs = list(fake_redis.shipped) + _drain_shipper_records(shipper)
    assert len(all_logs) == 3

    parsed = [RawLogEvent.model_validate(item) for item in all_logs]
    assert parsed[0].query_params == "page=2&sort=asc"
    assert parsed[0].client_ip == "198.51.100.10"
    assert "super-secret-password" not in parsed[1].body_preview
    assert "tok-123" not in parsed[1].body_preview
    assert "***REDACTED***" in parsed[1].body_preview
    assert "secret-form-token" not in parsed[2].body_preview
    assert "***REDACTED***" in parsed[2].body_preview


def test_guard_proxy_blocklist_403_and_expired_ttl_passthrough():
    upstream_hits = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal upstream_hits
        upstream_hits += 1
        return httpx.Response(200, json={"ok": True})

    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
        trusted_proxy_cidrs="*",
    )
    fake_redis = _FakeRedis()
    now = datetime.now(timezone.utc)
    fake_redis.hashes["soc:blocklist"] = {
        "203.0.113.10": json.dumps(
            {
                "client_ip": "203.0.113.10",
                "expires_at": (now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
            }
        ),
        "203.0.113.11": json.dumps(
            {
                "client_ip": "203.0.113.11",
                "expires_at": (now - timedelta(seconds=10)).isoformat().replace("+00:00", "Z"),
            }
        ),
    }
    _attach_fakes(app, fake_redis)

    with TestClient(app) as client:
        # Active block -> opaque 403, upstream untouched
        r_blocked = client.get("/api/orders", headers={"X-Forwarded-For": "203.0.113.10"})
        assert r_blocked.status_code == 403
        assert r_blocked.json() == {"detail": "Blocked"}
        assert upstream_hits == 0

        # /guard/health MUST bypass blocklist
        r_health = client.get("/guard/health", headers={"X-Forwarded-For": "203.0.113.10"})
        assert r_health.status_code == 200
        assert r_health.json()["service"] == "guard-proxy"

        # Expired TTL -> allowed through to upstream
        r_expired = client.get("/api/orders", headers={"X-Forwarded-For": "203.0.113.11"})
        assert r_expired.status_code == 200
        assert upstream_hits == 1


def test_guard_proxy_canary_trap_short_circuits_and_triggers_tier1():
    upstream_hits = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal upstream_hits
        upstream_hits += 1
        return httpx.Response(200, json={"ok": True})

    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
        trusted_proxy_cidrs="*",
    )
    fake_redis = _FakeRedis()
    shipper = _attach_fakes(app, fake_redis)

    with TestClient(app) as client:
        r_canary = client.get(
            "/api/v1/admin/export",
            headers={"X-Forwarded-For": "198.51.100.77"},
        )
        assert r_canary.status_code == 403
        assert upstream_hits == 0

        r_dbg = client.get(
            "/api/v1/debug/config",
            headers={"X-Forwarded-For": "198.51.100.77"},
        )
        assert r_dbg.status_code == 404
        assert upstream_hits == 0

    assert int(fake_redis.kv["soc:tarpit:strikes:198.51.100.77"]) >= 6
    all_logs = list(fake_redis.shipped) + _drain_shipper_records(shipper)
    assert len(all_logs) == 2

    tier1 = Tier1Filter(Settings())
    t1_ev = tier1.evaluate(RawLogEvent.model_validate(all_logs[0]))
    assert t1_ev is not None
    assert any(r.startswith("canary_trap_hit:") for r in t1_ev.tier1_reasons)


def test_guard_proxy_fail_open_when_redis_down():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"served": True})

    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
    )
    _attach_fakes(app, _DownRedis())

    with TestClient(app) as client:
        r = client.get("/api/catalog", headers={"X-Forwarded-For": "198.51.100.5"})
        assert r.status_code == 200
        assert r.json() == {"served": True}


def test_guard_proxy_opaque_upstream_error_and_timeout():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/slow":
            raise httpx.ReadTimeout("timed out connecting to secret-internal-host:9999")
        raise httpx.ConnectError("connection refused to secret-internal-host:9999")

    app = create_guard_app(
        upstream_url="http://secret-internal-host:9999",
        upstream_transport=httpx.MockTransport(handler),
    )
    _attach_fakes(app, _FakeRedis())

    with TestClient(app) as client:
        r_to = client.get("/slow")
        assert r_to.status_code == 504
        assert r_to.json() == {"detail": "Upstream timeout"}
        assert "secret-internal-host" not in r_to.text

        r_err = client.get("/down")
        assert r_err.status_code == 502
        assert r_err.json() == {"detail": "Upstream unavailable"}
        assert "secret-internal-host" not in r_err.text


def test_guard_proxy_trusted_proxy_ignores_spoofed_xff():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
        trusted_proxy_cidrs="10.0.0.0/8",
    )
    fake_redis = _FakeRedis()
    shipper = _attach_fakes(app, fake_redis)

    # TestClient peer is "testclient" (untrusted) -> spoofed XFF must be ignored
    with TestClient(app) as client:
        r = client.get("/api/ping", headers={"X-Forwarded-For": "127.0.0.1"})
        assert r.status_code == 200

    all_logs = list(fake_redis.shipped) + _drain_shipper_records(shipper)
    assert len(all_logs) == 1
    assert all_logs[0]["client_ip"] != "127.0.0.1"


@pytest.mark.asyncio
async def test_closed_loop_guard_proxy_to_blue_core_blocks_followup():
    upstream_hits = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal upstream_hits
        upstream_hits += 1
        return httpx.Response(200, json={"data": "customer-rows"})

    app = create_guard_app(
        upstream_url="http://any-app:8080",
        upstream_transport=httpx.MockTransport(handler),
        trusted_proxy_cidrs="*",
    )
    fake_redis = _FakeRedis()
    shipper = _attach_fakes(app, fake_redis)
    attacker_ip = "198.51.100.222"

    # 1. Initial SQLi attack passes through guard-proxy to upstream
    with TestClient(app) as client:
        r1 = client.get(
            "/api/v1/customers?id=1'/**/UNION/**/SELECT/**/1,2,3--",
            headers={"X-Forwarded-For": attacker_ip},
        )
        assert r1.status_code == 200
        assert upstream_hits == 1

    # 2. blue-core processes mirrored log and auto-contains attacker IP
    all_logs = list(fake_redis.shipped) + _drain_shipper_records(shipper)
    assert len(all_logs) == 1
    tier1 = Tier1Filter(Settings())
    t1_ev = tier1.evaluate(RawLogEvent.model_validate(all_logs[0]))
    assert t1_ev is not None

    validator = PolicyValidator(["127.0.0.0/8", "10.0.0.0/24"])
    verdict = SLMVerdict(
        risk_score=95,
        is_malicious=True,
        attack_type="Obfuscated SQL Injection",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="UNION SELECT detected",
        recommended_action="BLOCK_IP",
        proposed_rule=f"deny {attacker_ip};",
    )
    validated = validator.validate(t1_ev, verdict)
    guard = AutoContainmentGuard()
    assert await guard.maybe_contain(fake_redis, "soc:blocklist", t1_ev, validated, validator) is True

    # 3. Follow-up request from same IP is blocked with HTTP 403 WITHOUT hitting upstream
    _attach_fakes(app, fake_redis)
    with TestClient(app) as client:
        r2 = client.get(
            "/api/v1/customers?id=1",
            headers={"X-Forwarded-For": attacker_ip},
        )
        assert r2.status_code == 403
        assert r2.json() == {"detail": "Blocked"}
        assert upstream_hits == 1
