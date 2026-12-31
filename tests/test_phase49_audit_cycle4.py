from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient
import httpx

import api as soc_api
from containment import AutoContainmentGuard
from guard_app import create_guard_app
from ledger import IncidentLedger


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


def test_c4_guard_proxy_rejects_bad_content_length_and_skips_body_read_on_403():
    class _BlockAll(_NoOp):
        async def is_blocked(self, ip: str) -> bool:
            return True

    app = create_guard_app(
        upstream_url="http://upstream.test",
        upstream_transport=httpx.MockTransport(lambda req: httpx.Response(200)),
        whitelist_cidrs=[],
    )
    app.state.shipper = _NoOp()
    app.state.allowlist = _NoOp()
    app.state.blocklist = _BlockAll()
    app.state.deception = _NoOp()
    app.state.policies = _NoOp()
    app.state.custom_rules = _NoOp()
    app.state.rate_limiter = _NoOp()
    app.state.canaries = _NoOp()
    app.state.tarpit = _NoOp()

    with TestClient(app) as tc:
        assert tc.post("/api/v1/items", headers={"Content-Length": "abc"}).status_code == 400
        assert tc.post("/api/v1/items", headers={"Content-Length": "-5"}).status_code == 400

    # Confirm ASGI receive() for http.request body is NOT called on 403 block
    body_read_calls = 0

    async def _asgi_check() -> None:
        nonlocal body_read_calls
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/v1/items",
            "raw_path": b"/api/v1/items",
            "query_string": b"",
            "headers": [(b"host", b"proxy.test"), (b"content-length", b"100")],
            "client": ("203.0.113.9", 50000),
            "server": ("proxy.test", 8080),
        }
        sent: list[dict] = []

        async def _receive():
            nonlocal body_read_calls
            body_read_calls += 1
            return {"type": "http.request", "body": b"x" * 100, "more_body": False}

        async def _send(msg):
            sent.append(msg)

        async with app.router.lifespan_context(app):
            await app(scope, _receive, _send)

        start = next(m for m in sent if m["type"] == "http.response.start")
        assert start["status"] == 403
        assert body_read_calls == 0

    asyncio.run(_asgi_check())


def test_c4_password_length_cap_and_no_store_headers(tmp_path: Path):
    class _FakeRedis:
        def __init__(self) -> None:
            self.kv: dict[str, str] = {}
            self.hashes: dict[str, dict[str, str]] = {}

        async def get(self, key: str):
            return self.kv.get(key)

        async def set(self, key: str, value: str, ex=None):
            self.kv[key] = value
            return True

        async def hgetall(self, key: str):
            return dict(self.hashes.get(key, {}))

        async def hset(self, key: str, field: str, value: str):
            self.hashes.setdefault(key, {})[field] = value
            return 1

        async def smembers(self, key: str):
            return set()

    prev_redis = getattr(soc_api.app.state, "redis", None)
    prev_ledger = getattr(soc_api.app.state, "ledger", None)
    soc_api.app.state.redis = _FakeRedis()
    soc_api.app.state.ledger = IncidentLedger(str(tmp_path / "ledger.db"))
    soc_api._login_limiter._failures.clear()
    soc_api._login_user_limiter._failures.clear()
    try:
        client = TestClient(soc_api.app)
        admin_hdr = {"X-API-Key": soc_api.settings.soc_api_key}

        # Oversized login password rejected quickly with 401
        r_big = client.post(
            "/api/auth/login",
            json={"username": soc_api.settings.admin_username, "password": "A" * 500},
        )
        assert r_big.status_code == 401

        # Valid login returns Cache-Control: no-store
        r_ok = client.post(
            "/api/auth/login",
            json={
                "username": soc_api.settings.admin_username,
                "password": soc_api.settings.admin_password,
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.headers.get("cache-control") == "no-store"

        # Oversized new password rejected with 400
        r_pw = client.post(
            "/api/auth/change-password",
            headers=admin_hdr,
            json={
                "current_password": soc_api.settings.admin_password,
                "new_password": "B" * 300,
            },
        )
        assert r_pw.status_code == 400

        # Token creation and config export return Cache-Control: no-store
        r_tok = client.post(
            "/api/auth/tokens",
            headers=admin_hdr,
            json={"name": "t-nostore", "role": "viewer"},
        )
        assert r_tok.status_code == 200
        assert r_tok.headers.get("cache-control") == "no-store"

        r_exp = client.get("/api/config/export", headers=admin_hdr)
        assert r_exp.status_code == 200
        assert r_exp.headers.get("cache-control") == "no-store"
    finally:
        soc_api._login_limiter._failures.clear()
        soc_api._login_user_limiter._failures.clear()
        soc_api.app.state.redis = prev_redis
        soc_api.app.state.ledger = prev_ledger


def test_c4_auto_containment_local_recidivism_is_bounded():
    guard = AutoContainmentGuard(max_local_recidivism=5)
    for i in range(20):
        guard._next_local_offense(f"203.0.113.{i}", already_blocked=False)
    assert len(guard._local_recidivism) == 5
    assert "203.0.113.0" not in guard._local_recidivism
    assert "203.0.113.19" in guard._local_recidivism
