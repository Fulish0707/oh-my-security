from __future__ import annotations

import asyncio
import json

from fastapi.testclient import TestClient
import httpx
import pytest

import api as soc_api
from guard_app import create_guard_app
from guard_middleware import (
    FailOpenCustomRuleStore,
    FailOpenPolicyStore,
    evaluate_custom_rules,
    normalize_and_validate_path,
)
from url_safety import (
    WebhookSSRFError,
    resolve_and_validate_webhook_ips,
    validate_webhook_url,
)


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


def test_c2_case_insensitive_policy_and_custom_path_matching():
    class _PolRedis:
        async def hgetall(self, key: str) -> dict[str, str]:
            return {
                "/api/v1/login": json.dumps(
                    {
                        "path_prefix": "/api/v1/login",
                        "mode": "strict",
                        "rate_limit_rpm": 10,
                    }
                )
            }

    pol_store = FailOpenPolicyStore("redis://unused:6379/0", cache_ttl_seconds=0.0)
    pol_store._client = _PolRedis()
    detail = asyncio.run(pol_store.match_detail("/API/V1/LOGIN"))
    assert detail["mode"] == "strict"
    assert detail["rate_limit_rpm"] == 10

    assert soc_api._path_matches_prefix("/API/V1/LOGIN/MFA", "/api/v1/login") is True
    assert soc_api._path_matches_prefix("/api/v1/login2", "/api/v1/login") is False

    rules = [
        {
            "id": "cr_p",
            "field": "path",
            "match_type": "prefix",
            "pattern": "/api/v1/internal",
            "action": "block",
            "enabled": True,
        }
    ]
    assert evaluate_custom_rules(rules, method="GET", path="/Api/V1/Internal/status", headers={}) is not None
    assert (
        soc_api._evaluate_custom_rules_sim(
            rules,
            method="GET",
            path="/API/V1/INTERNAL",
            user_agent="",
            headers={},
        )
        is not None
    )


def test_c2_double_encoded_and_matrix_param_smuggling_rejected():
    for bad in (
        "/%252e%252e/etc/passwd",
        "/api/v1%252fadmin",
        "/api/v1/login;jsessionid=1234",
        "/api/v1/items%2500.json",
    ):
        assert normalize_and_validate_path(bad) is None
        assert soc_api._normalize_route_path(bad) is None

    app = create_guard_app(
        upstream_url="http://upstream.test",
        upstream_transport=httpx.MockTransport(lambda req: httpx.Response(200)),
        whitelist_cidrs=[],
    )
    app.state.shipper = _NoOp()
    app.state.allowlist = _NoOp()
    app.state.blocklist = _NoOp()
    app.state.deception = _NoOp()
    app.state.policies = _NoOp()
    app.state.custom_rules = _NoOp()
    app.state.rate_limiter = _NoOp()
    app.state.canaries = _NoOp()
    app.state.tarpit = _NoOp()

    with TestClient(app) as tc:
        assert tc.get("/api/v1%252fadmin").status_code == 400
        assert tc.get("/api/v1/login;jsessionid=1234").status_code == 400


def test_c2_strips_route_override_headers():
    seen: dict[str, str] = {}

    def _capture(request: httpx.Request) -> httpx.Response:
        seen.update({k.lower(): v for k, v in request.headers.items()})
        return httpx.Response(200, json={"ok": True})

    app = create_guard_app(
        upstream_url="http://upstream.test",
        upstream_transport=httpx.MockTransport(_capture),
        whitelist_cidrs=[],
    )
    app.state.shipper = _NoOp()
    app.state.allowlist = _NoOp()
    app.state.blocklist = _NoOp()
    app.state.deception = _NoOp()
    app.state.policies = _NoOp()
    app.state.custom_rules = _NoOp()
    app.state.rate_limiter = _NoOp()
    app.state.canaries = _NoOp()
    app.state.tarpit = _NoOp()

    with TestClient(app) as tc:
        r = tc.get(
            "/api/v1/items",
            headers={
                "X-Original-URL": "/admin/secret",
                "X-Rewrite-URL": "/admin/secret",
                "X-Forwarded-Host": "internal.admin",
                "X-Forwarded-Prefix": "/admin",
            },
        )
        assert r.status_code == 200
    for hdr in ("x-original-url", "x-rewrite-url", "x-forwarded-host", "x-forwarded-prefix"):
        assert hdr not in seen


def test_c2_ssrf_blocks_nat64_6to4_teredo_and_embedded_creds():
    for bad_url in (
        "http://[64:ff9b::127.0.0.1]/hook",
        "http://[64:ff9b::169.254.169.254]/latest/meta-data",
        "http://[64:ff9b:1::10.0.0.1]/hook",
        "http://[2002:7f00:0001::1]/hook",
        "http://user:pass@public.example/hook",
    ):
        with pytest.raises(ValueError):
            validate_webhook_url(bad_url, resolve_dns=False)

    with pytest.raises(WebhookSSRFError):
        asyncio.run(resolve_and_validate_webhook_ips("64:ff9b::169.254.169.254", 80))

    assert validate_webhook_url("https://hooks.public.example/aegis", resolve_dns=False).startswith(
        "https://"
    )
