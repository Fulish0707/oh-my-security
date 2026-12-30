"""Phase 37: Production Container Hardening, Redis Auth & Async Settings SSRF Tests."""

from __future__ import annotations

import asyncio
from pathlib import Path
import re
import socket
import sys

from fastapi.testclient import TestClient
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "blue-core"))

import api as blue_api  # noqa: E402
from config import settings  # noqa: E402


class _FakeRedisHash:
    def __init__(self) -> None:
        self.hashes: dict[str, dict[str, str]] = {}

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def aclose(self) -> None:
        return None


def test_dockerfiles_use_dedicated_non_root_user() -> None:
    targets = [
        ROOT / "blue-core" / "Dockerfile",
        ROOT / "guard-proxy" / "Dockerfile",
        ROOT / "target-api" / "Dockerfile",
    ]
    user_re = re.compile(r"^\s*USER\s+(\S+)\s*$", re.MULTILINE)
    for df in targets:
        text = df.read_text(encoding="utf-8")
        matches = user_re.findall(text)
        assert matches, f"{df} missing USER directive"
        final_user = matches[-1].strip().lower()
        assert final_user not in {"root", "0", "0:0"}, f"{df} runs as root ({final_user})"
        assert "chown" in text, f"{df} should set ownership of /app for non-root user"


def test_prod_compose_enforces_no_new_privileges_and_redis_auth() -> None:
    prod_path = ROOT / "docker-compose.prod.yml"
    data = yaml.safe_load(prod_path.read_text(encoding="utf-8"))
    services = data["services"]

    for svc_name, svc in services.items():
        sec_opt = svc.get("security_opt") or []
        assert "no-new-privileges:true" in sec_opt, (
            f"docker-compose.prod.yml service '{svc_name}' missing no-new-privileges:true"
        )

    redis_svc = services["redis"]
    redis_cmd = " ".join(redis_svc.get("command") or [])
    assert "--requirepass" in redis_cmd
    assert "REDIS_PASSWORD" in redis_cmd
    assert "REDISCLI_AUTH" in (redis_svc.get("environment") or {})

    for client_svc in ("guard-proxy", "blue-core", "blue-core-api"):
        env = services[client_svc].get("environment") or {}
        redis_url = str(env.get("REDIS_URL", ""))
        redis_pw = str(env.get("REDIS_PASSWORD", ""))
        assert redis_url.startswith("redis://"), (
            f"docker-compose.prod.yml service '{client_svc}' missing REDIS_URL"
        )
        assert "REDIS_PASSWORD" in redis_pw, (
            f"docker-compose.prod.yml service '{client_svc}' missing decoupled REDIS_PASSWORD auth"
        )


def test_dev_compose_sets_no_new_privileges_and_env_example_documents_redis_password() -> None:
    dev_data = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = dev_data["services"]
    for svc_name in (
        "redis",
        "qdrant",
        "llama-server",
        "target-api",
        "guard-proxy",
        "blue-core",
        "blue-core-api",
        "soc-dashboard",
        "red-agent",
    ):
        sec_opt = services[svc_name].get("security_opt") or []
        assert "no-new-privileges:true" in sec_opt, (
            f"docker-compose.yml service '{svc_name}' missing no-new-privileges:true"
        )

    env_text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "REDIS_PASSWORD=" in env_text


def test_put_settings_uses_non_blocking_async_dns_and_blocks_ssrf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_redis = _FakeRedisHash()
    hdrs = {"X-API-Key": settings.soc_api_key}

    def _forbid_sync_dns(*args, **kwargs):
        raise AssertionError("Synchronous socket.getaddrinfo must not be called in PUT /api/settings")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_sync_dns)

    with TestClient(blue_api.app) as client:
        blue_api.app.state.redis = fake_redis
        try:
            # 1. Domain resolving to loopback/metadata IP -> HTTP 400
            async def _resolve_private(host: str, port: int):
                return ["169.254.169.254"]

            blue_api.app.state.webhook_dns_resolver = _resolve_private
            r_meta = client.put(
                "/api/settings",
                headers=hdrs,
                json={"webhook_url": "https://rebind.attacker.example/hook"},
            )
            assert r_meta.status_code == 400
            assert "blocked IP" in r_meta.json()["detail"]

            # 2. Mixed public + private DNS answer -> HTTP 400
            async def _resolve_mixed(host: str, port: int):
                return ["93.184.216.34", "10.0.0.5"]

            blue_api.app.state.webhook_dns_resolver = _resolve_mixed
            r_mixed = client.put(
                "/api/settings",
                headers=hdrs,
                json={"webhook_url": "https://dual.attacker.example/hook"},
            )
            assert r_mixed.status_code == 400

            # 3. Clean public IP -> HTTP 200 and stored in Redis
            async def _resolve_public(host: str, port: int):
                return ["93.184.216.34"]

            blue_api.app.state.webhook_dns_resolver = _resolve_public
            r_ok = client.put(
                "/api/settings",
                headers=hdrs,
                json={"webhook_url": "https://hooks.public.example/aegis"},
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["webhook_url_configured"] is True
            assert (
                fake_redis.hashes[settings.runtime_settings_key]["webhook_url"]
                == "https://hooks.public.example/aegis"
            )

            # 4. Air-gapped / offline DNS failure -> fail-open save (200), validated on delivery
            async def _resolve_offline(host: str, port: int):
                raise socket.gaierror(-2, "Name or service not known")

            blue_api.app.state.webhook_dns_resolver = _resolve_offline
            r_offline = client.put(
                "/api/settings",
                headers=hdrs,
                json={"webhook_url": "https://hooks.airgapped.test/alert"},
            )
            assert r_offline.status_code == 200
            assert r_offline.json()["webhook_url_configured"] is True

            # 5. DNS timeout -> fail-open save (200) without hanging
            async def _resolve_timeout(host: str, port: int):
                raise asyncio.TimeoutError()

            blue_api.app.state.webhook_dns_resolver = _resolve_timeout
            r_to = client.put(
                "/api/settings",
                headers=hdrs,
                json={"webhook_url": "https://slow-dns.example/hook"},
            )
            assert r_to.status_code == 200

            # 6. IPv4-mapped IPv6 loopback DNS response -> HTTP 400
            async def _resolve_v4_mapped_loopback(host: str, port: int):
                return ["::ffff:127.0.0.1"]

            blue_api.app.state.webhook_dns_resolver = _resolve_v4_mapped_loopback
            r_v6 = client.put(
                "/api/settings",
                headers=hdrs,
                json={"webhook_url": "https://mapped-loopback.attacker.example/hook"},
            )
            assert r_v6.status_code == 400
            assert "blocked IP" in r_v6.json()["detail"]

            # 7. Malformed ports -> HTTP 400 (never unhandled 500)
            for bad_url in (
                "https://hooks.public.example:99999/aegis",
                "https://hooks.public.example:abc/aegis",
            ):
                r_bad_port = client.put(
                    "/api/settings",
                    headers=hdrs,
                    json={"webhook_url": bad_url},
                )
                assert r_bad_port.status_code == 400
                assert "invalid port" in r_bad_port.json()["detail"].lower()

            # 8. Explicit WEBHOOK_ALLOW_PRIVATE_CIDRS override permits matching private IP
            monkeypatch.setattr(settings, "webhook_allow_private_cidrs", ["10.20.30.0/24"])

            async def _resolve_allowed_private(host: str, port: int):
                return ["10.20.30.40"]

            blue_api.app.state.webhook_dns_resolver = _resolve_allowed_private
            r_allow_priv = client.put(
                "/api/settings",
                headers=hdrs,
                json={"webhook_url": "https://siem.corp.example/hook"},
            )
            assert r_allow_priv.status_code == 200
        finally:
            if hasattr(blue_api.app.state, "webhook_dns_resolver"):
                delattr(blue_api.app.state, "webhook_dns_resolver")


def test_live_e2e_smoke_ws_rejection_does_not_false_pass_on_transport_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    import live_e2e_smoke  # noqa: E402

    def _boom_connect(*args, **kwargs):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(live_e2e_smoke, "_ws_connect", _boom_connect)
    ok, detail = asyncio.run(
        live_e2e_smoke._check_ws_rejected("ws://127.0.0.1:59999/ws/events", {}, timeout=1.0)
    )
    assert ok is False
    assert "transport error" in detail
