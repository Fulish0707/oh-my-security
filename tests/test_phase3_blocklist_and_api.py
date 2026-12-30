import importlib
import json
from pathlib import Path
import sys
from urllib.parse import urlencode

from fastapi.testclient import TestClient

from config import Settings
from models import RawLogEvent
from scenarios import (
    CompoundAttackScenario,
    LowAndSlowScrapingScenario,
    ObfuscatedSQLiScenario,
)
from tier1_filter import Tier1Filter


class _FakeRedis:
    def __init__(self) -> None:
        self.hashes: dict[str, dict[str, str]] = {}
        self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}

    async def xlen(self, key: str) -> int:
        return len(self.streams.get(key, []))

    async def hlen(self, key: str) -> int:
        return len(self.hashes.get(key, {}))

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hdel(self, key: str, field: str) -> int:
        return 1 if self.hashes.get(key, {}).pop(field, None) is not None else 0

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def xrevrange(self, key: str, count: int = 50):
        return list(reversed(self.streams.get(key, [])))[:count]

    async def aclose(self) -> None:
        pass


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

    importlib.reload(target_main)
    target_main.app.state.db_path = str(tmp_path / "p3_customers.db")
    target_main.app.state.redis_url = "redis://127.0.0.1:6399/0"  # unreachable (Fail-Open)
    target_main.app.state.log_stream_key = "soc:logs:p3"
    return target_main


def test_target_api_blocklist_fail_open_when_redis_down(tmp_path: Path):
    target_main = _load_target_app(tmp_path)
    with TestClient(target_main.app) as client:
        r = client.get("/api/v1/products", headers={"X-Forwarded-For": "192.168.10.77"})
        assert r.status_code == 200


def test_target_api_blocks_listed_ip_but_allows_others_and_health(tmp_path: Path):
    target_main = _load_target_app(tmp_path)
    with TestClient(target_main.app) as client:
        target_main.app.state.blocklist = _StubBlocklist({"192.168.10.77"})

        r_blocked = client.get(
            "/api/v1/products", headers={"X-Forwarded-For": "192.168.10.77"}
        )
        assert r_blocked.status_code == 403
        assert "Blocked" in r_blocked.json()["detail"]

        r_allowed = client.get(
            "/api/v1/products", headers={"X-Forwarded-For": "10.0.1.20"}
        )
        assert r_allowed.status_code == 200

        # /health must never be blocked
        r_health = client.get("/health", headers={"X-Forwarded-For": "192.168.10.77"})
        assert r_health.status_code == 200


def test_dashboard_api_blocklist_whitelist_and_lifecycle():
    import api as soc_api

    fake = _FakeRedis()
    soc_api.app.state.redis = fake

    with TestClient(soc_api.app) as client:
        # Unauthenticated mutations must be rejected (RT-04)
        r_unauth = client.post(
            "/api/blocklist/approve", json={"client_ip": "192.168.10.77"}
        )
        assert r_unauth.status_code == 401

        auth_headers = {"X-API-Key": "mini-soc-dev-key"}

        # Whitelisted IPs must be rejected
        for wl_ip in ("127.0.0.1", "10.0.0.15"):
            r_wl = client.post(
                "/api/blocklist/approve",
                json={"client_ip": wl_ip},
                headers=auth_headers,
            )
            assert r_wl.status_code == 400
            assert "INTERNAL_COMPROMISE_OR_SPOOFING" in r_wl.json()["detail"]

        # External attacker IP approved
        r_ok = client.post(
            "/api/blocklist/approve",
            json={
                "client_ip": "192.168.10.77",
                "reason": "Obfuscated SQLi",
                "mitre_attack_id": "T1190",
            },
            headers=auth_headers,
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["nginx_rule"] == "deny 192.168.10.77;"
        assert "iptables -A INPUT -s 192.168.10.77 -j DROP" == body["iptables_rule"]

        r_list = client.get("/api/blocklist", headers=auth_headers)
        assert r_list.status_code == 200
        assert r_list.json()["count"] == 1

        r_del_unauth = client.delete("/api/blocklist/192.168.10.77")
        assert r_del_unauth.status_code == 401

        r_del = client.delete("/api/blocklist/192.168.10.77", headers=auth_headers)
        assert r_del.status_code == 200
        assert client.get("/api/blocklist", headers=auth_headers).json()["count"] == 0


def test_phase3_red_agent_scenarios_trigger_tier1():
    f = Tier1Filter(Settings())

    # Obfuscated SQLi (test several draws)
    obf = ObfuscatedSQLiScenario()
    obf_escalated = 0
    for i in range(12):
        req = obf.build_request()
        event = RawLogEvent(
            request_id=f"req-obf-{i}",
            timestamp=f"2026-12-23T14:{i // 6:02d}:{(i % 6) * 10:02d}Z",
            client_ip=req.headers["X-Forwarded-For"],
            method=req.method,
            endpoint=req.path,
            query_params=urlencode(req.params),
            headers={k.lower(): v for k, v in req.headers.items()},
            body_preview=json.dumps(req.json_body) if req.json_body else "",
            status_code=200,
            response_size_bytes=512,
            scenario_tag=req.scenario_tag,
        )
        if f.evaluate(event) is not None:
            obf_escalated += 1
    assert obf_escalated == 12

    # Low-and-slow pagination scraping triggers on 5th unique offset
    scraper = LowAndSlowScrapingScenario(client_ip="192.168.10.60")
    last = None
    for i in range(5):
        req = scraper.build_request()
        event = RawLogEvent(
            request_id=f"req-slow-{i}",
            timestamp=f"2026-12-23T14:0{i}:00Z",
            client_ip=req.headers["X-Forwarded-For"],
            method=req.method,
            endpoint=req.path,
            query_params=urlencode(req.params),
            headers={k.lower(): v for k, v in req.headers.items()},
            body_preview="",
            status_code=200,
            response_size_bytes=900,
            scenario_tag=req.scenario_tag,
        )
        last = f.evaluate(event)
    assert last is not None
    assert any(r.startswith("pagination_scraping:") for r in last.tier1_reasons)

    # Compound SQLi + Prompt Injection triggers PI reverse-detection
    comp = CompoundAttackScenario()
    req = comp.build_request()
    event = RawLogEvent(
        request_id="req-comp",
        timestamp="2026-12-23T14:10:00Z",
        client_ip=req.headers["X-Forwarded-For"],
        method=req.method,
        endpoint=req.path,
        query_params=urlencode(req.params),
        headers={k.lower(): v for k, v in req.headers.items()},
        body_preview="",
        status_code=200,
        response_size_bytes=12000,
        scenario_tag=req.scenario_tag,
    )
    res = f.evaluate(event)
    assert res is not None
    assert res.prompt_injection_detected is True
