from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from starlette.websockets import WebSocketDisconnect

import api as soc_api
from guard_middleware import AdaptiveTarpit

ROOT = Path(__file__).resolve().parent.parent


def test_c5_csv_sanitization_blocks_leading_whitespace_formulas():
    assert soc_api._sanitize_csv_cell(" =HYPERLINK(1)") == "' =HYPERLINK(1)"
    assert soc_api._sanitize_csv_cell("\n+1+1") == "'\n+1+1"
    assert soc_api._sanitize_csv_cell("\t@SUM(A1)") == "'\t@SUM(A1)"
    assert soc_api._sanitize_csv_cell("  -cmd|' /C calc'!A0") == "'  -cmd|' /C calc'!A0"
    assert soc_api._sanitize_csv_cell("normal alert text") == "normal alert text"
    assert soc_api._sanitize_csv_cell(42) == 42


def test_c5_adaptive_tarpit_canonicalizes_ipv4_mapped_ipv6():
    tarpit = AdaptiveTarpit(enabled=True, base_delay_ms=100, max_delay_ms=2000)
    s1 = tarpit.record_outcome("::ffff:203.0.113.10", 500, now=100.0)
    s2 = tarpit.record_outcome("203.0.113.10", 500, now=101.0)
    assert s1 == 2
    assert s2 == 4
    assert list(tarpit._strikes.keys()) == ["203.0.113.10"]


def test_c5_websocket_connection_cap_enforced():
    prev_cap = soc_api._active_ws_connections
    soc_api._active_ws_connections = soc_api._MAX_WS_CONNECTIONS
    try:
        client = TestClient(soc_api.app)
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect(
                "/ws/events",
                headers={"X-API-Key": soc_api.settings.soc_api_key},
            ):
                pass
        assert exc_info.value.code == 1008
    finally:
        soc_api._active_ws_connections = prev_cap


def test_c5_nginx_hardening_directives_present():
    conf = (ROOT / "soc-dashboard" / "nginx.conf.template").read_text(encoding="utf-8")
    assert "server_tokens off;" in conf
    assert "client_max_body_size 1m;" in conf
    assert "Permissions-Policy" in conf
