import importlib
import json
from pathlib import Path
from uuid import UUID

from fastapi.testclient import TestClient


def _load_target_app(tmp_path: Path):
    import sys

    target_dir = str(Path("/app/target-api"))
    if target_dir not in sys.path:
        sys.path.insert(0, target_dir)

    import main as target_main

    importlib.reload(target_main)
    target_main.app.state.db_path = str(tmp_path / "test_customers.db")
    target_main.app.state.redis_url = "redis://127.0.0.1:6399/0"  # unreachable
    target_main.app.state.log_stream_key = "soc:logs:test"
    return target_main


def test_mask_body_preview_redacts_sensitive_fields():
    from logger import mask_body_preview

    raw = json.dumps(
        {
            "username": "alice",
            "password": "super-secret-password",
            "access_token": "tok_123",
            "nested": {"api_key": "k_999", "safe": "value"},
        }
    ).encode("utf-8")

    preview = mask_body_preview(raw, max_bytes=2048)
    parsed = json.loads(preview)

    assert parsed["username"] == "alice"
    assert parsed["password"] == "***REDACTED***"
    assert parsed["access_token"] == "***REDACTED***"
    assert parsed["nested"]["api_key"] == "***REDACTED***"
    assert parsed["nested"]["safe"] == "value"


def test_target_api_fail_open_when_redis_unreachable(tmp_path: Path):
    target_main = _load_target_app(tmp_path)

    with TestClient(target_main.app) as client:
        r_health = client.get("/health")
        assert r_health.status_code == 200
        assert UUID(r_health.headers["x-request-id"])

        custom_id = "550e8400-e29b-41d4-a716-446655440000"
        r_prod = client.get(
            "/api/v1/products",
            headers={"X-Request-ID": custom_id, "X-Forwarded-For": "10.0.1.25"},
        )
        assert r_prod.status_code == 200
        assert r_prod.headers["x-request-id"] == custom_id
        assert r_prod.json()["count"] > 0

        r_cust = client.get("/api/v1/customers?limit=3&offset=0")
        assert r_cust.status_code == 200
        assert r_cust.json()["count"] == 3


def test_sqli_exfiltrates_but_readonly_blocks_destructive_drop(tmp_path: Path):
    target_main = _load_target_app(tmp_path)

    with TestClient(target_main.app) as client:
        # Intentional SQLi dumps multiple PII records
        r_sqli = client.get("/api/v1/customers", params={"id": "1' OR '1'='1"})
        assert r_sqli.status_code == 200
        assert r_sqli.json()["count"] > 10

        # Destructive DROP TABLE must fail safely because connection is read-only
        r_drop = client.get(
            "/api/v1/customers",
            params={"id": "1'; DROP TABLE customers; --"},
        )
        assert r_drop.status_code == 500

        # Verify table is still intact
        r_after = client.get("/api/v1/customers?limit=3&offset=0")
        assert r_after.status_code == 200
        assert r_after.json()["count"] == 3
