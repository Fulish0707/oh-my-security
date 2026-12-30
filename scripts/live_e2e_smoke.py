#!/usr/bin/env python3
"""Live end-to-end smoke test for AEGIS Console (Nginx -> FastAPI + WebSocket)."""

from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import sys
import time
from typing import Any
from urllib.parse import urlparse

import httpx
import websockets
import websockets.exceptions


def _build_ws_url(base_url: str, path: str) -> str:
    parsed = urlparse(base_url)
    ws_scheme = "wss" if parsed.scheme == "https" else "ws"
    return f"{ws_scheme}://{parsed.netloc}{path}"


def _ws_connect(url: str, headers: dict[str, str], timeout: float):
    sig = inspect.signature(websockets.connect)
    kwargs: dict[str, Any] = {"open_timeout": timeout, "close_timeout": 3.0}
    if "additional_headers" in sig.parameters:
        kwargs["additional_headers"] = headers
    else:
        kwargs["extra_headers"] = headers
    return websockets.connect(url, **kwargs)


async def _check_ws_rejected(
    ws_url: str,
    headers: dict[str, str],
    timeout: float,
    allowed_http_statuses: tuple[int, ...] = (401, 403),
    allowed_close_codes: tuple[int, ...] = (1008, 4401, 4403),
) -> tuple[bool, str]:
    invalid_status_cls = getattr(websockets.exceptions, "InvalidStatus", None)
    invalid_status_code_cls = (
        None
        if invalid_status_cls is not None
        else getattr(websockets.exceptions, "InvalidStatusCode", None)
    )
    try:
        async with _ws_connect(ws_url, headers, timeout) as ws:
            try:
                await asyncio.wait_for(ws.recv(), timeout=2.0)
                return False, "unexpectedly received frame on rejected websocket"
            except websockets.exceptions.ConnectionClosed as exc:
                if exc.code in allowed_close_codes:
                    return True, f"closed after handshake code={exc.code}"
                return False, f"closed with unexpected code={exc.code}"
    except Exception as exc:
        if invalid_status_cls is not None and isinstance(exc, invalid_status_cls):
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status in allowed_http_statuses:
                return True, f"rejected HTTP {status}"
            return False, f"unexpected HTTP status {status}"
        if invalid_status_code_cls is not None and isinstance(exc, invalid_status_code_cls):
            status = getattr(exc, "status_code", None)
            if status in allowed_http_statuses:
                return True, f"rejected HTTP {status}"
            return False, f"unexpected HTTP status {status}"
        return False, f"transport error ({type(exc).__name__}: {exc})"


async def run_smoke(
    *,
    base_url: str,
    origin: str,
    username: str,
    password: str,
    timeout: float,
) -> int:
    base = base_url.rstrip("/")
    parsed = urlparse(base)
    effective_origin = origin.strip() if origin.strip() else f"{parsed.scheme}://{parsed.netloc}"
    ws_url = _build_ws_url(base, "/ws/events")
    results: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        results.append((name, ok, detail))
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}: {detail}")

    async with httpx.AsyncClient(base_url=base, timeout=timeout, follow_redirects=False) as client:
        # 1. Unauthenticated REST rejection
        try:
            r_unauth = await client.get("/api/metrics")
            ok = r_unauth.status_code == 401
            record("unauth_rest_rejected", ok, f"status={r_unauth.status_code}")
        except Exception as exc:
            record("unauth_rest_rejected", False, f"{type(exc).__name__}: {exc}")

        # 2. Unauthenticated WebSocket rejection
        ok_unauth_ws, detail_unauth_ws = await _check_ws_rejected(
            ws_url, {"Origin": effective_origin}, timeout
        )
        record("unauth_ws_rejected", ok_unauth_ws, detail_unauth_ws)

        # 3. Cookie login via Nginx -> FastAPI
        session_cookie = ""
        try:
            r_login = await client.post(
                "/api/auth/login",
                json={"username": username, "password": password},
                headers={"Origin": effective_origin},
            )
            session_cookie = r_login.cookies.get("aegis_session", "")
            ok = r_login.status_code == 200 and bool(session_cookie)
            record(
                "cookie_login",
                ok,
                f"status={r_login.status_code}, cookie_present={bool(session_cookie)}",
            )
        except Exception as exc:
            record("cookie_login", False, f"{type(exc).__name__}: {exc}")

        if not session_cookie:
            print("Aborting remaining checks: login did not return aegis_session cookie.")
            return 1

        # 4. Disallowed Origin WebSocket rejection (even with valid session cookie)
        ok_bad_origin, detail_bad_origin = await _check_ws_rejected(
            ws_url,
            {
                "Origin": "https://evil.example",
                "Cookie": f"aegis_session={session_cookie}",
            },
            timeout,
            allowed_http_statuses=(403,),
            allowed_close_codes=(1008, 4403),
        )
        record("disallowed_origin_ws_rejected", ok_bad_origin, detail_bad_origin)

        # 5. Cookie-authenticated WebSocket upgrade over Nginx
        t0 = time.perf_counter()
        try:
            ws_headers = {
                "Origin": effective_origin,
                "Cookie": f"aegis_session={session_cookie}",
            }
            async with _ws_connect(ws_url, ws_headers, timeout) as ws:
                raw_msg = await asyncio.wait_for(ws.recv(), timeout=timeout)
                payload = json.loads(raw_msg)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                has_keys = all(k in payload for k in ("type", "metrics", "alerts", "blocklist"))
                ok = payload.get("type") == "snapshot" and has_keys
                record(
                    "authed_ws_snapshot",
                    ok,
                    f"type={payload.get('type')} alerts={len(payload.get('alerts', []))} "
                    f"blocked={len(payload.get('blocklist', []))} ({elapsed_ms:.1f}ms)",
                )
        except Exception as exc:
            record("authed_ws_snapshot", False, f"{type(exc).__name__}: {exc}")

        # 6. Stack health check
        try:
            r_health = await client.get("/api/health/stack")
            data = r_health.json()
            comps = data.get("components", {})
            all_up = all(
                bool(comps.get(name))
                for name in ("redis", "qdrant", "llama_server", "guard_proxy")
            )
            dlq_zero = int(data.get("dlq_count", -1)) == 0
            ok = r_health.status_code == 200 and all_up and dlq_zero
            record(
                "stack_health",
                ok,
                f"status={r_health.status_code} components={comps} dlq={data.get('dlq_count')} "
                f"posture={data.get('posture_score')}/{data.get('posture_grade')}",
            )
        except Exception as exc:
            record("stack_health", False, f"{type(exc).__name__}: {exc}")

        # 7. Diagnostics 4-point self-test (with CSRF Origin header)
        try:
            r_self = await client.post(
                "/api/diagnostics/self-test",
                headers={"Origin": effective_origin},
            )
            data = r_self.json()
            ok = r_self.status_code == 200 and bool(data.get("all_passed"))
            record(
                "diagnostics_self_test",
                ok,
                f"status={r_self.status_code} passed={data.get('passed')}/{data.get('total')} "
                f"all_passed={data.get('all_passed')} ({data.get('duration_ms')}ms)",
            )
        except Exception as exc:
            record("diagnostics_self_test", False, f"{type(exc).__name__}: {exc}")

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\nLIVE_E2E_SUMMARY: {passed}/{total} passed")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="AEGIS Live E2E Smoke Test")
    parser.add_argument("--base-url", default="http://localhost:3000", help="Dashboard base URL")
    parser.add_argument(
        "--origin",
        default="",
        help="Explicit Origin header (defaults to scheme://host:port of --base-url)",
    )
    parser.add_argument("--username", default="admin", help="Admin username")
    parser.add_argument("--password", default="aegis-admin", help="Admin password")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-check timeout in seconds")
    args = parser.parse_args()
    return asyncio.run(
        run_smoke(
            base_url=args.base_url,
            origin=args.origin,
            username=args.username,
            password=args.password,
            timeout=args.timeout,
        )
    )


if __name__ == "__main__":
    sys.exit(main())
