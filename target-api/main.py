import base64
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
import re
import sqlite3
from typing import Any
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from blocklist import FailOpenBlocklist
from db import get_readonly_connection, init_db
from logger import AsyncRedisLogShipper, mask_body_preview
from tarpit import AdaptiveTarpit

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("target-api.main")

DB_PATH = os.getenv("DB_PATH", "/app/data/customers.db")
REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", "")
LOG_STREAM_KEY = os.getenv("LOG_STREAM_KEY", "soc:logs")
LOG_QUEUE_MAXSIZE = int(os.getenv("LOG_QUEUE_MAXSIZE", "1000"))
LOG_STREAM_MAXLEN = int(os.getenv("LOG_STREAM_MAXLEN", "10000"))
BLOCKLIST_KEY = os.getenv("BLOCKLIST_KEY", "soc:blocklist")
ENABLE_BLOCKLIST = os.getenv("ENABLE_BLOCKLIST", "true").strip().lower() in (
    "1",
    "true",
    "yes",
)
ENABLE_TARPIT = os.getenv("ENABLE_TARPIT", "true").strip().lower() in (
    "1",
    "true",
    "yes",
)
TARPIT_BASE_DELAY_MS = float(os.getenv("TARPIT_BASE_DELAY_MS", "250"))
TARPIT_MAX_DELAY_MS = float(os.getenv("TARPIT_MAX_DELAY_MS", "2500"))
TRUSTED_PROXY_CIDRS = os.getenv("TRUSTED_PROXY_CIDRS", "*")

CAPTURED_HEADERS = (
    "user-agent",
    "content-type",
    "x-forwarded-for",
    "referer",
    "x-user-id",
    "x-session-id",
)
_JWT_HEADER_ONLY_RE = re.compile(r"^Bearer\s+(eyJ[A-Za-z0-9_-]{6,})\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$", re.IGNORECASE)
_CUSTOMER_PATH_RE = re.compile(r"^/api/v1/customers/(\d+)$")
_ACTOR_ID_RE = re.compile(r"^(?:customer-)?(\d+)$", re.IGNORECASE)


def _detect_bola_mismatch(path: str, user_id_header: str) -> str | None:
    """Return actor/target mismatch marker when authenticated customer reads another ID."""
    m_path = _CUSTOMER_PATH_RE.match(path or "")
    m_actor = _ACTOR_ID_RE.match((user_id_header or "").strip())
    if m_path and m_actor:
        target_id = int(m_path.group(1))
        actor_id = int(m_actor.group(1))
        if actor_id != target_id:
            return f"actor={actor_id},target={target_id}"
    return None
CANARY_PATHS = frozenset(
    {
        "/api/v1/admin/export",
        "/api/v1/debug/config",
        "/api/v1/internal/backup",
        "/api/v1/customers/999999",
    }
)


class LoginRequest(BaseModel):
    username: str
    password: str


def _resolve_request_id(raw_value: str | None) -> str:
    if raw_value:
        try:
            return str(UUID(raw_value))
        except ValueError:
            pass
    return str(uuid4())


def _canonicalize_ip(raw_ip: str) -> str:
    candidate = raw_ip.strip()
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return candidate
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _is_trusted_proxy(peer_ip: str, trusted_spec: str) -> bool:
    spec = (trusted_spec or "").strip()
    if spec == "*":
        return True
    if not spec:
        return False
    try:
        peer_addr = ipaddress.ip_address(_canonicalize_ip(peer_ip))
    except ValueError:
        return False
    for raw_cidr in spec.split(","):
        cidr = raw_cidr.strip()
        if not cidr:
            continue
        try:
            if peer_addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def _sanitize_auth_jwt_alg_none(auth_value: str) -> str | None:
    """Return header-only marker if Bearer token uses unsigned alg:none (never logs secrets)."""
    m = _JWT_HEADER_ONLY_RE.match((auth_value or "").strip())
    if not m:
        return None
    header_b64 = m.group(1)
    padded = header_b64 + ("=" * ((4 - len(header_b64) % 4) % 4))
    try:
        hdr = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if isinstance(hdr, dict) and str(hdr.get("alg", "")).lower() == "none":
            return f"Bearer {header_b64}.."
    except Exception:
        return None
    return None


def _resolve_client_ip(request: Request) -> str:
    peer = request.client.host if (request.client and request.client.host) else "0.0.0.0"
    trusted_spec = getattr(request.app.state, "trusted_proxy_cidrs", TRUSTED_PROXY_CIDRS)
    if _is_trusted_proxy(peer, trusted_spec):
        xff = request.headers.get("x-forwarded-for")
        if xff:
            first = xff.split(",")[0].strip()
            if first:
                return _canonicalize_ip(first)
    return _canonicalize_ip(peer)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db_path = getattr(app.state, "db_path", DB_PATH)
    redis_url = getattr(app.state, "redis_url", REDIS_URL)
    redis_password = getattr(app.state, "redis_password", REDIS_PASSWORD)
    stream_key = getattr(app.state, "log_stream_key", LOG_STREAM_KEY)
    blocklist_key = getattr(app.state, "blocklist_key", BLOCKLIST_KEY)
    enable_blocklist = getattr(app.state, "enable_blocklist", ENABLE_BLOCKLIST)

    init_db(db_path)
    shipper = AsyncRedisLogShipper(
        redis_url=redis_url,
        redis_password=redis_password,
        stream_key=stream_key,
        queue_maxsize=LOG_QUEUE_MAXSIZE,
        stream_maxlen=LOG_STREAM_MAXLEN,
    )
    blocklist = FailOpenBlocklist(
        redis_url=redis_url,
        redis_password=redis_password,
        blocklist_key=blocklist_key,
        enabled=enable_blocklist,
    )
    app.state.db_path = db_path
    app.state.shipper = shipper
    app.state.blocklist = blocklist
    if getattr(app.state, "tarpit", None) is None:
        app.state.tarpit = AdaptiveTarpit(
            enabled=ENABLE_TARPIT,
            base_delay_ms=TARPIT_BASE_DELAY_MS,
            max_delay_ms=TARPIT_MAX_DELAY_MS,
            redis_url=redis_url,
            redis_password=redis_password,
        )
    await shipper.start()
    await blocklist.start()
    await app.state.tarpit.start()
    try:
        yield
    finally:
        await app.state.tarpit.stop()
        await blocklist.stop()
        await shipper.stop()


app = FastAPI(title="Mini-SOC Target API", version="0.1.0", lifespan=lifespan)


@app.middleware("http")
async def fail_open_log_middleware(request: Request, call_next):
    request_id = _resolve_request_id(request.headers.get("x-request-id"))
    client_ip = _resolve_client_ip(request)
    scenario_tag = request.headers.get("x-scenario-tag") or None

    raw_body = b""
    try:
        raw_body = await request.body()
        # Ensure downstream handlers can re-read cached body cleanly.
        request._body = raw_body  # type: ignore[attr-defined]
    except Exception:
        raw_body = b""

    body_preview = mask_body_preview(raw_body, max_bytes=2048)

    status_code = 500
    response_size = 0
    response = None
    try:
        # Optional Fail-Open dynamic blocklist check (never blocks /health; opaque 403 body)
        blocklist: FailOpenBlocklist | None = getattr(request.app.state, "blocklist", None)
        if request.url.path != "/health" and blocklist is not None:
            if await blocklist.is_blocked(client_ip):
                blocked_resp = JSONResponse(
                    status_code=403,
                    content={"detail": "Blocked"},
                    headers={"x-request-id": request_id},
                )
                status_code = 403
                response_size = len(blocked_resp.body)
                return blocked_resp

        # Adaptive jittered tarpit slows repeat suspicious actors (0ms for benign, skips /health)
        tarpit: AdaptiveTarpit | None = getattr(request.app.state, "tarpit", None)
        if request.url.path != "/health" and tarpit is not None:
            await tarpit.maybe_delay(client_ip)

        response = await call_next(request)
        status_code = response.status_code

        chunks: list[bytes] = []
        async for chunk in response.body_iterator:
            chunks.append(chunk)
        body_bytes = b"".join(chunks)
        response_size = len(body_bytes)

        headers = dict(response.headers)
        headers["x-request-id"] = request_id
        headers["content-length"] = str(response_size)

        from starlette.responses import Response

        response = Response(
            content=body_bytes,
            status_code=status_code,
            headers=headers,
            media_type=response.media_type,
            background=response.background,
        )
        return response
    except Exception:
        status_code = 500
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal Server Error"},
            headers={"x-request-id": request_id},
        )
    finally:
        tarpit_obj: AdaptiveTarpit | None = getattr(request.app.state, "tarpit", None)
        if request.url.path != "/health" and tarpit_obj is not None:
            is_canary = request.url.path in CANARY_PATHS or "_debug_admin=" in request.url.query
            await tarpit_obj.record_outcome_async(client_ip, status_code, is_canary=is_canary)

        shipper: AsyncRedisLogShipper | None = getattr(request.app.state, "shipper", None)
        if shipper is not None:
            selected_headers = {
                name: request.headers[name]
                for name in CAPTURED_HEADERS
                if name in request.headers
            }
            if "x-user-id" in request.headers:
                bola = _detect_bola_mismatch(request.url.path, request.headers["x-user-id"])
                if bola is not None:
                    selected_headers["x-authz-mismatch"] = bola
            if "authorization" in request.headers:
                tampered = _sanitize_auth_jwt_alg_none(request.headers["authorization"])
                if tampered is not None:
                    selected_headers["authorization"] = tampered
            record: dict[str, Any] = {
                "request_id": request_id,
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "client_ip": client_ip,
                "method": request.method,
                "endpoint": request.url.path,
                "query_params": request.url.query,
                "headers": selected_headers,
                "body_preview": body_preview,
                "status_code": status_code,
                "response_size_bytes": response_size,
                "scenario_tag": scenario_tag,
            }
            shipper.enqueue_nowait(record)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/v1/products")
async def list_products(
    request: Request,
    category: str | None = None,
    limit: int = Query(default=10, ge=1, le=50),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    conn = get_readonly_connection(request.app.state.db_path)
    try:
        if category:
            rows = conn.execute(
                "SELECT id, sku, name, category, price, stock FROM products "
                "WHERE category = ? LIMIT ? OFFSET ?",
                (category, limit, offset),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, sku, name, category, price, stock FROM products "
                "LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return {"items": [dict(row) for row in rows], "count": len(rows)}
    finally:
        conn.close()


@app.get("/api/v1/customers")
async def list_customers(
    request: Request,
    id: str | None = None,
    search: str | None = None,
    limit: int = Query(default=5, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Intentionally vulnerable to SQLi on `id` and `search` (read-only SQLite)."""
    conn = get_readonly_connection(request.app.state.db_path)
    try:
        if id is not None:
            # INTENTIONAL VULNERABILITY FOR MINI-SOC DEMO (SQLite is opened read-only)
            sql = (
                "SELECT id, name, email, phone, ssn_masked, department, "
                f"credit_card_last4, notes FROM customers WHERE id = '{id}'"
            )
            rows = conn.execute(sql).fetchall()
        elif search is not None:
            # INTENTIONAL VULNERABILITY FOR MINI-SOC DEMO (SQLite is opened read-only)
            sql = (
                "SELECT id, name, email, phone, ssn_masked, department, "
                f"credit_card_last4, notes FROM customers WHERE name LIKE '%{search}%'"
            )
            rows = conn.execute(sql).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, name, email, phone, ssn_masked, department, "
                "credit_card_last4, notes FROM customers LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return {"items": [dict(row) for row in rows], "count": len(rows)}
    except sqlite3.Error as exc:
        logger.warning("Database query error on %s: %s", request.url.path, exc)
        raise HTTPException(
            status_code=500, detail="Request could not be processed"
        ) from exc
    finally:
        conn.close()


@app.get("/api/v1/customers/{customer_id}")
async def get_customer(request: Request, customer_id: int) -> dict[str, Any]:
    conn = get_readonly_connection(request.app.state.db_path)
    try:
        row = conn.execute(
            "SELECT id, name, email, phone, ssn_masked, department, "
            "credit_card_last4, notes FROM customers WHERE id = ?",
            (customer_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Customer not found")
        return dict(row)
    finally:
        conn.close()


@app.post("/api/v1/auth/login")
async def login(payload: LoginRequest) -> dict[str, Any]:
    # Dummy corporate login endpoint for testing POST body masking & SQLi payloads.
    if payload.username == "demo" and payload.password == "demo1234":
        return {"status": "ok", "token": "dummy-session-token-not-real"}
    raise HTTPException(status_code=401, detail="Invalid credentials")


@app.get("/api/v1/admin/export")
async def canary_admin_export() -> None:
    """Decoy honeypot endpoint — legitimate users never call this."""
    raise HTTPException(status_code=403, detail="Forbidden")


@app.get("/api/v1/debug/config")
async def canary_debug_config() -> None:
    """Decoy honeypot endpoint — indistinguishable from a standard 404."""
    raise HTTPException(status_code=404, detail="Not Found")


@app.get("/api/v1/internal/backup")
async def canary_internal_backup() -> None:
    """Decoy honeypot endpoint — indistinguishable from a standard 404."""
    raise HTTPException(status_code=404, detail="Not Found")
