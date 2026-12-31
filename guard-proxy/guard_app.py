import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import ipaddress
import logging
import os
from typing import Any, Callable, Coroutine
from urllib.parse import quote
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
import httpx

from deception import build_decoy_response
from guard_middleware import (
    AdaptiveTarpit,
    AsyncRedisLogShipper,
    FailOpenAllowlistStore,
    FailOpenBlocklist,
    FailOpenCanaryStore,
    FailOpenCustomRuleStore,
    FailOpenDeceptionStore,
    FailOpenPolicyStore,
    FailOpenRouteRateLimiter,
    canonicalize_ip,
    is_trusted_proxy,
    mask_body_preview,
    normalize_and_validate_path,
    sanitize_auth_jwt_alg_none,
    unwrap_ip_network,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("guard-proxy.app")

CAPTURED_HEADERS = (
    "user-agent",
    "content-type",
    "x-forwarded-for",
    "referer",
    "x-user-id",
    "x-session-id",
)

HOP_BY_HOP_HEADERS = frozenset(
    {
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)

INTERNAL_SIGNAL_HEADERS = frozenset(
    {
        "x-canary-hit",
        "x-authz-mismatch",
        "x-route-policy",
        "x-custom-rule",
        "x-deception-sandbox",
        "x-rate-limit",
        "x-original-url",
        "x-rewrite-url",
        "x-forwarded-host",
        "x-forwarded-prefix",
    }
)

DEFAULT_CANARY_PATHS = (
    "/api/v1/admin/export",
    "/api/v1/debug/config",
    "/api/v1/internal/backup",
)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes")


def _resolve_request_id(raw_value: str | None) -> str:
    if raw_value:
        try:
            return str(UUID(raw_value))
        except ValueError:
            pass
    return str(uuid4())


def _parse_valid_ip(candidate: str) -> str | None:
    text = (candidate or "").strip()
    if not text:
        return None
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return None
    return canonicalize_ip(text)


def _resolve_client_ip(request: Request, trusted_spec: str) -> str:
    peer = request.client.host if (request.client and request.client.host) else "0.0.0.0"
    if is_trusted_proxy(peer, trusted_spec):
        xff = request.headers.get("x-forwarded-for")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            spec = (trusted_spec or "").strip()
            if spec == "*":
                # Dev wildcard mode: pick first valid IP left-to-right, rejecting non-IP injections
                for part in parts:
                    parsed = _parse_valid_ip(part)
                    if parsed is not None:
                        return parsed
            else:
                # Production mode: walk right-to-left, skipping trusted proxy hops
                last_valid: str | None = None
                for part in reversed(parts):
                    parsed = _parse_valid_ip(part)
                    if parsed is None:
                        break
                    last_valid = parsed
                    if not is_trusted_proxy(parsed, spec):
                        return parsed
                if last_valid is not None:
                    return last_valid
    return canonicalize_ip(peer)


def _extract_dynamic_hop_headers(headers: Any) -> set[str]:
    extra: set[str] = set()
    raw_vals: list[str] = []
    getlist = getattr(headers, "getlist", None)
    if callable(getlist):
        raw_vals = list(getlist("connection"))
    else:
        val = headers.get("connection")
        if val:
            raw_vals = [val]
    for raw in raw_vals:
        for token in str(raw).split(","):
            name = token.strip().lower()
            if name:
                extra.add(name)
    return extra


def _capture_headers(request: Request) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key in CAPTURED_HEADERS:
        val = request.headers.get(key)
        if val:
            headers[key] = val
    auth_header = request.headers.get("authorization")
    if auth_header:
        alg_none_marker = sanitize_auth_jwt_alg_none(auth_header)
        if alg_none_marker:
            headers["authorization"] = alg_none_marker
    return headers


def _parse_canary_paths(raw: str | None) -> frozenset[str]:
    if raw is None:
        return frozenset(DEFAULT_CANARY_PATHS)
    return frozenset(p.strip() for p in raw.split(",") if p.strip())


def _parse_whitelist_nets(
    raw: str | list[str] | tuple[str, ...] | None,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    if raw is None:
        raw = os.getenv("WHITELIST_CIDRS", "127.0.0.0/8,::1/128,10.0.0.0/24")
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in items:
        cidr = str(item).strip()
        if not cidr:
            continue
        try:
            nets.append(unwrap_ip_network(cidr))
        except ValueError:
            continue
    return nets


def _is_whitelisted_ip(
    client_ip: str,
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if not nets:
        return False
    try:
        addr = ipaddress.ip_address(canonicalize_ip(client_ip))
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in nets)


class AsyncTelemetryDispatcher:
    """Bounded fire-and-forget background task queue for non-critical proxy telemetry writes."""

    def __init__(self, maxsize: int = 1024, drain_timeout: float = 0.25) -> None:
        self.maxsize = max(1, int(maxsize))
        self.drain_timeout = max(0.0, float(drain_timeout))
        self._queue: asyncio.Queue[Callable[[], Coroutine[Any, Any, Any]]] | None = None
        self._task: asyncio.Task[None] | None = None
        self.dropped: int = 0

    async def start(self) -> None:
        if self._task is not None:
            return
        self._queue = asyncio.Queue(maxsize=self.maxsize)
        self._task = asyncio.create_task(self._run())

    async def _run(self) -> None:
        assert self._queue is not None
        while True:
            factory = await self._queue.get()
            try:
                await factory()
            except asyncio.CancelledError:
                self._queue.task_done()
                raise
            except Exception:
                pass
            else:
                self._queue.task_done()

    def enqueue_nowait(
        self, coro_factory: Callable[[], Coroutine[Any, Any, Any]]
    ) -> bool:
        if self._queue is None or self._task is None or self._task.done():
            self.dropped += 1
            return False
        try:
            self._queue.put_nowait(coro_factory)
            return True
        except asyncio.QueueFull:
            self.dropped += 1
            return False

    async def stop(self) -> None:
        if self._task is None:
            return
        if self._queue is not None and not self._queue.empty() and self.drain_timeout > 0:
            try:
                await asyncio.wait_for(self._queue.join(), timeout=self.drain_timeout)
            except (asyncio.TimeoutError, Exception):
                pass
        self._task.cancel()
        try:
            await self._task
        except (asyncio.CancelledError, Exception):
            pass
        self._task = None
        self._queue = None


def create_guard_app(
    *,
    upstream_url: str | None = None,
    upstream_timeout: float | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    redis_url: str | None = None,
    redis_password: str | None = None,
    log_stream_key: str | None = None,
    log_queue_maxsize: int | None = None,
    log_stream_maxlen: int | None = None,
    blocklist_key: str | None = None,
    enable_blocklist: bool | None = None,
    allowlist_key: str | None = None,
    deceive_key: str | None = None,
    enable_deception: bool | None = None,
    route_policies_key: str | None = None,
    custom_rules_key: str | None = None,
    custom_rules_hits_key: str | None = None,
    enable_custom_rules: bool | None = None,
    enable_rate_limit: bool | None = None,
    rate_limit_prefix: str | None = None,
    canary_paths_key: str | None = None,
    enable_tarpit: bool | None = None,
    tarpit_base_delay_ms: float | None = None,
    tarpit_max_delay_ms: float | None = None,
    trusted_proxy_cidrs: str | None = None,
    whitelist_cidrs: str | list[str] | None = None,
    canary_paths: set[str] | frozenset[str] | None = None,
    max_body_bytes: int | None = None,
) -> FastAPI:
    cfg_upstream_url = (upstream_url or os.getenv("UPSTREAM_URL", "http://target-api:8000")).rstrip("/")
    cfg_timeout = (
        upstream_timeout
        if upstream_timeout is not None
        else float(os.getenv("UPSTREAM_TIMEOUT_SECONDS", "15.0"))
    )
    cfg_redis_url = redis_url or os.getenv("REDIS_URL", "redis://redis:6379/0")
    cfg_redis_password = (
        redis_password if redis_password is not None else os.getenv("REDIS_PASSWORD", "")
    )
    cfg_stream_key = log_stream_key or os.getenv("LOG_STREAM_KEY", "soc:logs")
    cfg_queue_max = (
        log_queue_maxsize
        if log_queue_maxsize is not None
        else int(os.getenv("LOG_QUEUE_MAXSIZE", "1000"))
    )
    cfg_stream_max = (
        log_stream_maxlen
        if log_stream_maxlen is not None
        else int(os.getenv("LOG_STREAM_MAXLEN", "10000"))
    )
    cfg_blocklist_key = blocklist_key or os.getenv("BLOCKLIST_KEY", "soc:blocklist")
    cfg_enable_blocklist = (
        enable_blocklist if enable_blocklist is not None else _env_bool("ENABLE_BLOCKLIST", True)
    )
    cfg_allowlist_key = allowlist_key or os.getenv("ALLOWLIST_KEY", "soc:allowlist")
    cfg_deceive_key = deceive_key or os.getenv("DECEIVE_KEY", "soc:deceive")
    cfg_enable_deception = (
        enable_deception if enable_deception is not None else _env_bool("ENABLE_DECEPTION", True)
    )
    cfg_policies_key = route_policies_key or os.getenv("ROUTE_POLICIES_KEY", "soc:route_policies")
    cfg_custom_rules_key = custom_rules_key or os.getenv("CUSTOM_RULES_KEY", "soc:custom_rules")
    cfg_custom_rules_hits_key = custom_rules_hits_key or os.getenv(
        "CUSTOM_RULES_HITS_KEY", "soc:custom_rules:hits"
    )
    cfg_enable_custom_rules = (
        enable_custom_rules
        if enable_custom_rules is not None
        else _env_bool("ENABLE_CUSTOM_RULES", True)
    )
    cfg_enable_rate_limit = (
        enable_rate_limit
        if enable_rate_limit is not None
        else _env_bool("ENABLE_ROUTE_RATE_LIMIT", True)
    )
    cfg_rate_limit_prefix = rate_limit_prefix or os.getenv("RATE_LIMIT_PREFIX", "soc:rl")
    cfg_canary_key = canary_paths_key or os.getenv("CANARY_PATHS_KEY", "soc:canary_paths")
    cfg_enable_tarpit = (
        enable_tarpit if enable_tarpit is not None else _env_bool("ENABLE_TARPIT", True)
    )
    cfg_tarpit_base = (
        tarpit_base_delay_ms
        if tarpit_base_delay_ms is not None
        else float(os.getenv("TARPIT_BASE_DELAY_MS", "250"))
    )
    cfg_tarpit_max = (
        tarpit_max_delay_ms
        if tarpit_max_delay_ms is not None
        else float(os.getenv("TARPIT_MAX_DELAY_MS", "2500"))
    )
    cfg_trusted_proxies = (
        trusted_proxy_cidrs
        if trusted_proxy_cidrs is not None
        else os.getenv("TRUSTED_PROXY_CIDRS", "")
    )
    cfg_whitelist_nets = _parse_whitelist_nets(whitelist_cidrs)
    cfg_canary_paths = (
        frozenset(canary_paths)
        if canary_paths is not None
        else _parse_canary_paths(os.getenv("GUARD_CANARY_PATHS"))
    )
    cfg_max_body_bytes = (
        max_body_bytes
        if max_body_bytes is not None
        else max(1024, int(os.getenv("MAX_BODY_BYTES", str(10 * 1024 * 1024))))
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        if getattr(app_instance.state, "shipper", None) is None:
            app_instance.state.shipper = AsyncRedisLogShipper(
                redis_url=cfg_redis_url,
                redis_password=cfg_redis_password,
                stream_key=cfg_stream_key,
                queue_maxsize=cfg_queue_max,
                stream_maxlen=cfg_stream_max,
            )
        if getattr(app_instance.state, "blocklist", None) is None:
            app_instance.state.blocklist = FailOpenBlocklist(
                redis_url=cfg_redis_url,
                redis_password=cfg_redis_password,
                blocklist_key=cfg_blocklist_key,
                enabled=cfg_enable_blocklist,
            )
        if getattr(app_instance.state, "allowlist", None) is None:
            app_instance.state.allowlist = FailOpenAllowlistStore(
                redis_url=cfg_redis_url,
                redis_password=cfg_redis_password,
                allowlist_key=cfg_allowlist_key,
            )
        if getattr(app_instance.state, "deception", None) is None:
            app_instance.state.deception = FailOpenDeceptionStore(
                redis_url=cfg_redis_url,
                redis_password=cfg_redis_password,
                deceive_key=cfg_deceive_key,
                enabled=cfg_enable_deception,
            )
        if getattr(app_instance.state, "policies", None) is None:
            app_instance.state.policies = FailOpenPolicyStore(
                redis_url=cfg_redis_url,
                redis_password=cfg_redis_password,
                policies_key=cfg_policies_key,
            )
        if getattr(app_instance.state, "custom_rules", None) is None:
            app_instance.state.custom_rules = FailOpenCustomRuleStore(
                redis_url=cfg_redis_url,
                redis_password=cfg_redis_password,
                rules_key=cfg_custom_rules_key,
                hits_key=cfg_custom_rules_hits_key,
                enabled=cfg_enable_custom_rules,
            )
        if getattr(app_instance.state, "rate_limiter", None) is None:
            app_instance.state.rate_limiter = FailOpenRouteRateLimiter(
                redis_url=cfg_redis_url,
                redis_password=cfg_redis_password,
                redis_prefix=cfg_rate_limit_prefix,
                enabled=cfg_enable_rate_limit,
            )
        if getattr(app_instance.state, "canaries", None) is None:
            app_instance.state.canaries = FailOpenCanaryStore(
                redis_url=cfg_redis_url,
                redis_password=cfg_redis_password,
                canary_key=cfg_canary_key,
                base_paths=cfg_canary_paths,
            )
        if getattr(app_instance.state, "tarpit", None) is None:
            app_instance.state.tarpit = AdaptiveTarpit(
                enabled=cfg_enable_tarpit,
                base_delay_ms=cfg_tarpit_base,
                max_delay_ms=cfg_tarpit_max,
                redis_url=cfg_redis_url,
                redis_password=cfg_redis_password,
            )
        if getattr(app_instance.state, "telemetry", None) is None:
            app_instance.state.telemetry = AsyncTelemetryDispatcher()
        http_client = httpx.AsyncClient(
            base_url=cfg_upstream_url,
            timeout=httpx.Timeout(cfg_timeout),
            follow_redirects=False,
            transport=upstream_transport,
        )
        app_instance.state.http_client = http_client

        await app_instance.state.telemetry.start()
        await app_instance.state.shipper.start()
        await app_instance.state.allowlist.start()
        await app_instance.state.blocklist.start()
        await app_instance.state.deception.start()
        await app_instance.state.policies.start()
        await app_instance.state.custom_rules.start()
        await app_instance.state.rate_limiter.start()
        await app_instance.state.canaries.start()
        await app_instance.state.tarpit.start()
        logger.info("guard-proxy ready (upstream=%s)", cfg_upstream_url)
        try:
            yield
        finally:
            await http_client.aclose()
            await app_instance.state.telemetry.stop()
            await app_instance.state.tarpit.stop()
            await app_instance.state.canaries.stop()
            await app_instance.state.rate_limiter.stop()
            await app_instance.state.custom_rules.stop()
            await app_instance.state.policies.stop()
            await app_instance.state.deception.stop()
            await app_instance.state.blocklist.stop()
            await app_instance.state.allowlist.stop()
            await app_instance.state.shipper.stop()

    guard_app = FastAPI(
        title="AEGIS Drop-In Guard Proxy",
        version="2.0.0",
        lifespan=lifespan,
    )
    guard_app.state.upstream_url = cfg_upstream_url
    guard_app.state.trusted_proxy_cidrs = cfg_trusted_proxies
    guard_app.state.whitelist_nets = cfg_whitelist_nets
    guard_app.state.canary_paths = cfg_canary_paths
    guard_app.state.max_body_bytes = cfg_max_body_bytes

    @guard_app.get("/guard/health")
    async def guard_health() -> dict[str, str]:
        return {"status": "ok", "service": "guard-proxy"}

    @guard_app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
    )
    async def proxy_all(request: Request, full_path: str) -> Response:
        req_id = _resolve_request_id(request.headers.get("x-request-id"))
        client_ip = _resolve_client_ip(request, request.app.state.trusted_proxy_cidrs)

        # F-03: Canonicalize request path once and reject traversal / encoded-slash smuggling
        raw_scope_path = request.scope.get("raw_path")
        raw_path_str = (
            raw_scope_path.decode("latin-1", errors="ignore")
            if isinstance(raw_scope_path, (bytes, bytearray)) and raw_scope_path
            else (request.url.path or "/")
        )
        # Strip query string if present in raw_path
        if "?" in raw_path_str:
            raw_path_str = raw_path_str.split("?", 1)[0]
        # Validate raw_path first (rejects %2f, %5c, %00, %2e%2e, .., \),
        # then canonicalize the decoded request.url.path once so percent-encoded
        # ASCII (e.g. /%61pi/v1/admin/export, /%2eenv) cannot bypass canaries/policies.
        if normalize_and_validate_path(raw_path_str) is None:
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid request path"},
                headers={"X-Request-ID": req_id},
            )
        path = normalize_and_validate_path(request.url.path or "/")
        if path is None:
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid request path"},
                headers={"X-Request-ID": req_id},
            )

        # F-11: Validate Content-Length before enforcement; defer streaming until after inline checks
        max_bytes = int(request.app.state.max_body_bytes)
        cl_header = request.headers.get("content-length")
        if cl_header is not None:
            try:
                cl_val = int(cl_header.strip())
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length"},
                    headers={"X-Request-ID": req_id},
                )
            if cl_val < 0:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length"},
                    headers={"X-Request-ID": req_id},
                )
            if cl_val > max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Payload Too Large"},
                    headers={"X-Request-ID": req_id},
                )

        body_bytes = b""
        query_params = request.url.query
        body_preview = ""
        captured_headers = _capture_headers(request)
        scenario_tag = request.headers.get("x-scenario-tag")

        allowlist: FailOpenAllowlistStore = request.app.state.allowlist
        blocklist: FailOpenBlocklist = request.app.state.blocklist
        deception: FailOpenDeceptionStore = request.app.state.deception
        policies: FailOpenPolicyStore = request.app.state.policies
        custom_rules: FailOpenCustomRuleStore = request.app.state.custom_rules
        rate_limiter: FailOpenRouteRateLimiter = request.app.state.rate_limiter
        canaries: FailOpenCanaryStore = request.app.state.canaries
        tarpit: AdaptiveTarpit = request.app.state.tarpit
        shipper: AsyncRedisLogShipper = request.app.state.shipper
        http_client: httpx.AsyncClient = request.app.state.http_client

        def _ship(status_code: int, response_size_bytes: int) -> None:
            record: dict[str, Any] = {
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "client_ip": client_ip,
                "method": request.method,
                "endpoint": path,
                "query_params": query_params,
                "headers": captured_headers,
                "body_preview": body_preview,
                "status_code": status_code,
                "response_size_bytes": response_size_bytes,
                "scenario_tag": scenario_tag,
            }
            shipper.enqueue_nowait(record)

        # 0. Per-route protection policy (bypass / observe / strict / standard + optional rate limit)
        policy_detail = await policies.match_detail(path)
        route_mode = str(policy_detail.get("mode", "standard"))
        route_prefix = str(policy_detail.get("path_prefix", ""))
        route_rpm = policy_detail.get("rate_limit_rpm")
        route_burst = policy_detail.get("rate_limit_burst")
        if route_mode in ("observe", "strict"):
            captured_headers["x-route-policy"] = route_mode

        # 0.5 Fail-Open Allowlist (internal WHITELIST_CIDRS + dynamic soc:allowlist)
        is_allowlisted = _is_whitelisted_ip(
            client_ip, request.app.state.whitelist_nets
        ) or await allowlist.is_allowlisted(client_ip)
        enforce = route_mode in ("standard", "strict") and not is_allowlisted

        # 0.8 Custom Header / User-Agent / Method / Path Rules (after Allowlist & Route bypass)
        if enforce:
            matched_custom = await custom_rules.match(
                method=request.method,
                path=path,
                headers=request.headers,
            )
            if matched_custom is not None:
                rule_action = str(matched_custom.get("action", "")).lower()
                rule_id = str(matched_custom.get("id", ""))
                if rule_id:
                    telemetry = getattr(request.app.state, "telemetry", None)
                    if telemetry is not None:
                        telemetry.enqueue_nowait(
                            lambda rid=rule_id: custom_rules.record_hit(rid)
                        )
                    else:
                        await custom_rules.record_hit(rule_id)
                captured_headers["x-custom-rule"] = f"{rule_id}:{rule_action}"
                if rule_action == "allow":
                    enforce = False
                elif rule_action == "block":
                    resp = JSONResponse(
                        status_code=403,
                        content={"detail": "Blocked"},
                        headers={"X-Request-ID": req_id},
                    )
                    _ship(403, len(resp.body))
                    return resp
                elif rule_action == "decoy":
                    honey_token = f"htk-rule-{req_id[:8]}"
                    resp = build_decoy_response(path, query_params, request.method, honey_token)
                    resp.headers["X-Request-ID"] = req_id
                    captured_headers["x-deception-sandbox"] = honey_token
                    _ship(resp.status_code, len(resp.body))
                    return resp

        # 1. Fail-Open Dynamic Blocklist (403 before touching upstream)
        if enforce and await blocklist.is_blocked(client_ip):
            resp = JSONResponse(
                status_code=403,
                content={"detail": "Blocked"},
                headers={"X-Request-ID": req_id},
            )
            _ship(403, len(resp.body))
            return resp

        # 1.5 Fail-Open Per-Route Rate Limit (429 + Retry-After before touching upstream)
        if enforce and route_rpm is not None and route_prefix:
            rl_allowed, retry_after = await rate_limiter.check(
                route_prefix, client_ip, int(route_rpm), route_burst
            )
            if not rl_allowed:
                resp = JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded"},
                    headers={
                        "X-Request-ID": req_id,
                        "Retry-After": str(retry_after),
                    },
                )
                captured_headers["x-rate-limit"] = f"{route_prefix}:{route_rpm}"
                _ship(429, len(resp.body))
                return resp

        # 2. Adaptive Jittered Tarpit (0ms for clean IPs)
        if enforce:
            await tarpit.maybe_delay(client_ip)

        # 2.5 Deceptive Shadow-Sandbox: serve synthetic honey-token JSON without hitting upstream
        if enforce:
            decoy_entry = await deception.get_entry(client_ip)
            if decoy_entry is not None:
                honey_token = str(decoy_entry.get("honey_token") or f"htk-{req_id[:8]}")
                resp = build_decoy_response(path, query_params, request.method, honey_token)
                resp.headers["X-Request-ID"] = req_id
                captured_headers["x-deception-sandbox"] = honey_token
                _ship(resp.status_code, len(resp.body))
                return resp

        # 3. Canary / Honeypot Trap short-circuit (0% FP attribution, never hits upstream)
        if enforce and await canaries.is_canary(path):
            telemetry = getattr(request.app.state, "telemetry", None)
            if telemetry is not None:
                telemetry.enqueue_nowait(
                    lambda ip=client_ip: tarpit.record_outcome_async(ip, 404, is_canary=True)
                )
            else:
                await tarpit.record_outcome_async(client_ip, 404, is_canary=True)
            status = 403 if path.lower().endswith("/admin/export") else 404
            detail = "Forbidden" if status == 403 else "Not found"
            resp = JSONResponse(
                status_code=status,
                content={"detail": detail},
                headers={"X-Request-ID": req_id},
            )
            captured_headers["x-canary-hit"] = path
            _ship(status, len(resp.body))
            return resp

        # 4. Stream body only for requests passing inline enforcement, then forward upstream
        chunks: list[bytes] = []
        total_body = 0
        async for chunk in request.stream():
            total_body += len(chunk)
            if total_body > max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Payload Too Large"},
                    headers={"X-Request-ID": req_id},
                )
            chunks.append(chunk)
        body_bytes = b"".join(chunks)
        body_preview = mask_body_preview(body_bytes, max_bytes=4096)

        req_strip = (
            HOP_BY_HOP_HEADERS
            | _extract_dynamic_hop_headers(request.headers)
            | INTERNAL_SIGNAL_HEADERS
        )
        fwd_headers: dict[str, str] = {}
        for k, v in request.headers.items():
            if k.lower() in req_strip:
                continue
            fwd_headers[k] = v
        fwd_headers["X-Request-ID"] = req_id
        fwd_headers["X-Forwarded-For"] = client_ip

        target_path = quote(path, safe="/:@!$&'()*+,;=-._~")
        if query_params:
            target_url = f"{target_path}?{query_params}"
        else:
            target_url = target_path

        try:
            upstream_resp = await http_client.request(
                method=request.method,
                url=target_url,
                headers=fwd_headers,
                content=body_bytes if body_bytes else None,
            )
        except httpx.TimeoutException:
            resp = JSONResponse(
                status_code=504,
                content={"detail": "Upstream timeout"},
                headers={"X-Request-ID": req_id},
            )
            _ship(504, len(resp.body))
            return resp
        except httpx.HTTPError:
            resp = JSONResponse(
                status_code=502,
                content={"detail": "Upstream unavailable"},
                headers={"X-Request-ID": req_id},
            )
            _ship(502, len(resp.body))
            return resp

        resp_bytes = upstream_resp.content
        resp_strip = HOP_BY_HOP_HEADERS | _extract_dynamic_hop_headers(upstream_resp.headers)
        resp_headers = {
            k: v
            for k, v in upstream_resp.headers.items()
            if k.lower() not in resp_strip
        }
        resp_headers["X-Request-ID"] = req_id

        if enforce and (upstream_resp.status_code >= 500 or upstream_resp.status_code == 401):
            telemetry = getattr(request.app.state, "telemetry", None)
            sc = upstream_resp.status_code
            if telemetry is not None:
                telemetry.enqueue_nowait(
                    lambda ip=client_ip, code=sc: tarpit.record_outcome_async(
                        ip, code, is_canary=False
                    )
                )
            else:
                await tarpit.record_outcome_async(client_ip, sc, is_canary=False)

        if route_mode != "bypass":
            _ship(upstream_resp.status_code, len(resp_bytes))
        return Response(
            content=resp_bytes,
            status_code=upstream_resp.status_code,
            headers=resp_headers,
        )

    return guard_app


app = create_guard_app()
