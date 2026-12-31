import asyncio
import base64
from collections import OrderedDict, deque
from datetime import datetime, timezone
import ipaddress
import json
import logging
import random
import re
import time
from typing import Any
from urllib.parse import parse_qsl, quote_plus, urlsplit

import redis.asyncio as redis

logger = logging.getLogger("guard-proxy.middleware")


def _redis_connect_kwargs(
    redis_url: str,
    redis_password: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build kwargs for redis.from_url(), passing REDIS_PASSWORD separately when not in URL."""
    kwargs = dict(extra)
    if redis_password and urlsplit(redis_url).password is None:
        kwargs["password"] = redis_password
    return kwargs

SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "authorization",
)

_JWT_HEADER_ONLY_RE = re.compile(
    r"^Bearer\s+(eyJ[A-Za-z0-9_-]{6,})\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$",
    re.IGNORECASE,
)


_IPV4_MAPPED_V6_NET = ipaddress.IPv6Network("::ffff:0:0/96")
_ENCODED_SMUGGLE_RE = re.compile(
    r"(?:%2f|%5c|%00|%25(?:2f|5c|00|2e)|\\|\x00|;)",
    re.IGNORECASE,
)
_ENCODED_DOTDOT_RE = re.compile(r"^(?:\.|%2e)(?:\.|%2e)$", re.IGNORECASE)


def normalize_and_validate_path(raw_path: str) -> str | None:
    """Canonicalize request path once; return None on traversal/encoded-slash smuggling."""
    text = raw_path or "/"
    if _ENCODED_SMUGGLE_RE.search(text):
        return None
    if not text.startswith("/"):
        text = "/" + text
    parts: list[str] = []
    for seg in text.split("/"):
        if not seg or seg == ".":
            continue
        if _ENCODED_DOTDOT_RE.fullmatch(seg):
            return None
        parts.append(seg)
    return "/" + "/".join(parts) if parts else "/"


def unwrap_ip_network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse IP or CIDR and unwrap IPv4-mapped IPv6 CIDRs (::ffff:0:0/96+) to IPv4 networks."""
    net = ipaddress.ip_network(raw.strip(), strict=False)
    if isinstance(net, ipaddress.IPv6Network) and net.subnet_of(_IPV4_MAPPED_V6_NET):
        v4_addr = net.network_address.ipv4_mapped
        if v4_addr is not None:
            return ipaddress.IPv4Network(f"{v4_addr}/{net.prefixlen - 96}", strict=False)
    return net


def canonicalize_ip(raw_ip: str) -> str:
    candidate = (raw_ip or "").strip()
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return candidate
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def is_trusted_proxy(peer_ip: str, trusted_spec: str) -> bool:
    spec = (trusted_spec or "").strip()
    if spec == "*":
        return True
    if not spec:
        return False
    try:
        peer_addr = ipaddress.ip_address(canonicalize_ip(peer_ip))
    except ValueError:
        return False
    for raw_cidr in spec.split(","):
        cidr = raw_cidr.strip()
        if not cidr:
            continue
        try:
            net = unwrap_ip_network(cidr)
            if peer_addr.version == net.version and peer_addr in net:
                return True
        except ValueError:
            continue
    return False


def sanitize_auth_jwt_alg_none(auth_value: str) -> str | None:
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


def _redact_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        redacted = {}
        for k, v in obj.items():
            key_lower = str(k).lower()
            if any(frag in key_lower for frag in SENSITIVE_KEY_FRAGMENTS):
                redacted[k] = "***REDACTED***"
            else:
                redacted[k] = _redact_obj(v)
        return redacted
    if isinstance(obj, list):
        return [_redact_obj(item) for item in obj]
    return obj


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _truncate_head_tail_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    marker = b"...[TRUNCATED]..."
    if max_bytes <= len(marker) + 2:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    half = (max_bytes - len(marker)) // 2
    head = encoded[:half].decode("utf-8", errors="ignore")
    tail = encoded[-half:].decode("utf-8", errors="ignore")
    return f"{head}...[TRUNCATED]...{tail}"


def mask_body_preview(raw_bytes: bytes, max_bytes: int = 4096) -> str:
    """Return a redacted, head+tail byte-bounded preview of a JSON or form-urlencoded body."""
    if not raw_bytes:
        return ""
    text = raw_bytes.decode("utf-8", errors="replace")
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            redacted = _redact_obj(parsed)
            return _truncate_head_tail_utf8(
                json.dumps(redacted, ensure_ascii=False, separators=(",", ":")),
                max_bytes,
            )
        except (ValueError, TypeError):
            pass

    if "=" in stripped and not any(ch in stripped for ch in ("\n", "\r", "{", "}")):
        pairs = parse_qsl(stripped, keep_blank_values=True)
        if pairs:
            redacted_parts: list[str] = []
            for k, v in pairs:
                key_lower = k.lower()
                if any(frag in key_lower for frag in SENSITIVE_KEY_FRAGMENTS):
                    redacted_parts.append(f"{quote_plus(k)}=***REDACTED***")
                else:
                    redacted_parts.append(f"{quote_plus(k)}={quote_plus(v)}")
            return _truncate_head_tail_utf8("&".join(redacted_parts), max_bytes)

    return _truncate_head_tail_utf8(text, max_bytes)


class FailOpenBlocklist:
    """Dynamic Redis Hash blocklist lookup that strictly fails open on error/timeout."""

    def __init__(
        self,
        redis_url: str,
        blocklist_key: str = "soc:blocklist",
        enabled: bool = True,
        lookup_timeout: float = 0.15,
        cache_ttl_seconds: float = 2.0,
        redis_password: str | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.blocklist_key = blocklist_key
        self.enabled = enabled
        self.lookup_timeout = lookup_timeout
        self.cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self._client: Any | None = None
        self._cidr_cache: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._cidr_cache_ts: float = -1e9
        self._last_warn_ts: float = 0.0

    async def start(self) -> None:
        if not self.enabled or self._client is not None:
            return
        try:
            self._client = redis.from_url(
                self.redis_url,
                **_redis_connect_kwargs(
                    self.redis_url,
                    self.redis_password,
                    decode_responses=True,
                    socket_connect_timeout=0.1,
                    socket_timeout=0.1,
                    retry_on_timeout=False,
                ),
            )
        except Exception as exc:
            self._warn_rate_limited(f"Blocklist Redis init failed (fail-open): {exc}")
            self._client = None

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    @staticmethod
    def _is_entry_active(raw: Any) -> bool:
        if raw is None:
            return False
        if isinstance(raw, str) and raw.startswith("{"):
            try:
                entry = json.loads(raw)
                expires_str = entry.get("expires_at")
                if expires_str:
                    exp_dt = datetime.fromisoformat(str(expires_str).replace("Z", "+00:00"))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if datetime.now(timezone.utc) >= exp_dt:
                        return False
            except (ValueError, TypeError):
                pass
        return True

    async def _refresh_cidr_cache(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        now = time.monotonic()
        if self.cache_ttl_seconds > 0 and (now - self._cidr_cache_ts) < self.cache_ttl_seconds:
            return self._cidr_cache
        hgetall_fn = getattr(self._client, "hgetall", None)
        if not callable(hgetall_fn):
            return []
        try:
            raw_map = await asyncio.wait_for(
                hgetall_fn(self.blocklist_key),
                timeout=self.lookup_timeout,
            )
            nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
            for key, val in (raw_map or {}).items():
                key_s = str(key).strip()
                if "/" not in key_s or not self._is_entry_active(val):
                    continue
                try:
                    nets.append(unwrap_ip_network(key_s))
                except ValueError:
                    continue
            self._cidr_cache = nets
            self._cidr_cache_ts = now
            return nets
        except Exception as exc:
            self._warn_rate_limited(f"CIDR blocklist refresh failed (fail-open): {exc}")
            return self._cidr_cache

    async def is_blocked(self, client_ip: str) -> bool:
        if not self.enabled or self._client is None:
            return False
        ip_str = canonicalize_ip(client_ip)
        try:
            hget_fn = getattr(self._client, "hget", None)
            if callable(hget_fn):
                raw = await asyncio.wait_for(
                    hget_fn(self.blocklist_key, ip_str),
                    timeout=self.lookup_timeout,
                )
                if raw is not None and self._is_entry_active(raw):
                    return True
                cidrs = await self._refresh_cidr_cache()
                if cidrs:
                    try:
                        addr = ipaddress.ip_address(ip_str)
                        return any(addr.version == net.version and addr in net for net in cidrs)
                    except ValueError:
                        return False
                return False

            result = await asyncio.wait_for(
                self._client.hexists(self.blocklist_key, ip_str),
                timeout=self.lookup_timeout,
            )
            return bool(result)
        except Exception as exc:
            self._warn_rate_limited(f"Blocklist lookup failed (fail-open): {exc}")
            return False


class FailOpenAllowlistStore:
    """Dynamic Redis Set allowlist (exact IP or CIDR) with 2s cache (Fail-Open)."""

    def __init__(
        self,
        redis_url: str,
        allowlist_key: str = "soc:allowlist",
        enabled: bool = True,
        cache_ttl_seconds: float = 2.0,
        lookup_timeout: float = 0.15,
        redis_password: str | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.allowlist_key = allowlist_key
        self.enabled = enabled
        self.cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self.lookup_timeout = lookup_timeout
        self._client: Any | None = None
        self._exact_cache: frozenset[str] = frozenset()
        self._cidr_cache: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._cache_ts: float = -1e9
        self._last_warn_ts: float = 0.0

    async def start(self) -> None:
        if not self.enabled or self._client is not None:
            return
        try:
            self._client = redis.from_url(
                self.redis_url,
                **_redis_connect_kwargs(
                    self.redis_url,
                    self.redis_password,
                    decode_responses=True,
                    socket_connect_timeout=0.1,
                    socket_timeout=0.1,
                    retry_on_timeout=False,
                ),
            )
        except Exception as exc:
            self._warn_rate_limited(f"AllowlistStore Redis init failed (fail-open): {exc}")
            self._client = None

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    def invalidate_cache(self) -> None:
        self._cache_ts = -1e9

    async def _refresh_cache(self) -> None:
        if self._client is None:
            return
        now = time.monotonic()
        if self.cache_ttl_seconds > 0 and (now - self._cache_ts) < self.cache_ttl_seconds:
            return
        smembers_fn = getattr(self._client, "smembers", None)
        if not callable(smembers_fn):
            return
        try:
            raw = await asyncio.wait_for(
                smembers_fn(self.allowlist_key),
                timeout=self.lookup_timeout,
            )
            exacts: set[str] = set()
            nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
            for item in raw or ():
                text = str(item).strip()
                if not text:
                    continue
                if "/" in text:
                    try:
                        nets.append(unwrap_ip_network(text))
                    except ValueError:
                        continue
                else:
                    exacts.add(canonicalize_ip(text))
            self._exact_cache = frozenset(exacts)
            self._cidr_cache = nets
            self._cache_ts = now
        except Exception as exc:
            self._warn_rate_limited(f"AllowlistStore lookup failed (fail-open): {exc}")

    async def is_allowlisted(self, client_ip: str) -> bool:
        if not self.enabled or self._client is None:
            return False
        ip_str = canonicalize_ip(client_ip)
        await self._refresh_cache()
        if ip_str in self._exact_cache:
            return True
        if self._cidr_cache:
            try:
                addr = ipaddress.ip_address(ip_str)
                return any(addr.version == net.version and addr in net for net in self._cidr_cache)
            except ValueError:
                return False
        return False


class FailOpenCanaryStore:
    """Dynamic custom canary/honeytrap paths backed by Redis Set with 2s cache (Fail-Open)."""

    def __init__(
        self,
        redis_url: str,
        canary_key: str = "soc:canary_paths",
        base_paths: frozenset[str] = frozenset(),
        cache_ttl_seconds: float = 2.0,
        lookup_timeout: float = 0.15,
        redis_password: str | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.canary_key = canary_key
        self.base_paths = frozenset(
            (normalize_and_validate_path(p) or p).lower() for p in base_paths
        )
        self.cache_ttl_seconds = cache_ttl_seconds
        self.lookup_timeout = lookup_timeout
        self._client: Any | None = None
        self._custom_cache: frozenset[str] = frozenset()
        self._cache_ts: float = -1e9
        self._last_warn_ts: float = 0.0

    async def start(self) -> None:
        if self._client is not None:
            return
        try:
            self._client = redis.from_url(
                self.redis_url,
                **_redis_connect_kwargs(
                    self.redis_url,
                    self.redis_password,
                    decode_responses=True,
                    socket_connect_timeout=0.1,
                    socket_timeout=0.1,
                    retry_on_timeout=False,
                ),
            )
        except Exception as exc:
            self._warn_rate_limited(f"CanaryStore Redis init failed (fail-open): {exc}")
            self._client = None

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    def invalidate_cache(self) -> None:
        self._cache_ts = -1e9

    async def _refresh_cache(self) -> None:
        if self._client is None:
            return
        now = time.monotonic()
        if now - self._cache_ts < self.cache_ttl_seconds:
            return
        smembers_fn = getattr(self._client, "smembers", None)
        if not callable(smembers_fn):
            return
        try:
            raw = await asyncio.wait_for(
                smembers_fn(self.canary_key),
                timeout=self.lookup_timeout,
            )
            cleaned: set[str] = set()
            for p in raw or ():
                s = str(p).strip()
                if not s:
                    continue
                norm = normalize_and_validate_path(s)
                if norm and norm != "/":
                    cleaned.add(norm.lower())
            self._custom_cache = frozenset(cleaned)
            self._cache_ts = now
        except Exception as exc:
            self._warn_rate_limited(f"CanaryStore lookup failed (fail-open): {exc}")

    async def is_canary(self, path: str) -> bool:
        norm = normalize_and_validate_path(path or "/")
        if norm is None:
            return False
        p = norm.lower()
        if p in self.base_paths:
            return True
        await self._refresh_cache()
        return p in self._custom_cache


class FailOpenPolicyStore:
    """Per-route protection policies backed by Redis Hash with 2s cache (Fail-Open)."""

    def __init__(
        self,
        redis_url: str,
        policies_key: str = "soc:route_policies",
        cache_ttl_seconds: float = 2.0,
        lookup_timeout: float = 0.15,
        redis_password: str | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.policies_key = policies_key
        self.cache_ttl_seconds = cache_ttl_seconds
        self.lookup_timeout = lookup_timeout
        self._client: Any | None = None
        self._cache: list[tuple[str, str]] = []
        self._detail_cache: list[dict[str, Any]] = []
        self._cache_ts: float = -1e9
        self._last_warn_ts: float = 0.0

    async def start(self) -> None:
        if self._client is not None:
            return
        try:
            self._client = redis.from_url(
                self.redis_url,
                **_redis_connect_kwargs(
                    self.redis_url,
                    self.redis_password,
                    decode_responses=True,
                    socket_connect_timeout=0.1,
                    socket_timeout=0.1,
                    retry_on_timeout=False,
                ),
            )
        except Exception as exc:
            self._warn_rate_limited(f"PolicyStore Redis init failed (fail-open): {exc}")
            self._client = None

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    def invalidate_cache(self) -> None:
        self._cache_ts = -1e9

    @staticmethod
    def _parse_optional_limit(raw: Any) -> int | None:
        if raw is None or isinstance(raw, bool):
            return None
        try:
            val = int(raw)
        except (ValueError, TypeError):
            return None
        if 1 <= val <= 10000:
            return val
        return None

    async def _refresh_cache(self) -> None:
        if self._client is None:
            return
        now = time.monotonic()
        if now - self._cache_ts < self.cache_ttl_seconds:
            return
        hgetall_fn = getattr(self._client, "hgetall", None)
        if not callable(hgetall_fn):
            return
        try:
            raw_map = await asyncio.wait_for(
                hgetall_fn(self.policies_key),
                timeout=self.lookup_timeout,
            )
            parsed_details: list[dict[str, Any]] = []
            for prefix, raw_val in (raw_map or {}).items():
                mode = "standard"
                rate_limit_rpm: int | None = None
                rate_limit_burst: int | None = None
                if isinstance(raw_val, str) and raw_val.startswith("{"):
                    try:
                        parsed_obj = json.loads(raw_val)
                        if isinstance(parsed_obj, dict):
                            mode = str(parsed_obj.get("mode", "standard")).lower()
                            rate_limit_rpm = self._parse_optional_limit(
                                parsed_obj.get("rate_limit_rpm")
                            )
                            rate_limit_burst = self._parse_optional_limit(
                                parsed_obj.get("rate_limit_burst")
                            )
                    except (ValueError, TypeError):
                        mode = "standard"
                elif isinstance(raw_val, str):
                    mode = raw_val.strip().lower()
                if mode not in ("strict", "standard", "observe", "bypass"):
                    mode = "standard"
                norm_prefix = normalize_and_validate_path(str(prefix))
                if norm_prefix is None:
                    continue
                parsed_details.append(
                    {
                        "path_prefix": norm_prefix,
                        "mode": mode,
                        "rate_limit_rpm": rate_limit_rpm,
                        "rate_limit_burst": rate_limit_burst,
                    }
                )
            parsed_details.sort(key=lambda item: len(item["path_prefix"]), reverse=True)
            self._detail_cache = parsed_details
            self._cache = [(item["path_prefix"], item["mode"]) for item in parsed_details]
            self._cache_ts = now
        except Exception as exc:
            self._warn_rate_limited(f"PolicyStore lookup failed (fail-open): {exc}")

    async def match_detail(self, path: str) -> dict[str, Any]:
        await self._refresh_cache()
        p_low = (normalize_and_validate_path(path or "/") or "/").lower()
        for item in self._detail_cache:
            pref_low = item["path_prefix"].lower()
            if pref_low == "/" or p_low == pref_low or p_low.startswith(pref_low + "/"):
                return item
        return {
            "path_prefix": "",
            "mode": "standard",
            "rate_limit_rpm": None,
            "rate_limit_burst": None,
        }

    async def match(self, path: str) -> str:
        detail = await self.match_detail(path)
        return str(detail["mode"])


VALID_RULE_FIELDS = frozenset({"user_agent", "header", "method", "path"})
VALID_RULE_MATCH_TYPES = frozenset({"contains", "exact", "prefix"})
VALID_RULE_ACTIONS = frozenset({"allow", "block", "decoy"})


def evaluate_custom_rules(
    rules: list[dict[str, Any]],
    *,
    method: str,
    path: str,
    headers: Any,
) -> dict[str, Any] | None:
    """Evaluate ordered custom rules using linear O(N) string matching only (zero regex / ReDoS)."""
    if not rules:
        return None
    lower_headers: dict[str, list[str]] = {}
    if headers is not None:
        multi_fn = getattr(headers, "multi_items", None)
        items_fn = multi_fn if callable(multi_fn) else getattr(headers, "items", None)
        if callable(items_fn):
            for k, v in items_fn():
                lower_headers.setdefault(str(k).strip().lower(), []).append(str(v))

    norm_path = normalize_and_validate_path(path or "/") or "/"
    method_lower = (method or "").strip().lower()

    for rule in rules:
        if not isinstance(rule, dict) or not rule.get("enabled", True):
            continue
        field = str(rule.get("field", "")).strip().lower()
        match_type = str(rule.get("match_type", "contains")).strip().lower()
        pattern = str(rule.get("pattern", ""))
        action = str(rule.get("action", "")).strip().lower()
        if (
            not pattern
            or field not in VALID_RULE_FIELDS
            or match_type not in VALID_RULE_MATCH_TYPES
            or action not in VALID_RULE_ACTIONS
        ):
            continue

        if field == "user_agent":
            candidates = [val.lower() for val in lower_headers.get("user-agent", [""])]
            pat = pattern.lower()
        elif field == "header":
            hdr_name = str(rule.get("header_name", "")).strip().lower()
            if not hdr_name:
                continue
            candidates = [val.lower() for val in lower_headers.get(hdr_name, [""])]
            pat = pattern.lower()
        elif field == "method":
            candidates = [method_lower]
            pat = pattern.strip().lower()
        else:  # field == "path"
            candidates = [norm_path.lower()]
            if match_type in ("exact", "prefix") and pattern.startswith("/"):
                pat = (normalize_and_validate_path(pattern) or pattern).lower()
            else:
                pat = pattern.lower()

        if match_type == "exact":
            matched = any(c == pat for c in candidates)
        elif match_type == "prefix":
            matched = any(c.startswith(pat) for c in candidates)
        else:  # contains
            matched = any(pat in c for c in candidates)

        if matched:
            return rule
    return None


class FailOpenCustomRuleStore:
    """Dynamic ordered custom Header/UA/Method/Path rules backed by Redis Hash with 2s cache (Fail-Open)."""

    def __init__(
        self,
        redis_url: str,
        rules_key: str = "soc:custom_rules",
        hits_key: str = "soc:custom_rules:hits",
        enabled: bool = True,
        cache_ttl_seconds: float = 2.0,
        lookup_timeout: float = 0.15,
        redis_password: str | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.rules_key = rules_key
        self.hits_key = hits_key
        self.enabled = enabled
        self.cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self.lookup_timeout = lookup_timeout
        self._client: Any | None = None
        self._cache: list[dict[str, Any]] = []
        self._cache_ts: float = -1e9
        self._last_warn_ts: float = 0.0

    async def start(self) -> None:
        if not self.enabled or self._client is not None:
            return
        try:
            self._client = redis.from_url(
                self.redis_url,
                **_redis_connect_kwargs(
                    self.redis_url,
                    self.redis_password,
                    decode_responses=True,
                    socket_connect_timeout=0.1,
                    socket_timeout=0.1,
                    retry_on_timeout=False,
                ),
            )
        except Exception as exc:
            self._warn_rate_limited(f"CustomRuleStore Redis init failed (fail-open): {exc}")
            self._client = None

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    def invalidate_cache(self) -> None:
        self._cache_ts = -1e9

    async def _refresh_cache(self) -> None:
        if self._client is None:
            return
        now = time.monotonic()
        if self.cache_ttl_seconds > 0 and (now - self._cache_ts) < self.cache_ttl_seconds:
            return
        hgetall_fn = getattr(self._client, "hgetall", None)
        if not callable(hgetall_fn):
            return
        try:
            raw_map = await asyncio.wait_for(
                hgetall_fn(self.rules_key),
                timeout=self.lookup_timeout,
            )
            parsed: list[dict[str, Any]] = []
            for rule_id, raw_val in (raw_map or {}).items():
                if not isinstance(raw_val, str):
                    continue
                try:
                    obj = json.loads(raw_val)
                except (ValueError, TypeError):
                    continue
                if not isinstance(obj, dict):
                    continue
                obj.setdefault("id", str(rule_id))
                parsed.append(obj)
            parsed.sort(
                key=lambda r: (
                    int(r["order"])
                    if isinstance(r.get("order"), int) and not isinstance(r.get("order"), bool)
                    else 0,
                    str(r.get("created_at", "")),
                    str(r.get("id", "")),
                )
            )
            self._cache = parsed
            self._cache_ts = now
        except Exception as exc:
            self._warn_rate_limited(f"CustomRuleStore lookup failed (fail-open): {exc}")

    async def match(
        self,
        *,
        method: str,
        path: str,
        headers: Any,
    ) -> dict[str, Any] | None:
        if not self.enabled or self._client is None:
            return None
        await self._refresh_cache()
        return evaluate_custom_rules(self._cache, method=method, path=path, headers=headers)

    async def record_hit(self, rule_id: str) -> None:
        """Increment per-rule hit counter in a separate Redis Hash (fail-open, race-free)."""
        if not self.enabled or self._client is None or not rule_id:
            return
        hincrby_fn = getattr(self._client, "hincrby", None)
        if not callable(hincrby_fn):
            return
        try:
            await asyncio.wait_for(
                hincrby_fn(self.hits_key, str(rule_id), 1),
                timeout=self.lookup_timeout,
            )
        except Exception as exc:
            self._warn_rate_limited(f"CustomRuleStore hit counter failed (fail-open): {exc}")


class FailOpenRouteRateLimiter:
    """Fail-open per-route fixed-window rate limiter backed by Redis with bounded local fallback."""

    def __init__(
        self,
        redis_url: str | None = None,
        redis_prefix: str = "soc:rl",
        enabled: bool = True,
        lookup_timeout: float = 0.15,
        window_seconds: int = 60,
        max_tracked_keys: int = 5000,
        redis_password: str | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.redis_prefix = redis_prefix
        self.enabled = enabled
        self.lookup_timeout = lookup_timeout
        self.window_seconds = max(1, int(window_seconds))
        self.max_tracked_keys = max(100, int(max_tracked_keys))
        self._client: Any | None = None
        self._local_windows: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self._last_warn_ts: float = 0.0

    async def start(self) -> None:
        if not self.enabled or not self.redis_url or self._client is not None:
            return
        try:
            self._client = redis.from_url(
                self.redis_url,
                **_redis_connect_kwargs(
                    self.redis_url,
                    self.redis_password,
                    decode_responses=True,
                    socket_connect_timeout=0.1,
                    socket_timeout=0.1,
                    retry_on_timeout=False,
                ),
            )
        except Exception as exc:
            self._warn_rate_limited(f"RouteRateLimiter Redis init failed (fail-open): {exc}")
            self._client = None

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    def _check_local(self, key: str, effective_cap: int) -> tuple[bool, int]:
        now = time.monotonic()
        existing = self._local_windows.get(key)
        if existing is None or (now - existing[0]) >= self.window_seconds:
            self._local_windows[key] = (now, 1)
            self._local_windows.move_to_end(key)
            while len(self._local_windows) > self.max_tracked_keys:
                self._local_windows.popitem(last=False)
            return True, 0
        win_start, count = existing
        new_count = count + 1
        self._local_windows[key] = (win_start, new_count)
        self._local_windows.move_to_end(key)
        if new_count > effective_cap:
            remaining = max(1, int(self.window_seconds - (now - win_start)) + 1)
            return False, remaining
        return True, 0

    async def check(
        self,
        prefix: str,
        client_ip: str,
        limit_rpm: int,
        burst: int | None = None,
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds). Strictly fails open on Redis error/timeout."""
        if not self.enabled or limit_rpm <= 0:
            return True, 0
        effective_cap = int(limit_rpm) + (int(burst) if (burst is not None and int(burst) > 0) else 0)
        ip_str = canonicalize_ip(client_ip)
        key = f"{self.redis_prefix}:{prefix}:{ip_str}"

        if self._client is None:
            return self._check_local(key, effective_cap)

        try:
            eval_fn = getattr(self._client, "eval", None)
            if callable(eval_fn):
                res = await asyncio.wait_for(
                    eval_fn(
                        "local c = redis.call('INCR', KEYS[1]); "
                        "if c == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end; "
                        "local t = redis.call('TTL', KEYS[1]); "
                        "if t == -1 then redis.call('EXPIRE', KEYS[1], ARGV[1]); t = tonumber(ARGV[1]) end; "
                        "return {c, t}",
                        1,
                        key,
                        self.window_seconds,
                    ),
                    timeout=self.lookup_timeout,
                )
                count = int(res[0])
                ttl_val = int(res[1])
                if count > effective_cap:
                    retry_after = ttl_val if ttl_val > 0 else self.window_seconds
                    return False, max(1, retry_after)
                return True, 0

            count = await asyncio.wait_for(
                self._client.incr(key),
                timeout=self.lookup_timeout,
            )
            if int(count) == 1:
                await asyncio.wait_for(
                    self._client.expire(key, self.window_seconds),
                    timeout=self.lookup_timeout,
                )
            if int(count) > effective_cap:
                retry_after = self.window_seconds
                ttl_fn = getattr(self._client, "ttl", None)
                if callable(ttl_fn):
                    try:
                        ttl_val = await asyncio.wait_for(
                            ttl_fn(key),
                            timeout=self.lookup_timeout,
                        )
                        if ttl_val is not None and int(ttl_val) == -1:
                            # Self-heal orphaned key missing TTL so IP is never permanently locked out
                            await asyncio.wait_for(
                                self._client.expire(key, self.window_seconds),
                                timeout=self.lookup_timeout,
                            )
                            retry_after = self.window_seconds
                        elif ttl_val is not None and int(ttl_val) > 0:
                            retry_after = int(ttl_val)
                    except Exception:
                        pass
                return False, max(1, retry_after)
            return True, 0
        except Exception as exc:
            self._warn_rate_limited(f"RouteRateLimiter Redis error (fail-open): {exc}")
            return True, 0


class FailOpenDeceptionStore:
    """Dynamic Redis Hash lookup for deceptive shadow-sandbox routing (Fail-Open)."""

    def __init__(
        self,
        redis_url: str,
        deceive_key: str = "soc:deceive",
        enabled: bool = True,
        lookup_timeout: float = 0.15,
        redis_password: str | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.deceive_key = deceive_key
        self.enabled = enabled
        self.lookup_timeout = lookup_timeout
        self._client: Any | None = None
        self._last_warn_ts: float = 0.0

    async def start(self) -> None:
        if not self.enabled or self._client is not None:
            return
        try:
            self._client = redis.from_url(
                self.redis_url,
                **_redis_connect_kwargs(
                    self.redis_url,
                    self.redis_password,
                    decode_responses=True,
                    socket_connect_timeout=0.1,
                    socket_timeout=0.1,
                    retry_on_timeout=False,
                ),
            )
        except Exception as exc:
            self._warn_rate_limited(f"Deception Redis init failed (fail-open): {exc}")
            self._client = None

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    async def get_entry(self, client_ip: str) -> dict[str, Any] | None:
        if not self.enabled or self._client is None:
            return None
        ip_str = canonicalize_ip(client_ip)
        try:
            hget_fn = getattr(self._client, "hget", None)
            if not callable(hget_fn):
                return None
            raw = await asyncio.wait_for(
                hget_fn(self.deceive_key, ip_str),
                timeout=self.lookup_timeout,
            )
            if raw is None:
                return None
            parsed = json.loads(raw) if isinstance(raw, str) else {}
            expires_str = parsed.get("expires_at")
            if expires_str:
                exp_dt = datetime.fromisoformat(str(expires_str).replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) >= exp_dt:
                    return None
            return parsed
        except Exception as exc:
            self._warn_rate_limited(f"Deception lookup failed (fail-open): {exc}")
            return None


class AdaptiveTarpit:
    """Progressive jittered per-IP delay backed by optional Fail-Open Redis state."""

    def __init__(
        self,
        enabled: bool = True,
        base_delay_ms: float = 250.0,
        max_delay_ms: float = 2500.0,
        window_seconds: float = 60.0,
        max_tracked_ips: int = 2000,
        redis_url: str | None = None,
        redis_prefix: str = "soc:tarpit",
        lookup_timeout: float = 0.1,
        redis_password: str | None = None,
    ) -> None:
        self.enabled = enabled
        self.base_delay_ms = base_delay_ms
        self.max_delay_ms = max_delay_ms
        self.window_seconds = window_seconds
        self.max_tracked_ips = max_tracked_ips
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.redis_prefix = redis_prefix
        self.lookup_timeout = lookup_timeout

        self._client: Any | None = None
        self._last_warn_ts: float = 0.0
        self._strikes: OrderedDict[str, deque[tuple[float, int]]] = OrderedDict()
        self._auth_401_ts: OrderedDict[str, deque[float]] = OrderedDict()

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    async def start(self) -> None:
        if not self.enabled or not self.redis_url or self._client is not None:
            return
        try:
            self._client = redis.from_url(
                self.redis_url,
                **_redis_connect_kwargs(
                    self.redis_url,
                    self.redis_password,
                    decode_responses=True,
                    socket_connect_timeout=self.lookup_timeout,
                    socket_timeout=self.lookup_timeout,
                    retry_on_timeout=False,
                ),
            )
        except Exception as exc:
            self._warn_rate_limited(f"Tarpit Redis init failed (fail-open): {exc}")
            self._client = None

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _evict_ip_map(self, mapping: OrderedDict[str, deque]) -> None:
        while len(mapping) > self.max_tracked_ips:
            mapping.popitem(last=False)

    def _prune_strikes(self, client_ip: str, now: float) -> int:
        bucket = self._strikes.get(client_ip)
        if not bucket:
            return 0
        cutoff = now - self.window_seconds
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()
        if not bucket:
            self._strikes.pop(client_ip, None)
            return 0
        return sum(weight for _, weight in bucket)

    def _add_strike(self, client_ip: str, now: float, weight: int) -> None:
        bucket = self._strikes.get(client_ip)
        if bucket is None:
            bucket = deque()
            self._strikes[client_ip] = bucket
        bucket.append((now, weight))
        self._strikes.move_to_end(client_ip)
        self._evict_ip_map(self._strikes)

    def record_outcome(
        self,
        client_ip: str,
        status_code: int,
        is_canary: bool = False,
        now: float | None = None,
    ) -> int:
        client_ip = canonicalize_ip(client_ip)
        ts = time.monotonic() if now is None else now
        if is_canary:
            self._add_strike(client_ip, ts, 3)
        elif status_code >= 500:
            self._add_strike(client_ip, ts, 2)
        elif status_code == 401:
            q = self._auth_401_ts.get(client_ip)
            if q is None:
                q = deque()
                self._auth_401_ts[client_ip] = q
            q.append(ts)
            cutoff = ts - self.window_seconds
            while q and q[0] < cutoff:
                q.popleft()
            self._auth_401_ts.move_to_end(client_ip)
            self._evict_ip_map(self._auth_401_ts)
            if len(q) >= 3:
                q.clear()
                self._add_strike(client_ip, ts, 1)
        return self._prune_strikes(client_ip, ts)

    async def record_outcome_async(
        self,
        client_ip: str,
        status_code: int,
        is_canary: bool = False,
    ) -> int:
        client_ip = canonicalize_ip(client_ip)
        local_strikes = self.record_outcome(client_ip, status_code, is_canary=is_canary)
        if not self.enabled or self._client is None:
            return local_strikes
        ttl = max(1, int(self.window_seconds))
        strike_key = f"{self.redis_prefix}:strikes:{client_ip}"
        auth_key = f"{self.redis_prefix}:401:{client_ip}"
        try:
            if is_canary:
                val = await asyncio.wait_for(
                    self._client.incrby(strike_key, 3), timeout=self.lookup_timeout
                )
                await asyncio.wait_for(
                    self._client.expire(strike_key, ttl), timeout=self.lookup_timeout
                )
                return max(local_strikes, int(val))
            if status_code >= 500:
                val = await asyncio.wait_for(
                    self._client.incrby(strike_key, 2), timeout=self.lookup_timeout
                )
                await asyncio.wait_for(
                    self._client.expire(strike_key, ttl), timeout=self.lookup_timeout
                )
                return max(local_strikes, int(val))
            if status_code == 401:
                c401 = await asyncio.wait_for(
                    self._client.incr(auth_key), timeout=self.lookup_timeout
                )
                await asyncio.wait_for(
                    self._client.expire(auth_key, ttl), timeout=self.lookup_timeout
                )
                if int(c401) % 3 == 0:
                    val = await asyncio.wait_for(
                        self._client.incrby(strike_key, 1), timeout=self.lookup_timeout
                    )
                    await asyncio.wait_for(
                        self._client.expire(strike_key, ttl), timeout=self.lookup_timeout
                    )
                    return max(local_strikes, int(val))
        except Exception as exc:
            self._warn_rate_limited(f"Tarpit Redis write failed (fail-open): {exc}")
        return local_strikes

    def _delay_for_strikes(self, strikes: int) -> float:
        if strikes <= 0:
            return 0.0
        raw_ms = min(self.max_delay_ms, self.base_delay_ms * (2 ** min(strikes - 1, 6)))
        jittered_ms = min(self.max_delay_ms, raw_ms * random.uniform(0.85, 1.15))
        return max(0.0, jittered_ms / 1000.0)

    async def maybe_delay(self, client_ip: str) -> float:
        if not self.enabled:
            return 0.0
        client_ip = canonicalize_ip(client_ip)
        strikes = self._prune_strikes(client_ip, time.monotonic())
        if self._client is not None:
            strike_key = f"{self.redis_prefix}:strikes:{client_ip}"
            try:
                raw = await asyncio.wait_for(
                    self._client.get(strike_key), timeout=self.lookup_timeout
                )
                if raw is not None:
                    strikes = max(strikes, int(raw))
            except Exception as exc:
                self._warn_rate_limited(f"Tarpit Redis read failed (fail-open): {exc}")
        delay = self._delay_for_strikes(strikes)
        if delay > 0.0:
            await asyncio.sleep(delay)
        return delay


class AsyncRedisLogShipper:
    """Out-of-band, Fail-Open Redis Streams log shipper backed by a bounded queue."""

    def __init__(
        self,
        redis_url: str,
        stream_key: str = "soc:logs",
        queue_maxsize: int = 1000,
        stream_maxlen: int = 10000,
        socket_timeout: float = 0.5,
        redis_password: str | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.stream_key = stream_key
        self.stream_maxlen = stream_maxlen
        self.socket_timeout = socket_timeout

        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=queue_maxsize)
        self._client: Any | None = None
        self._worker_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._last_warn_ts: float = 0.0

        self.enqueued_count: int = 0
        self.dropped_count: int = 0
        self.sent_count: int = 0

    async def start(self) -> None:
        self._stop_event.clear()
        if self._client is None:
            try:
                self._client = redis.from_url(
                    self.redis_url,
                    **_redis_connect_kwargs(
                        self.redis_url,
                        self.redis_password,
                        decode_responses=True,
                        socket_connect_timeout=self.socket_timeout,
                        socket_timeout=self.socket_timeout,
                        retry_on_timeout=False,
                    ),
                )
            except Exception as exc:
                self._warn_rate_limited(f"Redis client init failed (fail-open): {exc}")
                self._client = None

        self._worker_task = asyncio.create_task(self._run(), name="guard-redis-shipper")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._worker_task is not None:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
            self._worker_task = None
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def enqueue_nowait(self, log_record: dict[str, Any]) -> None:
        try:
            self._queue.put_nowait(log_record)
            self.enqueued_count += 1
        except asyncio.QueueFull:
            self.dropped_count += 1
            self._warn_rate_limited("Log queue full; dropping event (fail-open)")

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    async def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                record = await asyncio.wait_for(self._queue.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

            try:
                if self._client is None:
                    self.dropped_count += 1
                    self._warn_rate_limited("Redis client unavailable; dropping log (fail-open)")
                    continue
                payload = json.dumps(record, ensure_ascii=False)
                await self._client.xadd(
                    self.stream_key,
                    {"payload": payload},
                    maxlen=self.stream_maxlen,
                    approximate=True,
                )
                self.sent_count += 1
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.dropped_count += 1
                self._warn_rate_limited(f"Redis XADD failed (fail-open): {exc}")
            finally:
                self._queue.task_done()
