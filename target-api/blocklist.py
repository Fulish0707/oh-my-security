import asyncio
from datetime import datetime, timezone
import ipaddress
import json
import logging
import time
from typing import Any
from urllib.parse import urlsplit

import redis.asyncio as redis

logger = logging.getLogger("target-api.blocklist")


def _canonicalize_ip(raw_ip: str) -> str:
    candidate = raw_ip.strip()
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return candidate
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


class FailOpenBlocklist:
    """Dynamic Redis Hash blocklist lookup that strictly fails open on any error/timeout."""

    def __init__(
        self,
        redis_url: str,
        blocklist_key: str = "soc:blocklist",
        enabled: bool = True,
        lookup_timeout: float = 0.15,
        redis_password: str | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.redis_password = redis_password
        self.blocklist_key = blocklist_key
        self.enabled = enabled
        self.lookup_timeout = lookup_timeout
        self._client: redis.Redis | None = None
        self._last_warn_ts: float = 0.0

    async def start(self) -> None:
        if not self.enabled:
            return
        try:
            kwargs: dict[str, Any] = {
                "decode_responses": True,
                "socket_connect_timeout": 0.1,
                "socket_timeout": 0.1,
                "retry_on_timeout": False,
            }
            if self.redis_password and urlsplit(self.redis_url).password is None:
                kwargs["password"] = self.redis_password
            self._client = redis.from_url(self.redis_url, **kwargs)
        except Exception as exc:  # pragma: no cover - defensive init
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

    async def is_blocked(self, client_ip: str) -> bool:
        if not self.enabled or self._client is None:
            return False
        canonical_ip = _canonicalize_ip(client_ip)
        try:
            hget_fn = getattr(self._client, "hget", None)
            if callable(hget_fn):
                raw = await asyncio.wait_for(
                    hget_fn(self.blocklist_key, canonical_ip),
                    timeout=self.lookup_timeout,
                )
                if raw is None:
                    return False
                if isinstance(raw, str) and raw.startswith("{"):
                    try:
                        entry = json.loads(raw)
                        expires_str = entry.get("expires_at")
                        if expires_str:
                            exp_dt = datetime.fromisoformat(
                                str(expires_str).replace("Z", "+00:00")
                            )
                            if exp_dt.tzinfo is None:
                                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                            if datetime.now(timezone.utc) >= exp_dt:
                                return False
                    except (ValueError, TypeError):
                        pass
                return True

            result = await asyncio.wait_for(
                self._client.hexists(self.blocklist_key, canonical_ip),
                timeout=self.lookup_timeout,
            )
            return bool(result)
        except Exception as exc:
            self._warn_rate_limited(f"Blocklist lookup failed (fail-open): {exc}")
            return False
