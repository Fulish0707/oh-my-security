import asyncio
from collections import OrderedDict, deque
import logging
import random
import time
from typing import Any
from urllib.parse import urlsplit

import redis.asyncio as redis

logger = logging.getLogger("target-api.tarpit")


class AdaptiveTarpit:
    """Progressive, jittered per-IP delay backed by optional Fail-Open Redis state.

    - Zero delay for benign IPs (no strikes).
    - Bounded memory via sliding-window eviction and max_tracked_ips cap.
    - Strikes: canary hit = +3, HTTP >= 500 = +2, every 3rd HTTP 401 in window = +1.
    """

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

        self._client: redis.Redis | None = None
        self._last_warn_ts: float = 0.0
        self._strikes: OrderedDict[str, deque[tuple[float, int]]] = OrderedDict()
        self._auth_401_ts: OrderedDict[str, deque[float]] = OrderedDict()

    def _warn_rate_limited(self, msg: str, interval: float = 10.0) -> None:
        now = time.monotonic()
        if now - self._last_warn_ts >= interval:
            self._last_warn_ts = now
            logger.warning(msg)

    async def start(self) -> None:
        if not self.enabled or not self.redis_url:
            return
        try:
            kwargs: dict[str, Any] = {
                "decode_responses": True,
                "socket_connect_timeout": self.lookup_timeout,
                "socket_timeout": self.lookup_timeout,
                "retry_on_timeout": False,
            }
            if self.redis_password and urlsplit(self.redis_url).password is None:
                kwargs["password"] = self.redis_password
            self._client = redis.from_url(self.redis_url, **kwargs)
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
        """Record an HTTP outcome and return active strike count within the window."""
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
        """Record outcome locally and mirror strikes to shared Redis (Fail-Open)."""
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

    def compute_delay_seconds(
        self,
        client_ip: str,
        now: float | None = None,
    ) -> float:
        """Return jittered delay in seconds (0.0 for clean/benign IPs)."""
        if not self.enabled:
            return 0.0
        ts = time.monotonic() if now is None else now
        strikes = self._prune_strikes(client_ip, ts)
        return self._delay_for_strikes(strikes)

    async def maybe_delay(self, client_ip: str) -> float:
        """Sleep asynchronously if client_ip has active local or shared Redis tarpit strikes."""
        if not self.enabled:
            return 0.0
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
