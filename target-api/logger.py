import asyncio
import json
import logging
import time
from typing import Any
from urllib.parse import parse_qsl, quote_plus, urlsplit

import redis.asyncio as redis

logger = logging.getLogger("target-api.logger")

SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "authorization",
)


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


def mask_body_preview(raw_bytes: bytes, max_bytes: int = 2048) -> str:
    """Return a masked, byte-bounded preview of a request body."""
    if not raw_bytes:
        return ""

    text = raw_bytes.decode("utf-8", errors="replace")
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            redacted = _redact_obj(parsed)
            return _truncate_utf8(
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
            return _truncate_utf8("&".join(redacted_parts), max_bytes)

    return _truncate_utf8(text, max_bytes)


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
        self._client: redis.Redis | None = None
        self._worker_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._last_warn_ts: float = 0.0

        self.enqueued_count: int = 0
        self.dropped_count: int = 0
        self.sent_count: int = 0

    async def start(self) -> None:
        self._stop_event.clear()
        try:
            kwargs: dict[str, Any] = {
                "decode_responses": True,
                "socket_connect_timeout": self.socket_timeout,
                "socket_timeout": self.socket_timeout,
                "retry_on_timeout": False,
            }
            if self.redis_password and urlsplit(self.redis_url).password is None:
                kwargs["password"] = self.redis_password
            self._client = redis.from_url(self.redis_url, **kwargs)
        except Exception as exc:  # pragma: no cover - defensive init
            self._warn_rate_limited(f"Redis client init failed (fail-open): {exc}")
            self._client = None

        self._worker_task = asyncio.create_task(self._run(), name="redis-log-shipper")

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
        """Never block request handling; drop silently if queue is saturated."""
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
