from collections import OrderedDict
import logging
import time
from typing import Any

import httpx

from config import settings
from models import Tier1Event, ValidatedAlert
from url_safety import build_webhook_client, validate_webhook_url

logger = logging.getLogger("blue-core.notifier")


def classify_notification(
    event: Tier1Event,
    validated: ValidatedAlert,
    response: dict[str, Any],
) -> tuple[str, str] | None:
    """Return (category, severity) ONLY for high-signal events worth waking a human.

    Routine 1st-offense auto-blocks and Level 1 shadow tarpits return None.
    """
    if (
        validated.validator_decision == "REJECTED_TO_ALERT"
        or "INTERNAL_COMPROMISE_OR_SPOOFING" in (validated.validator_reason or "")
    ):
        return ("INTERNAL_SPOOFING", "CRITICAL")

    if response.get("reason") == "AUTO_ROLLBACK_MIXED_TRAFFIC_SPIKE":
        return ("AUTO_ROLLBACK", "CRITICAL")

    if response.get("reason") == "CIRCUIT_BREAKER_OPEN_TARPIT_FALLBACK":
        return ("CIRCUIT_BREAKER_OPEN", "HIGH")

    if response.get("action") == "BLOCK_IP" and int(response.get("offense_count", 0) or 0) >= 2:
        return ("RECIDIVISM_ESCALATION", "HIGH")

    if (
        (event.triage_priority == "P0" or validated.risk_score >= 90)
        and response.get("action") in ("OBSERVE", "NONE")
        and response.get("reason") != "DYNAMIC_ALLOWLISTED"
    ):
        return ("UNCONTAINED_P0", "CRITICAL")

    return None


class WebhookNotifier:
    """Fail-open, deduplicated out-of-band webhook notifier for unattended operation."""

    def __init__(
        self,
        webhook_url: str = "",
        cooldown_seconds: float = 300.0,
        timeout_seconds: float = 3.0,
        max_keys: int = 1000,
        transport: httpx.AsyncBaseTransport | None = None,
        runtime_settings_key: str = "soc:settings",
        settings_cache_ttl: float = 5.0,
        allow_private_cidrs: list[str] | None = None,
    ) -> None:
        self.webhook_url = (webhook_url or "").strip()
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self.timeout_seconds = max(0.2, float(timeout_seconds))
        self.max_keys = max(1, int(max_keys))
        self.runtime_settings_key = runtime_settings_key
        self.settings_cache_ttl = max(0.0, float(settings_cache_ttl))
        self.allow_private_cidrs = (
            list(allow_private_cidrs)
            if allow_private_cidrs is not None
            else list(settings.webhook_allow_private_cidrs)
        )
        self._settings_cache_ts: float = -1e9
        self._transport = transport
        self._last_sent: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._client: httpx.AsyncClient | None = None
        if self.webhook_url:
            self._client = build_webhook_client(
                timeout=httpx.Timeout(self.timeout_seconds),
                allow_private_cidrs=self.allow_private_cidrs,
                transport=transport,
            )

    async def refresh_runtime_settings(self, redis_client: Any) -> None:
        now = time.monotonic()
        if self.settings_cache_ttl > 0 and (now - self._settings_cache_ts) < self.settings_cache_ttl:
            return
        hgetall_fn = getattr(redis_client, "hgetall", None)
        if not callable(hgetall_fn):
            return
        try:
            stored = await hgetall_fn(self.runtime_settings_key) or {}
            if "webhook_url" in stored:
                next_url = str(stored["webhook_url"] or "").strip()
                if next_url != self.webhook_url:
                    self.webhook_url = next_url
                    if self.webhook_url and self._client is None:
                        self._client = build_webhook_client(
                            timeout=httpx.Timeout(self.timeout_seconds),
                            allow_private_cidrs=self.allow_private_cidrs,
                            transport=self._transport,
                        )
            if "webhook_cooldown_seconds" in stored:
                self.cooldown_seconds = max(0.0, float(stored["webhook_cooldown_seconds"]))
            self._settings_cache_ts = now
        except Exception as exc:
            logger.warning("Webhook runtime settings read failed (fail-open): %s", exc)

    async def aclose(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _in_cooldown(self, key: tuple[str, str], now: float) -> bool:
        last = self._last_sent.get(key)
        if last is None:
            return False
        return (now - last) < self.cooldown_seconds

    def _mark_sent(self, key: tuple[str, str], now: float) -> None:
        self._last_sent[key] = now
        self._last_sent.move_to_end(key)
        while len(self._last_sent) > self.max_keys:
            self._last_sent.popitem(last=False)

    async def maybe_notify(
        self,
        event: Tier1Event,
        validated: ValidatedAlert,
        response: dict[str, Any],
        autopilot_mode: str = "guarded_auto",
        now: float | None = None,
        redis_client: Any | None = None,
    ) -> bool:
        if redis_client is not None:
            await self.refresh_runtime_settings(redis_client)
        if not self.webhook_url or self._client is None:
            return False

        try:
            target_url = validate_webhook_url(
                self.webhook_url,
                allow_private_cidrs=self.allow_private_cidrs,
                resolve_dns=False,
            )
        except ValueError as exc:
            logger.warning("Webhook URL blocked by SSRF guard (fail-open): %s", exc)
            return False

        classified = classify_notification(event, validated, response)
        if classified is None:
            return False

        category, severity = classified
        ts = time.monotonic() if now is None else now
        dedup_key = (category, event.client_ip)
        if self.cooldown_seconds > 0 and self._in_cooldown(dedup_key, ts):
            return False

        offense_count = int(response.get("offense_count", 0) or 0)
        ttl_seconds = int(response.get("ttl_seconds", 0) or 0)
        action = str(response.get("action", "NONE"))
        text = (
            f"[AEGIS {severity}] {category}: {event.client_ip} "
            f"({validated.mitre_attack_id} · risk {validated.risk_score} · action={action}"
            + (f" · offense #{offense_count} · ttl={ttl_seconds}s" if offense_count >= 2 else "")
            + ")"
        )
        payload = {
            "event": category,
            "severity": severity,
            "text": text,
            "client_ip": event.client_ip,
            "mitre_attack_id": validated.mitre_attack_id,
            "attack_type": validated.attack_type,
            "risk_score": validated.risk_score,
            "action": action,
            "offense_count": offense_count,
            "ttl_seconds": ttl_seconds,
            "autopilot_mode": autopilot_mode,
            "request_id": event.request_id,
            "timestamp": event.timestamp,
        }

        try:
            resp = await self._client.post(target_url, json=payload)
            if resp.status_code >= 400:
                logger.warning(
                    "Webhook delivery failed (fail-open): status=%d category=%s",
                    resp.status_code,
                    category,
                )
                return False
            self._mark_sent(dedup_key, ts)
            return True
        except Exception as exc:
            logger.warning("Webhook delivery error (fail-open): %s", exc)
            return False
