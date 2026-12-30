from __future__ import annotations

import json
import logging
from logging.handlers import RotatingFileHandler
import os
import time
from typing import Any

import httpx

from models import Tier1Event, ValidatedAlert
from url_safety import WebhookSSRFError, build_webhook_client, validate_webhook_url

logger = logging.getLogger("blue-core.siem")

VALID_SIEM_FORMATS = frozenset({"jsonl", "cef"})


def _escape_cef_header(value: str) -> str:
    return (
        str(value or "")
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _escape_cef_ext(value: str) -> str:
    return (
        str(value or "")
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def format_cef(
    event: Tier1Event,
    validated: ValidatedAlert,
    response: dict[str, Any] | None = None,
) -> str:
    """Format a validated alert into a single-line CEF:0 event string."""
    resp = response or {}
    severity = max(0, min(10, int(round((validated.risk_score or 0) / 10))))
    sig_id = _escape_cef_header(validated.mitre_attack_id or "UNKNOWN")
    name = _escape_cef_header(validated.attack_type or "Security Alert")
    harm_level = (
        validated.advice.harm_level if validated.advice is not None else "LIKELY_HARM"
    )
    action = str(resp.get("action") or validated.recommended_action or "NONE")
    ext_pairs = [
        ("src", validated.client_ip),
        ("request", event.endpoint),
        ("requestMethod", event.method),
        ("act", action),
        ("externalId", validated.request_id),
        ("cs1Label", "harmLevel"),
        ("cs1", harm_level),
        ("cs2Label", "validatorDecision"),
        ("cs2", validated.validator_decision),
        ("cn1Label", "riskScore"),
        ("cn1", str(validated.risk_score)),
        ("cn2Label", "ttlSeconds"),
        ("cn2", str(int(resp.get("ttl_seconds", 0) or 0))),
        ("msg", validated.evidence[:240]),
    ]
    ext = " ".join(f"{k}={_escape_cef_ext(v)}" for k, v in ext_pairs if v != "")
    return f"CEF:0|oh-my-security|Mini-SOC|2.1.0|{sig_id}|{name}|{severity}|{ext}"


def format_jsonl(
    event: Tier1Event,
    validated: ValidatedAlert,
    response: dict[str, Any] | None = None,
) -> str:
    """Format a validated alert into a compact single-line JSONL record."""
    resp = response or {}
    harm_level = (
        validated.advice.harm_level if validated.advice is not None else "LIKELY_HARM"
    )
    record = {
        "schema": "oh-my-security.siem.v1",
        "timestamp": validated.timestamp,
        "request_id": validated.request_id,
        "client_ip": validated.client_ip,
        "method": event.method,
        "endpoint": event.endpoint,
        "risk_score": validated.risk_score,
        "mitre_attack_id": validated.mitre_attack_id,
        "attack_type": validated.attack_type,
        "harm_level": harm_level,
        "action": str(resp.get("action") or validated.recommended_action or "NONE"),
        "ttl_seconds": int(resp.get("ttl_seconds", 0) or 0),
        "offense_count": int(resp.get("offense_count", 0) or 0),
        "validator_decision": validated.validator_decision,
        "triage_priority": event.triage_priority,
    }
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


class SIEMSink:
    """Fail-open HTTP (SSRF-guarded & IP-pinned) and rotating-file SIEM sink."""

    def __init__(
        self,
        sink_url: str = "",
        siem_format: str = "jsonl",
        file_path: str = "",
        timeout_seconds: float = 3.0,
        runtime_settings_key: str = "soc:settings",
        settings_cache_ttl: float = 5.0,
        allow_private_cidrs: list[str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_bytes: int = 5 * 1024 * 1024,
        backup_count: int = 3,
    ) -> None:
        self.sink_url = (sink_url or "").strip()
        fmt = (siem_format or "jsonl").strip().lower()
        self.siem_format = fmt if fmt in VALID_SIEM_FORMATS else "jsonl"
        self.file_path = (file_path or "").strip()
        self.timeout_seconds = max(0.2, float(timeout_seconds))
        self.runtime_settings_key = runtime_settings_key
        self.settings_cache_ttl = max(0.0, float(settings_cache_ttl))
        self.allow_private_cidrs = list(allow_private_cidrs or [])
        self._settings_cache_ts: float = -1e9
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        if self.sink_url:
            self._client = build_webhook_client(
                timeout=self.timeout_seconds,
                allow_private_cidrs=self.allow_private_cidrs,
                transport=transport,
            )

        self._file_handler: RotatingFileHandler | None = None
        if self.file_path:
            try:
                parent = os.path.dirname(os.path.abspath(self.file_path))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                self._file_handler = RotatingFileHandler(
                    self.file_path,
                    maxBytes=max_bytes,
                    backupCount=backup_count,
                    encoding="utf-8",
                )
                self._file_handler.setFormatter(logging.Formatter("%(message)s"))
            except Exception as exc:
                logger.warning("SIEM file sink init failed (fail-open): %s", exc)
                self._file_handler = None

    async def refresh_runtime_settings(self, redis_client: Any) -> None:
        now = time.monotonic()
        if (
            self.settings_cache_ttl > 0
            and (now - self._settings_cache_ts) < self.settings_cache_ttl
        ):
            return
        hgetall_fn = getattr(redis_client, "hgetall", None)
        if not callable(hgetall_fn):
            return
        try:
            stored = await hgetall_fn(self.runtime_settings_key) or {}
            if "siem_sink_url" in stored:
                next_url = str(stored["siem_sink_url"] or "").strip()
                if next_url != self.sink_url:
                    self.sink_url = next_url
                    if self.sink_url and self._client is None:
                        self._client = build_webhook_client(
                            timeout=self.timeout_seconds,
                            allow_private_cidrs=self.allow_private_cidrs,
                            transport=self._transport,
                        )
            if "siem_format" in stored:
                next_fmt = str(stored["siem_format"] or "jsonl").strip().lower()
                if next_fmt in VALID_SIEM_FORMATS:
                    self.siem_format = next_fmt
            self._settings_cache_ts = now
        except Exception as exc:
            logger.warning("SIEM runtime settings read failed (fail-open): %s", exc)

    async def aclose(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None
        if self._file_handler is not None:
            try:
                self._file_handler.close()
            except Exception:
                pass
            self._file_handler = None

    def _write_file(self, line: str) -> bool:
        if self._file_handler is None:
            return False
        try:
            record = logging.LogRecord(
                name="siem",
                level=logging.INFO,
                pathname="",
                lineno=0,
                msg=line,
                args=(),
                exc_info=None,
            )
            self._file_handler.emit(record)
            return True
        except Exception as exc:
            logger.warning("SIEM file write error (fail-open): %s", exc)
            return False

    async def emit(
        self,
        event: Tier1Event,
        validated: ValidatedAlert,
        response: dict[str, Any] | None = None,
        redis_client: Any | None = None,
    ) -> bool:
        if redis_client is not None:
            await self.refresh_runtime_settings(redis_client)

        if not self.sink_url and self._file_handler is None:
            return False

        line = (
            format_cef(event, validated, response)
            if self.siem_format == "cef"
            else format_jsonl(event, validated, response)
        )
        wrote_file = self._write_file(line)
        sent_http = False

        if self.sink_url and self._client is not None:
            try:
                validated_url = validate_webhook_url(
                    self.sink_url,
                    allow_private_cidrs=self.allow_private_cidrs,
                    resolve_dns=False,
                )
            except ValueError as exc:
                logger.warning("SIEM sink URL rejected by SSRF guard (fail-open): %s", exc)
                return wrote_file

            content_type = (
                "text/plain; charset=utf-8"
                if self.siem_format == "cef"
                else "application/x-ndjson; charset=utf-8"
            )
            try:
                resp = await self._client.post(
                    validated_url,
                    content=(line + "\n").encode("utf-8"),
                    headers={"Content-Type": content_type},
                )
                if resp.status_code >= 400:
                    logger.warning(
                        "SIEM HTTP delivery failed (fail-open): status=%d",
                        resp.status_code,
                    )
                else:
                    sent_http = True
            except WebhookSSRFError as exc:
                logger.warning("SIEM sink blocked by IP-pinned SSRF guard: %s", exc)
            except Exception as exc:
                logger.warning("SIEM HTTP delivery error (fail-open): %s", exc)

        return sent_http or wrote_file
