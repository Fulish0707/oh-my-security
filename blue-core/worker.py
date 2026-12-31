import asyncio
from collections import OrderedDict
from datetime import datetime, timezone
import json
import logging
import signal
import sys
import time
from typing import Any

import httpx
from qdrant_client import QdrantClient
import redis.asyncio as redis
from redis.exceptions import ResponseError

from config import redis_from_url_kwargs, settings
from containment import AutoContainmentGuard, _DETERMINISTIC_EXPLOIT_TOKENS
from ledger import IncidentLedger
from llm.client import LlamaServerClient, LLMClientError
from models import RawLogEvent, SLMVerdict, Tier1Event
from notifier import WebhookNotifier
from pack_loader import load_packs_from_dir
from rag.embedder import TextEmbedder
from rag.loader import seed_knowledge_base
from rag.retriever import ReadOnlyRAGRetriever
from siem import SIEMSink
from tier1_filter import Tier1Filter, normalize_endpoint_template
from url_safety import build_webhook_client, validate_webhook_url
from validator import PolicyValidator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("blue-core.worker")


async def ensure_consumer_group(client: redis.Redis) -> None:
    try:
        await client.xgroup_create(
            name=settings.log_stream_key,
            groupname=settings.consumer_group,
            id="0",
            mkstream=True,
        )
        logger.info(
            "Created consumer group '%s' on stream '%s'",
            settings.consumer_group,
            settings.log_stream_key,
        )
    except ResponseError as exc:
        if "BUSYGROUP" in str(exc):
            logger.info(
                "Consumer group '%s' already exists on '%s'",
                settings.consumer_group,
                settings.log_stream_key,
            )
        else:
            raise


def _init_rag_components() -> ReadOnlyRAGRetriever | None:
    try:
        qdrant = QdrantClient(url=settings.qdrant_url, timeout=10, check_compatibility=False)
        embedder = TextEmbedder(model_name=settings.embedding_model)
        extra_docs = (
            load_packs_from_dir(settings.rule_packs_dir)["knowledge_docs"]
            if settings.rule_packs_dir
            else None
        )
        seed_knowledge_base(
            qdrant,
            settings.qdrant_collection,
            embedder,
            extra_docs=extra_docs,
        )
        logger.info(
            "Read-Only RAG ready (url=%s, collection=%s, model=%s, dim=%d)",
            settings.qdrant_url,
            settings.qdrant_collection,
            settings.embedding_model,
            embedder.dim,
        )
        return ReadOnlyRAGRetriever(qdrant, settings.qdrant_collection, embedder)
    except Exception as exc:
        logger.warning("RAG initialization failed (continuing without RAG context): %s", exc)
        return None


def _build_p2_fast_verdict(event: Tier1Event) -> SLMVerdict:
    """Deterministic verdict for P2 high-rate floods to preserve GPU capacity for P0/P1."""
    tok_set = set(event.features.suspicious_tokens)
    if "cmd_injection" in tok_set:
        mitre = "T1059"
        attack_type = "OS Command Injection Flood (P2 Fast-Path)"
    elif "jwt_alg_none_tamper" in tok_set:
        mitre = "T1550"
        attack_type = "JWT Tampering Flood (P2 Fast-Path)"
    elif tok_set:
        mitre = "T1190"
        attack_type = "SQLi / Exploit Flood (P2 Fast-Path)"
    else:
        mitre = "T1110"
        attack_type = "Rate Limit / Auth Flood (P2 Fast-Path)"
    return SLMVerdict(
        risk_score=85,
        is_malicious=True,
        attack_type=attack_type,
        prompt_injection_detected=False,
        mitre_attack_id=mitre,
        evidence="P2 high-rate flood fast-pathed deterministically (GPU preserved for P0/P1).",
        recommended_action="BLOCK_IP",
        proposed_rule=f"deny {event.client_ip};",
    )


def _build_warmup_fallback_verdict(event: Tier1Event) -> SLMVerdict | None:
    """Zero-blind-window deterministic verdict for high-confidence threats during GPU warmup."""
    tok_set = set(event.features.suspicious_tokens)
    reasons = event.tier1_reasons
    if event.prompt_injection_detected:
        return SLMVerdict(
            risk_score=95,
            is_malicious=True,
            attack_type="Prompt Injection Attempt (Warmup Fallback)",
            prompt_injection_detected=True,
            mitre_attack_id="AML.T0051",
            evidence="Deterministic Tier 1 prompt injection verdict during SLM warmup/outage.",
            recommended_action="BLOCK_IP",
            proposed_rule=f"deny {event.client_ip};",
        )
    if any(r.startswith("canary_trap_hit:") for r in reasons):
        return SLMVerdict(
            risk_score=90,
            is_malicious=True,
            attack_type="Canary / Honeypot Trap Triggered (Warmup Fallback)",
            prompt_injection_detected=False,
            mitre_attack_id="T1595",
            evidence="Deterministic canary trap hit during SLM warmup/outage.",
            recommended_action="BLOCK_IP",
            proposed_rule=f"deny {event.client_ip};",
        )
    if any(r.startswith("bola_idor_cross_account:") for r in reasons):
        return SLMVerdict(
            risk_score=90,
            is_malicious=True,
            attack_type="BOLA / IDOR Cross-Account Access (Warmup Fallback)",
            prompt_injection_detected=False,
            mitre_attack_id="T1078",
            evidence="Deterministic BOLA/IDOR cross-account mismatch during SLM warmup/outage.",
            recommended_action="BLOCK_IP",
            proposed_rule=f"deny {event.client_ip};",
        )
    if "cmd_injection" in tok_set:
        return SLMVerdict(
            risk_score=92,
            is_malicious=True,
            attack_type="OS Command Injection (Warmup Fallback)",
            prompt_injection_detected=False,
            mitre_attack_id="T1059",
            evidence="Deterministic command injection signature during SLM warmup/outage.",
            recommended_action="BLOCK_IP",
            proposed_rule=f"deny {event.client_ip};",
        )
    if "jwt_alg_none_tamper" in tok_set:
        return SLMVerdict(
            risk_score=90,
            is_malicious=True,
            attack_type="JWT alg:none Tampering (Warmup Fallback)",
            prompt_injection_detected=False,
            mitre_attack_id="T1550",
            evidence="Deterministic JWT alg:none tampering during SLM warmup/outage.",
            recommended_action="BLOCK_IP",
            proposed_rule=f"deny {event.client_ip};",
        )
    if tok_set & _DETERMINISTIC_EXPLOIT_TOKENS:
        return SLMVerdict(
            risk_score=90,
            is_malicious=True,
            attack_type="SQLi / OWASP Exploit (Warmup Fallback)",
            prompt_injection_detected=False,
            mitre_attack_id="T1190",
            evidence="Deterministic exploit signature during SLM warmup/outage.",
            recommended_action="BLOCK_IP",
            proposed_rule=f"deny {event.client_ip};",
        )
    return None


async def _record_telemetry(
    client: redis.Redis,
    *,
    slm_latency_ms: float | None = None,
    warmup_fallback: bool = False,
) -> None:
    try:
        if slm_latency_ms is not None and callable(getattr(client, "hset", None)):
            await client.hset(
                settings.telemetry_key,
                "slm_last_latency_ms",
                f"{max(0.0, slm_latency_ms):.2f}",
            )
        if warmup_fallback and callable(getattr(client, "hincrby", None)):
            await client.hincrby(settings.telemetry_key, "slm_warmup_fallbacks_total", 1)
    except Exception:
        pass


class SLMVerdictCache:
    """Bounded TTL/LRU cache for repeated deterministic exploit payloads (never caches PI or tokenless events)."""

    def __init__(self, ttl_seconds: float = 60.0, maxsize: int = 512) -> None:
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self.maxsize = max(1, int(maxsize))
        self._store: OrderedDict[
            tuple[str, tuple[str, ...], int, tuple[str, ...]],
            tuple[float, SLMVerdict],
        ] = OrderedDict()
        self.hits: int = 0
        self.misses: int = 0

    @staticmethod
    def make_key(
        event: Tier1Event,
    ) -> tuple[str, tuple[str, ...], int, tuple[str, ...]] | None:
        if event.prompt_injection_detected or not event.features.suspicious_tokens:
            return None
        return (
            normalize_endpoint_template(event.endpoint),
            tuple(sorted(set(event.features.suspicious_tokens))),
            int(event.status_code // 100),
            tuple(sorted({r.split(":", 1)[0] for r in event.tier1_reasons})),
        )

    def get(self, event: Tier1Event) -> SLMVerdict | None:
        if self.ttl_seconds <= 0:
            return None
        key = self.make_key(event)
        if key is None:
            return None
        entry = self._store.get(key)
        if entry is None:
            self.misses += 1
            return None
        ts, verdict = entry
        if (time.monotonic() - ts) > self.ttl_seconds:
            self._store.pop(key, None)
            self.misses += 1
            return None
        self._store.move_to_end(key)
        self.hits += 1
        cloned = verdict.model_copy(deep=True)
        if cloned.recommended_action == "BLOCK_IP":
            cloned.proposed_rule = f"deny {event.client_ip};"
        return cloned

    def put(self, event: Tier1Event, verdict: SLMVerdict) -> None:
        if self.ttl_seconds <= 0:
            return
        # Never cache benign or low-risk verdicts (prevents cache-poisoning suppression)
        if not verdict.is_malicious or int(verdict.risk_score) < 70:
            return
        key = self.make_key(event)
        if key is None:
            return
        self._store[key] = (time.monotonic(), verdict.model_copy(deep=True))
        self._store.move_to_end(key)
        while len(self._store) > self.maxsize:
            self._store.popitem(last=False)


async def _handle_tier2_tier3(
    client: redis.Redis,
    result: Tier1Event,
    retriever: ReadOnlyRAGRetriever | None,
    llm_client: LlamaServerClient,
    validator: PolicyValidator,
    containment: AutoContainmentGuard | None = None,
    notifier: WebhookNotifier | None = None,
    siem_sink: SIEMSink | None = None,
    verdict_cache: SLMVerdictCache | None = None,
) -> tuple[bool, bool]:
    """Run Read-Only RAG -> Local SLM (or P2/cache/warmup fast-path) -> Deterministic Validator.

    Returns (alert_published, dlq_routed).
    """
    if (
        settings.enable_p2_fast_path
        and result.triage_priority == "P2"
        and not result.prompt_injection_detected
    ):
        verdict = _build_p2_fast_verdict(result)
    elif (cached := (verdict_cache.get(result) if verdict_cache is not None else None)) is not None:
        verdict = cached
    else:
        rag_chunks: list[dict[str, Any]] = []
        if retriever is not None:
            try:
                rag_chunks = await asyncio.to_thread(retriever.retrieve, result, 2)
            except Exception as exc:
                logger.warning("RAG retrieval failed for %s: %s", result.request_id, exc)

        try:
            t_slm = time.perf_counter()
            verdict = await llm_client.analyze(result, rag_chunks)
            await _record_telemetry(
                client,
                slm_latency_ms=(time.perf_counter() - t_slm) * 1000.0,
            )
            if verdict_cache is not None:
                verdict_cache.put(result, verdict)
        except LLMClientError as exc:
            fallback_verdict = _build_warmup_fallback_verdict(result)
            if fallback_verdict is not None:
                await _record_telemetry(client, warmup_fallback=True)
                logger.warning(
                    json.dumps(
                        {
                            "event": "tier3_warmup_fallback",
                            "request_id": result.request_id,
                            "mitre_attack_id": fallback_verdict.mitre_attack_id,
                            "error": str(exc),
                        },
                        ensure_ascii=False,
                    )
                )
                verdict = fallback_verdict
            else:
                dlq_record = {
                    "request_id": result.request_id,
                    "error": str(exc),
                    "rag_mitre_ids": [c.get("mitre_id", "") for c in rag_chunks],
                    "tier1_event": result.model_dump(),
                }
                await client.xadd(
                    settings.dlq_stream_key,
                    {"payload": json.dumps(dlq_record, ensure_ascii=False)},
                    maxlen=settings.dlq_stream_maxlen,
                    approximate=True,
                )
                logger.warning(
                    json.dumps(
                        {
                            "event": "tier3_dlq",
                            "request_id": result.request_id,
                            "rag_mitre_ids": dlq_record["rag_mitre_ids"],
                            "error": str(exc),
                        },
                        ensure_ascii=False,
                    )
                )
                return False, True

    validated = validator.validate(result, verdict)
    await client.xadd(
        settings.alerts_stream_key,
        {"payload": validated.model_dump_json()},
        maxlen=settings.alerts_stream_maxlen,
        approximate=True,
    )
    logger.info(
        json.dumps(
            {
                "event": "alert_validated",
                "request_id": validated.request_id,
                "client_ip": validated.client_ip,
                "risk_score": validated.risk_score,
                "mitre_attack_id": validated.mitre_attack_id,
                "recommended_action": validated.recommended_action,
                "validator_decision": validated.validator_decision,
                "triage_priority": result.triage_priority,
                "scenario_tag": validated.scenario_tag,
            },
            ensure_ascii=False,
        )
    )
    if containment is not None:
        resp = await containment.maybe_respond(
            client, settings.blocklist_key, result, validated, validator
        )
        if siem_sink is not None:
            await siem_sink.emit(result, validated, resp, redis_client=client)
        if notifier is not None:
            await notifier.maybe_notify(
                result,
                validated,
                resp,
                autopilot_mode=(
                    "observe"
                    if resp.get("reason") == "AUTO_ROLLBACK_MIXED_TRAFFIC_SPIKE"
                    else containment.autopilot_mode
                ),
                redis_client=client,
            )
    else:
        fallback_resp = {
            "action": "NONE",
            "reason": "CONTAINMENT_DISABLED",
            "offense_count": 0,
            "ttl_seconds": 0,
        }
        if siem_sink is not None:
            await siem_sink.emit(result, validated, fallback_resp, redis_client=client)
        if notifier is not None:
            await notifier.maybe_notify(
                result,
                validated,
                fallback_resp,
                autopilot_mode=settings.autopilot_mode,
                redis_client=client,
            )
    return True, False


async def _scheduled_digest_loop(
    client: redis.Redis,
    ledger: IncidentLedger | None,
    stop_event: asyncio.Event,
    poll_seconds: float = 60.0,
) -> None:
    """Periodically push an executive digest webhook when configured (strict fail-open)."""
    last_sent_ts = time.monotonic()
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=poll_seconds)
            break
        except asyncio.TimeoutError:
            pass
        except asyncio.CancelledError:
            break

        try:
            hgetall_fn = getattr(client, "hgetall", None)
            stored = await hgetall_fn(settings.runtime_settings_key) if callable(hgetall_fn) else {}
            stored = stored or {}
            interval_hours = int(
                stored.get("digest_interval_hours", str(settings.digest_interval_hours)) or 0
            )
            webhook_url = str(stored.get("webhook_url", settings.webhook_url) or "").strip()
            if interval_hours <= 0 or not webhook_url:
                continue
            try:
                safe_webhook_url = validate_webhook_url(
                    webhook_url,
                    allow_private_cidrs=settings.webhook_allow_private_cidrs,
                    resolve_dns=False,
                )
            except ValueError as exc:
                logger.warning("Scheduled digest webhook blocked by SSRF guard: %s", exc)
                continue
            now_mono = time.monotonic()
            if (now_mono - last_sent_ts) < interval_hours * 3600:
                continue

            total_logs = int(await client.xlen(settings.log_stream_key))
            tier1_count = int(await client.xlen(settings.tier1_stream_key))
            blocked_count = int(await client.hlen(settings.blocklist_key))
            deceive_count = int(await client.hlen(settings.deceive_key))
            noise_cut = (
                round(max(0.0, (1.0 - tier1_count / total_logs)) * 100.0, 1)
                if total_logs > 0
                else 0.0
            )
            ledger_summary = ledger.summary() if ledger is not None else {}
            text = (
                f"[AEGIS SCHEDULED DIGEST] logs={total_logs} | noise_cut={noise_cut}% | "
                f"blocked={blocked_count} | decoy={deceive_count} | "
                f"ledger_total={ledger_summary.get('total', 0)}"
            )
            body = {
                "event": "AEGIS_EXECUTIVE_DIGEST",
                "severity": "INFO",
                "text": text,
                "scheduled": True,
                "interval_hours": interval_hours,
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            async with build_webhook_client(
                timeout=settings.webhook_timeout_seconds,
                allow_private_cidrs=settings.webhook_allow_private_cidrs,
            ) as hc:
                r = await hc.post(safe_webhook_url, json=body)
            if r.status_code < 400:
                last_sent_ts = now_mono
                if ledger is not None:
                    ledger.record(
                        {
                            "request_id": "",
                            "client_ip": "system",
                            "action": "SCHEDULED_DIGEST_SENT",
                            "ttl_seconds": 0,
                            "offense_count": 0,
                            "risk_score": 0,
                            "mitre_attack_id": "",
                            "attack_type": "Executive Digest",
                            "reason": f"Scheduled digest sent (every {interval_hours}h)",
                            "autopilot_mode": settings.autopilot_mode,
                        }
                    )
            else:
                logger.warning("Scheduled digest returned HTTP %d (fail-open)", r.status_code)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("Scheduled digest loop error (fail-open): %s", exc)


async def run_worker() -> None:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    client = redis.from_url(
        settings.redis_url,
        **redis_from_url_kwargs(
            settings.redis_url,
            settings.redis_password,
            decode_responses=True,
        ),
    )
    tier1 = Tier1Filter(settings)

    retriever: ReadOnlyRAGRetriever | None = None
    llm_client: LlamaServerClient | None = None
    validator: PolicyValidator | None = None
    containment: AutoContainmentGuard | None = None
    notifier: WebhookNotifier | None = None
    siem_sink: SIEMSink | None = None
    ledger: IncidentLedger | None = None
    digest_task: asyncio.Task[None] | None = None

    if settings.enable_tier2_tier3:
        retriever = await asyncio.to_thread(_init_rag_components)
        llm_client = LlamaServerClient(
            base_url=settings.llama_server_url,
            timeout_seconds=settings.llm_timeout_seconds,
        )
        validator = PolicyValidator(whitelist_cidrs=settings.whitelist_cidrs)
        ledger = IncidentLedger(db_path=settings.ledger_db_path)
        containment = AutoContainmentGuard(
            enabled=settings.enable_auto_containment,
            ttl_seconds=settings.auto_containment_ttl_seconds,
            max_per_5m=settings.auto_containment_max_per_5m,
            autopilot_mode=settings.autopilot_mode,
            autopilot_mode_key=settings.autopilot_mode_key,
            ttl_ladder=settings.auto_containment_ttl_ladder,
            tarpit_strikes=settings.auto_tarpit_strikes,
            tarpit_ttl_seconds=settings.auto_tarpit_ttl_seconds,
            tarpit_redis_prefix=settings.tarpit_redis_prefix,
            recidivism_window_seconds=settings.recidivism_window_seconds,
            allowlist_key=settings.allowlist_key,
            enable_deception=settings.enable_deception,
            deceive_key=settings.deceive_key,
            deceive_ttl_seconds=settings.deceive_ttl_seconds,
            runtime_settings_key=settings.runtime_settings_key,
            auto_rollback_mixed_threshold=settings.auto_rollback_mixed_ip_threshold,
            ledger=ledger,
        )
        notifier = WebhookNotifier(
            webhook_url=settings.webhook_url,
            cooldown_seconds=settings.webhook_cooldown_seconds,
            timeout_seconds=settings.webhook_timeout_seconds,
            runtime_settings_key=settings.runtime_settings_key,
        )
        siem_sink = SIEMSink(
            sink_url=settings.siem_sink_url,
            siem_format=settings.siem_format,
            file_path=settings.siem_file_path,
            timeout_seconds=settings.webhook_timeout_seconds,
            runtime_settings_key=settings.runtime_settings_key,
            allow_private_cidrs=settings.webhook_allow_private_cidrs,
        )
        logger.info(
            "Tier 2/3 pipeline enabled (llama=%s, alerts=%s, dlq=%s)",
            settings.llama_server_url,
            settings.alerts_stream_key,
            settings.dlq_stream_key,
        )

    processed = 0
    escalated = 0
    alerts_count = 0
    dlq_count = 0
    verdict_cache = SLMVerdictCache(
        ttl_seconds=settings.slm_verdict_cache_ttl_seconds,
        maxsize=settings.slm_verdict_cache_maxsize,
    )
    tier3_queue: asyncio.PriorityQueue[tuple[int, int, str, Tier1Event]] = (
        asyncio.PriorityQueue(maxsize=max(16, settings.tier3_queue_maxsize))
    )
    _priority_rank = {"P0": 0, "P1": 1, "P2": 2}
    _enqueue_seq = 0
    tier3_tasks: list[asyncio.Task[None]] = []

    async def _tier3_consumer(worker_idx: int) -> None:
        nonlocal alerts_count, dlq_count
        while True:
            _prio, _seq, entry_id, result = await tier3_queue.get()
            try:
                assert llm_client is not None and validator is not None
                alerted, dlqed = await _handle_tier2_tier3(
                    client,
                    result,
                    retriever,
                    llm_client,
                    validator,
                    containment,
                    notifier,
                    siem_sink,
                    verdict_cache=verdict_cache,
                )
                alerts_count += int(alerted)
                dlq_count += int(dlqed)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(
                    "Tier 3 worker-%d failed for %s: %s", worker_idx, entry_id, exc
                )
            finally:
                try:
                    await client.xack(
                        settings.log_stream_key,
                        settings.consumer_group,
                        entry_id,
                    )
                except Exception as exc:
                    logger.warning("Failed to XACK %s: %s", entry_id, exc)
                tier3_queue.task_done()

    try:
        await ensure_consumer_group(client)
        digest_task = asyncio.create_task(_scheduled_digest_loop(client, ledger, stop_event))
        if settings.enable_tier2_tier3 and llm_client is not None and validator is not None:
            tier3_tasks = [
                asyncio.create_task(_tier3_consumer(i)) for i in range(2)
            ]
        logger.info(
            "blue-core worker started (stream=%s -> %s, decoupled_tier3=%d)",
            settings.log_stream_key,
            settings.tier1_stream_key,
            len(tier3_tasks),
        )

        while not stop_event.is_set():
            try:
                messages = await client.xreadgroup(
                    groupname=settings.consumer_group,
                    consumername=settings.consumer_name,
                    streams={settings.log_stream_key: ">"},
                    count=20,
                    block=1000,
                )
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("Redis XREADGROUP error: %s", exc)
                await asyncio.sleep(1.0)
                continue

            if not messages:
                continue

            for _stream_name, entries in messages:
                for entry_id, fields in entries:
                    deferred_ack = False
                    try:
                        raw_payload = fields.get("payload", "{}")
                        event = RawLogEvent.model_validate_json(raw_payload)
                        processed += 1

                        result = tier1.evaluate(event)
                        if result is not None:
                            escalated += 1
                            await client.xadd(
                                settings.tier1_stream_key,
                                {"payload": result.model_dump_json()},
                                maxlen=settings.tier1_stream_maxlen,
                                approximate=True,
                            )
                            logger.info(
                                json.dumps(
                                    {
                                        "event": "tier1_escalated",
                                        "request_id": result.request_id,
                                        "client_ip": result.client_ip,
                                        "endpoint": result.endpoint,
                                        "prompt_injection_detected": result.prompt_injection_detected,
                                        "reasons": result.tier1_reasons,
                                        "scenario_tag": result.scenario_tag,
                                    },
                                    ensure_ascii=False,
                                )
                            )

                            if tier3_tasks:
                                _enqueue_seq += 1
                                item = (
                                    _priority_rank.get(result.triage_priority, 1),
                                    _enqueue_seq,
                                    entry_id,
                                    result,
                                )
                                try:
                                    tier3_queue.put_nowait(item)
                                except asyncio.QueueFull:
                                    await tier3_queue.put(item)
                                deferred_ack = True
                    except Exception as exc:
                        logger.warning("Failed to process entry %s: %s", entry_id, exc)
                    finally:
                        if not deferred_ack:
                            try:
                                await client.xack(
                                    settings.log_stream_key,
                                    settings.consumer_group,
                                    entry_id,
                                )
                            except Exception as exc:
                                logger.warning("Failed to XACK %s: %s", entry_id, exc)

            if processed % 25 == 0 and processed > 0:
                logger.info(
                    "Pipeline stats: processed=%d escalated=%d dropped=%d alerts=%d dlq=%d cache_hits=%d tier3_q=%d",
                    processed,
                    escalated,
                    processed - escalated,
                    alerts_count,
                    dlq_count,
                    verdict_cache.hits,
                    tier3_queue.qsize(),
                )
    finally:
        for task in tier3_tasks:
            task.cancel()
        if tier3_tasks:
            await asyncio.gather(*tier3_tasks, return_exceptions=True)
        if digest_task is not None:
            digest_task.cancel()
            try:
                await digest_task
            except (asyncio.CancelledError, Exception):
                pass
        if notifier is not None:
            await notifier.aclose()
        if siem_sink is not None:
            await siem_sink.aclose()
        if llm_client is not None:
            await llm_client.aclose()
        await client.aclose()
        logger.info(
            "blue-core worker stopped (processed=%d escalated=%d alerts=%d dlq=%d)",
            processed,
            escalated,
            alerts_count,
            dlq_count,
        )


if __name__ == "__main__":
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        sys.exit(0)
