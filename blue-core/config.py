import os
from typing import Any
from urllib.parse import urlsplit


def redis_from_url_kwargs(
    redis_url: str,
    redis_password: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build kwargs for redis.from_url(), passing REDIS_PASSWORD separately when not in URL."""
    kwargs = dict(extra)
    if redis_password and urlsplit(redis_url).password is None:
        kwargs["password"] = redis_password
    return kwargs


class Settings:
    def __init__(self) -> None:
        self.redis_url: str = os.getenv("REDIS_URL", "redis://redis:6379/0")
        self.redis_password: str = os.getenv("REDIS_PASSWORD", "")
        self.log_stream_key: str = os.getenv("LOG_STREAM_KEY", "soc:logs")
        self.tier1_stream_key: str = os.getenv("TIER1_STREAM_KEY", "soc:tier1_events")
        self.alerts_stream_key: str = os.getenv("ALERTS_STREAM_KEY", "soc:alerts")
        self.dlq_stream_key: str = os.getenv("DLQ_STREAM_KEY", "soc:dlq")
        self.blocklist_key: str = os.getenv("BLOCKLIST_KEY", "soc:blocklist")
        self.consumer_group: str = os.getenv("CONSUMER_GROUP", "blue-core-group")
        self.consumer_name: str = os.getenv("CONSUMER_NAME", "worker-1")
        self.tier1_stream_maxlen: int = int(os.getenv("TIER1_STREAM_MAXLEN", "5000"))
        self.alerts_stream_maxlen: int = int(os.getenv("ALERTS_STREAM_MAXLEN", "5000"))
        self.dlq_stream_maxlen: int = int(os.getenv("DLQ_STREAM_MAXLEN", "1000"))

        # Tier 1 escalation thresholds
        self.pii_response_bytes_threshold: int = int(
            os.getenv("PII_RESPONSE_BYTES_THRESHOLD", "4096")
        )
        self.cumulative_pii_bytes_5m_threshold: int = int(
            os.getenv("CUMULATIVE_PII_BYTES_5M_THRESHOLD", "20000")
        )
        self.req_count_1m_threshold: int = int(os.getenv("REQ_COUNT_1M_THRESHOLD", "30"))
        self.unique_offsets_5m_threshold: int = int(
            os.getenv("UNIQUE_OFFSETS_5M_THRESHOLD", "5")
        )
        self.global_unique_offsets_5m_threshold: int = int(
            os.getenv("GLOBAL_UNIQUE_OFFSETS_5M_THRESHOLD", "6")
        )
        self.unique_customer_ids_5m_threshold: int = int(
            os.getenv("UNIQUE_CUSTOMER_IDS_5M_THRESHOLD", "6")
        )
        self.sequential_customer_id_run_threshold: int = int(
            os.getenv("SEQUENTIAL_CUSTOMER_ID_RUN_THRESHOLD", "5")
        )
        self.auth_401_1m_threshold: int = int(os.getenv("AUTH_401_1M_THRESHOLD", "6"))
        self.global_auth_401_1m_threshold: int = int(
            os.getenv("GLOBAL_AUTH_401_1M_THRESHOLD", "10")
        )
        self.dedup_window_seconds: float = float(os.getenv("DEDUP_WINDOW_SECONDS", "5.0"))
        self.dedup_max_per_window: int = int(os.getenv("DEDUP_MAX_PER_WINDOW", "2"))
        self.global_dedup_window_seconds: float = float(
            os.getenv("GLOBAL_DEDUP_WINDOW_SECONDS", "5.0")
        )
        self.global_dedup_max_per_window: int = int(
            os.getenv("GLOBAL_DEDUP_MAX_PER_WINDOW", "8")
        )
        # Phase 16: Long-horizon (1h) window & decaying actor risk
        self.long_window_seconds: float = float(os.getenv("LONG_WINDOW_SECONDS", "3600.0"))
        self.long_unique_offsets_1h_threshold: int = int(
            os.getenv("LONG_UNIQUE_OFFSETS_1H_THRESHOLD", "12")
        )
        self.long_unique_customer_ids_1h_threshold: int = int(
            os.getenv("LONG_UNIQUE_CUSTOMER_IDS_1H_THRESHOLD", "12")
        )
        self.actor_risk_half_life_seconds: float = float(
            os.getenv("ACTOR_RISK_HALF_LIFE_SECONDS", "600.0")
        )
        self.actor_risk_escalation_threshold: float = float(
            os.getenv("ACTOR_RISK_ESCALATION_THRESHOLD", "60.0")
        )
        # Phase 16: Short-TTL auto-containment with anti-Self-DoS circuit breaker
        self.enable_auto_containment: bool = (
            os.getenv("ENABLE_AUTO_CONTAINMENT", "true").strip().lower() in ("1", "true", "yes")
        )
        self.auto_containment_ttl_seconds: int = int(
            os.getenv("AUTO_CONTAINMENT_TTL_SECONDS", "300")
        )
        self.auto_containment_max_per_5m: int = int(
            os.getenv("AUTO_CONTAINMENT_MAX_PER_5M", "10")
        )
        # Phase 24: Autonomous response ladder, autopilot modes & persistent ledger
        raw_mode = os.getenv("AUTOPILOT_MODE", "guarded_auto").strip().lower()
        self.autopilot_mode: str = (
            raw_mode if raw_mode in ("observe", "guarded_auto", "strict_auto") else "guarded_auto"
        )
        self.autopilot_mode_key: str = os.getenv("AUTOPILOT_MODE_KEY", "soc:autopilot_mode")
        raw_ladder = os.getenv("AUTO_CONTAINMENT_TTL_LADDER", "300,1800,21600,86400")
        parsed_ladder: list[int] = []
        for part in raw_ladder.split(","):
            part = part.strip()
            if part:
                try:
                    val = int(part)
                    if val > 0:
                        parsed_ladder.append(val)
                except ValueError:
                    pass
        self.auto_containment_ttl_ladder: list[int] = parsed_ladder or [300, 1800, 21600, 86400]
        self.auto_tarpit_strikes: int = int(os.getenv("AUTO_TARPIT_STRIKES", "2"))
        self.auto_tarpit_ttl_seconds: int = int(os.getenv("AUTO_TARPIT_TTL_SECONDS", "120"))
        self.tarpit_redis_prefix: str = os.getenv("TARPIT_REDIS_PREFIX", "soc:tarpit")
        self.recidivism_window_seconds: int = int(
            os.getenv("RECIDIVISM_WINDOW_SECONDS", "86400")
        )
        self.ledger_db_path: str = os.getenv("LEDGER_DB_PATH", "/app/data/ledger.db")
        # Phase 26: Dynamic false-positive allowlist & out-of-band webhook notifier
        self.allowlist_key: str = os.getenv("ALLOWLIST_KEY", "soc:allowlist")
        self.allowlist_meta_key: str = os.getenv("ALLOWLIST_META_KEY", "soc:allowlist:meta")
        self.webhook_url: str = os.getenv("WEBHOOK_URL", "").strip()
        self.webhook_cooldown_seconds: float = float(
            os.getenv("WEBHOOK_COOLDOWN_SECONDS", "300.0")
        )
        self.webhook_timeout_seconds: float = float(
            os.getenv("WEBHOOK_TIMEOUT_SECONDS", "3.0")
        )
        raw_webhook_allow = os.getenv("WEBHOOK_ALLOW_PRIVATE_CIDRS", "")
        self.webhook_allow_private_cidrs: list[str] = [
            c.strip() for c in raw_webhook_allow.split(",") if c.strip()
        ]
        # Phase 42: Observability & fail-open SIEM sink (CEF / JSONL)
        self.siem_sink_url: str = os.getenv("SIEM_SINK_URL", "").strip()
        raw_siem_fmt = os.getenv("SIEM_FORMAT", "jsonl").strip().lower()
        self.siem_format: str = raw_siem_fmt if raw_siem_fmt in ("jsonl", "cef") else "jsonl"
        self.siem_file_path: str = os.getenv("SIEM_FILE_PATH", "").strip()
        self.telemetry_key: str = os.getenv("TELEMETRY_KEY", "soc:telemetry")
        # Phase 28: Deceptive Shadow-Sandbox (DECEIVE)
        self.enable_deception: bool = (
            os.getenv("ENABLE_DECEPTION", "true").strip().lower() in ("1", "true", "yes")
        )
        self.deceive_key: str = os.getenv("DECEIVE_KEY", "soc:deceive")
        self.deceive_ttl_seconds: int = int(os.getenv("DECEIVE_TTL_SECONDS", "600"))
        # Phase 21: P2 high-rate flood GPU bypass
        self.enable_p2_fast_path: bool = (
            os.getenv("ENABLE_P2_FAST_PATH", "true").strip().lower() in ("1", "true", "yes")
        )
        self.entropy_threshold: float = float(os.getenv("ENTROPY_THRESHOLD", "4.6"))
        self.entropy_min_length: int = int(os.getenv("ENTROPY_MIN_LENGTH", "40"))

        # Tier 2 (Read-Only Qdrant RAG)
        self.qdrant_url: str = os.getenv("QDRANT_URL", "http://qdrant:6333")
        self.qdrant_collection: str = os.getenv("QDRANT_COLLECTION", "security_knowledge")
        self.embedding_model: str = os.getenv("EMBEDDING_MODEL", "BAAI/bge-small-en-v1.5")

        # Semantic Prompt Injection Guardrail (FN-10, CPU/ONNX)
        self.enable_semantic_pi_guard: bool = (
            os.getenv("ENABLE_SEMANTIC_PI_GUARD", "true").strip().lower() in ("1", "true", "yes")
        )
        self.semantic_pi_threshold: float = float(os.getenv("SEMANTIC_PI_THRESHOLD", "0.74"))

        # Tier 3 (Local SLM via llama-server)
        self.enable_tier2_tier3: bool = (
            os.getenv("ENABLE_TIER2_TIER3", "true").strip().lower() in ("1", "true", "yes")
        )
        self.llama_server_url: str = os.getenv("LLAMA_SERVER_URL", "http://llama-server:8080")
        self.llm_timeout_seconds: float = float(os.getenv("LLM_TIMEOUT_SECONDS", "15.0"))
        self.slm_verdict_cache_ttl_seconds: float = float(
            os.getenv("SLM_VERDICT_CACHE_TTL_SECONDS", "60.0")
        )
        self.slm_verdict_cache_maxsize: int = int(
            os.getenv("SLM_VERDICT_CACHE_MAXSIZE", "512")
        )
        self.tier3_queue_maxsize: int = int(os.getenv("TIER3_QUEUE_MAXSIZE", "256"))

        # Deterministic Validator whitelist
        raw_cidrs = os.getenv("WHITELIST_CIDRS", "127.0.0.0/8,::1/128,10.0.0.0/24")
        self.whitelist_cidrs: list[str] = [c.strip() for c in raw_cidrs.split(",") if c.strip()]

        # Dashboard API security (RT-04) & Phase 29 commercial auth/config
        self.soc_api_key: str = os.getenv("SOC_API_KEY", "mini-soc-dev-key")
        self.admin_username: str = os.getenv("ADMIN_USERNAME", "admin")
        self.admin_password: str = os.getenv("ADMIN_PASSWORD", "aegis-admin")
        self.admin_password_hash: str = os.getenv("ADMIN_PASSWORD_HASH", "").strip()
        self.viewer_username: str = os.getenv("VIEWER_USERNAME", "").strip()
        self.viewer_password: str = os.getenv("VIEWER_PASSWORD", "")
        self.viewer_password_hash: str = os.getenv("VIEWER_PASSWORD_HASH", "").strip()
        self.session_secret: str = os.getenv("SESSION_SECRET", "").strip() or self.soc_api_key
        self.session_ttl_seconds: int = int(os.getenv("SESSION_TTL_SECONDS", "43200"))
        self.route_policies_key: str = os.getenv("ROUTE_POLICIES_KEY", "soc:route_policies")
        self.custom_rules_key: str = os.getenv("CUSTOM_RULES_KEY", "soc:custom_rules")
        self.custom_rules_hits_key: str = os.getenv(
            "CUSTOM_RULES_HITS_KEY", "soc:custom_rules:hits"
        )
        self.rule_packs_dir: str = os.getenv("RULE_PACKS_DIR", "").strip()
        self.runtime_settings_key: str = os.getenv("RUNTIME_SETTINGS_KEY", "soc:settings")
        self.canary_paths_key: str = os.getenv("CANARY_PATHS_KEY", "soc:canary_paths")
        self.admin_hash_key: str = os.getenv("ADMIN_HASH_KEY", "soc:auth:admin_hash")
        self.session_epoch_key: str = os.getenv("SESSION_EPOCH_KEY", "soc:auth:session_epoch")
        self.revoked_jti_prefix: str = os.getenv("REVOKED_JTI_PREFIX", "soc:auth:revoked_jti")
        self.api_keys_key: str = os.getenv("API_KEYS_KEY", "soc:auth:api_keys")
        self.api_keys_last_used_key: str = os.getenv(
            "API_KEYS_LAST_USED_KEY", "soc:auth:api_keys:last_used"
        )
        self.auto_rollback_mixed_ip_threshold: int = int(
            os.getenv("AUTO_ROLLBACK_MIXED_IP_THRESHOLD", "3")
        )
        self.digest_interval_hours: int = int(os.getenv("DIGEST_INTERVAL_HOURS", "0"))
        self.guard_proxy_url: str = os.getenv("GUARD_PROXY_URL", "http://guard-proxy:8080")
        raw_origins = os.getenv(
            "CORS_ALLOW_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
        )
        self.cors_allow_origins: list[str] = [
            o.strip() for o in raw_origins.split(",") if o.strip()
        ]
        self.cookie_secure: bool = (
            os.getenv("COOKIE_SECURE", "false").strip().lower() in ("1", "true", "yes")
        )
        self.trusted_proxy_cidrs: str = os.getenv(
            "TRUSTED_PROXY_CIDRS", "127.0.0.0/8,::1/128,172.16.0.0/12,10.0.0.0/8"
        )


settings = Settings()
