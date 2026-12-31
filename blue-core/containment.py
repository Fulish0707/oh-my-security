from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import logging
import time
from typing import Any

from models import Tier1Event, ValidatedAlert
from validator import PolicyValidator, format_firewall_rules, unwrap_ip_network

logger = logging.getLogger("blue-core.containment")

VALID_AUTOPILOT_MODES = frozenset({"observe", "guarded_auto", "strict_auto"})

_DETERMINISTIC_EXPLOIT_TOKENS = frozenset(
    {
        "union_select",
        "sqlite_master",
        "sql_drop_delete",
        "blind_sqli_func",
        "sql_in_list",
        "sql_glob_blind",
        "sql_between_blind",
        "sql_is_boolean",
        "sql_match_regexp",
        "boolean_tautology",
        "quote_equals",
        "sql_and_or_compare",
        "ssrf_internal_target",
        "path_traversal",
        "cmd_injection",
        "ssti_template",
        "xss_script_payload",
        "jwt_alg_none_tamper",
        "nosql_injection",
    }
)


def _canonicalize_ip(raw_ip: str) -> str:
    candidate = raw_ip.strip()
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return candidate
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


class AutoContainmentGuard:
    """Graduated autonomous safeguard with whitelist, recidivism escalation & circuit breaker."""

    WINDOW_5M = 300.0

    def __init__(
        self,
        enabled: bool = True,
        ttl_seconds: int = 300,
        max_per_5m: int = 10,
        cb_key: str = "soc:auto_contain_cb",
        autopilot_mode: str = "guarded_auto",
        autopilot_mode_key: str = "soc:autopilot_mode",
        ttl_ladder: list[int] | None = None,
        tarpit_strikes: int = 2,
        tarpit_ttl_seconds: int = 120,
        tarpit_redis_prefix: str = "soc:tarpit",
        recidivism_prefix: str = "soc:recidivism",
        recidivism_window_seconds: int = 86400,
        allowlist_key: str = "soc:allowlist",
        enable_deception: bool = False,
        deceive_key: str = "soc:deceive",
        deceive_ttl_seconds: int = 600,
        runtime_settings_key: str = "soc:settings",
        settings_cache_ttl: float = 5.0,
        auto_rollback_mixed_threshold: int = 3,
        max_local_recidivism: int = 10000,
        ledger: Any | None = None,
    ) -> None:
        self.enabled = enabled
        self.ttl_seconds = ttl_seconds
        self.max_per_5m = max_per_5m
        self.cb_key = cb_key
        mode = (autopilot_mode or "guarded_auto").strip().lower()
        self.autopilot_mode = mode if mode in VALID_AUTOPILOT_MODES else "guarded_auto"
        self.autopilot_mode_key = autopilot_mode_key
        if ttl_ladder is not None:
            self.ttl_ladder = [int(x) for x in ttl_ladder if int(x) > 0] or [ttl_seconds]
        elif ttl_seconds == 300:
            self.ttl_ladder = [300, 1800, 21600, 86400]
        else:
            self.ttl_ladder = [ttl_seconds]
        self.tarpit_strikes = max(1, int(tarpit_strikes))
        self.tarpit_ttl_seconds = max(1, int(tarpit_ttl_seconds))
        self.tarpit_redis_prefix = tarpit_redis_prefix
        self.recidivism_prefix = recidivism_prefix
        self.recidivism_window_seconds = max(60, int(recidivism_window_seconds))
        self.allowlist_key = allowlist_key
        self.enable_deception = enable_deception
        self.deceive_key = deceive_key
        self.deceive_ttl_seconds = max(60, int(deceive_ttl_seconds))
        self.runtime_settings_key = runtime_settings_key
        self.settings_cache_ttl = max(0.0, float(settings_cache_ttl))
        self._settings_cache_ts: float = -1e9
        self.auto_rollback_mixed_threshold = max(0, int(auto_rollback_mixed_threshold))
        self.max_local_recidivism = max(1, int(max_local_recidivism))
        self.ledger = ledger

        self._recent_blocks: deque[float] = deque()
        self._mixed_ip_hits: deque[tuple[float, str]] = deque()
        self._local_recidivism: OrderedDict[str, tuple[int, float]] = OrderedDict()

    def _has_deterministic_trigger(self, event: Tier1Event) -> bool:
        if event.prompt_injection_detected:
            return True
        if any(
            r.startswith(("canary_trap_hit:", "bola_idor_cross_account:"))
            for r in event.tier1_reasons
        ):
            return True
        return any(tok in _DETERMINISTIC_EXPLOIT_TOKENS for tok in event.features.suspicious_tokens)

    def _record_ledger(
        self,
        event: Tier1Event,
        validated: ValidatedAlert,
        action: str,
        reason: str,
        mode: str,
        ttl_seconds: int = 0,
        offense_count: int = 0,
    ) -> None:
        if self.ledger is None:
            return
        try:
            self.ledger.record(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    "request_id": event.request_id,
                    "client_ip": _canonicalize_ip(event.client_ip),
                    "action": action,
                    "ttl_seconds": ttl_seconds,
                    "offense_count": offense_count,
                    "risk_score": validated.risk_score,
                    "mitre_attack_id": validated.mitre_attack_id,
                    "attack_type": validated.attack_type,
                    "reason": reason,
                    "autopilot_mode": mode,
                }
            )
        except Exception as exc:
            logger.warning("Failed to record ledger entry: %s", exc)

    async def _refresh_runtime_settings(self, redis_client: Any) -> None:
        now = time.monotonic()
        if self.settings_cache_ttl > 0 and (now - self._settings_cache_ts) < self.settings_cache_ttl:
            return
        hgetall_fn = getattr(redis_client, "hgetall", None)
        if not callable(hgetall_fn):
            return
        try:
            stored = await hgetall_fn(self.runtime_settings_key) or {}
            if "deceive_ttl_seconds" in stored:
                self.deceive_ttl_seconds = max(60, min(int(stored["deceive_ttl_seconds"]), 86400))
            if "auto_containment_max_per_5m" in stored:
                self.max_per_5m = max(1, min(int(stored["auto_containment_max_per_5m"]), 100))
            self._settings_cache_ts = now
        except Exception as exc:
            logger.warning("Containment runtime settings read failed (fail-open): %s", exc)

    async def _resolve_mode(self, redis_client: Any) -> str:
        get_fn = getattr(redis_client, "get", None)
        if callable(get_fn):
            try:
                raw = await get_fn(self.autopilot_mode_key)
                if raw is not None:
                    mode = str(raw).strip().lower()
                    if mode in VALID_AUTOPILOT_MODES:
                        return mode
            except Exception as exc:
                logger.warning("Autopilot mode Redis read failed (using default): %s", exc)
        return self.autopilot_mode

    async def _is_dynamic_allowlisted(self, redis_client: Any, ip_str: str) -> bool:
        sismember_fn = getattr(redis_client, "sismember", None)
        if callable(sismember_fn):
            try:
                if bool(await sismember_fn(self.allowlist_key, ip_str)):
                    return True
            except Exception as exc:
                logger.warning("Dynamic allowlist read failed (fail-open): %s", exc)
                return False
        smembers_fn = getattr(redis_client, "smembers", None)
        if not callable(smembers_fn):
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        try:
            members = await smembers_fn(self.allowlist_key)
            for member in members:
                text = str(member).strip()
                if "/" not in text:
                    continue
                try:
                    net = unwrap_ip_network(text)
                    if addr.version == net.version and addr in net:
                        return True
                except ValueError:
                    continue
            return False
        except Exception as exc:
            logger.warning("Dynamic CIDR allowlist read failed (fail-open): %s", exc)
            return False

    async def _is_actively_blocked(
        self, redis_client: Any, blocklist_key: str, ip_str: str
    ) -> bool:
        hget_fn = getattr(redis_client, "hget", None)
        if not callable(hget_fn):
            return False
        try:
            raw = await hget_fn(blocklist_key, ip_str)
            if raw is None:
                return False
            if isinstance(raw, str) and raw.startswith("{"):
                entry = json.loads(raw)
                expires_str = entry.get("expires_at")
                if not expires_str:
                    return True
                exp_dt = datetime.fromisoformat(str(expires_str).replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                return datetime.now(timezone.utc) < exp_dt
            return True
        except Exception:
            return False

    async def _next_recidivism_ttl(
        self, redis_client: Any, ip_str: str, already_blocked: bool
    ) -> tuple[int, int]:
        rec_key = f"{self.recidivism_prefix}:{ip_str}"
        get_fn = getattr(redis_client, "get", None)
        incr_fn = getattr(redis_client, "incr", None)
        expire_fn = getattr(redis_client, "expire", None)

        offense_count = 1
        if callable(incr_fn):
            try:
                if already_blocked and callable(get_fn):
                    raw = await get_fn(rec_key)
                    offense_count = max(1, int(raw)) if raw is not None else 1
                else:
                    offense_count = max(1, int(await incr_fn(rec_key)))
                    if callable(expire_fn):
                        await expire_fn(rec_key, self.recidivism_window_seconds)
            except Exception as exc:
                logger.warning("Recidivism Redis update failed (local fallback): %s", exc)
                offense_count = self._next_local_offense(ip_str, already_blocked)
        else:
            offense_count = self._next_local_offense(ip_str, already_blocked)

        idx = min(offense_count - 1, len(self.ttl_ladder) - 1)
        return offense_count, self.ttl_ladder[idx]

    def _next_local_offense(self, ip_str: str, already_blocked: bool) -> int:
        now_epoch = time.time()
        count, expires_at = self._local_recidivism.get(ip_str, (0, 0.0))
        if now_epoch >= expires_at:
            count = 0
        if already_blocked:
            return max(1, count)
        count += 1
        self._local_recidivism[ip_str] = (count, now_epoch + self.recidivism_window_seconds)
        self._local_recidivism.move_to_end(ip_str)
        while len(self._local_recidivism) > self.max_local_recidivism:
            self._local_recidivism.popitem(last=False)
        return count

    async def _activate_deception(
        self,
        redis_client: Any,
        ip_str: str,
        event: Tier1Event,
        validated: ValidatedAlert,
    ) -> str:
        digest = hashlib.sha256(f"{ip_str}:{event.request_id}".encode("utf-8")).hexdigest()[:12]
        honey_token = f"htk-{digest}"
        now_dt = datetime.now(timezone.utc)
        expires_dt = now_dt + timedelta(seconds=self.deceive_ttl_seconds)
        entry = {
            "client_ip": ip_str,
            "activated_at": now_dt.isoformat().replace("+00:00", "Z"),
            "expires_at": expires_dt.isoformat().replace("+00:00", "Z"),
            "ttl_seconds": self.deceive_ttl_seconds,
            "auto_deceived": True,
            "honey_token": honey_token,
            "request_id": event.request_id,
            "reason": f"Deception sandbox ({validated.attack_type})",
            "mitre_attack_id": validated.mitre_attack_id,
        }
        await redis_client.hset(self.deceive_key, ip_str, json.dumps(entry, ensure_ascii=False))
        return honey_token

    async def _apply_shadow_tarpit(self, redis_client: Any, ip_str: str) -> bool:
        incrby_fn = getattr(redis_client, "incrby", None)
        expire_fn = getattr(redis_client, "expire", None)
        if not callable(incrby_fn):
            return False
        strike_key = f"{self.tarpit_redis_prefix}:strikes:{ip_str}"
        try:
            await incrby_fn(strike_key, self.tarpit_strikes)
            if callable(expire_fn):
                await expire_fn(strike_key, self.tarpit_ttl_seconds)
            return True
        except Exception as exc:
            logger.warning("Shadow tarpit Redis write failed (fail-open): %s", exc)
            return False

    async def _check_circuit_breaker(
        self, redis_client: Any, ip_str: str, request_id: str
    ) -> bool:
        """Return True if a block slot is available (CB closed), False if CB is open."""
        has_zset = all(
            callable(getattr(redis_client, fn, None))
            for fn in ("zremrangebyscore", "zcard", "zadd")
        )
        if has_zset:
            now_epoch = time.time()
            await redis_client.zremrangebyscore(self.cb_key, "-inf", now_epoch - self.WINDOW_5M)
            current = int(await redis_client.zcard(self.cb_key))
            if current >= self.max_per_5m:
                logger.warning(
                    "Auto-containment Redis circuit breaker open (%d/%d); tarpit fallback for %s",
                    current,
                    self.max_per_5m,
                    ip_str,
                )
                return False
            member = f"{ip_str}:{request_id}:{now_epoch:.3f}"
            await redis_client.zadd(self.cb_key, {member: now_epoch})
            if callable(getattr(redis_client, "expire", None)):
                await redis_client.expire(self.cb_key, int(self.WINDOW_5M) + 60)
            return True

        ts = time.monotonic()
        cutoff = ts - self.WINDOW_5M
        while self._recent_blocks and self._recent_blocks[0] < cutoff:
            self._recent_blocks.popleft()
        if len(self._recent_blocks) >= self.max_per_5m:
            logger.warning("Auto-containment circuit breaker open; tarpit fallback for %s", ip_str)
            return False
        self._recent_blocks.append(ts)
        return True

    def evaluate(
        self,
        event: Tier1Event,
        validated: ValidatedAlert,
        validator: PolicyValidator,
        now: float | None = None,
    ) -> tuple[bool, str]:
        if not self.enabled:
            return False, "DISABLED"
        if validated.recommended_action != "BLOCK_IP" or validated.risk_score < 90:
            return False, "NOT_BLOCK_ACTION"
        canonical_ip = _canonicalize_ip(event.client_ip)
        if validator.is_whitelisted(canonical_ip):
            return False, "WHITELISTED_IP"
        if not self._has_deterministic_trigger(event):
            return False, "NO_DETERMINISTIC_TRIGGER"

        ts = time.monotonic() if now is None else now
        cutoff = ts - self.WINDOW_5M
        while self._recent_blocks and self._recent_blocks[0] < cutoff:
            self._recent_blocks.popleft()
        if len(self._recent_blocks) >= self.max_per_5m:
            return False, "CIRCUIT_BREAKER_OPEN"

        self._recent_blocks.append(ts)
        return True, "AUTO_CONTAINED"

    async def maybe_respond(
        self,
        redis_client: Any,
        blocklist_key: str,
        event: Tier1Event,
        validated: ValidatedAlert,
        validator: PolicyValidator,
    ) -> dict[str, Any]:
        """Execute graduated autonomous response ladder for a validated alert."""
        if not self.enabled:
            return {"action": "NONE", "ttl_seconds": 0, "offense_count": 0, "reason": "DISABLED"}

        ip_str = _canonicalize_ip(event.client_ip)
        if validator.is_whitelisted(ip_str):
            return {
                "action": "NONE",
                "ttl_seconds": 0,
                "offense_count": 0,
                "reason": "WHITELISTED_IP",
            }
        if await self._is_dynamic_allowlisted(redis_client, ip_str):
            return {
                "action": "NONE",
                "ttl_seconds": 0,
                "offense_count": 0,
                "reason": "DYNAMIC_ALLOWLISTED",
            }

        await self._refresh_runtime_settings(redis_client)
        mode = await self._resolve_mode(redis_client)
        if mode == "observe":
            if validated.risk_score >= 60:
                self._record_ledger(
                    event,
                    validated,
                    action="OBSERVE_SKIPPED",
                    reason="OBSERVE_MODE",
                    mode=mode,
                )
            return {
                "action": "OBSERVE",
                "ttl_seconds": 0,
                "offense_count": 0,
                "reason": "OBSERVE_MODE",
            }

        # Blast-Radius Auto-Rollback Guard (Phase 32 + Phase 35 F-02):
        # If too many distinct IPs exhibit non-deterministic MIXED_TRAFFIC within 5m,
        # revert autopilot to observe. Deterministic exploits / prompt injections never trigger rollback.
        if (
            self.auto_rollback_mixed_threshold > 0
            and mode in ("guarded_auto", "strict_auto")
            and validated.advice is not None
            and validated.advice.traffic_profile == "MIXED_TRAFFIC"
            and not self._has_deterministic_trigger(event)
            and not event.prompt_injection_detected
        ):
            now_mono = time.monotonic()
            cutoff = now_mono - self.WINDOW_5M
            while self._mixed_ip_hits and self._mixed_ip_hits[0][0] < cutoff:
                self._mixed_ip_hits.popleft()
            self._mixed_ip_hits.append((now_mono, ip_str))
            distinct_mixed_ips = {ip for _ts, ip in self._mixed_ip_hits}
            if len(distinct_mixed_ips) >= self.auto_rollback_mixed_threshold:
                set_fn = getattr(redis_client, "set", None)
                if callable(set_fn):
                    try:
                        await set_fn(self.autopilot_mode_key, "observe")
                    except Exception as exc:
                        logger.warning("Auto-rollback Redis write failed: %s", exc)
                self.autopilot_mode = "observe"
                self._mixed_ip_hits.clear()
                self._record_ledger(
                    event,
                    validated,
                    action="AUTO_ROLLBACK_OBSERVE",
                    reason="AUTO_ROLLBACK_MIXED_TRAFFIC_SPIKE",
                    mode="observe",
                )
                logger.warning(
                    json.dumps(
                        {
                            "event": "auto_rollback_observe",
                            "distinct_mixed_ips": len(distinct_mixed_ips),
                            "threshold": self.auto_rollback_mixed_threshold,
                            "trigger_ip": ip_str,
                        },
                        ensure_ascii=False,
                    )
                )
                return {
                    "action": "OBSERVE",
                    "ttl_seconds": 0,
                    "offense_count": 0,
                    "reason": "AUTO_ROLLBACK_MIXED_TRAFFIC_SPIKE",
                }

        if mode == "strict_auto":
            mixed_non_det = (
                validated.advice is not None
                and validated.advice.traffic_profile == "MIXED_TRAFFIC"
                and not self._has_deterministic_trigger(event)
            )
            block_eligible = (
                validated.recommended_action == "BLOCK_IP"
                and validated.risk_score >= 85
                and not mixed_non_det
            )
        else:
            block_eligible = (
                validated.recommended_action == "BLOCK_IP"
                and validated.risk_score >= 90
                and self._has_deterministic_trigger(event)
            )

        if block_eligible:
            nginx_rule, iptables_rule = format_firewall_rules(ip_str)
            if not nginx_rule:
                return {
                    "action": "NONE",
                    "ttl_seconds": 0,
                    "offense_count": 0,
                    "reason": "INVALID_CLIENT_IP",
                }
            cb_allowed = await self._check_circuit_breaker(redis_client, ip_str, event.request_id)
            if not cb_allowed:
                await self._apply_shadow_tarpit(redis_client, ip_str)
                self._record_ledger(
                    event,
                    validated,
                    action="CB_OPEN_TARPIT",
                    reason="CIRCUIT_BREAKER_OPEN_TARPIT_FALLBACK",
                    mode=mode,
                    ttl_seconds=self.tarpit_ttl_seconds,
                )
                return {
                    "action": "TARPIT",
                    "ttl_seconds": self.tarpit_ttl_seconds,
                    "offense_count": 0,
                    "reason": "CIRCUIT_BREAKER_OPEN_TARPIT_FALLBACK",
                }

            already_blocked = await self._is_actively_blocked(redis_client, blocklist_key, ip_str)
            offense_count, ttl_sec = await self._next_recidivism_ttl(
                redis_client, ip_str, already_blocked
            )
            now_dt = datetime.now(timezone.utc)
            expires_dt = now_dt + timedelta(seconds=ttl_sec)
            entry = {
                "client_ip": ip_str,
                "approved_at": now_dt.isoformat().replace("+00:00", "Z"),
                "expires_at": expires_dt.isoformat().replace("+00:00", "Z"),
                "ttl_seconds": ttl_sec,
                "offense_count": offense_count,
                "auto_contained": True,
                "request_id": event.request_id,
                "reason": f"Auto-contained ({validated.attack_type})",
                "mitre_attack_id": validated.mitre_attack_id,
                "nginx_rule": nginx_rule,
                "iptables_rule": iptables_rule,
            }
            await redis_client.hset(blocklist_key, ip_str, json.dumps(entry, ensure_ascii=False))
            self._record_ledger(
                event,
                validated,
                action="BLOCK_IP",
                reason="AUTO_CONTAINED",
                mode=mode,
                ttl_seconds=ttl_sec,
                offense_count=offense_count,
            )
            logger.info(
                json.dumps(
                    {
                        "event": "auto_contained_ip",
                        "client_ip": ip_str,
                        "ttl_seconds": ttl_sec,
                        "offense_count": offense_count,
                        "risk_score": validated.risk_score,
                        "mitre_attack_id": validated.mitre_attack_id,
                        "autopilot_mode": mode,
                    },
                    ensure_ascii=False,
                )
            )
            return {
                "action": "BLOCK_IP",
                "ttl_seconds": ttl_sec,
                "offense_count": offense_count,
                "reason": "AUTO_CONTAINED",
            }

        # Level 1.5: Deceptive Shadow-Sandbox for scraping/recon/bounced probes (Phase 28)
        reasons_txt = " ".join(event.tier1_reasons).lower()
        deceive_eligible = (
            self.enable_deception
            and validated.is_malicious
            and validated.risk_score >= 70
            and (
                validated.mitre_attack_id in ("T1213", "T1595")
                or any(
                    marker in reasons_txt
                    for marker in ("pagination_scraping", "id_enum", "canary_trap_hit")
                )
                or (validated.advice is not None and validated.advice.harm_level == "PROBE")
            )
        )
        if deceive_eligible:
            honey_token = await self._activate_deception(redis_client, ip_str, event, validated)
            await self._apply_shadow_tarpit(redis_client, ip_str)
            self._record_ledger(
                event,
                validated,
                action="DECEIVE",
                reason="DECEPTIVE_SANDBOX_ENGAGED",
                mode=mode,
                ttl_seconds=self.deceive_ttl_seconds,
            )
            logger.info(
                json.dumps(
                    {
                        "event": "auto_deceived_ip",
                        "client_ip": ip_str,
                        "honey_token": honey_token,
                        "ttl_seconds": self.deceive_ttl_seconds,
                        "mitre_attack_id": validated.mitre_attack_id,
                    },
                    ensure_ascii=False,
                )
            )
            return {
                "action": "DECEIVE",
                "ttl_seconds": self.deceive_ttl_seconds,
                "offense_count": 0,
                "honey_token": honey_token,
                "reason": "DECEPTIVE_SANDBOX_ENGAGED",
            }

        # Level 1: Silent shadow tarpit for medium/behavioral threats (risk >= 60)
        if validated.is_malicious and validated.risk_score >= 60:
            await self._apply_shadow_tarpit(redis_client, ip_str)
            self._record_ledger(
                event,
                validated,
                action="TARPIT",
                reason="LEVEL1_SHADOW_TARPIT",
                mode=mode,
                ttl_seconds=self.tarpit_ttl_seconds,
            )
            logger.info(
                json.dumps(
                    {
                        "event": "auto_tarpit_ip",
                        "client_ip": ip_str,
                        "strikes_added": self.tarpit_strikes,
                        "ttl_seconds": self.tarpit_ttl_seconds,
                        "risk_score": validated.risk_score,
                        "mitre_attack_id": validated.mitre_attack_id,
                        "autopilot_mode": mode,
                    },
                    ensure_ascii=False,
                )
            )
            return {
                "action": "TARPIT",
                "ttl_seconds": self.tarpit_ttl_seconds,
                "offense_count": 0,
                "reason": "LEVEL1_SHADOW_TARPIT",
            }

        return {
            "action": "NONE",
            "ttl_seconds": 0,
            "offense_count": 0,
            "reason": "BELOW_THRESHOLD",
        }

    async def maybe_contain(
        self,
        redis_client: Any,
        blocklist_key: str,
        event: Tier1Event,
        validated: ValidatedAlert,
        validator: PolicyValidator,
    ) -> bool:
        res = await self.maybe_respond(redis_client, blocklist_key, event, validated, validator)
        return res["action"] == "BLOCK_IP"
