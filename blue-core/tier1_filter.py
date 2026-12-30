from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
import re
from urllib.parse import parse_qs

from config import Settings
from feature_extractor import extract_features, max_unbroken_token_len
from injection_detector import (
    collapse_spaced_letters,
    detect_prompt_injection,
    normalize_for_inspection,
)
from models import RawLogEvent, SlidingWindowFeatures, Tier1Event
from rag.semantic_guard import get_semantic_guard

_CUSTOMER_ID_RE = re.compile(r"^/api/v1/customers/(\d+)$")
CANARY_ENDPOINTS = frozenset(
    {
        "/api/v1/admin/export",
        "/api/v1/debug/config",
        "/api/v1/internal/backup",
        "/api/v1/customers/999999",
    }
)
_BARE_BROWSER_UA_RE = re.compile(
    r"^Mozilla/5\.0(?: \([A-Za-z0-9;.,_/:\s-]+\)(?: \(KHTML, like Gecko\)| (?:AppleWebKit|Chrome|CriOS|FxiOS|Safari|Version|Gecko|Firefox|Edg|Edge|OPR|Mobile)(?:/[\d.]+)?)+)?$"
)


def _resolve_actor_key(event: RawLogEvent) -> str:
    """Correlate by authenticated user/session header when present, falling back to client IP."""
    user_id = (event.headers.get("x-user-id") or "").strip()
    if user_id:
        return f"actor:{user_id[:64]}"
    sess_id = (event.headers.get("x-session-id") or "").strip()
    if sess_id:
        return f"actor:{sess_id[:64]}"
    return event.client_ip


def _parse_ts(ts_str: str) -> float:
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return datetime.now(timezone.utc).timestamp()


def _longest_arithmetic_run(nums: set[int], max_stride: int = 5) -> int:
    """Detect sequential or fixed-stride ID enumeration (stride 1..max_stride, FN-05)."""
    if len(nums) < 2:
        return len(nums)
    best = 1
    for n in sorted(nums):
        for stride in range(1, max_stride + 1):
            cur = 1
            nxt = n + stride
            while nxt in nums:
                cur += 1
                nxt += stride
            if cur > best:
                best = cur
    return best


@dataclass
class _WindowEntry:
    ts: float
    is_pii_endpoint: bool
    response_bytes: int
    is_4xx: bool
    is_auth_401: bool
    offset_values: tuple[str, ...]
    customer_id: int | None


class SlidingWindowTracker:
    """In-memory per-IP and global sliding window aggregator (30s, 1m, 5m horizons)."""

    WINDOW_30S = 30.0
    WINDOW_1M = 60.0
    WINDOW_5M = 300.0
    WINDOW_1H = 3600.0

    def __init__(self, max_tracked_keys: int = 10000) -> None:
        self.max_tracked_keys = max(64, int(max_tracked_keys))
        self._buckets: OrderedDict[str, deque[_WindowEntry]] = OrderedDict()
        self._global_pii_offsets: deque[tuple[float, str]] = deque()
        self._global_customer_ids: deque[tuple[float, int]] = deque()
        self._global_auth_401: deque[float] = deque()
        self._offsets_1h: OrderedDict[str, deque[tuple[float, str]]] = OrderedDict()
        self._customer_ids_1h: OrderedDict[str, deque[tuple[float, int]]] = OrderedDict()
        self._actor_risk: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._trust_history: OrderedDict[str, deque[tuple[float, bool]]] = OrderedDict()

    def _get_or_create_deque(self, mapping: OrderedDict[str, deque], key: str) -> deque:
        q = mapping.get(key)
        if q is None:
            q = deque()
            mapping[key] = q
        mapping.move_to_end(key)
        while len(mapping) > self.max_tracked_keys:
            mapping.popitem(last=False)
        return q

    def record_trust_outcome(
        self,
        client_ip: str,
        ts: float,
        is_suspicious: bool,
    ) -> tuple[int, int]:
        """Track 5-minute benign vs. suspicious request counts per IP for shared-NAT safety."""
        q = self._get_or_create_deque(self._trust_history, client_ip)
        q.append((ts, is_suspicious))
        cutoff = ts - self.WINDOW_5M
        while q and q[0][0] < cutoff:
            q.popleft()
        susp = sum(1 for _, flag in q if flag)
        benign = len(q) - susp
        return benign, susp

    def update_actor_risk(
        self,
        client_ip: str,
        ts: float,
        delta: float,
        half_life_seconds: float,
    ) -> float:
        """Exponentially decay previous actor risk score, add delta, and cap at 100.0."""
        last_ts, last_score = self._actor_risk.get(client_ip, (ts, 0.0))
        elapsed = max(0.0, ts - last_ts)
        decayed = last_score * (0.5 ** (elapsed / max(1.0, half_life_seconds)))
        new_score = min(100.0, decayed + max(0.0, delta))
        self._actor_risk[client_ip] = (ts, new_score)
        self._actor_risk.move_to_end(client_ip)
        while len(self._actor_risk) > self.max_tracked_keys:
            self._actor_risk.popitem(last=False)
        return round(new_score, 2)

    def record_and_compute(self, event: RawLogEvent) -> SlidingWindowFeatures:
        ts = _parse_ts(event.timestamp)
        is_pii = event.endpoint.startswith("/api/v1/customers")
        is_4xx = 400 <= event.status_code < 500
        is_auth_401 = event.endpoint == "/api/v1/auth/login" and event.status_code == 401

        offset_values: tuple[str, ...] = ()
        if is_pii and event.query_params:
            qs = parse_qs(event.query_params)
            if "offset" in qs and qs["offset"]:
                # Use effective last offset and retain all values when HPP duplicates exist (B3-FN-03)
                offset_values = tuple(qs["offset"]) if len(qs["offset"]) > 1 else (qs["offset"][-1],)

        customer_id: int | None = None
        m_cid = _CUSTOMER_ID_RE.match(event.endpoint)
        if m_cid:
            customer_id = int(m_cid.group(1))

        actor_key = _resolve_actor_key(event)
        bucket = self._get_or_create_deque(self._buckets, actor_key)
        bucket.append(
            _WindowEntry(
                ts=ts,
                is_pii_endpoint=is_pii,
                response_bytes=event.response_size_bytes,
                is_4xx=is_4xx,
                is_auth_401=is_auth_401,
                offset_values=offset_values,
                customer_id=customer_id,
            )
        )

        # Evict entries older than 5 minutes
        cutoff_5m = ts - self.WINDOW_5M
        while bucket and bucket[0].ts < cutoff_5m:
            bucket.popleft()

        # Global (IP-agnostic) PII offset tracking defeats XFF IP-rotation scraping (RT-02)
        for off in offset_values:
            self._global_pii_offsets.append((ts, off))
        while self._global_pii_offsets and self._global_pii_offsets[0][0] < cutoff_5m:
            self._global_pii_offsets.popleft()
        global_unique_offsets = len({off for _, off in self._global_pii_offsets})

        # Global arithmetic customer ID run (30s) catches stride-1..5 rotated enumeration (FN-05)
        cutoff_30s = ts - self.WINDOW_30S
        if customer_id is not None:
            self._global_customer_ids.append((ts, customer_id))
        while self._global_customer_ids and self._global_customer_ids[0][0] < cutoff_30s:
            self._global_customer_ids.popleft()
        seq_run_30s = _longest_arithmetic_run({cid for _, cid in self._global_customer_ids})

        # Global auth 401 tracking (60s) catches distributed password spraying (FN-06)
        cutoff_1m = ts - self.WINDOW_1M
        if is_auth_401:
            self._global_auth_401.append(ts)
        while self._global_auth_401 and self._global_auth_401[0] < cutoff_1m:
            self._global_auth_401.popleft()
        global_auth_401_1m = len(self._global_auth_401)

        # Long-horizon (1h) per-actor offset & customer ID tracking (Phase 16/17)
        cutoff_1h = ts - self.WINDOW_1H
        off_1h_q = self._get_or_create_deque(self._offsets_1h, actor_key)
        for off in offset_values:
            off_1h_q.append((ts, off))
        while off_1h_q and off_1h_q[0][0] < cutoff_1h:
            off_1h_q.popleft()
        unique_offsets_1h = len({off for _, off in off_1h_q})

        cid_1h_q = self._get_or_create_deque(self._customer_ids_1h, actor_key)
        if customer_id is not None:
            cid_1h_q.append((ts, customer_id))
        while cid_1h_q and cid_1h_q[0][0] < cutoff_1h:
            cid_1h_q.popleft()
        unique_customer_ids_1h = len({cid for _, cid in cid_1h_q})

        req_1m = 0
        req_5m = len(bucket)
        cumulative_pii = 0
        count_4xx = 0
        auth_401_1m = 0
        offsets: set[str] = set()
        customer_ids: set[int] = set()

        for entry in bucket:
            if entry.ts >= cutoff_1m:
                req_1m += 1
                if entry.is_auth_401:
                    auth_401_1m += 1
            if entry.is_pii_endpoint:
                cumulative_pii += entry.response_bytes
            if entry.is_4xx:
                count_4xx += 1
            for off in entry.offset_values:
                offsets.add(off)
            if entry.customer_id is not None:
                customer_ids.add(entry.customer_id)

        error_ratio = round(count_4xx / req_5m, 4) if req_5m > 0 else 0.0
        return SlidingWindowFeatures(
            req_count_1m=req_1m,
            req_count_5m=req_5m,
            cumulative_pii_bytes_5m=cumulative_pii,
            error_4xx_ratio_5m=error_ratio,
            unique_offsets_5m=len(offsets),
            global_unique_offsets_5m=global_unique_offsets,
            unique_customer_ids_5m=len(customer_ids),
            sequential_customer_id_run_30s=seq_run_30s,
            auth_401_count_1m=auth_401_1m,
            global_auth_401_count_1m=global_auth_401_1m,
            unique_offsets_1h=unique_offsets_1h,
            unique_customer_ids_1h=unique_customer_ids_1h,
        )


class Tier1Filter:
    """Fast deterministic noise cut, feature extraction, injection detection, semantic guard, and dedup."""

    def __init__(self, cfg: Settings, max_dedup_keys: int = 10000) -> None:
        self.cfg = cfg
        self.max_dedup_keys = max(64, int(max_dedup_keys))
        self.tracker = SlidingWindowTracker()
        self._dedup_buckets: OrderedDict[tuple[str, str, str], deque[float]] = OrderedDict()
        self._global_dedup_buckets: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        self.dedup_suppressed_count: int = 0

    def _is_burst_duplicate(
        self,
        event: RawLogEvent,
        tier1_reasons: list[str],
    ) -> bool:
        """Suppress per-IP and distributed rotating-IP alert storms to protect Tier 3 SLM queue (RT-06, B4-FN-06)."""
        ts = _parse_ts(event.timestamp)
        sig_tokens = ",".join(sorted({r.split(":", 1)[0] for r in tier1_reasons}))
        key = (event.client_ip, event.endpoint, sig_tokens)
        bucket = self._dedup_buckets.get(key)
        if bucket is None:
            bucket = deque()
            self._dedup_buckets[key] = bucket
        self._dedup_buckets.move_to_end(key)
        while len(self._dedup_buckets) > self.max_dedup_keys:
            self._dedup_buckets.popitem(last=False)
        cutoff = ts - self.cfg.dedup_window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.cfg.dedup_max_per_window:
            self.dedup_suppressed_count += 1
            return True

        gkey = (event.endpoint, sig_tokens)
        gbucket = self._global_dedup_buckets.get(gkey)
        if gbucket is None:
            gbucket = deque()
            self._global_dedup_buckets[gkey] = gbucket
        self._global_dedup_buckets.move_to_end(gkey)
        while len(self._global_dedup_buckets) > self.max_dedup_keys:
            self._global_dedup_buckets.popitem(last=False)
        gcutoff = ts - self.cfg.global_dedup_window_seconds
        while gbucket and gbucket[0] < gcutoff:
            gbucket.popleft()
        if len(gbucket) >= self.cfg.global_dedup_max_per_window:
            self.dedup_suppressed_count += 1
            return True

        bucket.append(ts)
        gbucket.append(ts)
        return False

    def evaluate(self, event: RawLogEvent) -> Tier1Event | None:
        # Fast-drop health checks
        if event.endpoint == "/health":
            return None

        window = self.tracker.record_and_compute(event)
        injection_detected, injection_reasons = detect_prompt_injection(
            endpoint=event.endpoint,
            query_params=event.query_params,
            body_preview=event.body_preview,
            headers=event.headers,
        )

        # Lightweight semantic embedding guardrail for novel paraphrased PI on sensitive routes (FN-10)
        if (
            self.cfg.enable_semantic_pi_guard
            and not injection_detected
            and not event.endpoint.startswith("/api/v1/products")
        ):
            header_parts: list[str] = []
            for h_name, h_val in event.headers.items():
                if not h_val:
                    continue
                if h_name.lower() == "user-agent" and _BARE_BROWSER_UA_RE.fullmatch(h_val.strip()):
                    continue
                header_parts.append(h_val)

            raw_text = " ".join(
                s
                for s in (event.query_params, event.body_preview, *header_parts)
                if s
            )
            if raw_text:
                norm_text, _ = normalize_for_inspection(raw_text)
                collapsed_spaced = collapse_spaced_letters(raw_text)
                guard_text = (
                    collapsed_spaced
                    if collapsed_spaced != norm_text
                    else norm_text
                )
                guard = get_semantic_guard(self.cfg.embedding_model)
                sem_hit, sem_score = guard.detect(guard_text, threshold=self.cfg.semantic_pi_threshold)
                if sem_hit:
                    injection_detected = True
                    injection_reasons.append(f"semantic_similarity_injection:{sem_score:.2f}")

        features = extract_features(event)

        tier1_reasons: list[str] = []
        bola_mismatch = (event.headers.get("x-authz-mismatch") or "").strip()
        if bola_mismatch:
            tier1_reasons.append(f"bola_idor_cross_account:{bola_mismatch}")
        norm_ep = (event.endpoint or "/").rstrip("/").lower() or "/"
        custom_canary_hit = bool((event.headers.get("x-canary-hit") or "").strip())
        canary_hit = (
            norm_ep in CANARY_ENDPOINTS
            or "_debug_admin=" in (event.query_params or "")
            or custom_canary_hit
        )
        if canary_hit:
            tier1_reasons.append(f"canary_trap_hit:{event.endpoint}")
        offset_vals: list[str] = []
        if event.query_params:
            parsed_qs = parse_qs(event.query_params)
            offset_vals = parsed_qs.get("offset", [])
            if len(offset_vals) > 1:
                tier1_reasons.append("http_param_pollution:offset")
        if injection_detected:
            tier1_reasons.append("Prompt Injection Attempt (High Risk)")
        if features.suspicious_tokens:
            tier1_reasons.append(f"suspicious_tokens:{','.join(features.suspicious_tokens)}")
        if (
            event.endpoint.startswith("/api/v1/customers")
            and event.response_size_bytes > self.cfg.pii_response_bytes_threshold
        ):
            tier1_reasons.append(f"large_pii_response:{event.response_size_bytes}")
        if window.cumulative_pii_bytes_5m > self.cfg.cumulative_pii_bytes_5m_threshold:
            tier1_reasons.append(f"cumulative_pii_5m:{window.cumulative_pii_bytes_5m}")
        if window.req_count_1m > self.cfg.req_count_1m_threshold:
            tier1_reasons.append(f"high_req_rate_1m:{window.req_count_1m}")
        if window.unique_offsets_5m >= self.cfg.unique_offsets_5m_threshold:
            tier1_reasons.append(f"pagination_scraping:{window.unique_offsets_5m}")
        if window.unique_offsets_1h >= self.cfg.long_unique_offsets_1h_threshold:
            tier1_reasons.append(f"slow_pagination_scraping_1h:{window.unique_offsets_1h}")
        if (
            event.endpoint.startswith("/api/v1/customers")
            and any(v != "0" for v in offset_vals)
            and window.global_unique_offsets_5m >= self.cfg.global_unique_offsets_5m_threshold
        ):
            tier1_reasons.append(
                f"distributed_pagination_scraping:{window.global_unique_offsets_5m}"
            )
        if _CUSTOMER_ID_RE.match(event.endpoint):
            if window.unique_customer_ids_5m >= self.cfg.unique_customer_ids_5m_threshold:
                tier1_reasons.append(f"customer_id_enum:{window.unique_customer_ids_5m}")
            if window.unique_customer_ids_1h >= self.cfg.long_unique_customer_ids_1h_threshold:
                tier1_reasons.append(f"slow_id_enum_1h:{window.unique_customer_ids_1h}")
            if (
                window.sequential_customer_id_run_30s
                >= self.cfg.sequential_customer_id_run_threshold
            ):
                tier1_reasons.append(
                    f"sequential_id_enum:{window.sequential_customer_id_run_30s}"
                )
        if event.endpoint == "/api/v1/auth/login" and event.status_code == 401:
            if window.auth_401_count_1m >= self.cfg.auth_401_1m_threshold:
                tier1_reasons.append(f"auth_bruteforce_1m:{window.auth_401_count_1m}")
            if window.global_auth_401_count_1m >= self.cfg.global_auth_401_1m_threshold:
                tier1_reasons.append(
                    f"distributed_auth_spray_1m:{window.global_auth_401_count_1m}"
                )
        if event.status_code >= 500:
            tier1_reasons.append(f"server_error:{event.status_code}")

        combined_raw = f"{event.query_params or ''} {event.body_preview or ''}".strip()
        combined_len = features.query_length + features.body_length
        max_tok_len = max_unbroken_token_len(combined_raw)
        if (
            combined_len >= self.cfg.entropy_min_length
            and features.entropy > self.cfg.entropy_threshold
            and (
                max_tok_len >= 32
                or (not event.endpoint.startswith("/api/v1/products") and features.entropy > 5.0)
            )
        ):
            tier1_reasons.append(f"high_entropy:{features.entropy}")

        # Update decaying actor risk score across multi-turn probes (Phase 16)
        risk_delta = 0.0
        if bola_mismatch:
            risk_delta += 50.0
        if canary_hit:
            risk_delta += 70.0
        if injection_detected:
            risk_delta += 60.0
        if features.suspicious_tokens:
            risk_delta += 35.0
        if any(r == "http_param_pollution:offset" for r in tier1_reasons):
            risk_delta += 30.0
        if event.status_code >= 500:
            risk_delta += 25.0
        if _CUSTOMER_ID_RE.match(event.endpoint) and event.status_code == 404:
            risk_delta += 12.0
        if event.endpoint == "/api/v1/auth/login" and event.status_code == 401:
            risk_delta += 8.0

        window.actor_risk_score = self.tracker.update_actor_risk(
            _resolve_actor_key(event),
            _parse_ts(event.timestamp),
            risk_delta,
            self.cfg.actor_risk_half_life_seconds,
        )
        if window.actor_risk_score >= self.cfg.actor_risk_escalation_threshold and risk_delta > 0:
            tier1_reasons.append(f"cumulative_actor_risk:{window.actor_risk_score:.1f}")

        benign_5m, susp_5m = self.tracker.record_trust_outcome(
            event.client_ip,
            _parse_ts(event.timestamp),
            is_suspicious=bool(tier1_reasons),
        )
        window.benign_count_5m = benign_5m
        window.suspicious_count_5m = susp_5m

        if not tier1_reasons:
            return None

        if self._is_burst_duplicate(event, tier1_reasons):
            return None

        # Priority triage lane for Tier 3 GPU scheduling (P0 > P1 > P2)
        if injection_detected or any(
            r.startswith(
                (
                    "canary_trap_hit:",
                    "bola_idor_cross_account:",
                    "large_pii_response:",
                    "cumulative_pii_5m:",
                )
            )
            for r in tier1_reasons
        ):
            triage_priority = "P0"
        elif window.req_count_1m > 15 and any(
            r.startswith(("high_req_rate_1m:", "auth_bruteforce_1m:", "suspicious_tokens:"))
            for r in tier1_reasons
        ):
            triage_priority = "P2"
        else:
            triage_priority = "P1"

        return Tier1Event(
            request_id=event.request_id,
            timestamp=event.timestamp,
            client_ip=event.client_ip,
            method=event.method,
            endpoint=event.endpoint,
            status_code=event.status_code,
            response_size_bytes=event.response_size_bytes,
            scenario_tag=event.scenario_tag,
            features=features,
            window=window,
            prompt_injection_detected=injection_detected,
            injection_reasons=injection_reasons,
            tier1_reasons=tier1_reasons,
            triage_priority=triage_priority,
        )
