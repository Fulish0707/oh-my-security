from __future__ import annotations

from typing import Any


def _escape_label(value: str) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace('"', '\\"')
    )


def _metric_block(
    lines: list[str],
    name: str,
    mtype: str,
    help_text: str,
    samples: list[tuple[dict[str, str] | None, int | float]],
) -> None:
    lines.append(f"# HELP {name} {help_text}")
    lines.append(f"# TYPE {name} {mtype}")
    for labels, val in samples:
        num = f"{val:.6g}" if isinstance(val, float) else str(int(val))
        if labels:
            label_str = ",".join(
                f'{k}="{_escape_label(v)}"' for k, v in labels.items()
            )
            lines.append(f"{name}{{{label_str}}} {num}")
        else:
            lines.append(f"{name} {num}")


def render_prometheus_metrics(snapshot: dict[str, Any]) -> str:
    """Render oh-my-security metrics in Prometheus text exposition format (v0.0.4)."""
    lines: list[str] = []

    total_logs = int(snapshot.get("total_logs", 0) or 0)
    tier1_escalated = int(snapshot.get("tier1_escalated", 0) or 0)
    validated_alerts = int(snapshot.get("validated_alerts", 0) or 0)
    dlq_count = int(snapshot.get("dlq_count", 0) or 0)
    noise_cut_pct = float(snapshot.get("noise_cut_pct", 0.0) or 0.0)
    noise_cut_ratio = round(max(0.0, min(1.0, noise_cut_pct / 100.0)), 6)

    blocked_ips = int(snapshot.get("blocked_ips", 0) or 0)
    active_deceptions = int(snapshot.get("active_deceptions", 0) or 0)
    allowlist_count = int(snapshot.get("allowlist_count", 0) or 0)
    route_policies_total = int(snapshot.get("route_policies_total", 0) or 0)
    custom_rules_total = int(snapshot.get("custom_rules_total", 0) or 0)

    cb_5m = int(snapshot.get("auto_contain_cb_5m", 0) or 0)
    cb_limit = int(snapshot.get("auto_contain_cb_limit", 10) or 10)
    consumer_pending = int(snapshot.get("consumer_pending", 0) or 0)

    posture_score = int(snapshot.get("posture_score", 0) or 0)
    components: dict[str, bool] = dict(snapshot.get("components") or {})
    autopilot_mode = str(snapshot.get("autopilot_mode") or "guarded_auto")
    ledger_summary: dict[str, Any] = dict(snapshot.get("ledger_summary") or {})
    slm_last_latency_ms = float(snapshot.get("slm_last_latency_ms", 0.0) or 0.0)
    slm_warmup_fallbacks = int(snapshot.get("slm_warmup_fallbacks_total", 0) or 0)

    _metric_block(
        lines,
        "ohmysec_logs_total",
        "gauge",
        "Total raw log events currently in the Redis log stream.",
        [(None, total_logs)],
    )
    _metric_block(
        lines,
        "ohmysec_tier1_escalated_total",
        "gauge",
        "Total events escalated by Tier 1 filter currently in the stream.",
        [(None, tier1_escalated)],
    )
    _metric_block(
        lines,
        "ohmysec_alerts_validated_total",
        "gauge",
        "Total validated alerts currently in the alerts stream.",
        [(None, validated_alerts)],
    )
    _metric_block(
        lines,
        "ohmysec_dlq_messages",
        "gauge",
        "Current number of messages waiting in the dead-letter queue stream.",
        [(None, dlq_count)],
    )
    _metric_block(
        lines,
        "ohmysec_noise_cut_ratio",
        "gauge",
        "Fraction of raw traffic filtered out at Tier 1 (0.0 to 1.0).",
        [(None, noise_cut_ratio)],
    )
    _metric_block(
        lines,
        "ohmysec_blocked_ips_active",
        "gauge",
        "Number of active (non-expired) blocklist entries.",
        [(None, blocked_ips)],
    )
    _metric_block(
        lines,
        "ohmysec_deceptions_active",
        "gauge",
        "Number of active decoy sandbox entries.",
        [(None, active_deceptions)],
    )
    _metric_block(
        lines,
        "ohmysec_allowlist_entries",
        "gauge",
        "Number of dynamic allowlist IP/CIDR entries.",
        [(None, allowlist_count)],
    )
    _metric_block(
        lines,
        "ohmysec_route_policies_total",
        "gauge",
        "Number of configured per-route policies.",
        [(None, route_policies_total)],
    )
    _metric_block(
        lines,
        "ohmysec_custom_rules_total",
        "gauge",
        "Number of configured custom header/UA/method/path rules.",
        [(None, custom_rules_total)],
    )
    custom_rules: list[dict[str, Any]] = list(snapshot.get("custom_rules") or [])
    rule_hit_samples: list[tuple[dict[str, str] | None, int | float]] = []
    for r in custom_rules:
        if not isinstance(r, dict) or not r.get("id"):
            continue
        try:
            hit_val = max(0, int(r.get("hits", 0) or 0))
        except (ValueError, TypeError):
            hit_val = 0
        rule_hit_samples.append(
            (
                {
                    "rule_id": str(r.get("id", "")),
                    "name": str(r.get("name", ""))[:64],
                    "action": str(r.get("action", "")),
                    "enabled": "true" if r.get("enabled", True) else "false",
                },
                hit_val,
            )
        )
    if rule_hit_samples:
        _metric_block(
            lines,
            "ohmysec_custom_rule_hits_total",
            "counter",
            "Total requests matched by each custom rule.",
            rule_hit_samples,
        )
    _metric_block(
        lines,
        "ohmysec_circuit_breaker_5m",
        "gauge",
        "Auto-containment blocks triggered within the last 5 minutes.",
        [(None, cb_5m)],
    )
    _metric_block(
        lines,
        "ohmysec_circuit_breaker_limit",
        "gauge",
        "Configured auto-containment circuit-breaker limit per 5 minutes.",
        [(None, cb_limit)],
    )
    _metric_block(
        lines,
        "ohmysec_consumer_group_pending",
        "gauge",
        "Pending unacknowledged messages in the blue-core Redis consumer group.",
        [(None, consumer_pending)],
    )
    _metric_block(
        lines,
        "ohmysec_posture_score",
        "gauge",
        "Calculated appliance security posture score (0 to 100).",
        [(None, posture_score)],
    )
    _metric_block(
        lines,
        "ohmysec_component_up",
        "gauge",
        "Health status of core stack components (1=up, 0=down).",
        [
            ({"component": comp}, 1 if bool(components.get(comp, False)) else 0)
            for comp in ("redis", "qdrant", "llama_server", "guard_proxy")
        ],
    )
    _metric_block(
        lines,
        "ohmysec_autopilot_mode",
        "gauge",
        "Currently active autopilot response mode (1 for active mode).",
        [
            ({"mode": mode}, 1 if autopilot_mode == mode else 0)
            for mode in ("observe", "guarded_auto", "strict_auto")
        ],
    )

    action_samples: list[tuple[dict[str, str] | None, int | float]] = []
    for k, v in sorted(ledger_summary.items()):
        if k == "total":
            continue
        try:
            action_samples.append(({"action": str(k)}, int(v)))
        except (ValueError, TypeError):
            continue
    if action_samples:
        _metric_block(
            lines,
            "ohmysec_ledger_actions_total",
            "counter",
            "Total recorded actions in the incident ledger grouped by action type.",
            action_samples,
        )

    _metric_block(
        lines,
        "ohmysec_slm_latency_ms_last",
        "gauge",
        "Most recent local SLM inference latency in milliseconds.",
        [(None, round(max(0.0, slm_last_latency_ms), 2))],
    )
    _metric_block(
        lines,
        "ohmysec_slm_warmup_fallbacks_total",
        "counter",
        "Total deterministic Tier 3 warmup/outage fallback verdicts issued.",
        [(None, slm_warmup_fallbacks)],
    )

    return "\n".join(lines) + "\n"
