from typing import Literal

from models import DecisionAdvice, Tier1Event, ValidatedAlert

HarmLevel = Literal["PROBE", "LIKELY_HARM", "CONFIRMED_HARM"]


def classify_harm_level(
    *,
    status_code: int,
    response_size_bytes: int,
    validator_decision: str,
    tier1_reasons: list[str] | tuple[str, ...],
    is_never_benign: bool,
) -> HarmLevel:
    """Classify outcome-aware harm: PROBE (bounced) vs LIKELY_HARM vs CONFIRMED_HARM."""
    reasons_txt = " ".join(tier1_reasons).lower()
    if (
        (
            status_code == 200
            and (
                response_size_bytes > 4096
                or "large_pii_response" in reasons_txt
                or "cumulative_pii_5m" in reasons_txt
                or "bola_idor_cross_account" in reasons_txt
            )
        )
        or (status_code >= 500 and is_never_benign)
        or validator_decision == "OVERRIDDEN_INJECTION_BYPASS"
    ):
        return "CONFIRMED_HARM"
    if status_code in (400, 401, 403, 404, 422):
        return "PROBE"
    return "LIKELY_HARM"

_NEVER_BENIGN_TOKENS = frozenset(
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
    }
)


def classify_plain_english(
    *,
    mitre_attack_id: str,
    prompt_injection_detected: bool,
    suspicious_tokens: list[str] | tuple[str, ...],
    tier1_reasons: list[str] | tuple[str, ...],
) -> tuple[str, str, bool]:
    """Map technical signals to (headline, impact, is_never_benign) with zero jargon."""
    tok_set = set(suspicious_tokens)
    reasons_txt = " ".join(tier1_reasons).lower()
    mitre = (mitre_attack_id or "").upper()

    if prompt_injection_detected or mitre == "AML.T0051":
        return (
            "Tried to hijack the AI security engine with hidden instructions",
            "Allowing this could trick the AI into ignoring future attacks.",
            True,
        )
    if "canary_trap_hit:" in reasons_txt:
        return (
            "Probed a hidden decoy admin endpoint",
            "Normal users never visit decoy URLs — this is automated reconnaissance.",
            True,
        )
    if mitre == "T1078" or "bola_idor_cross_account:" in reasons_txt:
        return (
            "Tried to read another user's private account data",
            "Allowing this could leak other customers' personal information.",
            True,
        )
    if mitre == "T1059" or "cmd_injection" in tok_set:
        return (
            "Tried to run operating system commands on your server",
            "Allowing this could give an attacker remote control of your server.",
            True,
        )
    if mitre == "T1550" or "jwt_alg_none_tamper" in tok_set:
        return (
            "Sent a forged login token with signature verification stripped",
            "Allowing this could let someone impersonate any logged-in user.",
            True,
        )
    if mitre == "T1190" or bool(tok_set & _NEVER_BENIGN_TOKENS):
        return (
            "Tried to exploit your app or database with crafted attack code",
            "Allowing this could expose database records or internal files.",
            True,
        )
    if mitre == "T1041" or "large_pii_response" in reasons_txt or "cumulative_pii_5m" in reasons_txt:
        return (
            "Downloaded an unusually large amount of customer data",
            "Could be bulk data theft or an unthrottled export script.",
            False,
        )
    if mitre == "T1213" or "pagination_scraping" in reasons_txt or "id_enum" in reasons_txt:
        return (
            "Rapidly scanning through customer records or pages",
            "Could be a data scraper, or a legitimate script or power user.",
            False,
        )
    if mitre == "T1110" or "auth_" in reasons_txt or "high_req_rate" in reasons_txt:
        return (
            "Sending rapid requests or repeated failed logins",
            "Could be a password attack, or a user or client stuck in a retry loop.",
            False,
        )
    return (
        "Unusual API probe detected",
        "Suspicious request pattern outside normal traffic.",
        False,
    )


def build_decision_advice(
    event: Tier1Event,
    validated: ValidatedAlert,
    is_whitelisted: bool = False,
) -> DecisionAdvice:
    """Produce plain-English Allow vs. Block guidance in deterministic O(1) time."""
    benign_5m = max(0, int(event.window.benign_count_5m))
    susp_5m = max(1, int(event.window.suspicious_count_5m))

    is_internal = (
        is_whitelisted
        or validated.validator_decision == "REJECTED_TO_ALERT"
        or "INTERNAL_COMPROMISE_OR_SPOOFING" in (validated.validator_reason or "")
    )
    if is_internal:
        traffic_profile = "INTERNAL_OR_SPOOFED"
    elif benign_5m >= 5 and benign_5m >= 3 * susp_5m:
        traffic_profile = "MIXED_TRAFFIC"
    else:
        traffic_profile = "PURE_ATTACKER"

    headline, impact, is_never_benign = classify_plain_english(
        mitre_attack_id=validated.mitre_attack_id,
        prompt_injection_detected=validated.prompt_injection_detected,
        suspicious_tokens=event.features.suspicious_tokens,
        tier1_reasons=event.tier1_reasons,
    )
    harm_level = classify_harm_level(
        status_code=event.status_code,
        response_size_bytes=event.response_size_bytes,
        validator_decision=validated.validator_decision,
        tier1_reasons=event.tier1_reasons,
        is_never_benign=is_never_benign,
    )

    if traffic_profile == "INTERNAL_OR_SPOOFED":
        verdict_tier = "DO_NOT_BLOCK"
        normal_user_likelihood = "INTERNAL_SYSTEM"
        recommended_step = (
            "Do not block — this is an internal/whitelisted IP. "
            "Check your reverse proxy TRUSTED_PROXY_CIDRS or local app."
        )
        needs_attention = True
    elif traffic_profile == "MIXED_TRAFFIC" and not is_never_benign:
        verdict_tier = "NEEDS_REVIEW"
        normal_user_likelihood = "POSSIBLE"
        recommended_step = (
            "Mixed traffic detected (normal requests + alert). "
            "Keep slowed down instead of hard-blocking, or allowlist if this is your own user/tool."
        )
        needs_attention = True
    elif traffic_profile == "MIXED_TRAFFIC" and is_never_benign:
        verdict_tier = "NEEDS_REVIEW"
        normal_user_likelihood = "UNLIKELY"
        recommended_step = (
            "Clear attack payload, but this IP also sent normal traffic "
            "(possible shared office/NAT IP). Review before permanent blocking."
        )
        needs_attention = True
    elif is_never_benign:
        verdict_tier = "SAFE_TO_BLOCK"
        normal_user_likelihood = "IMPOSSIBLE"
        recommended_step = (
            "Normal users never send this payload. "
            "Safe to block (Autopilot handles this automatically)."
        )
        needs_attention = False
    else:
        verdict_tier = "SLOW_DOWN_ONLY"
        normal_user_likelihood = "POSSIBLE"
        recommended_step = (
            "Could be an automated scraper or aggressive client. "
            "Slowing down with Tarpit is safer than hard-blocking."
        )
        needs_attention = False

    return DecisionAdvice(
        verdict_tier=verdict_tier,
        traffic_profile=traffic_profile,
        harm_level=harm_level,
        headline=headline,
        impact=impact,
        normal_user_likelihood=normal_user_likelihood,
        recommended_step=recommended_step,
        needs_attention=needs_attention,
        benign_count_5m=benign_5m,
        suspicious_count_5m=susp_5m,
    )
