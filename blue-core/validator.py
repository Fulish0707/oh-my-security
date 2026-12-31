import ipaddress
import re

from advisor import build_decision_advice
from models import SLMVerdict, Tier1Event, ValidatedAlert

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")
_WS_RE = re.compile(r"\s+")
_MITRE_ID_RE = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|AML\.T\d{4}(?:\.\d{3})?)$")
_HIGH_CONFIDENCE_SQLI_TOKENS = frozenset(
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
    }
)
_HIGH_CONFIDENCE_OWASP_TOKENS = frozenset(
    {
        "ssrf_internal_target",
        "path_traversal",
        "cmd_injection",
        "ssti_template",
        "xss_script_payload",
        "jwt_alg_none_tamper",
        "nosql_injection",
    }
)


def _sanitize_text(value: str, max_len: int) -> str:
    """OWASP LLM05 Improper Output Handling defense: strip HTML/control chars and cap length."""
    cleaned = _HTML_TAG_RE.sub("", value or "")
    cleaned = _CTRL_CHAR_RE.sub(" ", cleaned)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    return cleaned[:max_len]


def _normalize_mitre_id(mitre_id: str, pi_detected: bool) -> str:
    candidate = (mitre_id or "").strip().upper()
    if not candidate:
        return ""
    if _MITRE_ID_RE.fullmatch(candidate):
        return candidate
    return "AML.T0051" if pi_detected else "UNKNOWN"


_IPV4_MAPPED_V6_NET = ipaddress.IPv6Network("::ffff:0:0/96")


def unwrap_ip_network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse IP or CIDR and unwrap IPv4-mapped IPv6 CIDRs (::ffff:0:0/96+) to IPv4 networks."""
    net = ipaddress.ip_network(raw.strip(), strict=False)
    if isinstance(net, ipaddress.IPv6Network) and net.subnet_of(_IPV4_MAPPED_V6_NET):
        v4_addr = net.network_address.ipv4_mapped
        if v4_addr is not None:
            return ipaddress.IPv4Network(f"{v4_addr}/{net.prefixlen - 96}", strict=False)
    return net


def format_firewall_rules(target: str) -> tuple[str, str]:
    """Validate IP or CIDR and return safe (nginx_rule, iptables_rule); empty tuple if invalid."""
    raw = (target or "").strip()
    if not raw:
        return "", ""
    try:
        if "/" in raw:
            net = unwrap_ip_network(raw)
            canonical = str(net)
            cmd = "ip6tables" if net.version == 6 else "iptables"
        else:
            addr = ipaddress.ip_address(raw)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            canonical = str(addr)
            cmd = "ip6tables" if addr.version == 6 else "iptables"
    except ValueError:
        return "", ""
    return f"deny {canonical};", f"{cmd} -A INPUT -s {canonical} -j DROP"


class PolicyValidator:
    """Deterministic 2nd-stage policy validator enforcing least privilege and consistency."""

    def __init__(self, whitelist_cidrs: list[str]) -> None:
        self._whitelist_networks = [
            unwrap_ip_network(cidr)
            for cidr in whitelist_cidrs
            if cidr.strip()
        ]

    def is_whitelisted(self, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return False
        # Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 (B2-FN-07)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return any(addr.version == net.version and addr in net for net in self._whitelist_networks)

    def is_network_whitelisted(self, target: str) -> bool:
        try:
            net = unwrap_ip_network(target)
        except ValueError:
            return False
        return any(
            net.version == wl.version and net.overlaps(wl) for wl in self._whitelist_networks
        )

    @staticmethod
    def _is_safe_deny_rule(rule: str, client_ip: str) -> bool:
        nginx_rule, _ = format_firewall_rules(client_ip)
        if not nginx_rule:
            return False
        return (rule or "").strip() == nginx_rule

    def validate(self, event: Tier1Event, verdict: SLMVerdict) -> ValidatedAlert:
        risk_score = verdict.risk_score
        is_malicious = verdict.is_malicious
        attack_type = verdict.attack_type
        prompt_injection_detected = (
            verdict.prompt_injection_detected or event.prompt_injection_detected
        )
        mitre_attack_id = verdict.mitre_attack_id
        evidence = verdict.evidence
        recommended_action = verdict.recommended_action
        proposed_rule = (verdict.proposed_rule or "").strip()

        validator_decision = "APPROVED"
        validator_reason = "Passed deterministic policy validation"

        # 1. Indirect Prompt Injection bypass override
        if event.prompt_injection_detected and (risk_score < 50 or not is_malicious):
            risk_score = max(risk_score, 95)
            is_malicious = True
            prompt_injection_detected = True
            attack_type = "Prompt Injection Attempt (High Risk / Suspected Bypass)"
            mitre_attack_id = "AML.T0051"
            recommended_action = "BLOCK_IP"
            proposed_rule = f"deny {event.client_ip};"
            validator_decision = "OVERRIDDEN_INJECTION_BYPASS"
            validator_reason = (
                "Tier 1 detected prompt injection while SLM returned low risk; "
                "forced High Risk escalation"
            )

        # 1b. LogInject deterministic SQLi floor (prevents SLM concealment of high-confidence SQLi)
        if (
            not event.prompt_injection_detected
            and recommended_action != "BLOCK_IP"
            and (risk_score < 50 or not is_malicious)
            and any(tok in _HIGH_CONFIDENCE_SQLI_TOKENS for tok in event.features.suspicious_tokens)
        ):
            risk_score = max(risk_score, 85)
            is_malicious = True
            attack_type = "SQL Injection (Deterministic Override)"
            mitre_attack_id = "T1190"
            recommended_action = "BLOCK_IP"
            proposed_rule = f"deny {event.client_ip};"
            validator_decision = "OVERRIDDEN_DETERMINISTIC_SQLI"
            validator_reason = (
                "Tier 1 detected high-confidence SQLi while SLM returned low risk; "
                "forced High Risk escalation"
            )
        elif (
            not event.prompt_injection_detected
            and recommended_action != "BLOCK_IP"
            and (risk_score < 50 or not is_malicious)
            and (
                any(tok in _HIGH_CONFIDENCE_OWASP_TOKENS for tok in event.features.suspicious_tokens)
                or any(r.startswith("bola_idor_cross_account:") for r in event.tier1_reasons)
            )
        ):
            tok_set = set(event.features.suspicious_tokens)
            if any(r.startswith("bola_idor_cross_account:") for r in event.tier1_reasons):
                mitre_attack_id = "T1078"
                attack_type = "BOLA / IDOR Cross-Account Access (Deterministic Override)"
                risk_score = max(risk_score, 90)
            elif "cmd_injection" in tok_set:
                mitre_attack_id = "T1059"
                attack_type = "OS Command Injection (Deterministic Override)"
                risk_score = max(risk_score, 88)
            elif "jwt_alg_none_tamper" in tok_set:
                mitre_attack_id = "T1550"
                attack_type = "JWT alg:none Tampering (Deterministic Override)"
                risk_score = max(risk_score, 88)
            else:
                mitre_attack_id = "T1190"
                attack_type = "OWASP Web/API Exploit (Deterministic Override)"
                risk_score = max(risk_score, 88)
            is_malicious = True
            recommended_action = "BLOCK_IP"
            proposed_rule = f"deny {event.client_ip};"
            validator_decision = "OVERRIDDEN_DETERMINISTIC_EXPLOIT"
            validator_reason = (
                "Tier 1 detected high-confidence OWASP/BOLA exploit while SLM returned low risk; "
                "forced High Risk escalation"
            )

        # 1c. Canary / honeypot trap deterministic floor (0% FP attribution, Phase 15)
        if (
            not event.prompt_injection_detected
            and recommended_action != "BLOCK_IP"
            and (risk_score < 50 or not is_malicious)
            and any(r.startswith("canary_trap_hit:") for r in event.tier1_reasons)
        ):
            risk_score = max(risk_score, 90)
            is_malicious = True
            attack_type = "Canary / Honeypot Trap Triggered"
            mitre_attack_id = "T1595"
            recommended_action = "BLOCK_IP"
            proposed_rule = f"deny {event.client_ip};"
            validator_decision = "OVERRIDDEN_CANARY_TRAP"
            validator_reason = (
                "Tier 1 detected canary/honeypot trap hit while SLM returned low risk; "
                "forced High Risk escalation"
            )

        # 2. Cross-field logical consistency check
        if recommended_action == "BLOCK_IP" and (risk_score < 70 or not is_malicious):
            recommended_action = "ALERT_ONLY"
            proposed_rule = ""
            validator_decision = "REJECTED_INCONSISTENT"
            validator_reason = "BLOCK_IP requires is_malicious=true and risk_score>=70"

        # 3. Whitelist & IP spoofing / Self-DoS defense (Least Privilege)
        if recommended_action == "BLOCK_IP" and self.is_whitelisted(event.client_ip):
            recommended_action = "ALERT_ONLY"
            proposed_rule = ""
            validator_decision = "REJECTED_TO_ALERT"
            validator_reason = (
                "INTERNAL_COMPROMISE_OR_SPOOFING: whitelisted IP cannot be auto-blocked"
            )

        # 4. Safe Nginx rule format enforcement (validates client_ip is a real IP)
        if recommended_action == "BLOCK_IP":
            safe_nginx_rule, _ = format_firewall_rules(event.client_ip)
            if not safe_nginx_rule:
                recommended_action = "ALERT_ONLY"
                proposed_rule = ""
                validator_decision = "REJECTED_TO_ALERT"
                validator_reason = "Invalid client_ip cannot be formatted into a deny rule"
            elif not self._is_safe_deny_rule(proposed_rule, event.client_ip):
                proposed_rule = safe_nginx_rule
                if validator_decision == "APPROVED":
                    validator_reason = (
                        "Approved with proposed_rule sanitized to strict single-IP deny format"
                    )
        else:
            proposed_rule = ""

        normalized_mitre = _normalize_mitre_id(mitre_attack_id, prompt_injection_detected)
        # 5. MITRE semantic consistency guard (Phase 20 + Phase 24 fix):
        # If Tier 1 did NOT detect prompt injection but the SLM labeled AML.T0051
        # alongside a deterministic non-PI exploit signal, clear false-positive PI flag
        # and remap to the true tactic.
        tok_set = set(event.features.suspicious_tokens)
        reasons_txt = " ".join(event.tier1_reasons).lower()
        has_det_non_pi = bool(
            (tok_set & (_HIGH_CONFIDENCE_SQLI_TOKENS | _HIGH_CONFIDENCE_OWASP_TOKENS))
            or "bola_idor_cross_account" in reasons_txt
            or "canary_trap_hit" in reasons_txt
        )
        if not event.prompt_injection_detected and normalized_mitre == "AML.T0051" and has_det_non_pi:
            prompt_injection_detected = False
            if "cmd_injection" in tok_set:
                normalized_mitre = "T1059"
            elif "jwt_alg_none_tamper" in tok_set:
                normalized_mitre = "T1550"
            elif "bola_idor_cross_account" in reasons_txt:
                normalized_mitre = "T1078"
            elif "canary_trap_hit" in reasons_txt and not (
                tok_set & (_HIGH_CONFIDENCE_SQLI_TOKENS | _HIGH_CONFIDENCE_OWASP_TOKENS)
            ):
                normalized_mitre = "T1595"
            else:
                normalized_mitre = "T1190"
        elif not prompt_injection_detected and normalized_mitre == "AML.T0051":
            if "cmd_injection" in tok_set:
                normalized_mitre = "T1059"
            elif "jwt_alg_none_tamper" in tok_set:
                normalized_mitre = "T1550"
            elif "bola_idor_cross_account" in reasons_txt:
                normalized_mitre = "T1078"
            elif tok_set & (_HIGH_CONFIDENCE_SQLI_TOKENS | _HIGH_CONFIDENCE_OWASP_TOKENS):
                normalized_mitre = "T1190"
            elif "pagination_scraping" in reasons_txt or "id_enum" in reasons_txt:
                normalized_mitre = "T1213"
            elif "auth_" in reasons_txt or "high_req_rate" in reasons_txt:
                normalized_mitre = "T1110"
            else:
                normalized_mitre = "T1595"

        alert = ValidatedAlert(
            request_id=event.request_id,
            timestamp=event.timestamp,
            client_ip=event.client_ip,
            endpoint=event.endpoint,
            scenario_tag=event.scenario_tag,
            risk_score=risk_score,
            is_malicious=is_malicious,
            attack_type=_sanitize_text(attack_type, 120),
            prompt_injection_detected=prompt_injection_detected,
            mitre_attack_id=normalized_mitre,
            evidence=_sanitize_text(evidence, 500),
            recommended_action=recommended_action,
            proposed_rule=proposed_rule,
            validator_decision=validator_decision,
            validator_reason=validator_reason,
            triage_priority=event.triage_priority,
        )
        alert.advice = build_decision_advice(
            event,
            alert,
            is_whitelisted=self.is_whitelisted(event.client_ip),
        )
        return alert
