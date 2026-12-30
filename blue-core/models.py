from typing import Any, Literal
from pydantic import BaseModel, Field


class RawLogEvent(BaseModel):
    request_id: str
    timestamp: str
    client_ip: str
    method: str
    endpoint: str
    query_params: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    body_preview: str = ""
    status_code: int
    response_size_bytes: int = 0
    scenario_tag: str | None = None


class SlidingWindowFeatures(BaseModel):
    req_count_1m: int
    req_count_5m: int
    cumulative_pii_bytes_5m: int
    error_4xx_ratio_5m: float
    unique_offsets_5m: int
    global_unique_offsets_5m: int = 0
    unique_customer_ids_5m: int = 0
    sequential_customer_id_run_30s: int = 0
    auth_401_count_1m: int = 0
    global_auth_401_count_1m: int = 0
    unique_offsets_1h: int = 0
    unique_customer_ids_1h: int = 0
    actor_risk_score: float = 0.0
    benign_count_5m: int = 0
    suspicious_count_5m: int = 0


class ExtractedFeatures(BaseModel):
    query_length: int
    body_length: int
    entropy: float
    url_decode_depth: int
    suspicious_tokens: list[str]
    delimiter_tag: str
    isolated_payload: str


class Tier1Event(BaseModel):
    request_id: str
    timestamp: str
    client_ip: str
    method: str
    endpoint: str
    status_code: int
    response_size_bytes: int
    scenario_tag: str | None = None

    features: ExtractedFeatures
    window: SlidingWindowFeatures

    prompt_injection_detected: bool
    injection_reasons: list[str] = Field(default_factory=list)
    tier1_reasons: list[str] = Field(default_factory=list)
    triage_priority: Literal["P0", "P1", "P2"] = "P1"

    def to_stream_dict(self) -> dict[str, Any]:
        return self.model_dump()


class SLMVerdict(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    is_malicious: bool
    attack_type: str
    prompt_injection_detected: bool
    mitre_attack_id: str
    evidence: str
    recommended_action: Literal["ALLOW", "ALERT_ONLY", "BLOCK_IP"]
    proposed_rule: str = ""


class DecisionAdvice(BaseModel):
    verdict_tier: Literal["SAFE_TO_BLOCK", "SLOW_DOWN_ONLY", "DO_NOT_BLOCK", "NEEDS_REVIEW"]
    traffic_profile: Literal["PURE_ATTACKER", "MIXED_TRAFFIC", "INTERNAL_OR_SPOOFED"]
    harm_level: Literal["PROBE", "LIKELY_HARM", "CONFIRMED_HARM"] = "LIKELY_HARM"
    headline: str
    impact: str
    normal_user_likelihood: Literal["IMPOSSIBLE", "UNLIKELY", "POSSIBLE", "INTERNAL_SYSTEM"]
    recommended_step: str
    needs_attention: bool
    benign_count_5m: int = 0
    suspicious_count_5m: int = 0


class ValidatedAlert(BaseModel):
    request_id: str
    timestamp: str
    client_ip: str
    endpoint: str
    scenario_tag: str | None = None

    risk_score: int = Field(ge=0, le=100)
    is_malicious: bool
    attack_type: str
    prompt_injection_detected: bool
    mitre_attack_id: str
    evidence: str
    recommended_action: Literal["ALLOW", "ALERT_ONLY", "BLOCK_IP"]
    proposed_rule: str
    validator_decision: Literal[
        "APPROVED",
        "REJECTED_TO_ALERT",
        "REJECTED_INCONSISTENT",
        "OVERRIDDEN_INJECTION_BYPASS",
        "OVERRIDDEN_DETERMINISTIC_SQLI",
        "OVERRIDDEN_DETERMINISTIC_EXPLOIT",
        "OVERRIDDEN_CANARY_TRAP",
    ]
    validator_reason: str
    triage_priority: Literal["P0", "P1", "P2"] = "P1"
    advice: DecisionAdvice | None = None
