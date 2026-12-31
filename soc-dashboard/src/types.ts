export type AutopilotMode = "observe" | "guarded_auto" | "strict_auto";

export interface Metrics {
  total_logs: number;
  tier1_escalated: number;
  validated_alerts: number;
  dlq_count: number;
  blocked_ips: number;
  noise_cut_pct: number;
  auto_contain_cb_5m?: number;
  auto_contain_cb_limit?: number;
  autopilot_mode?: AutopilotMode;
}

export interface DecisionAdvice {
  verdict_tier: "SAFE_TO_BLOCK" | "SLOW_DOWN_ONLY" | "DO_NOT_BLOCK" | "NEEDS_REVIEW";
  traffic_profile: "PURE_ATTACKER" | "MIXED_TRAFFIC" | "INTERNAL_OR_SPOOFED";
  harm_level?: "PROBE" | "LIKELY_HARM" | "CONFIRMED_HARM";
  headline: string;
  impact: string;
  normal_user_likelihood: "IMPOSSIBLE" | "UNLIKELY" | "POSSIBLE" | "INTERNAL_SYSTEM";
  recommended_step: string;
  needs_attention: boolean;
  benign_count_5m: number;
  suspicious_count_5m: number;
}

export interface AlertItem {
  stream_id?: string;
  source: "slm_validated" | "tier1_only";
  request_id: string;
  timestamp: string;
  client_ip: string;
  endpoint: string;
  scenario_tag?: string | null;
  risk_score: number;
  is_malicious: boolean;
  attack_type: string;
  prompt_injection_detected: boolean;
  mitre_attack_id: string;
  evidence: string;
  recommended_action: "ALLOW" | "ALERT_ONLY" | "BLOCK_IP";
  proposed_rule: string;
  validator_decision: string;
  validator_reason: string;
  triage_priority?: "P0" | "P1" | "P2";
  advice?: DecisionAdvice | null;
}

export interface BlocklistEntry {
  client_ip: string;
  approved_at: string;
  expires_at?: string;
  ttl_seconds?: number;
  offense_count?: number;
  auto_contained?: boolean;
  request_id?: string | null;
  reason?: string;
  mitre_attack_id?: string;
  nginx_rule: string;
  iptables_rule?: string;
}

export interface LedgerEntry {
  id: number;
  timestamp: string;
  request_id: string;
  client_ip: string;
  action: string;
  ttl_seconds: number;
  offense_count: number;
  risk_score: number;
  mitre_attack_id: string;
  attack_type: string;
  reason: string;
  autopilot_mode: string;
}

export type LedgerSummary = Record<string, number>;

export interface AllowlistEntry {
  client_ip: string;
  reason: string;
  added_at: string;
}

export interface DeceptionEntry {
  client_ip: string;
  activated_at: string;
  expires_at?: string;
  ttl_seconds?: number;
  auto_deceived?: boolean;
  honey_token: string;
  request_id?: string;
  reason?: string;
  mitre_attack_id?: string;
}

export interface AuthState {
  authenticated: boolean;
  username: string | null;
  role: string | null;
}

export type RoutePolicyMode = "strict" | "standard" | "observe" | "bypass";

export interface RoutePolicy {
  path_prefix: string;
  mode: RoutePolicyMode;
  note: string;
  rate_limit_rpm?: number | null;
  rate_limit_burst?: number | null;
  updated_at?: string;
}

export type CustomRuleField = "user_agent" | "header" | "method" | "path";
export type CustomRuleMatchType = "contains" | "exact" | "prefix";
export type CustomRuleAction = "allow" | "block" | "decoy";

export interface CustomRule {
  id: string;
  order?: number;
  name: string;
  field: CustomRuleField;
  header_name: string;
  match_type: CustomRuleMatchType;
  pattern: string;
  action: CustomRuleAction;
  enabled: boolean;
  note: string;
  hits?: number;
  created_at?: string;
  created_by?: string;
  updated_at?: string;
}

export interface RuntimeSettings {
  webhook_url_configured: boolean;
  webhook_url_preview: string;
  webhook_cooldown_seconds: number;
  deceive_ttl_seconds: number;
  auto_containment_max_per_5m: number;
  digest_interval_hours?: number;
  siem_sink_url_configured?: boolean;
  siem_sink_url_preview?: string;
  siem_format?: "jsonl" | "cef";
  using_default_password?: boolean;
}

export interface StackHealth {
  components: {
    redis: boolean;
    qdrant: boolean;
    llama_server: boolean;
    guard_proxy: boolean;
  };
  dlq_count: number;
  consumer_pending?: number;
  slm_last_latency_ms?: number;
  ledger_total: number;
  autopilot_mode: AutopilotMode;
  using_default_password?: boolean;
  posture_score?: number;
  posture_grade?: string;
  posture_recommendations?: string[];
  checked_at: string;
}

export interface ReportSummary {
  generated_at: string;
  metrics: Metrics;
  active_deceptions: number;
  allowlist_count: number;
  ledger_summary: LedgerSummary;
  harm_breakdown: {
    CONFIRMED_HARM: number;
    LIKELY_HARM: number;
    PROBE: number;
  };
  top_mitre: Array<{ id: string; count: number }>;
  top_ips: Array<{ ip: string; count: number }>;
}

export interface SelfTestCheck {
  id: string;
  label: string;
  passed: boolean;
  latency_ms: number;
  detail: string;
}

export interface SelfTestResult {
  passed: number;
  total: number;
  all_passed: boolean;
  duration_ms: number;
  checks: SelfTestCheck[];
  ran_at: string;
}

export interface CanaryPathsResponse {
  items: string[];
  custom: string[];
  count: number;
}

export interface AccessSimulateResult {
  client_ip: string;
  path: string;
  method?: string;
  decision:
    | "ALLOW"
    | "BYPASS"
    | "CANARY"
    | "BLOCK_403"
    | "DECOY"
    | "PROTECTED"
    | "CUSTOM_RULE_ALLOW"
    | "CUSTOM_RULE_BLOCK_403"
    | "CUSTOM_RULE_DECOY";
  matched_rule: string;
  route_mode: string;
  rate_limit_rpm?: number | null;
  autopilot_mode: AutopilotMode;
  explanation: string;
}

export interface ConfigImportResult {
  status: string;
  restored: {
    policies: number;
    custom_rules?: number;
    canaries: number;
    allowlist: number;
    blocklist: number;
    autopilot_mode: string | null;
  };
}

export interface ApiTokenEntry {
  id: string;
  name: string;
  role: "admin" | "viewer";
  prefix: string;
  created_at: string;
  expires_at: string | null;
  created_by: string;
  last_used_at: string | null;
  expired: boolean;
}

export interface CreatedApiToken extends ApiTokenEntry {
  token: string;
}
