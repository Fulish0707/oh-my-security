import { useState, type FormEvent } from "react";
import {
  ArrowDown,
  ArrowUp,
  Ban,
  Check,
  Copy,
  Drama,
  FlaskConical,
  Plus,
  RotateCcw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type {
  AccessSimulateResult,
  AllowlistEntry,
  BlocklistEntry,
  CanaryPathsResponse,
  CustomRule,
  CustomRuleAction,
  CustomRuleField,
  CustomRuleMatchType,
  DeceptionEntry,
  RoutePolicy,
  RoutePolicyMode,
} from "../types";
import { formatRelativeTime, getTtlInfo } from "../utils";

type AccessTab = "blocked" | "allowlist" | "decoy" | "policies" | "rules" | "canaries";

interface AccessControlPageProps {
  blocklist: BlocklistEntry[];
  allowlist: AllowlistEntry[];
  deceptions: DeceptionEntry[];
  policies: RoutePolicy[];
  customRules: CustomRule[];
  canaries: CanaryPathsResponse | null;
  cbCount: number;
  cbLimit: number;
  nowMs: number;
  copiedKey: string | null;
  isReadOnly: boolean;
  onManualBlock: (ip: string, reason: string) => Promise<string | null>;
  onManualDeceive: (ip: string, reason: string) => Promise<string | null>;
  onAllowlist: (ip: string, reason?: string) => Promise<string | null>;
  onUnblock: (ip: string) => Promise<void>;
  onRemoveAllowlist: (ip: string) => Promise<void>;
  onReleaseDeceive: (ip: string) => Promise<void>;
  onEscalateDeceive: (entry: DeceptionEntry) => Promise<void>;
  onUpsertPolicy: (
    prefix: string,
    mode: RoutePolicyMode,
    note: string,
    rateLimitRpm?: number | null
  ) => Promise<void>;
  onDeletePolicy: (prefix: string) => Promise<void>;
  onCreateCustomRule: (rule: {
    name: string;
    field: CustomRuleField;
    header_name?: string;
    match_type: CustomRuleMatchType;
    pattern: string;
    action: CustomRuleAction;
    note?: string;
  }) => Promise<string | null>;
  onUpdateCustomRule: (
    ruleId: string,
    patch: Partial<
      Pick<
        CustomRule,
        | "enabled"
        | "order"
        | "name"
        | "note"
        | "action"
        | "pattern"
        | "match_type"
        | "field"
        | "header_name"
      >
    >
  ) => Promise<string | null>;
  onReorderCustomRules: (ruleIds: string[]) => Promise<void>;
  onResetCustomRuleHits: (ruleId: string) => Promise<void>;
  onDeleteCustomRule: (ruleId: string) => Promise<void>;
  onAddCanary: (path: string) => Promise<void>;
  onDeleteCanary: (path: string) => Promise<void>;
  onSimulateAccess: (
    ip: string,
    path: string,
    method?: string,
    userAgent?: string
  ) => Promise<{ data: AccessSimulateResult | null; error: string | null }>;
  onCopy: (key: string, text: string) => Promise<void>;
}

const SIM_BADGE: Record<AccessSimulateResult["decision"], string> = {
  ALLOW: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
  CUSTOM_RULE_ALLOW: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
  PROTECTED: "border-zinc-700 bg-zinc-900 text-zinc-200",
  BYPASS: "border-sky-500/35 bg-sky-500/10 text-sky-300",
  CANARY: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  DECOY: "border-violet-500/35 bg-violet-500/10 text-violet-300",
  CUSTOM_RULE_DECOY: "border-violet-500/35 bg-violet-500/10 text-violet-300",
  BLOCK_403: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  CUSTOM_RULE_BLOCK_403: "border-rose-500/35 bg-rose-500/10 text-rose-300",
};

const CUSTOM_ACTION_BADGE: Record<CustomRuleAction, string> = {
  allow: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
  block: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  decoy: "border-violet-500/35 bg-violet-500/10 text-violet-300",
};

const ROUTE_MODE_BADGE: Record<RoutePolicyMode, string> = {
  strict: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  standard: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
  observe: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  bypass: "border-zinc-700 bg-zinc-900 text-zinc-300",
};

export function AccessControlPage({
  blocklist,
  allowlist,
  deceptions,
  policies,
  customRules,
  canaries,
  cbCount,
  cbLimit,
  nowMs,
  copiedKey,
  isReadOnly,
  onManualBlock,
  onManualDeceive,
  onAllowlist,
  onUnblock,
  onRemoveAllowlist,
  onReleaseDeceive,
  onEscalateDeceive,
  onUpsertPolicy,
  onDeletePolicy,
  onCreateCustomRule,
  onUpdateCustomRule,
  onReorderCustomRules,
  onResetCustomRuleHits,
  onDeleteCustomRule,
  onAddCanary,
  onDeleteCanary,
  onSimulateAccess,
  onCopy,
}: AccessControlPageProps) {
  const [tab, setTab] = useState<AccessTab>("blocked");
  const [ipInput, setIpInput] = useState("");
  const [reasonInput, setReasonInput] = useState("");
  const [ruleError, setRuleError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [simIp, setSimIp] = useState("");
  const [simPath, setSimPath] = useState("/api/v1/customers");
  const [simMethod, setSimMethod] = useState("GET");
  const [simUa, setSimUa] = useState("");
  const [simResult, setSimResult] = useState<AccessSimulateResult | null>(null);
  const [simError, setSimError] = useState<string | null>(null);

  const [prefixInput, setPrefixInput] = useState("");
  const [modeInput, setModeInput] = useState<RoutePolicyMode>("bypass");
  const [rpmInput, setRpmInput] = useState("");
  const [noteInput, setNoteInput] = useState("");
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [canaryInput, setCanaryInput] = useState("");

  const [crName, setCrName] = useState("");
  const [crField, setCrField] = useState<CustomRuleField>("user_agent");
  const [crHeaderName, setCrHeaderName] = useState("");
  const [crMatchType, setCrMatchType] = useState<CustomRuleMatchType>("contains");
  const [crPattern, setCrPattern] = useState("");
  const [crAction, setCrAction] = useState<CustomRuleAction>("block");
  const [crNote, setCrNote] = useState("");
  const [crError, setCrError] = useState<string | null>(null);

  const runQuickRule = async (action: "block" | "allow" | "decoy") => {
    const ip = ipInput.trim();
    if (!ip) {
      setRuleError("Enter an IP address first.");
      return;
    }
    setRuleError(null);
    setBusy(true);
    try {
      const reason = reasonInput.trim() || `Manual ${action} rule`;
      let err: string | null = null;
      if (action === "block") err = await onManualBlock(ip, reason);
      else if (action === "allow") err = await onAllowlist(ip, reason);
      else err = await onManualDeceive(ip, reason);
      if (err) {
        setRuleError(err);
      } else {
        setIpInput("");
        setReasonInput("");
        setTab(action === "block" ? "blocked" : action === "allow" ? "allowlist" : "decoy");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleAddPolicy = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = prefixInput.trim();
    if (!cleaned.startsWith("/")) {
      setPolicyError("Route prefix must start with '/'.");
      return;
    }
    const trimmedRpm = rpmInput.trim();
    const parsedRpm = trimmedRpm ? Number.parseInt(trimmedRpm, 10) : null;
    if (trimmedRpm && (Number.isNaN(parsedRpm) || (parsedRpm ?? 0) < 1 || (parsedRpm ?? 0) > 10000)) {
      setPolicyError("Rate limit must be an integer between 1 and 10000 req/min.");
      return;
    }
    setPolicyError(null);
    setBusy(true);
    try {
      await onUpsertPolicy(cleaned, modeInput, noteInput.trim(), parsedRpm);
      setPrefixInput("");
      setRpmInput("");
      setNoteInput("");
    } finally {
      setBusy(false);
    }
  };

  const handleAddCustomRule = async (e: FormEvent) => {
    e.preventDefault();
    if (!crName.trim() || !crPattern.trim()) {
      setCrError("Rule name and pattern are required.");
      return;
    }
    if (crField === "header" && !crHeaderName.trim()) {
      setCrError("Header name is required when matching a header.");
      return;
    }
    setCrError(null);
    setBusy(true);
    try {
      const err = await onCreateCustomRule({
        name: crName.trim(),
        field: crField,
        header_name: crField === "header" ? crHeaderName.trim() : "",
        match_type: crMatchType,
        pattern: crPattern.trim(),
        action: crAction,
        note: crNote.trim(),
      });
      if (err) {
        setCrError(err);
      } else {
        setCrName("");
        setCrHeaderName("");
        setCrPattern("");
        setCrNote("");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleAddCanary = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = canaryInput.trim();
    if (!cleaned.startsWith("/")) return;
    setBusy(true);
    try {
      await onAddCanary(cleaned);
      setCanaryInput("");
    } finally {
      setBusy(false);
    }
  };

  const customCanaries = new Set(canaries?.custom ?? []);
  const cbPct = Math.min(100, Math.round((cbCount / Math.max(1, cbLimit)) * 100));

  const tabs: Array<{ key: AccessTab; label: string; count: number }> = [
    { key: "blocked", label: "Blocked (403)", count: blocklist.length },
    { key: "allowlist", label: "Allowlist", count: allowlist.length },
    { key: "decoy", label: "Decoy Sandbox", count: deceptions.length },
    { key: "policies", label: "Route Policies", count: policies.length },
    { key: "rules", label: "Custom Rules", count: customRules.length },
    { key: "canaries", label: "Canary Traps", count: canaries?.count ?? 0 },
  ];

  return (
    <div className="animate-fade-in space-y-4">
      {/* Quick Access Rule Bar */}
      <section className="panel rounded-xl p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-medium text-white">Quick access rule</h2>
          <span className="text-[11px] text-zinc-500">
            Internal/whitelisted IPs are protected from blocking
          </span>
        </div>

        <div className="grid grid-cols-1 gap-2 lg:grid-cols-12">
          <input
            type="text"
            value={ipInput}
            disabled={isReadOnly}
            onChange={(e) => {
              setIpInput(e.target.value);
              if (ruleError) setRuleError(null);
            }}
            placeholder="IP or CIDR (e.g. 203.0.113.42 or 203.0.113.0/24)"
            aria-label="IP address or CIDR"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 lg:col-span-4"
          />
          <input
            type="text"
            value={reasonInput}
            disabled={isReadOnly}
            onChange={(e) => setReasonInput(e.target.value)}
            placeholder="Reason (optional)"
            aria-label="Rule reason"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 lg:col-span-4"
          />
          <div className="flex flex-wrap gap-2 lg:col-span-4 lg:justify-end">
            <button
              type="button"
              disabled={busy || isReadOnly}
              onClick={() => runQuickRule("block")}
              className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs font-medium text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-40 lg:flex-none"
            >
              <Ban className="h-3.5 w-3.5" />
              Block 403
            </button>
            <button
              type="button"
              disabled={busy || isReadOnly}
              onClick={() => runQuickRule("allow")}
              className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-2 text-xs font-medium text-emerald-200 transition hover:bg-emerald-500/25 disabled:opacity-40 lg:flex-none"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Allowlist
            </button>
            <button
              type="button"
              disabled={busy || isReadOnly}
              onClick={() => runQuickRule("decoy")}
              className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-violet-500/40 bg-violet-500/15 px-3 py-2 text-xs font-medium text-violet-200 transition hover:bg-violet-500/25 disabled:opacity-40 lg:flex-none"
            >
              <Drama className="h-3.5 w-3.5" />
              Decoy
            </button>
          </div>
        </div>

        {ruleError && <p className="mt-2.5 text-xs text-rose-300">{ruleError}</p>}
      </section>

      {/* Test Access Simulator */}
      <section className="panel rounded-xl p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FlaskConical className="h-3.5 w-3.5 text-zinc-400" />
            <h2 className="text-sm font-medium text-white">Test access</h2>
          </div>
          <span className="text-[11px] text-zinc-500">
            Dry-run live precedence for any IP + endpoint path
          </span>
        </div>

        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!simIp.trim()) {
              setSimError("Enter an IP address to test.");
              return;
            }
            setSimError(null);
            setBusy(true);
            try {
              const { data, error } = await onSimulateAccess(
                simIp.trim(),
                simPath.trim() || "/api/v1/customers",
                simMethod,
                simUa.trim()
              );
              if (error) {
                setSimResult(null);
                setSimError(error);
              } else {
                setSimResult(data);
              }
            } finally {
              setBusy(false);
            }
          }}
          className="grid grid-cols-1 gap-2 sm:grid-cols-12"
        >
          <input
            type="text"
            value={simIp}
            onChange={(e) => setSimIp(e.target.value)}
            placeholder="Client IP (e.g. 203.0.113.77)"
            aria-label="Simulate client IP"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none sm:col-span-3"
          />
          <select
            value={simMethod}
            onChange={(e) => setSimMethod(e.target.value)}
            aria-label="Simulate HTTP method"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-2 font-mono text-xs text-white focus:border-zinc-600 focus:outline-none sm:col-span-2"
          >
            <option value="GET">GET</option>
            <option value="POST">POST</option>
            <option value="PUT">PUT</option>
            <option value="PATCH">PATCH</option>
            <option value="DELETE">DELETE</option>
            <option value="HEAD">HEAD</option>
            <option value="OPTIONS">OPTIONS</option>
          </select>
          <input
            type="text"
            value={simPath}
            onChange={(e) => setSimPath(e.target.value)}
            placeholder="/api/v1/customers"
            aria-label="Simulate request path"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none sm:col-span-3"
          />
          <input
            type="text"
            value={simUa}
            onChange={(e) => setSimUa(e.target.value)}
            placeholder="User-Agent (optional)"
            aria-label="Simulate User-Agent"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none sm:col-span-2"
          />
          <button
            type="submit"
            disabled={busy}
            className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-100 transition hover:border-zinc-500 disabled:opacity-40 sm:col-span-2"
          >
            Simulate
          </button>
        </form>

        {simError && <p className="mt-2 text-xs text-rose-300">{simError}</p>}
        {simResult && (
          <div className="mt-3 flex flex-wrap items-start justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950/70 px-3.5 py-2.5 text-xs">
            <div className="space-y-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${SIM_BADGE[simResult.decision]}`}
                >
                  {simResult.decision}
                </span>
                <code className="font-mono text-[11px] text-zinc-300">
                  {simResult.matched_rule}
                </code>
              </div>
              <p className="text-zinc-400">{simResult.explanation}</p>
            </div>
            <span className="font-mono text-[10px] text-zinc-500 tabular-nums">
              route={simResult.route_mode}
              {simResult.rate_limit_rpm ? ` · rpm=${simResult.rate_limit_rpm}` : ""} · auto=
              {simResult.autopilot_mode}
            </span>
          </div>
        )}
      </section>

      {/* Sub-tabs */}
      <div className="flex flex-wrap items-center gap-1 border-b border-zinc-800 pb-2">
        {tabs.map((t) => (
          <button
            key={t.key}
            onClick={() => setTab(t.key)}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              tab === t.key
                ? "bg-zinc-800 text-white"
                : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200"
            }`}
          >
            <span>{t.label}</span>
            <span className="font-mono text-[10px] opacity-70 tabular-nums">{t.count}</span>
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {tab === "blocked" && (
        <section className="panel overflow-hidden rounded-xl">
          {/* Circuit Breaker Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 px-4 py-3">
            <div className="text-xs text-zinc-300">
              Auto-containment circuit breaker:{" "}
              <span className="font-mono font-medium text-white tabular-nums">
                {cbCount} / {cbLimit}
              </span>{" "}
              <span className="text-zinc-500">in 5m</span>
            </div>
            <div className="flex items-center gap-2.5">
              <div className="h-1.5 w-32 overflow-hidden rounded-full bg-zinc-800">
                <div
                  className={`h-full transition-all ${
                    cbCount >= cbLimit
                      ? "bg-rose-500"
                      : cbCount >= Math.ceil(cbLimit * 0.7)
                      ? "bg-amber-400"
                      : "bg-emerald-400"
                  }`}
                  style={{ width: `${cbPct}%` }}
                />
              </div>
              <span
                className={`font-mono text-[10px] font-medium ${
                  cbCount >= cbLimit ? "text-rose-300" : "text-zinc-400"
                }`}
              >
                {cbCount >= cbLimit ? "TRIPPED (TARPIT)" : "READY"}
              </span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">IP address</th>
                  <th className="px-3 py-2.5 font-medium">Source</th>
                  <th className="px-3 py-2.5 font-medium">TTL remaining</th>
                  <th className="px-3 py-2.5 font-medium">Reason / MITRE</th>
                  <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {blocklist.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-12 text-center text-zinc-500">
                      No IPs are currently blocked.
                    </td>
                  </tr>
                ) : (
                  blocklist.map((b) => {
                    const ttl = getTtlInfo(b, nowMs);
                    const rk = `blk-${b.client_ip}`;
                    return (
                      <tr key={b.client_ip} className="hover:bg-zinc-900/50">
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-white">
                          {b.client_ip}
                          {b.client_ip.includes("/") && (
                            <span className="ml-2 rounded border border-zinc-700 bg-zinc-900 px-1 py-0.5 text-[9px] text-zinc-400">
                              CIDR
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                              b.auto_contained
                                ? "border-zinc-700 bg-zinc-900 text-zinc-300"
                                : "border-amber-500/35 bg-amber-500/10 text-amber-300"
                            }`}
                          >
                            {b.auto_contained ? "AUTO" : "MANUAL"}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-zinc-300 tabular-nums">
                          {ttl ? (
                            <span className={ttl.urgent ? "text-amber-300" : "text-zinc-300"}>
                              {ttl.label}
                            </span>
                          ) : (
                            <span className="text-zinc-500">Persistent</span>
                          )}
                        </td>
                        <td className="max-w-[260px] truncate px-3 py-2.5 text-zinc-300">
                          {b.reason || "Blocked"}
                          {b.mitre_attack_id && (
                            <span className="ml-2 font-mono text-[10px] text-zinc-500">
                              {b.mitre_attack_id}
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              onClick={() => onCopy(rk, b.nginx_rule || `deny ${b.client_ip};`)}
                              className="rounded border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-zinc-700 hover:text-white"
                              title="Copy nginx deny rule"
                              aria-label={`Copy rule for ${b.client_ip}`}
                            >
                              {copiedKey === rk ? (
                                <Check className="h-3 w-3 text-emerald-400" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                            <button
                              disabled={isReadOnly}
                              onClick={() =>
                                onAllowlist(b.client_ip, `FP override from blocklist`)
                              }
                              className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-300 hover:border-emerald-500/40 hover:text-emerald-200 disabled:opacity-40"
                            >
                              FP → Allow
                            </button>
                            <button
                              disabled={isReadOnly}
                              onClick={() => onUnblock(b.client_ip)}
                              className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-300 hover:border-zinc-600 hover:text-white disabled:opacity-40"
                            >
                              Unblock
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === "allowlist" && (
        <section className="panel overflow-hidden rounded-xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">IP address</th>
                  <th className="px-3 py-2.5 font-medium">Reason</th>
                  <th className="px-3 py-2.5 font-medium">Added</th>
                  <th className="px-4 py-2.5 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {allowlist.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-12 text-center text-zinc-500">
                      No dynamic allowlist entries configured.
                    </td>
                  </tr>
                ) : (
                  allowlist.map((entry) => (
                    <tr key={entry.client_ip} className="hover:bg-zinc-900/50">
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono text-emerald-300">
                        {entry.client_ip}
                        {entry.client_ip.includes("/") && (
                          <span className="ml-2 rounded border border-zinc-700 bg-zinc-900 px-1 py-0.5 text-[9px] text-zinc-400">
                            CIDR
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2.5 text-zinc-300">{entry.reason}</td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-zinc-500 tabular-nums">
                        {entry.added_at ? formatRelativeTime(entry.added_at, nowMs) : "—"}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right">
                        <button
                          disabled={isReadOnly}
                          onClick={() => onRemoveAllowlist(entry.client_ip)}
                          className="rounded border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:border-rose-500/40 hover:text-rose-200 disabled:opacity-40"
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === "decoy" && (
        <section className="panel overflow-hidden rounded-xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">IP address</th>
                  <th className="px-3 py-2.5 font-medium">Honey token</th>
                  <th className="px-3 py-2.5 font-medium">Expires</th>
                  <th className="px-3 py-2.5 font-medium">Reason</th>
                  <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {deceptions.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-12 text-center text-zinc-500">
                      No IPs are trapped in the decoy sandbox.
                    </td>
                  </tr>
                ) : (
                  deceptions.map((d) => {
                    const tk = `htk-${d.client_ip}`;
                    const expLabel = d.expires_at
                      ? formatRelativeTime(d.expires_at, nowMs)
                      : "—";
                    return (
                      <tr key={d.client_ip} className="hover:bg-zinc-900/50">
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-violet-300">
                          {d.client_ip}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <div className="inline-flex items-center gap-1.5 font-mono text-[11px] text-zinc-200">
                            <code>{d.honey_token || "—"}</code>
                            {d.honey_token && (
                              <button
                                onClick={() => onCopy(tk, d.honey_token)}
                                className="rounded border border-zinc-800 p-1 text-zinc-400 hover:text-white"
                                aria-label="Copy honey token"
                              >
                                {copiedKey === tk ? (
                                  <Check className="h-3 w-3 text-emerald-400" />
                                ) : (
                                  <Copy className="h-3 w-3" />
                                )}
                              </button>
                            )}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-zinc-400 tabular-nums">
                          {d.expires_at
                            ? Date.parse(d.expires_at) > nowMs
                              ? `${Math.max(
                                  1,
                                  Math.ceil((Date.parse(d.expires_at) - nowMs) / 60000)
                                )}m left`
                              : expLabel
                            : "—"}
                        </td>
                        <td className="max-w-[240px] truncate px-3 py-2.5 text-zinc-300">
                          {d.reason || "Decoy sandbox"}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              disabled={isReadOnly}
                              onClick={() => onEscalateDeceive(d)}
                              className="rounded border border-rose-500/35 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20 disabled:opacity-40"
                            >
                              Escalate to 403
                            </button>
                            <button
                              disabled={isReadOnly}
                              onClick={() => onReleaseDeceive(d.client_ip)}
                              className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-300 hover:border-zinc-600 hover:text-white disabled:opacity-40"
                            >
                              Release
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === "policies" && (
        <section className="panel overflow-hidden rounded-xl">
          <form
            onSubmit={handleAddPolicy}
            className="grid grid-cols-1 gap-2 border-b border-zinc-800 p-4 sm:grid-cols-12"
          >
            <input
              type="text"
              value={prefixInput}
              disabled={isReadOnly}
              onChange={(e) => setPrefixInput(e.target.value)}
              placeholder="/webhooks/stripe"
              aria-label="Route prefix"
              className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-3"
            />
            <select
              value={modeInput}
              disabled={isReadOnly}
              onChange={(e) => setModeInput(e.target.value as RoutePolicyMode)}
              aria-label="Route mode"
              className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-2 font-mono text-xs text-white focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-2"
            >
              <option value="bypass">bypass</option>
              <option value="observe">observe</option>
              <option value="standard">standard</option>
              <option value="strict">strict</option>
            </select>
            <input
              type="number"
              min={1}
              max={10000}
              value={rpmInput}
              disabled={isReadOnly}
              onChange={(e) => setRpmInput(e.target.value)}
              placeholder="Rate limit (req/min)"
              aria-label="Rate limit (req/min)"
              className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-2"
            />
            <input
              type="text"
              value={noteInput}
              disabled={isReadOnly}
              onChange={(e) => setNoteInput(e.target.value)}
              placeholder="Note"
              aria-label="Policy note"
              className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-3"
            />
            <button
              type="submit"
              disabled={busy || isReadOnly}
              className="inline-flex items-center justify-center gap-1 rounded-lg bg-zinc-100 px-3 py-2 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-40 sm:col-span-2"
            >
              <Plus className="h-3.5 w-3.5" />
              Add policy
            </button>
            {policyError && (
              <p className="text-xs text-rose-300 sm:col-span-12">{policyError}</p>
            )}
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Path prefix</th>
                  <th className="px-3 py-2.5 font-medium">Mode</th>
                  <th className="px-3 py-2.5 font-medium">Rate limit</th>
                  <th className="px-3 py-2.5 font-medium">Note</th>
                  <th className="px-4 py-2.5 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {policies.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-12 text-center text-zinc-500">
                      All routes inherit the default <strong className="text-zinc-300">standard</strong> policy.
                    </td>
                  </tr>
                ) : (
                  policies.map((p) => (
                    <tr key={p.path_prefix} className="hover:bg-zinc-900/50">
                      <td className="px-4 py-2.5 font-mono text-white">{p.path_prefix}</td>
                      <td className="px-3 py-2.5">
                        <span
                          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${ROUTE_MODE_BADGE[p.mode]}`}
                        >
                          {p.mode}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-zinc-300 tabular-nums">
                        {p.rate_limit_rpm ? `${p.rate_limit_rpm} req/min` : "—"}
                      </td>
                      <td className="px-3 py-2.5 text-zinc-400">{p.note || "—"}</td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          disabled={isReadOnly}
                          onClick={() => onDeletePolicy(p.path_prefix)}
                          className="rounded border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-rose-500/40 hover:text-rose-200 disabled:opacity-40"
                          aria-label={`Delete policy ${p.path_prefix}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === "rules" && (
        <section className="panel overflow-hidden rounded-xl">
          <form
            onSubmit={handleAddCustomRule}
            className="space-y-2 border-b border-zinc-800 p-4"
          >
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
              <input
                type="text"
                value={crName}
                disabled={isReadOnly}
                onChange={(e) => {
                  setCrName(e.target.value);
                  if (crError) setCrError(null);
                }}
                placeholder="Rule name (e.g. Block sqlmap UA)"
                aria-label="Custom rule name"
                className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-3"
              />
              <select
                value={crField}
                disabled={isReadOnly}
                onChange={(e) => setCrField(e.target.value as CustomRuleField)}
                aria-label="Custom rule field"
                className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-2 font-mono text-xs text-white focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-2"
              >
                <option value="user_agent">User-Agent</option>
                <option value="header">Header</option>
                <option value="method">Method</option>
                <option value="path">Path</option>
              </select>
              <select
                value={crMatchType}
                disabled={isReadOnly}
                onChange={(e) => setCrMatchType(e.target.value as CustomRuleMatchType)}
                aria-label="Custom rule match type"
                className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-2 font-mono text-xs text-white focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-2"
              >
                <option value="contains">contains</option>
                <option value="exact">exact</option>
                <option value="prefix">prefix</option>
              </select>
              <input
                type="text"
                value={crPattern}
                disabled={isReadOnly}
                onChange={(e) => {
                  setCrPattern(e.target.value);
                  if (crError) setCrError(null);
                }}
                placeholder={
                  crField === "method"
                    ? "DELETE"
                    : crField === "path"
                    ? "/api/v1/internal"
                    : "sqlmap"
                }
                aria-label="Custom rule pattern"
                className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-3"
              />
              <select
                value={crAction}
                disabled={isReadOnly}
                onChange={(e) => setCrAction(e.target.value as CustomRuleAction)}
                aria-label="Custom rule action"
                className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-2 font-mono text-xs text-white focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-2"
              >
                <option value="block">block (403)</option>
                <option value="decoy">decoy</option>
                <option value="allow">allow</option>
              </select>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
              {crField === "header" && (
                <input
                  type="text"
                  value={crHeaderName}
                  disabled={isReadOnly}
                  onChange={(e) => setCrHeaderName(e.target.value)}
                  placeholder="Header name (e.g. x-scanner)"
                  aria-label="Custom rule header name"
                  className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-4"
                />
              )}
              <input
                type="text"
                value={crNote}
                disabled={isReadOnly}
                onChange={(e) => setCrNote(e.target.value)}
                placeholder="Note (optional)"
                aria-label="Custom rule note"
                className={`rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 ${
                  crField === "header" ? "sm:col-span-6" : "sm:col-span-10"
                }`}
              />
              <button
                type="submit"
                disabled={busy || isReadOnly}
                className="inline-flex items-center justify-center gap-1 rounded-lg bg-zinc-100 px-3 py-2 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-40 sm:col-span-2"
              >
                <Plus className="h-3.5 w-3.5" />
                Add rule
              </button>
            </div>
            {crError && <p className="text-xs text-rose-300">{crError}</p>}
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Priority</th>
                  <th className="px-3 py-2.5 font-medium">Status</th>
                  <th className="px-3 py-2.5 font-medium">Name</th>
                  <th className="px-3 py-2.5 font-medium">Condition</th>
                  <th className="px-3 py-2.5 font-medium">Action</th>
                  <th className="px-3 py-2.5 text-right font-medium">Hits</th>
                  <th className="px-3 py-2.5 font-medium">Note</th>
                  <th className="px-4 py-2.5 text-right font-medium">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {customRules.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-12 text-center text-zinc-500">
                      No custom header, User-Agent, method, or path rules configured.
                    </td>
                  </tr>
                ) : (
                  customRules.map((r, idx) => {
                    const hits = r.hits ?? 0;
                    const moveRule = (delta: number) => {
                      const next = idx + delta;
                      if (next < 0 || next >= customRules.length) return;
                      const ids = customRules.map((x) => x.id);
                      const [moved] = ids.splice(idx, 1);
                      ids.splice(next, 0, moved);
                      void onReorderCustomRules(ids);
                    };
                    return (
                      <tr
                        key={r.id}
                        className={`hover:bg-zinc-900/50 ${r.enabled ? "" : "opacity-60"}`}
                      >
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-zinc-400 tabular-nums">
                          #{idx + 1}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <button
                            type="button"
                            disabled={isReadOnly}
                            onClick={() =>
                              void onUpdateCustomRule(r.id, { enabled: !r.enabled })
                            }
                            aria-label={`${r.enabled ? "Disable" : "Enable"} custom rule ${r.name}`}
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase transition disabled:opacity-40 ${
                              r.enabled
                                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                                : "border-zinc-700 bg-zinc-900 text-zinc-400 hover:border-zinc-500 hover:text-zinc-200"
                            }`}
                          >
                            {r.enabled ? "Enabled" : "Disabled"}
                          </button>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-medium text-white">
                          {r.name}
                          <span className="ml-2 font-mono text-[10px] text-zinc-500">{r.id}</span>
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-300">
                          {r.field === "header" ? `header:${r.header_name}` : r.field}{" "}
                          <span className="text-zinc-500">{r.match_type}</span>{" "}
                          <span className="text-zinc-100">{r.pattern}</span>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${CUSTOM_ACTION_BADGE[r.action]}`}
                          >
                            {r.action}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-right font-mono text-[11px] text-zinc-200 tabular-nums">
                          <span className="inline-flex items-center justify-end gap-1.5">
                            <span>{hits}</span>
                            {hits > 0 && !isReadOnly && (
                              <button
                                type="button"
                                onClick={() => void onResetCustomRuleHits(r.id)}
                                className="rounded border border-zinc-800 bg-zinc-900 p-0.5 text-zinc-400 hover:border-zinc-600 hover:text-zinc-200"
                                title="Reset hit counter"
                                aria-label={`Reset hits for ${r.name}`}
                              >
                                <RotateCcw className="h-2.5 w-2.5" />
                              </button>
                            )}
                          </span>
                        </td>
                        <td className="max-w-[180px] truncate px-3 py-2.5 text-zinc-400">
                          {r.note || "—"}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right">
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              disabled={isReadOnly || idx === 0}
                              onClick={() => moveRule(-1)}
                              className="rounded border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-zinc-600 hover:text-white disabled:opacity-30"
                              title="Move up (higher priority)"
                              aria-label={`Move up ${r.name}`}
                            >
                              <ArrowUp className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={isReadOnly || idx === customRules.length - 1}
                              onClick={() => moveRule(1)}
                              className="rounded border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-zinc-600 hover:text-white disabled:opacity-30"
                              title="Move down (lower priority)"
                              aria-label={`Move down ${r.name}`}
                            >
                              <ArrowDown className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={isReadOnly}
                              onClick={() => onDeleteCustomRule(r.id)}
                              className="rounded border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-rose-500/40 hover:text-rose-200 disabled:opacity-40"
                              aria-label={`Delete custom rule ${r.name}`}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === "canaries" && (
        <section className="panel overflow-hidden rounded-xl">
          <form
            onSubmit={handleAddCanary}
            className="flex gap-2 border-b border-zinc-800 p-4"
          >
            <input
              type="text"
              value={canaryInput}
              disabled={isReadOnly}
              onChange={(e) => setCanaryInput(e.target.value)}
              placeholder="/.env or /wp-admin"
              aria-label="Canary path"
              className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45"
            />
            <button
              type="submit"
              disabled={busy || isReadOnly}
              className="inline-flex items-center gap-1 rounded-lg bg-zinc-100 px-3.5 py-2 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-40"
            >
              <Plus className="h-3.5 w-3.5" />
              Add trap
            </button>
          </form>

          <ul className="divide-y divide-zinc-800/70">
            {(canaries?.items ?? []).map((p) => {
              const isCustom = customCanaries.has(p);
              return (
                <li
                  key={p}
                  className="flex items-center justify-between gap-2 px-4 py-2.5 text-xs hover:bg-zinc-900/50"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <code className="truncate font-mono text-zinc-100">{p}</code>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                        isCustom
                          ? "border-violet-500/35 bg-violet-500/10 text-violet-300"
                          : "border-zinc-800 bg-zinc-900 text-zinc-500"
                      }`}
                    >
                      {isCustom ? "custom" : "built-in"}
                    </span>
                  </div>
                  {isCustom && (
                    <button
                      disabled={isReadOnly}
                      onClick={() => onDeleteCanary(p)}
                      className="rounded border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-rose-500/40 hover:text-rose-200 disabled:opacity-40"
                      aria-label={`Delete canary ${p}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        </section>
      )}
    </div>
  );
}
