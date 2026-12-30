import { useMemo, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Circle,
  FlaskConical,
  ShieldAlert,
  ShieldCheck,
  X,
  XCircle,
} from "lucide-react";
import type {
  AlertItem,
  AutopilotMode,
  LedgerSummary,
  Metrics,
  SelfTestResult,
  StackHealth,
} from "../types";
import type { ProtectionStatus } from "../hooks/useAegis";
import { alertKey, formatRelativeTime } from "../utils";

interface OverviewPageProps {
  protectionStatus: ProtectionStatus;
  autopilotMode: AutopilotMode;
  metrics: Metrics;
  alerts: AlertItem[];
  blockedSet: Set<string>;
  deceivedSet: Set<string>;
  deceptionsCount: number;
  attentionCount: number;
  health: StackHealth | null;
  selfTest: SelfTestResult | null;
  ledgerSummary: LedgerSummary;
  policiesCount: number;
  customRulesCount: number;
  webhookConfigured: boolean;
  isReadOnly: boolean;
  busy: boolean;
  nowMs: number;
  onSetAutopilotMode: (mode: AutopilotMode) => Promise<void>;
  onSelectAlert: (alert: AlertItem) => void;
  onOpenLogs: (filter?: "all" | "attention") => void;
  onNavigate: (page: "access" | "settings") => void;
  onRunSelfTest: () => Promise<SelfTestResult | null>;
}

const STATUS_META: Record<
  ProtectionStatus,
  { label: string; desc: string; dot: string; text: string }
> = {
  protected: {
    label: "Protected",
    desc: "All checks nominal. Autonomous guard is running silently.",
    dot: "bg-emerald-400",
    text: "text-emerald-300",
  },
  attention: {
    label: "Attention needed",
    desc: "One or more events or services need operator review.",
    dot: "bg-amber-400",
    text: "text-amber-300",
  },
  active: {
    label: "Active threat",
    desc: "Unblocked critical event or circuit breaker tripped.",
    dot: "bg-rose-400",
    text: "text-rose-300",
  },
};

const AUTOPILOT_OPTIONS: Array<{ value: AutopilotMode; label: string }> = [
  { value: "observe", label: "Observe" },
  { value: "guarded_auto", label: "Guarded" },
  { value: "strict_auto", label: "Strict" },
];

export function OverviewPage({
  protectionStatus,
  autopilotMode,
  metrics,
  alerts,
  blockedSet,
  deceivedSet,
  deceptionsCount,
  attentionCount,
  health,
  selfTest,
  ledgerSummary,
  policiesCount,
  customRulesCount,
  webhookConfigured,
  isReadOnly,
  busy,
  nowMs,
  onSetAutopilotMode,
  onSelectAlert,
  onOpenLogs,
  onNavigate,
  onRunSelfTest,
}: OverviewPageProps) {
  const status = STATUS_META[protectionStatus];
  const [checklistOpen, setChecklistOpen] = useState(true);
  const [checklistDismissed, setChecklistDismissed] = useState(() => {
    try {
      return window.localStorage.getItem("aegis_hardening_dismissed") === "1";
    } catch {
      return false;
    }
  });

  const checklistItems = useMemo(
    () => [
      {
        id: "password",
        label: "Rotate default admin password",
        done: health !== null && !health.using_default_password,
        actionLabel: "Settings",
        onAction: () => onNavigate("settings"),
        disabled: false,
      },
      {
        id: "selftest",
        label: "Run 4-point defense self-test",
        done: Boolean(selfTest?.all_passed) || (ledgerSummary.SELF_TEST ?? 0) > 0,
        actionLabel: busy ? "Running…" : "Run now",
        onAction: () => {
          void onRunSelfTest();
        },
        disabled: busy || isReadOnly,
      },
      {
        id: "autopilot",
        label: "Verify autonomous protection active",
        done: autopilotMode !== "observe",
        actionLabel: "Enable Guarded",
        onAction: () => {
          void onSetAutopilotMode("guarded_auto");
        },
        disabled: isReadOnly,
      },
      {
        id: "policy_or_webhook",
        label: "Configure custom access policy or webhook",
        done: policiesCount > 0 || customRulesCount > 0 || webhookConfigured,
        actionLabel: "Access Control",
        onAction: () => onNavigate("access"),
        secondaryLabel: "Webhook",
        onSecondary: () => onNavigate("settings"),
        disabled: false,
      },
    ],
    [
      autopilotMode,
      busy,
      customRulesCount,
      health,
      isReadOnly,
      ledgerSummary.SELF_TEST,
      onNavigate,
      onRunSelfTest,
      onSetAutopilotMode,
      policiesCount,
      selfTest?.all_passed,
      webhookConfigured,
    ]
  );

  const checklistDoneCount = checklistItems.filter((item) => item.done).length;

  const dismissChecklist = () => {
    setChecklistDismissed(true);
    try {
      window.localStorage.setItem("aegis_hardening_dismissed", "1");
    } catch {
      // ignore storage errors
    }
  };

  const priorityEvents = useMemo(() => {
    const copy = [...alerts];
    copy.sort((a, b) => {
      const attDiff =
        Number(Boolean(b.advice?.needs_attention)) -
        Number(Boolean(a.advice?.needs_attention));
      if (attDiff !== 0) return attDiff;
      if (b.risk_score !== a.risk_score) return b.risk_score - a.risk_score;
      return b.timestamp.localeCompare(a.timestamp);
    });
    return copy.slice(0, 8);
  }, [alerts]);

  const components: Array<[string, boolean]> = health
    ? [
        ["Redis Bus", health.components.redis],
        ["Qdrant KB", health.components.qdrant],
        ["8B GPU SLM", health.components.llama_server],
        ["Guard Proxy", health.components.guard_proxy],
      ]
    : [];

  return (
    <div className="animate-fade-in space-y-5">
      {/* Status & Posture Header Card */}
      <section className="panel rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <div className="flex h-12 w-12 shrink-0 flex-col items-center justify-center rounded-lg border border-zinc-700 bg-zinc-900 font-mono">
              <span className="text-base font-semibold leading-none text-white">
                {health?.posture_grade ?? "—"}
              </span>
              <span className="mt-0.5 text-[10px] text-zinc-400 tabular-nums">
                {typeof health?.posture_score === "number" ? health.posture_score : "—"}
              </span>
            </div>

            <div>
              <div className="flex items-center gap-2">
                <span className={`h-2 w-2 rounded-full ${status.dot}`} />
                <h2 className={`text-sm font-semibold ${status.text}`}>
                  {status.label}
                </h2>
              </div>
              <p className="mt-0.5 text-xs text-zinc-400">{status.desc}</p>
            </div>
          </div>

          <div className="flex flex-col items-start gap-1.5 sm:items-end">
            <span className="text-[11px] text-zinc-500">Autopilot mode</span>
            <div className="inline-flex rounded-lg border border-zinc-800 bg-zinc-950 p-0.5">
              {AUTOPILOT_OPTIONS.map((opt) => {
                const active = autopilotMode === opt.value;
                return (
                  <button
                    key={opt.value}
                    disabled={isReadOnly}
                    onClick={() => onSetAutopilotMode(opt.value)}
                    className={`rounded-md px-3 py-1 text-xs font-medium transition disabled:opacity-45 ${
                      active
                        ? "bg-zinc-800 text-white"
                        : "text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {(health?.posture_recommendations ?? []).length > 0 && (
          <div className="mt-4 flex flex-wrap gap-2 border-t border-zinc-800 pt-3.5">
            {(health?.posture_recommendations ?? []).map((rec) => (
              <span
                key={rec}
                className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-[11px] text-amber-200"
              >
                {rec}
              </span>
            ))}
          </div>
        )}
      </section>

      {/* First-Run Hardening Checklist */}
      {!checklistDismissed && (
        <section className="panel rounded-xl">
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
            <button
              type="button"
              onClick={() => setChecklistOpen((v) => !v)}
              className="flex items-center gap-2 text-left"
              aria-expanded={checklistOpen}
            >
              {checklistOpen ? (
                <ChevronDown className="h-3.5 w-3.5 text-zinc-400" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-zinc-400" />
              )}
              <h3 className="text-xs font-semibold text-white">Hardening checklist</h3>
              <span className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300 tabular-nums">
                {checklistDoneCount} / {checklistItems.length} complete
              </span>
            </button>

            <div className="flex items-center gap-2.5">
              <div className="hidden h-1.5 w-24 overflow-hidden rounded-full bg-zinc-800 sm:block">
                <div
                  className={`h-full transition-all ${
                    checklistDoneCount === checklistItems.length
                      ? "bg-emerald-400"
                      : "bg-zinc-200"
                  }`}
                  style={{
                    width: `${Math.round((checklistDoneCount / checklistItems.length) * 100)}%`,
                  }}
                />
              </div>
              <button
                type="button"
                onClick={dismissChecklist}
                className="rounded p-1 text-zinc-500 transition hover:bg-zinc-900 hover:text-zinc-200"
                title="Dismiss hardening checklist"
                aria-label="Dismiss hardening checklist"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {checklistOpen && (
            <ul className="divide-y divide-zinc-800/70 border-t border-zinc-800">
              {checklistItems.map((item) => (
                <li
                  key={item.id}
                  className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs"
                >
                  <span className="flex items-center gap-2">
                    {item.done ? (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    ) : (
                      <Circle className="h-3.5 w-3.5 shrink-0 text-zinc-600" />
                    )}
                    <span className={item.done ? "text-zinc-400 line-through" : "text-zinc-200"}>
                      {item.label}
                    </span>
                  </span>

                  {!item.done && (
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={item.disabled}
                        onClick={item.onAction}
                        className="rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:border-zinc-500 hover:text-white disabled:opacity-40"
                      >
                        {item.actionLabel}
                      </button>
                      {"secondaryLabel" in item && item.secondaryLabel && item.onSecondary && (
                        <button
                          type="button"
                          onClick={item.onSecondary}
                          className="rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-[11px] text-zinc-400 transition hover:border-zinc-600 hover:text-zinc-200"
                        >
                          {item.secondaryLabel}
                        </button>
                      )}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {/* 4-Card KPI Strip */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="panel rounded-xl p-4">
          <p className="text-xs text-zinc-400">Requests inspected</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-white tabular-nums">
            {metrics.total_logs.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] text-zinc-500 tabular-nums">
            {metrics.noise_cut_pct.toFixed(1)}% filtered at Tier 1
          </p>
        </div>

        <div className="panel rounded-xl p-4">
          <p className="text-xs text-zinc-400">Active 403 blocks</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-rose-400 tabular-nums">
            {metrics.blocked_ips}
          </p>
          <p className="mt-1 text-[11px] text-zinc-500 tabular-nums">
            CB {metrics.auto_contain_cb_5m ?? 0}/{metrics.auto_contain_cb_limit ?? 10} in 5m
          </p>
        </div>

        <div className="panel rounded-xl p-4">
          <p className="text-xs text-zinc-400">Decoy trapped</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-violet-400 tabular-nums">
            {deceptionsCount}
          </p>
          <p className="mt-1 text-[11px] text-zinc-500">Isolated in honey-token sandbox</p>
        </div>

        <button
          onClick={() => onOpenLogs("attention")}
          className="panel group rounded-xl p-4 text-left transition hover:border-zinc-700"
        >
          <div className="flex items-center justify-between">
            <p className="text-xs text-zinc-400">Needs attention</p>
            <ArrowRight className="h-3.5 w-3.5 text-zinc-500 transition group-hover:translate-x-0.5 group-hover:text-zinc-200" />
          </div>
          <p
            className={`mt-1.5 font-mono text-2xl font-semibold tabular-nums ${
              attentionCount > 0 ? "text-amber-300" : "text-emerald-400"
            }`}
          >
            {attentionCount}
          </p>
          <p className="mt-1 text-[11px] text-zinc-500">Open filtered log queue</p>
        </button>
      </section>

      {/* 2-Column Practical Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Recent High-Priority Events */}
        <section className="panel overflow-hidden rounded-xl lg:col-span-7">
          <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-3">
            <h3 className="text-sm font-medium text-white">Recent high-priority events</h3>
            <button
              onClick={() => onOpenLogs("all")}
              className="text-xs text-zinc-400 transition hover:text-white"
            >
              View all logs
            </button>
          </div>

          {priorityEvents.length === 0 ? (
            <div className="flex flex-col items-center justify-center px-4 py-12 text-center">
              <ShieldCheck className="mb-2 h-5 w-5 text-emerald-400/80" />
              <p className="text-xs text-zinc-400">No escalated events recorded yet.</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-zinc-800/80 text-[11px] text-zinc-500">
                  <tr>
                    <th className="px-4 py-2 font-medium">Source IP</th>
                    <th className="px-3 py-2 font-medium">Summary</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 text-right font-medium">Risk</th>
                    <th className="px-4 py-2 text-right font-medium">When</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/70">
                  {priorityEvents.map((a) => {
                    const blocked = blockedSet.has(a.client_ip);
                    const deceived = deceivedSet.has(a.client_ip);
                    return (
                      <tr
                        key={alertKey(a)}
                        onClick={() => onSelectAlert(a)}
                        className="cursor-pointer transition hover:bg-zinc-900/70"
                      >
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-zinc-100">
                          {a.client_ip}
                        </td>
                        <td className="max-w-[260px] px-3 py-2.5">
                          <p className="truncate font-medium text-zinc-200">
                            {a.advice?.headline || a.attack_type}
                          </p>
                          <p className="truncate font-mono text-[10px] text-zinc-500">
                            {a.endpoint}
                          </p>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          {blocked ? (
                            <span className="rounded border border-rose-500/35 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] text-rose-300">
                              403
                            </span>
                          ) : deceived ? (
                            <span className="rounded border border-violet-500/35 bg-violet-500/10 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">
                              Decoy
                            </span>
                          ) : a.advice?.needs_attention ? (
                            <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                              Review
                            </span>
                          ) : (
                            <span className="rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                              Open
                            </span>
                          )}
                        </td>
                        <td
                          className={`whitespace-nowrap px-3 py-2.5 text-right font-mono font-semibold tabular-nums ${
                            a.risk_score >= 90
                              ? "text-rose-400"
                              : a.risk_score >= 75
                              ? "text-amber-300"
                              : "text-zinc-300"
                          }`}
                        >
                          {a.risk_score}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-[11px] text-zinc-500 tabular-nums">
                          {formatRelativeTime(a.timestamp, nowMs)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* System Health & Quick Self-Test */}
        <section className="panel flex flex-col rounded-xl lg:col-span-5">
          <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-3">
            <h3 className="text-sm font-medium text-white">System health</h3>
            <span className="font-mono text-[11px] text-zinc-500 tabular-nums">
              DLQ: {health?.dlq_count ?? 0}
            </span>
          </div>

          <div className="flex-1 space-y-4 p-4">
            <ul className="divide-y divide-zinc-800/80 rounded-lg border border-zinc-800 bg-zinc-950/50">
              {components.length === 0 ? (
                <li className="px-3.5 py-3 text-xs text-zinc-500">Checking services…</li>
              ) : (
                components.map(([name, ok]) => (
                  <li key={name} className="flex items-center justify-between px-3.5 py-2.5">
                    <span className="text-xs text-zinc-200">{name}</span>
                    <span
                      className={`inline-flex items-center gap-1.5 font-mono text-[10px] font-medium ${
                        ok ? "text-emerald-400" : "text-rose-400"
                      }`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          ok ? "bg-emerald-400" : "bg-rose-400"
                        }`}
                      />
                      {ok ? "UP" : "DOWN"}
                    </span>
                  </li>
                ))
              )}
            </ul>

            <div className="space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs text-zinc-300">
                  <FlaskConical className="h-3.5 w-3.5 text-zinc-400" />
                  <span>Quick defense self-test</span>
                </div>
                <button
                  disabled={busy || isReadOnly}
                  onClick={onRunSelfTest}
                  className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-100 transition hover:border-zinc-500 disabled:opacity-40"
                >
                  {busy ? "Running…" : "Run 4-Point Self-Test"}
                </button>
              </div>

              {selfTest ? (
                <div className="space-y-1.5 rounded-lg border border-zinc-800 bg-zinc-950/60 p-3">
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span
                      className={
                        selfTest.all_passed ? "text-emerald-400" : "text-rose-400"
                      }
                    >
                      {selfTest.passed}/{selfTest.total} passed
                    </span>
                    <span className="text-zinc-500 tabular-nums">
                      {selfTest.duration_ms.toFixed(2)} ms
                    </span>
                  </div>
                  <ul className="divide-y divide-zinc-800/70">
                    {selfTest.checks.map((c) => (
                      <li
                        key={c.id}
                        className="flex items-center justify-between gap-2 py-1.5 text-[11px]"
                      >
                        <span className="flex min-w-0 items-center gap-1.5 text-zinc-300">
                          {c.passed ? (
                            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                          ) : (
                            <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                          )}
                          <span className="truncate">{c.label}</span>
                        </span>
                        <span className="shrink-0 font-mono text-[10px] text-zinc-500 tabular-nums">
                          {c.latency_ms.toFixed(2)}ms
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <p className="flex items-center gap-1.5 text-[11px] text-zinc-500">
                  <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                  Runs 4 isolated checks without modifying live blocklists.
                </p>
              )}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
