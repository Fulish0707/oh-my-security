import { useEffect, useState } from "react";
import {
  Ban,
  Check,
  ChevronDown,
  Copy,
  Drama,
  ShieldCheck,
  X,
} from "lucide-react";
import type { AlertItem } from "../types";
import { formatRelativeTime, isWhitelistAlert, mitreLabel } from "../utils";

interface EventDrawerProps {
  alert: AlertItem | null;
  isBlocked: boolean;
  isDeceived: boolean;
  isReadOnly: boolean;
  copiedKey: string | null;
  nowMs: number;
  busy: boolean;
  onClose: () => void;
  onBlock: (alert: AlertItem) => Promise<void>;
  onUnblock: (ip: string) => Promise<void>;
  onDeceive: (alert: AlertItem) => Promise<void>;
  onReleaseDeceive: (ip: string) => Promise<void>;
  onAllowlist: (ip: string, reason?: string) => Promise<string | null>;
  onCopy: (key: string, text: string) => Promise<void>;
}

const VERDICT_META: Record<string, { label: string; cls: string }> = {
  SAFE_TO_BLOCK: {
    label: "Safe to block",
    cls: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  },
  SLOW_DOWN_ONLY: {
    label: "Slow down only",
    cls: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  },
  NEEDS_REVIEW: {
    label: "Needs review",
    cls: "border-amber-500/35 bg-amber-500/10 text-amber-200",
  },
  DO_NOT_BLOCK: {
    label: "Do not block",
    cls: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
  },
};

const HARM_META: Record<string, { label: string; cls: string }> = {
  CONFIRMED_HARM: {
    label: "Confirmed harm",
    cls: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  },
  LIKELY_HARM: {
    label: "Likely harm",
    cls: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  },
  PROBE: {
    label: "Probe",
    cls: "border-zinc-700 bg-zinc-800/80 text-zinc-300",
  },
};

export function EventDrawer({
  alert,
  isBlocked,
  isDeceived,
  isReadOnly,
  copiedKey,
  nowMs,
  busy,
  onClose,
  onBlock,
  onUnblock,
  onDeceive,
  onReleaseDeceive,
  onAllowlist,
  onCopy,
}: EventDrawerProps) {
  const [confirmAllow, setConfirmAllow] = useState(false);

  useEffect(() => {
    setConfirmAllow(false);
  }, [alert?.request_id, alert?.client_ip]);

  if (!alert) return null;

  const whitelisted = isWhitelistAlert(alert);
  const advice = alert.advice ?? null;
  const verdict = advice ? VERDICT_META[advice.verdict_tier] : null;
  const harm = advice?.harm_level ? HARM_META[advice.harm_level] : null;
  const safeToBlock = advice?.verdict_tier === "SAFE_TO_BLOCK";
  const nginxRule = alert.proposed_rule || `deny ${alert.client_ip};`;
  const iptablesRule = `iptables -A INPUT -s ${alert.client_ip} -j DROP`;

  const handleAllowClick = async () => {
    if (safeToBlock && !confirmAllow) {
      setConfirmAllow(true);
      return;
    }
    await onAllowlist(alert.client_ip, `Marked allowed from log (${alert.attack_type})`);
    setConfirmAllow(false);
  };

  return (
    <div className="fixed inset-0 z-40 flex justify-end no-print" role="dialog" aria-modal="true">
      <div
        className="absolute inset-0 bg-black/60 backdrop-blur-[1px]"
        onClick={onClose}
        aria-hidden="true"
      />

      <aside className="animate-drawer-in relative z-10 flex h-full w-full max-w-lg flex-col border-l border-zinc-800 bg-[#0d0d10] shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-zinc-800 px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <code className="font-mono text-sm font-semibold text-white">
                {alert.client_ip}
              </code>
              {isBlocked && (
                <span className="rounded border border-rose-500/35 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-rose-300">
                  BLOCKED 403
                </span>
              )}
              {isDeceived && (
                <span className="rounded border border-violet-500/35 bg-violet-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-violet-300">
                  DECOY
                </span>
              )}
              {whitelisted && (
                <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-300">
                  INTERNAL
                </span>
              )}
            </div>
            <p className="mt-1 truncate text-xs text-zinc-400">
              {alert.endpoint} ·{" "}
              <span className="font-mono tabular-nums">
                {formatRelativeTime(alert.timestamp, nowMs)}
              </span>
            </p>
          </div>

          <button
            onClick={onClose}
            className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 transition hover:border-zinc-700 hover:text-white"
            aria-label="Close drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-5">
          {/* Risk + Metadata Strip */}
          <div className="grid grid-cols-3 gap-2.5">
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 px-3 py-2.5">
              <p className="text-[11px] text-zinc-400">Risk score</p>
              <p
                className={`mt-0.5 font-mono text-lg font-semibold tabular-nums ${
                  alert.risk_score >= 90
                    ? "text-rose-400"
                    : alert.risk_score >= 75
                    ? "text-amber-300"
                    : "text-zinc-100"
                }`}
              >
                {alert.risk_score}
              </p>
            </div>
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 px-3 py-2.5">
              <p className="text-[11px] text-zinc-400">Priority</p>
              <p className="mt-0.5 font-mono text-lg font-semibold text-zinc-100">
                {alert.triage_priority ?? "P1"}
              </p>
            </div>
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 px-3 py-2.5">
              <p className="text-[11px] text-zinc-400">Source</p>
              <p className="mt-1 truncate font-mono text-xs text-zinc-200">
                {alert.source === "slm_validated" ? "SLM Verified" : "Tier 1"}
              </p>
            </div>
          </div>

          {/* Decision Advisor Summary */}
          <section className="space-y-3 rounded-lg border border-zinc-800 bg-zinc-900/40 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                Assessment
              </h3>
              <div className="flex flex-wrap items-center gap-1.5">
                {verdict && (
                  <span
                    className={`rounded border px-2 py-0.5 text-[11px] font-medium ${verdict.cls}`}
                  >
                    {verdict.label}
                  </span>
                )}
                {harm && (
                  <span
                    className={`rounded border px-2 py-0.5 text-[11px] font-medium ${harm.cls}`}
                  >
                    {harm.label}
                  </span>
                )}
              </div>
            </div>

            <div>
              <p className="text-sm font-medium text-white">
                {advice?.headline || alert.attack_type}
              </p>
              {advice?.impact && (
                <p className="mt-1 text-xs leading-relaxed text-zinc-400">
                  {advice.impact}
                </p>
              )}
            </div>

            {advice?.recommended_step && (
              <div className="rounded-md border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-xs text-zinc-300">
                <span className="font-medium text-zinc-100">Recommended: </span>
                {advice.recommended_step}
              </div>
            )}

            {advice && (
              <div className="flex items-center justify-between border-t border-zinc-800/80 pt-2.5 font-mono text-[11px] text-zinc-400 tabular-nums">
                <span>Profile: {advice.traffic_profile}</span>
                <span>
                  5m: {advice.benign_count_5m} ok / {advice.suspicious_count_5m} flagged
                </span>
              </div>
            )}
          </section>

          {/* Access Controls */}
          <section className="space-y-2.5">
            <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-400">
              Access action
            </h3>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {isBlocked ? (
                <button
                  disabled={busy || isReadOnly}
                  onClick={() => onUnblock(alert.client_ip)}
                  className="inline-flex items-center justify-center gap-2 rounded-lg border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-100 transition hover:border-zinc-500 disabled:opacity-40"
                >
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                  Unblock IP
                </button>
              ) : (
                <button
                  disabled={busy || isReadOnly || whitelisted}
                  onClick={() => onBlock(alert)}
                  title={whitelisted ? "Internal/whitelisted IP cannot be blocked" : undefined}
                  className="inline-flex items-center justify-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3.5 py-2 text-xs font-medium text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-40"
                >
                  <Ban className="h-3.5 w-3.5" />
                  {safeToBlock ? "Block IP (403 · Rec.)" : "Block IP (403)"}
                </button>
              )}

              {isDeceived ? (
                <button
                  disabled={busy || isReadOnly}
                  onClick={() => onReleaseDeceive(alert.client_ip)}
                  className="inline-flex items-center justify-center gap-2 rounded-lg border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-100 transition hover:border-zinc-500 disabled:opacity-40"
                >
                  <Drama className="h-3.5 w-3.5 text-violet-400" />
                  Release decoy
                </button>
              ) : (
                <button
                  disabled={busy || isReadOnly || whitelisted}
                  onClick={() => onDeceive(alert)}
                  className="inline-flex items-center justify-center gap-2 rounded-lg border border-violet-500/40 bg-violet-500/15 px-3.5 py-2 text-xs font-medium text-violet-200 transition hover:bg-violet-500/25 disabled:opacity-40"
                >
                  <Drama className="h-3.5 w-3.5" />
                  Trap in decoy
                </button>
              )}
            </div>

            {!confirmAllow ? (
              <button
                disabled={busy || isReadOnly}
                onClick={handleAllowClick}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900/70 px-3.5 py-2 text-xs font-medium text-zinc-300 transition hover:border-emerald-500/40 hover:text-emerald-200 disabled:opacity-40"
              >
                {safeToBlock ? "Allow anyway (add to allowlist)…" : "Allowlist IP"}
              </button>
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2">
                <span className="text-xs text-amber-200">
                  Confirm allowlisting a high-confidence alert?
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    disabled={busy || isReadOnly}
                    onClick={handleAllowClick}
                    className="rounded border border-amber-400/50 bg-amber-500/25 px-2.5 py-1 text-[11px] font-medium text-amber-100 hover:bg-amber-500/35"
                  >
                    Confirm allow
                  </button>
                  <button
                    onClick={() => setConfirmAllow(false)}
                    className="rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:text-white"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}

            {whitelisted && (
              <p className="text-[11px] text-emerald-300/90">
                Internal or whitelisted IP — automatic and manual blocks are prevented to avoid
                self-DoS.
              </p>
            )}
          </section>

          {/* Collapsible Technical Forensics */}
          <details className="group rounded-lg border border-zinc-800 bg-zinc-900/30">
            <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-3 text-xs font-medium text-zinc-300 hover:text-white">
              <span>Technical evidence &amp; firewall rules</span>
              <ChevronDown className="h-4 w-4 text-zinc-500 transition group-open:rotate-180" />
            </summary>

            <div className="space-y-3 border-t border-zinc-800 px-4 py-3.5 text-xs">
              <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                <div>
                  <span className="text-zinc-500">MITRE</span>
                  <p className="mt-0.5 text-zinc-200">
                    {alert.mitre_attack_id || "—"} ({mitreLabel(alert.mitre_attack_id || "")})
                  </p>
                </div>
                <div>
                  <span className="text-zinc-500">Validator</span>
                  <p className="mt-0.5 truncate text-zinc-200">{alert.validator_decision}</p>
                </div>
              </div>

              {alert.validator_reason && (
                <div>
                  <span className="font-mono text-[10px] uppercase text-zinc-500">
                    Validator reason
                  </span>
                  <p className="mt-0.5 font-mono text-[11px] text-zinc-300">
                    {alert.validator_reason}
                  </p>
                </div>
              )}

              <div>
                <span className="font-mono text-[10px] uppercase text-zinc-500">Evidence</span>
                <pre className="mt-1 whitespace-pre-wrap break-words rounded-md border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-[11px] text-zinc-300">
                  {alert.evidence || "No raw evidence attached."}
                </pre>
              </div>

              <div className="space-y-2">
                {[
                  { key: `nginx-${alert.client_ip}`, label: "Nginx", text: nginxRule },
                  { key: `ipt-${alert.client_ip}`, label: "iptables", text: iptablesRule },
                ].map((r) => (
                  <div
                    key={r.key}
                    className="flex items-center justify-between gap-2 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-2"
                  >
                    <div className="min-w-0">
                      <span className="mr-2 font-mono text-[10px] uppercase text-zinc-500">
                        {r.label}
                      </span>
                      <code className="break-all font-mono text-[11px] text-zinc-200">
                        {r.text}
                      </code>
                    </div>
                    <button
                      onClick={() => onCopy(r.key, r.text)}
                      className="shrink-0 rounded border border-zinc-800 p-1 text-zinc-400 hover:border-zinc-700 hover:text-white"
                      aria-label={`Copy ${r.label} rule`}
                    >
                      {copiedKey === r.key ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </details>
        </div>
      </aside>
    </div>
  );
}
