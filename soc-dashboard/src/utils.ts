import type { AlertItem, BlocklistEntry } from "./types";

export const MITRE_LABELS: Record<string, string> = {
  "AML.T0051": "Indirect Prompt Injection",
  T1190: "SQLi / Web Exploit",
  T1213: "API Scraping / Enum",
  T1041: "Bulk PII Exfiltration",
  T1110: "Auth Brute Force / Spray",
  T1595: "Recon / Canary Probe",
  T1078: "BOLA / IDOR Cross-Account",
  T1059: "OS Command Injection",
  T1550: "JWT alg:none Tampering",
};

export function mitreLabel(id: string): string {
  return MITRE_LABELS[id] ?? "Suspicious Activity";
}

export function isWhitelistAlert(alert: AlertItem): boolean {
  return (
    alert.validator_decision === "REJECTED_TO_ALERT" ||
    alert.validator_reason.includes("INTERNAL_COMPROMISE_OR_SPOOFING")
  );
}

export function priorityBadgeClass(priority?: string): string {
  if (priority === "P0") return "bg-rose-500/20 text-rose-200 border-rose-500/45";
  if (priority === "P2") return "bg-slate-800/80 text-slate-300 border-slate-600/70";
  return "bg-amber-500/15 text-amber-200 border-amber-500/35";
}

export function decisionBadgeClass(decision: string): string {
  if (decision === "APPROVED") {
    return "bg-emerald-500/15 text-emerald-300 border-emerald-500/35";
  }
  if (decision === "REJECTED_TO_ALERT" || decision === "REJECTED_INCONSISTENT") {
    return "bg-amber-500/15 text-amber-300 border-amber-500/35";
  }
  if (decision === "OVERRIDDEN_INJECTION_BYPASS") {
    return "bg-purple-500/20 text-purple-200 border-purple-500/40";
  }
  if (
    decision === "OVERRIDDEN_DETERMINISTIC_SQLI" ||
    decision === "OVERRIDDEN_DETERMINISTIC_EXPLOIT" ||
    decision === "OVERRIDDEN_CANARY_TRAP"
  ) {
    return "bg-rose-500/20 text-rose-200 border-rose-500/40";
  }
  return "bg-slate-800/70 text-slate-300 border-slate-700";
}

export function riskColorHex(score: number): string {
  if (score >= 90) return "#fb7185";
  if (score >= 75) return "#fbbf24";
  return "#38bdf8";
}

export function formatRelativeTime(iso: string, nowMs: number): string {
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "—";
  const diff = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diff < 5) return "just now";
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function getTtlInfo(
  entry: BlocklistEntry,
  nowMs: number
): { label: string; pct: number; urgent: boolean } | null {
  if (!entry.expires_at) return null;
  const expMs = Date.parse(entry.expires_at);
  if (Number.isNaN(expMs)) return null;
  const remSec = Math.max(0, Math.floor((expMs - nowMs) / 1000));
  if (remSec <= 0) return { label: "expiring", pct: 0, urgent: true };
  const totalSec = entry.ttl_seconds && entry.ttl_seconds > 0 ? entry.ttl_seconds : 300;
  const mins = Math.floor(remSec / 60);
  const secs = remSec % 60;
  return {
    label: mins > 0 ? `${mins}m ${secs.toString().padStart(2, "0")}s` : `${secs}s`,
    pct: Math.min(100, Math.max(2, (remSec / totalSec) * 100)),
    urgent: remSec < 45,
  };
}

export function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function alertKey(alert: AlertItem): string {
  return alert.stream_id || `${alert.request_id}|${alert.client_ip}|${alert.timestamp}`;
}
