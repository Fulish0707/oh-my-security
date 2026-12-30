import { useMemo, useState, type RefObject } from "react";
import { Search, X } from "lucide-react";
import type { AlertItem, LedgerEntry } from "../types";
import { alertKey, formatRelativeTime, isWhitelistAlert, mitreLabel } from "../utils";

export type LogFilterTab = "all" | "attention" | "p0" | "injection" | "high" | "whitelist";

interface LogsPageProps {
  alerts: AlertItem[];
  ledgerItems: LedgerEntry[];
  blockedSet: Set<string>;
  deceivedSet: Set<string>;
  counts: {
    all: number;
    attention: number;
    p0: number;
    injection: number;
    high: number;
    whitelist: number;
  };
  filterTab: LogFilterTab;
  nowMs: number;
  searchInputRef: RefObject<HTMLInputElement>;
  onChangeFilterTab: (tab: LogFilterTab) => void;
  onSelectAlert: (alert: AlertItem) => void;
}

const HARM_SHORT: Record<string, { label: string; cls: string }> = {
  CONFIRMED_HARM: {
    label: "Confirmed",
    cls: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  },
  LIKELY_HARM: {
    label: "Likely",
    cls: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  },
  PROBE: {
    label: "Probe",
    cls: "border-zinc-700 bg-zinc-900 text-zinc-400",
  },
};

export function LogsPage({
  alerts,
  ledgerItems,
  blockedSet,
  deceivedSet,
  counts,
  filterTab,
  nowMs,
  searchInputRef,
  onChangeFilterTab,
  onSelectAlert,
}: LogsPageProps) {
  const [subTab, setSubTab] = useState<"intercepts" | "ledger">("intercepts");
  const [searchQuery, setSearchQuery] = useState("");
  const [mitreFilter, setMitreFilter] = useState<string | null>(null);
  const [ledgerQuery, setLedgerQuery] = useState("");

  const mitreChips = useMemo(() => {
    const map = new Map<string, number>();
    for (const a of alerts) {
      const id = a.mitre_attack_id || "OTHER";
      map.set(id, (map.get(id) ?? 0) + 1);
    }
    return Array.from(map.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8);
  }, [alerts]);

  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return alerts.filter((a) => {
      if (filterTab === "attention" && !a.advice?.needs_attention) return false;
      if (filterTab === "p0" && a.triage_priority !== "P0") return false;
      if (filterTab === "injection" && !a.prompt_injection_detected) return false;
      if (filterTab === "high" && a.risk_score < 80) return false;
      if (filterTab === "whitelist" && !isWhitelistAlert(a)) return false;
      if (mitreFilter && (a.mitre_attack_id || "OTHER") !== mitreFilter) return false;
      if (!q) return true;
      return (
        a.client_ip.toLowerCase().includes(q) ||
        (a.mitre_attack_id || "").toLowerCase().includes(q) ||
        a.attack_type.toLowerCase().includes(q) ||
        (a.advice?.headline || "").toLowerCase().includes(q) ||
        a.endpoint.toLowerCase().includes(q)
      );
    });
  }, [alerts, filterTab, mitreFilter, searchQuery]);

  const filteredLedger = useMemo(() => {
    const q = ledgerQuery.trim().toLowerCase();
    if (!q) return ledgerItems;
    return ledgerItems.filter(
      (row) =>
        row.client_ip.toLowerCase().includes(q) ||
        row.action.toLowerCase().includes(q) ||
        row.reason.toLowerCase().includes(q) ||
        row.mitre_attack_id.toLowerCase().includes(q)
    );
  }, [ledgerItems, ledgerQuery]);

  const filterTabs: Array<{ key: LogFilterTab; label: string; count: number }> = [
    { key: "all", label: "All", count: counts.all },
    { key: "attention", label: "Needs Attention", count: counts.attention },
    { key: "p0", label: "P0", count: counts.p0 },
    { key: "injection", label: "Prompt Inj", count: counts.injection },
    { key: "high", label: "High ≥80", count: counts.high },
    { key: "whitelist", label: "Spoof / WL", count: counts.whitelist },
  ];

  return (
    <div className="animate-fade-in space-y-4">
      {/* Sub-tab switch */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-lg border border-zinc-800 bg-zinc-950 p-0.5">
          <button
            onClick={() => setSubTab("intercepts")}
            className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition ${
              subTab === "intercepts"
                ? "bg-zinc-800 text-white"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Live Intercepts{" "}
            <span className="ml-1 font-mono text-[10px] text-zinc-400 tabular-nums">
              {alerts.length}
            </span>
          </button>
          <button
            onClick={() => setSubTab("ledger")}
            className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition ${
              subTab === "ledger"
                ? "bg-zinc-800 text-white"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Audit Ledger{" "}
            <span className="ml-1 font-mono text-[10px] text-zinc-400 tabular-nums">
              {ledgerItems.length}
            </span>
          </button>
        </div>

        <p className="text-[11px] text-zinc-500">
          Press <kbd className="rounded border border-zinc-800 bg-zinc-900 px-1 py-0.5 font-mono text-[10px] text-zinc-300">/</kbd> to search · Click any row to inspect or block
        </p>
      </div>

      {subTab === "intercepts" ? (
        <section className="panel overflow-hidden rounded-xl">
          <div className="space-y-3 border-b border-zinc-800 p-4">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                ref={searchInputRef}
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search IP, MITRE ID, summary, or endpoint…"
                aria-label="Search live intercepts"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 py-2 pl-9 pr-8 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none"
              />
              {searchQuery && (
                <button
                  onClick={() => setSearchQuery("")}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-white"
                  aria-label="Clear search"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {filterTabs.map((t) => (
                <button
                  key={t.key}
                  onClick={() => onChangeFilterTab(t.key)}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11px] font-medium transition ${
                    filterTab === t.key
                      ? "border-zinc-600 bg-zinc-800 text-white"
                      : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                  }`}
                >
                  <span>{t.label}</span>
                  <span className="font-mono text-[10px] opacity-75 tabular-nums">
                    {t.count}
                  </span>
                </button>
              ))}

              {mitreFilter && (
                <button
                  onClick={() => setMitreFilter(null)}
                  className="ml-1 inline-flex items-center gap-1 rounded-md border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono text-[10px] text-zinc-200 hover:border-zinc-500"
                >
                  MITRE: {mitreFilter}
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>

            {mitreChips.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                {mitreChips.map(([id, cnt]) => (
                  <button
                    key={id}
                    onClick={() => setMitreFilter(mitreFilter === id ? null : id)}
                    title={mitreLabel(id)}
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                      mitreFilter === id
                        ? "border-zinc-500 bg-zinc-800 text-white"
                        : "border-zinc-800/90 bg-zinc-950 text-zinc-500 hover:border-zinc-700 hover:text-zinc-300"
                    }`}
                  >
                    {id} · {cnt}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Time</th>
                  <th className="px-3 py-2.5 font-medium">Source IP</th>
                  <th className="px-3 py-2.5 font-medium">Event / Summary</th>
                  <th className="px-3 py-2.5 font-medium">Endpoint</th>
                  <th className="px-3 py-2.5 font-medium">Harm</th>
                  <th className="px-3 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 text-right font-medium">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {filteredAlerts.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-12 text-center text-zinc-500">
                      No matching intercepts.
                    </td>
                  </tr>
                ) : (
                  filteredAlerts.map((a) => {
                    const blocked = blockedSet.has(a.client_ip);
                    const deceived = deceivedSet.has(a.client_ip);
                    const harm = a.advice?.harm_level
                      ? HARM_SHORT[a.advice.harm_level]
                      : null;
                    return (
                      <tr
                        key={alertKey(a)}
                        onClick={() => onSelectAlert(a)}
                        className="cursor-pointer transition hover:bg-zinc-900/70"
                      >
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-zinc-400 tabular-nums">
                          {formatRelativeTime(a.timestamp, nowMs)}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-zinc-100">
                          {a.client_ip}
                        </td>
                        <td className="max-w-[280px] px-3 py-2.5">
                          <p className="truncate font-medium text-zinc-200">
                            {a.advice?.headline || a.attack_type}
                          </p>
                          <p className="truncate font-mono text-[10px] text-zinc-500">
                            {a.mitre_attack_id || "OTHER"} · {a.triage_priority ?? "P1"}
                            {a.prompt_injection_detected ? " · PI" : ""}
                          </p>
                        </td>
                        <td className="max-w-[180px] truncate px-3 py-2.5 font-mono text-[11px] text-zinc-400">
                          {a.endpoint}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          {harm ? (
                            <span
                              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${harm.cls}`}
                            >
                              {harm.label}
                            </span>
                          ) : (
                            <span className="text-zinc-600">—</span>
                          )}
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
                          ) : (
                            <span className="rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                              Open
                            </span>
                          )}
                        </td>
                        <td
                          className={`whitespace-nowrap px-4 py-2.5 text-right font-mono font-semibold tabular-nums ${
                            a.risk_score >= 90
                              ? "text-rose-400"
                              : a.risk_score >= 75
                              ? "text-amber-300"
                              : "text-zinc-300"
                          }`}
                        >
                          {a.risk_score}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <section className="panel overflow-hidden rounded-xl">
          <div className="border-b border-zinc-800 p-4">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={ledgerQuery}
                onChange={(e) => setLedgerQuery(e.target.value)}
                placeholder="Search audit ledger by IP, action, or reason…"
                aria-label="Search audit ledger"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 py-2 pl-9 pr-8 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none"
              />
              {ledgerQuery && (
                <button
                  onClick={() => setLedgerQuery("")}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-white"
                  aria-label="Clear ledger search"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Time</th>
                  <th className="px-3 py-2.5 font-medium">Action</th>
                  <th className="px-3 py-2.5 font-medium">Target IP</th>
                  <th className="px-3 py-2.5 font-medium">MITRE</th>
                  <th className="px-3 py-2.5 font-medium">Details / Operator</th>
                  <th className="px-4 py-2.5 text-right font-medium">Mode</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {filteredLedger.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-12 text-center text-zinc-500">
                      No audit ledger entries found.
                    </td>
                  </tr>
                ) : (
                  filteredLedger.map((row) => (
                    <tr key={row.id} className="hover:bg-zinc-900/50">
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-zinc-400 tabular-nums">
                        {formatRelativeTime(row.timestamp, nowMs)}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] font-medium text-zinc-200">
                        {row.action}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-zinc-300">
                        {row.client_ip}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-zinc-400">
                        {row.mitre_attack_id || "—"}
                      </td>
                      <td className="max-w-[360px] truncate px-3 py-2.5 text-zinc-300">
                        {row.reason || row.attack_type}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-[11px] text-zinc-500">
                        {row.autopilot_mode || "—"}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
