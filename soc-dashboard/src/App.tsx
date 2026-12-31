import { useEffect, useRef, useState } from "react";
import {
  FileText,
  LayoutDashboard,
  LogOut,
  Pause,
  Play,
  RefreshCw,
  Settings,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { EventDrawer } from "./components/EventDrawer";
import { LoginScreen } from "./components/LoginScreen";
import { useAegis } from "./hooks/useAegis";
import { AccessControlPage } from "./pages/AccessControlPage";
import { LogsPage, type LogFilterTab } from "./pages/LogsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { SettingsReportsPage } from "./pages/SettingsReportsPage";
import type { AlertItem } from "./types";

type NavPage = "overview" | "logs" | "access" | "settings";

const PAGE_TITLES: Record<NavPage, { title: string; subtitle: string }> = {
  overview: {
    title: "Overview",
    subtitle: "Protection status, posture check, and recent priority events",
  },
  logs: {
    title: "Logs",
    subtitle: "Real-time security intercepts and persistent operator audit ledger",
  },
  access: {
    title: "Access Control",
    subtitle: "Manage blocked IPs, allowlist, decoy traps, route policies, and canaries",
  },
  settings: {
    title: "Settings & Reports",
    subtitle: "Runtime controls, webhook delivery, password rotation, and exports",
  },
};

export default function App() {
  const aegis = useAegis();
  const [page, setPage] = useState<NavPage>("overview");
  const [logFilter, setLogFilter] = useState<LogFilterTab>("all");
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inInput =
        target?.tagName === "INPUT" ||
        target?.tagName === "TEXTAREA" ||
        target?.tagName === "SELECT" ||
        target?.isContentEditable;

      if (e.key === "Escape") {
        if (selectedAlert) setSelectedAlert(null);
        else if (inInput) target?.blur();
        return;
      }

      if (inInput || e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === "1") setPage("overview");
      else if (e.key === "2") setPage("logs");
      else if (e.key === "3") setPage("access");
      else if (e.key === "4") setPage("settings");
      else if (e.key === " ") {
        e.preventDefault();
        aegis.togglePause();
      } else if (e.key === "/") {
        e.preventDefault();
        setPage("logs");
        window.requestAnimationFrame(() => searchInputRef.current?.focus());
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [aegis.togglePause, selectedAlert]);

  if (aegis.auth === null) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#09090b] font-mono text-xs text-zinc-500">
        Loading…
      </div>
    );
  }

  if (!aegis.auth.authenticated) {
    return (
      <LoginScreen
        onSuccess={(username, role) =>
          aegis.setAuth({ authenticated: true, username, role })
        }
      />
    );
  }

  const navItems: Array<{
    key: NavPage;
    label: string;
    shortcut: string;
    icon: typeof LayoutDashboard;
    badge?: number;
  }> = [
    { key: "overview", label: "Overview", shortcut: "1", icon: LayoutDashboard },
    {
      key: "logs",
      label: "Logs",
      shortcut: "2",
      icon: FileText,
      badge: aegis.counts.attention > 0 ? aegis.counts.attention : undefined,
    },
    {
      key: "access",
      label: "Access Control",
      shortcut: "3",
      icon: ShieldCheck,
      badge: aegis.blocklist.length > 0 ? aegis.blocklist.length : undefined,
    },
    { key: "settings", label: "Settings & Reports", shortcut: "4", icon: Settings },
  ];

  const meta = PAGE_TITLES[page];

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100 lg:flex">
      {/* Desktop Left Sidebar */}
      <aside className="hidden w-56 shrink-0 flex-col border-r border-zinc-800 bg-[#0d0d10] lg:sticky lg:top-0 lg:flex lg:h-screen">
        <div className="flex h-[52px] items-center gap-2.5 border-b border-zinc-800 px-4">
          <div className="flex h-7 w-7 items-center justify-center rounded-md border border-zinc-700 bg-zinc-900">
            <Shield className="h-4 w-4 text-zinc-100" />
          </div>
          <div className="leading-none">
            <p className="text-xs font-semibold tracking-tight text-white">oh-my-security</p>
            <p className="mt-0.5 text-[10px] text-zinc-500">Security Console</p>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-2.5" aria-label="Primary navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = page === item.key;
            return (
              <button
                key={item.key}
                onClick={() => setPage(item.key)}
                className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-xs font-medium transition ${
                  active
                    ? "bg-zinc-800/90 text-white"
                    : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200"
                }`}
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.badge !== undefined ? (
                  <span className="rounded bg-zinc-950 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300 tabular-nums">
                    {item.badge}
                  </span>
                ) : (
                  <kbd className="font-mono text-[10px] text-zinc-600">{item.shortcut}</kbd>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-zinc-800 px-4 py-3 text-[11px] text-zinc-500">
          Air-gapped · Zero external CDNs
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Slim Top Status Bar */}
        <header className="sticky top-0 z-20 flex h-[52px] items-center justify-between gap-3 border-b border-zinc-800 bg-[#09090b]/95 px-4 backdrop-blur lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex min-w-0 items-center gap-2 lg:hidden">
              <Shield className="h-4 w-4 shrink-0 text-zinc-100" />
              <span className="truncate text-xs font-semibold tracking-tight text-white">
                oh-my-security
              </span>
            </div>
            <div className="hidden min-w-0 sm:block">
              <h1 className="truncate text-sm font-semibold text-white">{meta.title}</h1>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <span
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-2 py-1 font-mono text-[11px] text-zinc-400"
              title={aegis.connected ? "Live stream connected" : "Reconnecting"}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  aegis.connected ? "bg-emerald-400" : "bg-rose-400"
                }`}
              />
              <span className="hidden sm:inline">
                {aegis.connected ? "Connected" : "Reconnecting"}
              </span>
            </span>

            <button
              onClick={aegis.togglePause}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] transition ${
                aegis.paused
                  ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                  : "border-zinc-800 bg-zinc-950 text-zinc-300 hover:border-zinc-700 hover:text-white"
              }`}
              title="Freeze or resume live updates (Space)"
            >
              {aegis.paused ? (
                <>
                  <Play className="h-3 w-3" />
                  <span>Paused</span>
                  {aegis.bufferedCount > 0 && (
                    <span className="tabular-nums">+{aegis.bufferedCount}</span>
                  )}
                </>
              ) : (
                <>
                  <Pause className="h-3 w-3" />
                  <span className="hidden sm:inline">Live</span>
                </>
              )}
            </button>

            <button
              onClick={aegis.refreshRest}
              className="rounded-md border border-zinc-800 bg-zinc-950 p-1.5 text-zinc-400 transition hover:border-zinc-700 hover:text-white"
              title="Refresh data"
              aria-label="Refresh data"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${aegis.refreshing ? "animate-spin" : ""}`} />
            </button>

            <div className="mx-1 hidden h-4 w-px bg-zinc-800 sm:block" />

            <button
              onClick={() => {
                setSelectedAlert(null);
                aegis.handleLogout();
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-300 transition hover:border-zinc-700 hover:text-white"
              title={`Sign out (${aegis.auth.username ?? "admin"})`}
            >
              <span className="hidden font-mono text-[11px] sm:inline">
                {aegis.auth.username ?? "admin"}
              </span>
              {aegis.auth.role === "viewer" && (
                <span className="rounded bg-zinc-800 px-1 py-0.5 font-mono text-[9px] uppercase text-zinc-300">
                  Viewer
                </span>
              )}
              <LogOut className="h-3.5 w-3.5 text-zinc-400" />
            </button>
          </div>
        </header>

        {/* Mobile Top Navigation */}
        <nav
          className="flex items-center gap-1 overflow-x-auto border-b border-zinc-800 bg-[#0d0d10] px-3 py-2 lg:hidden"
          aria-label="Mobile navigation"
        >
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = page === item.key;
            return (
              <button
                key={item.key}
                onClick={() => setPage(item.key)}
                className={`inline-flex shrink-0 items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium ${
                  active ? "bg-zinc-800 text-white" : "text-zinc-400"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* Main Content */}
        <main className="mx-auto w-full max-w-[1360px] flex-1 px-4 py-5 lg:px-6">
          <div className="mb-4 no-print">
            <h2 className="text-base font-semibold text-white sm:hidden">{meta.title}</h2>
            <p className="text-xs text-zinc-400">{meta.subtitle}</p>
          </div>

          {page === "overview" && (
            <OverviewPage
              protectionStatus={aegis.protectionStatus}
              autopilotMode={aegis.autopilotMode}
              metrics={aegis.metrics}
              alerts={aegis.alerts}
              blockedSet={aegis.blockedSet}
              deceivedSet={aegis.deceivedSet}
              deceptionsCount={aegis.deceptions.length}
              attentionCount={aegis.counts.attention}
              health={aegis.stackHealth}
              selfTest={aegis.selfTest}
              ledgerSummary={aegis.ledgerSummary}
              policiesCount={aegis.policies.length}
              customRulesCount={aegis.customRules.length}
              webhookConfigured={Boolean(aegis.runtimeSettings?.webhook_url_configured)}
              isReadOnly={aegis.isReadOnly}
              busy={aegis.actionBusy}
              nowMs={aegis.nowMs}
              onSetAutopilotMode={aegis.handleSetAutopilotMode}
              onSelectAlert={setSelectedAlert}
              onOpenLogs={(filter = "all") => {
                setLogFilter(filter);
                setPage("logs");
              }}
              onNavigate={(targetPage) => setPage(targetPage)}
              onRunSelfTest={aegis.runSelfTest}
            />
          )}

          {page === "logs" && (
            <LogsPage
              alerts={aegis.alerts}
              ledgerItems={aegis.ledgerItems}
              blockedSet={aegis.blockedSet}
              deceivedSet={aegis.deceivedSet}
              counts={aegis.counts}
              filterTab={logFilter}
              nowMs={aegis.nowMs}
              searchInputRef={searchInputRef}
              onChangeFilterTab={setLogFilter}
              onSelectAlert={setSelectedAlert}
            />
          )}

          {page === "access" && (
            <AccessControlPage
              blocklist={aegis.blocklist}
              allowlist={aegis.allowlist}
              deceptions={aegis.deceptions}
              policies={aegis.policies}
              customRules={aegis.customRules}
              canaries={aegis.canaries}
              cbCount={aegis.cbCount}
              cbLimit={aegis.cbLimit}
              nowMs={aegis.nowMs}
              copiedKey={aegis.copiedKey}
              isReadOnly={aegis.isReadOnly}
              onManualBlock={aegis.manualBlock}
              onManualDeceive={aegis.manualDeceive}
              onAllowlist={aegis.markFalsePositive}
              onUnblock={aegis.unblockIp}
              onRemoveAllowlist={aegis.removeAllowlist}
              onReleaseDeceive={aegis.releaseDeceive}
              onEscalateDeceive={aegis.escalateDeceiveToBlock}
              onUpsertPolicy={aegis.upsertPolicy}
              onDeletePolicy={aegis.deletePolicy}
              onCreateCustomRule={aegis.createCustomRule}
              onUpdateCustomRule={aegis.updateCustomRule}
              onReorderCustomRules={aegis.reorderCustomRules}
              onResetCustomRuleHits={aegis.resetCustomRuleHits}
              onDeleteCustomRule={aegis.deleteCustomRule}
              onAddCanary={aegis.addCanary}
              onDeleteCanary={aegis.deleteCanary}
              onSimulateAccess={aegis.simulateAccess}
              onCopy={aegis.copyText}
            />
          )}

          {page === "settings" && (
            <SettingsReportsPage
              health={aegis.stackHealth}
              settings={aegis.runtimeSettings}
              report={aegis.reportSummary}
              apiTokens={aegis.apiTokens}
              copiedKey={aegis.copiedKey}
              isReadOnly={aegis.isReadOnly}
              onSaveSettings={aegis.saveSettings}
              onChangePassword={aegis.changePassword}
              onRevokeAllSessions={aegis.revokeAllSessions}
              onCreateApiToken={aegis.createApiToken}
              onRevokeApiToken={aegis.revokeApiToken}
              onCopy={aegis.copyText}
              onTestWebhook={aegis.testWebhook}
              onTestSiem={aegis.testSiem}
              onSendDigest={aegis.sendDigest}
              onImportConfig={aegis.importConfig}
              onClearDlq={aegis.clearDlq}
            />
          )}
        </main>
      </div>

      {/* Right Slide-Over Event Drawer */}
      <EventDrawer
        alert={selectedAlert}
        isBlocked={selectedAlert ? aegis.blockedSet.has(selectedAlert.client_ip) : false}
        isDeceived={selectedAlert ? aegis.deceivedSet.has(selectedAlert.client_ip) : false}
        isReadOnly={aegis.isReadOnly}
        copiedKey={aegis.copiedKey}
        nowMs={aegis.nowMs}
        busy={aegis.actionBusy}
        onClose={() => setSelectedAlert(null)}
        onBlock={aegis.approveBlock}
        onUnblock={aegis.unblockIp}
        onDeceive={aegis.engageDeceive}
        onReleaseDeceive={aegis.releaseDeceive}
        onAllowlist={aegis.markFalsePositive}
        onCopy={aegis.copyText}
      />

      {/* Toast */}
      {aegis.toast && (
        <div
          role="status"
          className={`fixed bottom-4 right-4 z-50 animate-fade-in rounded-lg border px-3.5 py-2 text-xs font-medium shadow-xl ${
            aegis.toast.kind === "ok"
              ? "border-emerald-500/35 bg-zinc-900 text-emerald-300"
              : "border-rose-500/35 bg-zinc-900 text-rose-300"
          }`}
        >
          {aegis.toast.text}
        </div>
      )}
    </div>
  );
}
