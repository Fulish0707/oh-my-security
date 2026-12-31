import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  AccessSimulateResult,
  AlertItem,
  AllowlistEntry,
  ApiTokenEntry,
  AuthState,
  AutopilotMode,
  BlocklistEntry,
  CanaryPathsResponse,
  ConfigImportResult,
  CreatedApiToken,
  CustomRule,
  CustomRuleAction,
  CustomRuleField,
  CustomRuleMatchType,
  DeceptionEntry,
  LedgerEntry,
  LedgerSummary,
  Metrics,
  ReportSummary,
  RoutePolicy,
  RoutePolicyMode,
  RuntimeSettings,
  SelfTestResult,
  StackHealth,
} from "../types";
import { isWhitelistAlert } from "../utils";

export type ProtectionStatus = "protected" | "attention" | "active";

interface SnapshotPayload {
  metrics?: Metrics;
  alerts?: AlertItem[];
  blocklist?: BlocklistEntry[];
}

const INITIAL_METRICS: Metrics = {
  total_logs: 0,
  tier1_escalated: 0,
  validated_alerts: 0,
  dlq_count: 0,
  blocked_ips: 0,
  noise_cut_pct: 0,
  auto_contain_cb_5m: 0,
  auto_contain_cb_limit: 10,
};

export function useAegis() {
  const [auth, setAuth] = useState<AuthState | null>(null);
  const [connected, setConnected] = useState(false);
  const [paused, setPaused] = useState(false);
  const [bufferedCount, setBufferedCount] = useState(0);
  const [metrics, setMetrics] = useState<Metrics>(INITIAL_METRICS);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [blocklist, setBlocklist] = useState<BlocklistEntry[]>([]);
  const [autopilotMode, setAutopilotMode] = useState<AutopilotMode>("guarded_auto");
  const [ledgerItems, setLedgerItems] = useState<LedgerEntry[]>([]);
  const [ledgerSummary, setLedgerSummary] = useState<LedgerSummary>({});
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>([]);
  const [deceptions, setDeceptions] = useState<DeceptionEntry[]>([]);
  const [policies, setPolicies] = useState<RoutePolicy[]>([]);
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [canaries, setCanaries] = useState<CanaryPathsResponse | null>(null);
  const [runtimeSettings, setRuntimeSettings] = useState<RuntimeSettings | null>(null);
  const [stackHealth, setStackHealth] = useState<StackHealth | null>(null);
  const [reportSummary, setReportSummary] = useState<ReportSummary | null>(null);
  const [selfTest, setSelfTest] = useState<SelfTestResult | null>(null);
  const [apiTokens, setApiTokens] = useState<ApiTokenEntry[]>([]);
  const [toast, setToast] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [refreshing, setRefreshing] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);

  const pausedRef = useRef(false);
  const isReadOnlyRef = useRef(false);
  const pendingSnapshotRef = useRef<SnapshotPayload | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    isReadOnlyRef.current = auth?.role === "viewer";
  }, [auth?.role]);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const showToast = useCallback((kind: "ok" | "err", text: string) => {
    setToast({ kind, text });
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(null), 3200);
  }, []);

  const applySnapshot = useCallback((data: SnapshotPayload) => {
    if (data.metrics) {
      setMetrics(data.metrics);
      if (data.metrics.autopilot_mode) {
        setAutopilotMode(data.metrics.autopilot_mode);
      }
    }
    if (Array.isArray(data.alerts)) setAlerts(data.alerts);
    if (Array.isArray(data.blocklist)) setBlocklist(data.blocklist);
  }, []);

  const refreshRest = useCallback(async () => {
    setRefreshing(true);
    try {
      const [mRes, aRes, bRes, lRes, alRes, dRes, pRes, crRes, cRes, sRes, hRes, rRes] =
        await Promise.all([
          fetch("/api/metrics"),
          fetch("/api/alerts?limit=100"),
          fetch("/api/blocklist"),
          fetch("/api/ledger?limit=100"),
          fetch("/api/allowlist"),
          fetch("/api/deceive"),
          fetch("/api/policies"),
          fetch("/api/rules"),
          fetch("/api/canaries"),
          fetch("/api/settings"),
          fetch("/api/health/stack"),
          fetch("/api/reports/summary"),
        ]);
      const payload: SnapshotPayload = {};
      if (mRes.ok) payload.metrics = await mRes.json();
      if (aRes.ok) payload.alerts = (await aRes.json()).items ?? [];
      if (bRes.ok) payload.blocklist = (await bRes.json()).items ?? [];
      if (lRes.ok) {
        const lData = await lRes.json();
        setLedgerItems(lData.items ?? []);
        setLedgerSummary(lData.summary ?? {});
      }
      if (alRes.ok) setAllowlist((await alRes.json()).items ?? []);
      if (dRes.ok) setDeceptions((await dRes.json()).items ?? []);
      if (pRes.ok) setPolicies((await pRes.json()).items ?? []);
      if (crRes.ok) setCustomRules((await crRes.json()).items ?? []);
      if (cRes.ok) setCanaries(await cRes.json());
      if (sRes.ok) setRuntimeSettings(await sRes.json());
      if (hRes.ok) setStackHealth(await hRes.json());
      if (rRes.ok) setReportSummary(await rRes.json());
      if (!isReadOnlyRef.current) {
        const tRes = await fetch("/api/auth/tokens").catch(() => null);
        if (tRes && tRes.ok) {
          setApiTokens((await tRes.json()).items ?? []);
        }
      } else {
        setApiTokens([]);
      }
      applySnapshot(payload);
      pendingSnapshotRef.current = null;
      setBufferedCount(0);
    } catch {
      // ignore transient errors
    } finally {
      window.setTimeout(() => setRefreshing(false), 220);
    }
  }, [applySnapshot]);

  useEffect(() => {
    let active = true;
    fetch("/api/auth/me")
      .then((r) => (r.ok ? r.json() : { authenticated: false, username: null, role: null }))
      .then((data: AuthState) => {
        if (active) setAuth(data);
      })
      .catch(() => {
        if (active) setAuth({ authenticated: false, username: null, role: null });
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!auth?.authenticated) return;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      const proto = window.location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${window.location.host}/ws/events`);
      ws.onopen = () => setConnected(true);
      ws.onmessage = (evt) => {
        try {
          const data = JSON.parse(evt.data) as SnapshotPayload;
          if (pausedRef.current) {
            pendingSnapshotRef.current = data;
            setBufferedCount((c) => c + 1);
            return;
          }
          applySnapshot(data);
        } catch {
          // ignore malformed payload
        }
      };
      ws.onclose = () => {
        setConnected(false);
        if (!disposed) {
          reconnectTimer = window.setTimeout(connect, 2500);
        }
      };
      ws.onerror = () => ws?.close();
    };

    refreshRest();
    connect();

    return () => {
      disposed = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
      ws?.close();
    };
  }, [auth?.authenticated, applySnapshot, refreshRest]);

  const togglePause = useCallback(() => {
    if (pausedRef.current) {
      setPaused(false);
      if (pendingSnapshotRef.current) {
        applySnapshot(pendingSnapshotRef.current);
        pendingSnapshotRef.current = null;
      }
      setBufferedCount(0);
    } else {
      setPaused(true);
    }
  }, [applySnapshot]);

  const blockedSet = useMemo(() => new Set(blocklist.map((b) => b.client_ip)), [blocklist]);
  const deceivedSet = useMemo(() => new Set(deceptions.map((d) => d.client_ip)), [deceptions]);
  const cbCount = metrics.auto_contain_cb_5m ?? 0;
  const cbLimit = Math.max(1, metrics.auto_contain_cb_limit ?? 10);
  const isReadOnly = auth?.role === "viewer";

  const counts = useMemo(() => {
    let attention = 0;
    let p0 = 0;
    let injection = 0;
    let high = 0;
    let whitelist = 0;
    for (const a of alerts) {
      if (a.advice?.needs_attention) attention += 1;
      if (a.triage_priority === "P0") p0 += 1;
      if (a.prompt_injection_detected) injection += 1;
      if (a.risk_score >= 80) high += 1;
      if (isWhitelistAlert(a)) whitelist += 1;
    }
    return { all: alerts.length, attention, p0, injection, high, whitelist };
  }, [alerts]);

  const protectionStatus = useMemo<ProtectionStatus>(() => {
    const unblockedCritical = alerts.some(
      (a) =>
        !blockedSet.has(a.client_ip) &&
        (a.triage_priority === "P0" || a.risk_score >= 90)
    );
    if (cbCount >= cbLimit || unblockedCritical) return "active";
    if (counts.attention > 0 || (stackHealth && stackHealth.dlq_count > 0)) return "attention";
    return "protected";
  }, [alerts, blockedSet, cbCount, cbLimit, counts.attention, stackHealth]);

  const copyText = useCallback(
    async (key: string, text: string) => {
      const execCopyFallback = (): boolean => {
        const textarea = document.createElement("textarea");
        textarea.value = text;
        textarea.setAttribute("readonly", "");
        textarea.style.position = "fixed";
        textarea.style.opacity = "0";
        document.body.appendChild(textarea);
        try {
          textarea.select();
          return document.execCommand("copy");
        } finally {
          document.body.removeChild(textarea);
        }
      };

      try {
        let copied = false;
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          try {
            await navigator.clipboard.writeText(text);
            copied = true;
          } catch {
            copied = execCopyFallback();
          }
        } else {
          copied = execCopyFallback();
        }
        if (!copied) throw new Error("execCommand copy failed");
        setCopiedKey(key);
        window.setTimeout(() => setCopiedKey(null), 1500);
      } catch {
        showToast("err", "Clipboard unavailable");
      }
    },
    [showToast]
  );

  const handleLogout = useCallback(async () => {
    await fetch("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    setApiTokens([]);
    setAuth({ authenticated: false, username: null, role: null });
  }, []);

  const approveBlock = useCallback(
    async (alert: AlertItem) => {
      setActionBusy(true);
      try {
        const res = await fetch("/api/blocklist/approve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            client_ip: alert.client_ip,
            request_id: alert.request_id,
            reason: alert.attack_type,
            mitre_attack_id: alert.mitre_attack_id,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          showToast("err", data.detail ?? "Failed to block IP");
          return;
        }
        showToast("ok", `Blocked ${alert.client_ip} (HTTP 403)`);
        refreshRest();
      } catch {
        showToast("err", "Network error while blocking IP");
      } finally {
        setActionBusy(false);
      }
    },
    [refreshRest, showToast]
  );

  const manualBlock = useCallback(
    async (clientIp: string, reason: string): Promise<string | null> => {
      try {
        const res = await fetch("/api/blocklist/approve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ client_ip: clientIp, reason }),
        });
        const data = await res.json();
        if (!res.ok) {
          const msg = typeof data.detail === "string" ? data.detail : "Failed to block IP";
          showToast("err", msg);
          return msg;
        }
        showToast("ok", `Blocked ${clientIp} (HTTP 403)`);
        refreshRest();
        return null;
      } catch {
        const msg = "Network error contacting defense API";
        showToast("err", msg);
        return msg;
      }
    },
    [refreshRest, showToast]
  );

  const manualDeceive = useCallback(
    async (clientIp: string, reason: string): Promise<string | null> => {
      try {
        const res = await fetch("/api/deceive", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ client_ip: clientIp, reason }),
        });
        const data = await res.json();
        if (!res.ok) {
          const msg = typeof data.detail === "string" ? data.detail : "Failed to trap IP";
          showToast("err", msg);
          return msg;
        }
        showToast("ok", `Trapped ${clientIp} in decoy sandbox`);
        refreshRest();
        return null;
      } catch {
        const msg = "Network error activating decoy sandbox";
        showToast("err", msg);
        return msg;
      }
    },
    [refreshRest, showToast]
  );

  const unblockIp = useCallback(
    async (ip: string) => {
      setActionBusy(true);
      try {
        const res = await fetch(`/api/blocklist/${encodeURIComponent(ip)}`, {
          method: "DELETE",
        });
        if (res.ok) {
          showToast("ok", `Unblocked ${ip}`);
          refreshRest();
        } else {
          showToast("err", `Failed to unblock ${ip}`);
        }
      } catch {
        showToast("err", "Network error while unblocking IP");
      } finally {
        setActionBusy(false);
      }
    },
    [refreshRest, showToast]
  );

  const handleSetAutopilotMode = useCallback(
    async (mode: AutopilotMode) => {
      try {
        const res = await fetch("/api/autopilot", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode }),
        });
        const data = await res.json();
        if (!res.ok) {
          showToast("err", data.detail ?? "Failed to update mode");
          return;
        }
        setAutopilotMode(data.mode);
        showToast("ok", `Autopilot mode set to ${String(data.mode).replace("_", " ")}`);
        refreshRest();
      } catch {
        showToast("err", "Network error updating autopilot");
      }
    },
    [refreshRest, showToast]
  );

  const markFalsePositive = useCallback(
    async (ip: string, reason?: string): Promise<string | null> => {
      try {
        const res = await fetch("/api/allowlist", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ client_ip: ip, reason }),
        });
        const data = await res.json();
        if (!res.ok) {
          const msg = data.detail ?? "Failed to allowlist IP";
          showToast("err", msg);
          return msg;
        }
        showToast("ok", `Allowlisted ${ip} & cleared active blocks`);
        refreshRest();
        return null;
      } catch {
        const msg = "Network error while allowlisting IP";
        showToast("err", msg);
        return msg;
      }
    },
    [refreshRest, showToast]
  );

  const removeAllowlist = useCallback(
    async (ip: string) => {
      try {
        const res = await fetch(`/api/allowlist/${encodeURIComponent(ip)}`, {
          method: "DELETE",
        });
        if (res.ok) {
          showToast("ok", `Removed ${ip} from allowlist`);
          refreshRest();
        } else {
          showToast("err", `Failed to remove ${ip}`);
        }
      } catch {
        showToast("err", "Network error updating allowlist");
      }
    },
    [refreshRest, showToast]
  );

  const engageDeceive = useCallback(
    async (alert: AlertItem) => {
      setActionBusy(true);
      try {
        const res = await fetch("/api/deceive", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            client_ip: alert.client_ip,
            reason: `Decoy trap (${alert.attack_type})`,
            mitre_attack_id: alert.mitre_attack_id,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          showToast("err", data.detail ?? "Failed to trap IP");
          return;
        }
        showToast("ok", `Trapped ${alert.client_ip} (${data.honey_token})`);
        refreshRest();
      } catch {
        showToast("err", "Network error activating decoy sandbox");
      } finally {
        setActionBusy(false);
      }
    },
    [refreshRest, showToast]
  );

  const releaseDeceive = useCallback(
    async (ip: string) => {
      setActionBusy(true);
      try {
        const res = await fetch(`/api/deceive/${encodeURIComponent(ip)}`, {
          method: "DELETE",
        });
        if (res.ok) {
          showToast("ok", `Released ${ip} from decoy sandbox`);
          refreshRest();
        } else {
          showToast("err", `Failed to release ${ip}`);
        }
      } catch {
        showToast("err", "Network error releasing decoy trap");
      } finally {
        setActionBusy(false);
      }
    },
    [refreshRest, showToast]
  );

  const escalateDeceiveToBlock = useCallback(
    async (entry: DeceptionEntry) => {
      setActionBusy(true);
      try {
        await fetch(`/api/deceive/${encodeURIComponent(entry.client_ip)}`, {
          method: "DELETE",
        });
        const res = await fetch("/api/blocklist/approve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            client_ip: entry.client_ip,
            reason: `Escalated from decoy (${entry.honey_token})`,
            mitre_attack_id: entry.mitre_attack_id ?? "",
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          showToast("err", data.detail ?? "Failed to escalate to 403");
          return;
        }
        showToast("ok", `Escalated ${entry.client_ip} to HTTP 403`);
        refreshRest();
      } catch {
        showToast("err", "Network error escalating to 403");
      } finally {
        setActionBusy(false);
      }
    },
    [refreshRest, showToast]
  );

  const clearDlq = useCallback(async () => {
    try {
      const res = await fetch("/api/dlq/clear", { method: "POST" });
      if (res.ok) {
        showToast("ok", "DLQ cleared");
        refreshRest();
      } else {
        showToast("err", "Failed to clear DLQ");
      }
    } catch {
      showToast("err", "Network error clearing DLQ");
    }
  }, [refreshRest, showToast]);

  const upsertPolicy = useCallback(
    async (
      path_prefix: string,
      mode: RoutePolicyMode,
      note: string,
      rate_limit_rpm?: number | null
    ) => {
      const res = await fetch("/api/policies", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          path_prefix,
          mode,
          note,
          rate_limit_rpm: rate_limit_rpm ?? null,
        }),
      });
      if (res.ok) {
        showToast("ok", `Policy saved: ${path_prefix} → ${mode}`);
        refreshRest();
      } else {
        const data = await res.json().catch(() => ({}));
        showToast("err", data.detail ?? "Failed to save policy");
      }
    },
    [refreshRest, showToast]
  );

  const deletePolicy = useCallback(
    async (path_prefix: string) => {
      const res = await fetch(`/api/policies?path_prefix=${encodeURIComponent(path_prefix)}`, {
        method: "DELETE",
      });
      if (res.ok) {
        showToast("ok", `Policy removed: ${path_prefix}`);
        refreshRest();
      } else {
        showToast("err", "Failed to delete policy");
      }
    },
    [refreshRest, showToast]
  );

  const createCustomRule = useCallback(
    async (rule: {
      name: string;
      field: CustomRuleField;
      header_name?: string;
      match_type: CustomRuleMatchType;
      pattern: string;
      action: CustomRuleAction;
      note?: string;
    }): Promise<string | null> => {
      try {
        const res = await fetch("/api/rules", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: rule.name,
            field: rule.field,
            header_name: rule.header_name ?? "",
            match_type: rule.match_type,
            pattern: rule.pattern,
            action: rule.action,
            enabled: true,
            note: rule.note ?? "",
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          const msg = String(data.detail ?? "Failed to create custom rule");
          showToast("err", msg);
          return msg;
        }
        showToast("ok", `Rule added: ${rule.name} (${rule.action})`);
        refreshRest();
        return null;
      } catch {
        const msg = "Network error creating custom rule";
        showToast("err", msg);
        return msg;
      }
    },
    [refreshRest, showToast]
  );

  const deleteCustomRule = useCallback(
    async (ruleId: string) => {
      try {
        const res = await fetch(`/api/rules/${encodeURIComponent(ruleId)}`, {
          method: "DELETE",
        });
        if (res.ok) {
          showToast("ok", `Deleted custom rule ${ruleId}`);
          refreshRest();
        } else {
          const data = await res.json().catch(() => ({}));
          showToast("err", String(data.detail ?? "Failed to delete rule"));
        }
      } catch {
        showToast("err", "Network error deleting custom rule");
      }
    },
    [refreshRest, showToast]
  );

  const updateCustomRule = useCallback(
    async (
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
    ): Promise<string | null> => {
      try {
        const res = await fetch(`/api/rules/${encodeURIComponent(ruleId)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(patch),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          const msg = String(data.detail ?? "Failed to update custom rule");
          showToast("err", msg);
          return msg;
        }
        if (typeof patch.enabled === "boolean") {
          showToast("ok", `Rule ${patch.enabled ? "enabled" : "disabled"}: ${data.name ?? ruleId}`);
        } else {
          showToast("ok", `Updated custom rule: ${data.name ?? ruleId}`);
        }
        refreshRest();
        return null;
      } catch {
        const msg = "Network error updating custom rule";
        showToast("err", msg);
        return msg;
      }
    },
    [refreshRest, showToast]
  );

  const reorderCustomRules = useCallback(
    async (ruleIds: string[]) => {
      try {
        const res = await fetch("/api/rules/reorder", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ rule_ids: ruleIds }),
        });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          showToast("err", String(data.detail ?? "Failed to reorder rules"));
          return;
        }
        refreshRest();
      } catch {
        showToast("err", "Network error reordering custom rules");
      }
    },
    [refreshRest, showToast]
  );

  const resetCustomRuleHits = useCallback(
    async (ruleId: string) => {
      try {
        const res = await fetch(
          `/api/rules/${encodeURIComponent(ruleId)}/reset-hits`,
          { method: "POST" }
        );
        if (res.ok) {
          showToast("ok", `Reset hit counter for ${ruleId}`);
          refreshRest();
        } else {
          const data = await res.json().catch(() => ({}));
          showToast("err", String(data.detail ?? "Failed to reset hit counter"));
        }
      } catch {
        showToast("err", "Network error resetting hit counter");
      }
    },
    [refreshRest, showToast]
  );

  const addCanary = useCallback(
    async (path: string) => {
      const res = await fetch("/api/canaries", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path }),
      });
      const data = await res.json();
      if (res.ok) {
        setCanaries(data);
        showToast("ok", `Added canary trap: ${path}`);
      } else {
        showToast("err", data.detail ?? "Failed to add canary trap");
      }
    },
    [showToast]
  );

  const deleteCanary = useCallback(
    async (path: string) => {
      const res = await fetch(`/api/canaries?path=${encodeURIComponent(path)}`, {
        method: "DELETE",
      });
      const data = await res.json();
      if (res.ok) {
        setCanaries(data);
        showToast("ok", `Removed canary trap: ${path}`);
      } else {
        showToast("err", data.detail ?? "Failed to remove canary trap");
      }
    },
    [showToast]
  );

  const saveSettings = useCallback(
    async (patch: {
      webhook_url?: string;
      webhook_cooldown_seconds?: number;
      deceive_ttl_seconds?: number;
      auto_containment_max_per_5m?: number;
      digest_interval_hours?: number;
      siem_sink_url?: string;
      siem_format?: "jsonl" | "cef";
    }) => {
      const res = await fetch("/api/settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      if (res.ok) {
        setRuntimeSettings(await res.json());
        showToast("ok", "Settings saved");
        refreshRest();
      } else {
        const data = await res.json().catch(() => ({}));
        showToast("err", data.detail ?? "Failed to save settings");
      }
    },
    [refreshRest, showToast]
  );

  const changePassword = useCallback(
    async (
      currentPassword: string,
      newPassword: string
    ): Promise<{ ok: boolean; detail: string }> => {
      try {
        const res = await fetch("/api/auth/change-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            current_password: currentPassword,
            new_password: newPassword,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          return { ok: false, detail: data.detail ?? "Password rotation failed" };
        }
        showToast("ok", "Password rotated — please sign in again");
        setApiTokens([]);
        setAuth({ authenticated: false, username: null, role: null });
        return { ok: true, detail: "Admin password rotated and active sessions revoked." };
      } catch {
        return { ok: false, detail: "Network error rotating password" };
      }
    },
    [showToast]
  );

  const revokeAllSessions = useCallback(async (): Promise<{ ok: boolean; detail: string }> => {
    try {
      const res = await fetch("/api/auth/revoke-all", { method: "POST" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = String(data.detail ?? "Failed to revoke sessions");
        showToast("err", msg);
        return { ok: false, detail: msg };
      }
      showToast("ok", "All operator sessions revoked");
      setApiTokens([]);
      setAuth({ authenticated: false, username: null, role: null });
      return { ok: true, detail: "All active sessions have been signed out." };
    } catch {
      return { ok: false, detail: "Network error revoking sessions" };
    }
  }, [showToast]);

  const createApiToken = useCallback(
    async (
      name: string,
      role: "admin" | "viewer",
      expiresInDays?: number | null
    ): Promise<{ data: CreatedApiToken | null; error: string | null }> => {
      try {
        const res = await fetch("/api/auth/tokens", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name,
            role,
            expires_in_days: expiresInDays ?? null,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          const msg = String(data.detail ?? "Failed to create API token");
          showToast("err", msg);
          return { data: null, error: msg };
        }
        showToast("ok", `Created ${role} token "${name}"`);
        refreshRest();
        return { data: data as CreatedApiToken, error: null };
      } catch {
        const msg = "Network error creating API token";
        showToast("err", msg);
        return { data: null, error: msg };
      }
    },
    [refreshRest, showToast]
  );

  const revokeApiToken = useCallback(
    async (tokenId: string) => {
      try {
        const res = await fetch(`/api/auth/tokens/${encodeURIComponent(tokenId)}`, {
          method: "DELETE",
        });
        if (res.ok) {
          showToast("ok", `Revoked API token ${tokenId}`);
          refreshRest();
        } else {
          const data = await res.json().catch(() => ({}));
          showToast("err", String(data.detail ?? "Failed to revoke token"));
        }
      } catch {
        showToast("err", "Network error revoking token");
      }
    },
    [refreshRest, showToast]
  );

  const testWebhook = useCallback(
    async (overrideUrl?: string): Promise<{ ok: boolean; detail: string }> => {
      try {
        const res = await fetch("/api/settings/webhook/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(overrideUrl ? { webhook_url: overrideUrl } : {}),
        });
        const data = await res.json();
        if (!res.ok) return { ok: false, detail: data.detail ?? "Webhook test failed" };
        return { ok: Boolean(data.ok), detail: String(data.detail ?? "Done") };
      } catch {
        return { ok: false, detail: "Network error sending test alert" };
      }
    },
    []
  );

  const testSiem = useCallback(
    async (
      overrideUrl?: string,
      overrideFormat?: "jsonl" | "cef"
    ): Promise<{ ok: boolean; detail: string }> => {
      try {
        const payload: Record<string, string> = {};
        if (overrideUrl) payload.siem_sink_url = overrideUrl;
        if (overrideFormat) payload.siem_format = overrideFormat;
        const res = await fetch("/api/settings/siem/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok) return { ok: false, detail: data.detail ?? "SIEM test failed" };
        return { ok: Boolean(data.ok), detail: String(data.detail ?? "Done") };
      } catch {
        return { ok: false, detail: "Network error sending SIEM test" };
      }
    },
    []
  );

  const sendDigest = useCallback(
    async (overrideUrl?: string): Promise<{ ok: boolean; detail: string }> => {
      try {
        const res = await fetch("/api/reports/digest/send", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(overrideUrl ? { webhook_url: overrideUrl } : {}),
        });
        const data = await res.json();
        if (!res.ok) return { ok: false, detail: data.detail ?? "Digest failed" };
        return { ok: Boolean(data.ok), detail: String(data.detail ?? "Sent") };
      } catch {
        return { ok: false, detail: "Network error sending digest" };
      }
    },
    []
  );

  const runSelfTest = useCallback(async (): Promise<SelfTestResult | null> => {
    setActionBusy(true);
    try {
      const res = await fetch("/api/diagnostics/self-test", { method: "POST" });
      const data = await res.json();
      if (!res.ok) {
        showToast("err", data.detail ?? "Self-test failed");
        return null;
      }
      setSelfTest(data as SelfTestResult);
      showToast(
        data.all_passed ? "ok" : "err",
        `Self-test: ${data.passed}/${data.total} passed (${data.duration_ms}ms)`
      );
      refreshRest();
      return data as SelfTestResult;
    } catch {
      showToast("err", "Network error running self-test");
      return null;
    } finally {
      setActionBusy(false);
    }
  }, [refreshRest, showToast]);

  const simulateAccess = useCallback(
    async (
      clientIp: string,
      path: string,
      method?: string,
      userAgent?: string
    ): Promise<{ data: AccessSimulateResult | null; error: string | null }> => {
      try {
        const res = await fetch("/api/access/simulate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            client_ip: clientIp,
            path,
            method: method || "GET",
            user_agent: userAgent || "",
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          return { data: null, error: String(data.detail ?? "Simulation failed") };
        }
        return { data: data as AccessSimulateResult, error: null };
      } catch {
        return { data: null, error: "Network error running simulation" };
      }
    },
    []
  );

  const importConfig = useCallback(
    async (
      payload: Record<string, unknown>
    ): Promise<{ ok: boolean; detail: string }> => {
      try {
        const res = await fetch("/api/config/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          const msg = String(data.detail ?? "Config import failed");
          showToast("err", msg);
          return { ok: false, detail: msg };
        }
        const r = (data as ConfigImportResult).restored;
        const msg = `Restored policies=${r.policies}, rules=${r.custom_rules ?? 0}, canaries=${r.canaries}, allowlist=${r.allowlist}, blocklist=${r.blocklist}`;
        showToast("ok", "Configuration imported");
        refreshRest();
        return { ok: true, detail: msg };
      } catch {
        return { ok: false, detail: "Network error importing configuration" };
      }
    },
    [refreshRest, showToast]
  );

  return {
    auth,
    setAuth,
    isReadOnly,
    connected,
    paused,
    bufferedCount,
    metrics,
    alerts,
    blocklist,
    blockedSet,
    deceptions,
    deceivedSet,
    allowlist,
    autopilotMode,
    ledgerItems,
    ledgerSummary,
    policies,
    customRules,
    canaries,
    runtimeSettings,
    stackHealth,
    reportSummary,
    selfTest,
    apiTokens,
    cbCount,
    cbLimit,
    counts,
    protectionStatus,
    toast,
    copiedKey,
    nowMs,
    refreshing,
    actionBusy,
    refreshRest,
    togglePause,
    copyText,
    handleLogout,
    approveBlock,
    manualBlock,
    manualDeceive,
    unblockIp,
    handleSetAutopilotMode,
    markFalsePositive,
    removeAllowlist,
    engageDeceive,
    releaseDeceive,
    escalateDeceiveToBlock,
    clearDlq,
    upsertPolicy,
    deletePolicy,
    createCustomRule,
    updateCustomRule,
    reorderCustomRules,
    resetCustomRuleHits,
    deleteCustomRule,
    addCanary,
    deleteCanary,
    saveSettings,
    changePassword,
    revokeAllSessions,
    createApiToken,
    revokeApiToken,
    testWebhook,
    testSiem,
    sendDigest,
    runSelfTest,
    simulateAccess,
    importConfig,
  };
}
