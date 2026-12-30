import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import {
  Check,
  Copy,
  Download,
  Key,
  KeyRound,
  LogOut,
  Plus,
  Printer,
  Save,
  Send,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import type {
  ApiTokenEntry,
  CreatedApiToken,
  ReportSummary,
  RuntimeSettings,
  StackHealth,
} from "../types";
import { mitreLabel } from "../utils";

interface SettingsReportsPageProps {
  health: StackHealth | null;
  settings: RuntimeSettings | null;
  report: ReportSummary | null;
  apiTokens: ApiTokenEntry[];
  copiedKey: string | null;
  isReadOnly: boolean;
  onSaveSettings: (patch: {
    webhook_url?: string;
    webhook_cooldown_seconds?: number;
    deceive_ttl_seconds?: number;
    auto_containment_max_per_5m?: number;
    digest_interval_hours?: number;
    siem_sink_url?: string;
    siem_format?: "jsonl" | "cef";
  }) => Promise<void>;
  onChangePassword: (
    currentPassword: string,
    newPassword: string
  ) => Promise<{ ok: boolean; detail: string }>;
  onRevokeAllSessions: () => Promise<{ ok: boolean; detail: string }>;
  onCreateApiToken: (
    name: string,
    role: "admin" | "viewer",
    expiresInDays?: number | null
  ) => Promise<{ data: CreatedApiToken | null; error: string | null }>;
  onRevokeApiToken: (tokenId: string) => Promise<void>;
  onCopy: (key: string, text: string) => Promise<void>;
  onTestWebhook: (overrideUrl?: string) => Promise<{ ok: boolean; detail: string }>;
  onTestSiem: (
    overrideUrl?: string,
    overrideFormat?: "jsonl" | "cef"
  ) => Promise<{ ok: boolean; detail: string }>;
  onSendDigest: (overrideUrl?: string) => Promise<{ ok: boolean; detail: string }>;
  onImportConfig: (payload: Record<string, unknown>) => Promise<{ ok: boolean; detail: string }>;
  onClearDlq: () => Promise<void>;
}

export function SettingsReportsPage({
  health,
  settings,
  report,
  apiTokens,
  copiedKey,
  isReadOnly,
  onSaveSettings,
  onChangePassword,
  onRevokeAllSessions,
  onCreateApiToken,
  onRevokeApiToken,
  onCopy,
  onTestWebhook,
  onTestSiem,
  onSendDigest,
  onImportConfig,
  onClearDlq,
}: SettingsReportsPageProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [importResult, setImportResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [webhookInput, setWebhookInput] = useState("");
  const [siemUrlInput, setSiemUrlInput] = useState("");
  const [siemFormatInput, setSiemFormatInput] = useState<"jsonl" | "cef">(
    settings?.siem_format ?? "jsonl"
  );
  const [siemTestResult, setSiemTestResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [cooldownInput, setCooldownInput] = useState(
    String(settings?.webhook_cooldown_seconds ?? 300)
  );
  const [decoyTtlInput, setDecoyTtlInput] = useState(
    String(settings?.deceive_ttl_seconds ?? 600)
  );
  const [cbLimitInput, setCbLimitInput] = useState(
    String(settings?.auto_containment_max_per_5m ?? 10)
  );
  const [digestIntervalInput, setDigestIntervalInput] = useState(
    String(settings?.digest_interval_hours ?? 0)
  );

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const [testResult, setTestResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [digestResult, setDigestResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [pwResult, setPwResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [tokenName, setTokenName] = useState("");
  const [tokenRole, setTokenRole] = useState<"viewer" | "admin">("viewer");
  const [tokenExpiryDays, setTokenExpiryDays] = useState("");
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [revealedToken, setRevealedToken] = useState<CreatedApiToken | null>(null);
  const [confirmRevokeAll, setConfirmRevokeAll] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!settings) return;
    setCooldownInput(String(settings.webhook_cooldown_seconds));
    setDecoyTtlInput(String(settings.deceive_ttl_seconds));
    setCbLimitInput(String(settings.auto_containment_max_per_5m));
    setDigestIntervalInput(String(settings.digest_interval_hours ?? 0));
    if (settings.siem_format) setSiemFormatInput(settings.siem_format);
  }, [settings]);

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await onSaveSettings({
        ...(webhookInput.trim() ? { webhook_url: webhookInput.trim() } : {}),
        ...(siemUrlInput.trim() ? { siem_sink_url: siemUrlInput.trim() } : {}),
        siem_format: siemFormatInput,
        webhook_cooldown_seconds: Number(cooldownInput) || 300,
        deceive_ttl_seconds: Number(decoyTtlInput) || 600,
        auto_containment_max_per_5m: Number(cbLimitInput) || 10,
        digest_interval_hours: Math.max(0, Math.min(168, Number(digestIntervalInput) || 0)),
      });
      setWebhookInput("");
      setSiemUrlInput("");
    } finally {
      setBusy(false);
    }
  };

  const handleRotate = async (e: FormEvent) => {
    e.preventDefault();
    if (newPassword.length < 8) {
      setPwResult({ ok: false, detail: "New password must be at least 8 characters." });
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwResult({ ok: false, detail: "New passwords do not match." });
      return;
    }
    setBusy(true);
    try {
      const res = await onChangePassword(currentPassword, newPassword);
      setPwResult(res);
      if (res.ok) {
        setCurrentPassword("");
        setNewPassword("");
        setConfirmPassword("");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleCreateToken = async (e: FormEvent) => {
    e.preventDefault();
    setTokenError(null);
    const cleanedName = tokenName.trim();
    if (!cleanedName) {
      setTokenError("Token name is required.");
      return;
    }
    let expDays: number | null = null;
    if (tokenExpiryDays.trim()) {
      const parsed = Number(tokenExpiryDays);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 365) {
        setTokenError("Expiry must be a whole number between 1 and 365 days.");
        return;
      }
      expDays = parsed;
    }
    setBusy(true);
    try {
      const { data, error } = await onCreateApiToken(cleanedName, tokenRole, expDays);
      if (error || !data) {
        setTokenError(error ?? "Failed to create token.");
      } else {
        setRevealedToken(data);
        setTokenName("");
        setTokenExpiryDays("");
      }
    } finally {
      setBusy(false);
    }
  };

  const formatShortDate = (iso: string | null) => {
    if (!iso) return "Never";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().slice(0, 16).replace("T", " ") + "Z";
  };

  const usingDefaultPw = Boolean(
    settings?.using_default_password || health?.using_default_password
  );
  const activeTokenCount = apiTokens.filter((t) => !t.expired).length;
  const expiredTokenCount = apiTokens.length - activeTokenCount;
  const harm = report?.harm_breakdown ?? { CONFIRMED_HARM: 0, LIKELY_HARM: 0, PROBE: 0 };
  const harmTotal = Math.max(1, harm.CONFIRMED_HARM + harm.LIKELY_HARM + harm.PROBE);

  return (
    <div className="animate-fade-in space-y-5">
      {/* Runtime & Webhook Settings */}
      <section className="panel rounded-xl p-5 no-print">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-medium text-white">Runtime &amp; webhook settings</h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              {settings?.webhook_url_configured
                ? `Active webhook: ${settings.webhook_url_preview}`
                : "Webhook disabled (strict air-gap mode)"}
            </p>
          </div>
          <span className="text-[11px] text-zinc-500">Hot-reloads within 5s</span>
        </div>

        <form onSubmit={handleSave} className="space-y-3.5">
          <div>
            <label className="mb-1 block text-xs text-zinc-400">
              Alert webhook URL (optional)
            </label>
            <input
              type="text"
              value={webhookInput}
              disabled={isReadOnly}
              onChange={(e) => setWebhookInput(e.target.value)}
              placeholder="https://hooks.example.com/..."
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45"
            />
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Cooldown (s)</label>
              <input
                type="number"
                min={10}
                max={86400}
                disabled={isReadOnly}
                value={cooldownInput}
                onChange={(e) => setCooldownInput(e.target.value)}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white tabular-nums focus:border-zinc-600 focus:outline-none disabled:opacity-45"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Decoy TTL (s)</label>
              <input
                type="number"
                min={60}
                max={86400}
                disabled={isReadOnly}
                value={decoyTtlInput}
                onChange={(e) => setDecoyTtlInput(e.target.value)}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white tabular-nums focus:border-zinc-600 focus:outline-none disabled:opacity-45"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">CB limit / 5m</label>
              <input
                type="number"
                min={1}
                max={100}
                disabled={isReadOnly}
                value={cbLimitInput}
                onChange={(e) => setCbLimitInput(e.target.value)}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white tabular-nums focus:border-zinc-600 focus:outline-none disabled:opacity-45"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Digest interval (h)</label>
              <input
                type="number"
                min={0}
                max={168}
                disabled={isReadOnly}
                value={digestIntervalInput}
                onChange={(e) => setDigestIntervalInput(e.target.value)}
                title="0 disables scheduled executive digest webhooks"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white tabular-nums focus:border-zinc-600 focus:outline-none disabled:opacity-45"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="submit"
              disabled={busy || isReadOnly}
              className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-100 px-3.5 py-2 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-40"
            >
              <Save className="h-3.5 w-3.5" />
              Save settings
            </button>
            <button
              type="button"
              disabled={busy || isReadOnly}
              onClick={async () => {
                setBusy(true);
                try {
                  setTestResult(await onTestWebhook(webhookInput.trim() || undefined));
                } finally {
                  setBusy(false);
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-zinc-500 hover:text-white disabled:opacity-40"
            >
              <Send className="h-3.5 w-3.5" />
              Send test alert
            </button>
          </div>

          {testResult && (
            <p
              className={`text-xs ${
                testResult.ok ? "text-emerald-400" : "text-rose-400"
              }`}
            >
              {testResult.detail}
            </p>
          )}

          <div className="space-y-3 border-t border-zinc-800 pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-medium text-white">SIEM forwarding &amp; Prometheus</h3>
                <p className="mt-0.5 text-[11px] text-zinc-400">
                  {settings?.siem_sink_url_configured
                    ? `Active SIEM sink: ${settings.siem_sink_url_preview} (${(settings.siem_format ?? "jsonl").toUpperCase()})`
                    : "SIEM HTTP sink disabled (air-gap default)"}
                </p>
              </div>
              <code className="rounded border border-zinc-800 bg-zinc-950 px-2 py-0.5 font-mono text-[10px] text-zinc-400">
                GET /metrics
              </code>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
              <input
                type="text"
                value={siemUrlInput}
                disabled={isReadOnly}
                onChange={(e) => setSiemUrlInput(e.target.value)}
                placeholder="https://siem.example.com/ingest"
                aria-label="SIEM sink URL"
                className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-7"
              />
              <select
                value={siemFormatInput}
                disabled={isReadOnly}
                onChange={(e) => setSiemFormatInput(e.target.value as "jsonl" | "cef")}
                aria-label="SIEM format"
                className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-2 font-mono text-xs text-white focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-2"
              >
                <option value="jsonl">JSONL</option>
                <option value="cef">CEF</option>
              </select>
              <button
                type="button"
                disabled={busy || isReadOnly}
                onClick={async () => {
                  setBusy(true);
                  try {
                    setSiemTestResult(
                      await onTestSiem(siemUrlInput.trim() || undefined, siemFormatInput)
                    );
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 transition hover:border-zinc-500 hover:text-white disabled:opacity-40 sm:col-span-3"
              >
                <Send className="h-3.5 w-3.5" />
                Test SIEM
              </button>
            </div>
            {siemTestResult && (
              <p
                className={`text-xs ${
                  siemTestResult.ok ? "text-emerald-400" : "text-rose-400"
                }`}
              >
                {siemTestResult.detail}
              </p>
            )}
            <p className="text-[11px] text-zinc-500">
              Scrape <code className="font-mono text-zinc-400">/metrics</code> with a{" "}
              <code className="font-mono text-zinc-400">viewer</code> API token for Prometheus &amp;
              Grafana (<code className="font-mono text-zinc-400">deploy/grafana-dashboard.json</code>).
            </p>
          </div>
        </form>
      </section>

      {/* Operator Security */}
      <section className="panel rounded-xl p-5 no-print">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-zinc-400" />
            <div>
              <h2 className="text-sm font-medium text-white">Operator security</h2>
              <p className="text-xs text-zinc-400">
                {usingDefaultPw
                  ? "Default admin password is active. Rotate it now."
                  : "Custom PBKDF2-SHA256 admin password hash is active."}
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {usingDefaultPw && (
              <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-medium text-amber-300">
                Default Password
              </span>
            )}
            {confirmRevokeAll ? (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={busy || isReadOnly}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const res = await onRevokeAllSessions();
                      if (!res.ok) setPwResult(res);
                    } finally {
                      setConfirmRevokeAll(false);
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/50 bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-40"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Confirm sign out all
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setConfirmRevokeAll(false)}
                  className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-400 transition hover:text-zinc-200"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                disabled={busy || isReadOnly}
                onClick={() => setConfirmRevokeAll(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-rose-500/45 hover:text-rose-200 disabled:opacity-40"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign out all sessions
              </button>
            )}
          </div>
        </div>

        <form onSubmit={handleRotate} className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
          <input
            type="password"
            value={currentPassword}
            disabled={isReadOnly}
            onChange={(e) => setCurrentPassword(e.target.value)}
            placeholder="Current password"
            autoComplete="current-password"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45"
          />
          <input
            type="password"
            value={newPassword}
            disabled={isReadOnly}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="New password (min 8)"
            autoComplete="new-password"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45"
          />
          <input
            type="password"
            value={confirmPassword}
            disabled={isReadOnly}
            onChange={(e) => setConfirmPassword(e.target.value)}
            placeholder="Confirm new password"
            autoComplete="new-password"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45"
          />
          <button
            type="submit"
            disabled={busy || isReadOnly || !currentPassword || !newPassword || !confirmPassword}
            className="rounded-lg border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-100 transition hover:border-zinc-500 disabled:opacity-40"
          >
            Rotate Password
          </button>
        </form>

        {pwResult && (
          <p className={`mt-2.5 text-xs ${pwResult.ok ? "text-emerald-400" : "text-rose-400"}`}>
            {pwResult.detail}
          </p>
        )}
      </section>

      {/* Scoped API Tokens */}
      <section className="panel space-y-4 rounded-xl p-5 no-print">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Key className="h-4 w-4 text-zinc-400" />
            <div>
              <h2 className="text-sm font-medium text-white">API tokens</h2>
              <p className="text-xs text-zinc-400">
                Named <span className="font-mono">X-API-Key</span> credentials with{" "}
                <span className="font-mono">viewer</span> or{" "}
                <span className="font-mono">admin</span> scope (SHA-256 hashed at rest).
              </p>
            </div>
          </div>
          <span className="font-mono text-[11px] text-zinc-500 tabular-nums">
            {isReadOnly
              ? "Admin only"
              : expiredTokenCount > 0
                ? `${activeTokenCount} active · ${expiredTokenCount} expired`
                : `${activeTokenCount} active`}
          </span>
        </div>

        <form onSubmit={handleCreateToken} className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
          <input
            type="text"
            maxLength={64}
            value={tokenName}
            disabled={isReadOnly}
            onChange={(e) => setTokenName(e.target.value)}
            placeholder="Token name (e.g. siem-reader)"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-white placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-5"
          />
          <select
            value={tokenRole}
            disabled={isReadOnly}
            onChange={(e) => setTokenRole(e.target.value as "viewer" | "admin")}
            aria-label="Token role"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-white focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-3"
          >
            <option value="viewer">viewer (read-only)</option>
            <option value="admin">admin (full access)</option>
          </select>
          <input
            type="number"
            min={1}
            max={365}
            value={tokenExpiryDays}
            disabled={isReadOnly}
            onChange={(e) => setTokenExpiryDays(e.target.value)}
            placeholder="Expiry days (opt.)"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-white placeholder:text-zinc-500 tabular-nums focus:border-zinc-600 focus:outline-none disabled:opacity-45 sm:col-span-2"
          />
          <button
            type="submit"
            disabled={busy || isReadOnly || !tokenName.trim()}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-zinc-100 px-3 py-2 text-xs font-medium text-zinc-950 transition hover:bg-white disabled:opacity-40 sm:col-span-2"
          >
            <Plus className="h-3.5 w-3.5" />
            Create
          </button>
        </form>

        {tokenError && <p className="text-xs text-rose-400">{tokenError}</p>}

        {revealedToken && (
          <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/5 p-3.5">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <p className="text-xs font-medium text-emerald-300">
                  Token created: {revealedToken.name} ({revealedToken.role})
                </p>
                <p className="mt-0.5 text-[11px] text-zinc-400">
                  Copy this secret now — it will not be shown again.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setRevealedToken(null)}
                aria-label="Dismiss token banner"
                className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="mt-2.5 flex items-center gap-2">
              <code className="min-w-0 flex-1 overflow-x-auto rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-emerald-200 select-all">
                {revealedToken.token}
              </code>
              <button
                type="button"
                onClick={() => onCopy(`token:${revealedToken.id}`, revealedToken.token)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-100 hover:border-zinc-500"
              >
                {copiedKey === `token:${revealedToken.id}` ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copy
                  </>
                )}
              </button>
            </div>
          </div>
        )}

        {isReadOnly ? (
          <p className="text-xs text-zinc-500">
            Admin role is required to view or manage scoped API tokens.
          </p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-zinc-800">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-950/70 text-[11px] text-zinc-400">
                <tr>
                  <th className="px-3.5 py-2 font-medium">Name</th>
                  <th className="px-3.5 py-2 font-medium">Prefix</th>
                  <th className="px-3.5 py-2 font-medium">Role</th>
                  <th className="px-3.5 py-2 font-medium">Expires</th>
                  <th className="px-3.5 py-2 font-medium">Last used</th>
                  <th className="px-3.5 py-2 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {apiTokens.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3.5 py-4 text-center text-zinc-500">
                      No named API tokens created yet.
                    </td>
                  </tr>
                ) : (
                  apiTokens.map((tok) => (
                    <tr key={tok.id}>
                      <td className="px-3.5 py-2 font-medium text-zinc-200">{tok.name}</td>
                      <td className="px-3.5 py-2 font-mono text-[11px] text-zinc-400">
                        {tok.prefix}…
                      </td>
                      <td className="px-3.5 py-2">
                        <span
                          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                            tok.role === "admin"
                              ? "border-amber-500/35 bg-amber-500/10 text-amber-300"
                              : "border-zinc-700 bg-zinc-900 text-zinc-300"
                          }`}
                        >
                          {tok.role}
                        </span>
                      </td>
                      <td className="px-3.5 py-2 font-mono text-[11px] text-zinc-400 tabular-nums">
                        {tok.expired ? (
                          <span className="text-rose-400">Expired</span>
                        ) : (
                          formatShortDate(tok.expires_at)
                        )}
                      </td>
                      <td className="px-3.5 py-2 font-mono text-[11px] text-zinc-400 tabular-nums">
                        {formatShortDate(tok.last_used_at)}
                      </td>
                      <td className="px-3.5 py-2 text-right">
                        <button
                          type="button"
                          disabled={busy || isReadOnly}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await onRevokeApiToken(tok.id);
                              if (revealedToken?.id === tok.id) {
                                setRevealedToken(null);
                              }
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="inline-flex items-center gap-1 rounded border border-zinc-800 bg-zinc-950 px-2 py-1 text-[11px] text-zinc-300 transition hover:border-rose-500/45 hover:text-rose-300 disabled:opacity-40"
                        >
                          <Trash2 className="h-3 w-3" />
                          Revoke
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Configuration Backup & Restore */}
      <section className="panel rounded-xl p-5 no-print">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-medium text-white">Configuration backup &amp; restore</h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Export or restore route policies, custom canaries, allowlist, manual blocks, and
              runtime thresholds (excludes webhook secrets and password hashes).
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isReadOnly ? (
              <button
                type="button"
                disabled
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 disabled:opacity-40"
              >
                <Download className="h-3.5 w-3.5" />
                Export Config JSON
              </button>
            ) : (
              <a
                href="/api/config/export"
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-500 hover:text-white"
              >
                <Download className="h-3.5 w-3.5" />
                Export Config JSON
              </a>
            )}
            <input
              ref={fileInputRef}
              type="file"
              accept="application/json,.json"
              className="hidden"
              onChange={async (e: ChangeEvent<HTMLInputElement>) => {
                const file = e.target.files?.[0];
                e.target.value = "";
                if (!file) return;
                setBusy(true);
                try {
                  const text = await file.text();
                  const parsed = JSON.parse(text) as Record<string, unknown>;
                  setImportResult(await onImportConfig(parsed));
                } catch {
                  setImportResult({ ok: false, detail: "Invalid JSON backup file." });
                } finally {
                  setBusy(false);
                }
              }}
            />
            <button
              type="button"
              disabled={busy || isReadOnly}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-500 hover:text-white disabled:opacity-40"
            >
              <Upload className="h-3.5 w-3.5" />
              Import Config JSON
            </button>
          </div>
        </div>
        {importResult && (
          <p
            className={`mt-2.5 text-xs ${
              importResult.ok ? "text-emerald-400" : "text-rose-400"
            }`}
          >
            {importResult.detail}
          </p>
        )}
      </section>

      {/* Executive Report & Maintenance */}
      <section className="panel space-y-5 rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-medium text-white">Executive security report</h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Live summary from telemetry and the persistent incident ledger.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 no-print">
            <button
              disabled={busy || isReadOnly}
              onClick={async () => {
                setBusy(true);
                try {
                  setDigestResult(await onSendDigest(webhookInput.trim() || undefined));
                } finally {
                  setBusy(false);
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-500 hover:text-white disabled:opacity-40"
            >
              <Send className="h-3.5 w-3.5" />
              Send Digest Now
            </button>
            <a
              href="/api/reports/export?format=csv"
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-500 hover:text-white"
            >
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </a>
            <a
              href="/api/reports/export?format=json"
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-500 hover:text-white"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </a>
            <button
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-500 hover:text-white"
            >
              <Printer className="h-3.5 w-3.5" />
              Print / PDF
            </button>
            <button
              disabled={isReadOnly || !health || health.dlq_count === 0}
              onClick={onClearDlq}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:border-amber-500/40 hover:text-amber-200 disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear DLQ ({health?.dlq_count ?? 0})
            </button>
          </div>
        </div>

        {digestResult && (
          <p
            className={`text-xs no-print ${
              digestResult.ok ? "text-emerald-400" : "text-rose-400"
            }`}
          >
            {digestResult.detail}
          </p>
        )}

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          {[
            ["Requests", (report?.metrics.total_logs ?? 0).toLocaleString(), "text-white"],
            ["Noise cut", `${(report?.metrics.noise_cut_pct ?? 0).toFixed(1)}%`, "text-zinc-100"],
            ["403 blocked", String(report?.metrics.blocked_ips ?? 0), "text-rose-400"],
            ["Decoy trapped", String(report?.active_deceptions ?? 0), "text-violet-400"],
            ["Allowlisted", String(report?.allowlist_count ?? 0), "text-emerald-400"],
          ].map(([label, val, cls]) => (
            <div
              key={label}
              className="rounded-lg border border-zinc-800 bg-zinc-950/60 px-3.5 py-3"
            >
              <p className="text-[11px] text-zinc-500">{label}</p>
              <p className={`mt-1 font-mono text-lg font-semibold tabular-nums ${cls}`}>
                {val}
              </p>
            </div>
          ))}
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] text-zinc-400">
            <span>Harm severity distribution</span>
            <span className="font-mono tabular-nums">
              Confirmed {harm.CONFIRMED_HARM} · Likely {harm.LIKELY_HARM} · Probe {harm.PROBE}
            </span>
          </div>
          <div className="flex h-2 w-full overflow-hidden rounded-full bg-zinc-800">
            <div
              className="bg-rose-500"
              style={{ width: `${(harm.CONFIRMED_HARM / harmTotal) * 100}%` }}
            />
            <div
              className="bg-amber-400"
              style={{ width: `${(harm.LIKELY_HARM / harmTotal) * 100}%` }}
            />
            <div
              className="bg-zinc-500"
              style={{ width: `${(harm.PROBE / harmTotal) * 100}%` }}
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div>
            <p className="mb-2 text-xs font-medium text-zinc-400">Top attack tactics</p>
            <div className="overflow-hidden rounded-lg border border-zinc-800">
              <table className="w-full text-left text-xs">
                <tbody className="divide-y divide-zinc-800/70">
                  {(report?.top_mitre ?? []).length === 0 ? (
                    <tr>
                      <td className="px-3.5 py-4 text-center text-zinc-500">No alerts yet</td>
                    </tr>
                  ) : (
                    (report?.top_mitre ?? []).map((item) => (
                      <tr key={item.id}>
                        <td className="px-3.5 py-2 text-zinc-200">
                          <code className="mr-2 font-mono text-[11px] text-zinc-400">
                            {item.id}
                          </code>
                          {mitreLabel(item.id)}
                        </td>
                        <td className="px-3.5 py-2 text-right font-mono font-medium text-white tabular-nums">
                          {item.count}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div>
            <p className="mb-2 text-xs font-medium text-zinc-400">Top source IPs</p>
            <div className="overflow-hidden rounded-lg border border-zinc-800">
              <table className="w-full text-left text-xs">
                <tbody className="divide-y divide-zinc-800/70">
                  {(report?.top_ips ?? []).length === 0 ? (
                    <tr>
                      <td className="px-3.5 py-4 text-center text-zinc-500">No alerts yet</td>
                    </tr>
                  ) : (
                    (report?.top_ips ?? []).map((item) => (
                      <tr key={item.ip}>
                        <td className="px-3.5 py-2 font-mono text-zinc-200">{item.ip}</td>
                        <td className="px-3.5 py-2 text-right font-mono font-medium text-white tabular-nums">
                          {item.count}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
