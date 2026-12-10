import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  Copy,
  Download,
  ExternalLink,
  LogIn,
  Moon,
  RefreshCw,
  Server,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { LanguageSelector } from "../components/LanguageSelector";
import { useI18n } from "../i18n";
import {
  ApiError,
  type ClientReleaseAsset,
  fetchPublicClientReleases,
} from "../lib/api";
import { useAuthStore } from "../store/auth";

type PlatformTab = "all" | "windows" | "macos" | "linux" | "android";

function detectClientPlatform(): { platform: Exclude<PlatformTab, "all">; arch: "aarch64" | "x86_64" } {
  if (typeof navigator === "undefined") {
    return { platform: "windows", arch: "x86_64" };
  }
  const ua = navigator.userAgent.toLowerCase();
  const navWithUaData = navigator as Navigator & {
    userAgentData?: { platform?: string; architecture?: string };
  };
  const uaPlatform = (navWithUaData.userAgentData?.platform ?? "").toLowerCase();
  const uaArch = (navWithUaData.userAgentData?.architecture ?? "").toLowerCase();

  const isArm =
    uaArch.includes("arm") ||
    ua.includes("arm64") ||
    ua.includes("aarch64");

  if (ua.includes("android") || uaPlatform.includes("android")) {
    return { platform: "android", arch: "aarch64" };
  }
  if (ua.includes("mac") || uaPlatform.includes("mac")) {
    return { platform: "macos", arch: isArm ? "aarch64" : "x86_64" };
  }
  if (ua.includes("win") || uaPlatform.includes("win")) {
    return { platform: "windows", arch: isArm ? "aarch64" : "x86_64" };
  }
  if (ua.includes("linux") || uaPlatform.includes("linux")) {
    return { platform: "linux", arch: isArm ? "aarch64" : "x86_64" };
  }
  return { platform: "windows", arch: "x86_64" };
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "—";
  const mib = bytes / (1024 * 1024);
  if (mib >= 1) return `${mib.toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function pickRecommendedAsset(
  assets: ClientReleaseAsset[],
  detected: { platform: Exclude<PlatformTab, "all">; arch: "aarch64" | "x86_64" },
): ClientReleaseAsset | null {
  const byPlatform = assets.filter((a) => a.platform === detected.platform);
  if (byPlatform.length === 0) return assets[0] ?? null;

  const formatRank = (fmt: string): number => {
    switch (fmt.toLowerCase()) {
      case "exe":
      case "dmg":
      case "deb":
      case "apk":
        return 0;
      case "msi":
      case "rpm":
        return 1;
      default:
        return 2;
    }
  };

  const sorted = [...byPlatform].sort((a, b) => {
    const aArchScore =
      a.arch === detected.arch ? 0 : a.arch === "universal" ? 1 : 2;
    const bArchScore =
      b.arch === detected.arch ? 0 : b.arch === "universal" ? 1 : 2;
    if (aArchScore !== bArchScore) return aArchScore - bArchScore;
    return formatRank(a.format) - formatRank(b.format);
  });
  return sorted[0] ?? null;
}

export default function DownloadsView({
  requestedVersion,
  navigate,
}: {
  requestedVersion?: string;
  navigate: (path: string) => void;
}) {
  const { t } = useI18n();
  const theme = useAuthStore((s) => s.theme);
  const toggleTheme = useAuthStore((s) => s.toggleTheme);
  const accessToken = useAuthStore((s) => s.accessToken);
  const [activeTab, setActiveTab] = useState<PlatformTab>("all");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const detected = useMemo(() => detectClientPlatform(), []);

  const query = useQuery({
    queryKey: ["public-client-releases", requestedVersion ?? "latest"],
    queryFn: () => fetchPublicClientReleases(requestedVersion),
    staleTime: 30_000,
  });

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 2000);
    } catch {
      // ignore clipboard errors
    }
  };

  const data = query.data;
  const manifest = data?.manifest ?? null;
  const assets = manifest?.assets ?? [];
  const recommended = useMemo(
    () => pickRecommendedAsset(assets, detected),
    [assets, detected],
  );
  const filteredAssets = useMemo(
    () =>
      activeTab === "all"
        ? assets
        : assets.filter((a) => a.platform === activeTab),
    [assets, activeTab],
  );

  const availablePlatforms = useMemo(() => {
    const set = new Set(assets.map((a) => a.platform));
    const tabs: PlatformTab[] = ["all"];
    for (const p of ["windows", "macos", "linux", "android"] as const) {
      if (set.has(p)) tabs.push(p);
    }
    return tabs;
  }, [assets]);

  const content = (
    <div className="mx-auto max-w-4xl space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <Download className="h-5 w-5 text-amber-500" />
            {t("downloads.title")}
          </h1>
          <p className="cinder-muted mt-0.5 text-xs">{t("downloads.subtitle")}</p>
        </div>
        {manifest && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 font-mono font-semibold text-amber-600 dark:text-amber-300">
              v{manifest.version}
            </span>
            {manifest.sha256sums_url && (
              <a
                href={manifest.sha256sums_url}
                target="_blank"
                rel="noopener noreferrer"
                className="cinder-elevated inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] hover:border-amber-500/50"
              >
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
                SHA256SUMS
              </a>
            )}
            {manifest.release_notes_url && (
              <a
                href={manifest.release_notes_url}
                target="_blank"
                rel="noopener noreferrer"
                className="cinder-elevated inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] hover:border-amber-500/50"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                {t("downloads.releaseNotes")}
              </a>
            )}
          </div>
        )}
      </div>

      {data?.min_client_version && (
        <div className="flex items-center gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-700 dark:text-amber-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>
            {t("downloads.minVersionNotice", {
              version: data.min_client_version,
            })}
          </span>
        </div>
      )}

      {query.isLoading ? (
        <div className="cinder-surface cinder-muted rounded-xl p-10 text-center text-xs">
          {t("downloads.loading")}
        </div>
      ) : query.isError ? (
        <div
          role="alert"
          className="cinder-surface flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 p-5 text-xs text-rose-600 dark:text-rose-300"
        >
          <span>
            {query.error instanceof ApiError
              ? query.error.message
              : t("common.networkError")}
          </span>
          <button
            type="button"
            onClick={() => void query.refetch()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 font-medium hover:bg-rose-500/20"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t("common.retry")}
          </button>
        </div>
      ) : !data?.mirror_base_url ? (
        <div className="cinder-surface space-y-3 rounded-xl p-8 text-center">
          <p className="text-sm font-medium">{t("downloads.notConfiguredTitle")}</p>
          <p className="cinder-muted mx-auto max-w-md text-xs">
            {t("downloads.notConfiguredDesc")}
          </p>
          {accessToken && (
            <button
              type="button"
              onClick={() => navigate("/settings")}
              className="mt-2 inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400"
            >
              {t("downloads.openSettings")}
            </button>
          )}
        </div>
      ) : !manifest || assets.length === 0 ? (
        <div className="cinder-surface space-y-3 rounded-xl border border-amber-500/30 p-6">
          <div className="flex items-center gap-2 text-sm font-medium text-amber-600 dark:text-amber-300">
            <AlertTriangle className="h-4 w-4" />
            <span>{t("downloads.manifestUnavailableTitle")}</span>
          </div>
          <p className="cinder-muted text-xs">
            {t("downloads.manifestUnavailableDesc")}
          </p>
          {data.manifest_error && (
            <p className="cinder-elevated rounded-lg p-2.5 font-mono text-[11px] text-rose-600 dark:text-rose-300">
              {data.manifest_error}
            </p>
          )}
        </div>
      ) : (
        <>
          {/* Recommended Installer Highlight */}
          {recommended && (
            <div className="cinder-surface rounded-xl border border-amber-500/40 p-5">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-amber-600 dark:text-amber-300">
                    {t("downloads.recommendedBadge")}
                  </div>
                  <div className="font-mono text-sm font-semibold">
                    {recommended.filename}
                  </div>
                  <div className="cinder-muted flex flex-wrap items-center gap-2 text-[11px]">
                    <span className="uppercase">{recommended.platform}</span>
                    <span>•</span>
                    <span>{recommended.arch}</span>
                    <span>•</span>
                    <span className="uppercase">{recommended.format}</span>
                    <span>•</span>
                    <span>{formatBytes(recommended.size)}</span>
                  </div>
                </div>
                <a
                  href={recommended.url}
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-2 rounded-lg bg-amber-500 px-4 py-2.5 text-xs font-semibold text-slate-950 shadow-sm hover:bg-amber-400"
                >
                  <Download className="h-4 w-4" />
                  {t("downloads.downloadNow")}
                </a>
              </div>
              {recommended.sha256 && (
                <div className="cinder-elevated mt-3 flex items-center justify-between gap-2 rounded-lg px-3 py-2 text-[11px]">
                  <span className="cinder-muted truncate font-mono">
                    SHA-256: {recommended.sha256}
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyText("rec-sha", recommended.sha256)}
                    className="inline-flex shrink-0 items-center gap-1 rounded px-2 py-0.5 text-[11px] hover:bg-amber-500/10"
                  >
                    {copiedKey === "rec-sha" ? (
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copiedKey === "rec-sha" ? t("common.copied") : t("common.copy")}
                  </button>
                </div>
              )}
            </div>
          )}

          {/* All Installers Table */}
          <div className="cinder-surface space-y-4 rounded-xl p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">{t("downloads.allPackages")}</h2>
              <div className="flex flex-wrap gap-1">
                {availablePlatforms.map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setActiveTab(tab)}
                    className={`rounded-lg px-2.5 py-1 text-xs font-medium capitalize transition ${
                      activeTab === tab
                        ? "bg-amber-500 text-slate-950"
                        : "cinder-elevated cinder-muted hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {tab === "all" ? t("downloads.tabAll") : tab}
                  </button>
                ))}
              </div>
            </div>

            <div className="divide-y divide-[var(--border-subtle)]">
              {filteredAssets.map((asset) => {
                const shaKey = `sha-${asset.filename}`;
                return (
                  <div
                    key={asset.filename}
                    className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-mono text-xs font-medium">
                          {asset.filename}
                        </span>
                        <span className="cinder-elevated rounded px-1.5 py-0.5 text-[10px] uppercase">
                          {asset.platform}
                        </span>
                        <span className="cinder-elevated rounded px-1.5 py-0.5 font-mono text-[10px]">
                          {asset.arch}
                        </span>
                        <span className="cinder-muted text-[11px]">
                          {formatBytes(asset.size)}
                        </span>
                      </div>
                      {asset.sha256 && (
                        <div className="cinder-muted flex items-center gap-2 font-mono text-[10px]">
                          <span className="truncate">
                            SHA-256: {asset.sha256}
                          </span>
                          <button
                            type="button"
                            onClick={() => void copyText(shaKey, asset.sha256)}
                            className="inline-flex shrink-0 items-center gap-0.5 hover:text-amber-500"
                            title={t("common.copy")}
                          >
                            {copiedKey === shaKey ? (
                              <Check className="h-3 w-3 text-emerald-500" />
                            ) : (
                              <Copy className="h-3 w-3" />
                            )}
                          </button>
                        </div>
                      )}
                    </div>
                    <a
                      href={asset.url}
                      rel="noopener noreferrer"
                      className="cinder-elevated inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/60 hover:text-amber-500"
                    >
                      <Download className="h-3.5 w-3.5" />
                      {t("downloads.downloadBtn")}
                    </a>
                  </div>
                );
              })}
            </div>
          </div>
        </>
      )}

      {/* Server Connection Parameters Card */}
      {data?.server && (data.server.id_server || data.server.api_server) && (
        <div className="cinder-surface space-y-3 rounded-xl p-5">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Server className="h-4 w-4 text-amber-500" />
            <span>{t("downloads.serverInfoTitle")}</span>
          </div>
          <p className="cinder-muted text-xs">{t("downloads.serverInfoDesc")}</p>
          <div className="grid gap-3 sm:grid-cols-3">
            {data.server.id_server && (
              <div className="cinder-elevated rounded-lg p-3">
                <div className="cinder-muted text-[11px]">ID / Relay Server</div>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-xs font-medium">
                    {data.server.id_server}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      void copyText("srv-id", data.server.id_server ?? "")
                    }
                    className="cinder-muted hover:text-amber-500"
                  >
                    {copiedKey === "srv-id" ? (
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>
              </div>
            )}
            {data.server.api_server && (
              <div className="cinder-elevated rounded-lg p-3 sm:col-span-2">
                <div className="cinder-muted text-[11px]">API Server</div>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-xs font-medium">
                    {data.server.api_server}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      void copyText("srv-api", data.server.api_server ?? "")
                    }
                    className="cinder-muted hover:text-amber-500"
                  >
                    {copiedKey === "srv-api" ? (
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );

  return (
    <div className="min-h-screen px-4 py-6 sm:px-6">
      <header className="mx-auto mb-6 flex max-w-4xl items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <img
            src="/logo-128.png"
            alt="CinderDesk"
            className="h-8 w-8 rounded-lg"
          />
          <span className="text-sm font-semibold tracking-tight">
            CinderDesk
          </span>
        </div>
        <div className="flex items-center gap-2">
          <LanguageSelector />
          <button
            type="button"
            onClick={toggleTheme}
            className="cinder-elevated rounded-lg p-2"
            aria-label={t("nav.toggleTheme")}
          >
            {theme === "dark" ? (
              <Sun className="h-4 w-4" />
            ) : (
              <Moon className="h-4 w-4" />
            )}
          </button>
          <button
            type="button"
            onClick={() => navigate(accessToken ? "/overview" : "/login")}
            className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/60"
          >
            {accessToken ? (
              <ArrowLeft className="h-3.5 w-3.5" />
            ) : (
              <LogIn className="h-3.5 w-3.5" />
            )}
            {accessToken ? t("downloads.backToConsole") : t("downloads.signIn")}
          </button>
        </div>
      </header>
      <main>{content}</main>
    </div>
  );
}
