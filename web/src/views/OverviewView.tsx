import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BookUser,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Database,
  FileSearch,
  Laptop,
  Layers,
  Monitor,
  Radio,
  RefreshCw,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Users,
  Wifi,
  XCircle,
  Zap,
} from "lucide-react";
import {
  type AdminDevice,
  ApiError,
  adminApi,
} from "../lib/api";
import {
  type ConnectionSessionRecord,
  type TransportMode,
  aggregateConnAuditsToSessions,
  computeSessionStats,
} from "../lib/connectionSessions";
import {
  copyToClipboard,
  formatBytes,
  formatDurationMs,
  formatHostPort,
  formatRelativeTime,
  formatRelayEndpoint,
} from "../lib/format";
import {
  type HourlyActivityBucket,
  type PlatformCategory,
  computeHourlySessionBuckets,
  computeOnlineRatePct,
  computePlatformBreakdown,
  formatUptime,
  selectQuickConnectDevices,
} from "../lib/overviewMetrics";
import { AdmissionBadge, StreamFreshnessPill } from "../components/StatusBadges";
import { type TranslationKey, useI18n } from "../i18n";
import { useAuthStore } from "../store/auth";
import { useFleetUiStore } from "../store/fleetUi";
import { usePresenceStore } from "../store/presence";

const OVERVIEW_DEVICE_SAMPLE_SIZE = 500;
const OVERVIEW_AUDIT_SAMPLE_SIZE = 120;

type ActivityTab = "sessions" | "connections" | "security";

function platformLabelKey(cat: PlatformCategory): TranslationKey {
  switch (cat) {
    case "windows":
      return "overview.platformWindows";
    case "macos":
      return "overview.platformMacos";
    case "linux":
      return "overview.platformLinux";
    case "android":
      return "overview.platformAndroid";
    case "ios":
      return "overview.platformIos";
    default:
      return "overview.platformOther";
  }
}

function platformBarClass(cat: PlatformCategory): string {
  switch (cat) {
    case "windows":
      return "bg-sky-500";
    case "macos":
      return "bg-amber-500";
    case "linux":
      return "bg-emerald-500";
    case "android":
      return "bg-lime-500";
    case "ios":
      return "bg-violet-500";
    default:
      return "bg-slate-400";
  }
}

function transportBadgeClass(mode: TransportMode, status: ConnectionSessionRecord["status"]): string {
  if (status === "failed") {
    return "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300";
  }
  switch (mode) {
    case "p2p":
    case "udp_direct":
    case "lan_direct":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "webrtc":
      return "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300";
    case "tcp_direct":
      return "border-teal-500/30 bg-teal-500/10 text-teal-700 dark:text-teal-300";
    case "relay":
      return "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    default:
      return "border-slate-400/30 bg-slate-500/10 text-slate-600 dark:text-slate-300";
  }
}

function transportLabelKey(mode: TransportMode): TranslationKey {
  switch (mode) {
    case "p2p":
      return "audits.transportDirectP2P";
    case "webrtc":
      return "audits.transportWebrtc";
    case "udp_direct":
      return "audits.transportUdp";
    case "tcp_direct":
      return "audits.transportTcp";
    case "lan_direct":
      return "audits.transportLan";
    case "relay":
      return "audits.transportRelay";
    default:
      return "common.unknown";
  }
}

function ActivitySparkChart({
  buckets,
}: {
  buckets: readonly HourlyActivityBucket[];
}) {
  const { t } = useI18n();
  const maxVal = Math.max(1, ...buckets.map((b) => b.total));
  const chartHeight = 88;
  const barWidth = 10;
  const gap = 4;
  const width = buckets.length * (barWidth + gap) - gap;

  return (
    <div>
      <svg
        viewBox={`0 0 ${width} ${chartHeight}`}
        className="h-24 w-full overflow-visible"
        role="img"
        aria-label={t("overview.activityTitle")}
        preserveAspectRatio="none"
      >
        {/* Subtle horizontal baseline & midpoint grid */}
        <line
          x1={0}
          y1={chartHeight - 1}
          x2={width}
          y2={chartHeight - 1}
          stroke="currentColor"
          className="text-[var(--border-hairline)]"
          strokeWidth={1}
        />
        <line
          x1={0}
          y1={Math.round(chartHeight / 2)}
          x2={width}
          y2={Math.round(chartHeight / 2)}
          stroke="currentColor"
          className="text-[var(--border-hairline)] opacity-50"
          strokeDasharray="2 3"
          strokeWidth={1}
        />

        {buckets.map((b, idx) => {
          const x = idx * (barWidth + gap);
          if (b.total === 0) {
            return (
              <rect
                key={b.startMs}
                x={x}
                y={chartHeight - 3}
                width={barWidth}
                height={2}
                rx={1}
                className="fill-slate-400/25 dark:fill-slate-500/25"
              >
                <title>{`${b.label}: 0`}</title>
              </rect>
            );
          }

          const totalH = Math.max(4, Math.round((b.total / maxVal) * (chartHeight - 6)));
          let cursorY = chartHeight - 1;
          const segments: Array<{ count: number; cls: string }> = [
            { count: b.direct, cls: "fill-emerald-500" },
            { count: b.relay, cls: "fill-amber-500" },
            { count: b.other, cls: "fill-slate-400" },
            { count: b.failed, cls: "fill-rose-500" },
          ];

          return (
            <g key={b.startMs}>
              <title>
                {`${b.label}: ${b.total} (${t("overview.legendDirect")} ${b.direct}, ${t("overview.legendRelay")} ${b.relay}, ${t("overview.legendFailed")} ${b.failed})`}
              </title>
              {segments.map((seg, sIdx) => {
                if (seg.count <= 0) return null;
                const segH = Math.max(2, Math.round((seg.count / b.total) * totalH));
                const y = Math.max(2, cursorY - segH);
                const actualH = Math.max(1, cursorY - y);
                cursorY = y;
                return (
                  <rect
                    key={sIdx}
                    x={x}
                    y={y}
                    width={barWidth}
                    height={actualH}
                    rx={1.5}
                    className={seg.cls}
                  />
                );
              })}
            </g>
          );
        })}
      </svg>
      <div className="cinder-muted mt-1.5 flex items-center justify-between text-[10px]">
        <span>{t("overview.axis24hAgo")}</span>
        <span>{t("overview.axis12hAgo")}</span>
        <span>{t("overview.axisNow")}</span>
      </div>
    </div>
  );
}

function CopyChip({ label, value }: { label: string; value: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  return (
    <button
      type="button"
      onClick={() => {
        void copyToClipboard(value).then((ok) => {
          if (ok) {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1500);
          }
        });
      }}
      className="cinder-elevated inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors hover:border-amber-500/40"
      title={value}
    >
      {copied ? (
        <>
          <Check className="h-3 w-3 text-emerald-500" />
          <span>{t("common.copied")}</span>
        </>
      ) : (
        <>
          <Copy className="cinder-muted h-3 w-3" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}

export default function OverviewView({
  navigate,
  onSelectDevice,
  onConnectBrowser,
}: {
  navigate: (path: string) => void;
  onSelectDevice: (peerId: string) => void;
  onConnectBrowser: (peerId: string) => void;
}) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const userId = user?.id ?? "anon";
  const isAdmin = user?.role === "admin";
  const canOperate = user?.role === "admin" || user?.role === "operator";

  const sseFreshness = usePresenceStore((s) => s.freshness);
  const presenceOnlineCount = usePresenceStore((s) => s.onlineCount);
  const presenceRevision = usePresenceStore((s) => s.revision);

  const [activityTab, setActivityTab] = useState<ActivityTab>("sessions");
  const [actionError, setActionError] = useState<string | null>(null);
  const [pendingBusyPeerId, setPendingBusyPeerId] = useState<string | null>(
    null,
  );

  // Core Overview metrics
  const overviewQuery = useQuery({
    queryKey: ["overview", userId],
    queryFn: () => adminApi.overview(),
    staleTime: 15_000,
    refetchInterval: sseFreshness === "live" ? 30_000 : 15_000,
  });

  // Server topology & client setup info
  const setupQuery = useQuery({
    queryKey: ["setup", userId],
    queryFn: () => adminApi.setup(),
    staleTime: 60_000,
  });

  // Accessible devices sample for platform breakdown & online quick-connect
  const devicesSampleQuery = useQuery({
    queryKey: ["overview-devices", userId],
    queryFn: () =>
      adminApi.listDevices({
        current: 1,
        pageSize: OVERVIEW_DEVICE_SAMPLE_SIZE,
      }),
    staleTime: 30_000,
    refetchInterval: sseFreshness === "live" ? 60_000 : 30_000,
  });

  const pendingTotal = overviewQuery.data?.devices.pending ?? 0;

  // Pending devices queue for inline operator/admin triage
  const pendingDevicesQuery = useQuery({
    queryKey: ["overview-pending", userId],
    queryFn: () =>
      adminApi.listDevices({ status: "pending", current: 1, pageSize: 5 }),
    enabled: canOperate && pendingTotal > 0,
    staleTime: 15_000,
  });

  // Active live relay sessions (admin/operator)
  const sessionsQuery = useQuery({
    queryKey: ["sessions", userId],
    queryFn: () => adminApi.listSessions(),
    enabled: canOperate,
    refetchInterval: 10_000,
  });

  // Recent connection audits for 24h chart & transport mix (admin/operator)
  const recentConnsQuery = useQuery({
    queryKey: ["overview-conn-audits", userId],
    queryFn: () =>
      adminApi.queryConnAudits({
        pageSize: OVERVIEW_AUDIT_SAMPLE_SIZE,
      }),
    enabled: canOperate,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });

  // Recent security audits (admin/operator)
  const securityAuditsQuery = useQuery({
    queryKey: ["overview-security-audits", userId],
    queryFn: () => adminApi.listSecurityAudits(8),
    enabled: canOperate,
    staleTime: 30_000,
  });

  // System settings posture (admin only)
  const settingsQuery = useQuery({
    queryKey: ["settings", userId],
    queryFn: () => adminApi.getSettings(),
    enabled: isAdmin,
    staleTime: 60_000,
  });

  // Personal & shared address books summary (regular user)
  const personalAbQuery = useQuery({
    queryKey: ["overview-personal-ab", userId],
    queryFn: () => adminApi.personalAb(1, 5),
    enabled: !canOperate,
    staleTime: 30_000,
  });

  const sharedAbsQuery = useQuery({
    queryKey: ["overview-shared-abs", userId],
    queryFn: () => adminApi.listSharedAbs(),
    enabled: !canOperate,
    staleTime: 30_000,
  });

  const quickStatusMut = useMutation({
    mutationFn: ({
      device,
      nextStatus,
    }: {
      device: AdminDevice;
      nextStatus: "approved" | "blocked";
    }) =>
      adminApi.updateDevice(device.peer_id, {
        status: nextStatus,
        expected_device_id: device.id,
        expected_binding_version: device.binding_version,
      }),
    onMutate: ({ device }) => {
      setPendingBusyPeerId(device.peer_id);
      setActionError(null);
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["overview", userId] });
      void queryClient.invalidateQueries({
        queryKey: ["overview-pending", userId],
      });
      void queryClient.invalidateQueries({
        queryKey: ["overview-devices", userId],
      });
      void queryClient.invalidateQueries({ queryKey: ["devices", userId] });
    },
    onError: (err) => {
      const msg =
        err instanceof ApiError
          ? err.message
          : err instanceof Error
            ? err.message
            : t("common.unexpectedError");
      setActionError(t("overview.actionFailed", { msg }));
    },
    onSettled: () => {
      setPendingBusyPeerId(null);
    },
  });

  const ov = overviewQuery.data;
  const totalDevices = ov?.devices.total ?? devicesSampleQuery.data?.total ?? 0;
  const approvedDevices = ov?.devices.approved ?? 0;
  const blockedDevices = ov?.devices.blocked ?? 0;
  const onlineCount =
    sseFreshness === "live"
      ? presenceOnlineCount
      : (ov?.online_devices ?? presenceOnlineCount);
  const onlineRatePct = computeOnlineRatePct(onlineCount, totalDevices);

  const liveSessions = sessionsQuery.data?.data ?? [];
  const activeSessionsCount =
    sessionsQuery.data?.total ?? ov?.active_sessions ?? 0;
  const activeRelayTx =
    liveSessions.length > 0
      ? liveSessions.reduce((acc, s) => acc + s.bytes_tx, 0)
      : (ov?.active_relay_bytes_tx ?? 0);
  const activeRelayRx =
    liveSessions.length > 0
      ? liveSessions.reduce((acc, s) => acc + s.bytes_rx, 0)
      : (ov?.active_relay_bytes_rx ?? 0);

  const recentSessions = useMemo(
    () => aggregateConnAuditsToSessions(recentConnsQuery.data?.data ?? []),
    [recentConnsQuery.data],
  );
  const sessionStats = useMemo(
    () => computeSessionStats(recentSessions),
    [recentSessions],
  );
  const hourlyBuckets = useMemo(
    () => computeHourlySessionBuckets(recentSessions),
    [recentSessions],
  );
  const visibleRecentConnections = useMemo(
    () =>
      recentSessions
        .filter((s) => s.recordOrigin !== "unattributed_relay")
        .slice(0, 6),
    [recentSessions],
  );

  const sampleDevices = useMemo(
    () => devicesSampleQuery.data?.data ?? [],
    [devicesSampleQuery.data],
  );
  const platformBuckets = useMemo(
    () => computePlatformBreakdown(sampleDevices),
    [sampleDevices],
  );

  const quickConnectDevices = useMemo(() => {
    const byPeerId =
      presenceRevision < 0 ? {} : usePresenceStore.getState().byPeerId;
    return selectQuickConnectDevices(sampleDevices, byPeerId, sseFreshness, 6);
  }, [sampleDevices, sseFreshness, presenceRevision]);

  const jumpToFleet = (opts?: {
    onlineFilter?: "all" | "online" | "offline";
    statusFilter?: "" | "approved" | "pending" | "blocked";
  }) => {
    const fleetUi = useFleetUiStore.getState();
    fleetUi.setSearch("");
    fleetUi.setOnlineFilter(opts?.onlineFilter ?? "all");
    fleetUi.setStatusFilter(opts?.statusFilter ?? "");
    navigate("/devices");
  };

  const handleRefreshAll = () => {
    void overviewQuery.refetch();
    void setupQuery.refetch();
    void devicesSampleQuery.refetch();
    if (canOperate) {
      void sessionsQuery.refetch();
      void recentConnsQuery.refetch();
      void securityAuditsQuery.refetch();
      if (pendingTotal > 0) {
        void pendingDevicesQuery.refetch();
      }
    } else {
      void personalAbQuery.refetch();
      void sharedAbsQuery.refetch();
    }
    if (isAdmin) {
      void settingsQuery.refetch();
    }
  };

  const isRefreshing =
    overviewQuery.isFetching ||
    devicesSampleQuery.isFetching ||
    sessionsQuery.isFetching ||
    recentConnsQuery.isFetching;

  // Derived setup/topology display values
  const setup = setupQuery.data;
  const host = setup?.public_host || window.location.hostname;
  const idServerValue = setup
    ? formatHostPort(host, setup.rendezvous_port, 21116)
    : host;
  const relayServerValue = setup
    ? formatRelayEndpoint(setup.relay_servers[0], host, setup.relay_port, 21117)
    : host;
  const stunMode = setup?.stun_mode ?? "builtin";
  const stunModeLabel =
    stunMode === "builtin"
      ? t("setup.stunModeBuiltin")
      : stunMode === "custom"
        ? t("setup.stunModeCustom")
        : t("setup.stunModeDisabled");

  const policyMode = settingsQuery.data?.["admission.policy_mode"];
  const policyModeLabel =
    policyMode === "open"
      ? t("fleet.policyOpen")
      : policyMode === "authenticated_only"
        ? t("fleet.policyAuth")
        : policyMode === "strict_acl"
          ? t("fleet.policyStrict")
          : "—";

  const defaultDevStatus =
    settingsQuery.data?.["admission.default_device_status"];
  const defaultDevStatusLabel =
    defaultDevStatus === "approved"
      ? t("fleet.autoApprove")
      : defaultDevStatus === "pending"
        ? t("fleet.pendingApproval")
        : "—";

  const personalPeersTotal = personalAbQuery.data?.total ?? 0;
  const sharedBooks = sharedAbsQuery.data?.data ?? [];
  const sharedPeersTotal = sharedBooks.reduce((acc, b) => acc + b.peer_count, 0);

  const approvedPct =
    totalDevices > 0 ? Math.round((approvedDevices / totalDevices) * 100) : 0;
  const pendingPct =
    totalDevices > 0 ? Math.round((pendingTotal / totalDevices) * 100) : 0;
  const blockedPct =
    totalDevices > 0 ? Math.round((blockedDevices / totalDevices) * 100) : 0;

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-semibold tracking-tight">
              {t("overview.title")}
            </h1>
            {ov?.server_version && (
              <span className="cinder-elevated cinder-muted rounded-md px-2 py-0.5 font-mono text-[11px] font-medium">
                v{ov.server_version}
              </span>
            )}
            {ov?.uptime_secs !== undefined && (
              <span className="cinder-elevated cinder-muted inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium">
                <Clock className="h-3 w-3" />
                {t("overview.uptime", {
                  duration: formatUptime(ov.uptime_secs),
                })}
              </span>
            )}
          </div>
          <p className="cinder-muted mt-0.5 text-xs">
            {t("overview.subtitle")}
          </p>
        </div>

        <button
          type="button"
          onClick={handleRefreshAll}
          className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/40"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${isRefreshing ? "animate-spin" : ""}`}
          />
          {t("common.refresh")}
        </button>
      </div>

      {/* Load error */}
      {overviewQuery.isError && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-600 dark:text-rose-300"
        >
          <span>
            {t("overview.loadError", {
              msg:
                overviewQuery.error instanceof Error
                  ? overviewQuery.error.message
                  : t("common.networkError"),
            })}
          </span>
          <button
            type="button"
            onClick={() => void overviewQuery.refetch()}
            className="rounded-md bg-rose-600 px-2.5 py-1 font-medium text-white hover:bg-rose-500"
          >
            {t("common.retry")}
          </button>
        </div>
      )}

      {/* Pending devices attention banner (Admin / Operator) */}
      {canOperate && pendingTotal > 0 && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200"
        >
          <div className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-500" />
            <span>{t("overview.pendingBanner", { count: pendingTotal })}</span>
          </div>
          <button
            type="button"
            onClick={() => jumpToFleet({ statusFilter: "pending" })}
            className="inline-flex items-center gap-1 rounded-lg bg-amber-500 px-3 py-1 text-xs font-semibold text-slate-950 transition-colors hover:bg-amber-400"
          >
            <span>{t("overview.reviewPending")}</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Top KPI Row */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {/* KPI 1: Online Fleet */}
        <button
          type="button"
          onClick={() => jumpToFleet({ onlineFilter: "online" })}
          className="cinder-surface group rounded-xl p-4 text-left transition-colors hover:border-amber-500/40"
        >
          <div className="flex items-center justify-between">
            <span className="cinder-muted text-xs font-medium">
              {t("overview.kpiOnlineFleet")}
            </span>
            <Wifi className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-1.5 tabular-nums">
            <span className="text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
              {onlineCount}
            </span>
            <span className="cinder-muted text-sm">/ {totalDevices}</span>
          </div>
          <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-black/5 dark:bg-white/10">
            <div
              className="h-full rounded-full bg-emerald-500 transition-all"
              style={{ width: `${onlineRatePct ?? 0}%` }}
            />
          </div>
          <div className="cinder-muted mt-1.5 text-[11px]">
            {onlineRatePct !== null
              ? t("overview.kpiOnlineRate", { pct: onlineRatePct })
              : t("overview.kpiNoDevices")}
          </div>
        </button>

        {/* KPI 2: Active Relay Sessions (Op/Admin) or Approved Devices (User) */}
        {canOperate ? (
          <button
            type="button"
            onClick={() => navigate("/sessions")}
            className="cinder-surface group rounded-xl p-4 text-left transition-colors hover:border-amber-500/40"
          >
            <div className="flex items-center justify-between">
              <span className="cinder-muted text-xs font-medium">
                {t("overview.kpiActiveSessions")}
              </span>
              <Activity className="h-4 w-4 text-amber-500" />
            </div>
            <div className="mt-2 text-2xl font-semibold text-amber-600 tabular-nums dark:text-amber-400">
              {activeSessionsCount}
            </div>
            <div className="cinder-muted mt-3 truncate font-mono text-[11px]">
              {activeSessionsCount > 0
                ? t("overview.kpiRelayThroughput", {
                    tx: formatBytes(activeRelayTx),
                    rx: formatBytes(activeRelayRx),
                  })
                : t("overview.kpiNoActiveRelays")}
            </div>
          </button>
        ) : (
          <button
            type="button"
            onClick={() => jumpToFleet({ statusFilter: "approved" })}
            className="cinder-surface group rounded-xl p-4 text-left transition-colors hover:border-amber-500/40"
          >
            <div className="flex items-center justify-between">
              <span className="cinder-muted text-xs font-medium">
                {t("overview.kpiApprovedDevices")}
              </span>
              <CheckCircle2 className="h-4 w-4 text-sky-500" />
            </div>
            <div className="mt-2 text-2xl font-semibold text-sky-600 tabular-nums dark:text-sky-400">
              {approvedDevices}
            </div>
            <div className="cinder-muted mt-3 text-[11px]">
              {t("overview.kpiAdmissionSplit", {
                pending: pendingTotal,
                blocked: blockedDevices,
              })}
            </div>
          </button>
        )}

        {/* KPI 3: Direct P2P Rate (Op/Admin) or Address Books (User) */}
        {canOperate ? (
          <button
            type="button"
            onClick={() => navigate("/audits")}
            className="cinder-surface group rounded-xl p-4 text-left transition-colors hover:border-amber-500/40"
          >
            <div className="flex items-center justify-between">
              <span className="cinder-muted text-xs font-medium">
                {t("overview.kpiDirectRate")}
              </span>
              <Zap className="h-4 w-4 text-violet-500" />
            </div>
            <div className="mt-2 text-2xl font-semibold tabular-nums">
              {sessionStats.directRatePct !== null
                ? `${sessionStats.directRatePct}%`
                : "—"}
            </div>
            <div className="cinder-muted mt-3 truncate text-[11px]">
              {sessionStats.confirmedTransportCount > 0
                ? t("overview.kpiDirectSplit", {
                    direct: sessionStats.directCount,
                    relay: sessionStats.relayCount,
                  })
                : t("overview.kpiNoConfirmed")}
            </div>
          </button>
        ) : (
          <button
            type="button"
            onClick={() => navigate("/address-book")}
            className="cinder-surface group rounded-xl p-4 text-left transition-colors hover:border-amber-500/40"
          >
            <div className="flex items-center justify-between">
              <span className="cinder-muted text-xs font-medium">
                {t("overview.kpiSavedPeers")}
              </span>
              <BookUser className="h-4 w-4 text-amber-500" />
            </div>
            <div className="mt-2 text-2xl font-semibold tabular-nums">
              {personalPeersTotal + sharedPeersTotal}
            </div>
            <div className="cinder-muted mt-3 text-[11px]">
              {t("overview.kpiBooksSummary", { shared: sharedBooks.length })}
            </div>
          </button>
        )}

        {/* KPI 4: Accounts (Admin), Admission (Operator), or Control Plane Status (User) */}
        {isAdmin ? (
          <button
            type="button"
            onClick={() => navigate("/users")}
            className="cinder-surface group rounded-xl p-4 text-left transition-colors hover:border-amber-500/40"
          >
            <div className="flex items-center justify-between">
              <span className="cinder-muted text-xs font-medium">
                {t("overview.kpiAccounts")}
              </span>
              <Users className="h-4 w-4 text-sky-500" />
            </div>
            <div className="mt-2 text-2xl font-semibold tabular-nums">
              {ov?.users_total ?? "—"}
            </div>
            <div className="cinder-muted mt-3 text-[11px]">
              {t("overview.kpiAccountsHint")}
            </div>
          </button>
        ) : canOperate ? (
          <button
            type="button"
            onClick={() =>
              jumpToFleet({
                statusFilter: pendingTotal > 0 ? "pending" : "",
              })
            }
            className="cinder-surface group rounded-xl p-4 text-left transition-colors hover:border-amber-500/40"
          >
            <div className="flex items-center justify-between">
              <span className="cinder-muted text-xs font-medium">
                {t("overview.kpiAdmission")}
              </span>
              <Shield className="h-4 w-4 text-sky-500" />
            </div>
            <div className="mt-2 text-2xl font-semibold tabular-nums">
              {approvedDevices}
            </div>
            <div className="cinder-muted mt-3 text-[11px]">
              {t("overview.kpiAdmissionSplit", {
                pending: pendingTotal,
                blocked: blockedDevices,
              })}
            </div>
          </button>
        ) : (
          <button
            type="button"
            onClick={() => navigate("/setup")}
            className="cinder-surface group rounded-xl p-4 text-left transition-colors hover:border-amber-500/40"
          >
            <div className="flex items-center justify-between">
              <span className="cinder-muted text-xs font-medium">
                {t("overview.kpiServerStatus")}
              </span>
              <Server className="h-4 w-4 text-amber-500" />
            </div>
            <div className="mt-2.5">
              <StreamFreshnessPill freshness={sseFreshness} />
            </div>
            <div className="cinder-muted mt-2.5 truncate font-mono text-[11px]">
              {idServerValue}
            </div>
          </button>
        )}
      </div>

      {/* Main Analytics & Fleet Composition Row */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        {/* Primary Left Panel (2 cols) */}
        {canOperate ? (
          <section className="cinder-surface flex flex-col justify-between rounded-xl p-5 xl:col-span-2">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-semibold">
                  <Activity className="h-4 w-4 text-amber-500" />
                  <span>{t("overview.activityTitle")}</span>
                </h2>
                <p className="cinder-muted mt-0.5 text-xs">
                  {t("overview.activitySubtitle", {
                    sessions: sessionStats.total,
                    bytes: formatBytes(sessionStats.totalRelayBytes),
                  })}
                </p>
              </div>
              <button
                type="button"
                onClick={() => navigate("/audits")}
                className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 hover:underline dark:text-amber-400"
              >
                <span>{t("overview.viewAudits")}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="mt-4">
              {recentConnsQuery.isLoading ? (
                <div className="cinder-muted py-10 text-center text-xs">
                  {t("common.loading")}
                </div>
              ) : sessionStats.total === 0 ? (
                <div className="cinder-elevated cinder-muted rounded-lg py-10 text-center text-xs">
                  {t("overview.activityEmpty")}
                </div>
              ) : (
                <ActivitySparkChart buckets={hourlyBuckets} />
              )}
            </div>

            {/* Transport Mix Legend & Summary */}
            <div className="cinder-border mt-4 flex flex-wrap items-center justify-between gap-3 border-t pt-3.5 text-xs">
              <div className="flex flex-wrap items-center gap-3">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-emerald-500" />
                  <span className="cinder-muted">
                    {t("overview.legendDirect")}
                  </span>
                  <span className="font-semibold tabular-nums">
                    {sessionStats.directCount}
                  </span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-amber-500" />
                  <span className="cinder-muted">
                    {t("overview.legendRelay")}
                  </span>
                  <span className="font-semibold tabular-nums">
                    {sessionStats.relayCount}
                  </span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-rose-500" />
                  <span className="cinder-muted">
                    {t("overview.legendFailed")}
                  </span>
                  <span className="font-semibold tabular-nums">
                    {sessionStats.failed}
                  </span>
                </span>
                {sessionStats.unknownCount > 0 && (
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-slate-400" />
                    <span className="cinder-muted">
                      {t("overview.legendOther")}
                    </span>
                    <span className="font-semibold tabular-nums">
                      {sessionStats.unknownCount}
                    </span>
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                {sessionStats.webrtcCount > 0 && (
                  <span className="rounded border border-violet-500/30 bg-violet-500/10 px-1.5 py-0.5 text-violet-700 dark:text-violet-300">
                    WebRTC {sessionStats.webrtcCount}
                  </span>
                )}
                {sessionStats.lanCount > 0 && (
                  <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-emerald-700 dark:text-emerald-300">
                    LAN {sessionStats.lanCount}
                  </span>
                )}
                {sessionStats.webclientCount > 0 && (
                  <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-amber-700 dark:text-amber-300">
                    {t("sessions.webClientBadge")} {sessionStats.webclientCount}
                  </span>
                )}
              </div>
            </div>
          </section>
        ) : (
          /* Regular User: Online Devices Quick Connect promoted to primary slot */
          <section className="cinder-surface rounded-xl p-5 xl:col-span-2">
            <div className="flex items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-sm font-semibold">
                <Monitor className="h-4 w-4 text-emerald-500" />
                <span>{t("overview.quickConnectTitle")}</span>
              </h2>
              <button
                type="button"
                onClick={() => jumpToFleet({ onlineFilter: "all" })}
                className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 hover:underline dark:text-amber-400"
              >
                <span>{t("overview.viewFleet")}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="mt-3">
              <QuickConnectList
                items={quickConnectDevices}
                loading={devicesSampleQuery.isLoading}
                totalDevices={totalDevices}
                onSelectDevice={onSelectDevice}
                onConnectBrowser={onConnectBrowser}
                onOpenSetup={() => navigate("/setup")}
              />
            </div>
          </section>
        )}

        {/* Right Panel: Fleet Composition (Admission + Platforms) */}
        <section className="cinder-surface flex flex-col justify-between rounded-xl p-5">
          <div>
            <div className="flex items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-sm font-semibold">
                <Server className="h-4 w-4 text-sky-500" />
                <span>{t("overview.fleetHealthTitle")}</span>
              </h2>
              <button
                type="button"
                onClick={() => jumpToFleet()}
                className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 hover:underline dark:text-amber-400"
              >
                <span>{t("overview.viewFleet")}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {/* Admission proportion bar */}
            <div className="mt-4">
              <div className="cinder-muted mb-1.5 flex items-center justify-between text-[11px] font-medium">
                <span>{t("overview.admissionBreakdown")}</span>
                <span className="tabular-nums">{totalDevices}</span>
              </div>
              <div className="flex h-2 w-full overflow-hidden rounded-full bg-black/5 dark:bg-white/10">
                {approvedPct > 0 && (
                  <div
                    className="h-full bg-sky-500"
                    style={{ width: `${approvedPct}%` }}
                  />
                )}
                {pendingPct > 0 && (
                  <div
                    className="h-full bg-amber-500"
                    style={{ width: `${pendingPct}%` }}
                  />
                )}
                {blockedPct > 0 && (
                  <div
                    className="h-full bg-rose-500"
                    style={{ width: `${blockedPct}%` }}
                  />
                )}
              </div>
              <div className="mt-2.5 grid grid-cols-3 gap-1.5 text-center text-[11px]">
                <button
                  type="button"
                  onClick={() => jumpToFleet({ statusFilter: "approved" })}
                  className="cinder-elevated rounded-lg px-2 py-1.5 transition-colors hover:border-sky-500/40"
                >
                  <div className="font-semibold text-sky-600 tabular-nums dark:text-sky-400">
                    {approvedDevices}
                  </div>
                  <div className="cinder-muted truncate text-[10px]">
                    {t("badge.approved")}
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => jumpToFleet({ statusFilter: "pending" })}
                  className="cinder-elevated rounded-lg px-2 py-1.5 transition-colors hover:border-amber-500/40"
                >
                  <div className="font-semibold text-amber-600 tabular-nums dark:text-amber-400">
                    {pendingTotal}
                  </div>
                  <div className="cinder-muted truncate text-[10px]">
                    {t("badge.pending")}
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => jumpToFleet({ statusFilter: "blocked" })}
                  className="cinder-elevated rounded-lg px-2 py-1.5 transition-colors hover:border-rose-500/40"
                >
                  <div className="font-semibold text-rose-600 tabular-nums dark:text-rose-400">
                    {blockedDevices}
                  </div>
                  <div className="cinder-muted truncate text-[10px]">
                    {t("badge.blocked")}
                  </div>
                </button>
              </div>
            </div>

            {/* Platform Breakdown */}
            <div className="cinder-border mt-4 border-t pt-3.5">
              <div className="cinder-muted mb-2 flex items-center justify-between text-[11px] font-medium">
                <span>{t("overview.platformBreakdown")}</span>
                {totalDevices > sampleDevices.length &&
                  sampleDevices.length > 0 && (
                    <span className="text-[10px]">
                      {t("overview.platformSampleNote", {
                        shown: sampleDevices.length,
                        total: totalDevices,
                      })}
                    </span>
                  )}
              </div>

              {platformBuckets.length === 0 ? (
                <p className="cinder-muted py-3 text-xs">
                  {t("overview.platformEmpty")}
                </p>
              ) : (
                <div className="space-y-2">
                  {platformBuckets.map((bucket) => (
                    <div key={bucket.category} className="space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-medium">
                          {t(platformLabelKey(bucket.category))}
                        </span>
                        <span className="cinder-muted tabular-nums">
                          {bucket.count} ({bucket.pct}%)
                        </span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-black/5 dark:bg-white/10">
                        <div
                          className={`h-full rounded-full ${platformBarClass(bucket.category)}`}
                          style={{ width: `${Math.max(4, bucket.pct)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* Inline Pending Approvals Queue (Admin / Operator when pending > 0) */}
      {canOperate &&
        pendingTotal > 0 &&
        (pendingDevicesQuery.data?.data.length ?? 0) > 0 && (
          <section className="cinder-surface overflow-hidden rounded-xl">
            <div className="cinder-border flex items-center justify-between border-b px-5 py-3">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <Clock className="h-4 w-4 text-amber-500" />
                <span>{t("overview.pendingQueueTitle")}</span>
                <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-700 tabular-nums dark:text-amber-300">
                  {pendingTotal}
                </span>
              </div>
              <button
                type="button"
                onClick={() => jumpToFleet({ statusFilter: "pending" })}
                className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 hover:underline dark:text-amber-400"
              >
                <span>{t("overview.reviewPending")}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {actionError && (
              <div
                role="alert"
                className="border-b border-rose-500/30 bg-rose-500/10 px-5 py-2 text-xs text-rose-600 dark:text-rose-300"
              >
                {actionError}
              </div>
            )}

            <div className="divide-y divide-[var(--border-hairline)]">
              {(pendingDevicesQuery.data?.data ?? []).map((dev) => {
                const busy = pendingBusyPeerId === dev.peer_id;
                return (
                  <div
                    key={dev.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-5 py-3"
                  >
                    <button
                      type="button"
                      onClick={() => onSelectDevice(dev.peer_id)}
                      className="flex min-w-0 flex-1 items-center gap-3 text-left hover:opacity-80"
                    >
                      <div className="cinder-elevated flex h-8 w-8 shrink-0 items-center justify-center rounded-lg">
                        <Laptop className="cinder-muted h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-sm font-semibold">
                            {dev.alias || dev.hostname || dev.peer_id}
                          </span>
                          <span className="cinder-muted font-mono text-xs">
                            {dev.peer_id}
                          </span>
                        </div>
                        <div className="cinder-muted truncate text-xs">
                          {[
                            dev.os || dev.platform,
                            dev.last_ip || dev.http_last_ip,
                            formatRelativeTime(dev.created_at, t),
                          ]
                            .filter(Boolean)
                            .join(" · ")}
                        </div>
                      </div>
                    </button>

                    <div className="flex shrink-0 items-center gap-2">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          quickStatusMut.mutate({
                            device: dev,
                            nextStatus: "approved",
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-500/20 disabled:opacity-50 dark:text-emerald-300"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        <span>{t("overview.approve")}</span>
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          quickStatusMut.mutate({
                            device: dev,
                            nextStatus: "blocked",
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-500/20 disabled:opacity-50 dark:text-rose-300"
                      >
                        <ShieldAlert className="h-3.5 w-3.5" />
                        <span>{t("overview.block")}</span>
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        )}

      {/* Middle Row: Quick Connect + Live/Recent Activity (Admin/Operator) OR Address Books (User) */}
      {canOperate ? (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {/* Online Devices Quick Connect */}
          <section className="cinder-surface rounded-xl p-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-sm font-semibold">
                <Monitor className="h-4 w-4 text-emerald-500" />
                <span>{t("overview.quickConnectTitle")}</span>
              </h2>
              <button
                type="button"
                onClick={() => jumpToFleet({ onlineFilter: "online" })}
                className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 hover:underline dark:text-amber-400"
              >
                <span>{t("overview.viewFleet")}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="mt-3">
              <QuickConnectList
                items={quickConnectDevices}
                loading={devicesSampleQuery.isLoading}
                totalDevices={totalDevices}
                onSelectDevice={onSelectDevice}
                onConnectBrowser={onConnectBrowser}
                onOpenSetup={() => navigate("/setup")}
              />
            </div>
          </section>

          {/* Tabbed Live Sessions / Recent Connections / Security Events */}
          <section className="cinder-surface flex flex-col overflow-hidden rounded-xl">
            <div className="cinder-border flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
              <div
                className="cinder-elevated inline-flex rounded-lg p-0.5 text-xs"
                role="tablist"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={activityTab === "sessions"}
                  onClick={() => setActivityTab("sessions")}
                  className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-colors ${
                    activityTab === "sessions"
                      ? "bg-amber-500 text-slate-950"
                      : "cinder-muted hover:text-[var(--text-primary)]"
                  }`}
                >
                  <span>{t("overview.tabLiveSessions")}</span>
                  <span className="tabular-nums opacity-80">
                    ({liveSessions.length})
                  </span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activityTab === "connections"}
                  onClick={() => setActivityTab("connections")}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                    activityTab === "connections"
                      ? "bg-amber-500 text-slate-950"
                      : "cinder-muted hover:text-[var(--text-primary)]"
                  }`}
                >
                  {t("overview.tabRecentConns")}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activityTab === "security"}
                  onClick={() => setActivityTab("security")}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                    activityTab === "security"
                      ? "bg-amber-500 text-slate-950"
                      : "cinder-muted hover:text-[var(--text-primary)]"
                  }`}
                >
                  {t("overview.tabSecurity")}
                </button>
              </div>

              <button
                type="button"
                onClick={() =>
                  navigate(
                    activityTab === "sessions" ? "/sessions" : "/audits",
                  )
                }
                className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 hover:underline dark:text-amber-400"
              >
                <span>
                  {activityTab === "sessions"
                    ? t("overview.manageSessions")
                    : t("overview.viewAudits")}
                </span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="flex-1 p-4">
              {activityTab === "sessions" ? (
                sessionsQuery.isLoading ? (
                  <div className="cinder-muted py-8 text-center text-xs">
                    {t("common.loading")}
                  </div>
                ) : liveSessions.length === 0 ? (
                  <div className="cinder-muted py-8 text-center text-xs">
                    {t("overview.noLiveSessions")}
                  </div>
                ) : (
                  <div className="space-y-2">
                    {liveSessions.slice(0, 6).map((sess) => (
                      <div
                        key={sess.session_id}
                        className="cinder-elevated flex items-center justify-between gap-3 rounded-lg px-3 py-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="h-1.5 w-1.5 shrink-0 animate-pulse rounded-full bg-emerald-500" />
                            <button
                              type="button"
                              onClick={() =>
                                onSelectDevice(sess.target_peer_id)
                              }
                              className="truncate font-mono font-semibold hover:text-amber-500"
                            >
                              {sess.target_peer_id}
                            </button>
                            {sess.session_correlation_id && (
                              <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                                {t("sessions.webClientBadge")}
                              </span>
                            )}
                          </div>
                          <div className="cinder-muted mt-0.5 truncate font-mono text-[11px]">
                            {sess.source_ip}
                            {sess.source_peer_id
                              ? ` (${sess.source_peer_id})`
                              : ""}{" "}
                            · {formatRelativeTime(sess.started_at, t)}
                          </div>
                        </div>
                        <div className="shrink-0 text-right font-mono text-[11px]">
                          <div>{formatBytes(sess.bytes_tx)} ↑</div>
                          <div className="cinder-muted">
                            {formatBytes(sess.bytes_rx)} ↓
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )
              ) : activityTab === "connections" ? (
                recentConnsQuery.isLoading ? (
                  <div className="cinder-muted py-8 text-center text-xs">
                    {t("common.loading")}
                  </div>
                ) : visibleRecentConnections.length === 0 ? (
                  <div className="cinder-muted py-8 text-center text-xs">
                    {t("overview.noRecentConns")}
                  </div>
                ) : (
                  <div className="space-y-2">
                    {visibleRecentConnections.map((sess) => (
                      <div
                        key={sess.id}
                        className="cinder-elevated flex items-center justify-between gap-3 rounded-lg px-3 py-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            {sess.status === "active" ? (
                              <span className="h-1.5 w-1.5 shrink-0 animate-pulse rounded-full bg-emerald-500" />
                            ) : sess.status === "failed" ? (
                              <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-500" />
                            ) : (
                              <CheckCircle2 className="cinder-muted h-3.5 w-3.5 shrink-0" />
                            )}
                            <span className="truncate font-medium">
                              {sess.actorDisplay ||
                                sess.sourcePeerId ||
                                sess.sourceIp ||
                                t("common.anonymous")}
                            </span>
                            <ArrowRight className="cinder-muted h-3 w-3 shrink-0" />
                            <button
                              type="button"
                              onClick={() => onSelectDevice(sess.targetPeerId)}
                              className="truncate font-mono font-semibold hover:text-amber-500"
                            >
                              {sess.targetHostname || sess.targetPeerId}
                            </button>
                          </div>
                          <div className="cinder-muted mt-0.5 flex items-center gap-2 text-[11px]">
                            <span>{formatRelativeTime(sess.openedAt, t)}</span>
                            {sess.durationMs != null && (
                              <span>· {formatDurationMs(sess.durationMs)}</span>
                            )}
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded-md border px-2 py-0.5 text-[10px] font-medium ${transportBadgeClass(sess.transportMode, sess.status)}`}
                        >
                          {sess.status === "failed"
                            ? t("common.failed")
                            : t(transportLabelKey(sess.transportMode))}
                        </span>
                      </div>
                    ))}
                  </div>
                )
              ) : securityAuditsQuery.isLoading ? (
                <div className="cinder-muted py-8 text-center text-xs">
                  {t("common.loading")}
                </div>
              ) : (securityAuditsQuery.data?.data.length ?? 0) === 0 ? (
                <div className="cinder-muted py-8 text-center text-xs">
                  {t("overview.noSecurityEvents")}
                </div>
              ) : (
                <div className="space-y-2">
                  {(securityAuditsQuery.data?.data ?? [])
                    .slice(0, 6)
                    .map((ev) => (
                      <div
                        key={ev.id}
                        className="cinder-elevated flex items-center justify-between gap-3 rounded-lg px-3 py-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-amber-700 dark:text-amber-300">
                              {ev.event_type}
                            </span>
                            <span className="truncate font-medium">
                              {ev.actor_display ||
                                ev.actor_username ||
                                t("common.anonymous")}
                            </span>
                          </div>
                          {ev.actor_ip && (
                            <div className="cinder-muted mt-0.5 font-mono text-[11px]">
                              {ev.actor_ip}
                              {ev.target_id ? ` · ${ev.target_id}` : ""}
                            </div>
                          )}
                        </div>
                        <span className="cinder-muted shrink-0 text-[11px]">
                          {formatRelativeTime(ev.created_at, t)}
                        </span>
                      </div>
                    ))}
                </div>
              )}
            </div>
          </section>
        </div>
      ) : (
        /* Regular User: Address Books Summary Card */
        <section className="cinder-surface rounded-xl p-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <BookUser className="h-4 w-4 text-amber-500" />
              <span>{t("overview.addressBooksTitle")}</span>
            </h2>
            <button
              type="button"
              onClick={() => navigate("/address-book")}
              className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 hover:underline dark:text-amber-400"
            >
              <span>{t("overview.openAddressBook")}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="cinder-elevated rounded-lg p-3.5">
              <div className="text-xs font-semibold">
                {t("overview.personalBook")}
              </div>
              <div className="cinder-muted mt-1 text-xs">
                {t("overview.peersCount", { count: personalPeersTotal })}
              </div>
            </div>
            <div className="cinder-elevated rounded-lg p-3.5">
              <div className="text-xs font-semibold">
                {t("overview.sharedBooks")}
              </div>
              {sharedBooks.length === 0 ? (
                <div className="cinder-muted mt-1 text-xs">
                  {t("overview.noSharedBooks")}
                </div>
              ) : (
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {sharedBooks.slice(0, 4).map((b) => (
                    <span
                      key={b.guid}
                      className="cinder-surface rounded px-2 py-0.5 text-[11px]"
                    >
                      {b.name} ({b.peer_count})
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {/* Bottom Row: Control Plane & Network + Governance / Quick Navigation */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Control Plane & Network Topology */}
        <section className="cinder-surface rounded-xl p-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <Radio className="h-4 w-4 text-amber-500" />
              <span>{t("overview.infraTitle")}</span>
            </h2>
            <button
              type="button"
              onClick={() => navigate("/setup")}
              className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 hover:underline dark:text-amber-400"
            >
              <span>{t("overview.setupGuide")}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <dl className="mt-3.5 grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            <div className="min-w-0">
              <dt className="cinder-muted text-[11px]">
                {t("overview.idServer")}
              </dt>
              <dd className="mt-0.5 truncate font-mono font-medium">
                {idServerValue}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="cinder-muted text-[11px]">
                {t("overview.relayServer")}
              </dt>
              <dd className="mt-0.5 truncate font-mono font-medium">
                {relayServerValue}
              </dd>
            </div>
            <div>
              <dt className="cinder-muted text-[11px]">
                {t("overview.relayPolicy")}
              </dt>
              <dd className="mt-0.5 font-medium">
                {setup?.always_use_relay
                  ? t("overview.relayOnly")
                  : t("overview.directPreferred")}
              </dd>
            </div>
            <div>
              <dt className="cinder-muted text-[11px]">
                {t("overview.stunMode")}
              </dt>
              <dd className="mt-0.5 font-medium">{stunModeLabel}</dd>
            </div>
            {ov?.storage_engine && (
              <div>
                <dt className="cinder-muted flex items-center gap-1 text-[11px]">
                  <Database className="h-3 w-3" />
                  <span>{t("overview.storageEngine")}</span>
                </dt>
                <dd className="mt-0.5 font-mono font-medium uppercase">
                  {ov.storage_engine}
                </dd>
              </div>
            )}
            {ov?.boot_id && (
              <div className="min-w-0">
                <dt className="cinder-muted text-[11px]">
                  {t("overview.bootId")}
                </dt>
                <dd
                  className="mt-0.5 truncate font-mono text-[11px]"
                  title={ov.boot_id}
                >
                  {ov.boot_id.slice(0, 13)}…
                </dd>
              </div>
            )}
          </dl>

          {setup && (
            <div className="cinder-border mt-4 flex flex-wrap items-center gap-2 border-t pt-3">
              <CopyChip label={t("overview.idServer")} value={idServerValue} />
              <CopyChip
                label={t("overview.publicKey")}
                value={setup.public_key}
              />
            </div>
          )}
        </section>

        {/* Right Bottom Card: Admin Security & Governance Posture OR Quick Navigation */}
        {isAdmin ? (
          <section className="cinder-surface rounded-xl p-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-sm font-semibold">
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
                <span>{t("overview.governanceTitle")}</span>
              </h2>
              <button
                type="button"
                onClick={() => navigate("/settings")}
                className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 hover:underline dark:text-amber-400"
              >
                <span>{t("overview.openSettings")}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {settingsQuery.isLoading || !settingsQuery.data ? (
              <div className="cinder-muted py-8 text-center text-xs">
                {t("common.loading")}
              </div>
            ) : (
              <dl className="mt-3.5 grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                <div>
                  <dt className="cinder-muted text-[11px]">
                    {t("fleet.policyMode")}
                  </dt>
                  <dd className="mt-0.5 font-medium">{policyModeLabel}</dd>
                </div>
                <div>
                  <dt className="cinder-muted text-[11px]">
                    {t("fleet.newDevices")}
                  </dt>
                  <dd className="mt-0.5 font-medium">
                    {defaultDevStatusLabel}
                  </dd>
                </div>
                <div>
                  <dt className="cinder-muted text-[11px]">
                    {t("overview.auditRetention")}
                  </dt>
                  <dd className="mt-0.5 font-medium">
                    {settingsQuery.data["audit.retention_days"] &&
                    settingsQuery.data["audit.retention_days"] > 0
                      ? t("overview.retentionDays", {
                          days: settingsQuery.data["audit.retention_days"],
                        })
                      : t("overview.retentionDisabled")}
                  </dd>
                </div>
                <div>
                  <dt className="cinder-muted text-[11px]">
                    {t("overview.passwordPolicy")}
                  </dt>
                  <dd className="mt-0.5 font-medium">
                    {t("overview.passwordPolicySummary", {
                      min: settingsQuery.data["auth.password_policy"]
                        .min_length,
                      classes:
                        settingsQuery.data["auth.password_policy"]
                          .min_char_classes,
                    })}
                  </dd>
                </div>
                {settingsQuery.data["auth.session_policy"] && (
                  <div className="col-span-2">
                    <dt className="cinder-muted text-[11px]">
                      {t("overview.sessionPolicy")}
                    </dt>
                    <dd className="mt-0.5 font-medium">
                      {t("overview.sessionPolicySummary", {
                        idle: formatUptime(
                          settingsQuery.data["auth.session_policy"]
                            .idle_timeout_minutes * 60,
                        ),
                        max: `${settingsQuery.data["auth.session_policy"].max_session_hours}h`,
                        mode: settingsQuery.data["auth.session_policy"]
                          .persistent_cookie
                          ? t("overview.sessionCookiePersistent")
                          : t("overview.sessionCookieBrowser"),
                      })}
                    </dd>
                  </div>
                )}
              </dl>
            )}

            <div className="cinder-border mt-4 flex flex-wrap items-center gap-2 border-t pt-3">
              <button
                type="button"
                onClick={() => navigate("/groups")}
                className="cinder-elevated inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11px] font-medium hover:border-amber-500/40"
              >
                <Layers className="cinder-muted h-3 w-3" />
                <span>{t("nav.groups")}</span>
              </button>
              <button
                type="button"
                onClick={() => navigate("/users")}
                className="cinder-elevated inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11px] font-medium hover:border-amber-500/40"
              >
                <Users className="cinder-muted h-3 w-3" />
                <span>{t("nav.users")}</span>
              </button>
              <button
                type="button"
                onClick={() => navigate("/settings")}
                className="cinder-elevated inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11px] font-medium hover:border-amber-500/40"
              >
                <Settings className="cinder-muted h-3 w-3" />
                <span>{t("nav.settings")}</span>
              </button>
            </div>
          </section>
        ) : (
          <section className="cinder-surface rounded-xl p-5">
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <Terminal className="h-4 w-4 text-amber-500" />
              <span>{t("overview.quickLinksTitle")}</span>
            </h2>
            <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => jumpToFleet()}
                className="cinder-elevated flex items-start gap-2.5 rounded-lg p-3 text-left transition-colors hover:border-amber-500/40"
              >
                <Monitor className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
                <div className="min-w-0">
                  <div className="text-xs font-semibold">{t("nav.fleet")}</div>
                  <div className="cinder-muted mt-0.5 text-[11px]">
                    {t("overview.quickLinkFleetDesc")}
                  </div>
                </div>
              </button>
              {canOperate ? (
                <>
                  <button
                    type="button"
                    onClick={() => navigate("/sessions")}
                    className="cinder-elevated flex items-start gap-2.5 rounded-lg p-3 text-left transition-colors hover:border-amber-500/40"
                  >
                    <Activity className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold">
                        {t("nav.sessions")}
                      </div>
                      <div className="cinder-muted mt-0.5 text-[11px]">
                        {t("overview.quickLinkSessionsDesc")}
                      </div>
                    </div>
                  </button>
                  <button
                    type="button"
                    onClick={() => navigate("/audits")}
                    className="cinder-elevated flex items-start gap-2.5 rounded-lg p-3 text-left transition-colors hover:border-amber-500/40"
                  >
                    <FileSearch className="mt-0.5 h-4 w-4 shrink-0 text-sky-500" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold">
                        {t("nav.audits")}
                      </div>
                      <div className="cinder-muted mt-0.5 text-[11px]">
                        {t("overview.quickLinkAuditsDesc")}
                      </div>
                    </div>
                  </button>
                  <button
                    type="button"
                    onClick={() => navigate("/groups")}
                    className="cinder-elevated flex items-start gap-2.5 rounded-lg p-3 text-left transition-colors hover:border-amber-500/40"
                  >
                    <Layers className="mt-0.5 h-4 w-4 shrink-0 text-violet-500" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold">
                        {t("nav.groups")}
                      </div>
                      <div className="cinder-muted mt-0.5 text-[11px]">
                        {t("overview.quickLinkGroupsDesc")}
                      </div>
                    </div>
                  </button>
                </>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={() => navigate("/address-book")}
                    className="cinder-elevated flex items-start gap-2.5 rounded-lg p-3 text-left transition-colors hover:border-amber-500/40"
                  >
                    <BookUser className="mt-0.5 h-4 w-4 shrink-0 text-sky-500" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold">
                        {t("nav.addressBook")}
                      </div>
                      <div className="cinder-muted mt-0.5 text-[11px]">
                        {t("palette.addressBookHint")}
                      </div>
                    </div>
                  </button>
                  <button
                    type="button"
                    onClick={() => navigate("/account")}
                    className="cinder-elevated flex items-start gap-2.5 rounded-lg p-3 text-left transition-colors hover:border-amber-500/40"
                  >
                    <Shield className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold">
                        {t("nav.account")}
                      </div>
                      <div className="cinder-muted mt-0.5 text-[11px]">
                        {t("palette.accountHint")}
                      </div>
                    </div>
                  </button>
                  <button
                    type="button"
                    onClick={() => navigate("/setup")}
                    className="cinder-elevated flex items-start gap-2.5 rounded-lg p-3 text-left transition-colors hover:border-amber-500/40"
                  >
                    <Terminal className="mt-0.5 h-4 w-4 shrink-0 text-violet-500" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold">
                        {t("nav.setup")}
                      </div>
                      <div className="cinder-muted mt-0.5 text-[11px]">
                        {t("palette.setupHint")}
                      </div>
                    </div>
                  </button>
                </>
              )}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}

function QuickConnectList({
  items,
  loading,
  totalDevices,
  onSelectDevice,
  onConnectBrowser,
  onOpenSetup,
}: {
  items: ReturnType<typeof selectQuickConnectDevices>;
  loading: boolean;
  totalDevices: number;
  onSelectDevice: (peerId: string) => void;
  onConnectBrowser: (peerId: string) => void;
  onOpenSetup: () => void;
}) {
  const { t } = useI18n();

  if (loading) {
    return (
      <div className="cinder-muted py-8 text-center text-xs">
        {t("common.loading")}
      </div>
    );
  }

  if (items.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center gap-2.5 py-8 text-center">
        <Server className="cinder-muted h-7 w-7 opacity-50" />
        <p className="cinder-muted text-xs">{t("overview.quickConnectEmpty")}</p>
        {totalDevices === 0 && (
          <button
            type="button"
            onClick={onOpenSetup}
            className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400"
          >
            <Terminal className="h-3.5 w-3.5" />
            <span>{t("overview.onboardingCta")}</span>
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {items.map(({ device, displayIp, lastSeen, canConnectBrowser }) => (
        <div
          key={device.peer_id}
          className="cinder-elevated flex items-center justify-between gap-2 rounded-lg px-3 py-2 transition-colors hover:border-amber-500/35"
        >
          <button
            type="button"
            onClick={() => onSelectDevice(device.peer_id)}
            className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
          >
            <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-500" />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <span className="truncate text-xs font-semibold">
                  {device.alias ||
                    device.ab_alias ||
                    device.hostname ||
                    device.peer_id}
                </span>
                <span className="cinder-muted hidden font-mono text-[11px] sm:inline">
                  {device.peer_id}
                </span>
              </div>
              <div className="cinder-muted truncate text-[11px]">
                {[
                  device.os || device.platform,
                  displayIp,
                  formatRelativeTime(lastSeen, t),
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </div>
            </div>
          </button>

          <div className="flex shrink-0 items-center gap-2">
            {device.status !== "approved" && (
              <AdmissionBadge status={device.status} compact />
            )}
            {canConnectBrowser && (
              <button
                type="button"
                onClick={() => onConnectBrowser(device.peer_id)}
                aria-label={t("fleet.connectInBrowserTo", {
                  peerId: device.peer_id,
                })}
                className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-semibold text-amber-600 hover:bg-amber-500/25 dark:text-amber-300"
              >
                <Monitor className="h-3 w-3" />
                <span className="hidden sm:inline">{t("fleet.connect")}</span>
              </button>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}
