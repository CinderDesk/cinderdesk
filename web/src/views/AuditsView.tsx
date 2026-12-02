import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Clock,
  Download,
  FileSearch,
  FolderSync,
  Layers,
  Monitor,
  Network,
  Radio,
  RefreshCw,
  Search,
  Server,
  Terminal,
  Wifi,
  X,
  XCircle,
  Zap,
} from "lucide-react";
import {
  ApiError,
  type AuditCursor,
  type ConnectionAuditItem,
  adminApi,
} from "../lib/api";
import {
  type ConnectionSessionRecord,
  type ObservedSignalingKind,
  type SessionKind,
  type SessionStatus,
  type TransportMode,
  aggregateConnAuditsToSessions,
  computeSessionStats,
  formatLocalDate,
  formatLocalDateTime,
  formatLocalTime,
  formatObservedSignalingLabel,
} from "../lib/connectionSessions";
import { formatBytes, formatDurationMs } from "../lib/format";
import { type TranslationKey, useI18n } from "../i18n";
import { useAuthStore } from "../store/auth";

type AuditTab = "connections" | "files" | "security";
type ConnectionViewMode = "sessions" | "raw";

function toUtcIso(localVal: string): string | undefined {
  if (!localVal.trim()) return undefined;
  const parsed = new Date(localVal);
  if (Number.isNaN(parsed.getTime())) return undefined;
  return parsed.toISOString();
}

function StatusPill({ status }: { status: SessionStatus }) {
  const { t } = useI18n();
  if (status === "active") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
        <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-500" />
        {t("common.active")}
      </span>
    );
  }
  if (status === "failed") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-700 dark:text-rose-300">
        <XCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t("common.failed")}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-slate-400/30 bg-slate-500/10 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:text-slate-300">
      <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
      {t("common.closed")}
    </span>
  );
}

function shortSessionKindKey(kind: SessionKind): TranslationKey {
  switch (kind) {
    case "desktop":
      return "audits.kindDesktop";
    case "file_transfer":
      return "audits.kindFiles";
    case "port_forward":
      return "audits.kindTunnel";
    case "terminal":
      return "audits.kindTerminal";
    case "camera":
      return "audits.kindCamera";
    default:
      return "audits.kindOther";
  }
}

function shortFailureTagKey(reason: string | null): TranslationKey | null {
  if (!reason) return null;
  const low = reason.toLowerCase();
  if (low.includes("licence_key") || low.includes("key mismatch")) {
    return "audits.failKeyMismatch";
  }
  if (low.includes("timed out") || low.includes("timeout")) {
    return "audits.failTimedOut";
  }
  if (low.includes("denied") || low.includes("policy")) {
    return "audits.failDenied";
  }
  return "audits.failError";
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

function TransportBadge({
  mode,
  observedSignaling,
  status,
  bytesTx,
  bytesRx,
  failureReason,
  unattributedRelay,
}: {
  mode: TransportMode;
  observedSignaling?: ObservedSignalingKind | null;
  status: SessionStatus;
  bytesTx: number | null;
  bytesRx: number | null;
  failureReason?: string | null;
  unattributedRelay?: boolean;
}) {
  const { t } = useI18n();
  if (status === "failed") {
    const tagKey = shortFailureTagKey(failureReason ?? null);
    return (
      <span
        className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-700 dark:text-rose-300"
        title={failureReason ?? t("audits.drawerConnFailed")}
      >
        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>
          {tagKey ? `${t("common.failed")} · ${t(tagKey)}` : t("common.failed")}
        </span>
      </span>
    );
  }

  const totalBytes =
    bytesTx != null || bytesRx != null ? (bytesTx ?? 0) + (bytesRx ?? 0) : null;

  switch (mode) {
    case "p2p":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
          <Zap className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>{t("audits.transportDirectP2P")}</span>
        </span>
      );
    case "webrtc":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-violet-500/30 bg-violet-500/10 px-2 py-0.5 text-[11px] font-medium text-violet-700 dark:text-violet-300">
          <Radio className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>{t("audits.transportWebrtc")}</span>
        </span>
      );
    case "udp_direct":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
          <Zap className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>{t("audits.transportUdp")}</span>
        </span>
      );
    case "tcp_direct":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-teal-500/30 bg-teal-500/10 px-2 py-0.5 text-[11px] font-medium text-teal-700 dark:text-teal-300">
          <Network className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>{t("audits.transportTcp")}</span>
        </span>
      );
    case "lan_direct":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-700 dark:text-sky-300">
          <Wifi className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>{t("audits.transportLan")}</span>
        </span>
      );
    case "relay":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
          <Server className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>
            {unattributedRelay
              ? t("audits.transportRelayUnattributed")
              : t("audits.transportRelay")}
          </span>
          {totalBytes != null && totalBytes > 0 && (
            <span className="opacity-80">· {formatBytes(totalBytes)}</span>
          )}
        </span>
      );
    default:
      if (observedSignaling) {
        return (
          <span
            className="inline-flex items-center gap-1 rounded-md border border-dashed border-slate-400/50 bg-slate-500/10 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:text-slate-300"
            title={t("audits.unknownSignalingTitle")}
          >
            <Activity className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>
              {t("common.unknown")} ·{" "}
              {formatObservedSignalingLabel(observedSignaling)}
            </span>
          </span>
        );
      }
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-slate-400/30 bg-slate-500/10 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:text-slate-300">
          <Activity className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>{t(transportLabelKey(mode))}</span>
        </span>
      );
  }
}

function SessionKindChip({ kind }: { kind: SessionKind }) {
  const { t } = useI18n();
  const Icon =
    kind === "file_transfer"
      ? FolderSync
      : kind === "terminal"
        ? Terminal
        : Monitor;
  return (
    <span className="cinder-muted inline-flex items-center gap-1 text-[11px]">
      <Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>{t(shortSessionKindKey(kind))}</span>
    </span>
  );
}

function ConnectionDetailDrawer({
  session,
  onClose,
}: {
  session: ConnectionSessionRecord;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [showRaw, setShowRaw] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const totalRelayBytes =
    session.bytesTx != null || session.bytesRx != null
      ? (session.bytesTx ?? 0) + (session.bytesRx ?? 0)
      : null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-label={t("audits.drawerTitle")}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="cinder-surface flex h-full w-full max-w-xl flex-col border-y-0 border-r-0 shadow-2xl">
        {/* Drawer Header */}
        <div className="cinder-border flex items-start justify-between gap-3 border-b px-5 py-4">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <StatusPill status={session.status} />
              <TransportBadge
                mode={session.transportMode}
                observedSignaling={session.observedSignaling}
                status={session.status}
                bytesTx={session.bytesTx}
                bytesRx={session.bytesRx}
                failureReason={session.failureReason}
                unattributedRelay={session.recordOrigin === "unattributed_relay"}
              />
              {session.recordOrigin === "unattributed_relay" ? (
                <span className="cinder-muted inline-flex items-center gap-1 text-[11px]">
                  <Server className="h-3 w-3 shrink-0" aria-hidden="true" />
                  <span>{t("audits.drawerUnattributedObs")}</span>
                </span>
              ) : (
                <SessionKindChip kind={session.sessionKind} />
              )}
            </div>
            <h2 className="truncate text-sm font-semibold">
              {session.sourceHostname ??
                session.sourcePeerId ??
                session.sourceIp ??
                t("audits.caller")}{" "}
              <span className="cinder-muted font-normal">→</span>{" "}
              {session.targetHostname ?? session.targetPeerId}
            </h2>
            <p className="cinder-muted font-mono text-[11px]">
              Session {session.sessionId ?? session.id}
              {session.connId ? ` · conn #${session.connId}` : ""}
            </p>
            {session.webclientCorrelationId && (
              <div className="pt-0.5">
                <span
                  className="inline-flex max-w-full items-center rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-600 dark:text-amber-300"
                  title={session.webclientCorrelationId}
                >
                  <span className="truncate">
                    corr:{session.webclientCorrelationId}
                  </span>
                </span>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("audits.drawerClose")}
            className="cinder-elevated rounded-lg p-1.5 hover:border-amber-500/50"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4 text-xs">
          {/* Failure Callout */}
          {session.failureReason && (
            <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3.5 text-rose-700 dark:text-rose-300">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <div className="space-y-0.5">
                <div className="font-semibold">
                  {t("audits.drawerConnFailed")}
                </div>
                <div className="text-[11px] leading-relaxed">
                  {session.failureReason}
                </div>
              </div>
            </div>
          )}

          {/* Endpoint Topology */}
          <div className="cinder-elevated rounded-xl p-4">
            <div className="cinder-muted mb-2.5 text-[11px] font-medium uppercase tracking-wide">
              {t("audits.drawerConnPath")}
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_auto_1fr] sm:items-center">
              <div className="cinder-surface rounded-lg p-3">
                <div className="cinder-muted text-[10px] uppercase">
                  {t("audits.drawerController")}
                </div>
                <div className="mt-0.5 truncate font-semibold">
                  {session.sourceHostname ??
                    session.sourceName ??
                    t("audits.drawerUnknownHost")}
                </div>
                <div className="cinder-muted mt-0.5 font-mono text-[11px]">
                  ID: {session.sourcePeerId ?? "—"}
                </div>
                <div className="cinder-muted font-mono text-[11px]">
                  IP: {session.sourceIp ?? "—"}
                </div>
              </div>

              <div className="flex flex-col items-center justify-center gap-1 py-1 text-center">
                <ArrowRight className="h-4 w-4 text-amber-500" />
                <span className="cinder-muted text-[10px] font-medium">
                  {t(transportLabelKey(session.transportMode))}
                </span>
              </div>

              <div className="cinder-surface rounded-lg p-3">
                <div className="cinder-muted text-[10px] uppercase">
                  {t("audits.drawerControlled")}
                </div>
                <div className="mt-0.5 truncate font-semibold">
                  {session.targetHostname ?? session.targetPeerId}
                </div>
                <div className="cinder-muted mt-0.5 font-mono text-[11px]">
                  ID: {session.targetPeerId}
                </div>
                <div className="cinder-muted text-[11px]">
                  {t("audits.drawerPlatform")}: {session.targetPlatform ?? "—"}
                </div>
              </div>
            </div>
            <div className="cinder-muted mt-3 border-t border-[var(--border-hairline)] pt-2.5 text-[11px]">
              {session.transportDetail}
            </div>
          </div>

          {/* Timing & Traffic Summary */}
          <div className="grid grid-cols-2 gap-3">
            <div className="cinder-elevated rounded-lg p-3">
              <div className="cinder-muted text-[10px] uppercase">
                {t("audits.drawerOpenedLocal")}
              </div>
              <div className="mt-1 font-mono font-medium">
                {formatLocalDateTime(session.openedAt)}
              </div>
              <div className="cinder-muted mt-0.5 font-mono text-[10px]">
                UTC: {session.openedAt}
              </div>
            </div>
            <div className="cinder-elevated rounded-lg p-3">
              <div className="cinder-muted text-[10px] uppercase">
                {t("audits.drawerClosedLocal")}
              </div>
              <div className="mt-1 font-mono font-medium">
                {session.closedAt
                  ? formatLocalDateTime(session.closedAt)
                  : t("audits.drawerStillActive")}
              </div>
              <div className="cinder-muted mt-0.5 font-mono text-[10px]">
                {t("audits.colDuration")}:{" "}
                {session.status === "active"
                  ? `${formatDurationMs(session.durationMs)} (${t("audits.drawerOngoing")})`
                  : formatDurationMs(session.durationMs)}
              </div>
            </div>
            <div className="cinder-elevated rounded-lg p-3">
              <div className="cinder-muted text-[10px] uppercase">
                {t("audits.colActor")}
              </div>
              <div className="mt-1 font-medium">
                {session.actorDisplay === "Anonymous"
                  ? t("common.anonymous")
                  : session.actorDisplay}
              </div>
              {session.sourceName && session.sourceName !== session.actorDisplay && (
                <div className="cinder-muted mt-0.5 text-[10px]">
                  {t("audits.drawerClientName")}: {session.sourceName}
                </div>
              )}
            </div>
            <div className="cinder-elevated rounded-lg p-3">
              <div className="cinder-muted text-[10px] uppercase">
                {t("audits.kpiRelayTraffic")}
              </div>
              <div className="mt-1 font-mono font-medium">
                {totalRelayBytes != null && totalRelayBytes > 0
                  ? `${formatBytes(session.bytesTx)} TX / ${formatBytes(session.bytesRx)} RX`
                  : session.transportMode === "unknown"
                    ? t("audits.drawerZeroRelayUnconfirmed")
                    : t("audits.drawerZeroRelayDirect")}
              </div>
              <div className="cinder-muted mt-0.5 text-[10px]">
                {session.probeRelays.length > 0
                  ? t("audits.drawerExcludesProbes", {
                      n: session.probeRelays.length,
                    })
                  : t("audits.drawerNoProbes")}
              </div>
            </div>
          </div>

          {/* Signaling & Negotiation Timeline */}
          <div className="space-y-2.5">
            <div className="text-xs font-semibold">
              {t("audits.drawerTimeline")}
            </div>
            <ol className="cinder-elevated divide-y divide-[var(--border-hairline)] rounded-xl">
              {session.signalingSteps.map((step, i) => (
                <li key={`${step.stage}-${i}`} className="flex items-start gap-3 px-3.5 py-2.5">
                  <span className="cinder-muted w-16 shrink-0 pt-0.5 text-right font-mono text-[10px]">
                    +{formatDurationMs(step.offsetMs)}
                  </span>
                  <span
                    className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${
                      step.tone === "ok"
                        ? "bg-emerald-500"
                        : step.tone === "warn"
                          ? "bg-amber-500"
                          : step.tone === "err"
                            ? "bg-rose-500"
                            : "bg-sky-500"
                    }`}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{step.stage}</div>
                    <div className="cinder-muted mt-0.5 text-[11px] leading-relaxed">
                      {step.detail}
                    </div>
                  </div>
                </li>
              ))}
            </ol>
          </div>

          {/* Folded Race Probes */}
          {session.probeRelays.length > 0 && (
            <div className="rounded-xl border border-amber-500/25 bg-amber-500/5 p-3.5">
              <div className="flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-300">
                <Layers className="h-3.5 w-3.5" />
                <span>
                  {t("audits.drawerFoldedProbes", {
                    n: session.probeRelays.length,
                  })}
                </span>
              </div>
              <p className="cinder-muted mt-1 text-[11px]">
                {t("audits.drawerFoldedProbesDesc")}
              </p>
              <div className="mt-2.5 space-y-1.5">
                {session.probeRelays.map((probe) => (
                  <div
                    key={probe.id}
                    className="cinder-surface flex flex-wrap items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 font-mono text-[11px]"
                  >
                    <span className="truncate">{probe.relayUuid.slice(0, 18)}…</span>
                    <span className="cinder-muted">
                      {probe.durationMs} ms · {probe.bytesTx} B TX / {probe.bytesRx} B RX
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Collapsed Raw Audit Rows */}
          {session.rawEvents.length > 0 && (
            <div className="cinder-elevated overflow-hidden rounded-xl">
              <button
                type="button"
                onClick={() => setShowRaw((v) => !v)}
                className="flex w-full items-center justify-between px-3.5 py-2.5 text-left font-medium hover:bg-black/5 dark:hover:bg-white/5"
              >
                <span>
                  {t("audits.drawerUnderlyingRaw", {
                    n: session.rawEvents.length,
                  })}
                </span>
                <ChevronDown
                  className={`h-4 w-4 transition-transform ${showRaw ? "rotate-180" : ""}`}
                />
              </button>
              {showRaw && (
                <div className="cinder-border overflow-x-auto border-t">
                  <table className="w-full text-left font-mono text-[10px]">
                    <thead className="cinder-muted border-b border-[var(--border-hairline)]">
                      <tr>
                        <th className="px-3 py-1.5">
                          {t("audits.drawerColTime")}
                        </th>
                        <th className="px-3 py-1.5">
                          {t("audits.colSource")}
                        </th>
                        <th className="px-3 py-1.5">
                          {t("device.colAction")}
                        </th>
                        <th className="px-3 py-1.5">
                          {t("audits.colModeTraffic")}
                        </th>
                        <th className="px-3 py-1.5">
                          {t("audits.colDuration")}
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {session.rawEvents.map((ev) => (
                        <tr key={ev.id}>
                          <td className="whitespace-nowrap px-3 py-1.5">
                            {formatLocalTime(ev.opened_at)}
                          </td>
                          <td className="px-3 py-1.5">{ev.source}</td>
                          <td className="px-3 py-1.5">{ev.action ?? "auth"}</td>
                          <td className="px-3 py-1.5">
                            {ev.relay_mode ?? "—"}
                            {ev.observed_signaling ? ` · ${ev.observed_signaling}` : ""}
                            {ev.bytes_tx != null || ev.bytes_rx != null
                              ? ` (${formatBytes((ev.bytes_tx ?? 0) + (ev.bytes_rx ?? 0))})`
                              : ""}
                          </td>
                          <td className="px-3 py-1.5">
                            {ev.duration_ms != null
                              ? formatDurationMs(ev.duration_ms)
                              : t("audits.open")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default function AuditsView() {
  const { t } = useI18n();
  const user = useAuthStore((s) => s.user);
  const userId = user?.id ?? "anon";
  const canRead = user?.role === "admin" || user?.role === "operator";

  const [tab, setTab] = useState<AuditTab>("connections");
  const [viewMode, setViewMode] = useState<ConnectionViewMode>("sessions");
  const [peerId, setPeerId] = useState("");
  const [transportFilter, setTransportFilter] = useState<TransportMode | "all">("all");
  const [statusFilter, setStatusFilter] = useState<SessionStatus | "all">("all");
  const [eventType, setEventType] = useState("");
  const [fromLocal, setFromLocal] = useState("");
  const [toLocal, setToLocal] = useState("");
  const [pageSize, setPageSize] = useState(100);

  const [selectedSession, setSelectedSession] =
    useState<ConnectionSessionRecord | null>(null);

  // Microsecond cursor history stack: index 0 = first page (null cursor).
  const [cursorStack, setCursorStack] = useState<(AuditCursor | null)[]>([null]);
  const [pageIdx, setPageIdx] = useState(0);
  const [exportBusy, setExportBusy] = useState<"csv" | "json" | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const activeCursor = cursorStack[pageIdx] ?? null;
  const fromIso = toUtcIso(fromLocal);
  const toIso = toUtcIso(toLocal);

  const resetPagination = () => {
    setCursorStack([null]);
    setPageIdx(0);
    setExportError(null);
  };

  const connQuery = useQuery({
    queryKey: [
      "audits",
      "connections",
      userId,
      peerId.trim(),
      fromIso,
      toIso,
      pageSize,
      activeCursor,
    ],
    queryFn: () =>
      adminApi.queryConnAudits({
        peer_id: peerId.trim() || undefined,
        from: fromIso,
        to: toIso,
        pageSize,
        cursor: activeCursor,
      }),
    enabled: canRead && tab === "connections",
  });

  const fileQuery = useQuery({
    queryKey: [
      "audits",
      "files",
      userId,
      peerId.trim(),
      fromIso,
      toIso,
      pageSize,
      activeCursor,
    ],
    queryFn: () =>
      adminApi.queryFileAudits({
        peer_id: peerId.trim() || undefined,
        from: fromIso,
        to: toIso,
        pageSize,
        cursor: activeCursor,
      }),
    enabled: canRead && tab === "files",
  });

  const secQuery = useQuery({
    queryKey: [
      "audits",
      "security",
      userId,
      eventType.trim(),
      fromIso,
      toIso,
      pageSize,
      activeCursor,
    ],
    queryFn: () =>
      adminApi.querySecurityAudits({
        event_type: eventType.trim() || undefined,
        from: fromIso,
        to: toIso,
        pageSize,
        cursor: activeCursor,
      }),
    enabled: canRead && tab === "security",
  });

  const baseSessions = useMemo<ConnectionSessionRecord[]>(() => {
    return aggregateConnAuditsToSessions(connQuery.data?.data ?? []);
  }, [connQuery.data?.data]);

  const rawRows = useMemo<ConnectionAuditItem[]>(() => {
    return connQuery.data?.data ?? [];
  }, [connQuery.data?.data]);

  const filteredSessions = useMemo(() => {
    const q = peerId.trim().toLowerCase();
    const fromMs = fromIso ? Date.parse(fromIso) : null;
    const toMs = toIso ? Date.parse(toIso) : null;
    return baseSessions.filter((s) => {
      if (transportFilter !== "all") {
        if (transportFilter === "p2p") {
          if (
            s.transportMode !== "p2p" &&
            s.transportMode !== "udp_direct" &&
            s.transportMode !== "tcp_direct" &&
            s.transportMode !== "lan_direct"
          ) {
            return false;
          }
        } else if (s.transportMode !== transportFilter) {
          return false;
        }
      }
      if (statusFilter !== "all" && s.status !== statusFilter) {
        return false;
      }
      if (q) {
        const hay = [
          s.targetPeerId,
          s.targetHostname,
          s.sourcePeerId,
          s.sourceHostname,
          s.sourceIp,
          s.actorDisplay,
          s.sessionId,
          s.webclientCorrelationId,
          s.webclientCorrelationId ? `corr:${s.webclientCorrelationId}` : null,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      const openedMs = Date.parse(s.openedAt);
      if (fromMs != null && !Number.isNaN(fromMs) && openedMs < fromMs) {
        return false;
      }
      if (toMs != null && !Number.isNaN(toMs) && openedMs > toMs) {
        return false;
      }
      return true;
    });
  }, [baseSessions, peerId, transportFilter, statusFilter, fromIso, toIso]);

  const filteredRawRows = rawRows;

  const stats = useMemo(
    () => computeSessionStats(filteredSessions),
    [filteredSessions],
  );

  if (!canRead) {
    return (
      <div className="cinder-surface mx-auto max-w-3xl rounded-xl p-10 text-center text-sm text-rose-500">
        {t("audits.noPermission")}
      </div>
    );
  }

  const activeQuery =
    tab === "connections"
      ? connQuery
      : tab === "files"
        ? fileQuery
        : secQuery;
  const total = activeQuery.data?.total ?? 0;
  const nextCursor = activeQuery.data?.next_cursor ?? null;

  const handleNext = () => {
    if (!nextCursor) return;
    setCursorStack((prev) => [...prev.slice(0, pageIdx + 1), nextCursor]);
    setPageIdx((i) => i + 1);
  };

  const handlePrev = () => {
    if (pageIdx <= 0) return;
    setPageIdx((i) => i - 1);
  };

  const handleExport = async (format: "csv" | "json") => {
    setExportError(null);
    setExportBusy(format);
    try {
      const { blob, filename } = await adminApi.downloadAuditExport(tab, format, {
        peer_id: tab !== "security" ? peerId.trim() || undefined : undefined,
        event_type: tab === "security" ? eventType.trim() || undefined : undefined,
        from: fromIso,
        to: toIso,
      });
      const href = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = href;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(href);
    } catch (err) {
      if (err instanceof ApiError && err.status === 413) {
        setExportError(t("audits.exportLimitErr"));
      } else if (err instanceof ApiError) {
        setExportError(err.message);
      } else {
        setExportError(t("audits.exportFailed"));
      }
    } finally {
      setExportBusy(null);
    }
  };

  const establishedTotal = stats.active + stats.closed;
  const segPct = (n: number) =>
    establishedTotal > 0 ? `${Math.round((n / establishedTotal) * 100)}%` : "0%";

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <FileSearch className="h-5 w-5 text-amber-500" />
            {t("audits.title")}
          </h1>
          <p className="cinder-muted text-xs">{t("audits.subtitle")}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={exportBusy !== null}
            onClick={() => void handleExport("csv")}
            className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/60 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5 text-amber-500" />
            {exportBusy === "csv"
              ? t("audits.exportingCsv")
              : t("audits.exportCsv")}
          </button>
          <button
            type="button"
            disabled={exportBusy !== null}
            onClick={() => void handleExport("json")}
            className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/60 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5 text-amber-500" />
            {exportBusy === "json"
              ? t("audits.exportingJson")
              : t("audits.exportJson")}
          </button>
          <button
            type="button"
            onClick={() => void activeQuery.refetch()}
            className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/60"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t("common.refresh")}
          </button>
        </div>
      </div>

      {/* Tabs + View Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2">
          {(
            [
              ["connections", t("audits.tabConnections")],
              ["files", t("audits.tabFiles")],
              ["security", t("audits.tabSecurity")],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => {
                setTab(id);
                resetPagination();
              }}
              className={`rounded-lg px-3.5 py-2 text-xs font-medium transition-colors ${
                tab === id
                  ? "bg-amber-500 text-slate-950 font-semibold"
                  : "cinder-surface hover:border-amber-500/40"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {tab === "connections" && (
          <div className="cinder-surface inline-flex rounded-lg p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setViewMode("sessions")}
              className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                viewMode === "sessions"
                  ? "bg-amber-500 text-slate-950 font-semibold"
                  : "cinder-muted hover:text-[var(--text-primary)]"
              }`}
            >
              {t("audits.byConnection")}
            </button>
            <button
              type="button"
              onClick={() => setViewMode("raw")}
              className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                viewMode === "raw"
                  ? "bg-amber-500 text-slate-950 font-semibold"
                  : "cinder-muted hover:text-[var(--text-primary)]"
              }`}
            >
              {t("audits.rawEvents")}
            </button>
          </div>
        )}
      </div>

      {/* Connection-Centric Summary KPI Cards */}
      {tab === "connections" && viewMode === "sessions" && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="cinder-surface rounded-xl p-4">
            <div className="cinder-muted flex items-center justify-between text-[11px] font-medium uppercase">
              <span>{t("audits.kpiConnections")}</span>
              <Activity className="h-3.5 w-3.5 text-amber-500" />
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-semibold tabular-nums">
                {stats.total}
              </span>
              {stats.active > 0 && (
                <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-300">
                  {t("audits.activeBadge", { n: stats.active })}
                </span>
              )}
              {stats.failed > 0 && (
                <span className="rounded-full bg-rose-500/15 px-2 py-0.5 text-[11px] font-medium text-rose-600 dark:text-rose-300">
                  {t("audits.failedBadge", { n: stats.failed })}
                </span>
              )}
            </div>
            <div className="cinder-muted mt-1 text-[11px]">
              {t("audits.mergedFrom", { n: stats.rawRowsCollapsed })}
              {stats.webclientCount > 0 && (
                <span>
                  {" "}
                  · {t("audits.viaWebClient", { n: stats.webclientCount })}
                </span>
              )}
              {stats.unattributedRelayCount > 0 && (
                <span>
                  {" "}
                  ·{" "}
                  {t("audits.unattributedRelay", {
                    n: stats.unattributedRelayCount,
                  })}
                </span>
              )}
            </div>
          </div>

          <div
            className="cinder-surface rounded-xl p-4"
            title={t("audits.kpiDirectRateTitle")}
          >
            <div className="cinder-muted flex items-center justify-between text-[11px] font-medium uppercase">
              <span>
                {t("audits.kpiDirectRate")}
                {stats.confirmedTransportCount > 0 && (
                  <span className="ml-1 font-normal normal-case opacity-80">
                    {t("audits.confirmedOnly")}
                  </span>
                )}
              </span>
              <Zap className="h-3.5 w-3.5 text-emerald-500" />
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-semibold tabular-nums">
                {stats.directRatePct == null
                  ? "N/A"
                  : `${stats.directRatePct}%`}
              </span>
              <span className="cinder-muted text-[11px]">
                {stats.directRatePct == null
                  ? t("audits.unconfirmedNoSamples")
                  : t("audits.directVsRelay", {
                      direct: stats.directCount,
                      relay: stats.relayCount,
                    })}
                {stats.directRatePct != null && stats.unknownCount > 0
                  ? ` · ${t("audits.unconfirmedCount", { n: stats.unknownCount })}`
                  : ""}
              </span>
            </div>
            <div
              className="mt-2 flex h-1.5 w-full overflow-hidden rounded-full bg-slate-500/20"
              aria-label={t("audits.transportDistLabel")}
            >
              {stats.p2pCount > 0 && (
                <div
                  className="bg-emerald-500"
                  style={{ width: segPct(stats.p2pCount) }}
                  title={`${t("audits.transportDirectP2P")}: ${stats.p2pCount}`}
                />
              )}
              {stats.webrtcCount > 0 && (
                <div
                  className="bg-violet-500"
                  style={{ width: segPct(stats.webrtcCount) }}
                  title={`${t("audits.transportWebrtc")}: ${stats.webrtcCount}`}
                />
              )}
              {stats.udpCount > 0 && (
                <div
                  className="bg-emerald-400"
                  style={{ width: segPct(stats.udpCount) }}
                  title={`${t("audits.transportUdp")}: ${stats.udpCount}`}
                />
              )}
              {stats.tcpCount > 0 && (
                <div
                  className="bg-teal-500"
                  style={{ width: segPct(stats.tcpCount) }}
                  title={`${t("audits.transportTcp")}: ${stats.tcpCount}`}
                />
              )}
              {stats.lanCount > 0 && (
                <div
                  className="bg-sky-500"
                  style={{ width: segPct(stats.lanCount) }}
                  title={`${t("audits.transportLan")}: ${stats.lanCount}`}
                />
              )}
              {stats.relayCount > 0 && (
                <div
                  className="bg-amber-500"
                  style={{ width: segPct(stats.relayCount) }}
                  title={`${t("audits.transportRelay")}: ${stats.relayCount}`}
                />
              )}
            </div>
            <div className="cinder-muted mt-1.5 flex flex-wrap gap-x-2.5 gap-y-0.5 text-[10px]">
              {stats.p2pCount > 0 && (
                <span className="text-emerald-600 dark:text-emerald-300">
                  ● {t("audits.transportDirectP2P")} {stats.p2pCount}
                </span>
              )}
              {stats.webrtcCount > 0 && (
                <span className="text-violet-600 dark:text-violet-300">
                  ● WebRTC {stats.webrtcCount}
                </span>
              )}
              {stats.udpCount > 0 && (
                <span className="text-emerald-600 dark:text-emerald-300">
                  ● UDP {stats.udpCount}
                </span>
              )}
              {stats.tcpCount > 0 && (
                <span className="text-teal-600 dark:text-teal-300">
                  ● TCP {stats.tcpCount}
                </span>
              )}
              {stats.lanCount > 0 && (
                <span className="text-sky-600 dark:text-sky-300">
                  ● LAN {stats.lanCount}
                </span>
              )}
              {stats.relayCount > 0 && (
                <span className="text-amber-600 dark:text-amber-300">
                  ● {t("audits.transportRelay")} {stats.relayCount}
                </span>
              )}
              {stats.unknownCount > 0 && (
                <span>
                  ● {t("common.unknown")} {stats.unknownCount}
                  {stats.observedSignalingCount > 0
                    ? ` ${t("audits.signalHint", { n: stats.observedSignalingCount })}`
                    : ""}
                </span>
              )}
            </div>
          </div>

          <div className="cinder-surface rounded-xl p-4">
            <div className="cinder-muted flex items-center justify-between text-[11px] font-medium uppercase">
              <span>{t("audits.kpiRelayTraffic")}</span>
              <Server className="h-3.5 w-3.5 text-amber-500" />
            </div>
            <div className="mt-1.5 text-2xl font-semibold tabular-nums">
              {formatBytes(stats.totalRelayBytes)}
            </div>
            <div className="cinder-muted mt-1 text-[11px]">
              {t("audits.currentPageAgg", { n: stats.rawRowsCollapsed })}
            </div>
          </div>

          <div className="cinder-surface rounded-xl p-4">
            <div className="cinder-muted flex items-center justify-between text-[11px] font-medium uppercase">
              <span>{t("audits.kpiSessionTime")}</span>
              <Clock className="h-3.5 w-3.5 text-sky-500" />
            </div>
            <div className="mt-1.5 text-2xl font-semibold tabular-nums">
              {formatDurationMs(stats.totalDurationMs)}
            </div>
            <div className="cinder-muted mt-1 text-[11px]">
              {t("audits.acrossEstablished", { n: establishedTotal })}
            </div>
          </div>
        </div>
      )}

      {/* Filters */}
      <div className="cinder-surface grid gap-3 rounded-xl p-4 sm:grid-cols-2 lg:grid-cols-6">
        {tab === "security" ? (
          <input
            type="text"
            value={eventType}
            onChange={(e) => {
              setEventType(e.target.value);
              resetPagination();
            }}
            placeholder={t("audits.eventTypePlaceholder")}
            className="cinder-elevated rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500 lg:col-span-2"
          />
        ) : (
          <div className="relative lg:col-span-2">
            <Search className="cinder-muted pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5" />
            <input
              type="text"
              value={peerId}
              onChange={(e) => {
                setPeerId(e.target.value);
                resetPagination();
              }}
              placeholder={t("audits.peerFilterPlaceholder")}
              className="cinder-elevated w-full rounded-lg py-2 pr-3 pl-8 font-mono text-xs outline-none focus:border-amber-500"
            />
          </div>
        )}

        {tab === "connections" && viewMode === "sessions" && (
          <>
            <select
              value={transportFilter}
              onChange={(e) => {
                setTransportFilter(e.target.value as TransportMode | "all");
                resetPagination();
              }}
              aria-label={t("audits.transportFilterLabel")}
              className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none"
            >
              <option value="all">{t("audits.allTransports")}</option>
              <option value="p2p">{t("audits.transportDirectP2P")}</option>
              <option value="webrtc">{t("audits.transportWebrtc")}</option>
              <option value="udp_direct">{t("audits.transportUdp")}</option>
              <option value="tcp_direct">{t("audits.transportTcp")}</option>
              <option value="lan_direct">{t("audits.transportLan")}</option>
              <option value="relay">{t("audits.relayPort")}</option>
              <option value="unknown">{t("common.unknown")}</option>
            </select>

            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as SessionStatus | "all");
                resetPagination();
              }}
              aria-label={t("audits.statusFilterLabel")}
              className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none"
            >
              <option value="all">{t("audits.allStatus")}</option>
              <option value="active">{t("common.active")}</option>
              <option value="closed">{t("common.closed")}</option>
            </select>
          </>
        )}

        <input
          type="datetime-local"
          value={fromLocal}
          onChange={(e) => {
            setFromLocal(e.target.value);
            resetPagination();
          }}
          aria-label={t("audits.fromTimestamp")}
          className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
        />

        <input
          type="datetime-local"
          value={toLocal}
          onChange={(e) => {
            setToLocal(e.target.value);
            resetPagination();
          }}
          aria-label={t("audits.toTimestamp")}
          className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
        />

        <select
          value={pageSize}
          onChange={(e) => {
            setPageSize(Number(e.target.value));
            resetPagination();
          }}
          aria-label={t("audits.rowsPerPage")}
          className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none"
        >
          <option value={50}>{t("audits.rawPerPage", { n: 50 })}</option>
          <option value={100}>{t("audits.rawPerPage", { n: 100 })}</option>
          <option value={200}>{t("audits.rawPerPage", { n: 200 })}</option>
        </select>

        <button
          type="button"
          onClick={() => {
            setPeerId("");
            setTransportFilter("all");
            setStatusFilter("all");
            setEventType("");
            setFromLocal("");
            setToLocal("");
            resetPagination();
          }}
          className="cinder-elevated rounded-lg px-3 py-2 text-xs font-medium hover:border-amber-500/50"
        >
          {t("audits.clearFilters")}
        </button>
      </div>

      {exportError && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
        >
          {exportError}
        </div>
      )}

      {activeQuery.error && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
        >
          {activeQuery.error instanceof Error
            ? activeQuery.error.message
            : t("audits.loadFailed")}
        </div>
      )}

      {/* Results Table */}
      <div className="cinder-surface overflow-hidden rounded-xl">
        <div className="overflow-x-auto">
          {tab === "connections" && viewMode === "sessions" && (
            <table className="w-full text-left text-xs">
              <thead className="cinder-border cinder-muted border-b text-[11px] uppercase">
                <tr>
                  <th className="px-4 py-2.5">{t("audits.colStatus")}</th>
                  <th className="px-4 py-2.5">{t("audits.colSource")}</th>
                  <th className="px-4 py-2.5">{t("audits.colTarget")}</th>
                  <th className="px-4 py-2.5">{t("audits.colTransport")}</th>
                  <th className="px-4 py-2.5">{t("audits.colTimeLocal")}</th>
                  <th className="px-4 py-2.5 text-right">
                    {t("audits.colDuration")}
                  </th>
                  <th className="px-4 py-2.5 text-right">
                    {t("audits.colActor")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {filteredSessions.map((sess) => {
                  const isSelected = selectedSession?.id === sess.id;
                  const sourceTitle =
                    sess.sourceHostname ??
                    sess.sourcePeerId ??
                    sess.sourceIp ??
                    t("audits.caller");
                  const sourceMeta = [
                    sess.sourceHostname ? sess.sourcePeerId : null,
                    sess.sourceIp !== sourceTitle ? sess.sourceIp : null,
                  ]
                    .filter(Boolean)
                    .join(" · ");
                  const targetTitle = sess.targetHostname ?? sess.targetPeerId;
                  const targetMeta = [
                    sess.targetHostname ? sess.targetPeerId : null,
                    sess.recordOrigin === "unattributed_relay"
                      ? t("audits.unattributedRelayLabel")
                      : sess.recordOrigin === "webclient_session"
                        ? t("audits.webClientRelay")
                        : t(shortSessionKindKey(sess.sessionKind)),
                  ]
                    .filter(Boolean)
                    .join(" · ");

                  return (
                    <tr
                      key={sess.id}
                      onClick={() => setSelectedSession(sess)}
                      className={`group cursor-pointer transition-colors hover:bg-black/[0.03] dark:hover:bg-white/[0.03] ${
                        isSelected ? "bg-amber-500/10" : ""
                      }`}
                    >
                      <td className="whitespace-nowrap px-4 py-3">
                        <StatusPill status={sess.status} />
                      </td>
                      <td className="max-w-[210px] px-4 py-3">
                        <div className="truncate font-medium">{sourceTitle}</div>
                        <div className="cinder-muted mt-0.5 truncate font-mono text-[11px]">
                          {sourceMeta || "—"}
                        </div>
                      </td>
                      <td className="max-w-[200px] px-4 py-3">
                        <div className="truncate font-semibold">{targetTitle}</div>
                        <div className="cinder-muted mt-0.5 truncate font-mono text-[11px]">
                          {targetMeta || "—"}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <TransportBadge
                          mode={sess.transportMode}
                          observedSignaling={sess.observedSignaling}
                          status={sess.status}
                          bytesTx={sess.bytesTx}
                          bytesRx={sess.bytesRx}
                          failureReason={sess.failureReason}
                          unattributedRelay={sess.recordOrigin === "unattributed_relay"}
                        />
                      </td>
                      <td
                        className="whitespace-nowrap px-4 py-3 font-mono text-[11px]"
                        title={`Opened UTC: ${sess.openedAt}${sess.closedAt ? `\nClosed UTC: ${sess.closedAt}` : ""}`}
                      >
                        <div>
                          {formatLocalTime(sess.openedAt)}{" "}
                          <span className="cinder-muted">→</span>{" "}
                          {sess.closedAt
                            ? formatLocalTime(sess.closedAt)
                            : t("audits.now")}
                        </div>
                        <div className="cinder-muted mt-0.5 text-[10px]">
                          {formatLocalDate(sess.openedAt)}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono font-medium tabular-nums">
                        {formatDurationMs(sess.durationMs)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right">
                        <span className="inline-flex items-center justify-end gap-1.5">
                          <span className="cinder-muted">
                            {sess.actorDisplay === "Anonymous"
                              ? t("common.anonymous")
                              : sess.actorDisplay}
                          </span>
                          <ChevronRight className="cinder-muted h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5 group-hover:text-amber-500" />
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {!connQuery.isLoading && filteredSessions.length === 0 && (
                  <tr>
                    <td colSpan={7} className="cinder-muted px-4 py-10 text-center">
                      {t("audits.emptySessions")}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}

          {tab === "connections" && viewMode === "raw" && (
            <table className="w-full text-left text-xs">
              <thead className="cinder-border cinder-muted border-b text-[11px] uppercase">
                <tr>
                  <th className="px-4 py-2.5">{t("audits.colOpenedUtc")}</th>
                  <th className="px-4 py-2.5">{t("audits.colSource")}</th>
                  <th className="px-4 py-2.5">{t("audits.colTargetPeer")}</th>
                  <th className="px-4 py-2.5">{t("audits.colActor")}</th>
                  <th className="px-4 py-2.5">{t("audits.colModeTraffic")}</th>
                  <th className="px-4 py-2.5">{t("audits.colDuration")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {filteredRawRows.map((row) => (
                  <tr key={row.id}>
                    <td className="cinder-muted whitespace-nowrap px-4 py-2.5 font-mono text-[11px]">
                      {row.opened_at}
                    </td>
                    <td className="px-4 py-2.5 font-mono">
                      {row.source_peer_id ?? row.source_ip ?? row.source}
                    </td>
                    <td className="px-4 py-2.5 font-mono font-medium">
                      {row.target_peer_id}
                    </td>
                    <td className="px-4 py-2.5">
                      {row.actor_display ?? t("common.anonymous")}
                    </td>
                    <td className="cinder-muted px-4 py-2.5">
                      {row.relay_mode ?? row.source}
                      {row.observed_signaling ? ` · ${row.observed_signaling}` : ""}
                      {row.bytes_tx != null || row.bytes_rx != null
                        ? ` (${formatBytes((row.bytes_tx ?? 0) + (row.bytes_rx ?? 0))})`
                        : ""}
                    </td>
                    <td className="cinder-muted px-4 py-2.5 font-mono">
                      {row.duration_ms != null
                        ? `${Math.round(row.duration_ms / 1000)}s`
                        : t("audits.open")}
                    </td>
                  </tr>
                ))}
                {!connQuery.isLoading && filteredRawRows.length === 0 && (
                  <tr>
                    <td colSpan={6} className="cinder-muted px-4 py-8 text-center">
                      {t("audits.emptyRaw")}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}

          {tab === "files" && (
            <table className="w-full text-left text-xs">
              <thead className="cinder-border cinder-muted border-b text-[11px] uppercase">
                <tr>
                  <th className="px-4 py-2.5">{t("audits.colTimeUtc")}</th>
                  <th className="px-4 py-2.5">{t("audits.colDirection")}</th>
                  <th className="px-4 py-2.5">{t("audits.colTargetPeer")}</th>
                  <th className="px-4 py-2.5">{t("audits.colActor")}</th>
                  <th className="px-4 py-2.5">{t("audits.colPath")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {(fileQuery.data?.data ?? []).map((row) => (
                  <tr key={row.id}>
                    <td className="cinder-muted whitespace-nowrap px-4 py-2.5 font-mono text-[11px]">
                      {row.created_at}
                    </td>
                    <td className="px-4 py-2.5">
                      {row.direction === 0
                        ? t("audits.upload")
                        : t("audits.download")}
                    </td>
                    <td className="px-4 py-2.5 font-mono font-medium">
                      {row.target_peer_id}
                    </td>
                    <td className="px-4 py-2.5">
                      {row.actor_display ?? t("common.anonymous")}
                    </td>
                    <td className="max-w-md truncate px-4 py-2.5 font-mono text-[11px]">
                      {row.path}
                    </td>
                  </tr>
                ))}
                {!fileQuery.isLoading && (fileQuery.data?.data.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5} className="cinder-muted px-4 py-8 text-center">
                      {t("audits.emptyFiles")}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}

          {tab === "security" && (
            <table className="w-full text-left text-xs">
              <thead className="cinder-border cinder-muted border-b text-[11px] uppercase">
                <tr>
                  <th className="px-4 py-2.5">{t("audits.colTimeUtc")}</th>
                  <th className="px-4 py-2.5">{t("audits.colEvent")}</th>
                  <th className="px-4 py-2.5">{t("audits.colActor")}</th>
                  <th className="px-4 py-2.5">{t("audits.colIp")}</th>
                  <th className="px-4 py-2.5">{t("audits.colTarget")}</th>
                  <th className="px-4 py-2.5">{t("audits.colMetadata")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {(secQuery.data?.data ?? []).map((row) => {
                  const metaObj =
                    row.metadata_json &&
                    typeof row.metadata_json === "object" &&
                    !Array.isArray(row.metadata_json)
                      ? (row.metadata_json as Record<string, unknown>)
                      : null;
                  const correlationId =
                    metaObj && typeof metaObj.session_correlation_id === "string"
                      ? metaObj.session_correlation_id
                      : null;
                  const serializedMeta =
                    row.metadata_json != null
                      ? typeof row.metadata_json === "string"
                        ? row.metadata_json
                        : JSON.stringify(row.metadata_json)
                      : null;
                  return (
                    <tr key={row.id}>
                      <td className="cinder-muted whitespace-nowrap px-4 py-2.5 font-mono text-[11px]">
                        {row.created_at}
                      </td>
                      <td className="px-4 py-2.5 font-mono font-medium">
                        {row.event_type}
                      </td>
                      <td className="px-4 py-2.5">
                        {row.actor_display ??
                          row.actor_username ??
                          t("common.anonymous")}
                      </td>
                      <td className="cinder-muted px-4 py-2.5 font-mono">
                        {row.actor_ip ?? "—"}
                      </td>
                      <td className="cinder-muted px-4 py-2.5 font-mono text-[11px]">
                        {row.target_type
                          ? `${row.target_type}${row.target_id ? `:${row.target_id}` : ""}`
                          : "—"}
                      </td>
                      <td
                        className="max-w-[280px] px-4 py-2.5 font-mono text-[11px]"
                        title={serializedMeta ?? undefined}
                      >
                        {correlationId && (
                          <div className="mb-0.5 inline-flex max-w-full items-center rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-600 dark:text-amber-300">
                            <span className="truncate">corr:{correlationId}</span>
                          </div>
                        )}
                        {serializedMeta ? (
                          <div className="cinder-muted truncate">
                            {serializedMeta}
                          </div>
                        ) : (
                          <span className="cinder-muted">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
                {!secQuery.isLoading && (secQuery.data?.data.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={6} className="cinder-muted px-4 py-8 text-center">
                      {t("audits.emptySecurity")}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}
        </div>

        {/* Cursor Pagination Footer */}
        <div className="cinder-border flex items-center justify-between border-t px-4 py-2.5 text-xs">
          <span className="cinder-muted">
            {tab === "connections" && viewMode === "sessions"
              ? t("audits.pageSessions", {
                  page: pageIdx + 1,
                  shown: filteredSessions.length.toLocaleString(),
                  total: total.toLocaleString(),
                })
              : t("audits.pageRecords", {
                  page: pageIdx + 1,
                  total: total.toLocaleString(),
                })}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={pageIdx <= 0}
              onClick={handlePrev}
              className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              {t("common.prev")}
            </button>
            <button
              type="button"
              disabled={!nextCursor}
              onClick={handleNext}
              className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
            >
              {t("common.next")}
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Slide-over Connection Detail Drawer */}
      {selectedSession && (
        <ConnectionDetailDrawer
          session={selectedSession}
          onClose={() => setSelectedSession(null)}
        />
      )}
    </div>
  );
}
