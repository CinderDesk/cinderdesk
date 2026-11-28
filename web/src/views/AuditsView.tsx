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
  Sparkles,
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
  formatSessionKindLabel,
  formatTransportLabel,
} from "../lib/connectionSessions";
import {
  DEMO_CONNECTION_SESSIONS,
  DEMO_RAW_AUDIT_ROWS,
} from "../lib/connectionSessionsDemo";
import { formatBytes, formatDurationMs } from "../lib/format";
import { useAuthStore } from "../store/auth";

type AuditTab = "connections" | "files" | "security";
type ConnectionViewMode = "sessions" | "raw";

function isDevDemoMode(): boolean {
  return (
    import.meta.env.DEV &&
    typeof window !== "undefined" &&
    new URLSearchParams(window.location.search).get("demo") === "1"
  );
}

function toUtcIso(localVal: string): string | undefined {
  if (!localVal.trim()) return undefined;
  const parsed = new Date(localVal);
  if (Number.isNaN(parsed.getTime())) return undefined;
  return parsed.toISOString();
}

function StatusPill({ status }: { status: SessionStatus }) {
  if (status === "active") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
        <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-500" />
        Active
      </span>
    );
  }
  if (status === "failed") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-700 dark:text-rose-300">
        <XCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
        Failed
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-slate-400/30 bg-slate-500/10 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:text-slate-300">
      <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
      Closed
    </span>
  );
}

function shortSessionKindLabel(kind: SessionKind): string {
  switch (kind) {
    case "desktop":
      return "Desktop";
    case "file_transfer":
      return "Files";
    case "port_forward":
      return "Tunnel";
    case "terminal":
      return "Terminal";
    case "camera":
      return "Camera";
    default:
      return "Other";
  }
}

function shortFailureTag(reason: string | null): string | null {
  if (!reason) return null;
  const low = reason.toLowerCase();
  if (low.includes("licence_key") || low.includes("key mismatch")) {
    return "Key mismatch";
  }
  if (low.includes("timed out") || low.includes("timeout")) {
    return "Timed out";
  }
  if (low.includes("denied") || low.includes("policy")) {
    return "Denied";
  }
  return "Error";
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
  if (status === "failed") {
    const tag = shortFailureTag(failureReason ?? null);
    return (
      <span
        className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-700 dark:text-rose-300"
        title={failureReason ?? "Connection failed"}
      >
        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{tag ? `Failed · ${tag}` : "Failed"}</span>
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
          <span>Direct P2P</span>
        </span>
      );
    case "webrtc":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-violet-500/30 bg-violet-500/10 px-2 py-0.5 text-[11px] font-medium text-violet-700 dark:text-violet-300">
          <Radio className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>WebRTC Direct</span>
        </span>
      );
    case "udp_direct":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
          <Zap className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>UDP Direct</span>
        </span>
      );
    case "tcp_direct":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-teal-500/30 bg-teal-500/10 px-2 py-0.5 text-[11px] font-medium text-teal-700 dark:text-teal-300">
          <Network className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>TCP Direct</span>
        </span>
      );
    case "lan_direct":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-700 dark:text-sky-300">
          <Wifi className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>LAN Direct</span>
        </span>
      );
    case "relay":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
          <Server className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>{unattributedRelay ? "Relay (Unattributed)" : "Relay"}</span>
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
            title="Only server-side signaling was observed; actual data-plane transport is not client-confirmed."
          >
            <Activity className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>Unknown · {formatObservedSignalingLabel(observedSignaling)}</span>
          </span>
        );
      }
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-slate-400/30 bg-slate-500/10 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:text-slate-300">
          <Activity className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>{formatTransportLabel(mode)}</span>
        </span>
      );
  }
}

function SessionKindChip({ kind }: { kind: SessionKind }) {
  const Icon =
    kind === "file_transfer"
      ? FolderSync
      : kind === "terminal"
        ? Terminal
        : Monitor;
  return (
    <span className="cinder-muted inline-flex items-center gap-1 text-[11px]">
      <Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>{formatSessionKindLabel(kind)}</span>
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
      aria-label="Connection Session Details"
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
                  <span>Unattributed Relay Observation</span>
                </span>
              ) : (
                <SessionKindChip kind={session.sessionKind} />
              )}
            </div>
            <h2 className="truncate text-sm font-semibold">
              {session.sourceHostname ?? session.sourcePeerId ?? session.sourceIp ?? "Caller"}{" "}
              <span className="cinder-muted font-normal">→</span>{" "}
              {session.targetHostname ?? session.targetPeerId}
            </h2>
            <p className="cinder-muted font-mono text-[11px]">
              Session {session.sessionId ?? session.id}
              {session.connId ? ` · conn #${session.connId}` : ""}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close connection details"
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
                <div className="font-semibold">Connection Failed</div>
                <div className="text-[11px] leading-relaxed">
                  {session.failureReason}
                </div>
              </div>
            </div>
          )}

          {/* Endpoint Topology */}
          <div className="cinder-elevated rounded-xl p-4">
            <div className="cinder-muted mb-2.5 text-[11px] font-medium uppercase tracking-wide">
              Connection Path
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_auto_1fr] sm:items-center">
              <div className="cinder-surface rounded-lg p-3">
                <div className="cinder-muted text-[10px] uppercase">Controller (Source)</div>
                <div className="mt-0.5 truncate font-semibold">
                  {session.sourceHostname ?? session.sourceName ?? "Unknown Host"}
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
                  {formatTransportLabel(session.transportMode)}
                </span>
              </div>

              <div className="cinder-surface rounded-lg p-3">
                <div className="cinder-muted text-[10px] uppercase">Controlled (Target)</div>
                <div className="mt-0.5 truncate font-semibold">
                  {session.targetHostname ?? session.targetPeerId}
                </div>
                <div className="cinder-muted mt-0.5 font-mono text-[11px]">
                  ID: {session.targetPeerId}
                </div>
                <div className="cinder-muted text-[11px]">
                  Platform: {session.targetPlatform ?? "—"}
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
              <div className="cinder-muted text-[10px] uppercase">Opened (Local)</div>
              <div className="mt-1 font-mono font-medium">
                {formatLocalDateTime(session.openedAt)}
              </div>
              <div className="cinder-muted mt-0.5 font-mono text-[10px]">
                UTC: {session.openedAt}
              </div>
            </div>
            <div className="cinder-elevated rounded-lg p-3">
              <div className="cinder-muted text-[10px] uppercase">Closed (Local)</div>
              <div className="mt-1 font-mono font-medium">
                {session.closedAt ? formatLocalDateTime(session.closedAt) : "Still active"}
              </div>
              <div className="cinder-muted mt-0.5 font-mono text-[10px]">
                Duration:{" "}
                {session.status === "active"
                  ? `${formatDurationMs(session.durationMs)} (ongoing)`
                  : formatDurationMs(session.durationMs)}
              </div>
            </div>
            <div className="cinder-elevated rounded-lg p-3">
              <div className="cinder-muted text-[10px] uppercase">Actor</div>
              <div className="mt-1 font-medium">{session.actorDisplay}</div>
              {session.sourceName && session.sourceName !== session.actorDisplay && (
                <div className="cinder-muted mt-0.5 text-[10px]">
                  Client name: {session.sourceName}
                </div>
              )}
            </div>
            <div className="cinder-elevated rounded-lg p-3">
              <div className="cinder-muted text-[10px] uppercase">Relay Traffic</div>
              <div className="mt-1 font-mono font-medium">
                {totalRelayBytes != null && totalRelayBytes > 0
                  ? `${formatBytes(session.bytesTx)} TX / ${formatBytes(session.bytesRx)} RX`
                  : session.transportMode === "unknown"
                    ? "0 B server relay (data plane unconfirmed)"
                    : "0 B (Direct P2P)"}
              </div>
              <div className="cinder-muted mt-0.5 text-[10px]">
                {session.probeRelays.length > 0
                  ? `Excludes ${session.probeRelays.length} discarded race probe(s)`
                  : "No standby relay probes"}
              </div>
            </div>
          </div>

          {/* Signaling & Negotiation Timeline */}
          <div className="space-y-2.5">
            <div className="text-xs font-semibold">Negotiation & Connection Timeline</div>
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
                  Folded Race-Probe Relay Legs ({session.probeRelays.length})
                </span>
              </div>
              <p className="cinder-muted mt-1 text-[11px]">
                RustDesk races direct P2P and standby relay legs in parallel. These sub-1 KB
                probes were folded out of the main table so they do not misreport direct
                sessions as relayed.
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
                  Underlying Raw Audit Events ({session.rawEvents.length} rows merged)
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
                        <th className="px-3 py-1.5">Time</th>
                        <th className="px-3 py-1.5">Source</th>
                        <th className="px-3 py-1.5">Action</th>
                        <th className="px-3 py-1.5">Mode / Bytes</th>
                        <th className="px-3 py-1.5">Duration</th>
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
                              : "open"}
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
  const demoMode = isDevDemoMode();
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
    enabled: !demoMode && canRead && tab === "connections",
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
    enabled: !demoMode && canRead && tab === "files",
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
    enabled: !demoMode && canRead && tab === "security",
  });

  const baseSessions = useMemo<ConnectionSessionRecord[]>(() => {
    if (demoMode) {
      return DEMO_CONNECTION_SESSIONS;
    }
    return aggregateConnAuditsToSessions(connQuery.data?.data ?? []);
  }, [demoMode, connQuery.data?.data]);

  const rawRows = useMemo<ConnectionAuditItem[]>(() => {
    if (demoMode) {
      return DEMO_RAW_AUDIT_ROWS;
    }
    return connQuery.data?.data ?? [];
  }, [demoMode, connQuery.data?.data]);

  const filteredSessions = useMemo(() => {
    const q = peerId.trim().toLowerCase();
    const fromMs = fromIso ? Date.parse(fromIso) : null;
    const toMs = toIso ? Date.parse(toIso) : null;
    return baseSessions.filter((s) => {
      if (transportFilter !== "all" && s.transportMode !== transportFilter) {
        return false;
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

  const filteredRawRows = useMemo(() => {
    if (!demoMode) return rawRows;
    const q = peerId.trim().toLowerCase();
    return rawRows.filter((row) => {
      if (!q) return true;
      const hay = [
        row.target_peer_id,
        row.source_peer_id,
        row.source_ip,
        row.relay_mode,
        row.observed_signaling,
        row.source,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [demoMode, rawRows, peerId]);

  const stats = useMemo(
    () => computeSessionStats(filteredSessions),
    [filteredSessions],
  );

  if (!canRead) {
    return (
      <div className="cinder-surface mx-auto max-w-3xl rounded-xl p-10 text-center text-sm text-rose-500">
        Operator or Administrator privileges are required to view audit logs.
      </div>
    );
  }

  const activeQuery =
    tab === "connections"
      ? connQuery
      : tab === "files"
        ? fileQuery
        : secQuery;
  const total =
    demoMode && tab === "connections"
      ? viewMode === "sessions"
        ? filteredSessions.length
        : filteredRawRows.length
      : (activeQuery.data?.total ?? 0);
  const nextCursor = demoMode ? null : (activeQuery.data?.next_cursor ?? null);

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
    if (demoMode) {
      const payload =
        format === "json"
          ? JSON.stringify(filteredSessions, null, 2)
          : [
              "opened_at,closed_at,status,transport_mode,session_kind,source_peer_id,source_ip,target_peer_id,duration_ms,bytes_tx,bytes_rx,actor",
              ...filteredSessions.map((s) =>
                [
                  s.openedAt,
                  s.closedAt ?? "",
                  s.status,
                  s.transportMode,
                  s.sessionKind,
                  s.sourcePeerId ?? "",
                  s.sourceIp ?? "",
                  s.targetPeerId,
                  s.durationMs ?? "",
                  s.bytesTx ?? "",
                  s.bytesRx ?? "",
                  s.actorDisplay,
                ].join(","),
              ),
            ].join("\n");
      const blob = new Blob([payload], {
        type: format === "json" ? "application/json" : "text/csv",
      });
      const href = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = href;
      a.download = `cinderdesk-connections-demo.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(href);
      return;
    }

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
        setExportError(
          "Export exceeds the 50,000-row / 32 MiB snapshot limit. Narrow your date range or filter and try again.",
        );
      } else if (err instanceof ApiError) {
        setExportError(err.message);
      } else {
        setExportError("Failed to export audit logs.");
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
            Connection & Audit Logs
          </h1>
          <p className="cinder-muted text-xs">
            Session-centric connection history with transport classification, file transfers, and security events
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={exportBusy !== null}
            onClick={() => void handleExport("csv")}
            className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/60 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5 text-amber-500" />
            {exportBusy === "csv" ? "Exporting CSV..." : "Export CSV"}
          </button>
          <button
            type="button"
            disabled={exportBusy !== null}
            onClick={() => void handleExport("json")}
            className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/60 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5 text-amber-500" />
            {exportBusy === "json" ? "Exporting JSON..." : "Export JSON"}
          </button>
          {!demoMode && (
            <button
              type="button"
              onClick={() => void activeQuery.refetch()}
              className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/60"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          )}
        </div>
      </div>

      {/* Interactive Demo Banner */}
      {demoMode && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs">
          <div className="flex items-start gap-2.5">
            <Sparkles className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
            <div>
              <div className="font-semibold text-amber-700 dark:text-amber-300">
                Interactive Connection-Centric Redesign Preview
              </div>
              <p className="cinder-muted mt-0.5 text-[11px]">
                Populated with real session shapes from{" "}
                <span className="font-mono">cudev.ztoy.me</span> (
                <span className="font-mono">niedemac-mini</span>,{" "}
                <span className="font-mono">niedemacbook-pro</span>,{" "}
                <span className="font-mono">desktop-p0av5jj</span>). Click any row to
                inspect its signaling timeline, folded race probes, and merged raw rows.
              </p>
            </div>
          </div>
          <div className="inline-flex rounded-lg border border-amber-500/30 bg-[var(--surface)] p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setViewMode("sessions")}
              className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                viewMode === "sessions"
                  ? "bg-amber-500 text-slate-950 font-semibold"
                  : "cinder-muted hover:text-[var(--text-primary)]"
              }`}
            >
              By Connection (New)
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
              Raw Rows (Old)
            </button>
          </div>
        </div>
      )}

      {/* Tabs + View Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2">
          {(
            [
              ["connections", "Connections"],
              ["files", "File Transfers"],
              ["security", "Security Events"],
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

        {tab === "connections" && !demoMode && (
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
              By Connection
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
              Raw Events
            </button>
          </div>
        )}
      </div>

      {/* Connection-Centric Summary KPI Cards */}
      {tab === "connections" && viewMode === "sessions" && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="cinder-surface rounded-xl p-4">
            <div className="cinder-muted flex items-center justify-between text-[11px] font-medium uppercase">
              <span>Connections</span>
              <Activity className="h-3.5 w-3.5 text-amber-500" />
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-semibold tabular-nums">
                {stats.total}
              </span>
              {stats.active > 0 && (
                <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-300">
                  {stats.active} active
                </span>
              )}
              {stats.failed > 0 && (
                <span className="rounded-full bg-rose-500/15 px-2 py-0.5 text-[11px] font-medium text-rose-600 dark:text-rose-300">
                  {stats.failed} failed
                </span>
              )}
            </div>
            <div className="cinder-muted mt-1 text-[11px]">
              Merged from {stats.rawRowsCollapsed} raw audit events
              {stats.unattributedRelayCount > 0 && (
                <span>
                  {" "}
                  · +{stats.unattributedRelayCount} unattributed relay leg
                  {stats.unattributedRelayCount === 1 ? "" : "s"}
                </span>
              )}
            </div>
          </div>

          <div
            className="cinder-surface rounded-xl p-4"
            title="Calculated strictly over sessions with a confirmed data-plane transport (direct vs server relay). Unconfirmed/signaling-only sessions are excluded."
          >
            <div className="cinder-muted flex items-center justify-between text-[11px] font-medium uppercase">
              <span>
                Direct P2P Rate
                {stats.confirmedTransportCount > 0 && (
                  <span className="ml-1 font-normal normal-case opacity-80">
                    (confirmed only)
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
                  ? "Unconfirmed (no confirmed transport samples)"
                  : `${stats.directCount} direct / ${stats.relayCount} relay`}
                {stats.directRatePct != null && stats.unknownCount > 0
                  ? ` · ${stats.unknownCount} unconfirmed`
                  : ""}
              </span>
            </div>
            <div
              className="mt-2 flex h-1.5 w-full overflow-hidden rounded-full bg-slate-500/20"
              aria-label="Transport distribution bar"
            >
              {stats.p2pCount > 0 && (
                <div
                  className="bg-emerald-500"
                  style={{ width: segPct(stats.p2pCount) }}
                  title={`Direct P2P: ${stats.p2pCount}`}
                />
              )}
              {stats.webrtcCount > 0 && (
                <div
                  className="bg-violet-500"
                  style={{ width: segPct(stats.webrtcCount) }}
                  title={`WebRTC: ${stats.webrtcCount}`}
                />
              )}
              {stats.udpCount > 0 && (
                <div
                  className="bg-emerald-400"
                  style={{ width: segPct(stats.udpCount) }}
                  title={`UDP Direct: ${stats.udpCount}`}
                />
              )}
              {stats.tcpCount > 0 && (
                <div
                  className="bg-teal-500"
                  style={{ width: segPct(stats.tcpCount) }}
                  title={`TCP Direct: ${stats.tcpCount}`}
                />
              )}
              {stats.lanCount > 0 && (
                <div
                  className="bg-sky-500"
                  style={{ width: segPct(stats.lanCount) }}
                  title={`LAN Direct: ${stats.lanCount}`}
                />
              )}
              {stats.relayCount > 0 && (
                <div
                  className="bg-amber-500"
                  style={{ width: segPct(stats.relayCount) }}
                  title={`Relay: ${stats.relayCount}`}
                />
              )}
            </div>
            <div className="cinder-muted mt-1.5 flex flex-wrap gap-x-2.5 gap-y-0.5 text-[10px]">
              {stats.p2pCount > 0 && (
                <span className="text-emerald-600 dark:text-emerald-300">
                  ● Direct P2P {stats.p2pCount}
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
                  ● Relay {stats.relayCount}
                </span>
              )}
              {stats.unknownCount > 0 && (
                <span>
                  ● Unknown {stats.unknownCount}
                  {stats.observedSignalingCount > 0
                    ? ` (${stats.observedSignalingCount} signal hint)`
                    : ""}
                </span>
              )}
            </div>
          </div>

          <div className="cinder-surface rounded-xl p-4">
            <div className="cinder-muted flex items-center justify-between text-[11px] font-medium uppercase">
              <span>Relay Traffic</span>
              <Server className="h-3.5 w-3.5 text-amber-500" />
            </div>
            <div className="mt-1.5 text-2xl font-semibold tabular-nums">
              {formatBytes(stats.totalRelayBytes)}
            </div>
            <div className="cinder-muted mt-1 text-[11px]">
              Current page aggregation ({stats.rawRowsCollapsed} raw events)
            </div>
          </div>

          <div className="cinder-surface rounded-xl p-4">
            <div className="cinder-muted flex items-center justify-between text-[11px] font-medium uppercase">
              <span>Total Session Time</span>
              <Clock className="h-3.5 w-3.5 text-sky-500" />
            </div>
            <div className="mt-1.5 text-2xl font-semibold tabular-nums">
              {formatDurationMs(stats.totalDurationMs)}
            </div>
            <div className="cinder-muted mt-1 text-[11px]">
              Across {establishedTotal} established session{establishedTotal === 1 ? "" : "s"}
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
            placeholder="Event type (e.g. auth.admin_login)"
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
              placeholder={
                demoMode
                  ? "Search device, Peer ID, IP, or actor..."
                  : "Filter by exact target Peer ID..."
              }
              className="cinder-elevated w-full rounded-lg py-2 pr-3 pl-8 font-mono text-xs outline-none focus:border-amber-500"
            />
          </div>
        )}

        {tab === "connections" && viewMode === "sessions" ? (
          <>
            <select
              value={transportFilter}
              onChange={(e) => {
                setTransportFilter(e.target.value as TransportMode | "all");
                resetPagination();
              }}
              aria-label="Filter by transport mode"
              className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none"
            >
              <option value="all">All Transports</option>
              <option value="p2p">Direct P2P</option>
              <option value="webrtc">WebRTC Direct</option>
              {demoMode && <option value="udp_direct">UDP Direct</option>}
              {demoMode && <option value="tcp_direct">TCP Direct</option>}
              {demoMode && <option value="lan_direct">LAN Direct</option>}
              <option value="relay">Relay (:21117)</option>
              <option value="unknown">Unknown</option>
            </select>

            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as SessionStatus | "all");
                resetPagination();
              }}
              aria-label="Filter by connection status"
              className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none"
            >
              <option value="all">All Status</option>
              <option value="active">Active</option>
              <option value="closed">Closed</option>
              <option value="failed">Failed</option>
            </select>
          </>
        ) : (
          <>
            <input
              type="datetime-local"
              value={fromLocal}
              onChange={(e) => {
                setFromLocal(e.target.value);
                resetPagination();
              }}
              aria-label="From timestamp"
              className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
            />

            <input
              type="datetime-local"
              value={toLocal}
              onChange={(e) => {
                setToLocal(e.target.value);
                resetPagination();
              }}
              aria-label="To timestamp"
              className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
            />
          </>
        )}

        <select
          value={pageSize}
          onChange={(e) => {
            setPageSize(Number(e.target.value));
            resetPagination();
          }}
          aria-label="Rows per page"
          className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none"
        >
          <option value={50}>50 raw / page</option>
          <option value={100}>100 raw / page</option>
          <option value={200}>200 raw / page</option>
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
          Clear Filters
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

      {!demoMode && activeQuery.error && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
        >
          {activeQuery.error instanceof Error
            ? activeQuery.error.message
            : "Failed to load audit logs."}
        </div>
      )}

      {/* Results Table */}
      <div className="cinder-surface overflow-hidden rounded-xl">
        <div className="overflow-x-auto">
          {tab === "connections" && viewMode === "sessions" && (
            <table className="w-full text-left text-xs">
              <thead className="cinder-border cinder-muted border-b text-[11px] uppercase">
                <tr>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Source</th>
                  <th className="px-4 py-2.5">Target</th>
                  <th className="px-4 py-2.5">Transport</th>
                  <th className="px-4 py-2.5">Time (Local)</th>
                  <th className="px-4 py-2.5 text-right">Duration</th>
                  <th className="px-4 py-2.5 text-right">Actor</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {filteredSessions.map((sess) => {
                  const isSelected = selectedSession?.id === sess.id;
                  const sourceTitle =
                    sess.sourceHostname ?? sess.sourcePeerId ?? sess.sourceIp ?? "Caller";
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
                      ? "Unattributed Relay"
                      : shortSessionKindLabel(sess.sessionKind),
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
                          {sess.closedAt ? formatLocalTime(sess.closedAt) : "now"}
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
                          <span className="cinder-muted">{sess.actorDisplay}</span>
                          <ChevronRight className="cinder-muted h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5 group-hover:text-amber-500" />
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {!connQuery.isLoading && filteredSessions.length === 0 && (
                  <tr>
                    <td colSpan={7} className="cinder-muted px-4 py-10 text-center">
                      No connection sessions match the current filter.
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
                  <th className="px-4 py-2.5">Opened (UTC)</th>
                  <th className="px-4 py-2.5">Source</th>
                  <th className="px-4 py-2.5">Target Peer</th>
                  <th className="px-4 py-2.5">Actor</th>
                  <th className="px-4 py-2.5">Mode / Traffic</th>
                  <th className="px-4 py-2.5">Duration</th>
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
                      {row.actor_display ?? "Anonymous"}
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
                        : "open"}
                    </td>
                  </tr>
                ))}
                {!connQuery.isLoading && filteredRawRows.length === 0 && (
                  <tr>
                    <td colSpan={6} className="cinder-muted px-4 py-8 text-center">
                      No connection audit records match the current filter.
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
                  <th className="px-4 py-2.5">Time (UTC)</th>
                  <th className="px-4 py-2.5">Direction</th>
                  <th className="px-4 py-2.5">Target Peer</th>
                  <th className="px-4 py-2.5">Actor</th>
                  <th className="px-4 py-2.5">Path</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {(fileQuery.data?.data ?? []).map((row) => (
                  <tr key={row.id}>
                    <td className="cinder-muted whitespace-nowrap px-4 py-2.5 font-mono text-[11px]">
                      {row.created_at}
                    </td>
                    <td className="px-4 py-2.5">
                      {row.direction === 0 ? "Upload" : "Download"}
                    </td>
                    <td className="px-4 py-2.5 font-mono font-medium">
                      {row.target_peer_id}
                    </td>
                    <td className="px-4 py-2.5">
                      {row.actor_display ?? "Anonymous"}
                    </td>
                    <td className="max-w-md truncate px-4 py-2.5 font-mono text-[11px]">
                      {row.path}
                    </td>
                  </tr>
                ))}
                {!fileQuery.isLoading && (fileQuery.data?.data.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5} className="cinder-muted px-4 py-8 text-center">
                      No file audit records match the current filter.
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
                  <th className="px-4 py-2.5">Time (UTC)</th>
                  <th className="px-4 py-2.5">Event</th>
                  <th className="px-4 py-2.5">Actor</th>
                  <th className="px-4 py-2.5">IP</th>
                  <th className="px-4 py-2.5">Target</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {(secQuery.data?.data ?? []).map((row) => (
                  <tr key={row.id}>
                    <td className="cinder-muted whitespace-nowrap px-4 py-2.5 font-mono text-[11px]">
                      {row.created_at}
                    </td>
                    <td className="px-4 py-2.5 font-mono font-medium">
                      {row.event_type}
                    </td>
                    <td className="px-4 py-2.5">
                      {row.actor_display ?? row.actor_username ?? "Anonymous"}
                    </td>
                    <td className="cinder-muted px-4 py-2.5 font-mono">
                      {row.actor_ip ?? "—"}
                    </td>
                    <td className="cinder-muted px-4 py-2.5 font-mono text-[11px]">
                      {row.target_type
                        ? `${row.target_type}${row.target_id ? `:${row.target_id}` : ""}`
                        : "—"}
                    </td>
                  </tr>
                ))}
                {!secQuery.isLoading && (secQuery.data?.data.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5} className="cinder-muted px-4 py-8 text-center">
                      No security audit records match the current filter.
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
            Page {pageIdx + 1} · {total.toLocaleString()}{" "}
            {tab === "connections" && viewMode === "sessions"
              ? "connections"
              : "matching records"}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={pageIdx <= 0}
              onClick={handlePrev}
              className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Prev
            </button>
            <button
              type="button"
              disabled={!nextCursor}
              onClick={handleNext}
              className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
            >
              Next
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
