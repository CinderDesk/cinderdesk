import {
  CheckCircle2,
  Clock,
  HelpCircle,
  Radio,
  RefreshCw,
  ShieldAlert,
  Wifi,
  WifiOff,
} from "lucide-react";
import type { ConnectivityState, StreamFreshness } from "../store/presence";

export function ConnectivityBadge({
  state,
  stale = false,
  disconnected = false,
}: {
  state: ConnectivityState;
  stale?: boolean;
  disconnected?: boolean;
}) {
  if (state === "online") {
    return (
      <span
        className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
          stale
            ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-600 dark:text-emerald-400/70"
            : "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
        }`}
        title={stale ? "Last known Online before event stream lost sync" : "Online"}
      >
        <Wifi className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{stale ? "Online (stale)" : "Online"}</span>
      </span>
    );
  }
  if (state === "offline") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full border border-slate-400/30 bg-slate-500/10 px-2.5 py-0.5 text-xs font-medium text-slate-600 dark:text-slate-300"
        title={stale ? "Last known Offline before event stream lost sync" : "Offline"}
      >
        <WifiOff className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{stale ? "Offline (stale)" : "Offline"}</span>
      </span>
    );
  }
  if (disconnected) {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/30 bg-rose-500/10 px-2.5 py-0.5 text-xs font-medium text-rose-700 dark:text-rose-300"
        title="Reachability unknown while event stream is disconnected"
      >
        <HelpCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>Unknown</span>
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-300"
      title="Syncing live presence snapshot"
    >
      <HelpCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>Syncing</span>
    </span>
  );
}

export function AdmissionBadge({
  status,
  compact = false,
}: {
  status: "approved" | "pending" | "blocked";
  compact?: boolean;
}) {
  const pad = compact ? "px-1.5 py-0.5 text-[11px]" : "px-2 py-0.5 text-xs";
  if (status === "approved") {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-md border border-sky-500/25 bg-sky-500/10 font-medium text-sky-700 dark:text-sky-300 ${pad}`}
      >
        <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>Approved</span>
      </span>
    );
  }
  if (status === "pending") {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 font-medium text-amber-700 dark:text-amber-300 ${pad}`}
      >
        <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>Pending</span>
      </span>
    );
  }
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 font-medium text-rose-700 dark:text-rose-300 ${pad}`}
    >
      <ShieldAlert className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>Blocked</span>
    </span>
  );
}

export function StreamFreshnessPill({
  freshness,
}: {
  freshness: StreamFreshness;
}) {
  if (freshness === "live") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300"
        title="Real-time SSE event stream connected"
      >
        <Radio className="h-3.5 w-3.5 animate-pulse" aria-hidden="true" />
        <span>Live</span>
      </span>
    );
  }
  if (freshness === "syncing") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-700 dark:text-amber-300"
        title="Reconciling presence snapshot and delta stream"
      >
        <RefreshCw className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
        <span>Syncing</span>
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-700 dark:text-rose-300"
      title="Event stream disconnected; retrying with backoff"
    >
      <WifiOff className="h-3.5 w-3.5" aria-hidden="true" />
      <span>Disconnected</span>
    </span>
  );
}
