import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  HelpCircle,
  Radio,
  RefreshCw,
  ShieldAlert,
  Wifi,
  WifiOff,
} from "lucide-react";
import { useI18n } from "../i18n";
import type { ClientHealthStatus } from "../lib/api";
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
  const { t } = useI18n();

  if (state === "online") {
    return (
      <span
        className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
          stale
            ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-600 dark:text-emerald-400/70"
            : "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
        }`}
        title={stale ? t("badge.onlineStaleTitle") : t("badge.online")}
      >
        <Wifi className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{stale ? t("badge.onlineStale") : t("badge.online")}</span>
      </span>
    );
  }
  if (state === "offline") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full border border-slate-400/30 bg-slate-500/10 px-2.5 py-0.5 text-xs font-medium text-slate-600 dark:text-slate-300"
        title={stale ? t("badge.offlineStaleTitle") : t("badge.offline")}
      >
        <WifiOff className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{stale ? t("badge.offlineStale") : t("badge.offline")}</span>
      </span>
    );
  }
  if (disconnected) {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/30 bg-rose-500/10 px-2.5 py-0.5 text-xs font-medium text-rose-700 dark:text-rose-300"
        title={t("badge.unknownTitle")}
      >
        <HelpCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{t("badge.unknown")}</span>
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-300"
      title={t("badge.syncingTitle")}
    >
      <HelpCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>{t("badge.syncing")}</span>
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
  const { t } = useI18n();
  const pad = compact ? "px-1.5 py-0.5 text-[11px]" : "px-2 py-0.5 text-xs";
  if (status === "approved") {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-md border border-sky-500/25 bg-sky-500/10 font-medium text-sky-700 dark:text-sky-300 ${pad}`}
      >
        <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{t("badge.approved")}</span>
      </span>
    );
  }
  if (status === "pending") {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 font-medium text-amber-700 dark:text-amber-300 ${pad}`}
      >
        <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{t("badge.pending")}</span>
      </span>
    );
  }
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 font-medium text-rose-700 dark:text-rose-300 ${pad}`}
    >
      <ShieldAlert className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>{t("badge.blocked")}</span>
    </span>
  );
}

export function ClientHealthBadge({
  health,
  compact = false,
  title,
}: {
  health?: ClientHealthStatus;
  compact?: boolean;
  title?: string;
}) {
  const { t } = useI18n();
  if (!health || health === "healthy") {
    return null;
  }
  const pad = compact ? "px-1.5 py-0.5 text-[11px]" : "px-2 py-0.5 text-xs";
  if (health === "unsupported_version") {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-md border border-rose-500/35 bg-rose-500/10 font-medium text-rose-700 dark:text-rose-300 ${pad}`}
        title={title ?? t("badge.unsupportedVersion")}
      >
        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{t("badge.unsupportedVersion")}</span>
      </span>
    );
  }
  if (health === "key_or_protocol_error") {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-md border border-rose-500/35 bg-rose-500/10 font-medium text-rose-700 dark:text-rose-300 ${pad}`}
        title={title ?? t("badge.keyOrProtocolError")}
      >
        <ShieldAlert className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{t("badge.keyOrProtocolError")}</span>
      </span>
    );
  }
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border border-amber-500/35 bg-amber-500/10 font-medium text-amber-700 dark:text-amber-300 ${pad}`}
      title={title ?? t("badge.incompleteConfig")}
    >
      <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>{t("badge.incompleteConfig")}</span>
    </span>
  );
}

export function StreamFreshnessPill({
  freshness,
}: {
  freshness: StreamFreshness;
}) {
  const { t } = useI18n();
  if (freshness === "live") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300"
        title={t("badge.liveTitle")}
      >
        <Radio className="h-3.5 w-3.5 animate-pulse" aria-hidden="true" />
        <span>{t("badge.live")}</span>
      </span>
    );
  }
  if (freshness === "syncing") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-700 dark:text-amber-300"
        title={t("badge.reconcilingTitle")}
      >
        <RefreshCw className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
        <span>{t("badge.syncing")}</span>
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-700 dark:text-rose-300"
      title={t("badge.disconnectedTitle")}
    >
      <WifiOff className="h-3.5 w-3.5" aria-hidden="true" />
      <span>{t("badge.disconnected")}</span>
    </span>
  );
}
