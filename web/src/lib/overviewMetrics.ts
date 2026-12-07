import type { AdminDevice } from "./api";
import type { ConnectionSessionRecord } from "./connectionSessions";
import {
  type PeerLiveRecord,
  type StreamFreshness,
  resolveConnectivity,
} from "../store/presence";

export type PlatformCategory =
  | "windows"
  | "macos"
  | "linux"
  | "android"
  | "ios"
  | "other";

export interface PlatformBucket {
  category: PlatformCategory;
  count: number;
  pct: number;
}

export interface HourlyActivityBucket {
  /** Start of the UTC hour bucket in epoch ms. */
  startMs: number;
  /** Compact local HH:00 label. */
  label: string;
  total: number;
  direct: number;
  relay: number;
  failed: number;
  other: number;
}

export interface QuickConnectDevice {
  device: AdminDevice;
  displayIp: string;
  lastSeen: string | null;
  canConnectBrowser: boolean;
}

/**
 * Formats server uptime in seconds into a concise human-readable duration
 * (e.g. `4d 6h`, `12h 30m`, `8m`, `45s`).
 */
export function formatUptime(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "—";
  const whole = Math.floor(seconds);
  const days = Math.floor(whole / 86_400);
  const hours = Math.floor((whole % 86_400) / 3600);
  const mins = Math.floor((whole % 3600) / 60);
  const secs = whole % 60;
  if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
  if (hours > 0) return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
  if (mins > 0) return `${mins}m`;
  return `${secs}s`;
}

/**
 * Computes clamped integer online percentage (`0..100`), or `null` when total is 0.
 */
export function computeOnlineRatePct(
  online: number,
  total: number,
): number | null {
  if (!Number.isFinite(total) || total <= 0) return null;
  const clamped = Math.max(0, Math.min(online, total));
  return Math.round((clamped / total) * 100);
}

/**
 * Classifies a device's platform / OS telemetry string into a normalized category.
 */
export function classifyDevicePlatform(
  platform: string | null | undefined,
  os: string | null | undefined,
): PlatformCategory {
  const combined = `${platform ?? ""} ${os ?? ""}`.trim().toLowerCase();
  if (!combined) return "other";
  if (combined.includes("android")) return "android";
  if (
    combined.includes("ios") ||
    combined.includes("iphone") ||
    combined.includes("ipad")
  ) {
    return "ios";
  }
  if (
    combined.includes("mac") ||
    combined.includes("darwin") ||
    combined.includes("osx") ||
    combined.includes("os x")
  ) {
    return "macos";
  }
  if (combined.includes("win")) return "windows";
  if (
    combined.includes("linux") ||
    combined.includes("ubuntu") ||
    combined.includes("debian") ||
    combined.includes("fedora") ||
    combined.includes("arch") ||
    combined.includes("centos") ||
    combined.includes("alpine") ||
    combined.includes("nixos") ||
    combined.includes("manjaro") ||
    combined.includes("opensuse") ||
    combined.includes("freebsd")
  ) {
    return "linux";
  }
  return "other";
}

/**
 * Aggregates fleet devices by normalized OS/platform category, sorted by descending count.
 */
export function computePlatformBreakdown(
  devices: readonly AdminDevice[],
): PlatformBucket[] {
  if (devices.length === 0) return [];
  const counts = new Map<PlatformCategory, number>();
  for (const d of devices) {
    const cat = classifyDevicePlatform(d.platform, d.os);
    counts.set(cat, (counts.get(cat) ?? 0) + 1);
  }
  const order: Record<PlatformCategory, number> = {
    windows: 0,
    macos: 1,
    linux: 2,
    android: 3,
    ios: 4,
    other: 5,
  };
  const total = devices.length;
  return Array.from(counts.entries())
    .map(([category, count]) => ({
      category,
      count,
      pct: Math.round((count / total) * 100),
    }))
    .sort((a, b) => b.count - a.count || order[a.category] - order[b.category]);
}

function isDirectTransport(mode: ConnectionSessionRecord["transportMode"]): boolean {
  return (
    mode === "p2p" ||
    mode === "webrtc" ||
    mode === "udp_direct" ||
    mode === "tcp_direct" ||
    mode === "lan_direct"
  );
}

/**
 * Buckets aggregated connection sessions into hourly windows ending at the current hour
 * for the Overview activity chart. Unattributed standalone relay fragments are excluded
 * to match `computeSessionStats` totals.
 */
export function computeHourlySessionBuckets(
  sessions: readonly ConnectionSessionRecord[],
  nowMs = Date.now(),
  hours = 24,
): HourlyActivityBucket[] {
  const safeHours = Math.max(1, Math.min(72, Math.floor(hours)));
  const hourMs = 3_600_000;
  const endHourStart = Math.floor(nowMs / hourMs) * hourMs;
  const startWindowMs = endHourStart - (safeHours - 1) * hourMs;

  const buckets: HourlyActivityBucket[] = Array.from(
    { length: safeHours },
    (_, idx) => {
      const startMs = startWindowMs + idx * hourMs;
      const d = new Date(startMs);
      const hh = String(d.getHours()).padStart(2, "0");
      return {
        startMs,
        label: `${hh}:00`,
        total: 0,
        direct: 0,
        relay: 0,
        failed: 0,
        other: 0,
      };
    },
  );

  for (const sess of sessions) {
    if (sess.recordOrigin === "unattributed_relay") continue;
    const openedMs = Date.parse(sess.openedAt);
    if (Number.isNaN(openedMs)) continue;
    if (openedMs < startWindowMs || openedMs >= endHourStart + hourMs) continue;
    const idx = Math.floor((openedMs - startWindowMs) / hourMs);
    const bucket = buckets[idx];
    if (!bucket) continue;
    bucket.total += 1;
    if (sess.status === "failed") {
      bucket.failed += 1;
    } else if (isDirectTransport(sess.transportMode)) {
      bucket.direct += 1;
    } else if (sess.transportMode === "relay") {
      bucket.relay += 1;
    } else {
      bucket.other += 1;
    }
  }

  return buckets;
}

/**
 * Selects up to `limit` currently online devices for one-click inspection / browser connect,
 * prioritizing approved devices and most recently observed heartbeats.
 */
export function selectQuickConnectDevices(
  devices: readonly AdminDevice[],
  byPeerId: Record<string, PeerLiveRecord>,
  freshness: StreamFreshness,
  limit = 6,
): QuickConnectDevice[] {
  const matched: Array<QuickConnectDevice & { sortTs: number; approvedRank: number }> = [];
  for (const device of devices) {
    const live = byPeerId[device.peer_id];
    const conn = resolveConnectivity(live, freshness);
    if (conn !== "online") continue;
    const lastSeen =
      live?.observed_at || device.last_seen_at || device.http_last_seen_at || null;
    const parsedTs = lastSeen ? Date.parse(lastSeen) : 0;
    matched.push({
      device,
      displayIp: live?.last_ip || device.last_ip || device.http_last_ip || "—",
      lastSeen,
      canConnectBrowser: device.status === "approved",
      sortTs: Number.isNaN(parsedTs) ? 0 : parsedTs,
      approvedRank: device.status === "approved" ? 0 : 1,
    });
  }
  matched.sort(
    (a, b) =>
      a.approvedRank - b.approvedRank ||
      b.sortTs - a.sortTs ||
      a.device.peer_id.localeCompare(b.device.peer_id),
  );
  return matched.slice(0, limit).map(({ device, displayIp, lastSeen, canConnectBrowser }) => ({
    device,
    displayIp,
    lastSeen,
    canConnectBrowser,
  }));
}
