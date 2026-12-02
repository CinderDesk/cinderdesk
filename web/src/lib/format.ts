import { translate } from "../i18n";

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || Number.isNaN(bytes)) return "—";
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value >= 10 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function formatRelativeTime(
  iso: string | null | undefined,
  tFn?: typeof translate,
): string {
  const tr = tFn ?? translate;
  if (!iso) return tr("time.never");
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return tr("time.never");
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 10) return tr("time.justNow");
  if (diffSec < 60) return tr("time.secondsAgo", { n: diffSec });
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return tr("time.minutesAgo", { n: diffMin });
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return tr("time.hoursAgo", { n: diffHr });
  const diffDays = Math.floor(diffHr / 24);
  return tr("time.daysAgo", { n: diffDays });
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms == null) return "—";
  if (ms < 1000) return `${ms} ms`;
  const totalSec = Math.floor(ms / 1000);
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function isBareIpv6(host: string): boolean {
  return host.includes(":") && !host.startsWith("[") && !host.endsWith("]");
}

/**
 * Formats an ID/Relay host + port accurately for RustDesk clients (M2-12):
 * - Preserves custom non-default ports (e.g. `rd.example.com:31116` or `[2001:db8::1]:31116`).
 * - Omits default port cleanly while preserving IPv6 literals intact.
 */
export function formatHostPort(
  host: string,
  port: number,
  defaultPort: number,
): string {
  const trimmed = host.trim();
  if (!trimmed) return "";
  if (port === defaultPort) {
    return trimmed;
  }
  const safeHost = isBareIpv6(trimmed) ? `[${trimmed}]` : trimmed;
  return `${safeHost}:${port}`;
}

/**
 * Formats a relay endpoint entry such as `rd.example.com:21117`, `[2001:db8::1]:21117`,
 * `[2001:db8::1]:31117`, or `2001:db8::1` without truncating IPv6 or dropping custom ports (M2-12).
 */
export function formatRelayEndpoint(
  rawEndpoint: string | undefined,
  fallbackHost: string,
  relayPort: number,
  defaultRelayPort = 21117,
): string {
  const raw = rawEndpoint?.trim();
  if (!raw) {
    return formatHostPort(fallbackHost, relayPort, defaultRelayPort);
  }
  // Bracketed IPv6 with optional `:port`: `[2001:db8::1]:21117`
  if (raw.startsWith("[")) {
    const closeIdx = raw.indexOf("]");
    if (closeIdx > 0) {
      const addrPart = raw.slice(0, closeIdx + 1);
      const rest = raw.slice(closeIdx + 1);
      if (rest.startsWith(":")) {
        const parsedPort = Number(rest.slice(1));
        if (parsedPort === defaultRelayPort) {
          return addrPart.slice(1, -1);
        }
        return raw;
      }
      return formatHostPort(addrPart.slice(1, -1), relayPort, defaultRelayPort);
    }
  }
  // Bare IPv6 literal (multiple colons, no brackets)
  const firstColon = raw.indexOf(":");
  const lastColon = raw.lastIndexOf(":");
  if (firstColon !== lastColon) {
    return formatHostPort(raw, relayPort, defaultRelayPort);
  }
  // IPv4 or hostname with optional `:port`
  if (firstColon > 0) {
    const hostPart = raw.slice(0, firstColon);
    const portPart = Number(raw.slice(firstColon + 1));
    if (!Number.isNaN(portPart) && portPart > 0) {
      return portPart === defaultRelayPort ? hostPart : `${hostPart}:${portPart}`;
    }
  }
  return formatHostPort(raw, relayPort, defaultRelayPort);
}
