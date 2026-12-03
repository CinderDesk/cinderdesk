import type { ConnectionAuditItem } from "./api";
import { deriveWebClientSessionId } from "./webclientSessionId";

export type TransportMode =
  | "p2p"
  | "webrtc"
  | "udp_direct"
  | "tcp_direct"
  | "lan_direct"
  | "relay"
  | "unknown";

export type ObservedSignalingKind = "webrtc" | "udp" | "tcp" | "lan";

export type SessionRecordOrigin =
  | "client_session"
  | "webclient_session"
  | "unattributed_relay";

export type SessionStatus = "active" | "closed" | "failed";

export type SessionKind =
  | "desktop"
  | "file_transfer"
  | "port_forward"
  | "terminal"
  | "camera"
  | "other";

export interface SignalingStep {
  offsetMs: number;
  stage: string;
  detail: string;
  tone: "ok" | "info" | "warn" | "err";
}

export interface FoldedProbeRelay {
  id: string;
  relayUuid: string;
  durationMs: number;
  bytesTx: number;
  bytesRx: number;
  note: string;
}

export interface ConnectionSessionRecord {
  id: string;
  connId: string | null;
  sessionId: string | null;
  recordOrigin: SessionRecordOrigin;
  isShortProbe?: boolean;
  unverifiedWebClientReport?: boolean;
  status: SessionStatus;
  sessionKind: SessionKind;
  transportMode: TransportMode;
  observedSignaling: ObservedSignalingKind | null;
  transportDetail: string;
  openedAt: string;
  closedAt: string | null;
  durationMs: number | null;
  sourcePeerId: string | null;
  sourceHostname: string | null;
  sourceIp: string | null;
  sourceName: string | null;
  actorDisplay: string;
  webclientCorrelationId?: string | null;
  targetPeerId: string;
  targetHostname: string | null;
  targetPlatform: string | null;
  bytesTx: number | null;
  bytesRx: number | null;
  failureReason: string | null;
  signalingSteps: SignalingStep[];
  probeRelays: FoldedProbeRelay[];
  rawEvents: ConnectionAuditItem[];
}

export interface ConnectionSessionStats {
  total: number;
  active: number;
  closed: number;
  failed: number;
  directCount: number;
  p2pCount: number;
  webrtcCount: number;
  udpCount: number;
  tcpCount: number;
  lanCount: number;
  relayCount: number;
  confirmedTransportCount: number;
  unknownCount: number;
  observedSignalingCount: number;
  webclientCount: number;
  unattributedRelayCount: number;
  /** Direct P2P percentage over confirmed transports only (`direct + relay`); `null` when unconfirmed (N04). */
  directRatePct: number | null;
  totalRelayBytes: number;
  totalDurationMs: number;
  rawRowsCollapsed: number;
}

export function mapConnTypeToKind(connType: number | null | undefined): SessionKind {
  switch (connType) {
    case 0:
      return "desktop";
    case 1:
      return "file_transfer";
    case 2:
      return "port_forward";
    case 3:
      return "camera";
    case 4:
      return "terminal";
    default:
      return connType == null ? "desktop" : "other";
  }
}

export function formatSessionKindLabel(kind: SessionKind): string {
  switch (kind) {
    case "desktop":
      return "Remote Desktop";
    case "file_transfer":
      return "File Transfer";
    case "port_forward":
      return "Port Forward";
    case "terminal":
      return "Terminal";
    case "camera":
      return "View Camera";
    default:
      return "Other";
  }
}

export function formatTransportLabel(mode: TransportMode): string {
  switch (mode) {
    case "p2p":
      return "Direct P2P";
    case "webrtc":
      return "WebRTC Direct";
    case "udp_direct":
      return "UDP Direct";
    case "tcp_direct":
      return "TCP Direct";
    case "lan_direct":
      return "LAN Direct";
    case "relay":
      return "Relay";
    default:
      return "Unknown";
  }
}

export function formatObservedSignalingLabel(
  kind: ObservedSignalingKind,
): string {
  switch (kind) {
    case "webrtc":
      return "WebRTC signal";
    case "udp":
      return "UDP signal";
    case "tcp":
      return "TCP signal";
    case "lan":
      return "LAN signal";
  }
}

function parseObservedSignaling(
  raw: string | null | undefined,
): ObservedSignalingKind | null {
  switch (raw) {
    case "observed_webrtc":
      return "webrtc";
    case "observed_udp":
      return "udp";
    case "observed_tcp":
      return "tcp";
    case "observed_lan":
      return "lan";
    default:
      return null;
  }
}

export function formatLocalDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

export function formatLocalTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

export function formatLocalDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${formatLocalDate(iso)} ${formatLocalTime(iso)}`;
}

function isDiscardedRaceProbeRelay(row: ConnectionAuditItem): boolean {
  if (row.source !== "server_relay") return false;
  const totalBytes = (row.bytes_tx ?? 0) + (row.bytes_rx ?? 0);
  const dur = row.duration_ms ?? 0;
  return totalBytes <= 1024 && dur <= 3500;
}

function hasTrustedSessionId(row: ConnectionAuditItem): boolean {
  return (
    row.session_id != null &&
    row.session_id.trim() !== "" &&
    row.session_id.trim() !== "0"
  );
}

interface ClientGroupBuilder {
  key: string;
  targetPeerId: string;
  connId: string | null;
  sessionId: string | null;
  rows: ConnectionAuditItem[];
  minOpenedMs: number;
  maxTimeMs: number;
  sourceIps: Set<string>;
}

/**
 * Aggregates fragmented raw `connection_audits` rows within the loaded page into a
 * deterministic, permutation-invariant, session-centric list (R11 + R12):
 * - Groups client reports by trusted non-zero `session_id` FIRST so distinct sessions
 *   reusing a `conn_id` never merge.
 * - Attaches `session_id = "0"` / null lifecycle rows to a session group ONLY when
 *   uniquely matched by `(target_peer_id, conn_id)` within a tight time window.
 * - Attributes `server_relay` rows deterministically (independent of input order) using
 *   target, source IP, and time window; leaves ambiguous relays unattributed rather than guessing.
 * - Never classifies short `<1 KB` relay probes as confirmed `webrtc` without an explicit
 *   direct signaling hint.
 */
function actionSortRank(action: string | null | undefined): number {
  if (action === "new") return 0;
  if (action === "close") return 2;
  return 1;
}

export function aggregateConnAuditsToSessions(
  items: ConnectionAuditItem[],
): ConnectionSessionRecord[] {
  if (items.length === 0) return [];

  // Canonicalize input order so aggregation is 100% invariant to API/array ordering (R11 + A08).
  // When `new` and `close` share the same backfilled `opened_at`, order `new` -> auth -> `close`.
  const canonicalItems = [...items].sort((a, b) => {
    const dt = Date.parse(a.opened_at) - Date.parse(b.opened_at);
    if (dt !== 0) return dt;
    const rank = actionSortRank(a.action) - actionSortRank(b.action);
    return rank !== 0 ? rank : a.id.localeCompare(b.id);
  });

  const sessionGroups = new Map<string, ClientGroupBuilder>();
  const orphanClientRows: ConnectionAuditItem[] = [];
  const relayRows: ConnectionAuditItem[] = [];

  for (const row of canonicalItems) {
    if (row.source === "server_relay") {
      relayRows.push(row);
      continue;
    }
    if (hasTrustedSessionId(row)) {
      const sid = row.session_id!.trim();
      // Include `conn_id` when present: RustDesk Desktop reuses the same `session_id`
      // across reconnects within an open tab while incrementing `conn_id` (e.g. 1305 -> 1308).
      // Keying without `conn_id` collapses distinct reconnects into one group and orphans the
      // later reconnect's pre-auth `action="new"` (`session_id="0"`) row as a phantom active session.
      const key = row.conn_id
        ? `${row.target_peer_id}::conn::${row.conn_id}::sess::${sid}`
        : `${row.target_peer_id}::sess::${sid}`;
      const openedMs = Date.parse(row.opened_at);
      const closedMs = row.closed_at ? Date.parse(row.closed_at) : openedMs;
      let grp = sessionGroups.get(key);
      if (!grp) {
        grp = {
          key,
          targetPeerId: row.target_peer_id,
          connId: row.conn_id ?? null,
          sessionId: sid,
          rows: [],
          minOpenedMs: openedMs,
          maxTimeMs: Math.max(openedMs, closedMs),
          sourceIps: new Set(),
        };
        sessionGroups.set(key, grp);
      }
      grp.rows.push(row);
      if (!grp.connId && row.conn_id) grp.connId = row.conn_id;
      if (openedMs < grp.minOpenedMs) grp.minOpenedMs = openedMs;
      if (closedMs > grp.maxTimeMs) grp.maxTimeMs = closedMs;
      if (row.source_ip) grp.sourceIps.add(row.source_ip);
    } else {
      orphanClientRows.push(row);
    }
  }

  // Pass 2 (A08): Attach pre-auth (`session_id = "0"` / null) rows to a Pass-1 session ONLY when
  // uniquely matched by `(target_peer_id, conn_id)`, compatible source IP, and time window.
  // Remaining session-id-less rows NEVER blindly merge by `conn_id` across conflicting sources,
  // already-closed sessions, duplicate `"new"` handshakes, or disjoint time windows.
  interface FallbackGroupBuilder {
    targetPeerId: string;
    connId: string | null;
    rows: ConnectionAuditItem[];
    minOpenedMs: number;
    maxTimeMs: number;
    closedAtMs: number | null;
    hasClosedAction: boolean;
    hasNewAction: boolean;
    sourcePeerIds: Set<string>;
    sourceIps: Set<string>;
    sourceNames: Set<string>;
  }

  const fallbackGroups: FallbackGroupBuilder[] = [];
  const sessionGroupList = Array.from(sessionGroups.values());

  for (const row of orphanClientRows) {
    const rowMs = Date.parse(row.opened_at);
    const rowClosedMs = row.closed_at ? Date.parse(row.closed_at) : null;
    let attached = false;
    if (row.conn_id) {
      const candidates = sessionGroupList.filter((grp) => {
        if (grp.targetPeerId !== row.target_peer_id) return false;
        if (grp.connId !== row.conn_id) return false;
        if (
          row.source_ip &&
          grp.sourceIps.size > 0 &&
          !grp.sourceIps.has(row.source_ip)
        ) {
          return false;
        }
        // Allow pre-auth `action="new"` rows up to 180s before the authenticated row
        // (e.g. while an operator enters a host password or waits for manual approval).
        const preWindowMs = row.action === "new" ? 180_000 : 15_000;
        return rowMs >= grp.minOpenedMs - preWindowMs && rowMs <= grp.maxTimeMs + 15_000;
      });
      if (candidates.length === 1) {
        const targetGrp = candidates[0]!;
        targetGrp.rows.push(row);
        if (rowMs < targetGrp.minOpenedMs) targetGrp.minOpenedMs = rowMs;
        const closedMs = rowClosedMs ?? rowMs;
        if (closedMs > targetGrp.maxTimeMs) targetGrp.maxTimeMs = closedMs;
        if (row.source_ip) targetGrp.sourceIps.add(row.source_ip);
        attached = true;
      }
    }
    if (!attached) {
      let mergedFallback = false;
      if (row.conn_id) {
        const compatible = fallbackGroups.filter((grp) => {
          if (grp.targetPeerId !== row.target_peer_id) return false;
          if (grp.connId !== row.conn_id) return false;
          if (
            row.source_ip &&
            grp.sourceIps.size > 0 &&
            !grp.sourceIps.has(row.source_ip)
          ) {
            return false;
          }
          if (
            row.source_peer_id &&
            grp.sourcePeerIds.size > 0 &&
            !grp.sourcePeerIds.has(row.source_peer_id)
          ) {
            return false;
          }
          if (
            row.source_name &&
            grp.sourceNames.size > 0 &&
            !grp.sourceNames.has(row.source_name)
          ) {
            return false;
          }
          // Distinct `"new"` handshakes on the same conn_id are separate connections.
          if (row.action === "new" && grp.hasNewAction) {
            return false;
          }
          // Never merge any further events into a fallback group that already received a `close`.
          if (grp.hasClosedAction) {
            return false;
          }
          // If the group's prior row already had `closed_at` backfilled by DB correlation,
          // only allow the matching `close` event (which shares the same `opened_at` within 15s),
          // never a later connection opening after `closed_at`.
          if (grp.closedAtMs != null) {
            if (
              row.action === "close" &&
              Math.abs(rowMs - grp.minOpenedMs) <= 15_000
            ) {
              return true;
            }
            if (rowMs > grp.closedAtMs) {
              return false;
            }
          }
          return rowMs <= grp.maxTimeMs + 60_000;
        });

        if (compatible.length === 1) {
          const target = compatible[0]!;
          target.rows.push(row);
          if (rowMs < target.minOpenedMs) target.minOpenedMs = rowMs;
          const endMs = rowClosedMs ?? rowMs;
          if (endMs > target.maxTimeMs) target.maxTimeMs = endMs;
          if (rowClosedMs != null) {
            target.closedAtMs =
              target.closedAtMs == null
                ? rowClosedMs
                : Math.max(target.closedAtMs, rowClosedMs);
          }
          if (row.action === "close") target.hasClosedAction = true;
          if (row.action === "new") target.hasNewAction = true;
          if (row.source_peer_id) target.sourcePeerIds.add(row.source_peer_id);
          if (row.source_ip) target.sourceIps.add(row.source_ip);
          if (row.source_name) target.sourceNames.add(row.source_name);
          mergedFallback = true;
        }
      }

      if (!mergedFallback) {
        const sourcePeerIds = new Set<string>();
        const sourceIps = new Set<string>();
        const sourceNames = new Set<string>();
        if (row.source_peer_id) sourcePeerIds.add(row.source_peer_id);
        if (row.source_ip) sourceIps.add(row.source_ip);
        if (row.source_name) sourceNames.add(row.source_name);
        fallbackGroups.push({
          targetPeerId: row.target_peer_id,
          connId: row.conn_id ?? null,
          rows: [row],
          minOpenedMs: rowMs,
          maxTimeMs: Math.max(rowMs, rowClosedMs ?? rowMs),
          closedAtMs: rowClosedMs,
          hasClosedAction: row.action === "close",
          hasNewAction: row.action === "new",
          sourcePeerIds,
          sourceIps,
          sourceNames,
        });
      }
    }
  }

  // Build candidate client sessions (filtering out ephemeral <2.5s unauthenticated client probes)
  interface PreparedClientSession {
    id: string;
    sorted: ConnectionAuditItem[];
    first: ConnectionAuditItem;
    hasAuthenticatedRow: boolean;
    sessionId: string | null;
    openedMs: number;
    closedMs: number | null;
    closedRow: ConnectionAuditItem | undefined;
    durationMs: number | null;
    sourcePeerId: string | null;
    sourceIp: string | null;
    actorUserId: string | null;
    matchedRelays: ConnectionAuditItem[];
  }

  const allRawGroups: ConnectionAuditItem[][] = [
    ...sessionGroupList.map((g) => g.rows),
    ...fallbackGroups.map((g) => g.rows),
  ];

  const preparedSessions: PreparedClientSession[] = [];
  for (const group of allRawGroups) {
    const sorted = [...group].sort((a, b) => {
      const dt = Date.parse(a.opened_at) - Date.parse(b.opened_at);
      if (dt !== 0) return dt;
      const rank = actionSortRank(a.action) - actionSortRank(b.action);
      return rank !== 0 ? rank : a.id.localeCompare(b.id);
    });
    const first = sorted[0];
    if (!first) continue;

    const hasAuthenticatedRow = sorted.some(
      (r) =>
        hasTrustedSessionId(r) ||
        r.source_peer_id != null ||
        r.conn_type != null,
    );
    const closedRow = [...sorted]
      .reverse()
      .find((r) => r.closed_at != null || r.action === "close");
    const durationMs =
      sorted.reduce<number | null>(
        (best, r) =>
          r.duration_ms != null && (best == null || r.duration_ms > best)
            ? r.duration_ms
            : best,
        null,
      ) ??
      (closedRow?.closed_at
        ? Math.max(0, Date.parse(closedRow.closed_at) - Date.parse(first.opened_at))
        : null);

    if (!hasAuthenticatedRow && durationMs != null && durationMs < 2500) {
      continue;
    }

    const closedMs = closedRow?.closed_at ? Date.parse(closedRow.closed_at) : null;
    preparedSessions.push({
      id: first.id,
      sorted,
      first,
      hasAuthenticatedRow,
      sessionId: sorted.find((r) => hasTrustedSessionId(r))?.session_id?.trim() ?? null,
      openedMs: Date.parse(first.opened_at),
      closedMs,
      closedRow,
      durationMs,
      sourcePeerId: sorted.find((r) => r.source_peer_id)?.source_peer_id ?? null,
      sourceIp: sorted.find((r) => r.source_ip)?.source_ip ?? null,
      actorUserId: sorted.find((r) => r.actor_user_id)?.actor_user_id ?? null,
      matchedRelays: [],
    });
  }

  // Pass 3 (R11 + Audit #13 + R4-P1-03 + R4-P1-04): Deterministic, order-independent relay attribution.
  // - Sub-pass 3a: Deterministic 1:1 WebClient correlation via `deriveWebClientSessionId(webclient_correlation_id)`
  //   matching exact `sessionId` on the same `target_peer_id`, resolving same-NAT concurrent WebClient
  //   sessions deterministically without heuristic guesswork.
  // - Sub-pass 3b/3c: Fallback heuristic matching for legacy/pre-auth WebClient rows strictly enforces:
  //   (a) state parity `(relClosedMs == null) === (sess.closedMs == null)`,
  //   (b) non-empty equal `source_ip`, and
  //   (c) bidirectional 1:1 uniqueness (eliminating greedy order-dependent claiming).
  // - Sub-pass 3d: Native `server_relay` rows never merge into `"cinderdesk-web"` sessions; substantive
  //   relays match across password-entry delays via lifecycle overlap + `closedMs` alignment.
  const attributedRelayIds = new Set<string>();
  const ambiguousRelayIds = new Set<string>();
  const claimedWebClientSessionIds = new Set<string>();

  const webClientRelays = relayRows.filter((rel) =>
    Boolean(rel.webclient_correlation_id?.trim()),
  );
  const nativeRelays = relayRows.filter(
    (rel) => !rel.webclient_correlation_id?.trim(),
  );

  // Sub-pass 3a: Deterministic 1:1 WebClient correlation using derived `LoginRequest.sessionId`
  const detRelToSessions = new Map<string, PreparedClientSession[]>();
  const detSessionToRels = new Map<string, ConnectionAuditItem[]>();
  for (const rel of webClientRelays) {
    const corrId = rel.webclient_correlation_id!.trim();
    const expectedSessionId = String(deriveWebClientSessionId(corrId));
    const matches = preparedSessions.filter((sess) => {
      if (sess.first.target_peer_id !== rel.target_peer_id) return false;
      if (sess.sessionId !== expectedSessionId) return false;
      if (sess.sourcePeerId != null && sess.sourcePeerId !== "cinderdesk-web") {
        return false;
      }
      if (
        rel.actor_user_id &&
        sess.actorUserId &&
        rel.actor_user_id !== sess.actorUserId
      ) {
        return false;
      }
      return true;
    });
    detRelToSessions.set(rel.id, matches);
    for (const sess of matches) {
      const list = detSessionToRels.get(sess.id) ?? [];
      list.push(rel);
      detSessionToRels.set(sess.id, list);
    }
  }
  for (const rel of webClientRelays) {
    const matches = detRelToSessions.get(rel.id) ?? [];
    if (matches.length !== 1) continue;
    const target = matches[0]!;
    if ((detSessionToRels.get(target.id)?.length ?? 0) !== 1) continue;
    target.matchedRelays.push(rel);
    attributedRelayIds.add(rel.id);
    claimedWebClientSessionIds.add(target.id);
  }

  // Sub-pass 3b: Fallback heuristic for legacy `"cinderdesk-web"` host reports
  const remainingWebClientRelays = webClientRelays.filter(
    (rel) => !attributedRelayIds.has(rel.id),
  );
  const heurRelToSessions = new Map<string, PreparedClientSession[]>();
  const heurSessionToRels = new Map<string, ConnectionAuditItem[]>();
  const hadWebIdCandidates = new Set<string>();

  for (const rel of remainingWebClientRelays) {
    const relMs = Date.parse(rel.opened_at);
    const relClosedMs = rel.closed_at ? Date.parse(rel.closed_at) : null;
    const relEndMs = relClosedMs ?? relMs + 180_000;
    const matches = preparedSessions.filter((sess) => {
      if (claimedWebClientSessionIds.has(sess.id)) return false;
      if (sess.sourcePeerId !== "cinderdesk-web") return false;
      if (sess.first.target_peer_id !== rel.target_peer_id) return false;
      // Invariant (a): state parity — closed relay MUST NEVER merge into an active session
      if ((relClosedMs == null) !== (sess.closedMs == null)) return false;
      // Invariant (b): non-empty equal source IP
      if (!rel.source_ip || !sess.sourceIp || rel.source_ip !== sess.sourceIp) {
        return false;
      }
      if (
        rel.actor_user_id &&
        sess.actorUserId &&
        rel.actor_user_id !== sess.actorUserId
      ) {
        return false;
      }
      // Account for host password-entry delay between relay open and LoginResponse
      if (sess.openedMs < relMs - 15_000 || sess.openedMs > relEndMs + 15_000) {
        return false;
      }
      if (
        relClosedMs != null &&
        sess.closedMs != null &&
        Math.abs(relClosedMs - sess.closedMs) > 15_000
      ) {
        return false;
      }
      return true;
    });
    if (matches.length > 0) hadWebIdCandidates.add(rel.id);
    heurRelToSessions.set(rel.id, matches);
    for (const sess of matches) {
      const list = heurSessionToRels.get(sess.id) ?? [];
      list.push(rel);
      heurSessionToRels.set(sess.id, list);
    }
  }
  for (const rel of remainingWebClientRelays) {
    const matches = heurRelToSessions.get(rel.id) ?? [];
    // Invariant (c): strict bidirectional uniqueness
    if (matches.length !== 1) continue;
    const target = matches[0]!;
    if ((heurSessionToRels.get(target.id)?.length ?? 0) !== 1) continue;
    target.matchedRelays.push(rel);
    attributedRelayIds.add(rel.id);
    claimedWebClientSessionIds.add(target.id);
  }

  // Sub-pass 3c: Fallback strictly for pre-auth cancelled WebClient host reports (`source_peer_id == null`)
  const preAuthWebClientRelays = remainingWebClientRelays.filter(
    (rel) => !attributedRelayIds.has(rel.id) && !hadWebIdCandidates.has(rel.id),
  );
  const preRelToSessions = new Map<string, PreparedClientSession[]>();
  const preSessionToRels = new Map<string, ConnectionAuditItem[]>();

  for (const rel of preAuthWebClientRelays) {
    const relMs = Date.parse(rel.opened_at);
    const relClosedMs = rel.closed_at ? Date.parse(rel.closed_at) : null;
    const matches = preparedSessions.filter((sess) => {
      if (claimedWebClientSessionIds.has(sess.id)) return false;
      if (sess.sourcePeerId != null) return false;
      if (sess.first.target_peer_id !== rel.target_peer_id) return false;
      // Invariant (a): state parity
      if ((relClosedMs == null) !== (sess.closedMs == null)) return false;
      // Invariant (b): non-empty equal source IP
      if (!rel.source_ip || !sess.sourceIp || rel.source_ip !== sess.sourceIp) {
        return false;
      }
      if (Math.abs(relMs - sess.openedMs) > 5_000) {
        return false;
      }
      if (
        relClosedMs != null &&
        sess.closedMs != null &&
        Math.abs(relClosedMs - sess.closedMs) > 5_000
      ) {
        return false;
      }
      return true;
    });
    preRelToSessions.set(rel.id, matches);
    for (const sess of matches) {
      const list = preSessionToRels.get(sess.id) ?? [];
      list.push(rel);
      preSessionToRels.set(sess.id, list);
    }
  }
  for (const rel of preAuthWebClientRelays) {
    const matches = preRelToSessions.get(rel.id) ?? [];
    // Invariant (c): strict bidirectional uniqueness
    if (matches.length !== 1) continue;
    const target = matches[0]!;
    if ((preSessionToRels.get(target.id)?.length ?? 0) !== 1) continue;
    target.matchedRelays.push(rel);
    attributedRelayIds.add(rel.id);
    claimedWebClientSessionIds.add(target.id);
  }

  // Sub-pass 3d: Native `server_relay` rows
  for (const rel of nativeRelays) {
    const relMs = Date.parse(rel.opened_at);
    const relClosedMs = rel.closed_at ? Date.parse(rel.closed_at) : null;
    const relEndMs = relClosedMs ?? relMs + 180_000;
    const isProbe = isDiscardedRaceProbeRelay(rel);

    const candidates = preparedSessions.filter((sess) => {
      if (sess.sourcePeerId === "cinderdesk-web") return false;
      if (sess.first.target_peer_id !== rel.target_peer_id) return false;
      if (isProbe) {
        if (Math.abs(relMs - sess.openedMs) > 10_000) return false;
      } else {
        const sessEndMs = sess.closedMs ?? sess.openedMs + 180_000;
        if (sess.openedMs > relEndMs + 10_000 || sessEndMs < relMs - 10_000) {
          return false;
        }
        if (
          relClosedMs != null &&
          sess.closedMs != null &&
          Math.abs(sess.closedMs - relClosedMs) > 15_000
        ) {
          return false;
        }
      }
      if (rel.source_ip && sess.sourceIp && rel.source_ip !== sess.sourceIp) {
        return false;
      }
      if (
        rel.source_peer_id &&
        sess.sourcePeerId &&
        rel.source_peer_id !== sess.sourcePeerId
      ) {
        return false;
      }
      if (
        rel.actor_user_id &&
        sess.actorUserId &&
        rel.actor_user_id !== sess.actorUserId
      ) {
        return false;
      }
      return true;
    });

    if (candidates.length === 1) {
      candidates[0]!.matchedRelays.push(rel);
      attributedRelayIds.add(rel.id);
    } else if (candidates.length > 1) {
      ambiguousRelayIds.add(rel.id);
    }
  }

  // Track unattributed substantive (>1 KB) non-WebClient relays so we never infer Direct P2P
  // for a native session that overlaps an ambiguous server relay on the same target/IP.
  const unattributedSubstantiveRelays = relayRows.filter(
    (rel) =>
      !attributedRelayIds.has(rel.id) &&
      !rel.webclient_correlation_id?.trim() &&
      !isDiscardedRaceProbeRelay(rel),
  );

  const sessions: ConnectionSessionRecord[] = [];

  for (const prep of preparedSessions) {
    const { sorted, first, closedRow, durationMs, matchedRelays } = prep;
    const matchedWebClientRelay =
      matchedRelays.find((r) => Boolean(r.webclient_correlation_id?.trim())) ?? null;
    const serverVerifiedWebClientCorrId =
      matchedWebClientRelay?.webclient_correlation_id?.trim() ||
      sorted
        .find((r) => Boolean(r.webclient_correlation_id?.trim()))
        ?.webclient_correlation_id?.trim() ||
      null;
    const isVerifiedWebClientRelay = matchedWebClientRelay != null;
    const isVerifiedWebClientDirect =
      !isVerifiedWebClientRelay && serverVerifiedWebClientCorrId != null;
    const isVerifiedWebClientSession =
      isVerifiedWebClientRelay || isVerifiedWebClientDirect;
    const isUnverifiedWebClientReport =
      !isVerifiedWebClientSession && prep.sourcePeerId === "cinderdesk-web";
    const probeRelays: FoldedProbeRelay[] = [];
    let mainRelay: ConnectionAuditItem | null = matchedWebClientRelay;

    for (const rel of matchedRelays) {
      if (rel === matchedWebClientRelay) continue;
      if (isDiscardedRaceProbeRelay(rel)) {
        probeRelays.push({
          id: rel.id,
          relayUuid: rel.session_id ?? rel.id,
          durationMs: rel.duration_ms ?? 0,
          bytesTx: rel.bytes_tx ?? 0,
          bytesRx: rel.bytes_rx ?? 0,
          note: "Short <=1 KB server relay leg observed during connection setup",
        });
      } else if (
        mainRelay == null ||
        (rel.bytes_tx ?? 0) + (rel.bytes_rx ?? 0) >
          (mainRelay.bytes_tx ?? 0) + (mainRelay.bytes_rx ?? 0)
      ) {
        mainRelay = rel;
      }
    }

    const sourcePeerId = prep.sourcePeerId;
    const sourceHostname =
      sorted.find((r) => r.source_hostname)?.source_hostname ??
      mainRelay?.source_hostname ??
      null;
    const sourceIp = prep.sourceIp ?? mainRelay?.source_ip ?? null;
    const sourceName =
      sorted.find((r) => r.source_name)?.source_name ?? null;
    const targetHostname =
      sorted.find((r) => r.target_hostname)?.target_hostname ??
      mainRelay?.target_hostname ??
      null;
    const targetPlatform =
      sorted.find((r) => r.target_platform)?.target_platform ??
      mainRelay?.target_platform ??
      null;
    // R4-P1-03: Never trust client-reported `sourceName` as an authenticated operator on
    // bare `"cinderdesk-web"` host reports that lack server-side `matchedWebClientRelay` proof.
    const actorDisplay =
      (matchedWebClientRelay?.actor_display &&
      matchedWebClientRelay.actor_display !== "Anonymous"
        ? matchedWebClientRelay.actor_display
        : null) ??
      sorted.find((r) => r.actor_display && r.actor_display !== "Anonymous")
        ?.actor_display ??
      (isUnverifiedWebClientReport ? null : sourceName) ??
      "Anonymous";
    const connType = sorted.find((r) => r.conn_type != null)?.conn_type ?? null;
    const sessionId =
      prep.sessionId ??
      mainRelay?.session_id ??
      null;
    const openedAt =
      matchedWebClientRelay &&
      Date.parse(matchedWebClientRelay.opened_at) < Date.parse(first.opened_at)
        ? matchedWebClientRelay.opened_at
        : first.opened_at;
    const closedAt = closedRow?.closed_at ?? mainRelay?.closed_at ?? null;
    const effectiveDurationMs =
      durationMs ??
      mainRelay?.duration_ms ??
      (closedAt ? Math.max(0, Date.parse(closedAt) - Date.parse(openedAt)) : null);
    const status: SessionStatus = closedAt ? "closed" : "active";

    // Infer transport mode:
    // - Verified Browser Web Client sessions always traverse server `/ws/relay` (`relay`),
    //   ignoring any stale native signaling hint from the same NAT IP.
    // - Unverified bare `"cinderdesk-web"` client_reports without a matching `server_relay`
    //   stay `unknown` (never promoted to direct or counted as verified WebClient relay).
    // - Substantive `mainRelay` (> 1 KB) or explicit `"relay"` confirms Relay.
    // - Explicit confirmed direct modes (`p2p`, `webrtc`, `udp_direct`, `tcp_direct`, `lan_direct`)
    //   take precedence.
    // - R4-P1-04: For CLOSED authenticated native sessions with observed direct signaling
    //   (`observed_webrtc`/`udp`/`tcp`/`lan`) and NO substantive server relay (and no overlapping
    //   unattributed substantive relay on the same target/IP), infer the corresponding direct
    //   transport. Active sessions (`!closedAt`) remain `unknown` with `observedSignaling` preserved
    //   until close so active `:21117` relay sessions are never mislabeled as Direct before flush.
    let confirmedExplicitMode: string | null = null;
    let observedSignaling: ObservedSignalingKind | null = null;
    if (!isVerifiedWebClientRelay && !isUnverifiedWebClientReport) {
      for (const r of sorted) {
        const obsFromField = parseObservedSignaling(r.observed_signaling);
        if (obsFromField && !observedSignaling) {
          observedSignaling = obsFromField;
        }
        const m = r.relay_mode;
        if (!m || m === "unknown" || m === "client_report") continue;
        const obs = parseObservedSignaling(m);
        if (obs) {
          if (!observedSignaling) observedSignaling = obs;
        } else if (!confirmedExplicitMode) {
          confirmedExplicitMode = m;
        }
      }
    }

    const sessEndMs = prep.closedMs ?? prep.openedMs + 180_000;
    const hasOverlappingUnattributedRelay =
      !isVerifiedWebClientSession &&
      !isUnverifiedWebClientReport &&
      unattributedSubstantiveRelays.some((rel) => {
        if (rel.target_peer_id !== first.target_peer_id) return false;
        if (rel.source_ip && sourceIp && rel.source_ip !== sourceIp) return false;
        const relMs = Date.parse(rel.opened_at);
        const relClosedMs = rel.closed_at ? Date.parse(rel.closed_at) : null;
        const relEndMs = relClosedMs ?? relMs + 180_000;
        if (prep.openedMs > relEndMs + 10_000 || sessEndMs < relMs - 10_000) {
          return false;
        }
        if (
          relClosedMs != null &&
          prep.closedMs != null &&
          Math.abs(prep.closedMs - relClosedMs) > 15_000
        ) {
          return false;
        }
        return true;
      });

    let transportMode: TransportMode = "unknown";
    let transportDetail = "Transport unknown (no confirmed data-plane transport)";

    if (isVerifiedWebClientRelay) {
      transportMode = "relay";
      observedSignaling = null;
      transportDetail = "Browser Web Client relayed desktop session (/ws/relay)";
    } else if (isVerifiedWebClientDirect) {
      transportMode =
        confirmedExplicitMode === "relay" ? "relay" : "webrtc";
      transportDetail =
        transportMode === "relay"
          ? "Browser Web Client relayed desktop session (/ws/relay)"
          : "Browser Web Client direct WebRTC P2P session";
    } else if (isUnverifiedWebClientReport) {
      transportMode = "unknown";
      observedSignaling = null;
      transportDetail =
        "Unverified Web Client host report (no matching server session record)";
    } else if (mainRelay) {
      transportMode = "relay";
      transportDetail = observedSignaling
        ? `Relayed via :21117 server (${formatObservedSignalingLabel(observedSignaling)} observed during setup)`
        : "Relayed via :21117 server";
    } else if (confirmedExplicitMode === "p2p") {
      transportMode = "p2p";
      transportDetail =
        probeRelays.length > 0
          ? `Direct P2P (${probeRelays.length} probe relay leg${probeRelays.length > 1 ? "s" : ""} folded)`
          : "Direct P2P (confirmed)";
    } else if (confirmedExplicitMode === "webrtc") {
      transportMode = "webrtc";
      transportDetail =
        probeRelays.length > 0
          ? `WebRTC DataChannel (ICE P2P · ${probeRelays.length} probe relay leg${probeRelays.length > 1 ? "s" : ""} folded)`
          : "WebRTC DataChannel (ICE P2P)";
    } else if (confirmedExplicitMode === "udp_direct") {
      transportMode = "udp_direct";
      transportDetail = "Direct KCP over UDP hole-punch";
    } else if (confirmedExplicitMode === "tcp_direct") {
      transportMode = "tcp_direct";
      transportDetail = "Direct TCP hole-punch";
    } else if (confirmedExplicitMode === "lan_direct") {
      transportMode = "lan_direct";
      transportDetail = "Direct local network (LAN)";
    } else if (confirmedExplicitMode === "relay") {
      transportMode = "relay";
      transportDetail = "Relayed via :21117 server";
    } else if (
      observedSignaling &&
      prep.hasAuthenticatedRow &&
      Boolean(closedAt) &&
      !hasOverlappingUnattributedRelay
    ) {
      switch (observedSignaling) {
        case "webrtc":
          transportMode = "webrtc";
          transportDetail =
            probeRelays.length > 0
              ? `WebRTC DataChannel (ICE P2P · ${probeRelays.length} probe relay leg${probeRelays.length > 1 ? "s" : ""} folded)`
              : "WebRTC DataChannel (ICE P2P · no server relay traffic)";
          break;
        case "udp":
          transportMode = "udp_direct";
          transportDetail = "Direct KCP over UDP hole-punch (no server relay traffic)";
          break;
        case "tcp":
          transportMode = "tcp_direct";
          transportDetail = "Direct TCP hole-punch (no server relay traffic)";
          break;
        case "lan":
          transportMode = "lan_direct";
          transportDetail = "Direct local network (LAN)";
          break;
      }
    } else if (observedSignaling) {
      transportMode = "unknown";
      transportDetail = hasOverlappingUnattributedRelay
        ? `Unconfirmed transport (${formatObservedSignalingLabel(observedSignaling)} observed; concurrent unattributed relay leg present)`
        : !closedAt
          ? `Active session (${formatObservedSignalingLabel(observedSignaling)} observed; transport confirmed after session closes)`
          : probeRelays.length > 0
            ? `Unconfirmed transport (${formatObservedSignalingLabel(observedSignaling)} observed; ${probeRelays.length} short <=1 KB relay probe${probeRelays.length > 1 ? "s" : ""} folded)`
            : `Unconfirmed transport (${formatObservedSignalingLabel(observedSignaling)} observed; no >1 KB server relay)`;
    } else if (probeRelays.length > 0) {
      transportMode = "unknown";
      transportDetail = `Transport unknown (${probeRelays.length} short <=1 KB relay probe${probeRelays.length > 1 ? "s" : ""} observed; direct path unconfirmed)`;
    }

    const rawEvents = [...sorted, ...matchedRelays].sort((a, b) => {
      const dt = Date.parse(a.opened_at) - Date.parse(b.opened_at);
      return dt !== 0 ? dt : a.id.localeCompare(b.id);
    });

    const signalingSteps: SignalingStep[] = [
      {
        offsetMs: 0,
        stage: isVerifiedWebClientRelay
          ? "Web Client Relay (/ws/relay)"
          : isVerifiedWebClientDirect
            ? "Web Client Direct (WebRTC P2P)"
            : "Session Opened",
        detail: isVerifiedWebClientSession
          ? `Browser Web Client initiated ${formatSessionKindLabel(mapConnTypeToKind(connType))} to ${first.target_peer_id}`
          : `Client initiated ${formatSessionKindLabel(mapConnTypeToKind(connType))} to ${first.target_peer_id}`,
        tone: isVerifiedWebClientSession ? "ok" : "info",
      },
    ];
    if (observedSignaling) {
      signalingSteps.push({
        offsetMs: 40,
        stage: `Signaling Observed (${formatObservedSignalingLabel(observedSignaling)})`,
        detail:
          transportMode === "unknown"
            ? "Server observed direct negotiation signaling; actual data-plane path is unconfirmed"
            : "Server observed direct negotiation signaling with no substantive server relay traffic",
        tone: transportMode === "unknown" ? "info" : "ok",
      });
    }
    if (probeRelays.length > 0) {
      signalingSteps.push({
        offsetMs: Math.max(80, probeRelays[0]?.durationMs ?? 450),
        stage: "Short Relay Probe Observed",
        detail: `${probeRelays.length} short <=1 KB relay leg(s) observed during connection setup`,
        tone: transportMode === "unknown" ? "info" : "ok",
      });
    }
    if (mainRelay) {
      signalingSteps.push({
        offsetMs: 120,
        stage: isVerifiedWebClientSession
          ? "Web Client Relay Traffic (/ws/relay)"
          : "Relay Active (:21117)",
        detail: `Session carried over relay server (${((mainRelay.bytes_tx ?? 0) + (mainRelay.bytes_rx ?? 0)).toLocaleString()} bytes)`,
        tone: isVerifiedWebClientSession ? "ok" : "warn",
      });
    }
    if (closedAt) {
      signalingSteps.push({
        offsetMs: effectiveDurationMs ?? 0,
        stage: "Session Closed",
        detail: `Clean disconnect after ${effectiveDurationMs != null ? `${Math.round(effectiveDurationMs / 1000)}s` : "unknown duration"}`,
        tone: "info",
      });
    }

    sessions.push({
      id: first.id,
      connId: first.conn_id,
      sessionId,
      recordOrigin: isVerifiedWebClientSession
        ? "webclient_session"
        : "client_session",
      ...(isUnverifiedWebClientReport ? { unverifiedWebClientReport: true } : {}),
      status,
      sessionKind: mapConnTypeToKind(connType),
      transportMode,
      observedSignaling,
      transportDetail,
      openedAt,
      closedAt,
      durationMs: effectiveDurationMs,
      sourcePeerId,
      sourceHostname,
      sourceIp,
      sourceName,
      actorDisplay,
      webclientCorrelationId: serverVerifiedWebClientCorrId,
      targetPeerId: first.target_peer_id,
      targetHostname,
      targetPlatform,
      bytesTx: mainRelay?.bytes_tx ?? null,
      bytesRx: mainRelay?.bytes_rx ?? null,
      failureReason: null,
      signalingSteps,
      probeRelays,
      rawEvents,
    });
  }

  // Standalone / unattributed relay observations (R11 + R12 + A09):
  // Preserve ambiguous and unmatched relays as distinct `unattributed_relay` observations
  // so their bytes remain visible without inflating confirmed client session counts or
  // `directRatePct` denominator.
  for (const rel of relayRows) {
    if (attributedRelayIds.has(rel.id)) continue;
    const wcCorrId = rel.webclient_correlation_id?.trim() || null;
    const isWebClient = wcCorrId != null;
    const isShortProbe = !isWebClient && isDiscardedRaceProbeRelay(rel);
    const isAmbiguous = !isWebClient && ambiguousRelayIds.has(rel.id);
    const transportDetail = isWebClient
      ? "Browser Web Client relayed desktop session (/ws/relay)"
      : isAmbiguous
        ? "Unattributed server relay leg (ambiguous concurrent sessions; excluded from session totals)"
        : isShortProbe
          ? "Unattributed short server relay leg (<=1 KB; no matching client session on page)"
          : "Unattributed server relay observation (:21117; no matching client session on page)";
    sessions.push({
      id: rel.id,
      connId: rel.conn_id,
      sessionId: rel.session_id,
      recordOrigin: isWebClient ? "webclient_session" : "unattributed_relay",
      isShortProbe,
      status: rel.closed_at ? "closed" : "active",
      sessionKind: isWebClient ? "desktop" : "other",
      transportMode: "relay",
      observedSignaling: null,
      transportDetail,
      openedAt: rel.opened_at,
      closedAt: rel.closed_at,
      durationMs: rel.duration_ms,
      sourcePeerId: rel.source_peer_id,
      sourceHostname: rel.source_hostname ?? null,
      sourceIp: rel.source_ip,
      sourceName: rel.source_name,
      actorDisplay: rel.actor_display ?? "Anonymous",
      webclientCorrelationId: wcCorrId,
      targetPeerId: rel.target_peer_id,
      targetHostname: rel.target_hostname ?? null,
      targetPlatform: rel.target_platform ?? null,
      bytesTx: rel.bytes_tx,
      bytesRx: rel.bytes_rx,
      failureReason: null,
      signalingSteps: [
        {
          offsetMs: 0,
          stage: isWebClient
            ? "Web Client Relay (/ws/relay)"
            : isShortProbe
              ? "Short Relay Leg (:21117)"
              : "Relay Paired (:21117)",
          detail: isWebClient
            ? `Browser Web Client session (${wcCorrId}) to ${rel.target_peer_id}`
            : `Relayed stream between ${rel.source_ip ?? "caller"} and ${rel.target_peer_id}`,
          tone: isWebClient ? "ok" : isShortProbe ? "info" : "warn",
        },
      ],
      probeRelays: [],
      rawEvents: [rel],
    });
  }

  return sessions.sort((a, b) => {
    const dt = Date.parse(b.openedAt) - Date.parse(a.openedAt);
    return dt !== 0 ? dt : b.id.localeCompare(a.id);
  });
}

export function computeSessionStats(
  sessions: ConnectionSessionRecord[],
): ConnectionSessionStats {
  let total = 0;
  let active = 0;
  let closed = 0;
  let failed = 0;
  let p2pCount = 0;
  let webrtcCount = 0;
  let udpCount = 0;
  let tcpCount = 0;
  let lanCount = 0;
  let relayCount = 0;
  let unknownCount = 0;
  let observedSignalingCount = 0;
  let webclientCount = 0;
  let unattributedRelayCount = 0;
  let totalRelayBytes = 0;
  let totalDurationMs = 0;
  let rawRowsCollapsed = 0;

  for (const s of sessions) {
    rawRowsCollapsed += s.rawEvents.length;

    // A09: Unattributed relay observations stay visible and contribute to relay bytes,
    // but are counted separately from confirmed client sessions and directRatePct.
    if (s.recordOrigin === "unattributed_relay") {
      unattributedRelayCount += 1;
      if (s.bytesTx != null || s.bytesRx != null) {
        totalRelayBytes += (s.bytesTx ?? 0) + (s.bytesRx ?? 0);
      }
      continue;
    }

    // R4-P1-03: Bare `"cinderdesk-web"` client_report rows lacking a verified `server_relay`
    // match remain visible in the table for inspection, but are excluded from aggregate totals
    // to prevent forged `/api/audit/conn` spoofing and 2x double-counting alongside unmatched
    // `server_relay` WebClient rows.
    if (s.unverifiedWebClientReport) {
      continue;
    }

    if (s.recordOrigin === "webclient_session") {
      webclientCount += 1;
    }

    total += 1;
    if (s.status === "active") active += 1;
    else if (s.status === "failed") failed += 1;
    else closed += 1;

    if (s.status !== "failed") {
      switch (s.transportMode) {
        case "p2p":
          p2pCount += 1;
          break;
        case "webrtc":
          webrtcCount += 1;
          break;
        case "udp_direct":
          udpCount += 1;
          break;
        case "tcp_direct":
          tcpCount += 1;
          break;
        case "lan_direct":
          lanCount += 1;
          break;
        case "relay":
          relayCount += 1;
          break;
        default:
          unknownCount += 1;
          if (s.observedSignaling != null) {
            observedSignalingCount += 1;
          }
          break;
      }
      if (s.bytesTx != null || s.bytesRx != null) {
        totalRelayBytes += (s.bytesTx ?? 0) + (s.bytesRx ?? 0);
      }
      if (s.durationMs != null) {
        totalDurationMs += s.durationMs;
      }
    }
  }

  // N04: Compute Direct P2P Rate strictly over sessions with a confirmed transport
  // (`directCount + relayCount`). Unknown / signaling-only sessions are reported separately
  // and never dilute confirmed direct rate to 0%.
  const directCount = p2pCount + webrtcCount + udpCount + tcpCount + lanCount;
  const confirmedTransportCount = directCount + relayCount;
  const directRatePct =
    confirmedTransportCount > 0
      ? Math.round((directCount / confirmedTransportCount) * 100)
      : null;

  return {
    total,
    active,
    closed,
    failed,
    directCount,
    p2pCount,
    webrtcCount,
    udpCount,
    tcpCount,
    lanCount,
    relayCount,
    confirmedTransportCount,
    unknownCount,
    observedSignalingCount,
    webclientCount,
    unattributedRelayCount,
    directRatePct,
    totalRelayBytes,
    totalDurationMs,
    rawRowsCollapsed,
  };
}
