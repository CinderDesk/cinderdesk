import { create } from "zustand";
import type { PresenceSnapshotItem } from "../lib/api";

export type ConnectivityState = "online" | "offline" | "unknown";
export type StreamFreshness = "live" | "syncing" | "disconnected";

export interface PeerLiveRecord {
  peer_id: string;
  online: boolean;
  last_ip?: string;
  observed_at: string;
}

export interface BufferedPresenceEvent {
  seq: number;
  type: "peer.online" | "peer.offline";
  peer_id: string;
  last_ip?: string;
  observed_at: string;
}

export const MAX_SYNC_BUFFER_EVENTS = 2000;

export interface CoalescedSyncEntry {
  latest: BufferedPresenceEvent;
  lastIp?: string;
  lastIpSeq: number;
}

export interface PresenceCommitDelta {
  seq: number;
  peer_id: string;
  online: boolean;
}

export interface PresenceCommitTelemetry {
  kind: "sync" | "disconnected" | "event" | "batch" | "snapshot" | "reset";
  bootId: string | null;
  lastSeq: number;
  freshness: StreamFreshness;
  onlineCount: number;
  committedAtPerf: number;
  deltas?: PresenceCommitDelta[];
  onlinePeerIds?: string[];
  readCurrentOnlinePeerIds: () => string[];
}

type PresenceTelemetrySink = (commit: PresenceCommitTelemetry) => void;

const presenceTelemetrySink: PresenceTelemetrySink | null = (() => {
  if (typeof window === "undefined") return null;
  const candidate = (
    window as unknown as { __CINDER_PRESENCE_SINK__?: unknown }
  ).__CINDER_PRESENCE_SINK__;
  return typeof candidate === "function"
    ? (candidate as PresenceTelemetrySink)
    : null;
})();

interface PresenceStoreState {
  bootId: string | null;
  byPeerId: Record<string, PeerLiveRecord>;
  /** Monotonic revision incremented whenever `byPeerId` entries mutate in O(batch). */
  revision: number;
  lastSeq: number;
  freshness: StreamFreshness;
  buffering: boolean;
  buffer: CoalescedSyncEntry[];
  bufferOverflowed: boolean;
  onlineCount: number;
  beginSync: () => void;
  setDisconnected: () => void;
  pushEvent: (evt: BufferedPresenceEvent) => void;
  pushEventsBatch: (evts: BufferedPresenceEvent[]) => void;
  /** Returns `true` when the sync buffer overflowed during a slow snapshot and a follow-up resync is required. */
  hydrateSnapshotAndReplay: (
    bootId: string,
    snapshotSeq: number,
    items: PresenceSnapshotItem[],
    allowReset?: boolean,
  ) => boolean;
  reset: () => void;
}

/**
 * WEB-1: Coalesce buffered sync deltas by `peer_id` (retaining highest `seq` AND the latest
 * explicitly provided `last_ip` with its `lastIpSeq` so an IP-less `peer.offline` never drops
 * a newer `peer.online` IP) and enforce a strict upper bound so a stalled foreground snapshot
 * can never grow memory unboundedly.
 */
function appendBoundedSyncBuffer(
  prevBuffer: CoalescedSyncEntry[],
  prevOverflowed: boolean,
  incoming: BufferedPresenceEvent[],
  maxEntries = MAX_SYNC_BUFFER_EVENTS,
): { buffer: CoalescedSyncEntry[]; bufferOverflowed: boolean } {
  if (prevOverflowed) {
    return { buffer: prevBuffer, bufferOverflowed: true };
  }
  const byPeer = new Map<string, CoalescedSyncEntry>();
  for (const entry of prevBuffer) {
    byPeer.set(entry.latest.peer_id, entry);
  }
  for (const evt of incoming) {
    const cur = byPeer.get(evt.peer_id);
    if (!cur) {
      if (byPeer.size >= maxEntries) {
        return { buffer: [], bufferOverflowed: true };
      }
      byPeer.set(evt.peer_id, {
        latest: evt,
        lastIp: evt.last_ip,
        lastIpSeq: evt.last_ip !== undefined ? evt.seq : 0,
      });
      continue;
    }
    const latest = evt.seq >= cur.latest.seq ? evt : cur.latest;
    const takeNewIp = evt.last_ip !== undefined && evt.seq >= cur.lastIpSeq;
    byPeer.set(evt.peer_id, {
      latest,
      lastIp: takeNewIp ? evt.last_ip : cur.lastIp,
      lastIpSeq: takeNewIp ? evt.seq : cur.lastIpSeq,
    });
  }
  const compacted = Array.from(byPeer.values()).sort(
    (a, b) => a.latest.seq - b.latest.seq,
  );
  return { buffer: compacted, bufferOverflowed: false };
}

function applyCoalesced(
  map: Record<string, PeerLiveRecord>,
  entry: CoalescedSyncEntry,
  watermark: number,
): void {
  const prev = map[entry.latest.peer_id];
  const resolvedIp =
    entry.lastIp !== undefined && entry.lastIpSeq > watermark
      ? entry.lastIp
      : prev?.last_ip;
  map[entry.latest.peer_id] = {
    peer_id: entry.latest.peer_id,
    online: entry.latest.type === "peer.online",
    last_ip: resolvedIp,
    observed_at: entry.latest.observed_at,
  };
}

function countOnline(map: Record<string, PeerLiveRecord>): number {
  let n = 0;
  for (const key in map) {
    if (map[key]?.online) n += 1;
  }
  return n;
}

function collectOnlineIds(map: Record<string, PeerLiveRecord>): string[] {
  const ids: string[] = [];
  for (const key in map) {
    if (map[key]?.online) ids.push(key);
  }
  return ids;
}

function notifyTelemetry(
  kind: PresenceCommitTelemetry["kind"],
  state: PresenceStoreState,
  extra?: { deltas?: PresenceCommitDelta[]; onlinePeerIds?: string[] },
): void {
  if (!presenceTelemetrySink) return;
  try {
    presenceTelemetrySink({
      kind,
      bootId: state.bootId,
      lastSeq: state.lastSeq,
      freshness: state.freshness,
      onlineCount: state.onlineCount,
      committedAtPerf:
        typeof performance !== "undefined" ? performance.now() : Date.now(),
      deltas: extra?.deltas,
      onlinePeerIds: extra?.onlinePeerIds,
      readCurrentOnlinePeerIds: () =>
        collectOnlineIds(usePresenceStore.getState().byPeerId),
    });
  } catch {
    // Telemetry sink errors must never affect application state.
  }
}

export const usePresenceStore = create<PresenceStoreState>((set, get) => ({
  bootId: null,
  byPeerId: {},
  revision: 0,
  lastSeq: 0,
  freshness: "disconnected",
  buffering: false,
  buffer: [],
  bufferOverflowed: false,
  onlineCount: 0,

  beginSync: () => {
    set({
      freshness: "syncing",
      buffering: true,
      buffer: [],
      bufferOverflowed: false,
    });
    notifyTelemetry("sync", get());
  },

  setDisconnected: () => {
    set({
      freshness: "disconnected",
      buffering: false,
      buffer: [],
      bufferOverflowed: false,
    });
    notifyTelemetry("disconnected", get());
  },

  pushEvent: (evt) => {
    let appliedDelta: PresenceCommitDelta | null = null;
    set((s) => {
      if (s.buffering) {
        return appendBoundedSyncBuffer(s.buffer, s.bufferOverflowed, [evt]);
      }
      if (evt.seq <= s.lastSeq) {
        return s;
      }
      const prev = s.byPeerId[evt.peer_id];
      const nextOnline = evt.type === "peer.online";
      const delta = (nextOnline ? 1 : 0) - (prev?.online ? 1 : 0);
      // Update single key in O(1) without shallow-copying thousands of entries on 60Hz ticks.
      // Per-row selectors `(s) => s.byPeerId[peerId]` receive a fresh record object reference,
      // while filter views track `revision`.
      s.byPeerId[evt.peer_id] = {
        peer_id: evt.peer_id,
        online: nextOnline,
        last_ip: evt.last_ip ?? prev?.last_ip,
        observed_at: evt.observed_at,
      };
      appliedDelta = { seq: evt.seq, peer_id: evt.peer_id, online: nextOnline };
      return {
        revision: s.revision + 1,
        lastSeq: evt.seq,
        onlineCount: Math.max(0, s.onlineCount + delta),
      };
    });
    if (appliedDelta) {
      notifyTelemetry("event", get(), { deltas: [appliedDelta] });
    }
  },

  pushEventsBatch: (evts) => {
    const appliedDeltas: PresenceCommitDelta[] = [];
    set((s) => {
      if (evts.length === 0) return s;
      if (s.buffering) {
        return appendBoundedSyncBuffer(s.buffer, s.bufferOverflowed, evts);
      }
      let nextSeq = s.lastSeq;
      let delta = 0;
      let mutated = false;
      for (const evt of evts) {
        if (evt.seq <= nextSeq) continue;
        mutated = true;
        const prev = s.byPeerId[evt.peer_id];
        const nextOnline = evt.type === "peer.online";
        delta += (nextOnline ? 1 : 0) - (prev?.online ? 1 : 0);
        s.byPeerId[evt.peer_id] = {
          peer_id: evt.peer_id,
          online: nextOnline,
          last_ip: evt.last_ip ?? prev?.last_ip,
          observed_at: evt.observed_at,
        };
        if (presenceTelemetrySink) {
          appliedDeltas.push({
            seq: evt.seq,
            peer_id: evt.peer_id,
            online: nextOnline,
          });
        }
        nextSeq = evt.seq;
      }
      if (!mutated) return s;
      return {
        revision: s.revision + 1,
        lastSeq: nextSeq,
        onlineCount: Math.max(0, s.onlineCount + delta),
      };
    });
    if (appliedDeltas.length > 0) {
      notifyTelemetry("batch", get(), { deltas: appliedDeltas });
    }
  },

  hydrateSnapshotAndReplay: (bootId, snapshotSeq, items, allowReset = false) => {
    let needsFollowup = false;
    set((s) => {
      const sameBoot = s.bootId !== null && s.bootId === bootId;
      if (s.bufferOverflowed) {
        // WEB-1: Deltas were dropped while a slow snapshot was in flight; apply the snapshot
        // for immediate visibility, stay in syncing mode, and signal a follow-up resync.
        needsFollowup = true;
        const nextMap: Record<string, PeerLiveRecord> = {};
        for (const item of items) {
          nextMap[item.peer_id] = {
            peer_id: item.peer_id,
            online: item.online,
            last_ip: item.last_ip,
            observed_at: item.last_seen_utc,
          };
        }
        return {
          bootId,
          byPeerId: nextMap,
          revision: s.revision + 1,
          lastSeq: snapshotSeq,
          onlineCount: countOnline(nextMap),
          freshness: "syncing",
          buffering: true,
          buffer: [],
          bufferOverflowed: false,
        };
      }

      // M2-05: Within the same server boot, NEVER roll back newer applied events
      // with a late snapshot carrying an older sequence number.
      if (sameBoot && !allowReset && snapshotSeq < s.lastSeq) {
        const nextMap = { ...s.byPeerId };
        const watermark = s.lastSeq;
        let seq = watermark;
        for (const entry of s.buffer) {
          if (entry.latest.seq > watermark) {
            applyCoalesced(nextMap, entry, watermark);
            if (entry.latest.seq > seq) seq = entry.latest.seq;
          }
        }
        return {
          byPeerId: nextMap,
          revision: s.revision + 1,
          lastSeq: seq,
          onlineCount: countOnline(nextMap),
          freshness: "live",
          buffering: false,
          buffer: [],
          bufferOverflowed: false,
        };
      }

      const nextMap: Record<string, PeerLiveRecord> = {};
      for (const item of items) {
        nextMap[item.peer_id] = {
          peer_id: item.peer_id,
          online: item.online,
          last_ip: item.last_ip,
          observed_at: item.last_seen_utc,
        };
      }
      let seq = snapshotSeq;
      for (const entry of s.buffer) {
        if (entry.latest.seq > snapshotSeq) {
          applyCoalesced(nextMap, entry, snapshotSeq);
          if (entry.latest.seq > seq) seq = entry.latest.seq;
        }
      }
      return {
        bootId,
        byPeerId: nextMap,
        revision: s.revision + 1,
        lastSeq: seq,
        onlineCount: countOnline(nextMap),
        freshness: "live",
        buffering: false,
        buffer: [],
        bufferOverflowed: false,
      };
    });
    const committed = get();
    notifyTelemetry("snapshot", committed, {
      onlinePeerIds: presenceTelemetrySink
        ? collectOnlineIds(committed.byPeerId)
        : undefined,
    });
    return needsFollowup;
  },

  reset: () => {
    set((s) => ({
      bootId: null,
      byPeerId: {},
      revision: s.revision + 1,
      lastSeq: 0,
      freshness: "disconnected",
      buffering: false,
      buffer: [],
      bufferOverflowed: false,
      onlineCount: 0,
    }));
    notifyTelemetry("reset", get(), { onlinePeerIds: [] });
  },
}));

export function resolveConnectivity(
  live: PeerLiveRecord | undefined,
  freshness: StreamFreshness,
): ConnectivityState {
  if (freshness === "disconnected" && !live) return "unknown";
  if (!live) return freshness === "live" ? "offline" : "unknown";
  return live.online ? "online" : "offline";
}
