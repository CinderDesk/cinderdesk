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

interface PresenceStoreState {
  bootId: string | null;
  byPeerId: Record<string, PeerLiveRecord>;
  lastSeq: number;
  freshness: StreamFreshness;
  buffering: boolean;
  buffer: BufferedPresenceEvent[];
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
 * WEB-1: Coalesce buffered sync deltas by `peer_id` (retaining highest `seq`) and enforce a
 * strict upper bound so a stalled foreground snapshot can never grow memory unboundedly.
 */
function appendBoundedSyncBuffer(
  prevBuffer: BufferedPresenceEvent[],
  prevOverflowed: boolean,
  incoming: BufferedPresenceEvent[],
  maxEntries = MAX_SYNC_BUFFER_EVENTS,
): { buffer: BufferedPresenceEvent[]; bufferOverflowed: boolean } {
  if (prevOverflowed) {
    return { buffer: prevBuffer, bufferOverflowed: true };
  }
  const byPeer = new Map<string, BufferedPresenceEvent>();
  for (const evt of prevBuffer) {
    const cur = byPeer.get(evt.peer_id);
    if (!cur || evt.seq >= cur.seq) {
      byPeer.set(evt.peer_id, evt);
    }
  }
  for (const evt of incoming) {
    const cur = byPeer.get(evt.peer_id);
    if (!cur || evt.seq >= cur.seq) {
      byPeer.set(evt.peer_id, evt);
      if (byPeer.size > maxEntries) {
        return { buffer: [], bufferOverflowed: true };
      }
    }
  }
  const compacted = Array.from(byPeer.values()).sort((a, b) => a.seq - b.seq);
  return { buffer: compacted, bufferOverflowed: false };
}

function applyOne(
  map: Record<string, PeerLiveRecord>,
  evt: BufferedPresenceEvent,
): void {
  const prev = map[evt.peer_id];
  map[evt.peer_id] = {
    peer_id: evt.peer_id,
    online: evt.type === "peer.online",
    last_ip: evt.last_ip ?? prev?.last_ip,
    observed_at: evt.observed_at,
  };
}

function countOnline(map: Record<string, PeerLiveRecord>): number {
  let n = 0;
  for (const key in map) {
    if (map[key]?.online) n += 1;
  }
  return n;
}

export const usePresenceStore = create<PresenceStoreState>((set) => ({
  bootId: null,
  byPeerId: {},
  lastSeq: 0,
  freshness: "disconnected",
  buffering: false,
  buffer: [],
  bufferOverflowed: false,
  onlineCount: 0,

  beginSync: () =>
    set({
      freshness: "syncing",
      buffering: true,
      buffer: [],
      bufferOverflowed: false,
    }),

  setDisconnected: () =>
    set({
      freshness: "disconnected",
      buffering: false,
      buffer: [],
      bufferOverflowed: false,
    }),

  pushEvent: (evt) =>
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
      return {
        lastSeq: evt.seq,
        onlineCount: Math.max(0, s.onlineCount + delta),
        byPeerId: {
          ...s.byPeerId,
          [evt.peer_id]: {
            peer_id: evt.peer_id,
            online: nextOnline,
            last_ip: evt.last_ip ?? prev?.last_ip,
            observed_at: evt.observed_at,
          },
        },
      };
    }),

  pushEventsBatch: (evts) =>
    set((s) => {
      if (evts.length === 0) return s;
      if (s.buffering) {
        return appendBoundedSyncBuffer(s.buffer, s.bufferOverflowed, evts);
      }
      let nextSeq = s.lastSeq;
      let delta = 0;
      let nextMap: Record<string, PeerLiveRecord> | null = null;
      for (const evt of evts) {
        if (evt.seq <= nextSeq) continue;
        if (!nextMap) nextMap = { ...s.byPeerId };
        const prev = nextMap[evt.peer_id];
        const nextOnline = evt.type === "peer.online";
        delta += (nextOnline ? 1 : 0) - (prev?.online ? 1 : 0);
        nextMap[evt.peer_id] = {
          peer_id: evt.peer_id,
          online: nextOnline,
          last_ip: evt.last_ip ?? prev?.last_ip,
          observed_at: evt.observed_at,
        };
        nextSeq = evt.seq;
      }
      if (!nextMap) return s;
      return {
        lastSeq: nextSeq,
        onlineCount: Math.max(0, s.onlineCount + delta),
        byPeerId: nextMap,
      };
    }),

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
        let seq = s.lastSeq;
        for (const evt of s.buffer) {
          if (evt.seq > seq) {
            applyOne(nextMap, evt);
            seq = evt.seq;
          }
        }
        return {
          byPeerId: nextMap,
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
      for (const evt of s.buffer) {
        if (evt.seq > snapshotSeq) {
          applyOne(nextMap, evt);
          if (evt.seq > seq) seq = evt.seq;
        }
      }
      return {
        bootId,
        byPeerId: nextMap,
        lastSeq: seq,
        onlineCount: countOnline(nextMap),
        freshness: "live",
        buffering: false,
        buffer: [],
        bufferOverflowed: false,
      };
    });
    return needsFollowup;
  },

  reset: () =>
    set({
      bootId: null,
      byPeerId: {},
      lastSeq: 0,
      freshness: "disconnected",
      buffering: false,
      buffer: [],
      bufferOverflowed: false,
      onlineCount: 0,
    }),
}));

export function resolveConnectivity(
  live: PeerLiveRecord | undefined,
  freshness: StreamFreshness,
): ConnectivityState {
  if (freshness === "disconnected" && !live) return "unknown";
  if (!live) return freshness === "live" ? "offline" : "unknown";
  return live.online ? "online" : "offline";
}
