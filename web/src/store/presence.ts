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

interface PresenceStoreState {
  bootId: string | null;
  byPeerId: Record<string, PeerLiveRecord>;
  lastSeq: number;
  freshness: StreamFreshness;
  buffering: boolean;
  buffer: BufferedPresenceEvent[];
  onlineCount: number;
  beginSync: () => void;
  setDisconnected: () => void;
  pushEvent: (evt: BufferedPresenceEvent) => void;
  pushEventsBatch: (evts: BufferedPresenceEvent[]) => void;
  hydrateSnapshotAndReplay: (
    bootId: string,
    snapshotSeq: number,
    items: PresenceSnapshotItem[],
    allowReset?: boolean,
  ) => void;
  reset: () => void;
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
  onlineCount: 0,

  beginSync: () =>
    set({
      freshness: "syncing",
      buffering: true,
      buffer: [],
    }),

  setDisconnected: () =>
    set({
      freshness: "disconnected",
      buffering: false,
      buffer: [],
    }),

  pushEvent: (evt) =>
    set((s) => {
      if (s.buffering) {
        return { buffer: [...s.buffer, evt] };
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
        return { buffer: [...s.buffer, ...evts] };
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

  hydrateSnapshotAndReplay: (bootId, snapshotSeq, items, allowReset = false) =>
    set((s) => {
      const sameBoot = s.bootId !== null && s.bootId === bootId;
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
      };
    }),

  reset: () =>
    set({
      bootId: null,
      byPeerId: {},
      lastSeq: 0,
      freshness: "disconnected",
      buffering: false,
      buffer: [],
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
