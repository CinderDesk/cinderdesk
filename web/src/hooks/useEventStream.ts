import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { adminApi } from "../lib/api";
import { useAuthStore } from "../store/auth";
import {
  type BufferedPresenceEvent,
  usePresenceStore,
} from "../store/presence";

/**
 * Client-managed single-use ticket SSE lifecycle with zero-gap snapshot+delta replay
 * and strict connection/sync epoch fencing (M2-03, M2-05):
 * 1. Keyed by authenticated `userId` so identity switches always tear down old subscriptions.
 * 2. Every connection increments `connEpoch`; every snapshot sync increments `syncEpoch` and
 *    aborts any prior in-flight snapshot via `AbortController`.
 * 3. Late snapshot responses or failures from superseded epochs are discarded without rolling
 *    back newer events or disrupting the active connection.
 */
export function useEventStream(): void {
  const userId = useAuthStore((s) => s.user?.id ?? null);
  const queryClient = useQueryClient();

  useEffect(() => {
    if (!userId) {
      usePresenceStore.getState().reset();
      return;
    }

    let disposed = false;
    let connEpoch = 0;
    let syncEpoch = 0;
    let source: EventSource | null = null;
    let activeAbort: AbortController | null = null;
    let reconnectTimer: number | null = null;
    let presenceFlushRaf: number | null = null;
    let pendingPresenceEvents: BufferedPresenceEvent[] = [];
    let attempt = 0;
    let hasConnectedOnce = false;

    const flushPendingPresence = () => {
      if (presenceFlushRaf !== null) {
        window.cancelAnimationFrame(presenceFlushRaf);
        presenceFlushRaf = null;
      }
      if (pendingPresenceEvents.length === 0) return;
      const batch = pendingPresenceEvents;
      pendingPresenceEvents = [];
      usePresenceStore.getState().pushEventsBatch(batch);
    };

    const enqueuePresenceEvent = (evt: BufferedPresenceEvent) => {
      pendingPresenceEvents.push(evt);
      if (presenceFlushRaf === null) {
        presenceFlushRaf = window.requestAnimationFrame(() => {
          presenceFlushRaf = null;
          if (disposed || pendingPresenceEvents.length === 0) {
            pendingPresenceEvents = [];
            return;
          }
          const batch = pendingPresenceEvents;
          pendingPresenceEvents = [];
          usePresenceStore.getState().pushEventsBatch(batch);
        });
      }
    };

    const cleanupConnection = () => {
      if (presenceFlushRaf !== null) {
        window.cancelAnimationFrame(presenceFlushRaf);
        presenceFlushRaf = null;
      }
      pendingPresenceEvents = [];
      if (activeAbort) {
        activeAbort.abort();
        activeAbort = null;
      }
      if (source) {
        source.close();
        source = null;
      }
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };

    const scheduleReconnect = (expectedConnEpoch: number) => {
      if (disposed || expectedConnEpoch !== connEpoch) return;
      // M2-05: Advance both epochs immediately on disconnect so any already-resolved
      // snapshot promise queued in microtasks cannot overwrite `disconnected` back to `live`.
      connEpoch += 1;
      syncEpoch += 1;
      cleanupConnection();
      usePresenceStore.getState().setDisconnected();
      const base = Math.min(15_000, 1000 * Math.pow(2, attempt));
      const jitter = Math.floor(Math.random() * 500);
      attempt = Math.min(attempt + 1, 6);
      reconnectTimer = window.setTimeout(() => {
        void connect();
      }, base + jitter);
    };

    const hydrateSnapshot = async (
      expectedConnEpoch: number,
      allowReset: boolean,
    ) => {
      if (disposed || expectedConnEpoch !== connEpoch) return;
      const mySyncEpoch = ++syncEpoch;
      if (activeAbort) {
        activeAbort.abort();
      }
      const controller = new AbortController();
      activeAbort = controller;

      try {
        const snap = await adminApi.presenceSnapshot(controller.signal);
        if (
          disposed ||
          expectedConnEpoch !== connEpoch ||
          mySyncEpoch !== syncEpoch
        ) {
          return;
        }
        // Flush any rAF-queued SSE presence deltas into the store buffer before replaying.
        flushPendingPresence();
        usePresenceStore
          .getState()
          .hydrateSnapshotAndReplay(
            snap.boot_id,
            snap.snapshot_seq,
            snap.items,
            allowReset,
          );
      } catch {
        if (
          disposed ||
          expectedConnEpoch !== connEpoch ||
          mySyncEpoch !== syncEpoch
        ) {
          return;
        }
        scheduleReconnect(expectedConnEpoch);
      }
    };

    const connect = async () => {
      if (disposed) return;
      cleanupConnection();
      const myConnEpoch = ++connEpoch;
      usePresenceStore.getState().beginSync();

      const ticketAbort = new AbortController();
      activeAbort = ticketAbort;

      try {
        const { ticket } = await adminApi.issueSseTicket(ticketAbort.signal);
        if (disposed || myConnEpoch !== connEpoch) return;

        const es = new EventSource(
          `/admin/api/events?ticket=${encodeURIComponent(ticket)}`,
          { withCredentials: true },
        );
        source = es;
        let initialSyncStarted = false;

        const startInitialSync = () => {
          if (initialSyncStarted || myConnEpoch !== connEpoch) return;
          initialSyncStarted = true;
          const isReconnect = hasConnectedOnce;
          hasConnectedOnce = true;
          attempt = 0;
          if (isReconnect) {
            // M2-01: Re-validate open device details, fleet list, and audits after any SSE drop
            // in case device ownership or permissions changed while disconnected.
            void queryClient.invalidateQueries({ queryKey: ["devices", userId] });
            void queryClient.invalidateQueries({ queryKey: ["device", userId] });
            void queryClient.invalidateQueries({ queryKey: ["device-audits", userId] });
            void queryClient.invalidateQueries({ queryKey: ["overview", userId] });
          }
          void hydrateSnapshot(myConnEpoch, isReconnect);
        };

        es.addEventListener("hello", () => {
          startInitialSync();
        });

        es.addEventListener("presence", (msg) => {
          if (myConnEpoch !== connEpoch) return;
          try {
            const parsed = JSON.parse(
              (msg as MessageEvent<string>).data,
            ) as BufferedPresenceEvent;
            enqueuePresenceEvent(parsed);
          } catch {
            // Ignore malformed frame
          }
        });

        es.addEventListener("session", () => {
          if (myConnEpoch !== connEpoch) return;
          void queryClient.invalidateQueries({ queryKey: ["sessions", userId] });
          void queryClient.invalidateQueries({ queryKey: ["overview", userId] });
        });

        es.addEventListener("resync", (msg) => {
          if (myConnEpoch !== connEpoch) return;
          let ownershipChanged = false;
          try {
            const parsed = JSON.parse(
              (msg as MessageEvent<string>).data,
            ) as { reason?: string };
            ownershipChanged = parsed.reason === "ownership_changed";
          } catch {
            // Ignore parse errors
          }
          if (ownershipChanged) {
            void queryClient.invalidateQueries({ queryKey: ["devices", userId] });
            void queryClient.invalidateQueries({ queryKey: ["device", userId] });
            void queryClient.invalidateQueries({ queryKey: ["device-audits", userId] });
            void queryClient.invalidateQueries({ queryKey: ["overview", userId] });
          }
          if (presenceFlushRaf !== null) {
            window.cancelAnimationFrame(presenceFlushRaf);
            presenceFlushRaf = null;
          }
          pendingPresenceEvents = [];
          usePresenceStore.getState().beginSync();
          void hydrateSnapshot(myConnEpoch, ownershipChanged);
        });

        es.onopen = () => {
          startInitialSync();
        };

        es.onerror = () => {
          // Always close immediately so native EventSource never replays a consumed ticket!
          scheduleReconnect(myConnEpoch);
        };
      } catch {
        if (disposed || myConnEpoch !== connEpoch) return;
        scheduleReconnect(myConnEpoch);
      }
    };

    void connect();

    return () => {
      disposed = true;
      connEpoch += 1;
      syncEpoch += 1;
      cleanupConnection();
    };
  }, [userId, queryClient]);
}
