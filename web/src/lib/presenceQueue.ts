import type { BufferedPresenceEvent } from "../store/presence";

export const MAX_PENDING_PRESENCE_EVENTS = 500;

export interface PresenceBatchQueueOptions {
  maxPending?: number;
  isHidden: () => boolean;
  scheduleFrame: (cb: () => void) => number;
  cancelFrame: (id: number) => void;
  onFlushBatch: (batch: BufferedPresenceEvent[]) => void;
  onOverflowResync: () => void;
}

export interface PresenceBatchQueue {
  enqueue: (evt: BufferedPresenceEvent) => void;
  flush: () => void;
  onVisibilityChange: () => void;
  reset: () => void;
  pendingCount: () => number;
  needsResync: () => boolean;
}

/**
 * WEB-1: Bounded rAF-coalesced SSE presence queue.
 *
 * Background/hidden tabs pause `requestAnimationFrame` while EventSource continues
 * delivering `presence` deltas. To guarantee strictly O(maxPending) memory:
 * - Once queued deltas exceed `maxPending`, pending deltas are immediately dropped.
 * - If the tab is currently hidden, a `needsResync` flag is latched and a single full
 *   snapshot resync runs when the tab becomes visible again.
 * - If the tab is visible during an extreme burst, `onOverflowResync` fires immediately.
 */
export function createPresenceBatchQueue(
  opts: PresenceBatchQueueOptions,
): PresenceBatchQueue {
  const maxPending = opts.maxPending ?? MAX_PENDING_PRESENCE_EVENTS;
  let rafId: number | null = null;
  let pending: BufferedPresenceEvent[] = [];
  let resyncLatched = false;

  const cancelScheduled = () => {
    if (rafId !== null) {
      opts.cancelFrame(rafId);
      rafId = null;
    }
  };

  const flush = () => {
    cancelScheduled();
    if (pending.length === 0) return;
    const batch = pending;
    pending = [];
    opts.onFlushBatch(batch);
  };

  const enqueue = (evt: BufferedPresenceEvent) => {
    if (resyncLatched) {
      // Already overflowed while hidden; drop incremental deltas until visibility resync.
      return;
    }
    pending.push(evt);
    if (pending.length > maxPending) {
      cancelScheduled();
      pending = [];
      if (opts.isHidden()) {
        resyncLatched = true;
      } else {
        opts.onOverflowResync();
      }
      return;
    }
    if (rafId === null) {
      rafId = opts.scheduleFrame(() => {
        rafId = null;
        if (pending.length === 0) return;
        const batch = pending;
        pending = [];
        opts.onFlushBatch(batch);
      });
    }
  };

  const onVisibilityChange = () => {
    if (opts.isHidden()) return;
    if (resyncLatched) {
      resyncLatched = false;
      cancelScheduled();
      pending = [];
      opts.onOverflowResync();
      return;
    }
    if (pending.length > 0) {
      flush();
    }
  };

  const reset = () => {
    cancelScheduled();
    pending = [];
    resyncLatched = false;
  };

  return {
    enqueue,
    flush,
    onVisibilityChange,
    reset,
    pendingCount: () => pending.length,
    needsResync: () => resyncLatched,
  };
}
