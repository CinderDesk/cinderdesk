use cinder_core::PeerBinding;
use cinder_store::Store;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::hash::Hash;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::warn;

/// Maximum elapsed time between a leader completing an in-flight DB read and a woken waiter
/// consuming that result. Normal Tokio wakeup is sub-millisecond; if a waiter was starved by
/// scheduling beyond this bound, it re-queries the DB fresh rather than trusting an aged wake.
const MAX_WAIT_WAKE_LAG: Duration = Duration::from_millis(50);

#[derive(Debug, Clone)]
enum SlotState<T> {
    Pending,
    Ready(T, Instant),
    Failed,
    Cancelled,
}

struct SingleflightSlot<T> {
    tx: watch::Sender<SlotState<T>>,
}

impl<T: Clone> SingleflightSlot<T> {
    fn new() -> Self {
        let (tx, _rx) = watch::channel(SlotState::Pending);
        Self { tx }
    }

    fn subscribe(&self) -> watch::Receiver<SlotState<T>> {
        self.tx.subscribe()
    }
}

struct LeaderGuard<'a, K: Eq + Hash + Clone, T: Clone> {
    map: &'a DashMap<K, Arc<SingleflightSlot<T>>>,
    key: K,
    slot: Arc<SingleflightSlot<T>>,
    armed: bool,
}

impl<'a, K: Eq + Hash + Clone, T: Clone> LeaderGuard<'a, K, T> {
    fn detach_slot(&self) {
        let _ = self
            .map
            .remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.slot));
    }

    fn finish_ok(mut self, val: T) {
        self.armed = false;
        // Detach BEFORE publishing Ready so no caller arriving after completion can ever reuse
        // this result (zero post-completion cache window; strict in-flight-only singleflight).
        self.detach_slot();
        let _ = self
            .slot
            .tx
            .send_replace(SlotState::Ready(val, Instant::now()));
    }

    fn finish_err(mut self) {
        self.armed = false;
        self.detach_slot();
        let _ = self.slot.tx.send_replace(SlotState::Failed);
    }
}

impl<K: Eq + Hash + Clone, T: Clone> Drop for LeaderGuard<'_, K, T> {
    fn drop(&mut self) {
        if self.armed {
            // Leader subscriber disconnected mid-query: detach and wake waiters to elect a new leader.
            self.detach_slot();
            let _ = self.slot.tx.send_replace(SlotState::Cancelled);
        }
    }
}

/// Fail-closed error returned when a coalesced SSE verification DB lookup fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SseCoalesceError;

/// Strict **in-flight-only** singleflight coalescer for identical per-event (`seq`) database
/// verification queries across concurrent admin SSE subscribers.
///
/// Security & memory invariants:
/// - **Zero post-completion caching**: every completed slot is removed from the map before
///   notifying in-flight waiters. A subscriber arriving after an out-of-process device rename
///   commits always performs a fresh DB read, even for an older event `seq`.
/// - **Bounded memory**: each map holds only currently active in-flight queries (at most one slot
///   per concurrently executing DB lookup).
/// - **Strict fail-closed**: DB errors propagate to in-flight waiters and are never retained;
///   leader cancellation wakes waiters to retry transparently.
#[derive(Default)]
pub struct SseEventCoalescer {
    identity_versions: DashMap<u64, Arc<SingleflightSlot<i64>>>,
    peer_bindings: DashMap<(u64, String), Arc<SingleflightSlot<Option<PeerBinding>>>>,
}

impl SseEventCoalescer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently in-flight lookup slots across both maps (for diagnostics/tests).
    #[must_use]
    pub fn in_flight_slots(&self) -> usize {
        self.identity_versions.len() + self.peer_bindings.len()
    }

    async fn coalesce<K, T, F, Fut>(
        map: &DashMap<K, Arc<SingleflightSlot<T>>>,
        key: K,
        fetcher: F,
    ) -> Result<T, SseCoalesceError>
    where
        K: Eq + Hash + Clone,
        T: Clone,
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T, SseCoalesceError>>,
    {
        loop {
            enum Action<T> {
                Wait(watch::Receiver<SlotState<T>>),
                Lead(Arc<SingleflightSlot<T>>),
            }

            let action = match map.entry(key.clone()) {
                Entry::Occupied(mut occ) => {
                    let existing = Arc::clone(occ.get());
                    match &*existing.tx.borrow() {
                        SlotState::Pending => Action::Wait(existing.subscribe()),
                        // Defensive fallback if an entry was somehow not yet detached:
                        // never reuse a completed/failed/cancelled slot; start a fresh read.
                        SlotState::Ready(_, _) | SlotState::Failed | SlotState::Cancelled => {
                            let fresh = Arc::new(SingleflightSlot::new());
                            occ.insert(Arc::clone(&fresh));
                            Action::Lead(fresh)
                        }
                    }
                }
                Entry::Vacant(vac) => {
                    let fresh = Arc::new(SingleflightSlot::new());
                    vac.insert(Arc::clone(&fresh));
                    Action::Lead(fresh)
                }
            };

            match action {
                Action::Wait(mut rx) => loop {
                    let state = rx.borrow_and_update().clone();
                    match state {
                        SlotState::Ready(val, completed_at) => {
                            if completed_at.elapsed() <= MAX_WAIT_WAKE_LAG {
                                return Ok(val);
                            }
                            // Waiter was stalled too long after leader completion: re-verify fresh.
                            break;
                        }
                        SlotState::Failed => return Err(SseCoalesceError),
                        SlotState::Cancelled => break, // retry loop to elect new leader
                        SlotState::Pending => {
                            if rx.changed().await.is_err() {
                                break;
                            }
                        }
                    }
                },
                Action::Lead(slot) => {
                    let guard = LeaderGuard {
                        map,
                        key: key.clone(),
                        slot,
                        armed: true,
                    };
                    match fetcher().await {
                        Ok(val) => {
                            guard.finish_ok(val.clone());
                            return Ok(val);
                        }
                        Err(err) => {
                            guard.finish_err();
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    pub async fn get_device_identity_version(
        &self,
        seq: u64,
        store: &Store,
    ) -> Result<i64, SseCoalesceError> {
        Self::coalesce(&self.identity_versions, seq, || async {
            metrics::counter!("cinder_sse_db_identity_version_queries_total").increment(1);
            match store.get_device_identity_version().await {
                Ok(v) => Ok(v),
                Err(err) => {
                    warn!(
                        error = %err,
                        seq,
                        "failed to check device_identity_version for SSE; closing stream fail-closed"
                    );
                    Err(SseCoalesceError)
                }
            }
        })
        .await
    }

    pub async fn get_peer_binding(
        &self,
        seq: u64,
        peer_id: &str,
        store: &Store,
    ) -> Result<Option<PeerBinding>, SseCoalesceError> {
        let key = (seq, peer_id.to_owned());
        Self::coalesce(&self.peer_bindings, key, || async {
            metrics::counter!("cinder_sse_db_peer_record_queries_total").increment(1);
            match store.get_peer_record(peer_id).await {
                Ok(opt) => Ok(opt.and_then(|rec| rec.binding)),
                Err(err) => {
                    warn!(
                        error = %err,
                        seq,
                        peer_id = %peer_id,
                        "failed to verify peer binding for operator SSE; closing stream fail-closed"
                    );
                    Err(SseCoalesceError)
                }
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[tokio::test]
    async fn singleflight_coalesces_inflight_never_caches_post_completion_and_recovers_on_cancel() {
        let map: Arc<DashMap<u64, Arc<SingleflightSlot<u64>>>> = Arc::new(DashMap::new());
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Concurrent in-flight callers on the same key share ONE DB fetch.
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let mut handles = Vec::new();
        {
            let m = Arc::clone(&map);
            let c = Arc::clone(&calls);
            let s = Arc::clone(&started);
            let r = Arc::clone(&release);
            handles.push(tokio::spawn(async move {
                SseEventCoalescer::coalesce(&m, 1, || {
                    let c = Arc::clone(&c);
                    let s = Arc::clone(&s);
                    let r = Arc::clone(&r);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        s.notify_one();
                        r.notified().await;
                        Ok(42)
                    }
                })
                .await
            }));
        }
        started.notified().await;
        for _ in 0..4 {
            let m = Arc::clone(&map);
            let c = Arc::clone(&calls);
            handles.push(tokio::spawn(async move {
                SseEventCoalescer::coalesce(&m, 1, || {
                    let c = Arc::clone(&c);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Ok(999)
                    }
                })
                .await
            }));
        }
        // Let the 4 followers attach to the in-flight slot before releasing leader
        tokio::time::sleep(Duration::from_millis(10)).await;
        release.notify_waiters();
        for h in handles {
            assert_eq!(h.await.unwrap(), Ok(42));
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "5 concurrent in-flight callers must share 1 DB fetch"
        );
        assert!(
            map.is_empty(),
            "completed slot must be detached immediately (0 retained entries)"
        );

        // 2. Subsequent caller AFTER completion MUST execute a fresh DB read (0ms post-completion cache!)
        let v_after = SseEventCoalescer::coalesce(&map, 1, || {
            let c = Arc::clone(&calls);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(99)
            }
        })
        .await
        .unwrap();
        assert_eq!(v_after, 99);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "caller after completion must NOT reuse completed result"
        );
        assert!(map.is_empty());

        // 3. Leader cancelled mid-flight -> waiting subscriber transparently takes over & succeeds
        let started2 = Arc::new(Notify::new());
        let block2 = Arc::new(Notify::new());
        let map_l = Arc::clone(&map);
        let s_l = Arc::clone(&started2);
        let b_l = Arc::clone(&block2);
        let leader = tokio::spawn(async move {
            let _ = SseEventCoalescer::coalesce(&map_l, 2, || {
                let s = Arc::clone(&s_l);
                let b = Arc::clone(&b_l);
                async move {
                    s.notify_one();
                    b.notified().await;
                    Ok(100)
                }
            })
            .await;
        });
        started2.notified().await;

        let map_w = Arc::clone(&map);
        let waiter = tokio::spawn(async move {
            SseEventCoalescer::coalesce(&map_w, 2, || async { Ok(200) }).await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        leader.abort();
        let _ = leader.await;

        let waiter_res = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter must not hang when leader cancels")
            .unwrap()
            .unwrap();
        assert_eq!(waiter_res, 200);
        assert!(map.is_empty());

        // 4. DB failure fails closed AND is never cached for subsequent retries
        let fail_res =
            SseEventCoalescer::coalesce(&map, 3, || async { Err(SseCoalesceError) }).await;
        assert!(fail_res.is_err());
        assert!(map.is_empty());
        let retry_res = SseEventCoalescer::coalesce(&map, 3, || async { Ok(303) }).await;
        assert_eq!(retry_res, Ok(303));
        assert!(map.is_empty());
    }
}
