use cinder_core::PeerBinding;
use cinder_store::Store;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::hash::Hash;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::warn;

/// Maximum elapsed time between a leader publishing a completed in-flight DB read
/// (`SlotState::Ready(_, published_at)`) and a woken waiter consuming that result.
/// Normal Tokio wakeup is sub-millisecond; if a waiter is starved past this bound
/// (measured from result publication, not query start), it discards the wake and
/// executes a fresh DB query.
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
/// Exact freshness, security & memory contract:
/// - **Zero post-completion reuse**: every completed slot is detached from the map BEFORE
///   publishing `Ready` to in-flight waiters. Any new caller arriving after a query finishes
///   always starts a fresh DB read, even for an older event `seq`.
/// - **In-flight sharing boundary**: callers arriving while a leader's lookup for the same key is
///   still `Pending` attach to that active slot and share its result. If an out-of-process write
///   commits after the leader already began reading, those already-joined waiters may share the
///   leader's read until a fresh read runs (per-subscriber RBAC/binding filtering still applies
///   independently to every stream).
/// - **Publication-anchored wake-lag guard**: `MAX_WAIT_WAKE_LAG` (50 ms) is measured from the
///   instant the leader publishes `Ready`. A waiter scheduled more than 50 ms after publication
///   discards the result and re-queries the DB fresh.
/// - **Bounded memory & fail-closed**: each map holds only currently active in-flight queries;
///   DB errors propagate fail-closed to in-flight waiters and are never retained; leader
///   cancellation wakes waiters to elect a fresh leader transparently.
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
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};
    use tokio::sync::Notify;

    #[tokio::test(start_paused = true)]
    async fn singleflight_coalesces_inflight_never_caches_post_completion_and_recovers_on_cancel() {
        let map: Arc<DashMap<u64, Arc<SingleflightSlot<u64>>>> = Arc::new(DashMap::new());
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Concurrent in-flight callers on the same key share ONE DB fetch (deterministic sync-point).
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
        // Deterministically wait until all 4 followers have attached to the Pending slot.
        while map.get(&1).is_none_or(|s| s.tx.receiver_count() < 4) {
            tokio::task::yield_now().await;
        }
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

        // 2. Subsequent caller AFTER completion MUST execute a fresh DB read (0ms post-completion cache).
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

        // 3. Leader cancelled mid-flight -> attached waiter transparently takes over & succeeds.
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
        while map.get(&2).is_none_or(|s| s.tx.receiver_count() < 1) {
            tokio::task::yield_now().await;
        }
        leader.abort();
        let _ = leader.await;

        let waiter_res = waiter.await.unwrap().unwrap();
        assert_eq!(waiter_res, 200);
        assert!(map.is_empty());

        // 4. DB failure fails closed AND is never cached for subsequent retries.
        let fail_res =
            SseEventCoalescer::coalesce(&map, 3, || async { Err(SseCoalesceError) }).await;
        assert!(fail_res.is_err());
        assert!(map.is_empty());
        let retry_res = SseEventCoalescer::coalesce(&map, 3, || async { Ok(303) }).await;
        assert_eq!(retry_res, Ok(303));
        assert!(map.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn wake_lag_guard_accepts_within_50ms_and_rereads_past_50ms_from_publication() {
        let map: Arc<DashMap<u64, Arc<SingleflightSlot<u64>>>> = Arc::new(DashMap::new());
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Case A: Waiter consumes leader's Ready result 55ms AFTER publication (> MAX_WAIT_WAKE_LAG)
        // -> MUST discard leader's 111 and run a fresh DB read returning 222.
        let started_a = Arc::new(Notify::new());
        let release_a = Arc::new(Notify::new());
        let map_la = Arc::clone(&map);
        let s_a = Arc::clone(&started_a);
        let r_a = Arc::clone(&release_a);
        let leader_a = tokio::spawn(async move {
            SseEventCoalescer::coalesce(&map_la, 10, || {
                let s = Arc::clone(&s_a);
                let r = Arc::clone(&r_a);
                async move {
                    s.notify_one();
                    r.notified().await;
                    Ok(111)
                }
            })
            .await
        });
        started_a.notified().await;

        let waiter_calls_a = Arc::new(AtomicUsize::new(0));
        let wc_a = Arc::clone(&waiter_calls_a);
        let mut waiter_a = pin!(SseEventCoalescer::coalesce(&map, 10, || {
            let wc = Arc::clone(&wc_a);
            async move {
                wc.fetch_add(1, Ordering::SeqCst);
                Ok(222)
            }
        }));
        assert!(matches!(waiter_a.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(map.get(&10).unwrap().tx.receiver_count(), 1);

        // Release leader and complete publication; slot detaches immediately.
        release_a.notify_one();
        assert_eq!(leader_a.await.unwrap(), Ok(111));
        assert!(map.is_empty());

        // Advance virtual clock 55ms AFTER publication before waking waiter_a.
        tokio::time::advance(Duration::from_millis(55)).await;
        assert_eq!(waiter_a.await, Ok(222));
        assert_eq!(
            waiter_calls_a.load(Ordering::SeqCst),
            1,
            "waiter stalled >50ms after publication must discard aged wake and re-query fresh"
        );
        assert!(map.is_empty());

        // Case B: Waiter consumes leader's Ready result 40ms AFTER publication (<= MAX_WAIT_WAKE_LAG)
        // even if the leader query itself took 100ms (proving timer starts at publication, not start).
        let started_b = Arc::new(Notify::new());
        let release_b = Arc::new(Notify::new());
        let map_lb = Arc::clone(&map);
        let s_b = Arc::clone(&started_b);
        let r_b = Arc::clone(&release_b);
        let leader_b = tokio::spawn(async move {
            SseEventCoalescer::coalesce(&map_lb, 11, || {
                let s = Arc::clone(&s_b);
                let r = Arc::clone(&r_b);
                async move {
                    s.notify_one();
                    r.notified().await;
                    Ok(333)
                }
            })
            .await
        });
        started_b.notified().await;

        let waiter_calls_b = Arc::new(AtomicUsize::new(0));
        let wc_b = Arc::clone(&waiter_calls_b);
        let mut waiter_b = pin!(SseEventCoalescer::coalesce(&map, 11, || {
            let wc = Arc::clone(&wc_b);
            async move {
                wc.fetch_add(1, Ordering::SeqCst);
                Ok(444)
            }
        }));
        assert!(matches!(waiter_b.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(map.get(&11).unwrap().tx.receiver_count(), 1);

        // Simulate slow 100ms in-flight query BEFORE publication.
        tokio::time::advance(Duration::from_millis(100)).await;
        release_b.notify_one();
        assert_eq!(leader_b.await.unwrap(), Ok(333));
        assert!(map.is_empty());

        // Advance 40ms AFTER publication (within 50ms publication-anchored window).
        tokio::time::advance(Duration::from_millis(40)).await;
        assert_eq!(waiter_b.await, Ok(333));
        assert_eq!(
            waiter_calls_b.load(Ordering::SeqCst),
            0,
            "waiter within 50ms of publication must accept leader result without extra DB query"
        );
        assert!(map.is_empty());
    }
}
