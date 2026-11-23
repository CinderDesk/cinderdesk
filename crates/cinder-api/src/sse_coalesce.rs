use cinder_core::PeerBinding;
use cinder_store::Store;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::hash::Hash;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::warn;

/// Maximum age for reusing a resolved per-`seq` SSE verification lookup across concurrent
/// subscribers. Live fan-out across subscribers waking on the same broadcast `seq` completes in
/// sub-millisecond time; a lagging subscriber older than this window queries the DB fresh.
const MAX_COALESCE_AGE: Duration = Duration::from_millis(250);

/// Hard upper bound on retained singleflight slots so memory stays strictly O(1).
const MAX_CACHED_SLOTS: usize = 1024;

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
    fn finish_ok(mut self, val: T) {
        self.armed = false;
        let _ = self
            .slot
            .tx
            .send_replace(SlotState::Ready(val, Instant::now()));
    }

    fn finish_err(mut self) {
        self.armed = false;
        let _ = self.slot.tx.send_replace(SlotState::Failed);
        // Never retain failed entries so subsequent requests/subscribers retry fresh.
        let _ = self
            .map
            .remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.slot));
    }
}

impl<K: Eq + Hash + Clone, T: Clone> Drop for LeaderGuard<'_, K, T> {
    fn drop(&mut self) {
        if self.armed {
            // Leader subscriber disconnected mid-query: notify waiters to retry as a new leader.
            let _ = self.slot.tx.send_replace(SlotState::Cancelled);
            let _ = self
                .map
                .remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.slot));
        }
    }
}

/// Fail-closed error returned when a coalesced SSE verification DB lookup fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SseCoalesceError;

/// Coalesces identical per-event (`seq`) database verification queries across concurrent admin
/// SSE subscribers while preserving strict fail-closed semantics and per-user authorization.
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

    fn prune_identity_if_needed(&self, current_seq: u64) {
        if self.identity_versions.len() < MAX_CACHED_SLOTS {
            return;
        }
        let cutoff = current_seq.saturating_sub((MAX_CACHED_SLOTS / 2) as u64);
        self.identity_versions.retain(|&seq, slot| {
            if seq < cutoff {
                return false;
            }
            match &*slot.tx.borrow() {
                SlotState::Ready(_, at) => at.elapsed() <= MAX_COALESCE_AGE,
                SlotState::Pending => true,
                SlotState::Failed | SlotState::Cancelled => false,
            }
        });
    }

    fn prune_peer_bindings_if_needed(&self, current_seq: u64) {
        if self.peer_bindings.len() < MAX_CACHED_SLOTS {
            return;
        }
        let cutoff = current_seq.saturating_sub((MAX_CACHED_SLOTS / 2) as u64);
        self.peer_bindings.retain(|(seq, _), slot| {
            if *seq < cutoff {
                return false;
            }
            match &*slot.tx.borrow() {
                SlotState::Ready(_, at) => at.elapsed() <= MAX_COALESCE_AGE,
                SlotState::Pending => true,
                SlotState::Failed | SlotState::Cancelled => false,
            }
        });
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
                Hit(T),
                Wait(watch::Receiver<SlotState<T>>),
                Lead(Arc<SingleflightSlot<T>>),
            }

            let action = match map.entry(key.clone()) {
                Entry::Occupied(mut occ) => {
                    let existing = Arc::clone(occ.get());
                    let state = existing.tx.borrow().clone();
                    match state {
                        SlotState::Ready(val, at) if at.elapsed() <= MAX_COALESCE_AGE => {
                            Action::Hit(val)
                        }
                        SlotState::Pending => Action::Wait(existing.subscribe()),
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
                Action::Hit(val) => return Ok(val),
                Action::Wait(mut rx) => loop {
                    let state = rx.borrow_and_update().clone();
                    match state {
                        SlotState::Ready(val, _) => return Ok(val),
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
        self.prune_identity_if_needed(seq);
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
        self.prune_peer_bindings_if_needed(seq);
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
    async fn singleflight_zero_waiter_hit_leader_cancel_and_error_non_caching() {
        let map: Arc<DashMap<u64, Arc<SingleflightSlot<u64>>>> = Arc::new(DashMap::new());
        let calls = Arc::new(AtomicUsize::new(0));

        // 1. Leader finishes with 0 waiters -> subsequent caller hits Ready immediately (no hang!)
        let v1 = SseEventCoalescer::coalesce(&map, 1, || {
            let c = Arc::clone(&calls);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(42)
            }
        })
        .await
        .unwrap();
        let v2 = SseEventCoalescer::coalesce(&map, 1, || {
            let c = Arc::clone(&calls);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(99)
            }
        })
        .await
        .unwrap();
        assert_eq!((v1, v2), (42, 42));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Leader cancelled mid-flight -> waiting subscriber transparently takes over & succeeds
        let started = Arc::new(Notify::new());
        let block = Arc::new(Notify::new());
        let map_l = Arc::clone(&map);
        let s_l = Arc::clone(&started);
        let b_l = Arc::clone(&block);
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
        started.notified().await;

        let map_w = Arc::clone(&map);
        let waiter = tokio::spawn(async move {
            SseEventCoalescer::coalesce(&map_w, 2, || async { Ok(200) }).await
        });
        tokio::task::yield_now().await;
        leader.abort();
        let _ = leader.await;

        let waiter_res = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter must not hang when leader cancels")
            .unwrap()
            .unwrap();
        assert_eq!(waiter_res, 200);

        // 3. DB failure fails closed AND is never cached for subsequent retries
        let fail_res =
            SseEventCoalescer::coalesce(&map, 3, || async { Err(SseCoalesceError) }).await;
        assert!(fail_res.is_err());
        let retry_res = SseEventCoalescer::coalesce(&map, 3, || async { Ok(303) }).await;
        assert_eq!(retry_res, Ok(303));
    }
}
