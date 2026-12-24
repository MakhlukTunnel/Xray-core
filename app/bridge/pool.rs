//! Idle stream pool and upstream selection (round-robin and
//! ketama consistent hashing), implemented directly on tokio/std
//! primitives. Replaces the former pingora-pool /
//! pingora-load-balancing dependency family.
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::common::crypto::md5::{Digest, Md5};

use crate::common::errors::Result;
use crate::common::net::BoxStream;

pub fn pool_key(label: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    label.hash(&mut hasher);
    hasher.finish()
}

struct PooledEntry {
    id: u64,
    stream: BoxStream,
    // Slot permit (testpre refill accounting): released when the
    // stream is taken back out or expires idle, whichever first.
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

#[derive(Default)]
struct PoolInner {
    by_key: HashMap<u64, VecDeque<PooledEntry>>,
    // Insertion order across keys, for capacity eviction.
    order: VecDeque<(u64, u64)>,
    total: usize,
}

impl PoolInner {
    fn remove(&mut self, key: u64, id: u64) -> Option<PooledEntry> {
        let queue = self.by_key.get_mut(&key)?;
        let pos = queue.iter().position(|entry| entry.id == id)?;
        let entry = queue.remove(pos)?;
        if queue.is_empty() {
            self.by_key.remove(&key);
        }
        self.total -= 1;
        Some(entry)
    }
}

/// Idle connection pool keyed by `pool_key`, bounded by a total
/// capacity (oldest entry evicted first) with active idle expiry:
/// an entry not taken within `idle_timeout` is dropped, releasing
/// its stream and permit.
pub struct StreamPool {
    inner: Arc<Mutex<PoolInner>>,
    capacity: usize,
    idle_timeout: Duration,
    next_id: AtomicUsize,
}

impl StreamPool {
    pub fn new(capacity: usize, idle_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PoolInner::default())),
            capacity,
            idle_timeout,
            next_id: AtomicUsize::new(1),
        }
    }

    pub fn get(&self, key: u64) -> Option<BoxStream> {
        let mut inner = self.inner.lock().unwrap();
        let queue = inner.by_key.get_mut(&key)?;
        // Reuse the most recently pooled (warmest) stream first.
        let entry = queue.pop_back()?;
        if queue.is_empty() {
            inner.by_key.remove(&key);
        }
        inner.total -= 1;
        // Dropping the entry releases the permit for refill.
        Some(entry.stream)
    }

    pub fn put(&self, key: u64, stream: BoxStream) {
        self.put_inner(key, stream, None);
    }

    pub fn put_with_permit(
        &self,
        key: u64,
        stream: BoxStream,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        self.put_inner(key, stream, Some(permit));
    }

    fn put_inner(
        &self,
        key: u64,
        stream: BoxStream,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) {
        if self.capacity == 0 {
            return;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) as u64;
        {
            let mut inner = self.inner.lock().unwrap();
            while inner.total >= self.capacity {
                let Some((old_key, old_id)) = inner.order.pop_front() else {
                    break;
                };
                // Stale order records (already taken/expired) are
                // skipped; a live oldest entry is evicted.
                if inner.remove(old_key, old_id).is_some() {
                    break;
                }
            }
            inner.by_key.entry(key).or_default().push_back(PooledEntry {
                id,
                stream,
                _permit: permit,
            });
            inner.order.push_back((key, id));
            inner.total += 1;
            // Keep the order log from growing with stale records.
            if inner.order.len() > self.capacity.saturating_mul(4).max(64) {
                let live: std::collections::HashSet<(u64, u64)> = inner
                    .by_key
                    .iter()
                    .flat_map(|(k, q)| q.iter().map(move |e| (*k, e.id)))
                    .collect();
                inner.order.retain(|record| live.contains(record));
            }
        }
        let inner = self.inner.clone();
        let timeout = self.idle_timeout;
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            let expired = inner.lock().unwrap().remove(key, id);
            drop(expired);
        });
    }
}

enum BalancerKind {
    RoundRobin,
    Ketama,
}

/// Upstream selection over a fixed label set: round-robin, or
/// ketama consistent hashing (160 virtual points per label from
/// MD5, the classic ketama ring) so the same key sticks to the
/// same upstream.
pub struct UpstreamBalancer {
    labels: Vec<String>,
    kind: BalancerKind,
    rr: AtomicUsize,
    // Sorted (ring point, label index) for ketama.
    ring: Vec<(u32, usize)>,
}

fn md5_u32(data: &[u8]) -> u32 {
    let digest = Md5::digest(data);
    u32::from_le_bytes(digest[0..4].try_into().unwrap())
}

impl UpstreamBalancer {
    fn build(labels: Vec<String>, kind: BalancerKind) -> Self {
        let ring = match kind {
            BalancerKind::RoundRobin => Vec::new(),
            BalancerKind::Ketama => {
                let mut ring = Vec::with_capacity(labels.len() * 160);
                for (idx, label) in labels.iter().enumerate() {
                    // 40 MD5s x 4 little-endian u32s = 160 points,
                    // as in libketama.
                    for i in 0..40 {
                        let digest = Md5::digest(format!("{label}-{i}").as_bytes());
                        for chunk in digest.chunks_exact(4) {
                            ring.push((u32::from_le_bytes(chunk.try_into().unwrap()), idx));
                        }
                    }
                }
                ring.sort_unstable();
                ring
            }
        };
        Self {
            labels,
            kind,
            rr: AtomicUsize::new(0),
            ring,
        }
    }

    pub fn from_addrs(addrs: &[SocketAddr]) -> Result<Self> {
        Ok(Self::build(
            addrs.iter().map(|addr| addr.to_string()).collect(),
            BalancerKind::RoundRobin,
        ))
    }

    pub fn from_labels(labels: Vec<String>) -> Result<Self> {
        Ok(Self::build(labels, BalancerKind::RoundRobin))
    }

    pub fn from_labels_ketama(labels: Vec<String>) -> Result<Self> {
        Ok(Self::build(labels, BalancerKind::Ketama))
    }

    pub fn select(&self) -> Option<String> {
        self.select_index().map(|idx| self.labels[idx].clone())
    }

    pub fn select_index(&self) -> Option<usize> {
        self.select_index_for_key(b"")
    }

    pub fn select_index_for_key(&self, key: &[u8]) -> Option<usize> {
        if self.labels.is_empty() {
            return None;
        }
        match self.kind {
            BalancerKind::RoundRobin => {
                Some(self.rr.fetch_add(1, Ordering::Relaxed) % self.labels.len())
            }
            BalancerKind::Ketama => {
                if key.is_empty() {
                    return Some(self.rr.fetch_add(1, Ordering::Relaxed) % self.labels.len());
                }
                let point = md5_u32(key);
                let pos = self
                    .ring
                    .partition_point(|(ring_point, _)| *ring_point < point);
                let (_, idx) = self.ring[pos % self.ring.len()];
                Some(idx)
            }
        }
    }
}
