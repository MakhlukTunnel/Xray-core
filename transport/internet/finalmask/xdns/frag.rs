//! Port of Go `xdns/frag.go`: reassembly of fragmented uplink
//! packets keyed by (clientID, fragID), TTL 4s, caps 4096/4096.

use super::client::ClientId;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const FRAG_TTL: Duration = Duration::from_secs(4);
pub const FRAG_SIZE: usize = 4096;
pub const FRAG_COUNT: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FragKey {
    pub client_id: ClientId,
    pub frag_id: u8,
}

struct FragEntry {
    data: Vec<Option<Vec<u8>>>,
    size: usize,
    len: usize,
    total: u8,
    deadline: Instant,
}

pub struct FragManager {
    m: Mutex<HashMap<FragKey, FragEntry>>,
    closed: Mutex<bool>,
}

impl Default for FragManager {
    fn default() -> Self {
        Self::new()
    }
}

impl FragManager {
    pub fn new() -> Self {
        Self {
            m: Mutex::new(HashMap::new()),
            closed: Mutex::new(false),
        }
    }

    fn try_remove(m: &mut HashMap<FragKey, FragEntry>) {
        if m.len() < FRAG_COUNT {
            return;
        }
        if let Some(key) = m.iter().min_by_key(|(_, e)| e.deadline).map(|(k, _)| *k) {
            m.remove(&key);
        }
    }

    /// Feed one fragment; returns the reassembled packet when complete.
    pub fn feed(&self, key: FragKey, frag_idx: u8, frag_n: u8, data: &[u8]) -> Option<Vec<u8>> {
        if *self.closed.lock().unwrap() || frag_n < 2 {
            return None;
        }
        let now = Instant::now();
        let mut m = self.m.lock().unwrap();
        // Opportunistic GC (Go runs a ticker; expiry is also checked
        // per-entry below, so behavior matches).
        m.retain(|_, e| now <= e.deadline);
        let expired = m.get(&key).is_some_and(|e| now > e.deadline);
        if expired {
            m.remove(&key);
        }
        if !m.contains_key(&key) {
            Self::try_remove(&mut m);
            m.insert(
                key,
                FragEntry {
                    data: vec![None; frag_n as usize],
                    size: 0,
                    len: 0,
                    total: frag_n,
                    deadline: now + FRAG_TTL,
                },
            );
        }
        let entry = m.get_mut(&key).unwrap();
        if frag_n != entry.total || frag_idx >= entry.total {
            return None;
        }
        if entry.data[frag_idx as usize].is_some() {
            return None;
        }
        if entry.size + data.len() > FRAG_SIZE {
            return None;
        }
        entry.data[frag_idx as usize] = Some(data.to_vec());
        entry.size += data.len();
        entry.len += 1;
        entry.deadline = now + FRAG_TTL;
        if entry.len < entry.total as usize {
            return None;
        }
        let entry = m.remove(&key).unwrap();
        let mut out = Vec::with_capacity(entry.size);
        for part in entry.data.into_iter().flatten() {
            out.extend_from_slice(&part);
        }
        Some(out)
    }

    pub fn close(&self) {
        *self.closed.lock().unwrap() = true;
        self.m.lock().unwrap().clear();
    }
}
