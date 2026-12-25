use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct IpEntry {
    ref_count: i64,
    last_seen: i64,
}

#[derive(Default)]
pub struct OnlineMap {
    entries: Mutex<HashMap<String, IpEntry>>,
    count: AtomicUsize,
}

impl OnlineMap {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add_ip(&self, ip: &str) {
        // Loopback is tracked too: behind a local front (HAProxy/nginx/
        // dns-router) the source is 127.0.0.1, and dropping it left
        // statsonlineiplist empty for live SlowDNS users.
        let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => duration.as_secs() as i64,
            Err(error) => {
                -(error.duration().as_secs() as i64)
                    - i64::from(error.duration().subsec_nanos() != 0)
            }
        };
        let mut entries = self.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(ip) {
            entry.ref_count = entry.ref_count.wrapping_add(1);
            entry.last_seen = now;
        } else {
            entries.insert(
                ip.to_owned(),
                IpEntry {
                    ref_count: 1,
                    last_seen: now,
                },
            );
            self.count.fetch_add(1, Ordering::SeqCst);
        }
    }
    pub fn remove_ip(&self, ip: &str) {
        let mut entries = self.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(ip) {
            entry.ref_count = entry.ref_count.wrapping_sub(1);
            if entry.ref_count <= 0 {
                entries.remove(ip);
                self.count.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
    pub fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
    /// Callback holds the map lock; it must not mutate this map.
    pub fn for_each(&self, visitor: &mut dyn FnMut(&str, i64) -> bool) {
        let entries = self.entries.lock().unwrap();
        for (ip, entry) in entries.iter() {
            if !visitor(ip, entry.last_seen) {
                break;
            }
        }
    }
    pub fn list(&self) -> Vec<String> {
        self.list_ips()
    }
    pub fn list_ips(&self) -> Vec<String> {
        crate::features::stats::OnlineMap::list(self)
    }
    pub fn ip_time_map(&self) -> HashMap<String, i64> {
        crate::features::stats::OnlineMap::ip_time_map(self)
    }
}

impl crate::features::stats::OnlineMap for OnlineMap {
    fn count(&self) -> usize {
        OnlineMap::count(self)
    }
    fn add_ip(&self, ip: &str) {
        OnlineMap::add_ip(self, ip);
    }
    fn remove_ip(&self, ip: &str) {
        OnlineMap::remove_ip(self, ip);
    }
    fn for_each(&self, visitor: &mut dyn FnMut(&str, i64) -> bool) {
        OnlineMap::for_each(self, visitor);
    }
}
