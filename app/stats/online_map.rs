use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct IpEntry {
    ref_count: i64,
    last_seen: i64,
}

/// Parsed IP keys avoid a String allocation per online user;
/// unparseable labels keep their raw form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum IpKey {
    /// Bracketed form kept distinct, matching Go's string keys
    /// (`[::1]` and `::1` are different online entries).
    Ip(IpAddr, bool),
    Raw(Box<str>),
}

fn ip_key(ip: &str) -> IpKey {
    let bracketed = ip.starts_with('[') && ip.ends_with(']');
    let trimmed = if bracketed { &ip[1..ip.len() - 1] } else { ip };
    match trimmed.parse::<IpAddr>() {
        Ok(parsed) => IpKey::Ip(parsed, bracketed),
        Err(_) => IpKey::Raw(ip.into()),
    }
}

#[derive(Default)]
pub struct OnlineMap {
    entries: Mutex<HashMap<IpKey, IpEntry>>,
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
        let key = ip_key(ip);
        let mut entries = self.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(&key) {
            entry.ref_count = entry.ref_count.wrapping_add(1);
            entry.last_seen = now;
        } else {
            entries.insert(
                key,
                IpEntry {
                    ref_count: 1,
                    last_seen: now,
                },
            );
            self.count.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn remove_ip(&self, ip: &str) {
        let key = ip_key(ip);
        let mut entries = self.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(&key) {
            entry.ref_count = entry.ref_count.wrapping_sub(1);
            if entry.ref_count <= 0 {
                entries.remove(&key);
                self.count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
    pub fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }
    /// Callback holds the map lock; it must not mutate this map.
    pub fn for_each(&self, visitor: &mut dyn FnMut(&str, i64) -> bool) {
        let entries = self.entries.lock().unwrap();
        for (ip, entry) in entries.iter() {
            // Rendered only for listing (queryStats), not per add.
            let rendered;
            let label: &str = match ip {
                IpKey::Ip(IpAddr::V6(v6), true) => {
                    rendered = format!("[{v6}]");
                    &rendered
                }
                IpKey::Ip(ip, _) => {
                    rendered = ip.to_string();
                    &rendered
                }
                IpKey::Raw(raw) => raw,
            };
            if !visitor(label, entry.last_seen) {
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
