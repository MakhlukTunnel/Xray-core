use super::dnscommon::IPRecord;
use crate::common::{
    errors::{log_debug_fmt, log_error_fmt, log_info_fmt},
    log::dns::go_duration,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub ips: Vec<IpAddr>,
    pub expire_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct Record {
    pub a: Option<IPRecord>,
    pub aaaa: Option<IPRecord>,
}

const MIN_SIZE_FOR_EMPTY_REBUILD: usize = 512;
/// Loose default cap (deviation from Go's unbounded cache):
/// expired entries go first, then earliest-expiring, in batches.
const MAX_CACHE_ENTRIES: usize = 65_536;
const SHRINK_ABSOLUTE_THRESHOLD: usize = 10_240;
const SHRINK_RATIO_THRESHOLD: f64 = 0.65;
const MIGRATION_BATCH_SIZE: usize = 4096;

type Families = HashMap<String, Arc<Record>>;

#[derive(Default)]
struct Entries {
    legacy: HashMap<String, DnsRecord>,
    families: Families,
    migrating: Option<Arc<Families>>,
    high_watermark: usize,
}

#[derive(Default)]
struct Storage {
    entries: RwLock<Entries>,
    cleaning: AtomicBool,
}

pub struct CacheController {
    pub name: String,
    pub disable_cache: bool,
    pub serve_stale: bool,
    pub serve_expired_ttl: Duration,
    storage: Arc<Storage>,
    shutdown: CancellationToken,
    events: crate::common::signal::pubsub::Service<IPRecord>,
}

impl CacheController {
    pub fn new(
        name: String,
        disable_cache: bool,
        serve_stale: bool,
        serve_expired_ttl: Duration,
    ) -> Self {
        Self {
            name,
            disable_cache,
            serve_stale,
            serve_expired_ttl,
            storage: Arc::new(Storage::default()),
            shutdown: CancellationToken::new(),
            events: crate::common::signal::pubsub::Service::new_service(),
        }
    }

    pub fn expired_threshold(&self) -> i32 {
        (self.serve_expired_ttl.as_secs() as u32 as i32).wrapping_neg()
    }

    fn start_cleanup(&self) {
        if self.serve_stale && self.serve_expired_ttl.is_zero() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.storage.cleaning.swap(true, Ordering::SeqCst) {
            return;
        }
        let storage = Arc::downgrade(&self.storage);
        let name = self.name.clone();
        let shutdown = self.shutdown.clone();
        let threshold = if self.serve_stale {
            self.expired_threshold()
        } else {
            0
        };
        let interval = Duration::from_secs(300);
        let mut next = Instant::now() + interval;
        runtime.spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep_until(next) => {},
                }
                let Some(storage) = storage.upgrade() else {
                    return;
                };
                if !storage.cleanup(threshold, true, &name) {
                    return;
                }
                next = Instant::now() + interval;
            }
        });
    }

    pub fn find_records(&self, domain: &str) -> Option<Record> {
        let entries = self.storage.entries.read().unwrap();
        entries
            .families
            .get(domain)
            .or_else(|| entries.migrating.as_ref()?.get(domain))
            .map(|record| (**record).clone())
    }
    pub fn subscribe(
        &self,
        domain: &str,
        qtype: u16,
    ) -> crate::common::signal::pubsub::Subscriber<IPRecord> {
        self.events.subscribe(&topic(domain, qtype))
    }
    pub fn update_record(&self, domain: &str, qtype: u16, response: IPRecord) {
        self.update_record_timed(domain, qtype, response, std::time::Instant::now());
    }
    pub(crate) fn update_record_timed(
        &self,
        domain: &str,
        qtype: u16,
        response: IPRecord,
        start: std::time::Instant,
    ) {
        let rtt = start.elapsed();
        let _ = self.events.publish(&topic(domain, qtype), response.clone());
        if self.disable_cache {
            if crate::common::log::severity_enabled(crate::common::log::Severity::Info) {
                log_info_fmt(format_args!(
                    "{} got answer: {domain} {} -> [{}], rtt: {}",
                    self.name,
                    req_type(qtype),
                    join_ips(&response.ips),
                    go_duration(rtt)
                ));
            }
            return;
        }
        let lock_start = std::time::Instant::now();
        let mut entries = self.storage.entries.write().unwrap();
        let lock_wait = lock_start.elapsed();
        let migrating = entries.migrating.clone();
        let (counterpart, answer_ips) = {
            let record = Arc::make_mut(entries.families.entry(domain.to_owned()).or_default());
            match qtype {
                1 => record.a = Some(response),
                28 => record.aaaa = Some(response),
                _ => return,
            }
            let counterpart_of = |record: &Record| {
                if qtype == 1 {
                    record.aaaa.clone()
                } else {
                    record.a.clone()
                }
            };
            let counterpart =
                counterpart_of(record).or_else(|| counterpart_of(migrating.as_ref()?.get(domain)?));
            let answer_ips =
                if crate::common::log::severity_enabled(crate::common::log::Severity::Info) {
                    Some(join_ips(
                        match qtype {
                            1 => record.a.as_ref(),
                            _ => record.aaaa.as_ref(),
                        }
                        .map(|r| r.ips.as_slice())
                        .unwrap_or(&[]),
                    ))
                } else {
                    None
                };
            (counterpart, answer_ips)
        };
        evict_over_cap(&mut entries);
        drop(entries);
        if let Some(counterpart) = counterpart
            && counterpart.signed_ttl() > 0
        {
            let _ = self
                .events
                .publish(&topic(domain, if qtype == 1 { 28 } else { 1 }), counterpart);
        }
        if let Some(ips) = answer_ips {
            log_info_fmt(format_args!(
                "{} got answer: {domain} {} -> [{ips}], rtt: {}, lock: {}",
                self.name,
                req_type(qtype),
                go_duration(rtt),
                go_duration(lock_wait)
            ));
        }
        self.start_cleanup();
    }

    // Compatibility API for existing non-nameserver consumers. Runtime DNS
    // stores A/AAAA (including negative answers) separately through update_record.
    pub fn get(&self, domain: &str) -> Option<Vec<IpAddr>> {
        if self.disable_cache {
            return None;
        }
        let entries = self.storage.entries.read().ok()?;
        let record = entries.legacy.get(&domain.to_lowercase())?;
        let now = Instant::now();
        if now <= record.expire_at
            || (self.serve_stale
                && (self.serve_expired_ttl.is_zero()
                    || cutoff(now, self.expired_threshold()) <= record.expire_at))
        {
            Some(record.ips.clone())
        } else {
            None
        }
    }
    pub fn set(&self, domain: &str, ips: Vec<IpAddr>, ttl: Duration) {
        if self.disable_cache {
            return;
        }
        self.storage.entries.write().unwrap().legacy.insert(
            domain.to_lowercase(),
            DnsRecord {
                ips,
                expire_at: Instant::now() + ttl,
            },
        );
        self.start_cleanup();
    }
    pub fn cleanup_expired(&self) {
        let threshold = if self.serve_stale {
            self.expired_threshold()
        } else {
            0
        };
        self.storage.cleanup(threshold, false, &self.name);
    }
    pub fn cache_cleanup(&self) {
        self.cleanup_expired();
    }
    pub fn len(&self) -> usize {
        let entries = self.storage.entries.read().unwrap();
        let remaining = entries.migrating.as_ref().map_or(0, |old| {
            old.keys()
                .filter(|domain| !entries.families.contains_key(*domain))
                .count()
        });
        entries.legacy.len() + entries.families.len() + remaining
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Storage {
    // Like collectExpiredKeys, scan under the read lock. An update can arrive
    // between this pass and write_and_shrink, so check expiration again there.
    fn cleanup(self: &Arc<Self>, threshold: i32, periodic: bool, name: &str) -> bool {
        let expired = {
            let entries = self.entries.read().unwrap();
            if entries.migrating.is_some() {
                return true;
            }
            if entries.families.is_empty() && entries.legacy.is_empty() {
                if periodic {
                    self.cleaning.store(false, Ordering::SeqCst);
                }
                return false;
            }
            let now = cutoff(Instant::now(), threshold);
            let mut keys = Vec::with_capacity(entries.families.len() / 4);
            for (domain, record) in &entries.families {
                if record.a.as_ref().is_some_and(|r| r.expire < now)
                    || record.aaaa.as_ref().is_some_and(|r| r.expire < now)
                {
                    keys.push(domain.clone());
                }
            }
            if entries.legacy.is_empty() && keys.is_empty() {
                return true;
            }
            keys
        };
        let old = self
            .entries
            .write()
            .unwrap()
            .write_and_shrink(expired, threshold, name);
        if let Some(old) = old {
            log_debug_fmt(format_args!(
                "{name} starting background cache migration for {} items",
                old.len()
            ));
            let storage = self.clone();
            let name = name.to_owned();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    let mut iter = old.iter();
                    loop {
                        let batch: Vec<_> = iter.by_ref().take(MIGRATION_BATCH_SIZE).collect();
                        if batch.is_empty() {
                            break;
                        }
                        if !storage.flush_migration(&name, batch) {
                            return;
                        }
                        if iter.len() == 0 {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                    storage
                        .entries
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .migrating = None;
                    log_debug_fmt(format_args!("{name} cache migration completed"));
                });
            } else {
                // Synchronous callers have no executor to drive a migration.
                let batch: Vec<_> = old.iter().collect();
                if storage.flush_migration(&name, batch) {
                    storage
                        .entries
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .migrating = None;
                    log_debug_fmt(format_args!("{name} cache migration completed"));
                }
            }
        }
        true
    }

    /// Go migrate()'s recover: a panic while flushing logs, drops the
    /// migrating map, and stops instead of unwinding the task.
    fn flush_migration<'a>(&self, name: &str, batch: Vec<(&'a String, &'a Arc<Record>)>) -> bool {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.entries.write().unwrap().flush(batch);
        }));
        match result {
            Ok(()) => true,
            Err(payload) => {
                let message = payload
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".into());
                log_error_fmt(format_args!(
                    "{name} panic during cache migration: {message}"
                ));
                self.entries
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .migrating = None;
                false
            }
        }
    }
}

impl Entries {
    fn write_and_shrink(
        &mut self,
        expired: Vec<String>,
        threshold: i32,
        name: &str,
    ) -> Option<Arc<Families>> {
        if self.migrating.is_some() {
            return None;
        }
        let now = cutoff(Instant::now(), threshold);
        self.legacy.retain(|_, record| record.expire_at >= now);
        if expired.is_empty() {
            return None;
        }
        let len_before = self.families.len();
        self.high_watermark = self.high_watermark.max(len_before);
        for domain in expired {
            let Some(record) = self.families.get_mut(&domain) else {
                continue;
            };
            let record = Arc::make_mut(record);
            if record.a.as_ref().is_some_and(|r| r.expire < now) {
                record.a = None;
            }
            if record.aaaa.as_ref().is_some_and(|r| r.expire < now) {
                record.aaaa = None;
            }
            if record.a.is_none() && record.aaaa.is_none() {
                self.families.remove(&domain);
            }
        }
        let len = self.families.len();
        if len == 0 {
            if self.high_watermark >= MIN_SIZE_FOR_EMPTY_REBUILD {
                log_debug_fmt(format_args!(
                    "{name} rebuilding empty cache map to reclaim memory. size_before_cleanup={len_before} peak_size_before_rebuild={}",
                    self.high_watermark
                ));
                self.families = Families::new();
                self.high_watermark = 0;
            }
            return None;
        }
        let reduction = self.high_watermark - len;
        if reduction > SHRINK_ABSOLUTE_THRESHOLD
            && reduction as f64 > self.high_watermark as f64 * SHRINK_RATIO_THRESHOLD
        {
            log_debug_fmt(format_args!(
                "{name} shrinking cache map to reclaim memory. new_size={len} peak_size_before_shrink={} reduction_since_peak={reduction}",
                self.high_watermark
            ));
            let next = Families::with_capacity((len as f64 * 1.1) as usize);
            self.migrating = Some(Arc::new(std::mem::replace(&mut self.families, next)));
            self.high_watermark = len;
            return self.migrating.clone();
        }
        None
    }

    fn flush<'a>(&mut self, batch: impl IntoIterator<Item = (&'a String, &'a Arc<Record>)>) {
        for (domain, old) in batch {
            self.families
                .entry(domain.clone())
                .and_modify(|current| {
                    let current = Arc::make_mut(current);
                    if current.a.is_none() {
                        current.a.clone_from(&old.a);
                    }
                    if current.aaaa.is_none() {
                        current.aaaa.clone_from(&old.aaaa);
                    }
                })
                .or_insert_with(|| old.clone());
        }
    }
}

fn cutoff(now: Instant, threshold: i32) -> Instant {
    if threshold >= 0 {
        now + Duration::from_secs(threshold as u64)
    } else {
        now - Duration::from_secs(threshold.unsigned_abs().into())
    }
}

impl Drop for CacheController {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn topic(domain: &str, qtype: u16) -> String {
    let mut topic = String::with_capacity(domain.len() + 1);
    topic.push_str(domain);
    topic.push(if qtype == 1 { '4' } else { '6' });
    topic
}

fn req_type(qtype: u16) -> std::borrow::Cow<'static, str> {
    match qtype {
        1 => "TypeA".into(),
        28 => "TypeAAAA".into(),
        other => format!("Type({other})").into(),
    }
}

fn join_ips(ips: &[IpAddr]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (i, ip) in ips.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{ip}");
    }
    out
}

/// Enforce MAX_CACHE_ENTRIES: expired families first, then the
/// earliest-expiring, down to 15/16 of the cap per batch.
fn evict_over_cap(entries: &mut Entries) {
    if entries.families.len() <= MAX_CACHE_ENTRIES {
        return;
    }
    let now = Instant::now();
    entries.families.retain(|_, record| {
        record.a.as_ref().is_some_and(|r| r.expire >= now)
            || record.aaaa.as_ref().is_some_and(|r| r.expire >= now)
    });
    let target = MAX_CACHE_ENTRIES * 15 / 16;
    if entries.families.len() <= target {
        return;
    }
    let mut by_expiry: Vec<(Instant, String)> = entries
        .families
        .iter()
        .map(|(domain, record)| {
            let expire = [record.a.as_ref(), record.aaaa.as_ref()]
                .into_iter()
                .flatten()
                .map(|r| r.expire)
                .min()
                .unwrap_or(now);
            (expire, domain.clone())
        })
        .collect();
    by_expiry.sort_unstable();
    let excess = entries.families.len() - target;
    for (_, domain) in by_expiry.into_iter().take(excess) {
        entries.families.remove(&domain);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh(id: u16) -> IPRecord {
        IPRecord::new(id, vec![], Duration::from_secs(60), 0)
    }
    fn dual() -> Arc<Record> {
        Arc::new(Record {
            a: Some(fresh(1)),
            aaaa: Some(fresh(2)),
        })
    }
    fn populated(peak: usize, left: usize) -> CacheController {
        let cache = CacheController::new("fixture".into(), false, false, Duration::ZERO);
        let live = dual();
        let mut expired = fresh(0);
        expired.expire = Instant::now() - Duration::from_secs(1);
        let expired = Arc::new(Record {
            a: Some(expired),
            aaaa: None,
        });
        cache.storage.entries.write().unwrap().families = (0..peak)
            .map(|i| {
                (
                    i.to_string(),
                    if i < left {
                        live.clone()
                    } else {
                        expired.clone()
                    },
                )
            })
            .collect();
        cache
    }

    #[test]
    fn shrink_thresholds_follow_go_cache_flow() {
        for (peak, left, want) in [
            (511, 0, 511),
            (512, 0, 0),
            (10241, 1, 10241),
            (10242, 1, 1),
            (20000, 7000, 20000),
            (20000, 6999, 6999),
        ] {
            let cache = populated(peak, left);
            cache.cache_cleanup();
            let entries = cache.storage.entries.read().unwrap();
            assert_eq!(entries.families.len(), left);
            assert_eq!(entries.high_watermark, want, "peak={peak} left={left}");
            assert!(entries.migrating.is_none());
            if want == 0 {
                assert_eq!(entries.families.capacity(), 0);
            }
        }
    }

    #[test]
    fn recheck_preserves_refresh_between_collection_and_write() {
        let cache = populated(1, 0);
        let mut entries = cache.storage.entries.write().unwrap();
        entries.families.insert("0".into(), dual());
        entries.write_and_shrink(vec!["0".into()], 0, "");
        assert_eq!(entries.families["0"].a.as_ref().unwrap().req_id, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn migration_preserves_new_answers_and_publishes_the_other_family() {
        let cache = populated(20000, 6999);
        cache.cache_cleanup();
        assert_eq!(cache.len(), 6999);
        assert!(cache.storage.entries.read().unwrap().migrating.is_some());
        assert_eq!(cache.find_records("0").unwrap().a.unwrap().req_id, 1);
        let mut events = cache.subscribe("0", 28);
        cache.update_record("0", 1, fresh(3));
        assert_eq!(events.try_recv().unwrap().req_id, 2);
        // Go findRecords consults the old map only for absent keys.
        assert!(cache.find_records("0").unwrap().aaaa.is_none());
        cache.update_record("1", 28, fresh(4));
        cache.update_record("new", 1, fresh(5));
        cache.cache_cleanup();
        assert_eq!(cache.len(), 7000);
        for _ in 0..10 {
            tokio::task::yield_now().await;
            if cache.storage.entries.read().unwrap().migrating.is_none() {
                break;
            }
        }
        assert!(cache.storage.entries.read().unwrap().migrating.is_none());
        assert_eq!(cache.len(), 7000);
        for (key, a, aaaa) in [("0", 3, 2), ("1", 1, 4), ("6998", 1, 2)] {
            let record = cache.find_records(key).unwrap();
            assert_eq!(record.a.unwrap().req_id, a);
            assert_eq!(record.aaaa.unwrap().req_id, aaaa);
        }
        assert!(cache.find_records("6999").is_none());
        assert_eq!(cache.find_records("new").unwrap().a.unwrap().req_id, 5);
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_cleanup_stops_on_empty_scan_and_restarts_after_next_write() {
        let cache = populated(0, 0);
        for id in 1..=2 {
            cache.update_record("timer", 1, fresh(id));
            tokio::time::advance(Duration::from_secs(299)).await;
            tokio::task::yield_now().await;
            assert!(cache.find_records("timer").is_some());
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert!(cache.is_empty());
            cache.cache_cleanup();
            assert!(cache.storage.cleaning.load(Ordering::SeqCst));
            tokio::time::advance(Duration::from_secs(300)).await;
            tokio::task::yield_now().await;
            assert!(!cache.storage.cleaning.load(Ordering::SeqCst));
        }
    }
}
