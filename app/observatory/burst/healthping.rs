//! Burst health ping, mirroring Go app/observatory/burst/healthping.go:
//! settings normalization, the scheduler (initial one-round check, then
//! sampling rounds spread randomly over interval*sampling), connectivity
//! gating, and result storage with cleanup of removed handlers.
use super::burst::RTT_FAILED;
use super::config_pb::HealthPingConfig;
use super::healthping_result::{HealthPingRTTS, HealthPingStats};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct HealthPingSettings {
    pub destination: String,
    pub connectivity: String,
    pub interval: Duration,
    pub sampling_count: usize,
    pub timeout: Duration,
    pub http_method: String,
}

impl Default for HealthPingSettings {
    fn default() -> Self {
        Self {
            destination: "https://connectivitycheck.gstatic.com/generate_204".into(),
            connectivity: String::new(),
            interval: Duration::from_secs(60),
            sampling_count: 10,
            timeout: Duration::from_secs(5),
            http_method: "HEAD".into(),
        }
    }
}

impl HealthPingSettings {
    /// Go NewHealthPing normalization.
    pub fn normalized(mut self) -> Self {
        self.destination = self.destination.trim().to_string();
        self.connectivity = self.connectivity.trim().to_string();
        self.http_method = self.http_method.trim().to_string();
        if self.http_method.is_empty() {
            self.http_method = "HEAD".into();
        }
        if self.destination.is_empty() {
            self.destination = "https://connectivitycheck.gstatic.com/generate_204".into();
        }
        if self.interval.is_zero() {
            self.interval = Duration::from_secs(60);
        } else if self.interval < Duration::from_secs(10) {
            // Go logs "health check interval is too small, 10s is applied".
            self.interval = Duration::from_secs(10);
        }
        if self.sampling_count == 0 {
            self.sampling_count = 10;
        }
        if self.timeout.is_zero() {
            self.timeout = Duration::from_secs(5);
        }
        self
    }
}

impl From<&HealthPingConfig> for HealthPingSettings {
    fn from(cfg: &HealthPingConfig) -> Self {
        Self {
            destination: cfg.destination.clone(),
            connectivity: cfg.connectivity.clone(),
            interval: if cfg.interval > 0 {
                Duration::from_nanos(cfg.interval as u64)
            } else if cfg.interval < 0 {
                // Go keeps a negative interval, which then falls into the
                // "<10s" clamp in NewHealthPing.
                Duration::ZERO
            } else {
                Duration::ZERO
            },
            sampling_count: if cfg.sampling_count > 0 {
                cfg.sampling_count as usize
            } else {
                0
            },
            timeout: if cfg.timeout > 0 {
                Duration::from_nanos(cfg.timeout as u64)
            } else {
                Duration::ZERO
            },
            http_method: cfg.http_method.clone(),
        }
        .normalized()
    }
}

pub type ResultCallback = Arc<dyn Fn(&str, HealthPingStats) + Send + Sync>;

pub struct HealthPing {
    pub settings: HealthPingSettings,
    results: RwLock<HashMap<String, HealthPingRTTS>>,
    scheduler: Mutex<Option<tokio::task::JoinHandle<()>>>,
    stop: Arc<tokio::sync::Notify>,
    stopped: std::sync::atomic::AtomicBool,
    /// Cancellation of the currently running scheduled round, as Go's
    /// cancelPending: a new round cancels the previous unfinished one.
    pending: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

impl HealthPing {
    pub fn new(settings: HealthPingSettings) -> Self {
        Self {
            settings: settings.normalized(),
            results: RwLock::new(HashMap::new()),
            scheduler: Mutex::new(None),
            stop: Arc::new(tokio::sync::Notify::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
            pending: Mutex::new(None),
        }
    }

    pub fn put_rtt(&self, tag: &str, rtt: Duration) {
        let mut guard = self.results.write().unwrap();
        let entry = guard.entry(tag.to_string()).or_insert_with(|| {
            HealthPingRTTS::new(
                self.settings.sampling_count,
                // Go validity is twice the sampling period.
                self.settings.interval * (self.settings.sampling_count as u32) * 2,
            )
        });
        entry.put(rtt);
    }

    pub fn get_stats(&self, tag: &str) -> Option<HealthPingStats> {
        let mut guard = self.results.write().unwrap();
        guard.get_mut(tag).map(|entry| entry.get())
    }

    pub fn all_stats(&self) -> HashMap<String, HealthPingStats> {
        let mut guard = self.results.write().unwrap();
        let mut out = HashMap::new();
        for (tag, entry) in guard.iter_mut() {
            out.insert(tag.clone(), entry.get());
        }
        out
    }

    /// Go Cleanup: drop results of handlers no longer selected.
    pub fn cleanup(&self, tags: &[String]) {
        let mut guard = self.results.write().unwrap();
        guard.retain(|tag, _| tags.iter().any(|t| t == tag));
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Go StartScheduler: an immediate one-round check, then rounds of
    /// `sampling` pings per tag spread randomly over
    /// interval*sampling, repeated on that ticker. A round that has not
    /// finished when the next starts is cancelled.
    pub fn start_scheduler(
        self: &Arc<Self>,
        dispatcher: Arc<dyn crate::features::routing::Dispatcher>,
        selector: Weak<dyn crate::features::outbound::HandlerSelector>,
        selectors: Vec<String>,
        on_result: ResultCallback,
    ) {
        let mut scheduler = self.scheduler.lock().unwrap();
        if scheduler.is_some() {
            return;
        }
        self.stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let hp = self.clone();
        *scheduler = Some(tokio::spawn(async move {
            let period = hp.settings.interval * (hp.settings.sampling_count as u32);
            // Initial run for a fast first result (Go: Check, one round).
            if let Some(selector) = selector.upgrade() {
                let tags = selector.select(&selectors);
                hp.check(&dispatcher, &tags, &on_result).await;
            }
            loop {
                tokio::select! {
                    _ = hp.stop.notified() => return,
                    _ = tokio::time::sleep(period) => {}
                }
                if hp.is_stopped() {
                    return;
                }
                let Some(selector) = selector.upgrade() else {
                    return;
                };
                let tags = selector.select(&selectors);
                let cancel = Arc::new(tokio::sync::Notify::new());
                if let Some(old) = hp.pending.lock().unwrap().replace(cancel.clone()) {
                    old.notify_waiters();
                }
                let hp_round = hp.clone();
                let dispatcher_round = dispatcher.clone();
                let on_result_round = on_result.clone();
                let tags_round = tags.clone();
                tokio::spawn(async move {
                    hp_round
                        .do_check(
                            &dispatcher_round,
                            &tags_round,
                            period,
                            hp_round.settings.sampling_count,
                            Some(cancel),
                            &on_result_round,
                        )
                        .await;
                    hp_round.cleanup(&tags_round);
                });
            }
        }));
    }

    /// Go StopScheduler.
    pub fn stop_scheduler(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.stop.notify_waiters();
        if let Some(old) = self.pending.lock().unwrap().take() {
            old.notify_waiters();
        }
        if let Some(task) = self.scheduler.lock().unwrap().take() {
            task.abort();
        }
    }

    /// Go Check: one immediate round, no spreading.
    pub async fn check(
        &self,
        dispatcher: &Arc<dyn crate::features::routing::Dispatcher>,
        tags: &[String],
        on_result: &ResultCallback,
    ) {
        if tags.is_empty() {
            return;
        }
        self.do_check(dispatcher, tags, Duration::ZERO, 1, None, on_result)
            .await;
    }

    async fn do_check(
        &self,
        dispatcher: &Arc<dyn crate::features::routing::Dispatcher>,
        tags: &[String],
        spread: Duration,
        rounds: usize,
        cancel: Option<Arc<tokio::sync::Notify>>,
        on_result: &ResultCallback,
    ) {
        let count = tags.len() * rounds;
        if count == 0 {
            return;
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, Duration)>(count);
        for tag in tags {
            for _ in 0..rounds {
                let delay = if spread.is_zero() {
                    Duration::ZERO
                } else {
                    Duration::from_nanos(rand::Rng::gen_range(
                        &mut rand::thread_rng(),
                        0..spread.as_nanos() as u64,
                    ))
                };
                let tx = tx.clone();
                let dispatcher = dispatcher.clone();
                let settings = self.settings.clone();
                let tag = tag.clone();
                tokio::spawn(async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let value = measure(&dispatcher, &settings, &tag).await;
                    let _ = tx.send((tag, value)).await;
                });
            }
        }
        drop(tx);
        for _ in 0..count {
            let received = match &cancel {
                Some(cancel) => {
                    tokio::select! {
                        _ = cancel.notified() => return,
                        received = rx.recv() => received,
                    }
                }
                None => rx.recv().await,
            };
            let Some((tag, value)) = received else {
                return;
            };
            // Zero means the network itself is down; Go records nothing.
            if !value.is_zero() {
                self.put_rtt(&tag, value);
                if let Some(stats) = self.get_stats(&tag) {
                    on_result(&tag, stats);
                }
            }
        }
    }
}

/// One health ping through the pinned outbound; on failure the
/// connectivity URL (when set) decides between "network down" (zero,
/// not recorded) and a failed sample, as Go doCheck.
async fn measure(
    dispatcher: &Arc<dyn crate::features::routing::Dispatcher>,
    settings: &HealthPingSettings,
    tag: &str,
) -> Duration {
    match super::ping::measure_delay(
        Some(dispatcher),
        Some(tag),
        &settings.http_method,
        &settings.destination,
        settings.timeout,
    )
    .await
    {
        Ok(delay) => delay,
        Err(_) => {
            if !settings.connectivity.is_empty()
                && super::ping::measure_delay(
                    None,
                    None,
                    &settings.http_method,
                    &settings.connectivity,
                    settings.timeout,
                )
                .await
                .is_err()
            {
                Duration::ZERO
            } else {
                RTT_FAILED
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_normalize_like_go_new_health_ping() {
        let settings = HealthPingSettings {
            destination: "  ".into(),
            connectivity: " http://x/ ".into(),
            interval: Duration::ZERO,
            sampling_count: 0,
            timeout: Duration::ZERO,
            http_method: " ".into(),
        }
        .normalized();
        assert_eq!(
            settings.destination,
            "https://connectivitycheck.gstatic.com/generate_204"
        );
        assert_eq!(settings.connectivity, "http://x/");
        assert_eq!(settings.interval, Duration::from_secs(60));
        assert_eq!(settings.sampling_count, 10);
        assert_eq!(settings.timeout, Duration::from_secs(5));
        assert_eq!(settings.http_method, "HEAD");
    }

    #[test]
    fn cleanup_drops_unselected_tags() {
        let hp = HealthPing::new(HealthPingSettings::default());
        hp.put_rtt("out-a", Duration::from_millis(3));
        hp.put_rtt("out-b", RTT_FAILED);
        hp.cleanup(&["out-a".to_string()]);
        assert!(hp.get_stats("out-a").is_some());
        assert!(hp.get_stats("out-b").is_none());
        let stats = hp.get_stats("out-a").unwrap();
        assert_eq!((stats.all, stats.fail), (1, 0));
    }
}
