use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Delay recorded for a dead outbound, matching Go's observer
/// (`status.Delay = 99999999` in app/observatory/observer.go).
pub const DEAD_DELAY_MS: u64 = 99_999_999;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HealthPingMeasurement {
    pub all: i64,
    pub fail: i64,
    pub deviation_ns: i64,
    pub average_ns: i64,
    pub max_ns: i64,
    pub min_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundStatus {
    pub outbound_tag: String,
    pub alive: bool,
    pub delay_ms: u64,
    pub last_try_time: u64,
    pub last_seen_time: u64,
    pub last_error_reason: Option<String>,
    pub health_ping: Option<HealthPingMeasurement>,
}

impl OutboundStatus {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            outbound_tag: tag.into(),
            alive: false,
            delay_ms: DEAD_DELAY_MS,
            last_try_time: 0,
            last_seen_time: 0,
            last_error_reason: None,
            health_ping: None,
        }
    }
}

/// Observatory feature mirroring Go's app/observatory Observer: it probes
/// the selected outbounds in the background and keeps one status per tag,
/// in first-seen order, for the balancer strategies.
pub struct Observatory {
    probe_url: String,
    probe_interval: Duration,
    subject_selectors: Vec<String>,
    enable_concurrency: bool,
    statuses: RwLock<Vec<OutboundStatus>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    stop: Arc<tokio::sync::Notify>,
    stopped: std::sync::atomic::AtomicBool,
    /// Burst mode (Go app/observatory/burst Observer): health-ping
    /// scheduler feeding the same status list, instead of the probe loop.
    burst: Option<Arc<super::burst::healthping::HealthPing>>,
    burst_dispatcher: Mutex<Option<Arc<dyn crate::features::routing::Dispatcher>>>,
}

impl Observatory {
    pub fn new(
        probe_url: impl Into<String>,
        probe_interval: Duration,
        subject_selectors: Vec<String>,
    ) -> Self {
        Self::with_concurrency(probe_url, probe_interval, subject_selectors, false)
    }
    pub fn with_concurrency(
        probe_url: impl Into<String>,
        probe_interval: Duration,
        subject_selectors: Vec<String>,
        enable_concurrency: bool,
    ) -> Self {
        Self {
            probe_url: probe_url.into(),
            probe_interval,
            subject_selectors,
            enable_concurrency,
            statuses: RwLock::new(Vec::new()),
            task: Mutex::new(None),
            stop: Arc::new(tokio::sync::Notify::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
            burst: None,
            burst_dispatcher: Mutex::new(None),
        }
    }

    /// Burst observatory (Go burst.New): same feature type as the regular
    /// observer, but statuses come from health-ping measurements.
    pub fn burst(
        subject_selectors: Vec<String>,
        settings: super::burst::healthping::HealthPingSettings,
    ) -> Self {
        Self {
            probe_url: String::new(),
            probe_interval: Duration::ZERO,
            subject_selectors,
            enable_concurrency: false,
            statuses: RwLock::new(Vec::new()),
            task: Mutex::new(None),
            stop: Arc::new(tokio::sync::Notify::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
            burst: Some(Arc::new(super::burst::healthping::HealthPing::new(
                settings,
            ))),
            burst_dispatcher: Mutex::new(None),
        }
    }

    pub fn is_burst(&self) -> bool {
        self.burst.is_some()
    }

    pub fn burst_settings(&self) -> Option<super::burst::healthping::HealthPingSettings> {
        self.burst.as_ref().map(|hp| hp.settings.clone())
    }

    /// Go burst Observer.Check: one immediate health-ping round for tags.
    /// No-op for the regular observer or before start (Go creates the
    /// HealthPing with a dispatcher at construction; here the dispatcher
    /// arrives at start).
    pub fn check(self: &Arc<Self>, tags: Vec<String>) {
        let (Some(hp), Some(dispatcher)) = (
            self.burst.clone(),
            self.burst_dispatcher.lock().unwrap().clone(),
        ) else {
            return;
        };
        let observatory = self.clone();
        tokio::spawn(async move {
            hp.check(&dispatcher, &tags, &observatory.burst_callback())
                .await;
        });
    }

    fn burst_callback(
        self: &Arc<Self>,
    ) -> Arc<dyn Fn(&str, super::burst::healthping_result::HealthPingStats) + Send + Sync> {
        let observatory = self.clone();
        Arc::new(move |tag, stats| observatory.record_burst_stats(tag, &stats))
    }

    /// Go burst createResult for one tag: alive when not every sample
    /// failed, delay is the average in ms, no error reason, and both
    /// timestamps stay zero.
    pub fn record_burst_stats(
        &self,
        tag: &str,
        stats: &super::burst::healthping_result::HealthPingStats,
    ) {
        let mut guard = self.statuses.write().unwrap();
        let entry = match guard.iter_mut().find(|s| s.outbound_tag == tag) {
            Some(entry) => entry,
            None => {
                guard.push(OutboundStatus::new(tag));
                guard.last_mut().unwrap()
            }
        };
        entry.alive = stats.all != stats.fail;
        entry.delay_ms = stats.average.as_millis() as u64;
        entry.last_error_reason = None;
        entry.last_seen_time = 0;
        entry.last_try_time = 0;
        entry.health_ping = Some(HealthPingMeasurement {
            all: stats.all as i64,
            fail: stats.fail as i64,
            deviation_ns: stats.deviation.as_nanos() as i64,
            average_ns: stats.average.as_nanos() as i64,
            max_ns: stats.max.as_nanos() as i64,
            min_ns: stats.min.as_nanos() as i64,
        });
    }
    pub fn probe_url(&self) -> &str {
        &self.probe_url
    }
    pub fn probe_interval(&self) -> Duration {
        self.probe_interval
    }
    pub fn subject_selectors(&self) -> &[String] {
        &self.subject_selectors
    }
    pub fn enable_concurrency(&self) -> bool {
        self.enable_concurrency
    }

    pub fn record_result(
        &self,
        tag: &str,
        delay: Duration,
        alive: bool,
        error_reason: Option<String>,
    ) {
        self.record_status(tag, alive, delay.as_millis() as u64, error_reason);
    }

    /// Go `updateStatusForResult`: a dead result always records
    /// delay=99999999 and keeps the previous lastSeenTime; an alive result
    /// records the measured delay, lastSeen=lastTry and clears the error.
    pub fn record_status(
        &self,
        tag: &str,
        alive: bool,
        delay_ms: u64,
        error_reason: Option<String>,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut guard = self.statuses.write().unwrap();
        let entry = match guard.iter_mut().find(|s| s.outbound_tag == tag) {
            Some(entry) => entry,
            None => {
                guard.push(OutboundStatus::new(tag));
                guard.last_mut().unwrap()
            }
        };
        entry.last_try_time = now;
        entry.alive = alive;
        if alive {
            entry.delay_ms = delay_ms;
            entry.last_seen_time = now;
            entry.last_error_reason = None;
        } else {
            entry.delay_ms = DEAD_DELAY_MS;
            entry.last_error_reason = error_reason;
        }
    }

    pub fn record_health_ping(&self, tag: &str, health_ping: HealthPingMeasurement) {
        let mut guard = self.statuses.write().unwrap();
        let entry = match guard.iter_mut().find(|s| s.outbound_tag == tag) {
            Some(entry) => entry,
            None => {
                guard.push(OutboundStatus::new(tag));
                guard.last_mut().unwrap()
            }
        };
        entry.health_ping = Some(health_ping);
    }

    pub fn get_status(&self, tag: &str) -> Option<OutboundStatus> {
        self.statuses
            .read()
            .ok()?
            .iter()
            .find(|s| s.outbound_tag == tag)
            .cloned()
    }

    /// Statuses in first-seen order, as Go's ObservationResult.Status.
    pub fn all_statuses(&self) -> Vec<OutboundStatus> {
        self.statuses.read().unwrap().clone()
    }

    /// Test-only status seeding, mirroring Go tests that construct
    /// `Observer{status: ...}` directly.
    #[cfg(test)]
    pub(crate) fn seed_statuses(&self, statuses: Vec<OutboundStatus>) {
        *self.statuses.write().unwrap() = statuses;
    }

    /// Go `clearRemovedOutbounds`: drop statuses whose tag is no longer
    /// selected.
    pub fn prune_removed(&self, selected: &[String]) {
        let mut guard = self.statuses.write().unwrap();
        guard.retain(|s| selected.iter().any(|tag| tag == &s.outbound_tag));
    }

    pub fn get_best_outbound(&self, candidates: &[String]) -> Option<String> {
        self.select_best_outbound(candidates)
    }

    /// Go LeastPingStrategy.PickOutbound: the alive candidate with the
    /// smallest delay, scanning statuses in recorded order; no alive
    /// candidate yields no pick (the balancer then uses its fallback).
    pub fn select_best_outbound(&self, candidates: &[String]) -> Option<String> {
        let guard = self.statuses.read().ok()?;
        let mut best_tag = None;
        let mut least_ping = DEAD_DELAY_MS;
        for status in guard.iter() {
            if candidates.iter().any(|tag| tag == &status.outbound_tag)
                && status.alive
                && status.delay_ms < least_ping
            {
                least_ping = status.delay_ms;
                best_tag = Some(status.outbound_tag.clone());
            }
        }
        best_tag
    }

    /// Start the background probe loop, as Go's Observer.Start: only when
    /// subject selectors are configured. Probes go through the dispatcher
    /// pinned to each outbound tag, like Go's tagged dialer.
    pub fn start(
        self: &Arc<Self>,
        dispatcher: Arc<dyn crate::features::routing::Dispatcher>,
        selector: Weak<dyn crate::features::outbound::HandlerSelector>,
    ) {
        if self.subject_selectors.is_empty() {
            return;
        }
        if let Some(hp) = &self.burst {
            *self.burst_dispatcher.lock().unwrap() = Some(dispatcher.clone());
            self.stopped
                .store(false, std::sync::atomic::Ordering::SeqCst);
            hp.start_scheduler(
                dispatcher,
                selector,
                self.subject_selectors.clone(),
                self.burst_callback(),
            );
            return;
        }
        let mut task = self.task.lock().unwrap();
        if task.is_some() {
            return;
        }
        self.stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let observatory = self.clone();
        *task = Some(tokio::spawn(async move {
            observatory.background(dispatcher, selector).await;
        }));
    }

    pub fn close(&self) {
        if let Some(hp) = &self.burst {
            hp.stop_scheduler();
        }
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.stop.notify_waiters();
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn sleep_or_stop(&self, duration: Duration) -> bool {
        if duration.is_zero() {
            return self.is_stopped();
        }
        tokio::select! {
            _ = tokio::time::sleep(duration) => self.is_stopped(),
            _ = self.stop.notified() => true,
        }
    }

    async fn background(
        self: Arc<Self>,
        dispatcher: Arc<dyn crate::features::routing::Dispatcher>,
        selector: Weak<dyn crate::features::outbound::HandlerSelector>,
    ) {
        let sleep_time = if self.probe_interval.is_zero() {
            Duration::from_secs(10)
        } else {
            self.probe_interval
        };
        while !self.is_stopped() {
            let Some(selector) = selector.upgrade() else {
                return;
            };
            let outbounds = selector.select(&self.subject_selectors);
            self.prune_removed(&outbounds);
            if outbounds.is_empty() {
                if self.sleep_or_stop(sleep_time).await {
                    return;
                }
                continue;
            }
            if !self.enable_concurrency {
                // Go sorts the outbound list for sequential probing.
                let mut sorted = outbounds;
                sorted.sort();
                for tag in sorted {
                    let result = self.probe(&dispatcher, &tag).await;
                    self.record_status(&tag, result.0, result.1, result.2);
                    if self.sleep_or_stop(sleep_time).await {
                        return;
                    }
                }
                continue;
            }
            let mut probes = Vec::new();
            for tag in outbounds {
                let observatory = self.clone();
                let dispatcher = dispatcher.clone();
                probes.push(tokio::spawn(async move {
                    let result = observatory.probe(&dispatcher, &tag).await;
                    observatory.record_status(&tag, result.0, result.1, result.2);
                }));
            }
            for probe in probes {
                let _ = probe.await;
                if self.is_stopped() {
                    return;
                }
            }
            if self.sleep_or_stop(sleep_time).await {
                return;
            }
        }
    }

    /// One probe: HTTP GET of the probe URL through the tagged outbound,
    /// 5s total like Go's http.Client timeout. Any HTTP response counts
    /// as alive; redirects are not followed.
    async fn probe(
        &self,
        dispatcher: &Arc<dyn crate::features::routing::Dispatcher>,
        outbound: &str,
    ) -> (bool, u64, Option<String>) {
        let url = if self.probe_url.is_empty() {
            "https://www.google.com/generate_204"
        } else {
            self.probe_url.as_str()
        };
        match http_measure(
            Some(dispatcher),
            Some(outbound),
            "GET",
            url,
            Duration::from_secs(5),
            false,
        )
        .await
        {
            Ok(delay) => (true, delay.as_millis() as u64, None),
            Err(error) => (false, DEAD_DELAY_MS, Some(dead_reason(outbound, &error))),
        }
    }
}

/// One HTTP request like Go's observatory/burst ping clients: through the
/// dispatcher pinned to `tag` when given, otherwise a direct connection
/// (burst connectivity check). "nav" camouflage headers, redirects are
/// not followed, any HTTP response is success, and the whole exchange is
/// bounded by `timeout` (Go http.Client.Timeout). With `read_body` the
/// body is discarded first (burst ping with GET), otherwise only the
/// status line is read (regular probe, burst HEAD).
pub(crate) async fn http_measure(
    dispatcher: Option<&Arc<dyn crate::features::routing::Dispatcher>>,
    tag: Option<&str>,
    method: &str,
    url: &str,
    timeout: Duration,
    read_body: bool,
) -> Result<Duration, String> {
    let started = Instant::now();
    tokio::time::timeout(
        timeout,
        http_measure_inner(dispatcher, tag, method, url, read_body),
    )
    .await
    .map_err(|_| "probe timed out".to_string())??;
    Ok(started.elapsed())
}

async fn http_measure_inner(
    dispatcher: Option<&Arc<dyn crate::features::routing::Dispatcher>>,
    tag: Option<&str>,
    method: &str,
    url: &str,
    read_body: bool,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (https, host, port, path) = parse_probe_url(url)?;
    let (mut stream, dispatch): (
        crate::common::net::BoxStream,
        Option<tokio::task::JoinHandle<()>>,
    ) = match (dispatcher, tag) {
        (Some(dispatcher), Some(tag)) => {
            let destination = match host.parse::<std::net::IpAddr>() {
                Ok(ip) => crate::common::net::Destination::from_ip_port(ip, port),
                Err(_) => crate::common::net::Destination::from_domain_port(host.clone(), port),
            };
            let (client, server) = tokio::io::duplex(65536);
            let dispatcher = dispatcher.clone();
            let tag = tag.to_string();
            let dispatch = tokio::spawn(async move {
                let mut session =
                    crate::common::protocol::SessionContext::new("observatory", destination);
                session.forced_outbound_tag = Some(tag);
                let _ = dispatcher.dispatch(session, Box::pin(server)).await;
            });
            (Box::pin(client), Some(dispatch))
        }
        _ => {
            let stream = tokio::net::TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| e.to_string())?;
            (Box::pin(stream), None)
        }
    };
    let result = async {
        if https {
            // Native hello, HTTP/1.1 only: the default Chrome
            // fingerprint advertises h2+http/1.1 in its ALPN
            // extension while the config asks http/1.1 only, so an
            // h2-capable probe target (gstatic) selects h2 and
            // rustls aborts with UnexpectedMessage. This probe
            // speaks HTTP/1.1, so it must offer exactly that.
            let tls = crate::transport::internet::TlsClient::new_with_fingerprint(
                &host,
                false,
                vec![b"http/1.1".to_vec()],
                "unsafe",
            )
            .map_err(|e| e.to_string())?;
            stream = tls
                .connect(&host, stream)
                .await
                .map_err(|e| e.to_string())?;
        }
        let mut headers = std::collections::HashMap::new();
        crate::common::utils::browser::try_default_headers_with(&mut headers, "nav");
        let host_header = if (https && port == 443) || (!https && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n");
        let mut names: Vec<_> = headers.keys().collect();
        names.sort();
        for name in names {
            request.push_str(&format!("{name}: {}\r\n", headers[name]));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        // Read the status line (and the body when asked); Go counts any
        // completed HTTP response, redirects included, as success.
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if !read_body && buffer.windows(2).any(|w| w == b"\r\n") {
                break;
            }
            if read_body && response_complete(&buffer) {
                break;
            }
            if buffer.len() > 1024 * 1024 {
                break;
            }
        }
        let status_line = String::from_utf8_lossy(&buffer);
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or_default();
        let code: u16 = parts.next().and_then(|c| c.parse().ok()).unwrap_or(0);
        if !version.starts_with("HTTP/") || code == 0 {
            return Err(format!(
                "outbound failed to relay connection: invalid HTTP response: {}",
                status_line.lines().next().unwrap_or_default()
            ));
        }
        Ok(())
    }
    .await;
    if let Some(dispatch) = dispatch {
        dispatch.abort();
    }
    result
}

/// Whether a buffered HTTP response is complete enough to stop reading
/// the body: headers plus Content-Length bytes, or the terminating
/// chunk of a chunked body.
fn response_complete(buffer: &[u8]) -> bool {
    let Some(head_end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).to_ascii_lowercase();
    if head.contains("transfer-encoding: chunked") {
        return buffer.ends_with(b"\r\n0\r\n\r\n")
            || buffer[head_end + 4..].starts_with(b"0\r\n\r\n");
    }
    for line in head.lines() {
        if let Some(value) = line.strip_prefix("content-length:")
            && let Ok(length) = value.trim().parse::<usize>()
        {
            return buffer.len() >= head_end + 4 + length;
        }
    }
    false
}

fn dead_reason(outbound: &str, error: &str) -> String {
    // Go: "the outbound " + outbound + " is dead: GET request failed:" +
    // err + "with outbound handler report underlying connection failed"
    format!(
        "the outbound {outbound} is dead: GET request failed:{error}with outbound handler report underlying connection failed"
    )
}

fn parse_probe_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(format!("unsupported probe URL scheme: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("invalid probe URL: {url}"))?;
        let port = match tail.strip_prefix(':') {
            Some(port) => port
                .parse()
                .map_err(|_| format!("invalid probe URL port: {url}"))?,
            None if tail.is_empty() => {
                if https {
                    443
                } else {
                    80
                }
            }
            None => return Err(format!("invalid probe URL: {url}")),
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (
                host.to_string(),
                port.parse()
                    .map_err(|_| format!("invalid probe URL port: {url}"))?,
            ),
            None => (authority.to_string(), if https { 443 } else { 80 }),
        }
    };
    if host.is_empty() {
        return Err(format!("invalid probe URL: {url}"));
    }
    Ok((https, host, port, path.to_string()))
}
