//! Mirrors Go app/metrics/metrics.go: an HTTP server exposing
//! `/debug/vars` (expvar + stats + observatory JSON) and the
//! `/debug/pprof/` endpoints, reachable either through a direct TCP
//! listen address or as a tagged outbound handler (or both).
//!
//! Honest Rust difference: Go's pprof profiles are runtime profiles
//! (goroutine stacks, heap, CPU, trace) with no exact Rust equivalent.
//! The endpoints keep Go's paths, status codes and content types, and
//! the goroutine profile keeps Go's `goroutine profile: total N` header
//! with the live tokio task count when available, but the profile
//! bodies are not Go pprof payloads. `/debug/vars` likewise carries
//! `cmdline` and a `memstats` object with the fields Rust can report
//! honestly (process RSS as `Sys`/`Alloc` are not Go heap numbers, so
//! only `Sys` from /proc is filled; see `memstats_json`).

use super::config::Config;
use super::outbound::{Outbound, OutboundListener};
use crate::app::observatory::Observatory;
use crate::app::proxyman::DefaultOutboundManager;
use crate::common::errors::{Error, Result};
use crate::features::feature::{Feature, TYPE_METRICS};
use crate::features::outbound::OutboundManager;
use crate::features::stats::StatsManagerTrait;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub struct MetricsHandler {
    pub tag: String,
    pub listen: String,
    stats_manager: Arc<dyn StatsManagerTrait>,
    observatory: Option<Arc<Observatory>>,
    outbound_manager: Option<Weak<DefaultOutboundManager>>,
    state: Mutex<HandlerState>,
}

#[derive(Default)]
struct HandlerState {
    tcp_task: Option<JoinHandle<()>>,
    outbound_task: Option<JoinHandle<()>>,
    listener: Option<Arc<OutboundListener>>,
    /// Address the TCP listener actually bound (listen may use :0).
    tcp_addr: Option<std::net::SocketAddr>,
}

impl MetricsHandler {
    /// Go NewMetricsHandler: config plus the outbound/stats features
    /// (RequireFeatures) and the optional observatory feature.
    pub fn new(
        config: &Config,
        stats_manager: Arc<dyn StatsManagerTrait>,
        observatory: Option<Arc<Observatory>>,
        outbound_manager: Option<Weak<DefaultOutboundManager>>,
    ) -> Self {
        Self {
            tag: config.tag.clone(),
            listen: config.listen.clone(),
            stats_manager,
            observatory,
            outbound_manager,
            state: Mutex::new(HandlerState::default()),
        }
    }

    pub fn tcp_addr(&self) -> Option<std::net::SocketAddr> {
        self.state.lock().unwrap().tcp_addr
    }

    /// Go Start: direct TCP listen first, then the tagged outbound.
    /// A listen-only handler (empty tag, as built from the proto
    /// config directly) registers no outbound; the JSON config path
    /// defaults the tag to "Metrics" in infra/conf like Go, so JSON
    /// listen-only configs do register that outbound.
    pub async fn start(self: &Arc<Self>) -> Result<()> {
        if !self.listen.is_empty() {
            let listener = TcpListener::bind(&self.listen)
                .await
                .map_err(|e| Error::Message(format!("listen tcp {}: {e}", self.listen)))?;
            let addr = listener.local_addr().ok();
            crate::common::errors::log_info_fmt(format_args!(
                "Metrics server listening on {}",
                self.listen
            ));
            let handler = self.clone();
            let task = tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, _)) => {
                            let handler = handler.clone();
                            tokio::spawn(async move {
                                handler.serve_conn(Box::pin(stream)).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            });
            let mut state = self.state.lock().unwrap();
            state.tcp_task = Some(task);
            state.tcp_addr = addr;
        }

        if self.tag.is_empty() {
            if self.state.lock().unwrap().tcp_task.is_none() {
                return Err(Error::Message(
                    "metrics must have a tag or listen address".into(),
                ));
            }
            return Ok(());
        }

        let listener = Arc::new(OutboundListener::new(4));
        {
            let handler = self.clone();
            let accept_listener = listener.clone();
            let task = tokio::spawn(async move {
                while let Ok(stream) = accept_listener.accept().await {
                    let handler = handler.clone();
                    tokio::spawn(async move {
                        handler.serve_conn(stream).await;
                    });
                }
            });
            let mut state = self.state.lock().unwrap();
            state.listener = Some(listener.clone());
            state.outbound_task = Some(task);
        }

        if let Some(manager) = self.outbound_manager.as_ref().and_then(Weak::upgrade) {
            // Go removes any existing handler with the tag first, then
            // adds; a failed add closes the whole metrics server.
            let _ = manager.remove_handler(&self.tag).await;
            let outbound: Arc<dyn crate::features::outbound::OutboundHandler> =
                Arc::new(Outbound::new(self.tag.clone(), listener));
            if let Err(error) = manager.add_handler(outbound).await {
                let _ = self.close();
                return Err(error);
            }
        }
        Ok(())
    }

    /// Go Close: stop the TCP listener, the outbound listener and the
    /// HTTP server, and remove the tagged outbound. Idempotent, so a
    /// handler (or a fresh instance) can start again in this process.
    pub fn close(&self) -> Result<()> {
        {
            let mut state = self.state.lock().unwrap();
            if let Some(task) = state.tcp_task.take() {
                task.abort();
            }
            if let Some(task) = state.outbound_task.take() {
                task.abort();
            }
            if let Some(listener) = state.listener.take() {
                listener.close();
            }
            state.tcp_addr = None;
        }
        if !self.tag.is_empty()
            && let Some(manager) = self.outbound_manager.as_ref().and_then(Weak::upgrade)
        {
            manager.remove_handler_sync(&self.tag);
        }
        Ok(())
    }

    async fn serve_conn(&self, mut stream: crate::common::net::BoxStream) {
        let Some(request) = read_request(&mut stream).await else {
            return;
        };
        let response = self.http_response(&request.method, &request.target);
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
    }

    /// Go httpHandler mux: /debug/vars and the pprof endpoints.
    /// Returns the full HTTP/1.1 response bytes; also used directly
    /// by tests the way Go's metrics_test uses httptest.NewRecorder.
    pub fn http_response(&self, method: &str, target: &str) -> Vec<u8> {
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path, query),
            None => (target, ""),
        };
        match path {
            "/debug/vars" => respond(
                200,
                "application/json; charset=utf-8",
                self.debug_vars_json().as_bytes(),
            ),
            // Go's ServeMux redirects the bare prefix to the slash form.
            "/debug/pprof" => redirect("/debug/pprof/"),
            "/debug/pprof/" => respond(200, "text/html; charset=utf-8", PPROF_INDEX.as_bytes()),
            "/debug/pprof/cmdline" => respond(
                200,
                "text/plain; charset=utf-8",
                std::env::args().collect::<Vec<_>>().join("\0").as_bytes(),
            ),
            "/debug/pprof/symbol" => respond(200, "text/plain; charset=utf-8", b"num_symbols: 1\n"),
            "/debug/pprof/goroutine" => {
                let debug = query_param(query, "debug");
                let total = tokio::runtime::Handle::try_current()
                    .map(|handle| handle.metrics().num_alive_tasks())
                    .unwrap_or(0);
                let body = if debug == Some("1") || debug == Some("2") {
                    format!(
                        "goroutine profile: total {total}\n\
                         # xray-rs: tokio tasks have no goroutine stacks; \
                         count is live tasks, body is not a Go pprof profile\n"
                    )
                } else {
                    // Go without debug= serves the binary pprof format;
                    // there is no honest Rust payload, say so in-band.
                    format!(
                        "goroutine profile: total {total}\n\
                         # xray-rs: binary pprof format not available\n"
                    )
                };
                respond(200, "text/plain; charset=utf-8", body.as_bytes())
            }
            "/debug/pprof/profile"
            | "/debug/pprof/trace"
            | "/debug/pprof/heap"
            | "/debug/pprof/allocs"
            | "/debug/pprof/block"
            | "/debug/pprof/mutex"
            | "/debug/pprof/threadcreate" => respond(
                200,
                "text/plain; charset=utf-8",
                format!(
                    "# xray-rs: Go runtime profile {} has no Rust equivalent\n",
                    path.trim_start_matches("/debug/pprof/")
                )
                .as_bytes(),
            ),
            _ if path.starts_with("/debug/pprof/") => {
                respond(404, "text/plain; charset=utf-8", b"Unknown profile\n")
            }
            _ => {
                let _ = method;
                respond(404, "text/plain; charset=utf-8", b"404 page not found\n")
            }
        }
    }

    /// Go handleDebugVars: expvar entries (cmdline, memstats) plus
    /// `stats` and `observatory`. Keys are sorted, as Go's
    /// json.Marshal of a map sorts them.
    pub fn debug_vars_json(&self) -> String {
        let mut vars = BTreeMap::new();
        vars.insert(
            "cmdline".to_string(),
            serde_json::json!(std::env::args().collect::<Vec<_>>()),
        );
        vars.insert("memstats".to_string(), memstats_json());
        vars.insert("observatory".to_string(), self.observatory_json());
        vars.insert("stats".to_string(), self.stats_json());
        serde_json::to_string(&vars).unwrap_or_else(|_| "null".into())
    }

    /// Go stats(): counters named type>>>tag>>>traffic>>>direction
    /// nest into {type: {tag: {direction: value}}}, pre-seeded with
    /// inbound/outbound/user; names with fewer than 4 parts are skipped.
    fn stats_json(&self) -> serde_json::Value {
        let mut resp: BTreeMap<String, BTreeMap<String, BTreeMap<String, i64>>> = BTreeMap::new();
        for seed in ["inbound", "outbound", "user"] {
            resp.insert(seed.to_string(), BTreeMap::new());
        }
        self.stats_manager.visit_counters(&mut |name, counter| {
            let parts: Vec<&str> = name.split(">>>").collect();
            if parts.len() < 4 {
                return true;
            }
            resp.entry(parts[0].to_string())
                .or_default()
                .entry(parts[1].to_string())
                .or_default()
                .insert(parts[3].to_string(), counter.value());
            true
        });
        serde_json::to_value(resp).unwrap_or(serde_json::Value::Null)
    }

    /// Go observatoryStatus(): null without the observatory feature,
    /// else {tag: OutboundStatus} with Go's proto json field names
    /// and omitempty semantics.
    fn observatory_json(&self) -> serde_json::Value {
        let Some(observatory) = &self.observatory else {
            return serde_json::Value::Null;
        };
        let mut resp = BTreeMap::new();
        for status in observatory.all_statuses() {
            let mut entry = serde_json::Map::new();
            if status.alive {
                entry.insert("alive".into(), serde_json::json!(true));
            }
            if status.delay_ms != 0 {
                entry.insert("delay".into(), serde_json::json!(status.delay_ms));
            }
            if let Some(reason) = &status.last_error_reason
                && !reason.is_empty()
            {
                entry.insert("last_error_reason".into(), serde_json::json!(reason));
            }
            if !status.outbound_tag.is_empty() {
                entry.insert(
                    "outbound_tag".into(),
                    serde_json::json!(status.outbound_tag),
                );
            }
            if status.last_seen_time != 0 {
                entry.insert(
                    "last_seen_time".into(),
                    serde_json::json!(status.last_seen_time),
                );
            }
            if status.last_try_time != 0 {
                entry.insert(
                    "last_try_time".into(),
                    serde_json::json!(status.last_try_time),
                );
            }
            if let Some(health) = &status.health_ping {
                let mut measurement = serde_json::Map::new();
                for (key, value) in [
                    ("all", health.all),
                    ("fail", health.fail),
                    ("deviation", health.deviation_ns),
                    ("average", health.average_ns),
                    ("max", health.max_ns),
                    ("min", health.min_ns),
                ] {
                    if value != 0 {
                        measurement.insert(key.into(), serde_json::json!(value));
                    }
                }
                entry.insert("health_ping".into(), serde_json::Value::Object(measurement));
            }
            resp.insert(
                status.outbound_tag.clone(),
                serde_json::Value::Object(entry),
            );
        }
        serde_json::to_value(resp).unwrap_or(serde_json::Value::Null)
    }
}

impl Feature for MetricsHandler {
    fn feature_type(&self) -> &'static str {
        TYPE_METRICS
    }
    fn start(&self) -> Result<()> {
        // Instance drives the async start() above (it must register
        // the outbound); the sync feature hook is a no-op.
        Ok(())
    }
    fn close(&self) -> Result<()> {
        MetricsHandler::close(self)
    }
}

/// Go expvar memstats is runtime.MemStats JSON. Rust has no Go heap;
/// report process RSS (Linux /proc) as Sys and leave the Go heap
/// counters at zero rather than inventing numbers.
fn memstats_json() -> serde_json::Value {
    let sys = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .trim()
                    .strip_suffix("kB")?
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
        })
        .map(|kb| kb * 1024)
        .unwrap_or(0);
    serde_json::json!({
        "Alloc": 0,
        "TotalAlloc": 0,
        "Sys": sys,
        "Lookups": 0,
        "Mallocs": 0,
        "Frees": 0,
        "HeapAlloc": 0,
        "HeapSys": 0,
        "HeapIdle": 0,
        "HeapInuse": 0,
        "HeapReleased": 0,
        "HeapObjects": 0,
        "StackInuse": 0,
        "StackSys": 0,
        "MSpanInuse": 0,
        "MSpanSys": 0,
        "MCacheInuse": 0,
        "MCacheSys": 0,
        "BuckHashSys": 0,
        "GCSys": 0,
        "OtherSys": 0,
        "NextGC": 0,
        "LastGC": 0,
        "PauseTotalNs": 0,
        "NumGC": 0,
        "NumForcedGC": 0,
        "GCCPUFraction": 0,
        "EnableGC": true,
        "DebugGC": false,
    })
}

const PPROF_INDEX: &str = "<html>\n<head>\n<title>/debug/pprof/</title>\n<style>\n\
.profile-name{\n\tdisplay:inline-block;\n\twidth:6rem;\n}\n</style>\n</head>\n<body>\n\
/debug/pprof/\n<br>\n<p>Set debug=1 as a query parameter to export in legacy text format</p>\n<br>\n\
Types of profiles available:\n<table>\n<thead><td>Count</td><td>Profile</td></thead>\n\
<tr><td>0</td><td><a href='allocs?debug=1'>allocs</a></td></tr>\n\
<tr><td>0</td><td><a href='block?debug=1'>block</a></td></tr>\n\
<tr><td>0</td><td><a href='goroutine?debug=1'>goroutine</a></td></tr>\n\
<tr><td>0</td><td><a href='heap?debug=1'>heap</a></td></tr>\n\
<tr><td>0</td><td><a href='mutex?debug=1'>mutex</a></td></tr>\n\
<tr><td>0</td><td><a href='threadcreate?debug=1'>threadcreate</a></td></tr>\n\
</table>\n<a href=\"goroutine?debug=2\">full goroutine stack dump</a>\n<br>\n\
<p>xray-rs: Go runtime profiles have no exact Rust equivalent; \
counts and bodies are placeholders, see app/metrics/metrics.go counterpart notes.</p>\n\
</body>\n</html>\n";

struct HttpRequest {
    method: String,
    target: String,
}

async fn read_request(stream: &mut crate::common::net::BoxStream) -> Option<HttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    // Drain a request body (pprof symbol POST) so the response is not
    // racing unread bytes on close, like Go's http.Server.
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut remaining = content_length.saturating_sub(buf.len() - header_end);
    while remaining > 0 {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => remaining = remaining.saturating_sub(n),
        }
    }
    Some(HttpRequest { method, target })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then_some(value)
    })
}

fn respond(status: u16, content_type: &str, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Status",
    };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn redirect(location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: {location}\r\n\
         Content-Type: text/html; charset=utf-8\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}
