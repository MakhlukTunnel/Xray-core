//! Counterpart of Go app/metrics/metrics_test.go: restart in the same
//! process, multiple instances in the same process, and listen-only
//! without a tag registering no outbound. Plus the /debug/vars shape
//! and pprof endpoint surface the Go handler serves.

use super::config::Config;
use super::metrics::MetricsHandler;
use crate::app::proxyman::DefaultOutboundManager;
use crate::app::stats::StatsManager;
use crate::core::Instance;
use crate::features::outbound::OutboundManager;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn start_metrics_instance() -> Arc<Instance> {
    let config = serde_json::from_value(serde_json::json!({
        "stats": {},
        "metrics": {"tag": "metrics_out"},
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }))
    .unwrap();
    Arc::new(Instance::new(config).unwrap())
}

async fn read_vars(handler: &MetricsHandler) -> serde_json::Value {
    let response = handler.http_response("GET", "/debug/vars");
    let text = String::from_utf8(response).unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("Content-Type: application/json; charset=utf-8"));
    let body = text.split("\r\n\r\n").nth(1).unwrap();
    let payload: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(payload.get("stats").is_some(), "missing stats: {payload}");
    assert!(
        payload.get("observatory").is_some(),
        "missing observatory: {payload}"
    );
    payload
}

#[tokio::test]
async fn metrics_can_restart_in_same_process() {
    for _ in 0..2 {
        let server = start_metrics_instance();
        server.start().await.unwrap();
        let handler = server.metrics.clone().expect("metrics handler");
        read_vars(&handler).await;
        let pprof = handler.http_response("GET", "/debug/pprof/goroutine?debug=1");
        let pprof = String::from_utf8(pprof).unwrap();
        assert!(pprof.starts_with("HTTP/1.1 200"), "{pprof}");
        assert!(pprof.contains("goroutine profile: total"), "{pprof}");
        assert!(
            server
                .outbound_manager
                .get_handler("metrics_out")
                .await
                .is_some()
        );
        server.close().unwrap();
        assert!(
            server
                .outbound_manager
                .get_handler("metrics_out")
                .await
                .is_none(),
            "close removes the metrics outbound"
        );
    }
}

#[tokio::test]
async fn metrics_can_run_multiple_instances_in_same_process() {
    let server1 = start_metrics_instance();
    server1.start().await.unwrap();
    let server2 = start_metrics_instance();
    server2.start().await.unwrap();
    read_vars(server1.metrics.as_ref().unwrap()).await;
    read_vars(server2.metrics.as_ref().unwrap()).await;
    server1.close().unwrap();
    server2.close().unwrap();
}

#[tokio::test]
async fn metrics_listen_only_without_tag_does_not_register_outbound() {
    // Go builds this Config directly (proto), bypassing infra/conf's
    // "Metrics" default tag.
    let manager = Arc::new(DefaultOutboundManager::new());
    let handler = Arc::new(MetricsHandler::new(
        &Config::new("", "127.0.0.1:0"),
        Arc::new(StatsManager::new()),
        None,
        Some(Arc::downgrade(&manager)),
    ));
    handler.start().await.unwrap();
    let addr = handler.tcp_addr().expect("bound listen address");
    let body = http_get(addr, "/debug/vars").await;
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    assert_eq!(manager.list_handlers().await.len(), 0);
    handler.close().unwrap();
}

#[tokio::test]
async fn metrics_json_listen_only_defaults_tag_like_go_conf() {
    // Go infra/conf/metrics.go defaults an empty JSON tag to
    // "Metrics" for compatibility, so this path does register it.
    let config = serde_json::from_value(serde_json::json!({
        "stats": {},
        "metrics": {"listen": "127.0.0.1:0"},
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }))
    .unwrap();
    let server = Arc::new(Instance::new(config).unwrap());
    server.start().await.unwrap();
    let handler = server.metrics.clone().unwrap();
    assert_eq!(handler.tag, "Metrics");
    let addr = handler.tcp_addr().unwrap();
    assert!(http_get(addr, "/debug/vars").await.contains("\"stats\""));
    assert!(
        server
            .outbound_manager
            .get_handler("Metrics")
            .await
            .is_some()
    );
    server.close().unwrap();
}

#[tokio::test]
async fn metrics_vars_stats_shape_and_outbound_path() {
    let server = start_metrics_instance();
    server.start().await.unwrap();
    for (name, value) in [
        ("inbound>>>socks-in>>>traffic>>>uplink", 123),
        ("inbound>>>socks-in>>>traffic>>>downlink", 456),
        ("user>>>a@example.com>>>traffic>>>downlink", 7),
        ("custom>>>thing>>>traffic>>>uplink", 9),
        ("too>>>short", 1),
    ] {
        server
            .stats_manager
            .register_counter(name)
            .unwrap()
            .add(value);
    }
    let handler = server.metrics.clone().unwrap();
    let payload = read_vars(&handler).await;
    assert_eq!(payload["stats"]["inbound"]["socks-in"]["uplink"], 123);
    assert_eq!(payload["stats"]["inbound"]["socks-in"]["downlink"], 456);
    assert_eq!(payload["stats"]["user"]["a@example.com"]["downlink"], 7);
    assert_eq!(payload["stats"]["custom"]["thing"]["uplink"], 9);
    assert!(payload["stats"].get("too").is_none());
    assert_eq!(payload["stats"]["outbound"], serde_json::json!({}));
    assert!(payload["observatory"].is_null());
    assert!(payload["cmdline"].is_array());
    assert!(payload["memstats"].is_object());

    // The tagged outbound serves the same HTTP handler (Go Dispatch).
    let outbound = server
        .outbound_manager
        .get_handler("metrics_out")
        .await
        .unwrap();
    let session = crate::common::protocol::SessionContext::new(
        "metrics_in",
        crate::common::net::Destination::tcp(
            crate::common::net::Address::Domain("metrics.local".into()),
            80,
        ),
    );
    let mut stream = outbound.connect(&session).await.unwrap();
    stream
        .write_all(b"GET /debug/vars HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("\"socks-in\""), "{response}");
    server.close().unwrap();
}

#[tokio::test]
async fn metrics_pprof_surface_and_errors() {
    let handler = MetricsHandler::new(
        &Config::new("metrics_out", ""),
        Arc::new(StatsManager::new()),
        None,
        None,
    );
    for (target, status) in [
        ("/debug/pprof/", "HTTP/1.1 200"),
        ("/debug/pprof", "HTTP/1.1 301"),
        ("/debug/pprof/cmdline", "HTTP/1.1 200"),
        ("/debug/pprof/symbol", "HTTP/1.1 200"),
        ("/debug/pprof/profile", "HTTP/1.1 200"),
        ("/debug/pprof/trace", "HTTP/1.1 200"),
        ("/debug/pprof/nope", "HTTP/1.1 404"),
        ("/other", "HTTP/1.1 404"),
    ] {
        let response = String::from_utf8(handler.http_response("GET", target)).unwrap();
        assert!(response.starts_with(status), "{target}: {response}");
    }
    let symbol = String::from_utf8(handler.http_response("GET", "/debug/pprof/symbol")).unwrap();
    assert!(symbol.ends_with("num_symbols: 1\n"), "{symbol}");

    // Empty tag and listen fails Start with Go's exact error.
    let empty = Arc::new(MetricsHandler::new(
        &Config::default(),
        Arc::new(StatsManager::new()),
        None,
        None,
    ));
    let error = empty.start().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("metrics must have a tag or listen address"),
        "{error}"
    );

    // Empty JSON metrics object fails the config build (Go conf text).
    let config: crate::infra::conf::Config =
        serde_json::from_value(serde_json::json!({"metrics": {}})).unwrap();
    let error = Instance::new(config).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("Metrics must have a tag or listen address."),
        "{error}"
    );
}

async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test]
async fn metrics_outbound_listener_lifecycle() {
    use super::outbound::{Outbound, OutboundListener};
    use crate::features::outbound::OutboundHandler;
    let listener = Arc::new(OutboundListener::new(2));
    assert!(!listener.is_closed());
    let outbound = Outbound::new("metrics-out", listener.clone());
    assert_eq!(outbound.tag(), "metrics-out");
    outbound.start().await.unwrap();
    let session = crate::common::protocol::SessionContext::new(
        "inbound-tag",
        crate::common::net::Destination::tcp(
            crate::common::net::Address::Domain("metrics.local".into()),
            80,
        ),
    );
    assert!(outbound.connect(&session).await.is_ok());
    assert!(listener.accept().await.is_ok());
    outbound.close().await.unwrap();
    assert!(listener.is_closed());
    assert!(outbound.connect(&session).await.is_err());
    // Accept after close returns instead of hanging (Go "listen closed").
    assert!(listener.accept().await.is_err());
}
