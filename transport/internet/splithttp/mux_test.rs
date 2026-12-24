use super::{
    client::DialerClient,
    config::{RangeConfig, XmuxConfig},
    mux::{ClientFactory, XmuxManager},
};
use crate::common::errors::{Error, Result};
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI32, Ordering},
    },
};
#[derive(Default)]
struct Fake {
    closed: AtomicBool,
    closes: AtomicI32,
}
#[async_trait::async_trait]
impl DialerClient for Fake {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    fn close(&self) {
        self.closes.fetch_add(1, Ordering::SeqCst);
    }
    async fn open_stream(
        &self,
        _: &str,
        _: &str,
        _: Option<super::http::Reader>,
        _: bool,
    ) -> Result<(super::http::Reader, Option<SocketAddr>, Option<SocketAddr>)> {
        Err(Error::Closed)
    }
    async fn post_packet(&self, _: &str, _: &str, _: &str, _: Vec<u8>) -> Result<()> {
        Err(Error::Closed)
    }
}
fn factory() -> ClientFactory {
    Arc::new(|| Arc::new(Fake::default()))
}
fn observations() -> serde_json::Value {
    let mut results = serde_json::Map::new();
    for name in ["connections", "reuse", "concurrency", "default"] {
        let mut cfg = XmuxConfig::default();
        match name {
            "connections" => cfg.max_connections = Some(RangeConfig::new(4, 4)),
            "reuse" => cfg.c_max_reuse_times = Some(RangeConfig::new(2, 2)),
            "concurrency" => cfg.max_concurrency = Some(RangeConfig::new(2, 2)),
            _ => {}
        }
        let mut manager = XmuxManager::new(cfg, factory());
        let mut seen = HashSet::new();
        for _ in 0..64 {
            let c = manager.get_client();
            if matches!(name, "concurrency" | "default") {
                c.add_running();
            }
            seen.insert(c.id);
        }
        results.insert(name.into(), serde_json::json!(seen.len()));
    }
    let mut m = XmuxManager::new(
        XmuxConfig {
            max_connections: Some(RangeConfig::new(2, 2)),
            ..Default::default()
        },
        factory(),
    );
    let empty = m.get_existing_client().is_none();
    let c = m.get_client();
    let mut same = true;
    for _ in 0..4 {
        same &= Arc::ptr_eq(&m.get_existing_client().unwrap(), &c);
    }
    results.insert("existing".into(), serde_json::json!([empty, same]));
    let fake = Arc::new(Fake::default());
    let f = fake.clone();
    let mut m = XmuxManager::new(XmuxConfig::default(), Arc::new(move || f.clone()));
    let c = m.get_client();
    c.add_running();
    c.left_requests.store(0, Ordering::SeqCst);
    let replacement = m.get_client();
    let before = fake.closes.load(Ordering::SeqCst);
    let retired = c.not_used.load(Ordering::SeqCst);
    c.done_running();
    let after = fake.closes.load(Ordering::SeqCst);
    results.insert(
        "retire".into(),
        serde_json::json!([!Arc::ptr_eq(&replacement, &c), retired, before, after]),
    );
    let mut m = XmuxManager::new(
        XmuxConfig {
            h_max_reusable_secs: Some(RangeConfig::new(1, 1)),
            ..Default::default()
        },
        factory(),
    );
    let c = m.get_client(); // expiry checked in a separate paused-clock test
    results.insert(
        "expiry".into(),
        serde_json::json!(c.unreusable_at.is_some()),
    );
    serde_json::Value::Object(results)
}
#[test]
fn xmux_upstream_selection_and_retirement() {
    assert_eq!(
        observations(),
        serde_json::json!({"connections":4,"reuse":32,"concurrency":32,"default":1,"existing":[true,true],"retire":[true,true,0,1],"expiry":true})
    );
}
#[tokio::test(start_paused = true)]
async fn xmux_retirement_at_expiry() {
    let mut m = XmuxManager::new(
        XmuxConfig {
            h_max_reusable_secs: Some(RangeConfig::new(1, 1)),
            ..Default::default()
        },
        factory(),
    );
    let c = m.get_client();
    tokio::time::advance(std::time::Duration::from_millis(1001)).await;
    assert!(!Arc::ptr_eq(&m.get_client(), &c));
    assert!(c.not_used.load(Ordering::SeqCst));
}
#[tokio::test]
#[ignore = "requires primary read-only Go XMUX"]
async fn independent_go_xmux_selection_and_retirement() {
    let dir = std::env::temp_dir().join(format!(
        "xray-inc52-mux-{}",
        crate::common::uuid::Uuid::new_v4()
    ));
    std::fs::create_dir(&dir).unwrap();
    let exe = dir.join("peer");
    let output = tokio::process::Command::new("go")
        .args(["build", "-mod=readonly", "-o"])
        .arg(&exe)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/transport/internet/splithttp/testdata/mux.go"
        ))
        .current_dir("/root/Xray-core")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = tokio::process::Command::new(&exe)
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find(|line| line.starts_with('{'))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(observations(), expected);
    eprintln!("Go/Rust XMUX selection and retirement observations matched: {expected}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn xmux_running_lease_releases_on_cancel_and_only_once_on_close() {
    let mut manager = XmuxManager::new(XmuxConfig::default(), factory());
    let slot = manager.get_client();
    let lease = Arc::new(super::mux::RunningLease::new(slot.clone()));
    assert_eq!(slot.running.load(Ordering::SeqCst), 1);
    let task = tokio::spawn(async move {
        let _lease = lease;
        std::future::pending::<()>().await;
    });
    task.abort();
    let _ = task.await;
    assert_eq!(slot.running.load(Ordering::SeqCst), 0);
    let lease = super::mux::RunningLease::new(slot.clone());
    lease.finish();
    lease.finish();
    drop(lease);
    assert_eq!(slot.running.load(Ordering::SeqCst), 0);
}
