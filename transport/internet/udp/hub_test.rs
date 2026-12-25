#![cfg(target_os = "linux")]

use super::*;
use std::time::Duration;
use tokio::time::timeout;

async fn isolated(name: &str) -> bool {
    const MARKER: &str = "XRAY_UDP_HUB_TEST_CHILD";
    if std::env::var(MARKER).as_deref() == Ok(name) {
        return false;
    }
    // Concurrent process creation temporarily inherits CLOEXEC sockets until
    // exec, which invalidates an immediate exclusive rebind assertion. Run
    // this fixture in its own fd table; no bind or payload retries are used.
    let output = timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--include-ignored", "--nocapture"])
            .env(MARKER, name)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    true
}

async fn settle(hub: &Hub) {
    timeout(Duration::from_secs(4), async {
        loop {
            let empty = {
                let socket = hub.socket.socket.lock().unwrap();
                socket2::SockRef::from(socket.as_ref().unwrap())
                    .peek_from(&mut [std::mem::MaybeUninit::uninit(); 1])
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
            };
            if empty {
                // These tests use a current-thread executor. The read task
                // processes a ready packet through delivery before yielding.
                tokio::task::yield_now().await;
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn cache_finished(hub: &Hub) {
    timeout(Duration::from_secs(4), async {
        while !hub.cache.lock().unwrap().closed {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

fn rebind(addr: SocketAddr) -> bool {
    std::net::UdpSocket::bind(addr).is_ok()
}

async fn listen(address: &str, capacity: usize) -> Hub {
    let addr: SocketAddr = address.parse().unwrap();
    Hub::listen_udp(
        &Address::from(addr.ip()),
        Port::new(addr.port()),
        Some(&MemoryStreamConfig {
            socket_settings: Some(super::super::super::sockopt::SocketOptions {
                receive_original_dest_address: true,
                ..Default::default()
            }),
            ..Default::default()
        }),
        &[
            HubOption::Capacity(capacity),
            HubOption::ReceiveOriginalDestination(false),
        ],
    )
    .await
    .unwrap()
}

async fn observe(address: &str, scenario: &str, capacity: usize) -> serde_json::Value {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    let mut hub = listen(address, capacity).await;
    let addr: SocketAddr = address.parse().unwrap();
    let local = hub.local_addr().unwrap();
    let sender = UdpSocket::bind(addr).await.unwrap();
    let mut out = json!({});
    match scenario {
        "buffer" => {
            assert!(hub.receive_original_destination());
            sender.send_to(&[], local).await.unwrap();
            let mut packets = Vec::new();
            for size in [1, 8192, 8193, 65507] {
                let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
                sender.send_to(&data, local).await.unwrap();
                let p = timeout(Duration::from_secs(4), hub.recv())
                    .await
                    .unwrap()
                    .unwrap();
                packets.push(json!({
                    "size":p.payload.len(),
                    "sha256":crate::common::hex::encode(Sha256::digest(p.payload.as_slice())),
                    "source":p.source.to_socket_addr()==Some(sender.local_addr().unwrap()),
                    "target":p.target.to_socket_addr()==Some(local),
                }));
            }
            out["packets"] = json!(packets);
        }
        "full" => {
            for i in 0..capacity {
                sender
                    .send_to(i.to_string().as_bytes(), local)
                    .await
                    .unwrap();
                timeout(Duration::from_secs(4), async {
                    while hub.cache.lock().unwrap().packets.len() != i + 1 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            }
            sender.send_to(b"dropped-one", local).await.unwrap();
            sender.send_to(b"dropped-two", local).await.unwrap();
            settle(&hub).await;
            hub.close();
            cache_finished(&hub).await;
            let mut packets = Vec::new();
            while let Some(p) = hub.recv().await {
                packets.push(String::from_utf8(p.payload.as_slice().to_vec()).unwrap());
            }
            assert_eq!(
                packets,
                (0..capacity).map(|i| i.to_string()).collect::<Vec<_>>()
            );
            out["packets"] = json!(packets);
        }
        "zero" => {
            sender.send_to(b"no-waiter", local).await.unwrap();
            settle(&hub).await;
            {
                let mut cancelled = std::pin::pin!(hub.recv());
                assert!(crate::poll_now!(cancelled.as_mut()).is_pending());
            }
            sender.send_to(b"cancelled-waiter", local).await.unwrap();
            settle(&hub).await;
            {
                let cache = hub.cache.clone();
                let mut cancelled = std::pin::pin!(hub.recv());
                assert!(crate::poll_now!(cancelled.as_mut()).is_pending());
                sender
                    .send_to(b"cancelled-committed-handoff", local)
                    .await
                    .unwrap();
                timeout(Duration::from_secs(4), async {
                    while cache.lock().unwrap().packets.is_empty() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            }
            let mut recv = std::pin::pin!(hub.recv());
            assert!(crate::poll_now!(recv.as_mut()).is_pending());
            sender.send_to(b"handoff", local).await.unwrap();
            let p = timeout(Duration::from_secs(4), recv)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(p.payload.as_slice(), b"handoff");
            out["packet"] = json!(String::from_utf8(p.payload.as_slice().to_vec()).unwrap());
        }
        "read-error" => {
            let dead = std::net::UdpSocket::bind(addr).unwrap();
            let remote = dead.local_addr().unwrap();
            drop(dead);
            {
                let socket = hub.socket.socket.lock().unwrap();
                let socket = socket2::SockRef::from(socket.as_ref().unwrap());
                socket.connect(&remote.into()).unwrap();
                socket.send(b"icmp-read-error").unwrap();
            }
            assert!(
                timeout(Duration::from_secs(4), hub.recv())
                    .await
                    .unwrap()
                    .is_none()
            );
            cache_finished(&hub).await;
            out["portHeldAfterReadError"] = json!(!rebind(local));
        }
        "idle" => {
            settle(&hub).await;
            let dest = Destination::udp(
                Address::from(addr.ip()),
                sender.local_addr().unwrap().port(),
            );
            let n = hub.write_to(b"outbound", &dest).await.unwrap();
            let mut b = [0; 32];
            let (got, source) = timeout(Duration::from_secs(4), sender.recv_from(&mut b))
                .await
                .unwrap()
                .unwrap();
            out["outbound"] = json!(n == 8 && &b[..got] == b"outbound" && source == local);
        }
        _ => panic!("unknown scenario"),
    }
    hub.close();
    hub.close();
    out["rebindImmediately"] = json!(rebind(local));
    out["addrAfterClose"] = json!(hub.local_addr().unwrap() == local);
    assert!(out["rebindImmediately"].as_bool().unwrap());
    out["writeAfterCloseFails"] = json!(
        hub.send_to(b"closed", sender.local_addr().unwrap())
            .await
            .is_err()
    );
    if scenario != "full" && scenario != "read-error" {
        out["cacheClosed"] = json!(
            timeout(Duration::from_secs(4), hub.recv())
                .await
                .unwrap()
                .is_none()
        );
    }
    out
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_hub_queue_buffer_close_and_read_error() {
    if isolated("transport::internet::udp::hub::tests::udp_hub_queue_buffer_close_and_read_error")
        .await
    {
        return;
    }
    for address in ["127.0.0.1:0", "[::1]:0"] {
        for (scenario, capacity) in [
            ("buffer", 256),
            ("full", 1),
            ("full", 2),
            ("full", 256),
            ("zero", 0),
            ("idle", 256),
            ("read-error", 1),
        ] {
            observe(address, scenario, capacity).await;
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires primary read-only Go baseline for UDP Hub behavior"]
async fn independent_go_udp_hub_queue_buffer_close_and_read_error() {
    if isolated("transport::internet::udp::hub::tests::independent_go_udp_hub_queue_buffer_close_and_read_error").await { return; }
    use serde_json::{Value, json};
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    timeout(Duration::from_secs(120),async {
        let dir=std::env::temp_dir().join(format!("xray-inc65-hub-{}",crate::common::uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe=dir.join("peer");
        let build=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"])
            .arg(&exe).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/transport/internet/udp/testdata/hub.go"))
            .current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();
        assert!(build.status.success(),"{}",String::from_utf8_lossy(&build.stderr));
        let mut cases=Vec::new();
        for address in ["127.0.0.1:0","[::1]:0"] {
            for (scenario,capacity) in [("buffer",256),("full",1),("full",2),("full",256),("zero",0),("idle",256),("read-error",1)] {
                cases.push(json!({"Address":address,"Scenario":scenario,"Capacity":capacity}));
            }
        }
        let mut child=tokio::process::Command::new(&exe).stdin(Stdio::piped()).stdout(Stdio::piped())
            .stderr(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&serde_json::to_vec(&cases).unwrap()).await.unwrap();
        let output=child.wait_with_output().await.unwrap();
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        let go:Vec<Value>=serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(go.len(),cases.len());
        for (c,expected) in cases.iter().zip(go) {
            let got=observe(c["Address"].as_str().unwrap(),c["Scenario"].as_str().unwrap(),c["Capacity"].as_u64().unwrap() as usize).await;
            assert_eq!(got,expected,"{c}");
        }
        eprintln!("14 Go/Rust Hub scenarios agree: IPv4/IPv6, 8192-byte buffer, empty packets, full cache 1/2/256, rendezvous/cancel, idle close, ICMP read error, immediate rebind and closed writes");
        std::fs::remove_dir_all(dir).unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn udp_hub_drop_releases_port_before_task_runs() {
    if isolated("transport::internet::udp::hub::tests::udp_hub_drop_releases_port_before_task_runs")
        .await
    {
        return;
    }
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let hub = Hub::bind(address.parse().unwrap()).await.unwrap();
        let addr = hub.local_addr().unwrap();
        drop(hub);
        assert!(rebind(addr));
    }
}
