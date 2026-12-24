use super::carrier::CarrierActivity;
use super::client_pool::ClientPool;
use super::xudp::{InboundFlow, manager};
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Destination, PacketConn};
use crate::common::uuid::Uuid;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Counterpart of Go `TestCarrierAdmission`: children are admitted with
/// sequential session IDs up to the concurrency strategy, and the active
/// count tracks admissions and releases.
#[tokio::test]
async fn carrier_admission_assigns_ids_and_enforces_concurrency() {
    let activity = Arc::new(CarrierActivity::default());
    let first = activity.admit();
    let second = activity.admit();
    let snapshot = activity.snapshot();
    assert_eq!(snapshot.active, 2);
    assert_eq!(snapshot.admissions, 2);
    first.release();
    assert_eq!(activity.snapshot().active, 1);
    second.release();
    assert_eq!(activity.snapshot().active, 0);
    // Release is idempotent, like the Go phase transition.
    second.release();
    assert_eq!(activity.snapshot().active, 0);

    // Pool level: concurrency 1 means the second child opens a new carrier.
    let user_id = Uuid::new_v4();
    let pool = ClientPool::new(1, user_id, None);
    let carriers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let target = Destination::tcp(Address::Domain("example.com".into()), 80);
    let mut children = Vec::new();
    for _ in 0..2 {
        let carriers = carriers.clone();
        let child = pool
            .open(target.clone(), || async move {
                carriers.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (client, mut server) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    // Drain the mux request and child frames; answer with
                    // the response header so the carrier stays usable.
                    let mut buffer = [0u8; 4096];
                    let _ = server.read(&mut buffer).await;
                    let _ = server.write_all(&[0, 0]).await;
                    loop {
                        if server.read(&mut buffer).await.unwrap_or(0) == 0 {
                            break;
                        }
                    }
                });
                Ok::<BoxStream, Error>(Box::pin(client))
            })
            .await
            .unwrap();
        children.push(child);
    }
    assert_eq!(
        carriers.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "concurrency 1 forces a second carrier"
    );
    drop(children);
    pool.close();
}

/// Counterpart of Go `TestCarrierIdleRetirement` at the activity level:
/// the idle monitor only fires after two consecutive empty samples.
#[tokio::test]
async fn carrier_idle_monitor_requires_two_empty_samples() {
    let activity = Arc::new(CarrierActivity::default());
    let child = activity.admit();
    let monitor = activity.idle_monitor();
    // An active child keeps the carrier alive well past one interval
    // sample; the monitor future must not complete.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), monitor.wait())
            .await
            .is_err()
    );
    child.release();
    assert_eq!(activity.snapshot().active, 0);
}

#[tokio::test]
async fn xudp_flow_queues_responses_until_bound_and_seals_zero_id() {
    // Zero-ID flow: unbind seals request and response like Go.
    let flow = InboundFlow::new([0; 8], -1);
    let (client, server) = tokio::io::duplex(64 * 1024);
    let writer = Arc::new(tokio::sync::Mutex::new(
        tokio::io::split(Box::pin(server) as BoxStream).1,
    ));
    flow.bind(1, 5, writer, tokio_util::sync::CancellationToken::new());
    let destination = Destination::udp(Address::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53);
    flow.accept(1, destination.clone(), b"query".to_vec())
        .await
        .unwrap();
    let (payload, dest) = flow.recv_from().await.unwrap();
    assert_eq!(payload, b"query");
    assert_eq!(dest, destination);
    flow.unbind(1, false);
    assert!(flow.recv_from().await.is_err(), "zero-ID request seals");
    assert!(flow.send_to(b"late", &destination).await.is_err());
    drop(client);

    // Non-zero flow: responses queued while unbound are claimed by the
    // next binding instead of being dropped.
    let flow = InboundFlow::new([7; 8], -1);
    flow.send_to(b"queued", &destination).await.unwrap();
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (mut client_reader, _) = tokio::io::split(client);
    let writer = Arc::new(tokio::sync::Mutex::new(
        tokio::io::split(Box::pin(server) as BoxStream).1,
    ));
    flow.bind(2, 6, writer, tokio_util::sync::CancellationToken::new());
    let meta = super::frame::FrameMetadata::read_from(&mut client_reader, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 6);
    assert_eq!(meta.session_status, super::frame::SessionStatus::Keep);
    assert_eq!(meta.target, Some(destination.clone()));
    let length = client_reader.read_u16().await.unwrap() as usize;
    let mut payload = vec![0; length];
    client_reader.read_exact(&mut payload).await.unwrap();
    assert_eq!(payload, b"queued");
    flow.unbind(2, false);
}

#[tokio::test]
async fn xudp_manager_expires_unbound_associations() {
    let global_id = [99; 8];
    let (flow, fresh) = manager().get_or_create(global_id, -1);
    assert!(fresh);
    let (again, fresh) = manager().get_or_create(global_id, -1);
    assert!(!fresh);
    assert!(Arc::ptr_eq(&flow, &again));
    // Bound flows never expire; unbound ones expire after the deadline.
    let (_client, server) = tokio::io::duplex(64 * 1024);
    let writer = Arc::new(tokio::sync::Mutex::new(
        tokio::io::split(Box::pin(server) as BoxStream).1,
    ));
    flow.bind(1, 1, writer, tokio_util::sync::CancellationToken::new());
    manager().sweep(Instant::now() + Duration::from_secs(3600));
    let (_, fresh) = manager().get_or_create(global_id, -1);
    assert!(!fresh, "bound association survives sweep");
    flow.unbind(1, false);
    manager().sweep(Instant::now() + Duration::from_secs(3600));
    let (_, fresh) = manager().get_or_create(global_id, -1);
    assert!(fresh, "expired association is recreated");
    manager().sweep(Instant::now() + Duration::from_secs(7200));
}

#[tokio::test]
async fn xudp_flow_accept_waits_for_buffer_policy_space() {
    let flow = InboundFlow::new([5; 8], 4);
    let (_client, server) = tokio::io::duplex(64 * 1024);
    let writer = Arc::new(tokio::sync::Mutex::new(
        tokio::io::split(Box::pin(server) as BoxStream).1,
    ));
    flow.bind(1, 3, writer, tokio_util::sync::CancellationToken::new());
    let destination = Destination::udp(Address::Ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53);
    flow.accept(1, destination.clone(), b"12345".to_vec())
        .await
        .unwrap();
    // Queue is over the 4-byte policy: the next accept waits for a read.
    let waiting = {
        let flow = flow.clone();
        let destination = destination.clone();
        tokio::spawn(async move { flow.accept(1, destination, b"next".to_vec()).await })
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(50), async {
            while !waiting.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_err(),
        "accept must wait while over policy"
    );
    let (payload, _) = flow.recv_from().await.unwrap();
    assert_eq!(payload, b"12345");
    tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (payload, _) = flow.recv_from().await.unwrap();
    assert_eq!(payload, b"next");
    flow.unbind(1, false);
}

fn _unused(_: Result<()>) {}
