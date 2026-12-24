use super::ClientPool;
use crate::common::net::{Address, BoxStream, Destination};
use crate::common::protocol::RequestCommand;
use crate::common::uuid::Uuid;
use crate::proxy::vless::encoding::{RequestHeader, ResponseHeader};
use crate::proxy::vless::multiplex::frame::{
    FrameMetadata, OPTION_DATA, SessionStatus, write_payload,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn read_payload<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let length = stream.read_u16().await.unwrap() as usize;
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await.unwrap();
    payload
}

async fn write_frame<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    frame: &FrameMetadata,
    payload: Option<&[u8]>,
) {
    let mut wire = Vec::new();
    frame.write_to(&mut wire, false).unwrap();
    if let Some(payload) = payload {
        write_payload(&mut wire, payload).unwrap();
    }
    stream.write_all(&wire).await.unwrap();
}

#[tokio::test]
async fn concurrent_tcp_children_share_a_vless_mux_carrier() {
    let (client_wire, mut server_wire) = tokio::io::duplex(256 * 1024);
    let user_id = Uuid::new_v4();
    let server = tokio::spawn(async move {
        let request = RequestHeader::decode(&mut server_wire).await.unwrap();
        assert_eq!(request.user_id, user_id);
        assert_eq!(request.command, RequestCommand::Mux);
        let mut children = Vec::new();
        for _ in 0..2 {
            let frame = FrameMetadata::read_from(&mut server_wire, false)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame.session_status, SessionStatus::New);
            assert_eq!(frame.option, OPTION_DATA);
            let payload = read_payload(&mut server_wire).await;
            children.push((frame.session_id, frame.target.unwrap(), payload));
        }
        children.sort_by_key(|(id, _, _)| *id);
        assert_eq!(children[0].0, 1);
        assert_eq!(children[1].0, 2);
        assert_eq!(
            children[0].1,
            Destination::tcp(Address::Domain("one.example".into()), 80)
        );
        assert_eq!(
            children[1].1,
            Destination::tcp(Address::Domain("two.example".into()), 443)
        );
        assert_eq!(children[0].2, b"first request");
        assert_eq!(children[1].2, b"second request");

        // The Go inbound flushes its VLESS header with the first child reply.
        ResponseHeader::new()
            .encode(&mut server_wire)
            .await
            .unwrap();
        for (id, _, _) in children {
            let mut response = FrameMetadata::new(id, SessionStatus::Keep);
            response.option = OPTION_DATA;
            write_frame(&mut server_wire, &response, Some(b"reply")).await;
            write_frame(
                &mut server_wire,
                &FrameMetadata::new(id, SessionStatus::End),
                None,
            )
            .await;
        }
    });

    let pool = ClientPool::new(2, user_id, None);
    let first_target = Destination::tcp(Address::Domain("one.example".into()), 80);
    let second_target = Destination::tcp(Address::Domain("two.example".into()), 443);
    let dial_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (first, second) = tokio::join!(
        pool.open(first_target, {
            let dial_count = dial_count.clone();
            move || async move {
                dial_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let stream: BoxStream = Box::pin(client_wire);
                Ok(stream)
            }
        }),
        pool.open(second_target, || async {
            Err(crate::common::errors::Error::Protocol(
                "unexpected second physical dial".into(),
            ))
        }),
    );
    let mut first = first.unwrap();
    let mut second = second.unwrap();
    assert_eq!(dial_count.load(std::sync::atomic::Ordering::SeqCst), 1);

    first.write_all(b"first request").await.unwrap();
    second.write_all(b"second request").await.unwrap();
    let mut first_reply = [0; 5];
    let mut second_reply = [0; 5];
    tokio::time::timeout(Duration::from_secs(3), first.read_exact(&mut first_reply))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), second.read_exact(&mut second_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&first_reply, b"reply");
    assert_eq!(&second_reply, b"reply");

    server.await.unwrap();
    pool.close();
}

#[tokio::test(start_paused = true)]
async fn idle_carrier_closes_after_an_unchanged_empty_sample() {
    let (physical, _peer) = tokio::io::duplex(4096);
    let carrier = super::ClientCarrier::new(Box::pin(physical), 2, 1024);
    tokio::time::advance(super::CARRIER_IDLE_TIMEOUT).await;
    tokio::task::yield_now().await;
    assert!(carrier.closed.load(std::sync::atomic::Ordering::Acquire));
}

#[tokio::test(start_paused = true)]
async fn active_child_survives_idle_samples_and_needs_two_empty_samples_to_close() {
    let (physical, mut peer) = tokio::io::duplex(4096);
    let carrier = super::ClientCarrier::new(Box::pin(physical), 2, 1024);
    let _child = carrier
        .open_child(Destination::tcp(Address::Domain("idle.example".into()), 80))
        .await
        .unwrap()
        .unwrap();
    tokio::task::yield_now().await;
    for _ in 0..3 {
        tokio::time::advance(super::CARRIER_IDLE_TIMEOUT).await;
        tokio::task::yield_now().await;
        assert!(!carrier.closed.load(std::sync::atomic::Ordering::Acquire));
    }
    write_frame(&mut peer, &FrameMetadata::new(1, SessionStatus::End), None).await;
    // Observe registry cleanup and release of the child's concurrency permit.
    for _ in 0..10 {
        if carrier.slots.available_permits() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(carrier.slots.available_permits(), 2);
    tokio::time::advance(super::CARRIER_IDLE_TIMEOUT).await;
    tokio::task::yield_now().await;
    assert!(!carrier.closed.load(std::sync::atomic::Ordering::Acquire));
    tokio::time::advance(super::CARRIER_IDLE_TIMEOUT).await;
    tokio::task::yield_now().await;
    assert!(carrier.closed.load(std::sync::atomic::Ordering::Acquire));
}

#[tokio::test]
async fn idle_timer_does_not_keep_dropped_carrier_alive() {
    let (physical, _peer) = tokio::io::duplex(4096);
    let carrier = super::ClientCarrier::new(Box::pin(physical), 2, 1024);
    let weak = std::sync::Arc::downgrade(&carrier);
    tokio::task::yield_now().await;
    drop(carrier);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn terminal_and_ignored_frame_data_preserve_the_next_child_response() {
    let (mut peer, physical) = tokio::io::duplex(4096);
    let (first_tx, mut first_rx) = tokio::sync::mpsc::channel(4);
    let (second_tx, mut second_rx) = tokio::sync::mpsc::channel(4);
    let sessions = std::sync::Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::from([
        (1, (first_tx, false)),
        (2, (second_tx, false)),
    ])));
    let reader = tokio::spawn(super::read_carrier(physical, sessions));
    for status in [
        SessionStatus::End,
        SessionStatus::KeepAlive,
        SessionStatus::New,
        SessionStatus::Keep,
    ] {
        let mut frame =
            FrameMetadata::new(if status == SessionStatus::End { 1 } else { 99 }, status);
        frame.option = OPTION_DATA;
        frame.target = (status == SessionStatus::New)
            .then(|| Destination::tcp(Address::Domain("ignored.example".into()), 80));
        write_frame(&mut peer, &frame, Some(b"discard me")).await;
    }
    let mut response = FrameMetadata::new(2, SessionStatus::Keep);
    response.option = OPTION_DATA;
    write_frame(&mut peer, &response, Some(b"reply")).await;
    peer.shutdown().await.unwrap();
    reader.await.unwrap().unwrap();
    assert!(matches!(
        first_rx.recv().await,
        Some(super::CarrierEvent::End(false))
    ));
    assert!(
        matches!(second_rx.recv().await, Some(super::CarrierEvent::Payload(bytes)) if bytes == b"reply")
    );
}

#[tokio::test]
async fn tcp_response_prefix_is_delivered_before_frame_tail() {
    let (mut peer, physical) = tokio::io::duplex(4096);
    let (sender, mut receiver) = tokio::sync::mpsc::channel(4);
    let sessions = std::sync::Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::from([
        (1, (sender, false)),
    ])));
    let reader = tokio::spawn(super::read_carrier(physical, sessions));
    let mut frame = FrameMetadata::new(1, SessionStatus::Keep);
    frame.option = OPTION_DATA;
    let mut wire = Vec::new();
    frame.write_to(&mut wire, false).unwrap();
    wire.extend_from_slice(&10u16.to_be_bytes());
    wire.extend_from_slice(b"first");
    peer.write_all(&wire).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
        .await
        .unwrap();
    assert!(matches!(first, Some(super::CarrierEvent::Payload(bytes)) if bytes == b"first"));
    peer.write_all(b"later").await.unwrap();
    let tail = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
        .await
        .unwrap();
    assert!(matches!(tail, Some(super::CarrierEvent::Payload(bytes)) if bytes == b"later"));
    peer.shutdown().await.unwrap();
    reader.await.unwrap().unwrap();
}

#[tokio::test]
async fn closed_child_discards_its_payload_tail_before_the_next_child_frame() {
    let (mut peer, physical) = tokio::io::duplex(4096);
    let (first_sender, mut first_receiver) = tokio::sync::mpsc::channel(4);
    let (next_sender, mut next_receiver) = tokio::sync::mpsc::channel(4);
    let sessions = std::sync::Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::from([
        (1, (first_sender, false)),
        (2, (next_sender, false)),
    ])));
    let reader = tokio::spawn(super::read_carrier(physical, sessions));
    let mut frame = FrameMetadata::new(1, SessionStatus::Keep);
    frame.option = OPTION_DATA;
    let mut wire = Vec::new();
    frame.write_to(&mut wire, false).unwrap();
    wire.extend_from_slice(&10u16.to_be_bytes());
    wire.extend_from_slice(b"first");
    peer.write_all(&wire).await.unwrap();
    let prefix = tokio::time::timeout(Duration::from_secs(2), first_receiver.recv())
        .await
        .unwrap();
    assert!(matches!(prefix, Some(super::CarrierEvent::Payload(bytes)) if bytes == b"first"));
    drop(first_receiver);
    peer.write_all(b"later").await.unwrap();
    let mut next = FrameMetadata::new(2, SessionStatus::Keep);
    next.option = OPTION_DATA;
    write_frame(&mut peer, &next, Some(b"next child")).await;
    let response = tokio::time::timeout(Duration::from_secs(2), next_receiver.recv())
        .await
        .unwrap();
    assert!(
        matches!(response, Some(super::CarrierEvent::Payload(bytes)) if bytes == b"next child")
    );
    peer.shutdown().await.unwrap();
    reader.await.unwrap().unwrap();
}

#[tokio::test]
async fn local_end_releases_the_pool_slot_without_a_peer_acknowledgement() {
    let (physical, mut peer) = tokio::io::duplex(4096);
    let user_id = Uuid::new_v4();
    let pool = ClientPool::new(1, user_id, None);
    let (ended_tx, ended_rx) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        RequestHeader::decode(&mut peer).await.unwrap();
        ResponseHeader::new().encode(&mut peer).await.unwrap();
        let new = FrameMetadata::read_from(&mut peer, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (new.session_id, new.session_status),
            (1, SessionStatus::New)
        );
        if new.option & OPTION_DATA != 0 {
            let _ = read_payload(&mut peer).await;
        }
        let end = FrameMetadata::read_from(&mut peer, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (end.session_id, end.session_status),
            (1, SessionStatus::End)
        );
        ended_tx.send(()).unwrap();
        // Go does not echo the End. It accepts another child on this carrier.
        let next = FrameMetadata::read_from(&mut peer, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (next.session_id, next.session_status),
            (2, SessionStatus::New)
        );
        assert_eq!(read_payload(&mut peer).await, b"second");
        let mut reply = FrameMetadata::new(2, SessionStatus::Keep);
        reply.option = OPTION_DATA;
        write_frame(&mut peer, &reply, Some(b"reply")).await;
    });
    let target = Destination::tcp(Address::Domain("echo.example".into()), 80);
    let mut first = pool
        .open(target.clone(), || async {
            Ok(Box::pin(physical) as BoxStream)
        })
        .await
        .unwrap();
    first.shutdown().await.unwrap();
    ended_rx.await.unwrap();
    let mut eof = [0; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), first.read(&mut eof))
            .await
            .expect("local End must finish the child without a peer ack")
            .unwrap(),
        0
    );
    let mut second = pool
        .open(target, || async {
            Err(crate::common::errors::Error::Protocol(
                "closed child must release the existing carrier slot".into(),
            ))
        })
        .await
        .unwrap();
    second.write_all(b"second").await.unwrap();
    let mut reply = [0; 5];
    tokio::time::timeout(Duration::from_secs(2), second.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reply");
    peer.await.unwrap();
    pool.close();
}
