use super::client_pool::ClientPool;
use super::connection::{ResponseReader, open_link};
use super::frame::{FrameMetadata, OPTION_DATA, SessionStatus};
use super::server::{ChildDispatch, ChildRelay, PacketDispatch, serve_with_packet};
use super::writer::{Offer, SessionWriter, end_frame};
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxPacketConn, BoxStream, Destination};
use crate::common::protocol::SessionContext;
use crate::common::uuid::Uuid;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// Counterpart of Go `TestReaderWriter`: three sessions share one pipe,
/// frames are decoded in wire order with their payloads.
#[tokio::test]
async fn reader_writer_sessions_share_one_carrier() {
    let (mut reader, mut writer) = tokio::io::duplex(64 * 1024);
    let dest = Destination::tcp(Address::Domain("example.com".into()), 80);
    let dest2 = Destination::tcp(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), 443);
    let dest3 = Destination::tcp(Address::Ipv6(std::net::Ipv6Addr::LOCALHOST), 18374);
    let mut s1 = SessionWriter::new(1, dest.clone());
    let mut s2 = SessionWriter::new(2, dest2.clone());
    let mut s3 = SessionWriter::new(3, dest3.clone());

    let write_payload = |session: &mut SessionWriter, payload: &[u8]| {
        let mut offers = if payload.is_empty() {
            VecDeque::new()
        } else {
            VecDeque::from([Offer::stream(payload.to_vec())])
        };
        session.encode_batch(&mut offers).unwrap()
    };

    let mut wire = Vec::new();
    wire.extend(write_payload(&mut s1, b"abcd"));
    wire.extend(write_payload(&mut s2, b""));
    wire.extend(write_payload(&mut s1, b"efgh"));
    wire.extend(write_payload(&mut s3, b"x"));
    wire.extend(end_frame(1, false));
    wire.extend(end_frame(3, false));
    wire.extend(write_payload(&mut s2, b"y"));
    wire.extend(end_frame(2, false));
    writer.write_all(&wire).await.unwrap();
    writer.shutdown().await.unwrap();

    let expected: [(u16, SessionStatus, Option<Destination>, u8, Option<&[u8]>); 9] = [
        (
            1,
            SessionStatus::New,
            Some(dest),
            OPTION_DATA,
            Some(b"abcd"),
        ),
        (2, SessionStatus::New, Some(dest2), 0, None),
        (1, SessionStatus::Keep, None, OPTION_DATA, Some(b"efgh")),
        (3, SessionStatus::New, Some(dest3), OPTION_DATA, Some(b"x")),
        (1, SessionStatus::End, None, 0, None),
        (3, SessionStatus::End, None, 0, None),
        (2, SessionStatus::Keep, None, OPTION_DATA, Some(b"y")),
        (2, SessionStatus::End, None, 0, None),
        // placeholder replaced below by EOF assertion
        (0, SessionStatus::End, None, 0, None),
    ];
    for (id, status, target, option, payload) in &expected[..8] {
        let meta = FrameMetadata::read_from(&mut reader, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.session_id, *id);
        assert_eq!(meta.session_status, *status);
        assert_eq!(meta.target, *target);
        assert_eq!(meta.option, *option);
        if let Some(payload) = payload {
            let length = reader.read_u16().await.unwrap() as usize;
            let mut data = vec![0; length];
            reader.read_exact(&mut data).await.unwrap();
            assert_eq!(data, *payload);
        }
    }
    assert!(
        FrameMetadata::read_from(&mut reader, false)
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn writer_batches_stream_chunks_and_udp_packets_like_go() {
    // Stream: one offer larger than 8 KiB splits, at most four frames.
    let mut session = SessionWriter::new(
        7,
        Destination::tcp(Address::Domain("example.com".into()), 80),
    );
    let mut offers = VecDeque::from([Offer::stream(vec![b'a'; 8 * 1024 * 5])]);
    let wire = session.encode_batch(&mut offers).unwrap();
    assert_eq!(
        offers
            .front()
            .map(|offer| offer.payload.len() - offer.offset),
        Some(8 * 1024)
    );
    let mut rest = wire.as_slice();
    for index in 0..4 {
        let (meta, consumed) = FrameMetadata::unmarshal(rest, false).unwrap();
        assert_eq!(
            meta.session_status,
            if index == 0 {
                SessionStatus::New
            } else {
                SessionStatus::Keep
            }
        );
        rest = &rest[consumed..];
        let (payload, consumed) = super::frame::read_payload(rest).unwrap();
        assert_eq!(payload.len(), 8 * 1024);
        rest = &rest[consumed..];
    }
    assert!(rest.is_empty());

    // UDP: New carries target + GlobalID, Keep carries per-packet dest.
    let target = Destination::udp(Address::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53);
    let other = Destination::udp(Address::Ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53);
    let global_id = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut session = SessionWriter::new(9, target.clone()).with_global_id(global_id);
    let mut offers = VecDeque::from([
        Offer::packet(target.clone(), b"first".to_vec()),
        Offer::packet(other.clone(), b"second".to_vec()),
    ]);
    let wire = session.encode_batch(&mut offers).unwrap();
    assert!(offers.is_empty());
    let (meta, consumed) = FrameMetadata::unmarshal(&wire, false).unwrap();
    assert_eq!(meta.session_status, SessionStatus::New);
    assert_eq!(meta.target, Some(target));
    assert_eq!(meta.global_id, global_id);
    let (payload, consumed2) = super::frame::read_payload(&wire[consumed..]).unwrap();
    assert_eq!(payload, b"first");
    let rest = &wire[consumed + consumed2..];
    let (meta, consumed) = FrameMetadata::unmarshal(rest, false).unwrap();
    assert_eq!(meta.session_status, SessionStatus::Keep);
    assert_eq!(meta.target, Some(other));
    let (payload, _) = super::frame::read_payload(&rest[consumed..]).unwrap();
    assert_eq!(payload, b"second");
}

#[tokio::test]
async fn response_reader_opens_lazily_and_interrupt_is_terminal() {
    let opened = Arc::new(AtomicUsize::new(0));
    let counter = opened.clone();
    let interrupt = CancellationToken::new();
    let activity = Arc::new(AtomicUsize::new(0));
    let activity_counter = activity.clone();
    let mut reader = ResponseReader::new(
        move || async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok::<_, Error>(tokio::io::duplex(64).0)
        },
        interrupt.clone(),
    )
    .with_activity(Arc::new(move || {
        activity_counter.fetch_add(1, Ordering::SeqCst);
    }));
    assert_eq!(opened.load(Ordering::SeqCst), 0, "open is lazy");
    interrupt.cancel();
    let mut buffer = [0u8; 4];
    let error = reader.read(&mut buffer).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    assert_eq!(opened.load(Ordering::SeqCst), 0, "interrupt precedes open");
    // Terminal state is sticky.
    assert!(reader.read(&mut buffer).await.is_err());

    // open_link rejects a pre-cancelled interrupt like Go.
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let (reader_half, writer_half) = tokio::io::split(tokio::io::duplex(64).0);
    let result = open_link(writer_half, cancelled, None, move || async move {
        Ok::<_, Error>(reader_half)
    });
    assert!(result.is_err());
    assert_eq!(activity.load(Ordering::SeqCst), 0);
}

/// End-to-end XUDP over one carrier: client pool child <-> server worker
/// with a packet echo dispatch, per-packet destinations preserved.
#[tokio::test]
async fn xudp_child_echoes_packets_with_destinations() {
    let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
    let user_id = Uuid::new_v4();
    let template = SessionContext::new(
        "vless-in",
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    );
    let stream_dispatch: ChildDispatch =
        Arc::new(|_, _| Box::pin(async { Err(Error::Protocol("no TCP child expected".into())) }));
    let packet_dispatch: PacketDispatch = Arc::new(|flow: BoxPacketConn, _session| {
        let relay: ChildRelay = Box::pin(async move {
            loop {
                let (payload, destination) = flow.recv_from().await?;
                flow.send_to(&payload, &destination).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), Error>(())
        });
        Box::pin(async move { Ok(relay) })
    });
    // Server side: decode the mux request, answer, then serve the carrier.
    let server = tokio::spawn(async move {
        let mut server_raw = server_raw;
        let request = crate::proxy::vless::encoding::RequestHeader::decode(&mut server_raw)
            .await
            .unwrap();
        assert_eq!(request.user_id, user_id);
        crate::proxy::vless::encoding::ResponseHeader::new()
            .encode(&mut server_raw)
            .await
            .unwrap();
        serve_with_packet(
            Box::pin(server_raw),
            template,
            stream_dispatch,
            packet_dispatch,
        )
        .await
    });

    let pool = ClientPool::new(4, user_id, None);
    let target = Destination::udp(Address::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53);
    let child = pool
        .open_udp(target.clone(), [9; 8], || async {
            Ok::<BoxStream, Error>(Box::pin(client_raw))
        })
        .await
        .unwrap();
    child.send(b"ping-one").await.unwrap();
    let (payload, source) = tokio::time::timeout(Duration::from_secs(2), child.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"ping-one");
    assert_eq!(source, target);

    let other = Destination::udp(Address::Domain("dns.example".into()), 5353);
    child.send_to(b"ping-two", &other).await.unwrap();
    let (payload, source) = tokio::time::timeout(Duration::from_secs(2), child.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"ping-two");
    assert_eq!(source, other);

    child.close();
    pool.close();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn xudp_global_id_rebinds_across_carriers_without_redispatch() {
    let dispatches = Arc::new(AtomicUsize::new(0));
    let make_dispatch = |dispatches: Arc<AtomicUsize>| -> (ChildDispatch, PacketDispatch) {
        let stream_dispatch: ChildDispatch = Arc::new(|_, _| {
            Box::pin(async { Err(Error::Protocol("no TCP child expected".into())) })
        });
        let packet_dispatch: PacketDispatch = Arc::new(move |flow: BoxPacketConn, _session| {
            dispatches.fetch_add(1, Ordering::SeqCst);
            let relay: ChildRelay = Box::pin(async move {
                loop {
                    let (payload, destination) = flow.recv_from().await?;
                    flow.send_to(&payload, &destination).await?;
                }
                #[allow(unreachable_code)]
                Ok::<(), Error>(())
            });
            Box::pin(async move { Ok(relay) })
        });
        (stream_dispatch, packet_dispatch)
    };
    let template = || {
        SessionContext::new(
            "vless-in",
            Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
        )
    };
    let user_id = Uuid::new_v4();
    let global_id = [42; 8];
    let target = Destination::udp(Address::Ipv4(std::net::Ipv4Addr::new(9, 9, 9, 9)), 53);

    // First carrier: one echo, then the carrier dies.
    let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
    let (sd, pd) = make_dispatch(dispatches.clone());
    let server = tokio::spawn(async move {
        let mut server_raw = server_raw;
        crate::proxy::vless::encoding::RequestHeader::decode(&mut server_raw)
            .await
            .unwrap();
        crate::proxy::vless::encoding::ResponseHeader::new()
            .encode(&mut server_raw)
            .await
            .unwrap();
        serve_with_packet(Box::pin(server_raw), template(), sd, pd).await
    });
    let pool = ClientPool::new(4, user_id, None);
    let child = pool
        .open_udp(target.clone(), global_id, || async {
            Ok::<BoxStream, Error>(Box::pin(client_raw))
        })
        .await
        .unwrap();
    child.send(b"first").await.unwrap();
    let (payload, _) = tokio::time::timeout(Duration::from_secs(2), child.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"first");
    drop(child);
    pool.close();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    // Let the unbind land before rebinding.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Second carrier, same GlobalID: same association, no new dispatch.
    let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
    let (sd, pd) = make_dispatch(dispatches.clone());
    let server = tokio::spawn(async move {
        let mut server_raw = server_raw;
        crate::proxy::vless::encoding::RequestHeader::decode(&mut server_raw)
            .await
            .unwrap();
        crate::proxy::vless::encoding::ResponseHeader::new()
            .encode(&mut server_raw)
            .await
            .unwrap();
        serve_with_packet(Box::pin(server_raw), template(), sd, pd).await
    });
    let pool = ClientPool::new(4, user_id, None);
    let child = pool
        .open_udp(target.clone(), global_id, || async {
            Ok::<BoxStream, Error>(Box::pin(client_raw))
        })
        .await
        .unwrap();
    child.send(b"second").await.unwrap();
    let (payload, source) = tokio::time::timeout(Duration::from_secs(2), child.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"second");
    assert_eq!(source, target);
    assert_eq!(
        dispatches.load(Ordering::SeqCst),
        1,
        "rebound association must not redispatch"
    );
    child.close();
    pool.close();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    // Clean the registry entry for other tests.
    super::xudp::manager().sweep(std::time::Instant::now() + Duration::from_secs(3600));
}

fn _unused(_: Result<()>) {}
