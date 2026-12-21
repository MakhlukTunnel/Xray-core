use super::frame::{FrameMetadata, OPTION_DATA, SessionStatus, write_payload};
use super::server::{ChildDispatch, ChildRelay, read_metadata, read_payload, serve};
use crate::common::net::{Address, BoxStream, Destination};
use crate::common::protocol::SessionContext;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Most worker scenarios admit immediately and exercise the accepted relay.
fn accepted_dispatch<F, Fut>(dispatch: F) -> ChildDispatch
where
    F: Fn(BoxStream, SessionContext) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = crate::common::errors::Result<()>> + Send + 'static,
{
    Arc::new(move |stream, session| {
        let relay: ChildRelay = Box::pin(dispatch(stream, session));
        Box::pin(async move { Ok(relay) })
    })
}

#[tokio::test]
async fn peer_end_stops_a_child_without_echoing_an_end_frame() {
    let (client, server) = tokio::io::duplex(128 * 1024);
    let template = SessionContext::new(
        "vless-in",
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    );
    let dispatch: ChildDispatch = accepted_dispatch(|stream, _session| {
        Box::pin(async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            tokio::io::copy(&mut reader, &mut writer).await?;
            Ok(())
        })
    });
    let server_task = tokio::spawn(serve(Box::pin(server), template, dispatch));
    let mut client: BoxStream = Box::pin(client);

    let mut new = FrameMetadata::new(17, SessionStatus::New);
    new.option = OPTION_DATA;
    new.target = Some(Destination::tcp(Address::Domain("echo.example".into()), 80));
    let mut request = Vec::new();
    new.write_to(&mut request, false).unwrap();
    write_payload(&mut request, b"hello").unwrap();
    client.write_all(&request).await.unwrap();

    let response = read_metadata(&mut client).await.unwrap().unwrap();
    assert_eq!(response.session_id, 17);
    assert_eq!(response.session_status, SessionStatus::Keep);
    assert_eq!(response.option, OPTION_DATA);
    assert_eq!(read_payload(&mut client).await.unwrap(), b"hello");

    let end = FrameMetadata::new(17, SessionStatus::End);
    let mut end_wire = Vec::new();
    end.write_to(&mut end_wire, false).unwrap();
    client.write_all(&end_wire).await.unwrap();

    // A later child response is a wire barrier. A peer End must not queue
    // another End that could close a reused ID at the other end.
    new.session_id = 18;
    let mut next = Vec::new();
    new.write_to(&mut next, false).unwrap();
    write_payload(&mut next, b"next").unwrap();
    client.write_all(&next).await.unwrap();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        read_metadata(&mut client),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(
        (response.session_id, response.session_status),
        (18, SessionStatus::Keep)
    );
    assert_eq!(read_payload(&mut client).await.unwrap(), b"next");
    drop(client);
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn unsupported_udp_new_does_not_dispatch_as_a_stream() {
    let (client, server) = tokio::io::duplex(4096);
    let template = SessionContext::new(
        "vless-in",
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    );
    let dispatch: ChildDispatch = accepted_dispatch(|_, _| Box::pin(async { Ok(()) }));
    let server_task = tokio::spawn(serve(Box::pin(server), template, dispatch));
    let mut client: BoxStream = Box::pin(client);
    let mut new = FrameMetadata::new(1, SessionStatus::New);
    new.target = Some(Destination::udp(Address::Domain("dns.example".into()), 53));
    let mut wire = Vec::new();
    new.write_to(&mut wire, false).unwrap();
    client.write_all(&wire).await.unwrap();
    assert!(server_task.await.unwrap().is_err());
}

#[tokio::test]
async fn replacement_cancels_old_dispatch_and_cannot_emit_a_stale_end() {
    let (mut client, server) = tokio::io::duplex(128 * 1024);
    let old_started = Arc::new(tokio::sync::Notify::new());
    let old_dropped = Arc::new(tokio::sync::Notify::new());
    let release_old = Arc::new(tokio::sync::Notify::new());
    let dispatch: ChildDispatch = accepted_dispatch({
        let (old_started, old_dropped, release_old) = (
            old_started.clone(),
            old_dropped.clone(),
            release_old.clone(),
        );
        move |mut stream, session| {
            let (old_started, old_dropped, release_old) = (
                old_started.clone(),
                old_dropped.clone(),
                release_old.clone(),
            );
            Box::pin(async move {
                if session.destination.port == 1 {
                    let _dropped = super::test_util::DropSignal(old_dropped);
                    old_started.notify_one();
                    let mut discarded = Vec::new();
                    stream.read_to_end(&mut discarded).await?;
                    release_old.notified().await;
                    stream.write_all(b"stale data").await?;
                } else {
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    tokio::io::copy(&mut reader, &mut writer).await?;
                }
                Ok(())
            })
        }
    });
    let template = SessionContext::new(
        "mux-replace",
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    );
    let server = tokio::spawn(serve(Box::pin(server), template, dispatch));
    let mut frame = FrameMetadata::new(7, SessionStatus::New);
    frame.target = Some(Destination::tcp(Address::Domain("old.example".into()), 1));
    let mut wire = Vec::new();
    frame.write_to(&mut wire, false).unwrap();
    client.write_all(&wire).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), old_started.notified())
        .await
        .unwrap();
    frame.target = Some(Destination::tcp(Address::Domain("new.example".into()), 2));
    frame.option = OPTION_DATA;
    wire.clear();
    frame.write_to(&mut wire, false).unwrap();
    write_payload(&mut wire, b"first").unwrap();
    client.write_all(&wire).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), old_dropped.notified())
        .await
        .expect("replacement must release the old dispatch future");
    release_old.notify_one();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        read_metadata(&mut client),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(
        (response.session_id, response.session_status),
        (7, SessionStatus::Keep)
    );
    assert_eq!(read_payload(&mut client).await.unwrap(), b"first");
    let mut keep = FrameMetadata::new(7, SessionStatus::Keep);
    keep.option = OPTION_DATA;
    wire.clear();
    keep.write_to(&mut wire, false).unwrap();
    write_payload(&mut wire, b"second").unwrap();
    client.write_all(&wire).await.unwrap();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        read_metadata(&mut client),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(
        (response.session_id, response.session_status),
        (7, SessionStatus::Keep)
    );
    assert_eq!(read_payload(&mut client).await.unwrap(), b"second");
    drop(client);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn fragmented_metadata_survives_another_child_finishing() {
    for split in [1, 2, 4, 8] {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (mut client, server) = tokio::io::duplex(4096);
            let (server, mut reads) = super::test_util::ObservedStream::new(server);
            let finish = Arc::new(tokio::sync::Notify::new());
            let dispatch: ChildDispatch = accepted_dispatch({
                let finish = finish.clone();
                move |mut stream, session| {
                    let finish = finish.clone();
                    Box::pin(async move {
                        if session.destination.port == 1 {
                            finish.notified().await;
                        } else {
                            let mut bytes = [0; 5];
                            stream.read_exact(&mut bytes).await?;
                            stream.write_all(&bytes).await?;
                        }
                        Ok(())
                    })
                }
            });
            let template = SessionContext::new(
                "mux-fragment",
                Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
            );
            let server = tokio::spawn(serve(Box::pin(server), template, dispatch));
            let mut first = FrameMetadata::new(1, SessionStatus::New);
            first.target = Some(Destination::tcp(Address::Domain("first.example".into()), 1));
            let mut first_wire = Vec::new();
            first.write_to(&mut first_wire, false).unwrap();
            client.write_all(&first_wire).await.unwrap();
            let mut next = FrameMetadata::new(2, SessionStatus::New);
            next.option = OPTION_DATA;
            next.target = Some(Destination::tcp(Address::Domain("next.example".into()), 2));
            let mut wire = Vec::new();
            next.write_to(&mut wire, false).unwrap();
            write_payload(&mut wire, b"hello").unwrap();
            client.write_all(&wire[..split]).await.unwrap();
            reads
                .wait_for(|count| *count >= first_wire.len() + split)
                .await
                .unwrap();
            finish.notify_one();
            let end = read_metadata(&mut client).await.unwrap().unwrap();
            assert_eq!(
                (end.session_id, end.session_status),
                (1, SessionStatus::End)
            );
            // Allow the completed worker and its registry event to be reaped
            // while the next frame is still incomplete on the carrier.
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            client.write_all(&wire[split..]).await.unwrap();
            let reply = read_metadata(&mut client).await.unwrap().unwrap();
            assert_eq!(
                (reply.session_id, reply.session_status),
                (2, SessionStatus::Keep),
                "metadata split at {split}"
            );
            assert_eq!(read_payload(&mut client).await.unwrap(), b"hello");
            drop(client);
            server.await.unwrap().unwrap();
        })
        .await
        .expect("fragmented metadata must survive child completion");
    }
}

#[tokio::test]
async fn control_data_is_discarded_and_unknown_keep_has_normal_end() {
    let (mut client, server) = tokio::io::duplex(4096);
    let template = SessionContext::new(
        "mux-control",
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    );
    let dispatch: ChildDispatch = accepted_dispatch(|_, _| Box::pin(async { Ok(()) }));
    let server = tokio::spawn(serve(Box::pin(server), template, dispatch));
    let mut wire = Vec::new();
    for status in [
        SessionStatus::End,
        SessionStatus::KeepAlive,
        SessionStatus::Keep,
    ] {
        let mut frame = FrameMetadata::new(44, status);
        frame.option = OPTION_DATA;
        frame.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"discarded control payload").unwrap();
    }
    client.write_all(&wire).await.unwrap();
    let end = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        read_metadata(&mut client),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(
        (end.session_id, end.session_status, end.option),
        (44, SessionStatus::End, 0)
    );
    drop(client);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_payload_prefix_is_forwarded_before_frame_tail() {
    for status in [SessionStatus::New, SessionStatus::Keep] {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (mut client, server) = tokio::io::duplex(4096);
            let dispatch: ChildDispatch = accepted_dispatch(|stream, _| {
                Box::pin(async move {
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    tokio::io::copy(&mut reader, &mut writer).await?;
                    Ok(())
                })
            });
            let template = SessionContext::new(
                "partial-payload",
                Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
            );
            let server = tokio::spawn(serve(Box::pin(server), template, dispatch));
            let mut frame = FrameMetadata::new(1, SessionStatus::New);
            frame.target = Some(Destination::tcp(Address::Domain("echo.example".into()), 80));
            if status == SessionStatus::Keep {
                let mut new = Vec::new();
                frame.write_to(&mut new, false).unwrap();
                client.write_all(&new).await.unwrap();
                frame = FrameMetadata::new(1, SessionStatus::Keep);
            }
            frame.option = OPTION_DATA;
            let mut wire = Vec::new();
            frame.write_to(&mut wire, false).unwrap();
            wire.extend_from_slice(&10u16.to_be_bytes());
            wire.extend_from_slice(b"first");
            client.write_all(&wire).await.unwrap();
            let prefix = read_metadata(&mut client).await.unwrap().unwrap();
            assert_eq!(
                (prefix.session_id, prefix.session_status),
                (1, SessionStatus::Keep)
            );
            assert_eq!(read_payload(&mut client).await.unwrap(), b"first");
            client.write_all(b"later").await.unwrap();
            let tail = read_metadata(&mut client).await.unwrap().unwrap();
            assert_eq!(
                (tail.session_id, tail.session_status),
                (1, SessionStatus::Keep)
            );
            assert_eq!(read_payload(&mut client).await.unwrap(), b"later");
            drop(client);
            server.await.unwrap().unwrap();
        })
        .await
        .expect("TCP prefix must be forwarded before the sender releases the frame tail");
    }
}

#[tokio::test]
async fn local_child_completion_still_sends_end_after_its_last_data() {
    let (mut client, server) = tokio::io::duplex(4096);
    let dispatch: ChildDispatch = accepted_dispatch(|mut stream, _| {
        Box::pin(async move {
            let mut bytes = [0; 5];
            stream.read_exact(&mut bytes).await?;
            stream.write_all(&bytes).await?;
            Ok(())
        })
    });
    let template = SessionContext::new(
        "local-end",
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    );
    let server = tokio::spawn(serve(Box::pin(server), template, dispatch));
    let mut new = FrameMetadata::new(17, SessionStatus::New);
    new.option = OPTION_DATA;
    new.target = Some(Destination::tcp(
        Address::Domain("local.example".into()),
        80,
    ));
    let mut wire = Vec::new();
    new.write_to(&mut wire, false).unwrap();
    write_payload(&mut wire, b"hello").unwrap();
    client.write_all(&wire).await.unwrap();
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        read_metadata(&mut client),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(
        (reply.session_id, reply.session_status, reply.option),
        (17, SessionStatus::Keep, OPTION_DATA)
    );
    assert_eq!(read_payload(&mut client).await.unwrap(), b"hello");
    let end = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        read_metadata(&mut client),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(
        (end.session_id, end.session_status, end.option),
        (17, SessionStatus::End, 0)
    );
    drop(client);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn queued_data_and_end_are_suppressed_after_their_child_is_aborted() {
    for status in [SessionStatus::Keep, SessionStatus::End] {
        let (physical, mut peer) = tokio::io::duplex(4096);
        let physical: BoxStream = Box::pin(physical);
        let (_reader, writer) = tokio::io::split(physical);
        let writer = Arc::new(tokio::sync::Mutex::new(writer));
        let gate = writer.lock().await;
        let stopped = tokio_util::sync::CancellationToken::new();
        let entered = Arc::new(tokio::sync::Notify::new());
        let pending = tokio::spawn({
            let (writer, stopped, entered) = (writer.clone(), stopped.clone(), entered.clone());
            async move {
                let mut frame = FrameMetadata::new(7, status);
                let payload = if status == SessionStatus::Keep {
                    frame.option = OPTION_DATA;
                    Some(b"obsolete".as_slice())
                } else {
                    None
                };
                entered.notify_one();
                super::server::write_child_frame(&writer, &stopped, &stopped, &frame, payload).await
            }
        });
        entered.notified().await;
        // Same gate as abort_child: the old session becomes terminal while
        // its response is queued, before the physical send can own the lock.
        stopped.cancel();
        drop(gate);
        assert!(!pending.await.unwrap().unwrap());
        writer.lock().await.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert!(
            bytes.is_empty(),
            "aborted {status:?} must not reach the reused wire ID"
        );
    }
}

#[tokio::test]
async fn child_closing_during_new_or_keep_data_does_not_close_the_carrier() {
    for status in [SessionStatus::New, SessionStatus::Keep] {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let (mut peer, physical) = tokio::io::duplex(4096);
            let (physical, mut consumed) = super::test_util::ObservedStream::new(physical);
            let dispatch: ChildDispatch = accepted_dispatch(|mut stream, session| {
                Box::pin(async move {
                    if session.destination.port == 1 {
                        let mut first = [0; 1];
                        stream.read_exact(&mut first).await?;
                    } else {
                        let (mut reader, mut writer) = tokio::io::split(stream);
                        tokio::io::copy(&mut reader, &mut writer).await?;
                    }
                    Ok(())
                })
            });
            let template = SessionContext::new(
                "closed-payload",
                Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
            );
            let server = tokio::spawn(serve(Box::pin(physical), template, dispatch));
            let mut new = FrameMetadata::new(7, SessionStatus::New);
            new.target = Some(Destination::tcp(Address::Domain("close.example".into()), 1));
            let mut wire = Vec::new();
            if status == SessionStatus::Keep {
                new.write_to(&mut wire, false).unwrap();
                new = FrameMetadata::new(7, SessionStatus::Keep);
            }
            new.option = OPTION_DATA;
            new.write_to(&mut wire, false).unwrap();
            wire.extend_from_slice(&65_535u16.to_be_bytes());
            wire.push(b'a');
            peer.write_all(&wire).await.unwrap();
            let end = read_metadata(&mut peer).await.unwrap().unwrap();
            assert_eq!(
                (end.session_id, end.session_status, end.option),
                (7, SessionStatus::End, 0)
            );
            // Feed the closed child's frame in separate offers. Wait for actual
            // transport consumption between offers so the payload task can see
            // the closed application stream before the remaining tail arrives.
            for length in [1, 1, 65_532] {
                let before = *consumed.borrow();
                let bytes = vec![0x55; length];
                peer.write_all(&bytes).await.unwrap();
                consumed
                    .wait_for(|count| *count >= before + length)
                    .await
                    .unwrap();
                tokio::task::yield_now().await;
            }
            let mut next = FrameMetadata::new(8, SessionStatus::New);
            next.option = OPTION_DATA;
            next.target = Some(Destination::tcp(Address::Domain("echo.example".into()), 2));
            wire.clear();
            next.write_to(&mut wire, false).unwrap();
            write_payload(&mut wire, b"after closed child").unwrap();
            peer.write_all(&wire).await.unwrap();
            let reply = read_metadata(&mut peer).await.unwrap().unwrap();
            assert_eq!(
                (reply.session_id, reply.session_status, reply.option),
                (8, SessionStatus::Keep, OPTION_DATA)
            );
            assert_eq!(
                read_payload(&mut peer).await.unwrap(),
                b"after closed child"
            );
            drop(peer);
            server.await.unwrap().unwrap();
        })
        .await
        .expect("a locally closed child must discard its DATA tail and preserve the next frame");
    }
}

#[tokio::test]
async fn response_write_failure_terminates_a_carrier_waiting_for_frame_tail() {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct BrokenOutput(tokio::io::DuplexStream, Arc<std::sync::atomic::AtomicUsize>);
    impl AsyncRead for BrokenOutput {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for BrokenOutput {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected carrier write failure",
            )))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testing/interop/vless-multiplex/testdata/xray_failures.json"
    ))
    .unwrap();
    for case in cases
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["case"] == "physical-write")
    {
        let response_data = case["responseData"].as_bool().unwrap();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (mut peer, physical) = tokio::io::duplex(4096);
        let dispatch: ChildDispatch = accepted_dispatch(move |mut stream, _| {
            Box::pin(async move {
                let mut first = [0; 1];
                stream.read_exact(&mut first).await?;
                if response_data {
                    stream.write_all(b"reply").await?;
                }
                Ok(())
            })
        });
        let template = SessionContext::new(
            "broken-writer",
            Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
        );
        let server = tokio::spawn(serve(
            Box::pin(BrokenOutput(physical, attempts.clone())),
            template,
            dispatch,
        ));
        let mut frame = FrameMetadata::new(1, SessionStatus::New);
        frame.option = OPTION_DATA;
        frame.target = Some(Destination::tcp(
            Address::Domain("target.example".into()),
            80,
        ));
        let mut wire = Vec::new();
        frame.write_to(&mut wire, false).unwrap();
        wire.extend_from_slice(&100u16.to_be_bytes());
        wire.push(b'a');
        peer.write_all(&wire).await.unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), server)
            .await
            .expect("DATA or End write failure must interrupt the pending input payload")
            .unwrap();
        let same_cause = matches!(&result, Err(crate::common::errors::Error::Io(error))
            if error.kind() == std::io::ErrorKind::BrokenPipe
                && error.to_string() == "injected carrier write failure");
        assert_eq!(same_cause, case["sameCause"].as_bool().unwrap());
        assert_eq!(result.is_err(), case["carrierClosed"].as_bool().unwrap());
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst) as u64,
            case["attempts"].as_u64().unwrap()
        );
    }
}

#[tokio::test]
async fn closed_payload_destination_drains_to_the_boundary_like_go() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testing/interop/vless-multiplex/testdata/xray_failures.json"
    ))
    .unwrap();
    for case in cases
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["case"] == "closed-child")
    {
        let size = case["size"].as_u64().unwrap() as usize;
        let mut wire = (size as u16).to_be_bytes().to_vec();
        wire.resize(size + 2, 0);
        wire.extend_from_slice(b"next frame");
        let mut reader = wire.as_slice();
        let (sender, receiver) = super::input::channel(0);
        drop(receiver);
        let result = super::server::forward_payload(&mut reader, Some(sender)).await;
        assert_eq!(result.is_err(), case["payloadError"].as_bool().unwrap());
        assert_eq!(reader, case["remaining"].as_str().unwrap().as_bytes());
    }
}

#[tokio::test]
async fn admission_rejection_is_fatal_but_accepted_backend_failure_is_child_local() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testing/interop/vless-multiplex/testdata/xray_failures.json"
    ))
    .unwrap();
    for case in cases
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["case"] == "dispatch-admission" || row["case"] == "accepted-backend")
    {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let reject = case["case"] == "dispatch-admission";
            let (mut peer, physical) = tokio::io::duplex(4096);
            let first_started = Arc::new(tokio::sync::Notify::new());
            let first_dropped = Arc::new(tokio::sync::Notify::new());
            let dispatch: ChildDispatch = Arc::new({
                let first_started = first_started.clone();
                let first_dropped = first_dropped.clone();
                move |mut stream, session| {
                    let first_started = first_started.clone();
                    let first_dropped = first_dropped.clone();
                    Box::pin(async move {
                        if session.destination.port == 2 && reject {
                            return Err(crate::common::errors::Error::Config("injected admission rejection".into()));
                        }
                        let relay: ChildRelay = Box::pin(async move {
                            if session.destination.port == 1 {
                                let _dropped = super::test_util::DropSignal(first_dropped);
                                first_started.notify_one();
                                std::future::pending::<()>().await;
                            } else if session.destination.port == 2 {
                                let mut first = [0; 1];
                                stream.read_exact(&mut first).await?;
                                return Err(crate::common::errors::Error::Io(std::io::Error::new(
                                    std::io::ErrorKind::ConnectionRefused, "backend refused")));
                            } else {
                                let (mut reader, mut writer) = tokio::io::split(stream);
                                tokio::io::copy(&mut reader, &mut writer).await?;
                            }
                            Ok(())
                        });
                        Ok(relay)
                    })
                }
            });
            let template = SessionContext::new("admission", Destination::tcp(Address::Domain("v1.mux.cool".into()), 666));
            let server = tokio::spawn(serve(Box::pin(physical), template, dispatch));
            let mut frame = FrameMetadata::new(1, SessionStatus::New);
            frame.target = Some(Destination::tcp(Address::Domain("first.example".into()), 1));
            let mut wire = Vec::new();
            frame.write_to(&mut wire, false).unwrap();
            peer.write_all(&wire).await.unwrap();
            first_started.notified().await;
            wire.clear();
            frame.session_id = 2;
            frame.option = OPTION_DATA;
            frame.target.as_mut().unwrap().port = 2;
            frame.write_to(&mut wire, false).unwrap();
            wire.extend_from_slice(&100u16.to_be_bytes());
            wire.push(b'a');
            peer.write_all(&wire).await.unwrap();
            if reject {
                let error = server.await.unwrap().unwrap_err();
                assert_eq!(case["carrierClosed"], true);
                let same_cause = matches!(error, crate::common::errors::Error::Config(message) if message == "injected admission rejection");
                assert_eq!(same_cause, case["sameCause"].as_bool().unwrap());
                first_dropped.notified().await;
                let mut response = Vec::new();
                peer.read_to_end(&mut response).await.unwrap();
                assert!(response.is_empty(), "admission rejection must not emit a child End");
            } else {
                let end = read_metadata(&mut peer).await.unwrap().unwrap();
                assert_eq!((end.session_id, end.session_status), (2, SessionStatus::End));
                assert_eq!(end.option as u64, case["endOption"].as_u64().unwrap());
                assert_eq!(server.is_finished(), case["carrierClosed"].as_bool().unwrap());
                assert!(tokio::time::timeout(std::time::Duration::from_millis(20), first_dropped.notified()).await.is_err());
                peer.write_all(&[0; 99]).await.unwrap();
                wire.clear();
                frame.session_id = case["nextChild"].as_u64().unwrap() as u16;
                frame.target.as_mut().unwrap().port = 3;
                frame.write_to(&mut wire, false).unwrap();
                write_payload(&mut wire, b"healthy sibling").unwrap();
                peer.write_all(&wire).await.unwrap();
                let reply = read_metadata(&mut peer).await.unwrap().unwrap();
                assert_eq!((reply.session_id, reply.session_status), (3, SessionStatus::Keep));
                assert_eq!(read_payload(&mut peer).await.unwrap(), b"healthy sibling");
                drop(peer);
                server.await.unwrap().unwrap();
                first_dropped.notified().await;
            }
        }).await.expect("admission and backend failure must have distinct carrier lifetimes");
    }
}

#[tokio::test]
async fn response_shutdown_seals_input_and_sends_normal_end_before_relay_returns() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testing/interop/vless-multiplex/testdata/xray_failures.json"
    ))
    .unwrap();
    let expected = fixture
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case"] == "response-close")
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (mut peer, physical) = tokio::io::duplex(4096);
        let input_ended = Arc::new(tokio::sync::Notify::new());
        let release_old = Arc::new(tokio::sync::Notify::new());
        let old_done = Arc::new(tokio::sync::Notify::new());
        let dispatch = accepted_dispatch({
            let (input_ended, release_old, old_done) =
                (input_ended.clone(), release_old.clone(), old_done.clone());
            move |mut stream, session| {
                let (input_ended, release_old, old_done) =
                    (input_ended.clone(), release_old.clone(), old_done.clone());
                async move {
                    if session.destination.port == 1 {
                        let mut byte = [0; 1];
                        stream.read_exact(&mut byte).await?;
                        stream.write_all(b"last response").await?;
                        stream.shutdown().await?;
                        // Local output close must seal input independently of
                        // carrier metadata progress and this relay's lifetime.
                        let mut remaining = Vec::new();
                        stream.read_to_end(&mut remaining).await?;
                        input_ended.notify_one();
                        release_old.notified().await;
                        let _done = super::test_util::DropSignal(old_done);
                        return Err(crate::common::errors::Error::Io(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "late error after response shutdown",
                        )));
                    }
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    tokio::io::copy(&mut reader, &mut writer).await?;
                    Ok(())
                }
            }
        });
        let template = SessionContext::new(
            "output-close",
            Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
        );
        let server = tokio::spawn(serve(Box::pin(physical), template, dispatch));
        let mut new = FrameMetadata::new(7, SessionStatus::New);
        new.option = OPTION_DATA;
        new.target = Some(Destination::tcp(Address::Domain("old.example".into()), 1));
        let mut wire = Vec::new();
        new.write_to(&mut wire, false).unwrap();
        wire.extend_from_slice(&100u16.to_be_bytes());
        wire.push(b'a');
        peer.write_all(&wire).await.unwrap();
        let data = read_metadata(&mut peer).await.unwrap().unwrap();
        assert_eq!(
            (data.session_id, data.session_status, data.option),
            (7, SessionStatus::Keep, OPTION_DATA)
        );
        assert_eq!(read_payload(&mut peer).await.unwrap(), b"last response");
        let end = read_metadata(&mut peer).await.unwrap().unwrap();
        assert_eq!(
            (end.session_id, end.session_status, end.option),
            (
                7,
                SessionStatus::End,
                expected["endOption"].as_u64().unwrap() as u8
            )
        );
        input_ended.notified().await;
        assert_eq!(
            server.is_finished(),
            expected["carrierClosed"].as_bool().unwrap()
        );
        assert!(expected["inputEOF"].as_bool().unwrap());
        peer.write_all(&[0x55; 99]).await.unwrap();
        wire.clear();
        new.target.as_mut().unwrap().port = 2;
        new.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"reused ID").unwrap();
        peer.write_all(&wire).await.unwrap();
        let reply = read_metadata(&mut peer).await.unwrap().unwrap();
        assert_eq!(
            (reply.session_id, reply.session_status),
            (7, SessionStatus::Keep)
        );
        assert_eq!(read_payload(&mut peer).await.unwrap(), b"reused ID");
        release_old.notify_one();
        old_done.notified().await;
        wire.clear();
        let mut keep = FrameMetadata::new(7, SessionStatus::Keep);
        keep.option = OPTION_DATA;
        keep.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"after late error").unwrap();
        peer.write_all(&wire).await.unwrap();
        let reply = read_metadata(&mut peer).await.unwrap().unwrap();
        assert_eq!(
            (reply.session_id, reply.session_status),
            (7, SessionStatus::Keep)
        );
        assert_eq!(read_payload(&mut peer).await.unwrap(), b"after late error");
        assert!(expected["reusedID"].as_bool().unwrap());
        drop(peer);
        server.await.unwrap().unwrap();
    })
    .await
    .expect("output shutdown must send End before the accepted relay finishes");
}

#[tokio::test(start_paused = true)]
async fn server_idle_timeout_ignores_control_frames_and_partial_metadata() {
    for partial in [false, true] {
        let (mut peer, physical) = tokio::io::duplex(4096);
        let (physical, mut consumed) = super::test_util::ObservedStream::new(physical);
        let dispatch =
            accepted_dispatch(|_, _| async { panic!("control frames must not dispatch a child") });
        let template = SessionContext::new(
            "idle-server",
            Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
        );
        let server = tokio::spawn(serve(Box::pin(physical), template, dispatch));
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        let mut wire = Vec::new();
        FrameMetadata::new(44, SessionStatus::KeepAlive)
            .write_to(&mut wire, false)
            .unwrap();
        let mut unknown = FrameMetadata::new(44, SessionStatus::Keep);
        unknown.option = OPTION_DATA;
        unknown.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"").unwrap();
        peer.write_all(&wire).await.unwrap();
        let end = read_metadata(&mut peer).await.unwrap().unwrap();
        assert_eq!(
            (end.session_id, end.session_status, end.option),
            (44, SessionStatus::End, 0)
        );
        if partial {
            peer.write_all(&[0]).await.unwrap();
            consumed
                .wait_for(|count| *count >= wire.len() + 1)
                .await
                .unwrap();
        }
        tokio::time::advance(std::time::Duration::from_millis(29999)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!server.is_finished());
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            server.is_finished(),
            "empty server carrier must close at its 60-second sample even during partial metadata"
        );
        server.await.unwrap().unwrap();
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn server_idle_counts_local_response_completion_while_payload_and_relay_are_pending() {
    let (mut peer, physical) = tokio::io::duplex(4096);
    let started = Arc::new(tokio::sync::Notify::new());
    let close_response = Arc::new(tokio::sync::Notify::new());
    let input_done = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(tokio::sync::Notify::new());
    let dispatch = accepted_dispatch({
        let (started, close_response, input_done, dropped) = (
            started.clone(),
            close_response.clone(),
            input_done.clone(),
            dropped.clone(),
        );
        move |mut stream, _| {
            let (started, close_response, input_done, dropped) = (
                started.clone(),
                close_response.clone(),
                input_done.clone(),
                dropped.clone(),
            );
            async move {
                let _dropped = super::test_util::DropSignal(dropped);
                stream.read_exact(&mut [0; 1]).await?;
                started.notify_one();
                close_response.notified().await;
                stream.shutdown().await?;
                stream.read_to_end(&mut Vec::new()).await?;
                input_done.notify_one();
                std::future::pending::<crate::common::errors::Result<()>>().await
            }
        }
    });
    let template = SessionContext::new(
        "idle-active",
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    );
    let server = tokio::spawn(serve(Box::pin(physical), template, dispatch));
    let mut frame = FrameMetadata::new(7, SessionStatus::New);
    frame.option = OPTION_DATA;
    frame.target = Some(Destination::tcp(
        Address::Domain("pending.example".into()),
        80,
    ));
    let mut wire = Vec::new();
    frame.write_to(&mut wire, false).unwrap();
    wire.extend_from_slice(&100u16.to_be_bytes());
    wire.push(b'a');
    peer.write_all(&wire).await.unwrap();
    started.notified().await;
    for _ in 0..2 {
        tokio::time::advance(std::time::Duration::from_secs(60)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            !server.is_finished(),
            "active child must survive idle samples despite a withheld payload tail"
        );
    }
    close_response.notify_one();
    let end = read_metadata(&mut peer).await.unwrap().unwrap();
    assert_eq!(
        (end.session_id, end.session_status, end.option),
        (7, SessionStatus::End, 0)
    );
    input_done.notified().await;
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(
        !server.is_finished(),
        "the previous active sample requires one more empty sample"
    );
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(
        server.is_finished(),
        "local completion must make the carrier idle while its old relay is still pending"
    );
    server.await.unwrap().unwrap();
    dropped.notified().await;
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn native_input_policy_blocks_next_frame_until_the_route_claims_queued_bytes() {
    assert_native_input_policy_blocks(Some(0)).await;
}

pub(crate) async fn assert_native_input_policy_blocks(buffer_policy: Option<i32>) {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (mut peer, physical) = tokio::io::duplex(4096);
        let (physical, mut consumed) = super::test_util::ObservedStream::new(physical);
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let sibling = Arc::new(tokio::sync::Notify::new());
        let (drained_tx, mut drained_rx) = tokio::sync::mpsc::unbounded_channel();
        let dispatch = accepted_dispatch({
            let (started, release, sibling) = (started.clone(), release.clone(), sibling.clone());
            move |mut stream, session| {
                let (started, release, sibling, drained_tx) = (
                    started.clone(),
                    release.clone(),
                    sibling.clone(),
                    drained_tx.clone(),
                );
                async move {
                    if session.destination.port == 1 {
                        started.notify_one();
                        release.notified().await;
                        let mut first = [0; 1];
                        stream.read_exact(&mut first).await?;
                        assert_eq!(&first, b"a");
                        // The next admission proves the blocked offer completed
                        // before normal shutdown seals this child's input.
                        sibling.notified().await;
                        stream.shutdown().await?;
                        let mut tail = Vec::new();
                        stream.read_to_end(&mut tail).await?;
                        drained_tx.send(tail).unwrap();
                    } else {
                        sibling.notify_one();
                        let mut data = [0; 7];
                        stream.read_exact(&mut data).await?;
                        stream.write_all(&data).await?;
                    }
                    Ok(())
                }
            }
        });
        let mut template = SessionContext::new(
            "soft-limit",
            Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
        );
        template.buffer_policy = buffer_policy;
        let server = tokio::spawn(serve(Box::pin(physical), template, dispatch));
        let mut wire = Vec::new();
        let mut new = FrameMetadata::new(1, SessionStatus::New);
        new.target = Some(Destination::tcp(
            Address::Domain("pending.example".into()),
            1,
        ));
        new.option = OPTION_DATA;
        new.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"abc").unwrap();
        let mut keep = FrameMetadata::new(1, SessionStatus::Keep);
        keep.option = OPTION_DATA;
        keep.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"def").unwrap();
        let blocked_boundary = wire.len();
        new.session_id = 2;
        new.target.as_mut().unwrap().port = 2;
        new.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"sibling").unwrap();
        peer.write_all(&wire).await.unwrap();
        started.notified().await;
        consumed
            .wait_for(|count| *count >= blocked_boundary)
            .await
            .unwrap();
        assert_eq!(
            *consumed.borrow(),
            blocked_boundary,
            "the second offer must block before the next frame is parsed"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), sibling.notified())
                .await
                .is_err()
        );
        release.notify_one();
        assert_eq!(drained_rx.recv().await.unwrap(), b"bcdef");
        let mut ended = std::collections::HashSet::new();
        let mut reply = Vec::new();
        while ended.len() != 2 {
            let metadata = read_metadata(&mut peer).await.unwrap().unwrap();
            if metadata.option & OPTION_DATA != 0 {
                reply.extend(read_payload(&mut peer).await.unwrap());
            }
            if metadata.session_status == SessionStatus::End {
                assert_eq!(metadata.option, 0);
                ended.insert(metadata.session_id);
            }
        }
        assert_eq!(reply, b"sibling");
        drop(peer);
        server.await.unwrap().unwrap();
    })
    .await
    .expect("soft policy admission must resume after a native input read");
}

#[tokio::test]
async fn tcp_route_write_waits_for_physical_capacity_before_normal_end() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (mut peer, physical) = tokio::io::duplex(128);
        let (physical, mut consumed) = super::test_util::ObservedStream::new(physical);
        let (done, mut written) = tokio::sync::mpsc::unbounded_channel();
        let dispatch = accepted_dispatch(move |mut stream, _| {
            let done = done.clone();
            async move {
                stream.read_exact(&mut [0; 1]).await?;
                stream.write_all(&vec![0xab; 1024]).await?;
                done.send(()).unwrap();
                stream.shutdown().await?;
                Ok(())
            }
        });
        let template = SessionContext::new(
            "physical-capacity",
            Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
        );
        let server = tokio::spawn(serve(Box::pin(physical), template, dispatch));
        let mut frame = FrameMetadata::new(7, SessionStatus::New);
        frame.target = Some(Destination::tcp(
            Address::Domain("reply.example".into()),
            80,
        ));
        frame.option = OPTION_DATA;
        let mut wire = Vec::new();
        frame.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"a").unwrap();
        peer.write_all(&wire).await.unwrap();
        consumed
            .wait_for(|count| *count >= wire.len())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), written.recv())
                .await
                .is_err(),
            "route write must wait for physical capacity"
        );
        let data = read_metadata(&mut peer).await.unwrap().unwrap();
        assert_eq!(
            (data.session_id, data.session_status),
            (7, SessionStatus::Keep)
        );
        assert_eq!(read_payload(&mut peer).await.unwrap(), vec![0xab; 1024]);
        written.recv().await.unwrap();
        let end = read_metadata(&mut peer).await.unwrap().unwrap();
        assert_eq!(
            (end.session_id, end.session_status, end.option),
            (7, SessionStatus::End, 0)
        );
        drop(peer);
        server.await.unwrap().unwrap();
    })
    .await
    .expect("physical response write and terminal must complete after capacity is released");
}

#[tokio::test]
async fn canceling_a_route_write_does_not_truncate_its_admitted_physical_frame() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testing/interop/vless-multiplex/testdata/xray_output.json"
    ))
    .unwrap();
    let expected = cases
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == "local-interrupt")
        .unwrap();
    assert!(expected["completePayload"].as_bool().unwrap());
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (mut peer, physical) = tokio::io::duplex(128);
        let cancel = Arc::new(tokio::sync::Notify::new());
        let canceled = Arc::new(tokio::sync::Notify::new());
        let dispatch=accepted_dispatch({let cancel=cancel.clone(); let canceled=canceled.clone(); move |mut stream,_| {
            let cancel=cancel.clone();
            let canceled=canceled.clone();
            async move {
                stream.read_exact(&mut [0;1]).await?;
                let payload=vec![0xcd;1024];
                tokio::select! {
                    result=stream.write_all(&payload)=>result?,
                    _=cancel.notified()=>{canceled.notify_one(); return Err(crate::common::errors::Error::Protocol("route canceled during output".into()));},
                }
                Ok(())
            }
        }});
        let template=SessionContext::new("cancel-inflight",Destination::tcp(Address::Domain("v1.mux.cool".into()),666));
        let server=tokio::spawn(serve(Box::pin(physical),template,dispatch));
        let mut frame=FrameMetadata::new(7,SessionStatus::New);
        frame.target=Some(Destination::tcp(Address::Domain("reply.example".into()),80));frame.option=OPTION_DATA;
        let mut wire=Vec::new();frame.write_to(&mut wire,false).unwrap();write_payload(&mut wire,b"a").unwrap();peer.write_all(&wire).await.unwrap();
        let metadata=read_metadata(&mut peer).await.unwrap().unwrap();
        assert_eq!((metadata.session_id,metadata.session_status),(7,SessionStatus::Keep));
        assert_eq!(peer.read_u16().await.unwrap(),1024);
        let mut response=vec![0;1024];peer.read_exact(&mut response[..64]).await.unwrap();
        // The physical frame has begun and cannot fit in the 128-byte pipe.
        // Cancel the route while withholding the remaining response capacity.
        cancel.notify_one();
        canceled.notified().await;
        peer.read_exact(&mut response[64..]).await.unwrap();
        assert_eq!(response,vec![0xcd;1024]);
        let end=read_metadata(&mut peer).await.unwrap().unwrap();
        assert_eq!((end.session_id,end.session_status,end.option),(expected["id"].as_u64().unwrap() as u16,SessionStatus::End,expected["option"].as_u64().unwrap() as u8));
        drop(peer);server.await.unwrap().unwrap();
    }).await.expect("an admitted DATA frame must finish before cancellation queues End");
}
