use super::client::open;
use super::frame::{FrameMetadata, OPTION_DATA, SessionStatus, write_payload};
use crate::common::net::{Address, BoxStream, Destination};
use crate::common::protocol::RequestCommand;
use crate::common::uuid::Uuid;
use crate::proxy::vless::encoding::{RequestHeader, ResponseHeader};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn single_tcp_child_performs_mux_handshake_and_end_lifecycle() {
    let (client_raw, mut server_raw) = tokio::io::duplex(128 * 1024);
    let user_id = Uuid::new_v4();
    let target = Destination::tcp(Address::Domain("echo.example".into()), 80);
    let server_target = target.clone();
    let server_task = tokio::spawn(async move {
        let request = RequestHeader::decode(&mut server_raw).await.unwrap();
        assert_eq!(request.user_id, user_id);
        assert_eq!(request.command, RequestCommand::Mux);
        ResponseHeader::new().encode(&mut server_raw).await.unwrap();

        let new = FrameMetadata::read_from(&mut server_raw, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(new.session_id, 1);
        assert_eq!(new.session_status, SessionStatus::New);
        assert_eq!(new.target, Some(server_target));
        assert_eq!(new.option, 0);
        let data = FrameMetadata::read_from(&mut server_raw, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data.session_id, 1);
        assert_eq!(data.session_status, SessionStatus::Keep);
        assert_eq!(data.option, OPTION_DATA);
        let length = server_raw.read_u16().await.unwrap() as usize;
        let mut payload = vec![0; length];
        server_raw.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, b"hello");

        let mut response = FrameMetadata::new(1, SessionStatus::Keep);
        response.option = OPTION_DATA;
        let mut wire = Vec::new();
        response.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"world").unwrap();
        server_raw.write_all(&wire).await.unwrap();
        server_raw.flush().await.unwrap();

        let end = FrameMetadata::read_from(&mut server_raw, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(end.session_id, 1);
        assert_eq!(end.session_status, SessionStatus::End);
        assert!(
            tokio::time::timeout(
                Duration::from_secs(2),
                FrameMetadata::read_from(&mut server_raw, false)
            )
            .await
            .expect("single-child carrier must close without an End acknowledgement")
            .unwrap()
            .is_none()
        );
    });

    let mut child: BoxStream = open(Box::pin(client_raw), user_id, target).await.unwrap();
    child.write_all(b"hello").await.unwrap();
    child.flush().await.unwrap();
    let mut response = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), child.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"world");
    child.shutdown().await.unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn fragmented_response_metadata_survives_concurrent_upload() {
    let (physical, mut peer) = tokio::io::duplex(4096);
    let (physical, mut reads) = super::test_util::ObservedStream::new(physical);
    let mut client_reads = reads.clone();
    let user_id = Uuid::new_v4();
    let server = tokio::spawn(async move {
        RequestHeader::decode(&mut peer).await.unwrap();
        ResponseHeader::new().encode(&mut peer).await.unwrap();
        let new = FrameMetadata::read_from(&mut peer, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(new.session_status, SessionStatus::New);
        let mut response = FrameMetadata::new(1, SessionStatus::Keep);
        response.option = OPTION_DATA;
        let mut wire = Vec::new();
        response.write_to(&mut wire, false).unwrap();
        write_payload(&mut wire, b"reply").unwrap();
        peer.write_all(&wire[..1]).await.unwrap();
        // Signal only after the VLESS header and first metadata prefix byte
        // have actually reached the client's reader.
        reads.wait_for(|count| *count >= 3).await.unwrap();
        let uploaded = FrameMetadata::read_from(&mut peer, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(uploaded.session_status, SessionStatus::Keep);
        let mut bytes = vec![0; peer.read_u16().await.unwrap() as usize];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"upload");
        peer.write_all(&wire[1..]).await.unwrap();
    });
    let mut child = open(
        Box::pin(physical),
        user_id,
        Destination::tcp(Address::Domain("echo.example".into()), 80),
    )
    .await
    .unwrap();
    // Wait for the partial response to be consumed before competing with it.
    tokio::time::timeout(
        Duration::from_secs(2),
        client_reads.wait_for(|count| *count >= 3),
    )
    .await
    .unwrap()
    .unwrap();
    child.write_all(b"upload").await.unwrap();
    let mut reply = [0; 5];
    tokio::time::timeout(Duration::from_secs(2), child.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reply");
    server.await.unwrap();
}

#[tokio::test]
async fn single_child_receives_a_payload_prefix_before_the_tail_is_sent() {
    let (physical, mut peer) = tokio::io::duplex(4096);
    let user_id = Uuid::new_v4();
    let release_tail = std::sync::Arc::new(tokio::sync::Notify::new());
    let server = tokio::spawn({
        let release_tail = release_tail.clone();
        async move {
            RequestHeader::decode(&mut peer).await.unwrap();
            ResponseHeader::new().encode(&mut peer).await.unwrap();
            FrameMetadata::read_from(&mut peer, false)
                .await
                .unwrap()
                .unwrap();
            let mut frame = FrameMetadata::new(1, SessionStatus::Keep);
            frame.option = OPTION_DATA;
            let mut wire = Vec::new();
            frame.write_to(&mut wire, false).unwrap();
            wire.extend_from_slice(&10u16.to_be_bytes());
            wire.extend_from_slice(b"first");
            peer.write_all(&wire).await.unwrap();
            release_tail.notified().await;
            peer.write_all(b"later").await.unwrap();
        }
    });
    let mut child = open(
        Box::pin(physical),
        user_id,
        Destination::tcp(Address::Domain("echo.example".into()), 80),
    )
    .await
    .unwrap();
    let mut prefix = [0; 5];
    tokio::time::timeout(Duration::from_secs(2), child.read_exact(&mut prefix))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&prefix, b"first");
    release_tail.notify_one();
    tokio::time::timeout(Duration::from_secs(2), child.read_exact(&mut prefix))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&prefix, b"later");
    server.await.unwrap();
}
