use super::frame::{FrameMetadata, SessionStatus};
use super::reader::StreamPayload;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn zero_and_maximum_tcp_lengths_leave_the_next_metadata_intact() {
    for length in [0, u16::MAX as usize] {
        let expected = (0..length).map(|index| index as u8).collect::<Vec<_>>();
        let mut wire = (length as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&expected);
        FrameMetadata::new(3, SessionStatus::KeepAlive)
            .write_to(&mut wire, false)
            .unwrap();
        let mut reader = wire.as_slice();
        let mut payload = StreamPayload::read_from(&mut reader).await.unwrap();
        let mut bytes = Vec::new();
        while let Some(chunk) = payload.read_chunk().await.unwrap() {
            assert!(chunk.len() <= 8 * 1024);
            bytes.extend_from_slice(&chunk);
        }
        assert_eq!(bytes, expected);
        let next = FrameMetadata::read_from(&mut reader, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (next.session_id, next.session_status),
            (3, SessionStatus::KeepAlive)
        );
    }
}

#[tokio::test]
async fn prefix_is_delivered_before_a_truncated_payload_reports_eof() {
    let (mut sender, mut reader) = tokio::io::duplex(4096);
    sender.write_all(&[0, 10]).await.unwrap();
    sender.write_all(b"first").await.unwrap();
    let mut payload = StreamPayload::read_from(&mut reader).await.unwrap();
    assert_eq!(payload.read_chunk().await.unwrap().unwrap(), b"first");
    sender.shutdown().await.unwrap();
    let error = payload.read_chunk().await.unwrap_err();
    assert!(
        matches!(error, crate::common::errors::Error::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof)
    );
    let mut partial_length = &[0][..];
    let error = StreamPayload::read_from(&mut partial_length)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(error, crate::common::errors::Error::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof)
    );
}
