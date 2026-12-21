use super::frame::{FrameMetadata, OPTION_DATA, SessionStatus};
use crate::common::net::{Address, Destination, Network};
use crate::common::session::Inbound;

fn tcp_domain(domain: &str, port: u16) -> Destination {
    Destination {
        network: Network::Tcp,
        address: Address::Domain(domain.into()),
        port,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn go_frame_endpoint_fixtures_match_wire_and_preserve_payload() {
    let target = tcp_domain("example.test", 443);
    let source = Destination {
        network: Network::Tcp,
        address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        port: 2053,
    };
    let local = Destination {
        network: Network::Udp,
        address: Address::Ipv6(std::net::Ipv6Addr::LOCALHOST),
        port: 5060,
    };
    let cases = [
        (
            "heartbeat",
            None,
            "0015000701000101bb020c6578616d706c652e74657374",
        ),
        (
            "source-only",
            Some(Inbound {
                source: Some(source.clone()),
                ..Inbound::default()
            }),
            "001d000701000101bb020c6578616d706c652e74657374010805017f000001",
        ),
        (
            "both",
            Some(Inbound {
                source: Some(source),
                local: Some(local),
                ..Inbound::default()
            }),
            "0031000701000101bb020c6578616d706c652e74657374010805017f0000010213c40300000000000000000000000000000001",
        ),
    ];

    for (name, inbound, expected) in cases {
        let mut frame = FrameMetadata::new(7, SessionStatus::New);
        frame.target = Some(target.clone());
        frame.inbound = inbound;
        let mut wire = Vec::new();
        frame.write_to(&mut wire, false).unwrap();
        assert_eq!(hex(&wire), expected, "{name}");

        let mut with_payload = wire.clone();
        with_payload.extend_from_slice(b"payload");
        let (decoded, consumed) = FrameMetadata::unmarshal(&with_payload, true).unwrap();
        assert_eq!(consumed, wire.len(), "{name}");
        assert_eq!(decoded.target, Some(target.clone()), "{name}");
        let decoded_source = decoded
            .inbound
            .as_ref()
            .and_then(|inbound| inbound.source.clone());
        let decoded_local = decoded
            .inbound
            .as_ref()
            .and_then(|inbound| inbound.local.clone());
        assert_eq!(
            decoded_source,
            frame
                .inbound
                .as_ref()
                .and_then(|inbound| inbound.source.clone()),
            "{name}"
        );
        assert_eq!(
            decoded_local,
            frame
                .inbound
                .as_ref()
                .and_then(|inbound| inbound.local.clone()),
            "{name}"
        );
        assert_eq!(&with_payload[consumed..], b"payload", "{name}");
    }
}

#[test]
fn udp_new_and_keep_frames_carry_global_id_and_destination() {
    let target = Destination {
        network: Network::Udp,
        address: Address::Domain("dns.example".into()),
        port: 53,
    };
    let global_id = [0, 1, 2, 3, 4, 5, 6, 7];

    let mut new = FrameMetadata::new(9, SessionStatus::New);
    new.option = OPTION_DATA;
    new.target = Some(target.clone());
    new.global_id = global_id;
    let mut new_wire = Vec::new();
    new.write_to(&mut new_wire, true).unwrap();
    assert_eq!(
        hex(&new_wire),
        "001c00090101020035020b646e732e6578616d706c650001020304050607"
    );
    let (decoded_new, new_len) = FrameMetadata::unmarshal(&new_wire, false).unwrap();
    assert_eq!(new_len, new_wire.len());
    assert_eq!(decoded_new.target, Some(target.clone()));
    assert_eq!(decoded_new.global_id, global_id);

    let mut keep = FrameMetadata::new(9, SessionStatus::Keep);
    keep.target = Some(target.clone());
    let mut keep_wire = Vec::new();
    keep.write_to(&mut keep_wire, true).unwrap();
    assert_eq!(
        hex(&keep_wire),
        "001400090200020035020b646e732e6578616d706c65"
    );
    let (decoded_keep, keep_len) = FrameMetadata::unmarshal(&keep_wire, false).unwrap();
    assert_eq!(keep_len, keep_wire.len());
    assert_eq!(decoded_keep.target, Some(target));
}

#[test]
fn malformed_metadata_is_rejected_without_reading_past_its_length() {
    assert!(FrameMetadata::unmarshal(&[0], false).is_err());
    assert!(FrameMetadata::unmarshal(&[0, 5, 0, 1, 1], false).is_err());
    assert!(FrameMetadata::unmarshal(&[2, 1, 0, 1], false).is_err());
    assert!(FrameMetadata::unmarshal(&[0, 4, 0, 1, 0xff, 0], false).is_err());
}

#[test]
fn payload_length_prefix_matches_mux_stream_and_packet_framing() {
    let mut wire = Vec::new();
    super::frame::write_payload(&mut wire, b"hello").unwrap();
    assert_eq!(hex(&wire), "000568656c6c6f");

    let mut with_next_frame = wire.clone();
    with_next_frame.extend_from_slice(b"next");
    let (payload, consumed) = super::frame::read_payload(&with_next_frame).unwrap();
    assert_eq!(payload, b"hello");
    assert_eq!(consumed, wire.len());
    assert_eq!(&with_next_frame[consumed..], b"next");

    assert!(super::frame::read_payload(&[0]).is_err());
    assert!(super::frame::read_payload(&[0, 5, b'h']).is_err());
    assert!(super::frame::write_payload(&mut Vec::new(), &vec![0; u16::MAX as usize + 1]).is_err());
}

#[tokio::test]
async fn streaming_metadata_reader_preserves_payload_and_clean_boundary_eof() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let frame = FrameMetadata::new(31, SessionStatus::KeepAlive);
    let mut wire = Vec::new();
    frame.write_to(&mut wire, false).unwrap();
    wire.extend_from_slice(b"payload-after-metadata");
    let (mut reader, mut writer) = tokio::io::duplex(4096);
    writer.write_all(&wire).await.unwrap();
    writer.shutdown().await.unwrap();

    let decoded = FrameMetadata::read_from(&mut reader, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decoded.session_id, 31);
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"payload-after-metadata");
    assert!(
        FrameMetadata::read_from(&mut reader, false)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn streaming_metadata_reader_rejects_partial_length_prefix() {
    use tokio::io::AsyncWriteExt;

    let (mut reader, mut writer) = tokio::io::duplex(16);
    writer.write_all(&[0]).await.unwrap();
    writer.shutdown().await.unwrap();
    assert!(FrameMetadata::read_from(&mut reader, false).await.is_err());
}
