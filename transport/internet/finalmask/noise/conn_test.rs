//! Mirrors Go transport/internet/finalmask/noise/conn_test.go.
use super::config_pb::{Config, Item, Segment, SegmentKind};
use super::conn::{NoiseConn, PacketSink, new_conn_client_with_sink};
use crate::common::errors::Result;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
pub(crate) struct FakePacketConn {
    pub written: Mutex<Vec<Vec<u8>>>,
}

impl FakePacketConn {
    pub fn packets(&self) -> Vec<Vec<u8>> {
        self.written.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl PacketSink for FakePacketConn {
    async fn send_to(&self, payload: &[u8], _addr: SocketAddr) -> Result<usize> {
        self.written.lock().unwrap().push(payload.to_vec());
        Ok(payload.len())
    }
    async fn recv_from(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        Ok((0, "127.0.0.1:0".parse().unwrap()))
    }
}

pub(crate) fn new_conn() -> (NoiseConn, Arc<FakePacketConn>) {
    let raw = Arc::new(FakePacketConn::default());
    let conn = new_conn_client_with_sink(Arc::new(Config::default()), raw.clone()).unwrap();
    (conn, raw)
}

fn segment(kind: SegmentKind) -> Segment {
    Segment {
        kind: kind as i32,
        ..Default::default()
    }
}

#[test]
fn build_segment_bytes() {
    let (c, _) = new_conn();
    let got = c.build_segment(&Segment {
        bytes: vec![0x0d, 0x0a, 0x0d, 0x0a],
        ..segment(SegmentKind::Bytes)
    });
    assert_eq!(got, vec![0x0d, 0x0a, 0x0d, 0x0a]);
}

#[test]
fn build_segment_timestamp() {
    let (c, _) = new_conn();
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let got = c.build_segment(&segment(SegmentKind::Timestamp));
    assert_eq!(got.len(), 4);
    let ts = u32::from_be_bytes(got.try_into().unwrap()) as u64;
    assert!(ts >= before);
    assert!(
        ts <= SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    );
}

#[test]
fn build_segment_counter() {
    let (c, _) = new_conn();
    let first = u32::from_be_bytes(
        c.build_segment(&segment(SegmentKind::Counter))
            .try_into()
            .unwrap(),
    );
    let second = u32::from_be_bytes(
        c.build_segment(&segment(SegmentKind::Counter))
            .try_into()
            .unwrap(),
    );
    assert_eq!(first, 1);
    assert_eq!(second, 2);
}

#[test]
fn build_segment_nonce() {
    let (c, _) = new_conn();
    let a = c.build_segment(&segment(SegmentKind::Nonce));
    let b = c.build_segment(&segment(SegmentKind::Nonce));
    assert_eq!(a.len(), 8);
    assert_eq!(b.len(), 8);
    assert_ne!(a, b);
}

#[test]
fn build_segment_random_sizes() {
    let (c, _) = new_conn();
    for _ in 0..200 {
        let sized = |kind, min, max| Segment {
            min_size: min,
            max_size: max,
            ..segment(kind)
        };
        assert_eq!(
            c.build_segment(&sized(SegmentKind::Random, 24, 24)).len(),
            24
        );
        let n = c.build_segment(&sized(SegmentKind::Random, 20, 32)).len();
        assert!((20..=32).contains(&n));
        for b in c.build_segment(&sized(SegmentKind::RandomAscii, 40, 40)) {
            assert!(b.is_ascii_alphabetic(), "not a letter: {b}");
        }
        for b in c.build_segment(&sized(SegmentKind::RandomDigit, 40, 40)) {
            assert!(b.is_ascii_digit(), "not a digit: {b}");
        }
    }
}

#[test]
fn build_packet_composite() {
    let (c, _) = new_conn();
    let item = Item {
        segments: vec![
            Segment {
                bytes: vec![0x0d, 0x0a, 0x0d, 0x0a],
                ..segment(SegmentKind::Bytes)
            },
            segment(SegmentKind::Timestamp),
            Segment {
                min_size: 24,
                max_size: 24,
                ..segment(SegmentKind::Random)
            },
        ],
        ..Default::default()
    };
    let got = c.build_packet(&item);
    assert_eq!(got.len(), 4 + 4 + 24);
    assert_eq!(&got[..4], &[0x0d, 0x0a, 0x0d, 0x0a]);
}

#[test]
fn build_packet_legacy() {
    let (c, _) = new_conn();
    assert_eq!(
        c.build_packet(&Item {
            packet: vec![1, 2, 3],
            ..Default::default()
        }),
        vec![1, 2, 3]
    );
    assert_eq!(
        c.build_packet(&Item {
            rand_min: 16,
            rand_max: 17,
            ..Default::default()
        })
        .len(),
        16
    );
}

#[tokio::test]
async fn write_to_sends_noise_then_payload() {
    let raw = Arc::new(FakePacketConn::default());
    let config = Arc::new(Config {
        items: vec![
            Item {
                segments: vec![
                    Segment {
                        bytes: vec![0x0d, 0x0a, 0x0d, 0x0a],
                        ..segment(SegmentKind::Bytes)
                    },
                    Segment {
                        min_size: 8,
                        max_size: 8,
                        ..segment(SegmentKind::Random)
                    },
                ],
                ..Default::default()
            },
            Item {
                rand_min: 40,
                rand_max: 41,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let c = new_conn_client_with_sink(config, raw.clone()).unwrap();
    let addr: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    let payload = b"real-handshake";
    c.write_to(payload, addr).await.unwrap();

    let sent = raw.packets();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0].len(), 12);
    assert_eq!(&sent[0][..4], &[0x0d, 0x0a, 0x0d, 0x0a]);
    assert_eq!(sent[1].len(), 40);
    assert_eq!(sent[2], payload);

    // Second write to the same peer sends no noise (reset_max = 0).
    c.write_to(payload, addr).await.unwrap();
    assert_eq!(raw.packets().len(), 4);
}
