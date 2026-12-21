//! Counterpart of Go `proxy/hysteria/client_test.go`:
//! UDPReader fragments/destinations, UDPWriter address and
//! fragmentation, over an in-memory datagram fake.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::common::errors::{Error, Result};
use crate::common::net::{Destination, Network};

use super::client::{DatagramConn, UDPReader, UDPWriter};
use super::frag::{UDPMessage, frag_udp_message, parse_udp_message};

#[derive(Default)]
struct FakeConn {
    queue: Mutex<VecDeque<Vec<u8>>>,
    sent: Mutex<Vec<Vec<u8>>>,
    max: Option<usize>,
}

impl FakeConn {
    fn push(&self, msg: &UDPMessage) {
        self.queue.lock().unwrap().push_back(msg.serialize());
    }
}

#[async_trait]
impl DatagramConn for FakeConn {
    fn send_datagram(&self, msg: &[u8]) -> Result<()> {
        if let Some(max) = self.max {
            if msg.len() > max {
                return Err(Error::Message(format!("datagram too large: max {max}")));
            }
        }
        self.sent.lock().unwrap().push(msg.to_vec());
        self.queue.lock().unwrap().push_back(msg.to_vec());
        Ok(())
    }
    fn max_datagram_size(&self) -> Option<usize> {
        self.max
    }
    async fn recv_datagram(&self) -> Result<Vec<u8>> {
        self.queue.lock().unwrap().pop_front().ok_or(Error::Closed)
    }
}

#[tokio::test]
async fn test_udp_reader_fragments() {
    let conn = Arc::new(FakeConn::default());
    let msg = UDPMessage {
        session_id: 0,
        packet_id: 1,
        frag_id: 0,
        frag_count: 1,
        address: "example.com:443".into(),
        data: "0123456789".repeat(20).into_bytes(),
    };
    for frag in frag_udp_message(&msg, 100) {
        conn.push(&frag);
    }
    let reader = UDPReader::new(conn);
    let (data, dest) = reader.read_packet().await.unwrap();
    assert_eq!(dest.net_addr(), "example.com:443");
    assert_eq!(data, msg.data);
}

#[tokio::test]
async fn test_udp_reader_destinations() {
    let conn = Arc::new(FakeConn::default());
    for (addr, data) in [
        ("203.0.113.1:53", "one"),
        ("203.0.113.1:53", "two"),
        ("203.0.113.2:53", "three"),
    ] {
        conn.push(&UDPMessage {
            session_id: 0,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            address: addr.into(),
            data: data.as_bytes().to_vec(),
        });
    }
    let reader = UDPReader::new(conn);
    let (data, mut dest) = reader.read_packet().await.unwrap();
    assert_eq!(
        (data.as_slice(), dest.net_addr().as_str()),
        (b"one".as_slice(), "203.0.113.1:53")
    );
    // Mutating the returned destination must not pollute the cache.
    dest.port = 5353;
    let (data, dest) = reader.read_packet().await.unwrap();
    assert_eq!(
        (data.as_slice(), dest.net_addr().as_str()),
        (b"two".as_slice(), "203.0.113.1:53")
    );
    let (data, dest) = reader.read_packet().await.unwrap();
    assert_eq!(
        (data.as_slice(), dest.net_addr().as_str()),
        (b"three".as_slice(), "203.0.113.2:53")
    );
}

#[tokio::test]
async fn test_udp_writer_address() {
    let conn = Arc::new(FakeConn::default());
    let writer = UDPWriter::new(conn.clone(), "198.51.100.1:1".into());
    let cases: Vec<(Option<Destination>, &str)> = vec![
        (
            Some(Destination::parse_str("203.0.113.1:53", Network::Udp).unwrap()),
            "203.0.113.1:53",
        ),
        (
            Some(Destination::parse_str("example.com:53", Network::Udp).unwrap()),
            "example.com:53",
        ),
        (None, "198.51.100.1:1"),
        (
            Some(Destination::parse_str("203.0.113.1:53", Network::Udp).unwrap()),
            "203.0.113.1:53",
        ),
    ];
    for (dest, want) in cases {
        writer.write_packet(b"hello", dest.as_ref()).unwrap();
        let sent = conn.sent.lock().unwrap().last().cloned().unwrap();
        let parsed = parse_udp_message(&sent).unwrap();
        assert_eq!(parsed.address, want);
        assert_eq!(parsed.data, b"hello");
    }
}

#[tokio::test]
async fn test_udp_writer_fragmentation() {
    let conn = Arc::new(FakeConn {
        max: Some(100),
        ..FakeConn::default()
    });
    let writer = UDPWriter::new(conn.clone(), "example.com:443".into());
    let data = "0123456789".repeat(20).into_bytes();
    writer.write_packet(&data, None).unwrap();
    assert!(conn.sent.lock().unwrap().len() > 1);
    let reader = UDPReader::new(conn);
    let (got, dest) = reader.read_packet().await.unwrap();
    assert_eq!(dest.net_addr(), "example.com:443");
    assert_eq!(got, data);
}
