//! Increment 170: Conn runtime over an in-memory capsule stream pair
//! (HTTP/2 DATAGRAM capsule mode), mirroring Go `conn_test.go` /
//! `proxy_test.go` scenarios that do not need QUIC.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};

use super::Prefix;
use super::capsule::{append_capsule, append_datagram_capsule};
use super::conn::{BoxFuture, CapsuleRecvStream, CapsuleSendStream, Conn, DatagramIo};
use crate::common::errors::{Error, Result};

pub struct MemorySend(pub WriteHalf<DuplexStream>);
pub struct MemoryRecv(pub ReadHalf<DuplexStream>);

impl CapsuleSendStream for MemorySend {
    fn send_data<'a>(&'a mut self, data: Bytes) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.0.write_all(&data).await.map_err(Error::Io)?;
            self.0.flush().await.map_err(Error::Io)
        })
    }
    fn finish<'a>(&'a mut self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.0.shutdown().await.map_err(Error::Io) })
    }
    fn cancel_write(&mut self, _code: h3::error::Code) {}
}

impl CapsuleRecvStream for MemoryRecv {
    fn recv_data<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<Bytes>>> {
        Box::pin(async move {
            let mut buf = vec![0u8; 8192];
            match self.0.read(&mut buf).await {
                Ok(0) => Ok(None),
                Ok(n) => {
                    buf.truncate(n);
                    Ok(Some(Bytes::from(buf)))
                }
                Err(e) => Err(Error::Io(e)),
            }
        })
    }
    fn cancel_read(&mut self, _code: h3::error::Code) {}
}

pub fn conn_pair() -> (Arc<Conn>, Arc<Conn>) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);
    (
        Conn::new(
            MemorySend(a_write),
            MemoryRecv(a_read),
            DatagramIo::Capsule,
            false,
        ),
        Conn::new(
            MemorySend(b_write),
            MemoryRecv(b_read),
            DatagramIo::Capsule,
            false,
        ),
    )
}

pub fn ipv4_packet(src: [u8; 4], dst: [u8; 4], ttl: u8) -> Vec<u8> {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&20u16.to_be_bytes());
    packet[8] = ttl;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src);
    packet[16..20].copy_from_slice(&dst);
    packet
}

fn prefix(addr: [u8; 4], bits: u8) -> Prefix {
    Prefix::new(IpAddr::V4(Ipv4Addr::from(addr)), bits)
}

#[tokio::test]
async fn address_assignment_route_and_packet_echo() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (client, server) = conn_pair();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move {
                let request = server.receive_address_request().await.unwrap();
                assert_eq!(request.prefixes(), &[prefix([0, 0, 0, 0], 32)]);
                request
                    .respond(&[Some(prefix([192, 0, 2, 2], 32))], &[])
                    .await
                    .unwrap();
                server
                    .advertise_route(vec![super::capsule::IpRoute {
                        start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
                        ip_protocol: 0,
                    }])
                    .await
                    .unwrap();
                let mut buf = [0u8; 2048];
                let n = server.read_packet(&mut buf).await.unwrap();
                assert_eq!(buf[8], 63); // TTL decremented by client write
                let mut echo = ipv4_packet([198, 51, 100, 1], [192, 0, 2, 2], 64);
                assert!(server.write_packet(&mut echo).await.unwrap().is_none());
                n
            }
        });
        let ids = client
            .request_addresses(&[prefix([0, 0, 0, 0], 32)])
            .await
            .unwrap();
        assert_eq!(ids.len(), 1);
        let assigned = client.receive_address_assignment().await.unwrap();
        assert_eq!(assigned.len(), 1);
        assert_eq!(assigned[0].ip_prefix, prefix([192, 0, 2, 2], 32));
        let routes = client.routes().await.unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].end_ip, IpAddr::V4(Ipv4Addr::BROADCAST));

        let mut packet = ipv4_packet([192, 0, 2, 2], [198, 51, 100, 1], 64);
        assert!(client.write_packet(&mut packet).await.unwrap().is_none());
        assert_eq!(packet[8], 63);
        let mut buf = [0u8; 2048];
        let n = client.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(&buf[12..16], &[198, 51, 100, 1]);
        assert_eq!(buf[8], 63);
        assert_eq!(server_task.await.unwrap(), 20);
        client.close().await.unwrap();
        server.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejecting_address_request_keeps_peer_unrestricted() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (client, server) = conn_pair();
        server
            .advertise_route(vec![super::capsule::IpRoute {
                start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
                ip_protocol: 0,
            }])
            .await
            .unwrap();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move {
                let request = server.receive_address_request().await.unwrap();
                request.respond(&[None], &[]).await.unwrap();
                let mut buf = [0u8; 2048];
                server.read_packet(&mut buf).await.unwrap();
                buf
            }
        });
        client
            .request_addresses(&[prefix([0, 0, 0, 0], 32)])
            .await
            .unwrap();
        let assigned = client.receive_address_assignment().await.unwrap();
        assert!(assigned[0].rejected());
        // Source is not restricted after a rejection.
        let mut packet = ipv4_packet([203, 0, 113, 9], [198, 51, 100, 1], 64);
        client.write_packet(&mut packet).await.unwrap();
        let buf = server_task.await.unwrap();
        assert_eq!(&buf[12..16], &[203, 0, 113, 9]);
        client.close().await.unwrap();
        server.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unknown_capsule_and_malformed_datagrams_dropped() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (raw, peer) = tokio::io::duplex(64 * 1024);
        let (peer_read, peer_write) = tokio::io::split(peer);
        let conn = Conn::new(
            MemorySend(peer_write),
            MemoryRecv(peer_read),
            DatagramIo::Capsule,
            false,
        );
        conn.set_assigned_addresses(vec![prefix([192, 0, 2, 2], 32)]);
        let (raw_read, mut raw_write) = tokio::io::split(raw);
        let mut wire = Vec::new();
        append_capsule(&mut wire, 0x1234, b"unknown-extension");
        // Datagram with a non-zero context ID: dropped.
        append_datagram_capsule(
            &mut wire,
            5,
            &ipv4_packet([198, 51, 100, 1], [192, 0, 2, 2], 64),
        );
        // Malformed packet (unknown IP version): dropped.
        append_datagram_capsule(&mut wire, 0, &[0x99, 1, 2, 3]);
        // Destination not assigned/routed: dropped.
        append_datagram_capsule(
            &mut wire,
            0,
            &ipv4_packet([198, 51, 100, 1], [203, 0, 113, 1], 64),
        );
        // Valid packet.
        append_datagram_capsule(
            &mut wire,
            0,
            &ipv4_packet([198, 51, 100, 1], [192, 0, 2, 2], 64),
        );
        raw_write.write_all(&wire).await.unwrap();
        let mut buf = [0u8; 2048];
        let n = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(&buf[16..20], &[192, 0, 2, 2]);
        drop(raw_read);
        conn.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn write_packet_drops_without_sending() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (client, server) = conn_pair();
        server.set_assigned_addresses(vec![prefix([192, 0, 2, 2], 32)]);
        server
            .advertise_route(vec![super::capsule::IpRoute {
                start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
                ip_protocol: 0,
            }])
            .await
            .unwrap();
        // TTL too small, empty, and malformed packets are dropped
        // silently (Go WritePacket returns nil, nil).
        let mut ttl1 = ipv4_packet([192, 0, 2, 2], [198, 51, 100, 1], 1);
        assert!(client.write_packet(&mut ttl1).await.unwrap().is_none());
        assert!(client.write_packet(&mut []).await.unwrap().is_none());
        assert!(
            client
                .write_packet(&mut [0x45, 0, 0])
                .await
                .unwrap()
                .is_none()
        );
        let mut packet = ipv4_packet([192, 0, 2, 2], [198, 51, 100, 1], 64);
        client.write_packet(&mut packet).await.unwrap();
        let mut buf = [0u8; 2048];
        // The first packet the server sees is the valid one.
        let n = server.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(buf[8], 63);
        client.close().await.unwrap();
        server.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn read_packet_short_buffer() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (client, server) = conn_pair();
        server.set_assigned_addresses(vec![prefix([192, 0, 2, 2], 32)]);
        let mut packet = ipv4_packet([198, 51, 100, 1], [192, 0, 2, 2], 64);
        client.write_packet(&mut packet).await.unwrap();
        let mut small = [0u8; 10];
        assert!(server.read_packet(&mut small).await.is_err());
        client.close().await.unwrap();
        server.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capsule_write_queue_limit() {
    tokio::time::timeout(Duration::from_secs(10), async {
        // Tiny duplex buffer and a peer that never reads: the writer
        // blocks, the capsule queue fills, and queueing fails.
        let (raw, peer) = tokio::io::duplex(64);
        let (peer_read, peer_write) = tokio::io::split(peer);
        let conn = Conn::new(
            MemorySend(peer_write),
            MemoryRecv(peer_read),
            DatagramIo::Capsule,
            false,
        );
        let route = vec![super::capsule::IpRoute {
            start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
            ip_protocol: 0,
        }];
        let mut error = None;
        for _ in 0..1000 {
            if let Err(e) = conn.advertise_route(route.clone()).await {
                error = Some(e.to_string());
                break;
            }
            tokio::task::yield_now().await;
        }
        let error = error.expect("queue limit error");
        assert!(error.contains("capsule queue full"), "{error}");
        drop(raw);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capsule_receive_queue_limit() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (raw, peer) = tokio::io::duplex(64 * 1024);
        let (peer_read, peer_write) = tokio::io::split(peer);
        let conn = Conn::new(
            MemorySend(peer_write),
            MemoryRecv(peer_read),
            DatagramIo::Capsule,
            false,
        );
        let (_raw_read, mut raw_write) = tokio::io::split(raw);
        let capsule = super::capsule::AddressAssignCapsule {
            assigned_addresses: vec![super::capsule::AssignedAddress {
                request_id: super::capsule::AddressRequestId(1),
                ip_prefix: prefix([192, 0, 2, 2], 32),
            }],
        };
        let mut wire = Vec::new();
        for _ in 0..200 {
            wire.extend_from_slice(&capsule.encode());
        }
        raw_write.write_all(&wire).await.unwrap();
        // Nobody receives assignments: the 129th capsule exceeds the
        // queue and the connection is closed by the reader.
        for _ in 0..100 {
            if conn.close_error().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let close = conn.close_error().expect("closed");
        assert!(close.remote);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn closing() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (client, server) = conn_pair();
        client.close().await.unwrap();
        // Double close returns the same result.
        client.close().await.unwrap();
        let mut buf = [0u8; 2048];
        let err = server.read_packet(&mut buf).await.unwrap_err();
        assert!(err.to_string().contains("closed"), "{err}");
        assert!(server.close_error().unwrap().remote);
        server.close().await.unwrap();
        // Writes after close fail.
        let mut packet = ipv4_packet([192, 0, 2, 2], [198, 51, 100, 1], 64);
        assert!(client.write_packet(&mut packet).await.is_err());
        assert_eq!(client.max_packet_size(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn max_packet_size_capsule_mode() {
    let (client, server) = conn_pair();
    assert_eq!(
        client.max_packet_size(),
        super::conn::MAX_CAPSULE_PACKET_SIZE
    );
    client.close().await.unwrap();
    server.close().await.unwrap();
}
