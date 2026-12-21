#[cfg(test)]
mod tests {
    use crate::proxy::tun::TunHandler;
    use crate::transport::internet::udp::UdpHub;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU16, Ordering};

    static PORT_COUNTER: AtomicU16 = AtomicU16::new(31500);

    fn pick_port() -> u16 {
        PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
    }

    #[test]
    fn test_tun_ip_packet_parsing() {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[9] = 17;
        packet[12] = 192;
        packet[13] = 168;
        packet[14] = 1;
        packet[15] = 100;
        packet[16] = 1;
        packet[17] = 1;
        packet[18] = 1;
        packet[19] = 1;
        packet[20] = 0xd4;
        packet[21] = 0x31;
        packet[22] = 0x00;
        packet[23] = 0x35;

        let (src, dst, proto, net_type, src_port, dst_port) =
            TunHandler::parse_ip_packet(&packet).unwrap();
        assert_eq!(src.to_string(), "192.168.1.100");
        assert_eq!(dst.to_string(), "1.1.1.1");
        assert_eq!(proto, 17);
        assert_eq!(net_type, "udp");
        assert_eq!(src_port, 54321);
        assert_eq!(dst_port, 53);
    }

    #[tokio::test]
    async fn test_udp_hub_send_recv() {
        let port1 = pick_port();
        let port2 = pick_port();

        let addr1: SocketAddr = format!("127.0.0.1:{}", port1).parse().unwrap();
        let addr2: SocketAddr = format!("127.0.0.1:{}", port2).parse().unwrap();

        let mut hub1 = UdpHub::bind(addr1).await.unwrap();
        let hub2 = UdpHub::bind(addr2).await.unwrap();

        hub2.send_to(b"ping from hub2", addr1).await.unwrap();

        let pkt = hub1.recv().await.unwrap();
        assert_eq!(pkt.payload, b"ping from hub2");
        assert_eq!(pkt.source, addr2);
    }

    #[tokio::test]
    async fn userspace_device_dispatches_complete_ipv4_and_ipv6_udp_packets() {
        use crate::proxy::tun::{
            ipstack::{IpStack, IpStackConfig},
            runner::dispatch_tun_stream,
        };
        use std::{net::IpAddr, sync::Arc, time::Duration};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UdpSocket,
        };
        for (bind, source) in [("127.0.0.1:0", "10.0.0.2"), ("[::1]:0", "fd00::2")] {
            let socket = UdpSocket::bind(bind).await.unwrap();
            let target = socket.local_addr().unwrap();
            let echo = tokio::spawn(async move {
                let mut data = vec![0; 65535];
                loop {
                    let (size, remote) = socket.recv_from(&mut data).await.unwrap();
                    socket.send_to(&data[..size], remote).await.unwrap();
                }
            });
            let built =
                crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
                    "outbounds":[{"tag":"direct","protocol":"freedom"}]
                }))
                .unwrap()
                .build()
                .unwrap();
            let dispatcher = Arc::new(
                crate::app::dispatcher::DefaultDispatcher::new(
                    built.outbounds,
                    Arc::new(built.router),
                )
                .with_default_outbound(built.default_outbound_tag.unwrap()),
            );
            let (device, mut application) = tokio::io::duplex(65536);
            let stack = IpStack::new(IpStackConfig::default(), device);
            let mut relay = None;
            for payload in [
                Vec::new(),
                vec![0x5a; 1200],
                b"after large packet".to_vec(),
                Vec::new(),
            ] {
                let source: IpAddr = source.parse().unwrap();
                let builder = match (source, target.ip()) {
                    (IpAddr::V4(src), IpAddr::V4(dst)) => {
                        etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
                    }
                    (IpAddr::V6(src), IpAddr::V6(dst)) => {
                        etherparse::PacketBuilder::ipv6(src.octets(), dst.octets(), 64)
                    }
                    _ => unreachable!(),
                }
                .udp(12345, target.port());
                let mut bytes = Vec::new();
                builder.write(&mut bytes, &payload).unwrap();
                application.write_all(&bytes).await.unwrap();
                if relay.is_none() {
                    let stream = tokio::time::timeout(Duration::from_secs(2), stack.accept())
                        .await
                        .unwrap()
                        .unwrap();
                    relay = Some(tokio::spawn(dispatch_tun_stream(
                        stream,
                        dispatcher.clone(),
                        None,
                    )));
                }
                let mut response = vec![0; bytes.len()];
                tokio::time::timeout(
                    Duration::from_secs(2),
                    application.read_exact(&mut response),
                )
                .await
                .unwrap()
                .unwrap();
                let packet = etherparse::SlicedPacket::from_ip(&response).unwrap();
                let Some(etherparse::TransportSlice::Udp(udp)) = packet.transport else {
                    panic!("not UDP")
                };
                assert_eq!(udp.source_port(), target.port());
                assert_eq!(udp.destination_port(), 12345);
                assert_eq!(udp.payload(), payload);
            }
            let relay = relay.unwrap();
            relay.abort();
            assert!(relay.await.unwrap_err().is_cancelled());
            echo.abort();
            let _ = echo.await;
        }
    }
}
