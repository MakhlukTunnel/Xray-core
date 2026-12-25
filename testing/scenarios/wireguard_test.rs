#[cfg(test)]
mod tests {
    use crate::common::crypto::x25519::{PublicKey, StaticSecret};
    use crate::proxy::wireguard::config::{DeviceConfig, PeerConfig};
    use crate::proxy::wireguard::device::Device;
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;

    fn ipv4_udp_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    #[tokio::test]
    async fn wireguard_handshake_and_transport_roundtrip() {
        let client_secret = [7u8; 32];
        let server_secret = [9u8; 32];
        let client_public = PublicKey::from(&StaticSecret::from(client_secret)).to_bytes();
        let server_public = PublicKey::from(&StaticSecret::from(server_secret)).to_bytes();
        let preshared = [5u8; 32];

        let server_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server_socket.local_addr().unwrap();
        let (server_in_tx, mut server_in_rx) = mpsc::unbounded_channel();
        let server_config = DeviceConfig {
            secret_key: server_secret,
            address: vec!["10.0.0.1".parse().unwrap()],
            peers: vec![PeerConfig {
                public_key: client_public,
                preshared_key: preshared,
                allowed_ips: vec!["10.0.0.2/32".into()],
                ..Default::default()
            }],
            is_client: false,
            ..Default::default()
        };
        let server = Device::new(&server_config, server_socket, server_in_tx).unwrap();
        server.spawn();

        let client_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (client_in_tx, mut client_in_rx) = mpsc::unbounded_channel();
        let client_config = DeviceConfig {
            secret_key: client_secret,
            address: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![PeerConfig {
                public_key: server_public,
                preshared_key: preshared,
                endpoint: server_addr.to_string(),
                endpoint_addr: Some(server_addr),
                allowed_ips: vec!["0.0.0.0/0".into()],
                keep_alive: 25,
                ..Default::default()
            }],
            reserved: vec![1, 2, 3],
            ..Default::default()
        };
        let client = Device::new(&client_config, client_socket, client_in_tx).unwrap();
        client.spawn();

        let peer = client.peers()[0].clone();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.ensure_session(&peer),
        )
        .await
        .unwrap()
        .unwrap();

        let packet = ipv4_udp_packet([10, 0, 0, 2], [10, 0, 0, 1], b"hello-wg");
        client.send_ip(&packet).await.unwrap();
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), server_in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, packet);

        let reply = ipv4_udp_packet([10, 0, 0, 1], [10, 0, 0, 2], b"world-wg");
        server.send_ip(&reply).await.unwrap();
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), client_in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, reply);
        client.close();
        server.close();
    }
}
