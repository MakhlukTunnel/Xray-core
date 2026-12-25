#[cfg(test)]
mod tests {
    use crate::common::crypto::x25519::{PublicKey, StaticSecret};
    use crate::proxy::vless::encryption::{ClientInstance, ServerInstance};
    use ml_kem::{DecapsulationKey768, KeyExport, Seed};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn x25519_pair() -> (Vec<u8>, Vec<u8>) {
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        (
            secret.to_bytes().to_vec(),
            PublicKey::from(&secret).as_bytes().to_vec(),
        )
    }

    fn mlkem_pair() -> (Vec<u8>, Vec<u8>) {
        let mut seed = [0u8; 64];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut seed);
        let dk = DecapsulationKey768::from_seed(Seed::from(seed));
        (seed.to_vec(), dk.encapsulation_key().to_bytes().to_vec())
    }

    async fn echo_roundtrip(
        client: &Arc<ClientInstance>,
        server: &Arc<ServerInstance>,
        payload_len: usize,
    ) {
        let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
        let server_task = {
            let server = server.clone();
            tokio::spawn(async move {
                let mut stream = server.handshake(Box::pin(server_raw), None).await.unwrap();
                let mut buf = vec![0u8; payload_len];
                stream.read_exact(&mut buf).await.unwrap();
                stream.write_all(&buf).await.unwrap();
                stream.flush().await.unwrap();
            })
        };
        let mut stream = client.handshake(Box::pin(client_raw)).await.unwrap();
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = vec![0u8; payload_len];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_all_modes_and_keys() {
        for (server_key, client_key) in [x25519_pair(), mlkem_pair()] {
            for xor_mode in [0u32, 1, 2] {
                // 1-RTT (seconds = 0 client, 0 server).
                let server = Arc::new(
                    ServerInstance::init(vec![server_key.clone()], xor_mode, 0, 0, "").unwrap(),
                );
                let client = Arc::new(
                    ClientInstance::init(vec![client_key.clone()], xor_mode, 0, "").unwrap(),
                );
                echo_roundtrip(&client, &server, 17_000).await;

                // 0-RTT: first connection is 1-RTT and stores the
                // ticket, the second reuses it.
                let server = Arc::new(
                    ServerInstance::init(vec![server_key.clone()], xor_mode, 600, 0, "").unwrap(),
                );
                let client = Arc::new(
                    ClientInstance::init(vec![client_key.clone()], xor_mode, 1, "").unwrap(),
                );
                echo_roundtrip(&client, &server, 100).await;
                echo_roundtrip(&client, &server, 17_000).await;
            }
        }
    }

    #[tokio::test]
    async fn handshake_relay_chain_and_padding() {
        // Two relay keys (X25519 then ML-KEM-768) plus custom
        // padding, like a chained decryption/encryption config.
        let (s1, c1) = x25519_pair();
        let (s2, c2) = mlkem_pair();
        let padding = "100-35-200.50-0-10.50-0-100";
        let server = Arc::new(ServerInstance::init(vec![s1, s2], 2, 600, 900, padding).unwrap());
        let client = Arc::new(ClientInstance::init(vec![c1, c2], 2, 1, padding).unwrap());
        echo_roundtrip(&client, &server, 5_000).await;
        echo_roundtrip(&client, &server, 5_000).await;
    }

    #[tokio::test]
    async fn handshake_wrong_key_fails() {
        let (server_key, _) = x25519_pair();
        let (_, wrong_client_key) = x25519_pair();
        let server = Arc::new(ServerInstance::init(vec![server_key], 0, 0, 0, "").unwrap());
        let client = Arc::new(ClientInstance::init(vec![wrong_client_key], 0, 0, "").unwrap());
        let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
        let server_task =
            tokio::spawn(async move { server.handshake(Box::pin(server_raw), None).await });
        let client_result = client.handshake(Box::pin(client_raw)).await;
        assert!(client_result.is_err() || server_task.await.unwrap().is_err());
    }
}
