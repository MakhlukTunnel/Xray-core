#[cfg(test)]
mod tests {
    use super::super::config::KcpConfig;
    use super::super::{client_stream, server_sessions};
    use crate::common::errors::Result;
    use crate::transport::internet::finalmask::MaskPacketConn;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Mutex, mpsc};

    type Packet = (Vec<u8>, SocketAddr);

    /// In-memory packet network: endpoints register by address and
    /// `send_to` routes to the destination endpoint's inbox, preserving
    /// the source address like UDP. No sockets, so it runs where UDP
    /// loopback is blocked (sandbox EPERM).
    #[derive(Default)]
    struct MockHub {
        routes: Mutex<HashMap<SocketAddr, mpsc::Sender<Packet>>>,
    }

    struct MockConn {
        hub: Arc<MockHub>,
        local: SocketAddr,
        inbox: Mutex<mpsc::Receiver<Packet>>,
    }

    impl MockHub {
        async fn endpoint(self: &Arc<Self>, local: SocketAddr) -> Arc<dyn MaskPacketConn> {
            let (tx, rx) = mpsc::channel(4096);
            self.routes.lock().await.insert(local, tx);
            Arc::new(MockConn {
                hub: self.clone(),
                local,
                inbox: Mutex::new(rx),
            })
        }
    }

    #[async_trait::async_trait]
    impl MaskPacketConn for MockConn {
        async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
            let dest = self.hub.routes.lock().await.get(&addr).cloned();
            if let Some(dest) = dest {
                let _ = dest.send((payload.to_vec(), self.local)).await;
            }
            Ok(payload.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            let mut inbox = self.inbox.lock().await;
            match inbox.recv().await {
                Some((packet, src)) => {
                    let n = packet.len().min(buf.len());
                    buf[..n].copy_from_slice(&packet[..n]);
                    Ok((n, src))
                }
                None => Err(crate::common::errors::Error::Closed),
            }
        }
        fn local_addr(&self) -> Result<SocketAddr> {
            Ok(self.local)
        }
    }

    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    #[tokio::test]
    async fn test_client_server_echo_70000() {
        let hub = Arc::new(MockHub::default());
        let server_conn = hub.endpoint(addr(40001)).await;
        let client_conn = hub.endpoint(addr(40002)).await;
        let config = KcpConfig::default();
        let mut sessions = server_sessions(server_conn, config.clone());
        let mut client = client_stream(client_conn, addr(40001), &config);

        let payload: Vec<u8> = (0..70000u32).map(|i| (i % 251) as u8).collect();
        let server_payload = payload.clone();
        let server = tokio::spawn(async move {
            let (mut stream, remote) = sessions.recv().await.expect("session");
            assert_eq!(remote, addr(40002));
            let mut buf = vec![0u8; server_payload.len()];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, server_payload);
            stream.write_all(&buf).await.unwrap();
            stream.flush().await.unwrap();
            // Client drop sends COMMAND_TERMINATE: read side EOFs.
            let mut one = [0u8; 1];
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut one))
                .await
                .expect("eof timeout")
                .unwrap();
            assert_eq!(n, 0);
        });

        tokio::time::timeout(Duration::from_secs(10), async {
            client.write_all(&payload).await.unwrap();
            client.flush().await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
        })
        .await
        .expect("echo timeout");
        drop(client);
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("server timeout")
            .unwrap();
    }

    #[tokio::test]
    async fn test_server_demux_two_clients() {
        let hub = Arc::new(MockHub::default());
        let server_conn = hub.endpoint(addr(40011)).await;
        let config = KcpConfig::default();
        let mut sessions = server_sessions(server_conn, config.clone());

        let mut clients = Vec::new();
        for (i, port) in [40012u16, 40013].into_iter().enumerate() {
            let conn = hub.endpoint(addr(port)).await;
            let mut client = client_stream(conn, addr(40011), &config);
            client
                .write_all(format!("hello-{i}").as_bytes())
                .await
                .unwrap();
            clients.push(client);
        }

        let mut seen = Vec::new();
        let mut streams = Vec::new();
        for _ in 0..2 {
            let (mut stream, remote) =
                tokio::time::timeout(Duration::from_secs(5), sessions.recv())
                    .await
                    .expect("accept timeout")
                    .expect("session");
            let mut buf = [0u8; 7];
            stream.read_exact(&mut buf).await.unwrap();
            seen.push((remote, String::from_utf8(buf.to_vec()).unwrap()));
            streams.push(stream);
        }
        seen.sort();
        assert_eq!(
            seen,
            vec![
                (addr(40012), "hello-0".to_string()),
                (addr(40013), "hello-1".to_string()),
            ]
        );
    }

    #[test]
    fn test_mss_and_in_flight_defaults() {
        // Go: mss = Mtu(1350) - DataSegmentOverhead(18) = 1332.
        let config = KcpConfig::default();
        assert_eq!(config.mtu as usize - 18, 1332);
        // Go GetSendingInFlightSize: 5MiB/1350/(1000/50) = 194.
        assert_eq!(config.sending_in_flight_size(), 194);
        // Go GetReceivingInFlightSize: 20MiB/1350/20 = 776.
        assert_eq!(config.receiving_in_flight_size(), 776);
    }
}
