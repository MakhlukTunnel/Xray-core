#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::common::net::{Address, Destination};
    use crate::transport::internet::system_dialer::{PacketConnWrapper, SystemDialer};
    use crate::transport::internet::system_listener::SystemListener;

    #[tokio::test]
    async fn test_system_listener_bind() {
        let listener = SystemListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        assert_ne!(addr.port(), 0);
    }

    #[tokio::test]
    async fn test_system_listener_listen_packet() {
        let socket = SystemListener::listen_packet("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let addr = socket.local_addr().unwrap();
        assert_ne!(addr.port(), 0);
    }

    #[tokio::test]
    async fn test_system_listener_controller() {
        let listener = SystemListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let called = Arc::new(AtomicBool::new(false));
        let called_clone = Arc::clone(&called);

        listener
            .add_controller(Arc::new(move |_net, _addr| {
                called_clone.store(true, Ordering::SeqCst);
                Ok(())
            }))
            .await;

        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let dest = Destination::tcp(Address::ip(addr.ip()), addr.port());
        let mut stream = SystemDialer::dial_tcp(&dest).await.unwrap();
        stream.write_all(b"ping").await.unwrap();

        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
        assert!(called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_system_dialer_duplex() {
        let listener = SystemListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4];
                let _ = stream.read_exact(&mut buf).await;
                let _ = stream.write_all(b"pong").await;
            }
        });

        let dest = Destination::tcp(Address::ip(addr.ip()), addr.port());
        let mut client = SystemDialer::dial_tcp(&dest).await.unwrap();
        client.write_all(b"ping").await.unwrap();

        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    }

    #[tokio::test]
    async fn test_packet_conn_wrapper() {
        let server_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();

        let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut wrapper = PacketConnWrapper::new(client_socket, server_addr);

        assert_eq!(wrapper.remote_addr(), server_addr);

        wrapper.write_all(b"udp-ping").await.unwrap();

        let mut sbuf = [0u8; 8];
        let (n, from) = server_socket.recv_from(&mut sbuf).await.unwrap();
        assert_eq!(&sbuf[..n], b"udp-ping");

        server_socket.send_to(b"udp-pong", from).await.unwrap();

        let mut cbuf = [0u8; 8];
        wrapper.read_exact(&mut cbuf).await.unwrap();
        assert_eq!(&cbuf, b"udp-pong");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires read-only primary Go baseline for TCP/UDP reuse-port interoperability"]
async fn independent_go_system_listener_reuse_port_ipv4_and_ipv6() {
    use super::system_listener::SystemListener;
    use std::{net::SocketAddr, process::Stdio, time::Duration};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    tokio::time::timeout(Duration::from_secs(90), async {
        let dir = std::env::temp_dir().join(format!("xray-inc61-reuse-{}", crate::common::uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("peer");
        let build = tokio::process::Command::new("go")
            .args(["build", "-mod=readonly", "-o"])
            .arg(&exe)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/transport/internet/testdata/reuse_port.go"))
            .current_dir("/root/Xray-core")
            .kill_on_drop(true).output().await.unwrap();
        assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
        for ip in ["127.0.0.1", "::1"] {
            let addr = SocketAddr::new(ip.parse().unwrap(), 0);
            let mut go = tokio::process::Command::new(&exe)
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
                .kill_on_drop(true).spawn().unwrap();
            let mut input = go.stdin.take().unwrap();
            input.write_all(format!("{{\"TCP\":\"{addr}\",\"UDP\":\"{addr}\"}}\n").as_bytes()).await.unwrap();
            let mut line = String::new();
            BufReader::new(go.stdout.take().unwrap()).read_line(&mut line).await.unwrap();
            let endpoints: serde_json::Value = serde_json::from_str(&line).unwrap();
            let tcp: SocketAddr = endpoints["tcp"].as_str().unwrap().parse().unwrap();
            let udp: SocketAddr = endpoints["udp"].as_str().unwrap().parse().unwrap();
            let listener = SystemListener::bind(tcp).await.expect("Rust must share TCP with primary Go listeners");
            let packets = SystemListener::listen_packet(udp, None).await.expect("Rust must share UDP with primary Go listeners");
            let tcp_task = tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    tokio::spawn(async move {
                        stream.write_all(b"R").await.unwrap();
                        let (mut read, mut write) = tokio::io::split(&mut stream);
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
            });
            let udp_task = tokio::spawn(async move {
                let mut data = [0; 4096];
                loop {
                    let (size, peer) = packets.recv_from(&mut data[1..]).await.unwrap();
                    data[0] = b'R';
                    packets.send_to(&data[..size + 1], peer).await.unwrap();
                }
            });
            let client = tokio::net::UdpSocket::bind(addr).await.unwrap();
            for solo in [false, true] {
                if solo {
                    input.write_all(b"\"close\"\n").await.unwrap();
                    assert!(go.wait().await.unwrap().success());
                }
                for n in 0..32 {
                    let payload: Vec<u8> = (0..2048).map(|i| (i * 31 + n) as u8).collect();
                    let mut stream = tokio::net::TcpStream::connect(tcp).await.unwrap();
                    let label = stream.read_u8().await.unwrap();
                    assert!(label == b'R' || (!solo && label == b'G'));
                    stream.write_all(&payload).await.unwrap();
                    let mut response = vec![0; payload.len()];
                    stream.read_exact(&mut response).await.unwrap();
                    assert_eq!(response, payload);
                    client.send_to(&payload, udp).await.unwrap();
                    let mut response = vec![0; payload.len() + 1];
                    let (size, peer) = client.recv_from(&mut response).await.unwrap();
                    assert_eq!(peer, udp);
                    assert_eq!(size, response.len());
                    assert!(response[0] == b'R' || (!solo && response[0] == b'G'));
                    assert_eq!(&response[1..], payload);
                }
            }
            tcp_task.abort(); let _ = tcp_task.await;
            udp_task.abort(); let _ = udp_task.await;
            // An exclusive owner still blocks Xray; reuse-port is not a retry.
            let exclusive_tcp = std::net::TcpListener::bind(addr).unwrap();
            assert!(SystemListener::bind(exclusive_tcp.local_addr().unwrap()).await.is_err());
            let exclusive_udp = tokio::net::UdpSocket::bind(addr).await.unwrap();
            assert!(SystemListener::listen_packet(exclusive_udp.local_addr().unwrap(), None).await.is_err());
            eprintln!("Go/Rust {ip}: shared TCP/UDP bind, 32 shared + 32 survivor round trips each, exclusive owner rejected");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("Go/Rust reuse port interop timed out");
}
