#[cfg(test)]
mod tests {
    use crate::common::uuid::Uuid;
    use crate::infra::conf::Config;
    use crate::testing::scenarios::common::{TestEnvironment, pick_port};
    use crate::testing::servers::tcp::{Server as TcpServer, xor_processor};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn portal_config(
        external_port: u16,
        reverse_port: u16,
        target_port: u16,
        user_id: Uuid,
    ) -> serde_json::Value {
        serde_json::json!({
            "log": { "loglevel": "none" },
            "routing": { "rules": [{
                "type": "field",
                "inboundTag": ["external"],
                "outboundTag": "portal"
            }]},
            "inbounds": [
                {
                    "tag": "external",
                    "listen": "127.0.0.1",
                    "port": external_port,
                    "protocol": "dokodemo-door",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": target_port,
                        "network": "tcp"
                    }
                },
                {
                    "tag": "reverse-in",
                    "listen": "127.0.0.1",
                    "port": reverse_port,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{
                            "id": user_id.to_string(),
                            "reverse": { "tag": "portal" }
                        }],
                        "decryption": "none"
                    }
                }
            ],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": { "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] }
            }]
        })
    }

    fn bridge_config(reverse_port: u16, user_id: Uuid) -> serde_json::Value {
        serde_json::json!({
            "log": { "loglevel": "none" },
            "routing": { "rules": [{
                "type": "field",
                "inboundTag": ["bridge"],
                "outboundTag": "freedom"
            }]},
            "outbounds": [
                {
                    "tag": "freedom",
                    "protocol": "freedom",
                    "settings": { "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] }
                },
                {
                    "tag": "reverse",
                    "protocol": "vless",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": reverse_port,
                        "id": user_id.to_string(),
                        "encryption": "none",
                        "reverse": { "tag": "bridge" }
                    }
                }
            ]
        })
    }

    async fn exercise_reverse(external_port: u16, xor_key: u8) {
        // The intranet loop opens its first carrier after 2s (Go timer);
        // retry the external connection until the portal has a worker.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let attempt = async {
                let mut stream =
                    tokio::net::TcpStream::connect(("127.0.0.1", external_port)).await?;
                stream.write_all(b"reverse-probe").await?;
                let mut reply = [0u8; 13];
                tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut reply))
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "probe"))??;
                Ok::<_, std::io::Error>(reply)
            };
            match attempt.await {
                Ok(reply) => {
                    let expected: Vec<u8> =
                        b"reverse-probe".iter().map(|byte| byte ^ xor_key).collect();
                    assert_eq!(&reply[..], &expected[..]);
                    break;
                }
                Err(error) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "reverse proxy never became ready: {error}"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
        for size in [1024usize, 8192, 65536] {
            let payload = vec![7u8; size];
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", external_port))
                .await
                .unwrap();
            let (mut reader, mut writer) = stream.into_split();
            let send = payload.clone();
            let write = tokio::spawn(async move {
                writer.write_all(&send).await.unwrap();
                writer
            });
            let mut reply = vec![0u8; size];
            let mut filled = 0;
            while filled < size {
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    reader.read(&mut reply[filled..]),
                )
                .await
                {
                    Ok(Ok(0)) => panic!("sequential {size}: early eof after {filled}"),
                    Ok(Ok(n)) => filled += n,
                    other => panic!("sequential {size}: read failed after {filled}: {other:?}"),
                }
            }
            let _writer = write.await.unwrap();
            assert!(reply.iter().all(|byte| *byte == (7 ^ xor_key)));
        }
        // Go scenario: four concurrent 64 KiB transfers.
        let mut tasks = Vec::new();
        for index in 0..4u8 {
            tasks.push(tokio::spawn(async move {
                let payload = vec![index.wrapping_add(1); 64 * 1024];
                let stream = tokio::net::TcpStream::connect(("127.0.0.1", external_port))
                    .await
                    .unwrap();
                let (mut reader, mut writer) = stream.into_split();
                let send = payload.clone();
                let write = tokio::spawn(async move {
                    writer.write_all(&send).await.unwrap();
                    writer
                });
                let mut reply = vec![0u8; payload.len()];
                let mut filled = 0;
                while filled < reply.len() {
                    match tokio::time::timeout(
                        Duration::from_secs(10),
                        reader.read(&mut reply[filled..]),
                    )
                    .await
                    {
                        Ok(Ok(0)) => panic!("early eof after {filled} bytes"),
                        Ok(Ok(n)) => filled += n,
                        other => panic!("read failed after {filled} bytes: {other:?}"),
                    }
                }
                let _writer = write.await.unwrap();
                let expected: Vec<u8> = payload.iter().map(|byte| byte ^ xor_key).collect();
                assert_eq!(reply, expected);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    }

    /// Go `TestReverseProxy` scenario, Rust on both sides.
    #[tokio::test]
    async fn test_reverse_proxy() {
        let xor_key = b'r';
        let tcp_server = TcpServer::start(None, Some(xor_processor(xor_key)), None)
            .await
            .unwrap();
        let user_id = Uuid::new_v4();
        let external_port = pick_port().await;
        let reverse_port = pick_port().await;

        let mut env = TestEnvironment::new();
        let portal: Config = serde_json::from_value(portal_config(
            external_port,
            reverse_port,
            tcp_server.port(),
            user_id,
        ))
        .unwrap();
        env.start_node(portal).await.unwrap();
        let bridge: Config = serde_json::from_value(bridge_config(reverse_port, user_id)).unwrap();
        env.start_node(bridge).await.unwrap();

        exercise_reverse(external_port, xor_key).await;
        env.close_all();
    }

    struct GoPeer {
        process: tokio::process::Child,
        config_path: std::path::PathBuf,
    }

    impl GoPeer {
        async fn start(binary: &std::ffi::OsStr, config: serde_json::Value, port: u16) -> Self {
            let config_path =
                std::env::temp_dir().join(format!("xray-rs-go-reverse-{}.json", Uuid::new_v4()));
            tokio::fs::write(&config_path, serde_json::to_vec(&config).unwrap())
                .await
                .unwrap();
            let process = tokio::process::Command::new(binary)
                .arg("run")
                .arg("-c")
                .arg(&config_path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::inherit())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut peer = Self {
                process,
                config_path,
            };
            for _ in 0..100 {
                assert!(
                    peer.process.try_wait().unwrap().is_none(),
                    "Go baseline exited during startup"
                );
                if tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .is_ok()
                {
                    return peer;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("Go baseline did not start its listener");
        }

        async fn stop(&mut self) {
            let _ = self.process.kill().await;
            let _ = self.process.wait().await;
        }
    }

    impl Drop for GoPeer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.config_path);
        }
    }

    /// Rust bridge (intranet) against the Go portal (public endpoint).
    #[tokio::test]
    async fn rust_bridge_interoperates_with_go_portal_when_enabled() {
        let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
            eprintln!("skipping Go baseline interop: XRAY_GO_PEER is not set");
            return;
        };
        let xor_key = b'p';
        let tcp_server = TcpServer::start(None, Some(xor_processor(xor_key)), None)
            .await
            .unwrap();
        let user_id = Uuid::new_v4();
        let external_port = pick_port().await;
        let reverse_port = pick_port().await;
        let mut peer = GoPeer::start(
            &go_peer,
            portal_config(external_port, reverse_port, tcp_server.port(), user_id),
            external_port,
        )
        .await;
        let mut env = TestEnvironment::new();
        let bridge: Config = serde_json::from_value(bridge_config(reverse_port, user_id)).unwrap();
        env.start_node(bridge).await.unwrap();
        exercise_reverse(external_port, xor_key).await;
        env.close_all();
        peer.stop().await;
    }

    /// Go bridge (intranet) against the Rust portal (public endpoint).
    #[tokio::test]
    async fn go_bridge_interoperates_with_rust_portal_when_enabled() {
        let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
            eprintln!("skipping Go baseline interop: XRAY_GO_PEER is not set");
            return;
        };
        let xor_key = b'b';
        let tcp_server = TcpServer::start(None, Some(xor_processor(xor_key)), None)
            .await
            .unwrap();
        let user_id = Uuid::new_v4();
        let external_port = pick_port().await;
        let reverse_port = pick_port().await;
        let mut env = TestEnvironment::new();
        let portal: Config = serde_json::from_value(portal_config(
            external_port,
            reverse_port,
            tcp_server.port(),
            user_id,
        ))
        .unwrap();
        env.start_node(portal).await.unwrap();
        // The Go bridge has no listener; GoPeer waits on the Rust external
        // port, and exercise_reverse retries until the carrier is up.
        let mut peer = GoPeer::start(
            &go_peer,
            bridge_config(reverse_port, user_id),
            external_port,
        )
        .await;
        exercise_reverse(external_port, xor_key).await;
        env.close_all();
        peer.stop().await;
    }
}
