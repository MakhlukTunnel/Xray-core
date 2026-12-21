#[cfg(test)]
mod tests {
    use super::super::config::SalamanderConfig;
    use super::super::config_pb::GeckoConfig;
    use super::super::conn::{GeckoConn, PacketSink, SalamanderPacketConn};
    use super::super::gecko::{
        FrameHeader, GECKO_FLAG_FRAGMENT, GECKO_HEADER_SIZE, decode_frame, encode_frame,
    };
    use super::super::salamander::{SM_SALT_LEN, SalamanderObfuscator};
    use crate::common::errors::Result;
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;

    const PASSWORD: &str = "average_password";

    #[test]
    fn test_salamander_obfuscator_roundtrip() {
        let obf = SalamanderObfuscator::new(b"average_password".to_vec()).unwrap();
        let payload = b"Hello Salamander 1:1 XOR obfuscation with BLAKE2b!";

        let mut out = vec![0u8; payload.len() + SM_SALT_LEN];
        let n_enc = obf.obfuscate_slice(payload, &mut out);
        assert_eq!(n_enc, payload.len() + SM_SALT_LEN);

        let mut dec = vec![0u8; payload.len()];
        let n_dec = obf.deobfuscate_slice(&out[..n_enc], &mut dec);
        assert_eq!(n_dec, payload.len());
        assert_eq!(&dec[..n_dec], payload);

        let enc_vec = obf.obfuscate(payload);
        assert_eq!(enc_vec.len(), payload.len() + SM_SALT_LEN);
        let dec_vec = obf.deobfuscate(&enc_vec).unwrap();
        assert_eq!(&dec_vec, payload);
    }

    #[test]
    fn salamander_key_is_unkeyed_blake2b_of_psk_and_salt() {
        // Go blake2b.Sum256(psk || salt); vector computed with an
        // independent BLAKE2b-256 (Python hashlib).
        let obf = SalamanderObfuscator::new(PASSWORD.as_bytes().to_vec()).unwrap();
        let key = obf.key(&[0u8; SM_SALT_LEN]);
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "5df67fcb5d602b96bf7b0171bce0e6032fd8e223ab33fe3f1fd09fc64f9aecc6"
        );
        let err = SalamanderObfuscator::new(b"abc".to_vec()).err().unwrap();
        assert_eq!(
            err.to_string(),
            "Configuration error: PSK must be at least 4 bytes"
        );
    }

    #[test]
    fn test_salamander_bounce_short_packet() {
        let obf = SalamanderObfuscator::new(b"average_password".to_vec()).unwrap();
        let short_buf = vec![0u8; 8];
        let mut out = vec![0u8; 8];
        let n = obf.deobfuscate_slice(&short_buf, &mut out);
        assert_eq!(n, 0);

        assert!(obf.deobfuscate(&short_buf).is_err());
    }

    #[test]
    fn test_salamander_conn_packet_wrapper() {
        let config = SalamanderConfig::new("average_password");
        let conn = SalamanderPacketConn::new_client(&config).unwrap();
        let payload = b"PacketConn layer test payload for UDP tunneling";

        let masked = conn.mask(payload);
        assert_eq!(masked.len(), payload.len() + conn.size());

        let unmasked = conn.unmask(&masked).unwrap();
        assert_eq!(unmasked, payload);
    }

    #[test]
    fn salamander_header_conn_in_place_matches_go() {
        let config = SalamanderConfig::new(PASSWORD);
        config.header_conn();
        let client = config.wrap_packet_conn_client().unwrap();
        let server = config.wrap_packet_conn_server().unwrap();
        assert_eq!(client.size(), SM_SALT_LEN);
        let payload = b"in-place header mask payload";
        let mut buf = vec![0u8; SM_SALT_LEN + payload.len()];
        buf[SM_SALT_LEN..].copy_from_slice(payload);
        assert_eq!(client.write_to_in_place(&mut buf), buf.len());
        assert_ne!(&buf[SM_SALT_LEN..], payload);
        // The allocating unmask sees the same wire bytes.
        assert_eq!(server.unmask(&buf).unwrap(), payload);
        let n = server.read_from_in_place(&mut buf);
        assert_eq!(n, payload.len());
        assert_eq!(&buf[SM_SALT_LEN..SM_SALT_LEN + n], payload);
        // Short buffers are dropped by the manager in Go; here 0.
        assert_eq!(server.read_from_in_place(&mut [0u8; 4]), 0);
        assert_eq!(client.write_to_in_place(&mut [0u8; 8]), 0);
    }

    #[test]
    fn gecko_frame_codec_matrix() {
        let header = FrameHeader {
            pad_len: 7,
            msg_id: 0x2a,
            chunk_idx: 1,
            total_chunks: 3,
        };
        let mut out = vec![0u8; 64];
        let n = encode_frame(header, b"chunk", &mut out).unwrap();
        assert_eq!(n, GECKO_HEADER_SIZE + 7 + 5);
        assert_eq!(out[0], GECKO_FLAG_FRAGMENT);
        assert_eq!(out[1], 0x2a);
        assert_eq!(out[2], 0x13);
        assert_eq!(&out[3..5], &7u16.to_be_bytes());
        let (decoded, payload) = decode_frame(&out[..n]).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(payload, b"chunk");

        // Invalid totals / indexes, both directions.
        for total in [0u8, 1, 9, 15] {
            let h = FrameHeader {
                total_chunks: total,
                ..header
            };
            assert_eq!(
                encode_frame(h, b"x", &mut out).unwrap_err().to_string(),
                "Invalid protocol: gecko frame invalid"
            );
            let mut frame = vec![0x80, 1, total, 0, 0];
            frame.extend_from_slice(b"x");
            assert_eq!(
                decode_frame(&frame).unwrap_err().to_string(),
                "Invalid protocol: gecko frame invalid"
            );
        }
        let h = FrameHeader {
            chunk_idx: 3,
            ..header
        };
        assert_eq!(
            encode_frame(h, b"x", &mut out).unwrap_err().to_string(),
            "Invalid protocol: gecko frame invalid"
        );
        // Truncated output / input / padding.
        assert_eq!(
            encode_frame(header, b"chunk", &mut [0u8; 8])
                .unwrap_err()
                .to_string(),
            "Invalid protocol: gecko frame truncated"
        );
        assert_eq!(
            decode_frame(&[0x80, 1, 0x02]).unwrap_err().to_string(),
            "Invalid protocol: gecko frame truncated"
        );
        assert_eq!(
            decode_frame(&[0x80, 1, 0x02, 0, 9, 1, 2])
                .unwrap_err()
                .to_string(),
            "Invalid protocol: gecko frame truncated"
        );
        // Missing fragment marker.
        assert_eq!(
            decode_frame(&[0x40, 1, 0x02, 0, 0, 1])
                .unwrap_err()
                .to_string(),
            "Invalid protocol: gecko frame invalid"
        );
        // Reserved low bits of byte 0 are ignored on decode.
        let (decoded, payload) = decode_frame(&[0xff, 9, 0x12, 0, 1, 0xee, 0xaa]).unwrap();
        assert_eq!(decoded.msg_id, 9);
        assert_eq!(payload, &[0xaa]);
    }

    #[test]
    fn gecko_config_proto_bytes() {
        use prost::Message;
        let config = GeckoConfig {
            password: "pw".into(),
            min_packet_size: 512,
            max_packet_size: 1200,
        };
        let bytes = config.encode_to_vec();
        assert_eq!(
            bytes,
            vec![0x0a, 0x02, b'p', b'w', 0x10, 0x80, 0x04, 0x18, 0xb0, 0x09]
        );
        assert_eq!(GeckoConfig::decode(&bytes[..]).unwrap(), config);
    }

    #[derive(Default)]
    struct FakeSink {
        sent: Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        inbound: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
        notify: Notify,
        closed: Mutex<bool>,
    }

    impl FakeSink {
        fn feed(&self, packet: Vec<u8>, addr: SocketAddr) {
            self.inbound.lock().unwrap().push_back((packet, addr));
            self.notify.notify_waiters();
        }
        fn take_sent(&self) -> Vec<(Vec<u8>, SocketAddr)> {
            std::mem::take(&mut *self.sent.lock().unwrap())
        }
    }

    #[async_trait::async_trait]
    impl PacketSink for FakeSink {
        async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
            self.sent.lock().unwrap().push((payload.to_vec(), addr));
            Ok(payload.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            loop {
                if let Some((packet, addr)) = self.inbound.lock().unwrap().pop_front() {
                    let n = buf.len().min(packet.len());
                    buf[..n].copy_from_slice(&packet[..n]);
                    return Ok((n, addr));
                }
                self.notify.notified().await;
            }
        }
        fn close(&self) {
            *self.closed.lock().unwrap() = true;
        }
    }

    fn gecko_config(min: i32, max: i32) -> GeckoConfig {
        GeckoConfig {
            password: PASSWORD.into(),
            min_packet_size: min,
            max_packet_size: max,
        }
    }

    fn obfuscate(payload: &[u8]) -> Vec<u8> {
        SalamanderObfuscator::new(PASSWORD.as_bytes().to_vec())
            .unwrap()
            .obfuscate(payload)
    }

    fn deobfuscate(packet: &[u8]) -> Vec<u8> {
        SalamanderObfuscator::new(PASSWORD.as_bytes().to_vec())
            .unwrap()
            .deobfuscate(packet)
            .unwrap()
    }

    #[tokio::test]
    async fn gecko_config_validation_and_defaults() {
        let sink = Arc::new(FakeSink::default());
        // 0/0 selects the Go defaults 512/1200.
        assert!(
            gecko_config(0, 0)
                .wrap_packet_sink_client(sink.clone())
                .is_ok()
        );
        assert!(
            gecko_config(0, 2048)
                .wrap_packet_sink_client(sink.clone())
                .is_ok()
        );
        for (min, max) in [(-1, 1200), (600, 512), (512, 2049), (2049, 2049)] {
            let err = gecko_config(min, max)
                .wrap_packet_sink_client(sink.clone())
                .err()
                .unwrap();
            assert_eq!(err.to_string(), "gecko: invalid min/max packet size");
        }
        let err = GeckoConfig {
            password: "abc".into(),
            min_packet_size: 0,
            max_packet_size: 0,
        }
        .wrap_packet_sink_client(sink)
        .err()
        .unwrap();
        assert_eq!(
            err.to_string(),
            "Configuration error: PSK must be at least 4 bytes"
        );
    }

    #[tokio::test]
    async fn gecko_fragment_write_and_reassembly_read() {
        let addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let client_sink = Arc::new(FakeSink::default());
        let client = gecko_config(0, 0)
            .wrap_packet_sink_client(client_sink.clone())
            .unwrap();
        // QUIC long header, 1200 bytes.
        let mut payload = vec![0xc0u8];
        payload.extend((0..1199u32).map(|i| (i % 251) as u8));
        assert_eq!(
            client.write_to(&payload, addr).await.unwrap(),
            payload.len()
        );
        let sent = client_sink.take_sent();
        assert!((2..=8).contains(&sent.len()), "chunks: {}", sent.len());
        let mut frames = Vec::new();
        for (packet, dest) in &sent {
            assert_eq!(*dest, addr);
            // Padded into the configured [512, 1200] wire range.
            assert!(
                (512..=1200).contains(&packet.len()),
                "wire size {}",
                packet.len()
            );
            let plain = deobfuscate(packet);
            let (header, chunk) = decode_frame(&plain).unwrap();
            assert_eq!(header.total_chunks as usize, sent.len());
            frames.push((header, chunk.to_vec(), packet.clone()));
        }
        assert!(frames.iter().all(|(h, _, _)| h.msg_id == 1));
        // Short header passes through obfuscated, unfragmented.
        let short = b"\x40short-header-data";
        client.write_to(short, addr).await.unwrap();
        let sent = client_sink.take_sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(deobfuscate(&sent[0].0), short);
        // Empty write is a no-op.
        assert_eq!(client.write_to(&[], addr).await.unwrap(), 0);
        assert!(client_sink.take_sent().is_empty());

        // Server reassembles out of order, with a duplicate and a
        // malformed frame and a too-short packet interleaved.
        let server_sink = Arc::new(FakeSink::default());
        let server = gecko_config(0, 0)
            .wrap_packet_sink_client(server_sink.clone())
            .unwrap();
        server_sink.feed(vec![1, 2, 3], addr);
        server_sink.feed(obfuscate(&[0x80, 1, 0x02, 0, 9, 1]), addr);
        let mut shuffled = frames.clone();
        shuffled.reverse();
        for (_, _, packet) in &shuffled {
            server_sink.feed(packet.clone(), addr);
            server_sink.feed(packet.clone(), addr); // duplicate
        }
        let mut buf = vec![0u8; 4096];
        let (n, source) = server.read_from(&mut buf).await.unwrap();
        assert_eq!(source, addr);
        assert_eq!(&buf[..n], &payload[..]);
        // Short-header passthrough on read.
        server_sink.feed(obfuscate(short), addr);
        let (n, _) = server.read_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], short);
        server.close();
        assert!(*server_sink.closed.lock().unwrap());
    }

    #[tokio::test]
    async fn gecko_reassembly_caps_and_inconsistent_total() {
        let addr: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let sink = Arc::new(FakeSink::default());
        let conn: GeckoConn = gecko_config(0, 0)
            .wrap_packet_sink_client(sink.clone())
            .unwrap();
        let frame = |msg_id: u8, idx: u8, total: u8, chunk: &[u8]| {
            let mut out = vec![0u8; GECKO_HEADER_SIZE + chunk.len()];
            let n = encode_frame(
                FrameHeader {
                    pad_len: 0,
                    msg_id,
                    chunk_idx: idx,
                    total_chunks: total,
                },
                chunk,
                &mut out,
            )
            .unwrap();
            obfuscate(&out[..n])
        };
        // Inconsistent total for the same msgID is dropped; the
        // consistent second chunk completes the packet.
        sink.feed(frame(7, 0, 2, &[0xc1, 1]), addr);
        sink.feed(frame(7, 1, 3, &[9, 9]), addr);
        sink.feed(frame(7, 1, 2, &[2, 3]), addr);
        let mut buf = [0u8; 64];
        let (n, _) = conn.read_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0xc1, 1, 2, 3]);
        // Per-source cap: 8 incomplete messages held, the 9th is
        // dropped even when its second chunk arrives.
        for msg_id in 10..18u8 {
            sink.feed(frame(msg_id, 0, 2, &[0xc2]), addr);
        }
        sink.feed(frame(99, 0, 2, &[0xc3]), addr);
        sink.feed(frame(99, 1, 2, &[0xc4]), addr);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), conn.read_from(&mut buf))
                .await
                .is_err(),
            "9th incomplete message must be dropped"
        );
        // Completing a held message frees its slot.
        sink.feed(frame(10, 1, 2, &[0xc5]), addr);
        let (n, _) = conn.read_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0xc2, 0xc5]);
        conn.close();
    }

    /// Interop vs official Go salamander/gecko
    /// (testing/interop/finalmask/gecko.go): both directions for
    /// Gecko fragmentation (long + short header echo) and plain
    /// Salamander header conn. Needs UDP (VPS).
    #[ignore = "needs XRAY_GECKO_GO driver and UDP"]
    #[tokio::test]
    async fn gecko_interop_go() {
        use std::io::BufRead;
        use tokio::net::UdpSocket;
        let driver = std::env::var("XRAY_GECKO_GO").expect("XRAY_GECKO_GO");
        let spawn_server = |mode: &str, port: u16| {
            let mut server = std::process::Command::new(&driver)
                .args([mode, &port.to_string()])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::inherit())
                .spawn()
                .unwrap();
            let mut lines = std::io::BufReader::new(server.stdout.take().unwrap());
            let mut line = String::new();
            lines.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "READY");
            server
        };
        let run_client = |mode: &str, port: u16| {
            let driver = driver.clone();
            let mode = mode.to_string();
            tokio::task::spawn_blocking(move || {
                let output = std::process::Command::new(&driver)
                    .args([&mode, &format!("127.0.0.1:{port}")])
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "go client {mode} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                String::from_utf8(output.stdout).unwrap()
            })
        };
        let long_payload = |first: u8| {
            let mut payload = vec![first];
            payload.extend((0..1199u32).map(|i| (i % 251) as u8));
            payload
        };

        // Rust gecko client <-> Go gecko server.
        let mut server = spawn_server("gecko-server", 5121);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let conn = gecko_config(0, 0).wrap_packet_conn_client(socket).unwrap();
        let dest: SocketAddr = "127.0.0.1:5121".parse().unwrap();
        for payload in [long_payload(0xc0), b"\x40short-header".to_vec()] {
            conn.write_to(&payload, dest).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), conn.read_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], &payload[..]);
        }
        conn.close();
        server.kill().unwrap();

        // Go gecko client <-> Rust gecko server (echo).
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:5122").await.unwrap());
        let conn = Arc::new(gecko_config(0, 0).wrap_packet_conn_server(socket).unwrap());
        let echo = tokio::spawn({
            let conn = conn.clone();
            async move {
                let mut buf = vec![0u8; 4096];
                while let Ok((n, addr)) = conn.read_from(&mut buf).await {
                    let _ = conn.write_to(&buf[..n], addr).await;
                }
            }
        });
        let out = run_client("gecko-client", 5122).await.unwrap();
        assert_eq!(out.trim(), "OK");
        echo.abort();
        conn.close();

        // Rust salamander header conn <-> Go salamander server.
        let mut server = spawn_server("salamander-server", 5123);
        let config = SalamanderConfig::new(PASSWORD);
        let header = config.wrap_packet_conn_client().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"salamander interop payload";
        let mut buf = vec![0u8; SM_SALT_LEN + payload.len()];
        buf[SM_SALT_LEN..].copy_from_slice(payload);
        header.write_to_in_place(&mut buf);
        socket.send_to(&buf, "127.0.0.1:5123").await.unwrap();
        let mut recv = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut recv))
            .await
            .unwrap()
            .unwrap();
        let plain = header.read_from_in_place(&mut recv[..n]);
        assert_eq!(&recv[SM_SALT_LEN..SM_SALT_LEN + plain], payload);
        server.kill().unwrap();

        // Go salamander client <-> Rust salamander echo.
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:5124").await.unwrap());
        let echo = tokio::spawn(async move {
            let header = SalamanderConfig::new(PASSWORD)
                .wrap_packet_conn_server()
                .unwrap();
            let mut buf = vec![0u8; 4096];
            while let Ok((n, addr)) = socket.recv_from(&mut buf).await {
                let plain = header.read_from_in_place(&mut buf[..n]);
                let mut out = vec![0u8; SM_SALT_LEN + plain];
                out[SM_SALT_LEN..].copy_from_slice(&buf[SM_SALT_LEN..SM_SALT_LEN + plain]);
                header.write_to_in_place(&mut out);
                let _ = socket.send_to(&out, addr).await;
            }
        });
        let out = run_client("salamander-client", 5124).await.unwrap();
        assert_eq!(out.trim(), "OK");
        echo.abort();
    }
}
