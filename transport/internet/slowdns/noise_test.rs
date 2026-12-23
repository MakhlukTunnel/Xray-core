use super::*;
use std::time::Duration;
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};

const SECRET: [u8; 32] = [9; 32];
const DEADLINE: Duration = Duration::from_secs(10);

fn public_key() -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(SECRET)).to_bytes()
}

async fn pair() -> (NoiseStream, NoiseStream) {
    let (a, b) = tokio::io::duplex(256);
    let public = public_key();
    let (a, b) = tokio::join!(client(a, Some(&public)), server(b, Some(&SECRET)));
    (a.unwrap(), b.unwrap())
}

#[tokio::test]
async fn concurrent_transfer_flush_and_half_close() {
    timeout(DEADLINE, async {
        let (a, b) = pair().await;
        let (mut ar, mut aw) = tokio::io::split(a);
        let (mut br, mut bw) = tokio::io::split(b);
        let left = (0..300_017).map(|i| (i * 37) as u8).collect::<Vec<_>>();
        let right = (0..260_003).map(|i| (i * 19) as u8).collect::<Vec<_>>();
        let send_a = async {
            aw.write_all(&left).await.unwrap();
            aw.flush().await.unwrap();
            aw.shutdown().await.unwrap();
        };
        let send_b = async {
            bw.write_all(&right).await.unwrap();
            bw.flush().await.unwrap();
            bw.shutdown().await.unwrap();
        };
        let read_a = async {
            let mut v = Vec::new();
            ar.read_to_end(&mut v).await.unwrap();
            assert_eq!(v, right);
        };
        let read_b = async {
            let mut v = Vec::new();
            br.read_to_end(&mut v).await.unwrap();
            assert_eq!(v, left);
        };
        tokio::join!(send_a, send_b, read_a, read_b);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wrong_key_and_invalid_handshake_lengths_are_rejected() {
    timeout(DEADLINE, async {
        let (a, b) = tokio::io::duplex(256);
        let wrong = PublicKey::from(&StaticSecret::from([8; 32])).to_bytes();
        let (a, b) = tokio::join!(client(a, Some(&wrong)), server(b, Some(&SECRET)));
        assert!(a.is_err());
        assert_eq!(b.err().unwrap().kind(), io::ErrorKind::InvalidData);
        for n in [0, 1, 16, 47, 49, 65535] {
            for initiator in [false, true] {
                let (a, mut b) = tokio::io::duplex(256);
                b.write_u16(n).await.unwrap();
                // Leave b open: rejection must depend on the length, not EOF.
                let result = if initiator {
                    client(a, Some(&public_key())).await
                } else {
                    server(a, Some(&SECRET)).await
                };
                assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
            }
        }
    })
    .await
    .unwrap();
}

// A raw responder exposes the transport CipherState for malformed-wire tests.
async fn raw_server(
    mut wire: tokio::io::DuplexStream,
) -> (tokio::io::DuplexStream, snow::TransportState) {
    let params: NoiseParams = "Noise_NK_25519_ChaChaPoly_BLAKE2s".parse().unwrap();
    let mut hs = Builder::new(params)
        .local_private_key(&SECRET)
        .unwrap()
        .prologue(PROLOGUE)
        .unwrap()
        .build_responder()
        .unwrap();
    let first = read_handshake(&mut wire, NK_EMPTY_MESSAGE).await.unwrap();
    let mut scratch = [0; 48];
    hs.read_message(&first, &mut scratch).unwrap();
    let n = hs.write_message(&[], &mut scratch).unwrap();
    write_frame(&mut wire, &scratch[..n]).await.unwrap();
    (wire, hs.into_transport_mode().unwrap())
}

#[tokio::test]
async fn tag_only_frames_and_authentication_failure_preserve_buffered_data() {
    timeout(DEADLINE, async {
        let (a, b) = tokio::io::duplex(256);
        let public = public_key();
        let (stream, (mut wire, mut state)) = tokio::join!(client(a, Some(&public)), raw_server(b));
        let mut stream = stream.unwrap();
        let mut encrypted = [0; 64];
        let n = state.write_message(&[], &mut encrypted).unwrap();
        write_frame(&mut wire, &encrypted[..n]).await.unwrap();
        let n = state
            .write_message(b"before-error", &mut encrypted)
            .unwrap();
        write_frame(&mut wire, &encrypted[..n]).await.unwrap();
        let n = state.write_message(b"tampered", &mut encrypted).unwrap();
        encrypted[n - 1] ^= 1;
        write_frame(&mut wire, &encrypted[..n]).await.unwrap();
        let mut got = [0; 12];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"before-error");
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            stream.flush().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn truncated_frames_are_errors_and_clean_eof_is_not() {
    timeout(DEADLINE, async {
        for (frame, expected) in [
            (vec![], None),
            (vec![0], Some(io::ErrorKind::UnexpectedEof)),
            (vec![0, 0], Some(io::ErrorKind::InvalidData)),
            (vec![0, 16, 1, 2], Some(io::ErrorKind::UnexpectedEof)),
            (vec![0, 1, 0], Some(io::ErrorKind::InvalidData)),
        ] {
            let (a, b) = tokio::io::duplex(256);
            let public = public_key();
            let (stream, (mut wire, _)) = tokio::join!(client(a, Some(&public)), raw_server(b));
            let mut stream = stream.unwrap();
            wire.write_all(&frame).await.unwrap();
            wire.shutdown().await.unwrap();
            let mut one = [0];
            let result = stream.read(&mut one).await;
            if let Some(kind) = expected {
                assert_eq!(result.unwrap_err().kind(), kind);
            } else {
                assert_eq!(result.unwrap(), 0);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn flush_waits_for_wire_and_drop_releases_blocked_pumps() {
    timeout(DEADLINE, async {
        let (a, b) = tokio::io::duplex(64);
        let public = public_key();
        let (stream, (mut wire, mut state)) = tokio::join!(client(a, Some(&public)), raw_server(b));
        let mut stream = stream.unwrap();
        stream.write_all(b"flush").await.unwrap();
        let mut frame = Vec::new();
        assert!(read_frame_into(&mut wire, &mut frame).await.unwrap());
        let mut plain = [0; 32];
        let n = state.read_message(&frame, &mut plain).unwrap();
        assert_eq!(&plain[..n], b"flush");
        stream.flush().await.unwrap();
        stream.write_all(&[7; 8192]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(20), stream.flush())
                .await
                .is_err()
        );
        let handles: Vec<_> = stream.tasks.iter().map(JoinHandle::abort_handle).collect();
        drop(stream);
        for _ in 0..100 {
            if handles.iter().all(tokio::task::AbortHandle::is_finished) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(handles.iter().all(tokio::task::AbortHandle::is_finished));
        let mut remaining = Vec::new();
        wire.read_to_end(&mut remaining).await.unwrap();
        assert!(remaining.len() <= 64);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_handshake_releases_underlying_connection() {
    timeout(DEADLINE, async {
        let (a, mut b) = tokio::io::duplex(256);
        assert!(
            timeout(Duration::from_millis(20), client(a, Some(&public_key())))
                .await
                .is_err()
        );
        let mut received = Vec::new();
        b.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), 50);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires Go and the read-only SlowDNS Xray baseline"]
async fn independent_go_noise_client_and_server() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = tokio::process::Command::new("python3")
        .arg(root.join("testing/interop/slowdns/build_noise_peer.py"))
        .current_dir(root)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for initiator in [false, true] {
        timeout(Duration::from_secs(30), async {
            let mut peer =
                tokio::process::Command::new(root.join("target/interop/slowdns-noise-peer"))
                    .arg(if initiator { "server" } else { "client" })
                    .arg(crate::common::hex::encode(if initiator {
                        SECRET
                    } else {
                        public_key()
                    }))
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap();
            let wire = crate::common::net::CncConnection::new(
                peer.stdout.take().unwrap(),
                peer.stdin.take().unwrap(),
                None,
                None,
            );
            let mut stream = if initiator {
                client(wire, Some(&public_key())).await.unwrap()
            } else {
                server(wire, Some(&SECRET)).await.unwrap()
            };
            if initiator {
                let payload = (0..300_017).map(|i| (i * 37) as u8).collect::<Vec<_>>();
                let (mut reader, mut writer) = tokio::io::split(&mut stream);
                let mut got = vec![0; payload.len()];
                let (sent, received) =
                    tokio::join!(writer.write_all(&payload), reader.read_exact(&mut got));
                sent.unwrap();
                received.unwrap();
                assert_eq!(got, payload);
                writer.flush().await.unwrap();
            } else {
                let mut remaining = 300_017;
                let mut chunk = [0; 8192];
                while remaining > 0 {
                    let n = stream
                        .read(&mut chunk[..remaining.min(8192)])
                        .await
                        .unwrap();
                    assert!(n > 0);
                    stream.write_all(&chunk[..n]).await.unwrap();
                    remaining -= n;
                }
                stream.flush().await.unwrap();
            }
            let output = peer.wait_with_output().await.unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn no_key_nn_pair_echoes() {
    timeout(DEADLINE, async {
        let (a, b) = tokio::io::duplex(256);
        let (a, b) = tokio::join!(client(a, None), server(b, None));
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        a.write_all(b"no-key slowdns").await.unwrap();
        a.flush().await.unwrap();
        let mut buf = [0u8; 14];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"no-key slowdns");
        b.write_all(&buf).await.unwrap();
        b.flush().await.unwrap();
        a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"no-key slowdns");
    })
    .await
    .unwrap();
}
