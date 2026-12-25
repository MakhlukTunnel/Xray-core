use super::*;
use crate::common::crypto::x25519::{PublicKey, StaticSecret};
use std::time::Duration;
use tokio::time::timeout;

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

// A raw responder exposes the transport state for malformed-wire tests.
async fn raw_server(
    mut wire: tokio::io::DuplexStream,
) -> (tokio::io::DuplexStream, TransportState) {
    let mut hs = Handshake::responder(Some(&SECRET), rand::random());
    let first = read_handshake(&mut wire, NK_EMPTY_MESSAGE).await.unwrap();
    hs.read_first(&first).unwrap();
    let message = hs.write_second().unwrap();
    write_frame(&mut wire, &message).await.unwrap();
    (wire, hs.into_transport())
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

// Known-answer vectors captured from snow 0.10 (fixed ephemeral keys
// [1; 32] initiator / [2; 32] responder, static secret [9; 32],
// prologue above) before the crate was removed: handshake messages
// and the first two transport messages in each direction must stay
// byte-identical for both NK and NN, or deployed peers break.
#[test]
fn known_answer_vectors_match_snow() {
    // (nk, msg1, msg2, initiator#1 "hello slowdns", responder#1
    //  "reply!", initiator#2 "", responder#2 [7; 64])
    let cases: [(bool, &str, &str, &str, &str, &str, &str); 2] = [
        (
            true,
            "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209d2de5e7202eae0d21bda5c9e965b7eb2",
            "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59095586fa2f50cd3fe6581e4dcf354e20",
            "88158db26924e4c5f55691bc4b93b7b1a395429c1a537d4dbf734548f1",
            "d23e151214c166fe6550769d893b15bfc058cd76c09b",
            "6e078059f8ee093ead7e85f39ed1d7d0",
            "e4a75aa6c75a2ff9a5dad08c2153f741cff838357bef1fe4f42974ab55490185383cd012cd3a83cd5c3aea61060804544ca9c9d270d66a28f161859f347847179c9a52497885d3249a6d5db5cf3c77b0",
        ),
        (
            false,
            "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209",
            "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d5996084d5c7e0151c21aaf83b331e0adfd",
            "b7330c15080c1af801bc1bac475059da659857907135cc5dc4f5833e01",
            "9444b36654bbde2936fdae7cf24fb2c28c7a2971520d",
            "390efd20c17db286b526355f92816896",
            "b7680056c9305d799b24c80328847aef562a742bd376752ba60e979ed4f9a5ef11bd5eaeb7a614679affe77765b8561cbf983799a86ef3126037ad305bed39748d8f22643146783a431d82a91410c787",
        ),
    ];
    for (nk, msg1, msg2, i1, r1, i2, r2) in cases {
        let public = public_key();
        let mut ini = Handshake::initiator(nk.then_some(&public), [1; 32]);
        let mut res = Handshake::responder(nk.then_some(&SECRET), [2; 32]);
        let first = ini.write_first().unwrap();
        assert_eq!(crate::common::hex::encode(&first), msg1, "nk={nk} msg1");
        res.read_first(&first).unwrap();
        let second = res.write_second().unwrap();
        assert_eq!(crate::common::hex::encode(&second), msg2, "nk={nk} msg2");
        ini.read_second(&second).unwrap();
        let mut it = ini.into_transport();
        let mut rt = res.into_transport();
        let mut buf = [0u8; 128];
        let n = it.write_message(b"hello slowdns", &mut buf).unwrap();
        assert_eq!(crate::common::hex::encode(&buf[..n]), i1, "nk={nk} i1");
        let n = rt.write_message(b"reply!", &mut buf).unwrap();
        assert_eq!(crate::common::hex::encode(&buf[..n]), r1, "nk={nk} r1");
        let n = it.write_message(&[], &mut buf).unwrap();
        assert_eq!(crate::common::hex::encode(&buf[..n]), i2, "nk={nk} i2");
        let n = rt.write_message(&[7; 64], &mut buf).unwrap();
        assert_eq!(crate::common::hex::encode(&buf[..n]), r2, "nk={nk} r2");
    }
}

#[test]
fn small_order_keys_are_rejected() {
    // All-zero is a small-order point: DH output would be all zero
    // (Go curve25519.X25519 errors the same way), never a real peer.
    let mut ini = Handshake::initiator(Some(&[0; 32]), [1; 32]);
    assert_eq!(
        ini.write_first().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut res = Handshake::responder(Some(&SECRET), [2; 32]);
    assert_eq!(
        res.read_first(&[0; 48]).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut res = Handshake::responder(None, [2; 32]);
    res.read_first(&[0; 32]).unwrap();
    assert_eq!(
        res.write_second().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}
