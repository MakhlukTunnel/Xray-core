//! Raw-wire framing contract: these tests drive the bridge with hand-built
//! frames and parse the frames it emits by hand, so they pin fragmentation,
//! ping/pong and masking independently of the codec under test.
use super::connection::bridge_ws_stream;
use super::protocol::{Role, client_request, derive_accept_key};
use crate::common::net::BoxStream;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const MASK: [u8; 4] = [1, 2, 3, 4];

fn bridged(role: Role) -> (BoxStream, DuplexStream) {
    let (peer, network) = tokio::io::duplex(64 * 1024);
    (bridge_ws_stream(Box::pin(network), role, 0), peer)
}

/// Hand-built frame with minimal length encoding.
fn frame(fin: bool, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    frame_with_length(fin, opcode, payload, mask, None)
}

/// `force_length_bytes` selects a non-minimal 126/127 length encoding.
fn frame_with_length(
    fin: bool,
    opcode: u8,
    payload: &[u8],
    mask: Option<[u8; 4]>,
    force_length_bytes: Option<usize>,
) -> Vec<u8> {
    let mut wire = vec![(if fin { 0x80 } else { 0 }) | opcode];
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    let length_bytes = force_length_bytes.unwrap_or(match payload.len() {
        0..=125 => 0,
        126..=65535 => 2,
        _ => 8,
    });
    match length_bytes {
        0 => wire.push(mask_bit | payload.len() as u8),
        2 => {
            wire.push(mask_bit | 126);
            wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        _ => {
            wire.push(mask_bit | 127);
            wire.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    match mask {
        Some(mask) => {
            wire.extend_from_slice(&mask);
            wire.extend(
                payload
                    .iter()
                    .enumerate()
                    .map(|(index, byte)| byte ^ mask[index & 3]),
            );
        }
        None => wire.extend_from_slice(payload),
    }
    wire
}

struct RawFrame {
    fin: bool,
    opcode: u8,
    masked: bool,
    length_byte: u8,
    payload: Vec<u8>,
}

async fn read_frame(peer: &mut DuplexStream) -> RawFrame {
    read_frame_opt(peer).await.expect("frame, not EOF")
}

/// `None` on EOF before a frame header (connection fully closed).
async fn read_frame_opt(peer: &mut DuplexStream) -> Option<RawFrame> {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut head = [0u8; 2];
        match peer.read_exact(&mut head).await {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return None,
            Err(error) => panic!("read frame head: {error}"),
        }
        let length = match head[1] & 0x7f {
            126 => peer.read_u16().await.unwrap() as u64,
            127 => peer.read_u64().await.unwrap(),
            short => short as u64,
        };
        let mask = if head[1] & 0x80 != 0 {
            let mut mask = [0u8; 4];
            peer.read_exact(&mut mask).await.unwrap();
            Some(mask)
        } else {
            None
        };
        let mut payload = vec![0u8; length as usize];
        peer.read_exact(&mut payload).await.unwrap();
        if let Some(mask) = mask {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index & 3];
            }
        }
        Some(RawFrame {
            fin: head[0] & 0x80 != 0,
            opcode: head[0] & 0x0f,
            masked: mask.is_some(),
            length_byte: head[1] & 0x7f,
            payload,
        })
    })
    .await
    .expect("frame within 2s")
}

async fn expect_no_frame(peer: &mut DuplexStream) {
    // Either silence or a fully closed connection proves no extra frame.
    match tokio::time::timeout(Duration::from_millis(150), read_frame_opt(peer)).await {
        Err(_) | Ok(None) => {}
        Ok(Some(_)) => panic!("unexpected extra frame"),
    }
}

async fn expect_app_eof(app: &mut BoxStream) {
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), app.read(&mut byte))
        .await
        .expect("app EOF within 2s")
        .unwrap();
    assert_eq!(read, 0, "expected app EOF");
}

#[tokio::test]
async fn client_fragmentation_ping_pong_masking_and_close() {
    let (mut app, mut peer) = bridged(Role::Client);
    // Fragmented binary with a ping interleaved: the pong goes out at once,
    // the message surfaces only once the final fragment lands.
    peer.write_all(&frame(false, 2, b"hel", None))
        .await
        .unwrap();
    peer.write_all(&frame(true, 9, b"probe", None))
        .await
        .unwrap();
    let pong = read_frame(&mut peer).await;
    assert_eq!(
        (pong.opcode, pong.masked, pong.payload.as_slice()),
        (10, true, b"probe".as_slice())
    );
    expect_no_frame(&mut peer).await;
    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(150), app.read(&mut buf))
            .await
            .is_err(),
        "partial fragmented message delivered early"
    );
    peer.write_all(&frame(false, 0, b"lo ", None))
        .await
        .unwrap();
    peer.write_all(&frame(true, 0, b"world", None))
        .await
        .unwrap();
    app.read_exact(&mut buf[..11]).await.unwrap();
    assert_eq!(&buf[..11], b"hello world");

    // App writes leave as one masked binary frame; a received pong is
    // swallowed without a reply.
    peer.write_all(&frame(true, 10, b"ignored", None))
        .await
        .unwrap();
    app.write_all(b"request").await.unwrap();
    app.flush().await.unwrap();
    let sent = read_frame(&mut peer).await;
    assert!(sent.fin && sent.masked);
    assert_eq!(
        (sent.opcode, sent.payload.as_slice()),
        (2, b"request".as_slice())
    );

    // App EOF sends close 1000, masked; a ping after our close gets no
    // pong, and the peer's close reply ends the app stream.
    app.shutdown().await.unwrap();
    let close = read_frame(&mut peer).await;
    assert_eq!(
        (close.opcode, close.masked, close.payload.as_slice()),
        (8, true, [0x03, 0xe8].as_slice())
    );
    peer.write_all(&frame(true, 9, b"late", None))
        .await
        .unwrap();
    peer.write_all(&frame(true, 8, &[0x03, 0xe8], None))
        .await
        .unwrap();
    expect_app_eof(&mut app).await;
    expect_no_frame(&mut peer).await;
}

#[tokio::test]
async fn server_masking_text_utf8_fragments_and_length_encodings() {
    let (mut app, mut peer) = bridged(Role::Server);
    // Text split inside a multi-byte UTF-8 sequence, masked as clients must.
    peer.write_all(&frame(false, 1, b"h\xc3", Some(MASK)))
        .await
        .unwrap();
    peer.write_all(&frame(true, 0, b"\xa9llo", Some(MASK)))
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    app.read_exact(&mut buf[..6]).await.unwrap();
    assert_eq!(&buf[..6], "héllo".as_bytes());

    // Non-minimal length encodings are accepted, as tungstenite accepted.
    peer.write_all(&frame_with_length(true, 2, b"abc", Some(MASK), Some(2)))
        .await
        .unwrap();
    peer.write_all(&frame_with_length(true, 2, b"d", Some(MASK), Some(8)))
        .await
        .unwrap();
    app.read_exact(&mut buf[..4]).await.unwrap();
    assert_eq!(&buf[..4], b"abcd");

    // Max-size ping is answered with an unmasked pong echoing the payload.
    peer.write_all(&frame(true, 9, &[7u8; 125], Some(MASK)))
        .await
        .unwrap();
    let pong = read_frame(&mut peer).await;
    assert_eq!((pong.opcode, pong.masked), (10, false));
    assert_eq!(pong.payload, vec![7u8; 125]);
    expect_no_frame(&mut peer).await;

    // Server data frames are unmasked and use the 126 length form at 126+.
    app.write_all(&[9u8; 126]).await.unwrap();
    app.flush().await.unwrap();
    let sent = read_frame(&mut peer).await;
    assert_eq!(
        (sent.opcode, sent.masked, sent.length_byte),
        (2, false, 126)
    );
    assert_eq!(sent.payload, vec![9u8; 126]);

    // Peer close is echoed with the same code and reason, then app EOF.
    let mut close_payload = 1001u16.to_be_bytes().to_vec();
    close_payload.extend_from_slice(b"bye");
    peer.write_all(&frame(true, 8, &close_payload, Some(MASK)))
        .await
        .unwrap();
    let reply = read_frame(&mut peer).await;
    assert_eq!((reply.opcode, reply.masked), (8, false));
    assert_eq!(reply.payload, close_payload);
    expect_app_eof(&mut app).await;
}

#[tokio::test]
async fn close_reply_code_rules() {
    for (sent, expected) in [
        (Vec::new(), Vec::new()),
        (
            1000u16.to_be_bytes().to_vec(),
            1000u16.to_be_bytes().to_vec(),
        ),
        (
            3000u16.to_be_bytes().to_vec(),
            3000u16.to_be_bytes().to_vec(),
        ),
        (
            1005u16.to_be_bytes().to_vec(),
            [1002u16.to_be_bytes().as_slice(), b"Protocol violation"].concat(),
        ),
        (
            1015u16.to_be_bytes().to_vec(),
            [1002u16.to_be_bytes().as_slice(), b"Protocol violation"].concat(),
        ),
        (
            5000u16.to_be_bytes().to_vec(),
            [1002u16.to_be_bytes().as_slice(), b"Protocol violation"].concat(),
        ),
    ] {
        let (mut app, mut peer) = bridged(Role::Server);
        peer.write_all(&frame(true, 8, &sent, Some(MASK)))
            .await
            .unwrap();
        let reply = read_frame(&mut peer).await;
        assert_eq!(reply.opcode, 8, "sent {sent:?}");
        assert_eq!(reply.payload, expected, "sent {sent:?}");
        expect_app_eof(&mut app).await;
    }
}

#[tokio::test]
async fn protocol_violations_end_stream_without_reply() {
    let oversized_header = {
        let mut wire = vec![0x82, 0xff];
        wire.extend_from_slice(&((16u64 << 20) + 1).to_be_bytes());
        wire.extend_from_slice(&MASK);
        wire
    };
    let cases: Vec<(&str, Role, Vec<u8>)> = vec![
        (
            "unmasked client frame",
            Role::Server,
            frame(true, 2, b"x", None),
        ),
        (
            "masked server frame",
            Role::Client,
            frame(true, 2, b"x", Some(MASK)),
        ),
        ("RSV bit set", Role::Server, {
            let mut wire = frame(true, 2, b"x", Some(MASK));
            wire[0] |= 0x40;
            wire
        }),
        (
            "reserved opcode",
            Role::Server,
            frame(true, 3, b"x", Some(MASK)),
        ),
        (
            "fragmented ping",
            Role::Server,
            frame(false, 9, b"x", Some(MASK)),
        ),
        (
            "oversized ping",
            Role::Server,
            frame(true, 9, &[0u8; 126], Some(MASK)),
        ),
        (
            "continuation without start",
            Role::Server,
            frame(true, 0, b"x", Some(MASK)),
        ),
        (
            "data frame during fragment",
            Role::Server,
            [
                frame(false, 2, b"a", Some(MASK)),
                frame(true, 1, b"b", Some(MASK)),
            ]
            .concat(),
        ),
        (
            "invalid UTF-8 text",
            Role::Server,
            frame(true, 1, &[0xff], Some(MASK)),
        ),
        (
            "truncated UTF-8 at final fragment",
            Role::Server,
            frame(true, 1, b"\xc3", Some(MASK)),
        ),
        (
            "one-byte close payload",
            Role::Server,
            frame(true, 8, &[0x03], Some(MASK)),
        ),
        (
            "invalid UTF-8 close reason",
            Role::Server,
            frame(true, 8, &[0x03, 0xe8, 0xff], Some(MASK)),
        ),
        ("frame over 16 MiB", Role::Server, oversized_header),
    ];
    for (name, role, wire) in cases {
        let (mut app, mut peer) = bridged(role);
        peer.write_all(&wire).await.unwrap();
        expect_app_eof(&mut app).await;
        match tokio::time::timeout(Duration::from_millis(50), read_frame_opt(&mut peer)).await {
            Err(_) | Ok(None) => {}
            Ok(Some(_)) => panic!("{name}: unexpected reply frame"),
        }
    }
}

#[test]
fn handshake_request_and_accept_key_shape() {
    // RFC 6455 example.
    assert_eq!(
        derive_accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    let request = client_request("ws://user@example.com:8080/path?x=1").unwrap();
    let names: Vec<&str> = request.headers.keys().map(|name| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "host",
            "connection",
            "upgrade",
            "sec-websocket-version",
            "sec-websocket-key"
        ]
    );
    assert_eq!(request.headers["host"], "example.com:8080");
    assert_eq!(request.headers["connection"], "Upgrade");
    assert_eq!(request.headers["upgrade"], "websocket");
    assert_eq!(request.headers["sec-websocket-version"], "13");
    let key = request.headers["sec-websocket-key"].to_str().unwrap();
    assert_eq!(key.len(), 24);
    assert!(key.ends_with("=="));
    assert_eq!(request.uri.path_and_query().unwrap().as_str(), "/path?x=1");

    let request = client_request("wss://[::1]:9000/").unwrap();
    assert_eq!(request.headers["host"], "[::1]:9000");

    // Scheme is not policed here (the stream is already dialed/TLS-wrapped),
    // matching the request builder this replaces.
    assert!(client_request("http://example.com/").is_ok());
    assert_eq!(
        client_request("/path").err().unwrap(),
        "URL error: No host name in the URL"
    );
    // Empty host is rejected by the URI parser itself, before the
    // empty-host check can fire (same as the builder this replaces).
    assert_eq!(
        client_request("ws://@/path").err().unwrap(),
        "HTTP format error: invalid authority"
    );
    assert!(
        client_request("ws://exa mple/")
            .err()
            .unwrap()
            .starts_with("HTTP format error: ")
    );
}
