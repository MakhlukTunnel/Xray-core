use super::{h2_conn::Client, http};
use std::{net::SocketAddr, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

#[derive(Debug, PartialEq, Eq)]
struct Wire {
    settings: Vec<u8>,
    connection_credit: u32,
    headers: Vec<Vec<u8>>,
}
async fn wire_peer() -> (SocketAddr, tokio::task::JoinHandle<Wire>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        socket
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut result = Wire {
            settings: Vec::new(),
            connection_credit: 0,
            headers: Vec::new(),
        };
        let mut block = Vec::new();
        let mut stream = 0;
        loop {
            let mut head = [0u8; 9];
            socket.read_exact(&mut head).await.unwrap();
            let length =
                (usize::from(head[0]) << 16) | (usize::from(head[1]) << 8) | usize::from(head[2]);
            let id = u32::from_be_bytes(head[5..9].try_into().unwrap()) & 0x7fff_ffff;
            let mut payload = vec![0; length];
            socket.read_exact(&mut payload).await.unwrap();
            match head[3] {
                4 if head[4] & 1 == 0 => {
                    assert!(result.settings.is_empty());
                    result.settings = payload;
                    socket
                        .write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
                        .await
                        .unwrap();
                }
                4 => assert!(payload.is_empty(), "SETTINGS ACK must be empty"),
                8 if id == 0 => {
                    result.connection_credit +=
                        u32::from_be_bytes(payload.try_into().unwrap()) & 0x7fff_ffff;
                }
                1 | 9 => {
                    if head[3] == 1 {
                        assert!(block.is_empty());
                        stream = id;
                    }
                    assert_eq!(stream, id);
                    assert_eq!(head[4] & (8 | 32), 0, "padding/priority must be absent");
                    block.extend(payload);
                    if head[4] & 4 != 0 {
                        result.headers.push(std::mem::take(&mut block));
                        let mut response = vec![0, 0, 1, 1, 5];
                        response.extend_from_slice(&id.to_be_bytes());
                        response.push(0x88); // HPACK :status=200
                        socket.write_all(&response).await.unwrap();
                        if result.headers.len() == 5 {
                            return result;
                        }
                    }
                }
                other => panic!("unexpected client frame {other}"),
            }
        }
    });
    (address, task)
}

#[tokio::test]
#[ignore = "requires primary x/net/http2 client for exact SETTINGS/window/HPACK comparison"]
async fn independent_go_h2_opening_settings_credit_and_header_blocks() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let dir = std::env::temp_dir().join(format!(
            "xray-inc58-h2-wire-{}",
            crate::common::uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("peer");
        let output = tokio::process::Command::new("go")
            .args(["build", "-mod=readonly", "-o"])
            .arg(&exe)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/transport/internet/splithttp/testdata/h2_headers.go"
            ))
            .current_dir("/root/Xray-core")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let (address, peer) = wire_peer().await;
        let output = tokio::process::Command::new(&exe)
            .arg(address.to_string())
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let go = peer.await.unwrap();
        let (address, peer) = wire_peer().await;
        let stop = CancellationToken::new();
        let client = Client::connect(
            Box::pin(tokio::net::TcpStream::connect(address).await.unwrap()),
            stop.clone(),
        )
        .await
        .unwrap();
        for (path, name, value) in [
            ("/first?x=1", "x-test", "one".to_string()),
            ("/second?x=2", "x-test", "one".to_string()),
            ("/first?x=1", "authorization", "Bearer x".to_string()),
            ("/large", "x-large", "a".repeat(3500)),
            ("/large", "x-large", "a".repeat(3500)),
        ] {
            let request = ::http::Request::builder()
                .method("GET")
                .uri(format!("http://wire.example{path}"))
                .header(name, value)
                .body(http::empty())
                .unwrap();
            let response = client
                .request(request, None, CancellationToken::new())
                .unwrap()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
        }
        let rust = peer.await.unwrap();
        stop.cancel();
        assert_eq!(rust, go);
        assert_eq!(rust.connection_credit, 1 << 30);
        assert_eq!(rust.headers.len(), 5);
        eprintln!(
            "Go/Rust H2 opening SETTINGS, connection credit and five exact HPACK blocks matched"
        );
        std::fs::remove_dir_all(dir).unwrap();
    })
    .await
    .expect("H2 wire comparison stalled");
}
