use super::{
    client::{DefaultDialerClient, DialerClient},
    config::SplitHttpConfig,
};
use crate::common::net::Destination;
use serde::{Deserialize, Serialize};
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Observation {
    name: String,
    success: Vec<bool>,
    closed: bool,
    dials: usize,
    reads: usize,
    writes: Vec<String>,
}
struct ScriptConn {
    state: Arc<Mutex<Observation>>,
    id: usize,
    at: usize,
}
impl AsyncRead for ScriptConn {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.state.lock().unwrap().reads += 1;
        let response = b"HTTP/1.1 503 Nope\r\nContent-Length: 0\r\n\r\n";
        buf.put_slice(&response[..response.len().min(buf.remaining())]);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ScriptConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.at += 1;
        let mut state = self.state.lock().unwrap();
        state.writes.push(String::from_utf8(data.to_vec()).unwrap());
        if state.name == "short-write" {
            return Poll::Ready(Ok(data.len() / 2));
        }
        if state.name == "fresh-failure"
            || (self.id == 1
                && self.at == 2
                && matches!(state.name.as_str(), "retry" | "retry-fresh-failure"))
            || (state.name == "retry-fresh-failure" && self.id > 1)
        {
            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(data.len()))
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
async fn observations() -> Vec<Observation> {
    let mut result = Vec::new();
    for name in [
        "body",
        "response-unread",
        "retry",
        "fresh-failure",
        "retry-fresh-failure",
        "dial-failure",
        "header",
        "cookie",
        "empty-body",
        "empty-header",
        "get-header",
        "put",
        "custom",
        "get-body",
        "get-empty-body",
        "head-empty-body",
        "delete-empty-body",
        "header-chunks",
        "cookie-chunks",
        "short-write",
    ] {
        let state = Arc::new(Mutex::new(Observation {
            name: name.into(),
            ..Default::default()
        }));
        let mut cfg = serde_json::json!({"mode":"packet-up","headers":{"User-Agent":"fixture","Accept-Encoding":"identity"},"xPaddingBytes":128,"uplinkChunkSize":8,"uplinkDataKey":"data"});
        match name {
            "header" | "empty-header" | "get-header" | "header-chunks" => {
                cfg["uplinkDataPlacement"] = serde_json::json!("header")
            }
            "cookie" | "cookie-chunks" => cfg["uplinkDataPlacement"] = serde_json::json!("cookie"),
            _ => {}
        }
        if matches!(name, "get-header" | "get-body" | "get-empty-body") {
            cfg["uplinkHTTPMethod"] = serde_json::json!("GET");
        }
        if name == "head-empty-body" {
            cfg["uplinkHTTPMethod"] = serde_json::json!("HEAD");
        }
        if name == "delete-empty-body" {
            cfg["uplinkHTTPMethod"] = serde_json::json!("DELETE");
        }
        if name == "put" {
            cfg["uplinkHTTPMethod"] = serde_json::json!("PUT");
        }
        if name == "custom" {
            cfg["headers"] = serde_json::json!({"User-Agent":"","Accept-Encoding":"identity","X-Test":"  spaced\t","Content-Length":"999","Connection":"keep-alive"});
        }
        let dial_state = state.clone();
        let client = DefaultDialerClient::new(
            serde_json::from_value(cfg).unwrap(),
            Destination::tcp("127.0.0.1".parse().unwrap(), 1),
            "1.1",
        )
        .with_tcp_dialer(Arc::new(move || {
            let state = dial_state.clone();
            Box::pin(async move {
                let (id, failed) = {
                    let mut s = state.lock().unwrap();
                    s.dials += 1;
                    (s.dials, s.name == "dial-failure")
                };
                if failed {
                    return Err(std::io::Error::other("scripted dial failure").into());
                }
                Ok(Box::pin(ScriptConn { state, id, at: 0 }) as crate::common::net::BoxStream)
            })
        }));
        for seq in ["0", "1"] {
            let payload = if name.starts_with("empty-") || name.ends_with("-empty-body") {
                Vec::new()
            } else if name.ends_with("-chunks") {
                seq.repeat(100).into_bytes()
            } else {
                format!("packet-{seq}").into_bytes()
            };
            let success = client
                .post_packet(
                    "http://server.example:8080/raw?keep=yes",
                    "session",
                    seq,
                    payload,
                )
                .await
                .is_ok();
            state.lock().unwrap().success.push(success);
        }
        state.lock().unwrap().closed = client.is_closed();
        drop(client);
        result.push(Arc::try_unwrap(state).unwrap().into_inner().unwrap());
    }
    result
}

#[tokio::test]
async fn xhttp_h1_raw_uploads_retry_pooled_writes_and_leave_responses_unread() {
    let all = observations().await;
    for item in &all {
        assert_eq!(item.reads, 0, "{}", item.name);
        assert!(!item.closed, "{}", item.name);
    }
    let retry = all.iter().find(|item| item.name == "retry").unwrap();
    assert_eq!(retry.success, vec![true, true]);
    assert_eq!(retry.dials, 2);
    assert_eq!(retry.writes.len(), 3);
    assert_eq!(
        retry.writes[1], retry.writes[2],
        "retry must preserve the entire request"
    );
    assert_eq!(
        all.iter()
            .find(|i| i.name == "retry-fresh-failure")
            .unwrap()
            .success,
        vec![true, false]
    );
}

#[tokio::test]
async fn xhttp_h1_packets_send_before_any_response_on_one_tcp_socket() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listen.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listen.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            for seq in ["0", "1", "2"] {
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                assert!(
                    line.starts_with(&format!("POST /raw/session/{seq} ")),
                    "{line}"
                );
                let mut length = 0;
                loop {
                    line.clear();
                    socket.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse::<usize>().unwrap();
                    }
                }
                let mut data = vec![0; length];
                socket.read_exact(&mut data).await.unwrap();
                assert_eq!(data, b"packet");
            }
            // No response was available while all three uploads completed.
            socket
                .get_mut()
                .write_all(b"HTTP/1.1 503 Nope\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let cfg: SplitHttpConfig =
            serde_json::from_value(serde_json::json!({"path":"/raw","xPaddingBytes":128})).unwrap();
        let client = DefaultDialerClient::new(
            cfg,
            Destination::tcp(address.ip().into(), address.port()),
            "1.1",
        );
        for seq in ["0", "1", "2"] {
            client
                .post_packet(
                    "http://server.example/raw/",
                    "session",
                    seq,
                    b"packet".to_vec(),
                )
                .await
                .unwrap();
        }
        server.await.unwrap();
    })
    .await
    .expect("H1 packet upload awaited a response");
}

#[tokio::test]
#[ignore = "requires read-only primary Go overlay for PostPacket"]
async fn independent_go_xhttp_h1_packet_wire_retry_and_unread_responses() {
    tokio::time::timeout(std::time::Duration::from_secs(90),async {
        let dir=std::env::temp_dir().join(format!("xray-inc53-h1-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();
        let output=dir.join("go.json");
        let fixture=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("transport/internet/splithttp/testdata/h1_test.go");
        let overlay=dir.join("overlay.json");std::fs::write(&overlay,serde_json::to_vec(&serde_json::json!({"Replace":{"/root/Xray-core/transport/internet/splithttp/xray_rust_h1_test.go":fixture}})).unwrap()).unwrap();
        let run=tokio::process::Command::new("go").args(["test","-mod=readonly","-overlay"]).arg(&overlay).args(["./transport/internet/splithttp","-run","^TestXrayRustH1Packets$","-count=1","-timeout=30s"]).env("XRAY_H1_FIXTURE",&output).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();
        assert!(run.status.success(),"{}\n{}",String::from_utf8_lossy(&run.stdout),String::from_utf8_lossy(&run.stderr));
        let expected:Vec<Observation>=serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
        let actual=observations().await;
        for (go,rust) in expected.iter().zip(&actual) {assert_eq!(go,rust,"case {}",go.name);}
        assert_eq!(expected.len(),actual.len());eprintln!("Go/Rust H1 packet wire and retry traces matched: {}",actual.len());
        std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("H1 Go differential timeout");
}
