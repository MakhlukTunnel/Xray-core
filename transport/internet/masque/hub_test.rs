//! Increment 171: hub cases mirroring Go `hub_test.go`
//! (serverVersions, pathMatcher, request rejection, ServerConn
//! answers). The accept/reject cases use the recording answer
//! double; wire-level answers are covered by the loopback and
//! interop tests in `dialer_test.rs`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use super::DEFAULT_PATH;
use super::conn::{Answer, ServerConn, ServerRequest};
use super::connectip::conn::DatagramIo;
use super::hub::{PathMatcher, server_versions};

#[test]
fn server_versions_cases() {
    for (alpn, want_h2, want_h3) in [
        (vec![], false, true),
        (vec!["h3"], false, true),
        (vec!["h2"], true, false),
        (vec!["h2", "http/1.1"], true, false),
        (vec!["h3", "h2"], true, true),
        (vec!["http/1.1"], false, true),
    ] {
        let alpn: Vec<String> = alpn.into_iter().map(str::to_string).collect();
        assert_eq!(server_versions(&alpn), (want_h2, want_h3), "{alpn:?}");
    }
}

#[test]
fn path_matcher_cases() {
    for (path, request, want) in [
        (DEFAULT_PATH, "/.well-known/masque/ip/*/*/", true),
        (DEFAULT_PATH, "/.well-known/masque/ip/%2A/%2A/", true),
        (DEFAULT_PATH, "/.well-known/masque/ip/*/*", false),
        (DEFAULT_PATH, "/.well-known/masque/ip/*/*/?x=1", false),
        (DEFAULT_PATH, "/.well-known/masque/ip/192.0.2.1/6/", false),
        (
            "/masque?target=*&ipproto=*",
            "/masque?ipproto=*&target=*",
            true,
        ),
        ("/masque?target=*&ipproto=*", "/masque?target=*", false),
    ] {
        let matcher = PathMatcher::new(path).unwrap();
        assert_eq!(matcher.matches(request), want, "{path} vs {request}");
    }
    assert!(PathMatcher::new("masque").is_err());
}

fn recording_conn() -> (
    Arc<ServerConn>,
    Arc<StdMutex<Option<(u16, HashMap<String, Vec<String>>)>>>,
) {
    let status = Arc::new(StdMutex::new(None));
    // A capsule-mode connectip Conn over in-memory streams.
    let (client_io, _server_io) = tokio::io::duplex(64 * 1024);
    let (read_half, write_half) = tokio::io::split(client_io);
    struct Send(tokio::io::WriteHalf<tokio::io::DuplexStream>);
    impl super::connectip::conn::CapsuleSendStream for Send {
        fn send_data<'a>(
            &'a mut self,
            data: bytes::Bytes,
        ) -> super::connectip::conn::BoxFuture<'a, crate::common::errors::Result<()>> {
            Box::pin(async move {
                use tokio::io::AsyncWriteExt;
                self.0
                    .write_all(&data)
                    .await
                    .map_err(crate::common::errors::Error::Io)
            })
        }
        fn finish<'a>(
            &'a mut self,
        ) -> super::connectip::conn::BoxFuture<'a, crate::common::errors::Result<()>> {
            Box::pin(async move {
                use tokio::io::AsyncWriteExt;
                self.0
                    .shutdown()
                    .await
                    .map_err(crate::common::errors::Error::Io)
            })
        }
        fn cancel_write(&mut self, _code: h3::error::Code) {}
    }
    struct Recv(tokio::io::ReadHalf<tokio::io::DuplexStream>);
    impl super::connectip::conn::CapsuleRecvStream for Recv {
        fn recv_data<'a>(
            &'a mut self,
        ) -> super::connectip::conn::BoxFuture<
            'a,
            crate::common::errors::Result<Option<bytes::Bytes>>,
        > {
            Box::pin(async move {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 4096];
                match self.0.read(&mut buf).await {
                    Ok(0) => Ok(None),
                    Ok(n) => Ok(Some(bytes::Bytes::copy_from_slice(&buf[..n]))),
                    Err(e) => Err(crate::common::errors::Error::Io(e)),
                }
            })
        }
        fn cancel_read(&mut self, _code: h3::error::Code) {}
    }
    let ip_conn = super::connectip::conn::Conn::new(
        Send(write_half),
        Recv(read_half),
        DatagramIo::Capsule,
        false,
    );
    let conn = ServerConn::new(
        ServerRequest {
            method: "CONNECT".into(),
            protocol: "connect-ip".into(),
            path: DEFAULT_PATH.into(),
            authority: "proxy.example".into(),
            headers: HashMap::from([
                (":protocol".into(), vec!["connect-ip".into()]),
                ("capsule-protocol".into(), vec!["?1".into()]),
            ]),
        },
        Answer::Record {
            status: status.clone(),
            ip_conn,
        },
        None,
        None,
    );
    (conn, status)
}

#[tokio::test]
async fn server_conn_reject() {
    let (conn, status) = recording_conn();
    assert_eq!(conn.request().header(":protocol"), Some("connect-ip"));
    conn.reject(401, &[("WWW-Authenticate".into(), "Basic".into())])
        .await;
    conn.close().await;
    let (code, headers) = status.lock().unwrap().clone().unwrap();
    assert_eq!(code, 401);
    assert_eq!(headers["WWW-Authenticate"], vec!["Basic".to_string()]);
}

#[tokio::test]
async fn server_conn_no_answer_is_500() {
    let (conn, status) = recording_conn();
    conn.close().await;
    assert_eq!(status.lock().unwrap().as_ref().unwrap().0, 500);
}

#[tokio::test]
async fn server_conn_accept_once() {
    let (conn, status) = recording_conn();
    let ip_conn = conn.accept().await.unwrap();
    assert!(conn.accept().await.is_err());
    conn.reject(403, &[]).await;
    let (code, headers) = status.lock().unwrap().clone().unwrap();
    assert_eq!(code, 200);
    assert_eq!(headers["Capsule-Protocol"], vec!["?1".to_string()]);
    let _ = ip_conn.close().await;
    conn.close().await;
}
