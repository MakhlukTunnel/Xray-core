use super::{
    client::{DefaultDialerClient, DialerClient},
    config::SplitHttpConfig,
    dialer::SplitHttpDialer,
};
use crate::common::net::{BoxStream, Destination};
use bytes::Bytes;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn h2_packet_write_trace_waits_for_flow_control_and_precedes_response() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for status in [200, 503] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let received = CancellationToken::new();
            let read_gate = CancellationToken::new();
            let respond_gate = CancellationToken::new();
            let (seen, read, respond) = (received.clone(), read_gate.clone(), respond_gate.clone());
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut h2 = h2::server::handshake(tcp).await.unwrap();
                while let Some(request) = h2.accept().await {
                    let (request, mut response) = request.unwrap();
                    let (seen, read, respond) = (seen.clone(), read.clone(), respond.clone());
                    tokio::spawn(async move {
                        let mut body = request.into_body();
                        let first = body.data().await.unwrap().unwrap();
                        seen.cancel();
                        read.cancelled().await;
                        let mut len = first.len();
                        body.flow_control().release_capacity(first.len()).unwrap();
                        while let Some(data) = body.data().await {
                            let data = data.unwrap();
                            len += data.len();
                            body.flow_control().release_capacity(data.len()).unwrap();
                        }
                        assert_eq!(len, 2 * 1024 * 1024);
                        respond.cancelled().await;
                        response
                            .send_response(
                                http::Response::builder().status(status).body(()).unwrap(),
                                true,
                            )
                            .unwrap();
                    });
                }
            });
            let cfg: SplitHttpConfig =
                serde_json::from_value(serde_json::json!({"mode":"packet-up","xPaddingBytes":128}))
                    .unwrap();
            let client = Arc::new(DefaultDialerClient::new(
                cfg,
                Destination::tcp(addr.ip().into(), addr.port()),
                "2",
            ));
            let wrote = CancellationToken::new();
            let (post_client, post_wrote) = (client.clone(), wrote.clone());
            let post = tokio::spawn(async move {
                post_client
                    .post_packet_traced(
                        "http://server.example/raw/",
                        "session",
                        "0",
                        vec![17; 2 * 1024 * 1024],
                        post_wrote,
                    )
                    .await
            });
            received.cancelled().await;
            assert!(
                !wrote.is_cancelled(),
                "END_STREAM cannot flush while peer withholds flow-control credit"
            );
            read_gate.cancel();
            wrote.cancelled().await;
            assert!(!post.is_finished(), "request trace must precede response");
            respond_gate.cancel();
            assert_eq!(post.await.unwrap().is_ok(), status == 200);
            assert!(
                !client.is_closed(),
                "HTTP status alone must not retire the client"
            );
            server.abort();
        }
    })
    .await
    .expect("H2 flow control/trace stalled");
}

// A wire peer holds every packet response until the whole upload arrives.
// Returning early at body production instead of END_STREAM flush would also
// fail the separate flow-control test above.
pub(super) async fn pipeline_server(
    tls: Option<Arc<crate::transport::internet::TlsServer>>,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<Vec<(u64, Vec<u8>)>>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let stream: BoxStream = if let Some(tls) = tls {
            tls.accept(Box::pin(tcp)).await.unwrap()
        } else {
            Box::pin(tcp)
        };
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let packets = Arc::new(Mutex::new(Vec::<(u64, Vec<u8>)>::new()));
        let all = CancellationToken::new();
        while let Some(request) = connection.accept().await {
            let (request, mut respond) = match request {
                Ok(request) => request,
                Err(err) if all.is_cancelled() && err.is_io() => break,
                Err(err) => panic!("H2 peer failed before the upload completed: {err}"),
            };
            let (packets, all) = (packets.clone(), all.clone());
            tokio::spawn(async move {
                if request.method() == http::Method::GET {
                    let mut response = respond
                        .send_response(
                            http::Response::builder().status(200).body(()).unwrap(),
                            false,
                        )
                        .unwrap();
                    all.cancelled().await;
                    let mut packets = packets.lock().unwrap().clone();
                    packets.sort_by_key(|(seq, _)| *seq);
                    let mut data = Bytes::from(
                        packets
                            .iter()
                            .flat_map(|(_, data)| data.iter().copied())
                            .collect::<Vec<_>>(),
                    );
                    while !data.is_empty() {
                        response.reserve_capacity(data.len());
                        let capacity = futures::future::poll_fn(|cx| response.poll_capacity(cx))
                            .await
                            .unwrap()
                            .unwrap();
                        if capacity == 0 {
                            continue;
                        }
                        let chunk = data.split_to(capacity.min(data.len()));
                        response.send_data(chunk, false).unwrap();
                    }
                    response.send_data(Bytes::new(), true).unwrap();
                } else {
                    let seq = request
                        .uri()
                        .path()
                        .rsplit('/')
                        .next()
                        .unwrap()
                        .parse()
                        .unwrap();
                    let mut body = request.into_body();
                    let mut data = Vec::new();
                    while let Some(part) = body.data().await {
                        let part = part.unwrap();
                        body.flow_control().release_capacity(part.len()).unwrap();
                        data.extend_from_slice(&part);
                    }
                    {
                        let mut packets = packets.lock().unwrap();
                        packets.push((seq, data));
                        if packets.iter().map(|(_, data)| data.len()).sum::<usize>() == 24576 {
                            let mut sequences =
                                packets.iter().map(|(seq, _)| *seq).collect::<Vec<_>>();
                            sequences.sort_unstable();
                            assert_eq!(sequences, (0..24).collect::<Vec<_>>());
                            assert!(packets.iter().all(|(_, data)| data.len() == 1024));
                            all.cancel();
                        }
                    }
                    all.cancelled().await;
                    respond
                        .send_response(http::Response::new(()), true)
                        .unwrap();
                }
            });
            // Continue driving until caller disconnects, including queued data.
        }
        let result = packets.lock().unwrap().clone();
        result
    });
    (addr, task)
}
#[tokio::test]
async fn h2_dialer_sends_all_packets_before_responses_and_preserves_sequences() {
    tokio::time::timeout(Duration::from_secs(10),async {
        let (address,server)=pipeline_server(None).await;
        let cfg:SplitHttpConfig=serde_json::from_value(serde_json::json!({"host":"server.example","path":"/pipe","mode":"packet-up","scMaxEachPostBytes":1024,"scMinPostsIntervalMs":1})).unwrap();
        let dest=Destination::tcp(address.ip().into(),address.port());let client=Arc::new(DefaultDialerClient::new(cfg.clone(),dest.clone(),"2"));
        let mut stream=SplitHttpDialer::new(cfg).dial_with_client(client,&dest).await.unwrap();
        let payload:Vec<u8>=(0..24576).map(|n|(n*31+5+(n/1024)*13)as u8).collect();stream.write_all(&payload).await.unwrap();
        let mut echo=vec![0;payload.len()];stream.read_exact(&mut echo).await.unwrap();assert_eq!(echo,payload);
        drop(stream);assert_eq!(server.await.unwrap().len(),24);
    }).await.expect("H2 uploader awaited response before next packet");
}

struct FailedUpload {
    started: CancellationToken,
    fail: CancellationToken,
}
#[async_trait::async_trait]
impl DialerClient for FailedUpload {
    fn is_closed(&self) -> bool {
        false
    }
    fn waits_for_packet_write(&self) -> bool {
        true
    }
    async fn open_stream(
        &self,
        _: &str,
        _: &str,
        _: Option<super::http::Reader>,
        _: bool,
    ) -> crate::common::errors::Result<(
        super::http::Reader,
        Option<std::net::SocketAddr>,
        Option<std::net::SocketAddr>,
    )> {
        Ok((Box::pin(tokio::io::empty()), None, None))
    }
    async fn post_packet(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: Vec<u8>,
    ) -> crate::common::errors::Result<()> {
        self.started.cancel();
        self.fail.cancelled().await;
        Err(crate::common::errors::Error::Closed)
    }
}
#[tokio::test]
async fn packet_upload_error_interrupts_bounded_pipe_and_wakes_writer() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let client = Arc::new(FailedUpload {
            started: CancellationToken::new(),
            fail: CancellationToken::new(),
        });
        let cfg: SplitHttpConfig = serde_json::from_value(
            serde_json::json!({"mode":"packet-up","scMaxEachPostBytes":1024}),
        )
        .unwrap();
        let mut stream = SplitHttpDialer::new(cfg)
            .dial_with_client(
                client.clone(),
                &Destination::tcp("127.0.0.1".parse().unwrap(), 1),
            )
            .await
            .unwrap();
        let writer = tokio::spawn(async move { stream.write_all(&vec![0; 1024 * 1024]).await });
        client.started.cancelled().await;
        assert!(!writer.is_finished());
        client.fail.cancel();
        assert_eq!(
            writer.await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    })
    .await
    .expect("failed upload left its writer blocked");
}

#[tokio::test]
#[ignore = "requires primary Go XHTTP client and TLS HTTP/2 peer"]
async fn independent_go_h2_upload_pipeline_before_responses() {
    tokio::time::timeout(Duration::from_secs(90),async {
        let dir=std::env::temp_dir().join(format!("xray-inc54-pipeline-{}",uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();let exe=dir.join("peer");
        let output=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&exe).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/transport/internet/splithttp/testdata/peer.go")).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        let mut cases=Vec::new();let mut expected=Vec::new();
        for max in [1usize,64,1000,8191,8192,10000,16384,20000] {
            for lengths in [vec![],vec![0],vec![8192,8192],vec![8192,8192,1],vec![5,6,7],vec![100,5000,100,8192]] {
                cases.push(serde_json::json!({"max":max,"buffers":lengths}));
                let mut batch=crate::common::buf::MultiBuffer::new();let mut full=Vec::new();
                for (i,size) in lengths.into_iter().enumerate(){let data=vec![i as u8;size];full.extend_from_slice(&data);batch.push(crate::common::buf::Buffer::from_bytes(&data));}
                let packets=super::upload_writer::split_packets(batch,max);assert_eq!(packets.concat(),full);
                expected.push(packets.iter().map(Vec::len).collect::<Vec<_>>());
            }
        }
        let split_file=dir.join("split.json");std::fs::write(&split_file,serde_json::to_vec(&cases).unwrap()).unwrap();
        let result=tokio::process::Command::new(&exe).arg("split").arg(&split_file).kill_on_drop(true).output().await.unwrap();assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
        let go:Vec<Vec<usize>>=serde_json::from_slice(&result.stdout).unwrap();assert_eq!(go,expected);eprintln!("Go/Rust upload buffer split scenarios matched: {}",cases.len());
        let cert=rcgen::generate_simple_self_signed(vec!["server.example".into()]).unwrap();let pem=cert.cert.pem();let certificate=dir.join("cert.pem");std::fs::write(&certificate,&pem).unwrap();
        let server_tls=Arc::new(crate::transport::internet::TlsServer::from_pem(pem.as_bytes(),cert.key_pair.serialize_pem().as_bytes(),vec![b"h2".to_vec()]).unwrap());
        let cfg=serde_json::json!({"host":"server.example","path":"/pipe","mode":"packet-up","scMaxEachPostBytes":1024,"scMinPostsIntervalMs":1,"xmux":{"maxConnections":1}});
        let file=dir.join("client.json");std::fs::write(&file,serde_json::to_vec(&serde_json::json!({"xhttpSettings":cfg,"tlsSettings":{"alpn":["h2"],"serverName":"server.example","certificates":[{"certificateFile":certificate,"usage":"verify"}]}})).unwrap()).unwrap();
        for go in [true,false] {
            let (addr,server)=pipeline_server(Some(server_tls.clone())).await;
            if go {
                let result=tokio::process::Command::new(&exe).arg("client-pipeline").arg(&file).arg(addr.to_string()).kill_on_drop(true).output().await.unwrap();assert!(result.status.success(),"Go: {}",String::from_utf8_lossy(&result.stderr));
            } else {
                let cfg:SplitHttpConfig=serde_json::from_value(cfg.clone()).unwrap();let dest=Destination::tcp(addr.ip().into(),addr.port());
                let tls=Arc::new(crate::transport::internet::TlsClient::new_with_fingerprint_and_roots(false,vec![b"h2".to_vec()],"",&[pem.clone().into_bytes()]).unwrap());
                let client=Arc::new(DefaultDialerClient::new(cfg.clone(),dest.clone(),"2").with_tls(tls,"server.example"));
                let mut stream=SplitHttpDialer::new(cfg).dial_with_client(client,&dest).await.unwrap();let payload:Vec<u8>=(0..24576).map(|n|(n*31+5+(n/1024)*13)as u8).collect();stream.write_all(&payload).await.unwrap();let mut echo=vec![0;payload.len()];stream.read_exact(&mut echo).await.unwrap();assert_eq!(payload,echo);drop(stream);
            }
            assert_eq!(server.await.unwrap().len(),24);
        }
        eprintln!("Go/Rust H2 pipeline: 24 packet requests received before any packet response");std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("Go/Rust H2 pipeline timed out");
}

#[test]
fn packet_split_keeps_buffer_boundaries_after_first_buffer() {
    let mut batch = crate::common::buf::MultiBuffer::new();
    batch.push(crate::common::buf::Buffer::from_bytes(&vec![1; 8192]));
    batch.push(crate::common::buf::Buffer::from_bytes(&vec![2; 8192]));
    let packets = super::upload_writer::split_packets(batch, 10000);
    assert_eq!(
        packets.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![8192, 8192]
    );
}
