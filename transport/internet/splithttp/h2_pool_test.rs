//! Independent peers constrain SETTINGS_MAX_CONCURRENT_STREAMS while six XHTTP
//! streams remain live. A single-connection queue deadlocks this scenario.
use super::{
    client::{DefaultDialerClient, DialerClient},
    config::SplitHttpConfig,
    dialer::SplitHttpDialer,
};
use crate::{
    common::net::{BoxStream, Destination},
    transport::internet::{TlsClient, TlsServer},
};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn h2_upload_reset_after_driver_shutdown_releases_stream() {
    let (client, _peer) = tokio::io::duplex(65536);
    let (mut sender, driver) = h2::client::handshake(client).await.unwrap();
    let driver = tokio::spawn(driver);
    let (response, mut upload) = sender
        .send_request(
            http::Request::post("https://server.example/upload")
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    // An upload task can observe the driver closing before it reports CANCEL.
    driver.abort();
    assert!(driver.await.unwrap_err().is_cancelled());
    assert!(response.await.is_err());
    assert!(upload.send_data(bytes::Bytes::new(), true).is_err());
    upload.send_reset(h2::Reason::CANCEL);
    drop(upload);
    assert_eq!(sender.num_wired_streams(), 0);
}

#[tokio::test]
async fn h2_release_capacity_after_driver_shutdown_does_not_retain_stream() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for threshold in [None, Some(4096)] {
            for end_stream in [false, true] {
                let (client, server) = tokio::io::duplex(65536);
                let peer = tokio::spawn(async move {
                    let mut connection = h2::server::handshake(server).await.unwrap();
                    let (_, mut respond) = connection.accept().await.unwrap().unwrap();
                    let mut send = respond
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    send.send_data(bytes::Bytes::from(vec![7; 32768]), end_stream)
                        .unwrap();
                    while connection.accept().await.is_some() {}
                });
                let mut builder = h2::client::Builder::new();
                if let Some(threshold) = threshold {
                    builder.stream_window_update_threshold(threshold);
                }
                let (mut sender, connection) =
                    builder.handshake::<_, bytes::Bytes>(client).await.unwrap();
                let driver = tokio::spawn(connection);
                let (response, upload) = sender
                    .send_request(
                        http::Request::builder()
                            .uri("https://server.example/late-release")
                            .body(())
                            .unwrap(),
                        true,
                    )
                    .unwrap();
                let mut body = response.await.unwrap().into_body();
                let mut received = 0;
                while received < 32768 {
                    let data = body.data().await.unwrap().unwrap();
                    assert!(data.iter().all(|byte| *byte == 7));
                    received += data.len();
                }
                let mut flow = body.flow_control().clone();
                assert_eq!(flow.used_capacity(), received);
                driver.abort();
                assert!(driver.await.unwrap_err().is_cancelled());
                assert!(flow.release_capacity(received + 1).is_err());
                flow.release_capacity(received).unwrap();
                assert_eq!(flow.used_capacity(), 0);
                drop(body);
                drop(upload);
                drop(flow);
                assert_eq!(sender.num_wired_streams(), 0);
                drop(sender);
                peer.abort();
                let _ = peer.await;
            }
        }
    })
    .await
    .expect("late H2 capacity release timed out");
}

async fn limited_peer(
    limit: u32,
    tls: Option<Arc<TlsServer>>,
) -> (
    std::net::SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<usize>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let streams = Arc::new(Mutex::new(Vec::<usize>::new()));
    let observed = streams.clone();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted=listener.accept()=>{
                    let (tcp,_)=accepted.unwrap();seen.fetch_add(1,Ordering::SeqCst);let tls=tls.clone();let observed=observed.clone();let id={let mut all=observed.lock().unwrap();let id=all.len();all.push(0);id};
                    connections.spawn(async move {
                        let stream:BoxStream=if let Some(tls)=tls {tls.accept(Box::pin(tcp)).await.unwrap()}else{Box::pin(tcp)};
                        let mut conn=h2::server::Builder::new().max_concurrent_streams(limit).handshake::<_,bytes::Bytes>(stream).await.unwrap();
                        let mut requests=tokio::task::JoinSet::new();
                        loop {tokio::select! {
                            request=conn.accept()=>{
                                let Some(Ok((request,mut respond)))=request else {break};observed.lock().unwrap()[id]+=1;
                                requests.spawn(async move {
                                    assert_eq!(request.method(),http::Method::POST);
                                    let mut body=request.into_body();let mut response=respond.send_response(http::Response::new(()),false).unwrap();
                                    while let Some(data)=body.data().await {
                                        let Ok(mut data)=data else {return};body.flow_control().release_capacity(data.len()).unwrap();
                                        while !data.is_empty() {response.reserve_capacity(data.len());let Some(Ok(cap))=futures::future::poll_fn(|cx|response.poll_capacity(cx)).await else {return};if cap>0 {let chunk=data.split_to(cap.min(data.len()));if response.send_data(chunk,false).is_err() {return;}}}
                                    }
                                    let _=response.send_data(bytes::Bytes::new(),true);
                                });
                            },
                            result=requests.join_next(),if !requests.is_empty()=>{result.unwrap().unwrap();}
                        }}
                    });
                },
                result=connections.join_next(),if !connections.is_empty()=>{result.unwrap().unwrap();}
            }
        }
    });
    (addr, count, streams, task)
}
async fn rust_flows(addr: std::net::SocketAddr, cfg: SplitHttpConfig, tls: Option<Arc<TlsClient>>) {
    let dest = Destination::tcp(addr.ip().into(), addr.port());
    let mut client = DefaultDialerClient::new(cfg.clone(), dest.clone(), "2");
    if let Some(tls) = tls {
        client = client.with_tls(tls, "server.example");
    }
    let client: Arc<dyn DialerClient> = Arc::new(client);
    let dialer = SplitHttpDialer::new(cfg);
    let mut held = Vec::new();
    for _ in 0..6 {
        let mut stream = dialer
            .dial_with_client(client.clone(), &dest)
            .await
            .unwrap();
        stream.write_all(b"first-upload").await.unwrap();
        let mut data = [0; 12];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"first-upload");
        held.push(stream);
    }
    drop(held.remove(0));
    for stream in &mut held {
        stream.write_all(b"after-other-flows").await.unwrap();
        let mut data = [0; 17];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"after-other-flows");
    }
}
fn config() -> SplitHttpConfig {
    serde_json::from_value(
        serde_json::json!({"path":"/capacity","mode":"stream-one","xmux":{"maxConnections":1}}),
    )
    .unwrap()
}
#[tokio::test]
async fn h2_capacity_opens_connections_and_keeps_other_streams_alive() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for limit in [1, 2, 3] {
            let (addr, count, _, peer) = limited_peer(limit, None).await;
            rust_flows(addr, config(), None).await;
            assert_eq!(
                count.load(Ordering::SeqCst),
                6usize.div_ceil(limit as usize)
            );
            peer.abort();
        }
    })
    .await
    .expect("H2 capacity left new requests waiting on occupied connections");
}
#[tokio::test]
#[ignore = "requires read-only primary Go XHTTP client and TLS H2 wire peer"]
async fn independent_go_h2_capacity_pool() {
    tokio::time::timeout(Duration::from_secs(90),async {
        let dir=std::env::temp_dir().join(format!("xray-inc55-capacity-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();let exe=dir.join("peer");
        let result=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&exe).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/transport/internet/splithttp/testdata/peer.go")).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
        let cert=rcgen::generate_simple_self_signed(vec!["server.example".into()]).unwrap();let pem=cert.cert.pem();let ca=dir.join("ca.pem");std::fs::write(&ca,&pem).unwrap();let tls_server=Arc::new(TlsServer::from_pem(pem.as_bytes(),cert.signing_key.serialize_pem().as_bytes(),vec![b"h2".to_vec()]).unwrap());let tls_client=Arc::new(TlsClient::new_with_fingerprint_and_roots(false,vec![b"h2".to_vec()],"",&[pem.into_bytes()]).unwrap());
        let file=dir.join("config.json");std::fs::write(&file,serde_json::to_vec(&serde_json::json!({"xhttpSettings":config(),"tlsSettings":{"serverName":"server.example","alpn":["h2"],"certificates":[{"certificateFile":ca,"usage":"verify"}]}})).unwrap()).unwrap();
        for limit in [1,2,3] {let mut counts=Vec::new();let mut active=Vec::new();for go in [true,false] {let (addr,count,streams,peer)=limited_peer(limit,Some(tls_server.clone())).await;
            if go {let result=tokio::process::Command::new(&exe).arg("client-many").arg(&file).arg(addr.to_string()).kill_on_drop(true).output().await.unwrap();assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));}else{rust_flows(addr,config(),Some(tls_client.clone())).await;}
            let streams=streams.lock().unwrap().clone();eprintln!("capacity {limit}, Go={go}, requests per TCP connection: {streams:?}");assert_eq!(streams.iter().sum::<usize>(),6);assert!(streams.iter().all(|&n|n<=limit as usize));active.push(streams.iter().filter(|&&n|n>0).count());counts.push(count.load(Ordering::SeqCst));peer.abort();
        }assert_eq!(active,vec![6usize.div_ceil(limit as usize);2]);eprintln!("Go/Rust H2 capacity {limit}: {counts:?} TCP connections, six held streams and writes after one close");}
        std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("Go/Rust H2 capacity timed out");
}
