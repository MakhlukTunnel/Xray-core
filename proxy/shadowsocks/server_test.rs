use super::{
    protocol::{Account, CipherType, make_udp_packet},
    server::Server,
};
use crate::{
    app::dispatcher::DefaultDispatcher,
    common::{
        errors::{Error, Result},
        net::{BoxPacketConn, BoxStream, Destination, PacketConn},
        protocol::SessionContext,
    },
    features::{inbound::InboundHandler, outbound::OutboundHandler, routing::DefaultRouter},
};
use async_trait::async_trait;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;

type Sent = Arc<Mutex<Vec<(Destination, Vec<u8>)>>>;
struct Ray {
    destination: Destination,
    sent: Sent,
    response: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    closed: AtomicBool,
    block_send: AtomicBool,
}
#[async_trait]
impl PacketConn for Ray {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_to(payload, &self.destination).await
    }
    async fn send_to(&self, payload: &[u8], target: &Destination) -> Result<()> {
        self.sent
            .lock()
            .unwrap()
            .push((target.clone(), payload.to_vec()));
        if self.block_send.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        self.response.lock().await.recv().await.ok_or(Error::Closed)
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}
struct Opened {
    session: SessionContext,
    ray: Arc<Ray>,
    respond: mpsc::UnboundedSender<Vec<u8>>,
}
struct Probe(Arc<Mutex<Vec<Opened>>>);
#[async_trait]
impl OutboundHandler for Probe {
    fn tag(&self) -> &str {
        "probe"
    }
    async fn connect(&self, _: &SessionContext) -> Result<BoxStream> {
        unreachable!()
    }
    async fn connect_packet(&self, session: &SessionContext) -> Result<BoxPacketConn> {
        let (respond, receiver) = mpsc::unbounded_channel();
        let ray = Arc::new(Ray {
            destination: session.destination.clone(),
            sent: Arc::default(),
            response: tokio::sync::Mutex::new(receiver),
            closed: AtomicBool::new(false),
            block_send: AtomicBool::new(false),
        });
        self.0.lock().unwrap().push(Opened {
            session: session.clone(),
            ray: ray.clone(),
            respond,
        });
        Ok(ray)
    }
}
async fn settle() {
    // Keep the clock from automatically advancing while protocol, socket send
    // and cleanup tasks become runnable in the paused Tokio runtime.
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn udp_ray_interval_idle_reopens_with_first_route_and_pinned_user() {
    let config: crate::infra::conf::shadowsocks::ShadowsocksServerConfig =
        serde_json::from_value(serde_json::json!({
            "network":"udp", "clients":[
                {"method":"aes-128-gcm","password":"first","email":"first","level":7},
                {"method":"aes-128-gcm","password":"second","email":"second"}
            ]
        }))
        .unwrap();
    let server = Server::from_protobuf("ss", config.build().unwrap()).unwrap();
    let opened = Arc::new(Mutex::new(Vec::<Opened>::new()));
    let dispatcher = Arc::new(
        DefaultDispatcher::new(
            HashMap::from([(
                "probe".into(),
                Arc::new(Probe(opened.clone())) as Arc<dyn OutboundHandler>,
            )]),
            Arc::new(DefaultRouter),
        )
        .with_default_outbound("probe"),
    );
    let socket: Arc<dyn crate::common::net::DatagramSocket> =
        Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = client.local_addr().unwrap();
    let first = Account::new(CipherType::Aes128Gcm, "first").unwrap();
    let second = Account::new(CipherType::Aes128Gcm, "second").unwrap();
    let target = Destination::udp("127.0.0.1".parse().unwrap(), 1111);
    let other = Destination::udp("127.0.0.1".parse().unwrap(), 2222);
    let send = |account: &Account, destination: &Destination| {
        make_udp_packet(account, destination.clone(), b"packet".to_vec()).unwrap()
    };
    server
        .handle_datagram(
            send(&first, &target),
            remote,
            socket.clone(),
            dispatcher.clone(),
        )
        .await
        .unwrap();
    settle().await;
    assert_eq!(opened.lock().unwrap().len(), 1);
    let ray = opened.lock().unwrap()[0].ray.clone();
    tokio::time::advance(Duration::from_secs(10)).await;
    opened.lock().unwrap()[0]
        .respond
        .send(b"response".to_vec())
        .unwrap();
    settle().await;
    let mut observed = Vec::new();
    for seconds in [50, 50, 10] {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        settle().await;
        observed.push(ray.closed.load(Ordering::SeqCst));
    }
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/udp-worker/testdata/xray_udp_worker.json"
    ))
    .unwrap();
    assert_eq!(serde_json::json!(observed), fixture["timer"]);
    // A registry change and ray timeout do not replace the worker's account.
    server.users().unwrap().del("first").unwrap();
    server
        .handle_datagram(
            send(&second, &other),
            remote,
            socket.clone(),
            dispatcher.clone(),
        )
        .await
        .unwrap();
    settle().await;
    assert_eq!(
        opened.lock().unwrap().len(),
        fixture["reopen"]["after_wrong"].as_u64().unwrap() as usize
    );
    server
        .handle_datagram(
            send(&first, &other),
            remote,
            socket.clone(),
            dispatcher.clone(),
        )
        .await
        .unwrap();
    settle().await;
    {
        let opened = opened.lock().unwrap();
        assert_eq!(opened.len(), 2);
        assert_eq!(opened[1].session.destination, target);
        assert_eq!(opened[1].session.user.as_ref().unwrap().email, "first");
        assert_eq!(opened[1].session.user.as_ref().unwrap().level, 7);
        assert_eq!(opened[1].ray.sent.lock().unwrap()[0].0, other);
        let rows: Vec<_> = opened
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "port":entry.session.destination.port,
                    "email":entry.session.user.as_ref().unwrap().email,
                    "level":entry.session.user.as_ref().unwrap().level,
                })
            })
            .collect();
        assert_eq!(serde_json::json!(rows), fixture["reopen"]["rays"]);
    }
    server.shutdown();
    settle().await;
    assert!(opened.lock().unwrap()[1].ray.closed.load(Ordering::SeqCst));
    server.start().await.unwrap();
    server
        .handle_datagram(
            send(&second, &other),
            remote,
            socket.clone(),
            dispatcher.clone(),
        )
        .await
        .unwrap();
    settle().await;
    {
        let opened = opened.lock().unwrap();
        assert_eq!(opened.len(), 3);
        assert_eq!(opened[2].session.destination, other);
        assert_eq!(opened[2].session.user.as_ref().unwrap().email, "second");
        opened[2].ray.block_send.store(true, Ordering::SeqCst);
    }
    // A stalled uplink must not postpone the separate Go-style timer callback.
    server
        .handle_datagram(send(&second, &other), remote, socket, dispatcher)
        .await
        .unwrap();
    settle().await;
    assert_eq!(opened.lock().unwrap()[2].ray.sent.lock().unwrap().len(), 2);
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert!(opened.lock().unwrap()[2].ray.closed.load(Ordering::SeqCst));
    server.shutdown();
    settle().await;
}
