use super::*;
use std::time::Duration;

async fn endpoint() -> (BoxPacketConn, UdpSocket) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.connect(socket.local_addr().unwrap()).await.unwrap();
    socket.connect(peer.local_addr().unwrap()).await.unwrap();
    (Arc::new(ConnectedUdp::new(socket)), peer)
}

async fn receive(socket: &UdpSocket) -> Vec<u8> {
    let mut data = vec![0; 65535];
    let size = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut data))
        .await
        .unwrap()
        .unwrap();
    data.truncate(size);
    data
}

#[tokio::test]
async fn relay_preserves_datagrams_and_cancellation_closes_both_endpoints() {
    let (left, sender) = endpoint().await;
    let (right, receiver) = endpoint().await;
    let task = tokio::spawn(relay_packets(
        left.clone(),
        right.clone(),
        Duration::from_secs(2),
    ));
    let large = if cfg!(target_os = "macos") {
        8000
    } else {
        60000
    };
    for payload in [Vec::new(), vec![0x7a; large], b"next".to_vec()] {
        sender.send(&payload).await.unwrap();
        assert_eq!(receive(&receiver).await, payload);
        receiver.send(&payload).await.unwrap();
        assert_eq!(receive(&sender).await, payload);
    }
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    for endpoint in [left, right] {
        assert!(endpoint.send(b"late").await.is_err());
        assert!(endpoint.recv().await.is_err());
    }
}

#[tokio::test]
async fn one_way_activity_extends_idle_deadline_then_releases_both_endpoints() {
    let (left, receiver) = endpoint().await;
    let (right, sender) = endpoint().await;
    let task = tokio::spawn(relay_packets(
        left.clone(),
        right.clone(),
        Duration::from_millis(200),
    ));
    for _ in 0..5 {
        sender.send(b"downlink only").await.unwrap();
        assert_eq!(receive(&receiver).await, b"downlink only");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!task.is_finished());
    }
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap(),
        Err(Error::Timeout)
    ));
    assert!(left.recv().await.is_err());
    assert!(right.send(b"late").await.is_err());
}

#[tokio::test]
async fn failure_on_one_endpoint_closes_the_other() {
    let (left, _) = endpoint().await;
    let (right, _) = endpoint().await;
    let task = tokio::spawn(relay_packets(
        left.clone(),
        right.clone(),
        Duration::from_secs(2),
    ));
    tokio::task::yield_now().await;
    left.close();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(right.recv().await.is_err());
}
