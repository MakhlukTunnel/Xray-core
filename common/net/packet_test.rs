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

#[tokio::test]
async fn packet_stream_preserves_boundaries_and_eof() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut stream, inbound, mut outbound) = PacketStream::channel(4);
    inbound.send(Ok(b"one".to_vec())).await.unwrap();
    inbound.send(Ok(Vec::new())).await.unwrap();
    inbound.send(Ok(b"twotwo".to_vec())).await.unwrap();
    drop(inbound);
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"one");
    // A small read buffer splits one packet, never merges the next.
    let mut small = [0u8; 3];
    let n = stream.read(&mut small).await.unwrap();
    assert_eq!(&small[..n], b"two");
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"two");
    assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    stream.write_all(b"reply").await.unwrap();
    assert_eq!(outbound.recv().await.unwrap(), b"reply");
    stream.shutdown().await.unwrap();
    assert!(outbound.recv().await.is_none());
    assert!(stream.write_all(b"late").await.is_err());
}

#[tokio::test]
async fn packet_conn_stream_keeps_one_datagram_per_chunk() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // In-memory packet conn: send records, recv replays queued replies.
    struct Fake {
        sent: tokio::sync::Mutex<Vec<Vec<u8>>>,
        replies: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    }
    #[async_trait]
    impl PacketConn for Fake {
        async fn send(&self, payload: &[u8]) -> Result<()> {
            self.sent.lock().await.push(payload.to_vec());
            Ok(())
        }
        async fn recv(&self) -> Result<Vec<u8>> {
            self.replies.lock().await.recv().await.ok_or(Error::Closed)
        }
        fn close(&self) {}
    }
    let (reply_tx, reply_rx) = tokio::sync::mpsc::channel(4);
    let fake = Arc::new(Fake {
        sent: tokio::sync::Mutex::new(Vec::new()),
        replies: tokio::sync::Mutex::new(reply_rx),
    });
    let mut stream = packet_conn_stream(fake.clone());
    stream.write_all(b"one").await.unwrap();
    stream.write_all(b"twotwo").await.unwrap();
    reply_tx.send(b"reply1".to_vec()).await.unwrap();
    reply_tx.send(b"reply2".to_vec()).await.unwrap();
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"reply1");
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"reply2");
    drop(reply_tx);
    assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    // Writes crossed as separate datagrams, never coalesced.
    for _ in 0..100 {
        if fake.sent.lock().await.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        *fake.sent.lock().await,
        vec![b"one".to_vec(), b"twotwo".to_vec()]
    );
}
