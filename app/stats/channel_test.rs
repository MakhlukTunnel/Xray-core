#[cfg(test)]
mod tests {
    use super::super::channel::StatsChannel;
    use super::super::config_pb::ChannelConfig;

    #[tokio::test]
    async fn test_stats_channel_pub_sub() {
        let chan = StatsChannel::new(10, 10);
        chan.start().unwrap();
        let mut sub = chan.subscribe().unwrap();
        let _ = chan.publish(42);
        assert_eq!(sub.recv().await, Ok(42));
    }

    #[tokio::test]
    async fn test_stats_channel_subscriber_limit_and_close() {
        let config = ChannelConfig::new(false, 2, 8);
        let chan = StatsChannel::from_config(&config);

        assert!(!chan.is_running());
        chan.start().unwrap();
        assert!(chan.is_running());
        let _sub1 = chan.subscribe().unwrap();
        let _sub2 = chan.subscribe().unwrap();
        assert!(chan.subscribe().is_err());

        chan.close();
        assert!(!chan.is_running());
        assert!(chan.publish(100).is_err());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while chan.subscriber_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let _after_close = chan.subscribe().unwrap();
        chan.start().unwrap();
        assert!(chan.is_running());
    }
}

#[tokio::test]
async fn rendezvous_blocking_cancel_nonblocking_and_restart() {
    use crate::app::stats::{ChannelConfig, StatsChannel};
    use tokio::time::{Duration, timeout};
    use tokio_util::sync::CancellationToken;
    let channel = StatsChannel::from_config(&ChannelConfig::new(true, 1, 0));
    let mut subscriber = channel.subscribe_runnable().unwrap();
    assert_eq!(channel.subscriber_count(), 1);
    assert!(channel.subscribe().is_err());
    let cancel = CancellationToken::new();
    // Publisher hands off first item to dispatcher; dispatcher blocks at the
    // zero-buffer subscriber, so a second publication must wait.
    channel.publish_with_cancel(1, cancel.clone()).await;
    assert!(
        timeout(
            Duration::from_millis(20),
            channel.publish_with_cancel(2, cancel.clone())
        )
        .await
        .is_err()
    );
    assert_eq!(subscriber.recv().await.unwrap(), 1);
    let publish = channel.publish_with_cancel(2, cancel.clone());
    let read = subscriber.recv();
    let (_, value) = tokio::join!(publish, read);
    assert_eq!(value.unwrap(), 2);
    channel.publish_with_cancel(3, cancel.clone()).await;
    let pending = channel.publish_with_cancel(4, cancel.clone());
    tokio::pin!(pending);
    tokio::select! { _=&mut pending => panic!("publication did not block"), _=tokio::time::sleep(Duration::from_millis(20))=>{} }
    cancel.cancel();
    timeout(Duration::from_secs(1), pending).await.unwrap();
    drop(subscriber);
    assert_eq!(channel.subscriber_count(), 0);
    assert!(!channel.is_running());
    // Wait for the cancelled broadcast and old worker to observe Close before
    // starting a new lifecycle (the primary's concurrent restart is racy).
    tokio::task::yield_now().await;
    let mut again = channel.subscribe_runnable().unwrap();
    let token = CancellationToken::new();
    let (_, value) = tokio::join!(channel.publish_with_cancel(5, token), again.recv());
    assert_eq!(value.unwrap(), 5);
    channel.close();
    assert!(
        timeout(Duration::from_secs(1), again.recv())
            .await
            .unwrap()
            .is_err()
    );

    let channel = StatsChannel::from_config(&ChannelConfig::new(false, 0, 0));
    let mut subscriber = channel.subscribe_runnable().unwrap();
    let cancel = CancellationToken::new();
    timeout(Duration::from_millis(20), async {
        channel.publish_with_cancel(1, cancel.clone()).await;
        channel.publish_with_cancel(2, cancel.clone()).await;
    })
    .await
    .unwrap();
    let mut received = vec![
        subscriber.recv().await.unwrap(),
        subscriber.recv().await.unwrap(),
    ];
    received.sort();
    assert_eq!(received, [1, 2]);
    drop(subscriber);
    assert!(!channel.is_running());
}

#[tokio::test]
async fn unsubscribe_preserves_current_broadcast_and_excludes_later_publications() {
    use crate::app::stats::{ChannelConfig, StatsChannel};
    use tokio::time::{Duration, timeout};
    use tokio_util::sync::CancellationToken;
    let channel = StatsChannel::from_config(&ChannelConfig::new(true, 0, 0));
    channel.start().unwrap();
    let mut first = channel.subscribe().unwrap();
    let mut second = channel.subscribe().unwrap();
    let token = CancellationToken::new();
    channel.publish_with_cancel(1, token.clone()).await;
    assert_eq!(first.recv().await.unwrap(), 1);
    // Dispatcher captured both subscriber senders before awaiting either one.
    channel.unsubscribe(&second);
    assert_eq!(channel.subscriber_count(), 1);
    assert_eq!(second.recv().await.unwrap(), 1);
    channel.publish_with_cancel(2, token).await;
    assert_eq!(first.recv().await.unwrap(), 2);
    assert!(
        timeout(Duration::from_millis(20), second.recv())
            .await
            .is_err()
    );
    channel.close();
}

#[tokio::test]
async fn channel_lifecycle_matches_independent_go_fixture() {
    use crate::app::stats::{ChannelConfig, StatsChannel};
    use serde_json::json;
    use tokio::time::{Duration, timeout};
    use tokio_util::sync::CancellationToken;
    async fn empty(c: &StatsChannel<i64>) {
        timeout(Duration::from_secs(1), async {
            while c.subscriber_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    async fn receive(sub: &mut super::channel::Subscription<i64>) -> serde_json::Value {
        match timeout(Duration::from_secs(1), sub.recv()).await.unwrap() {
            Ok(value) => json!(value),
            Err(_) => json!("closed"),
        }
    }
    async fn pending(sub: &mut super::channel::Subscription<i64>) -> bool {
        timeout(Duration::from_millis(25), sub.recv())
            .await
            .is_err()
    }
    let mut result = serde_json::Map::new();
    {
        let c = StatsChannel::from_config(&ChannelConfig::new(true, 0, 2));
        let mut sub = c.subscribe().unwrap();
        c.close();
        c.publish_with_cancel(7, CancellationToken::new()).await;
        result.insert(
            "before_start".into(),
            json!([
                c.is_running(),
                c.subscriber_count(),
                pending(&mut sub).await
            ]),
        );
        c.start().unwrap();
        result.insert("queued_before_start".into(), receive(&mut sub).await);
        c.close();
        empty(&c).await;
        result.insert("closed_after_start".into(), receive(&mut sub).await);
    }
    {
        let c = StatsChannel::from_config(&ChannelConfig::new(true, 0, 0));
        c.start().unwrap();
        let mut first = c.subscribe().unwrap();
        let mut second = c.subscribe().unwrap();
        let token = CancellationToken::new();
        c.publish_with_cancel(1, token.clone()).await;
        c.close();
        result.insert(
            "blocked_close".into(),
            json!([
                c.is_running(),
                c.subscriber_count(),
                pending(&mut second).await
            ]),
        );
        result.insert(
            "delivery_after_close".into(),
            json!([receive(&mut first).await, receive(&mut second).await]),
        );
        empty(&c).await;
        result.insert(
            "closed_after_delivery".into(),
            json!([receive(&mut first).await, receive(&mut second).await]),
        );
        token.cancel();
        c.start().unwrap();
        let mut again = c.subscribe().unwrap();
        let (_, value) = tokio::join!(
            c.publish_with_cancel(9, CancellationToken::new()),
            receive(&mut again)
        );
        result.insert("restart_after_cleanup".into(), value);
        c.close();
        empty(&c).await;
    }
    {
        let c = StatsChannel::from_config(&ChannelConfig::new(true, 0, 0));
        c.start().unwrap();
        let mut sub = c.subscribe().unwrap();
        let first = CancellationToken::new();
        c.publish_with_cancel(1, first.clone()).await;
        let next = CancellationToken::new();
        let publish = c.publish_with_cancel(2, next.clone());
        tokio::pin!(publish);
        assert!(
            timeout(Duration::from_millis(25), &mut publish)
                .await
                .is_err()
        );
        c.close();
        result.insert(
            "publisher_after_close_pending".into(),
            json!(
                timeout(Duration::from_millis(25), &mut publish)
                    .await
                    .is_err()
            ),
        );
        next.cancel();
        timeout(Duration::from_secs(1), &mut publish).await.unwrap();
        result.insert(
            "subscriber_before_cancel_pending".into(),
            json!(pending(&mut sub).await),
        );
        first.cancel();
        empty(&c).await;
        result.insert("subscriber_after_cancel".into(), receive(&mut sub).await);
    }
    {
        let c = StatsChannel::from_config(&ChannelConfig::new(true, 0, 2));
        c.start().unwrap();
        let mut sub = c.subscribe().unwrap();
        c.publish_with_cancel(11, CancellationToken::new()).await;
        c.publish_with_cancel(12, CancellationToken::new()).await;
        timeout(Duration::from_secs(1), async {
            while sub.buffered_len() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        c.close();
        empty(&c).await;
        result.insert(
            "buffered_before_eof".into(),
            json!([
                receive(&mut sub).await,
                receive(&mut sub).await,
                receive(&mut sub).await
            ]),
        );
    }
    {
        let c = StatsChannel::from_config(&ChannelConfig::new(false, 0, 2));
        let mut sub = c.subscribe().unwrap();
        let token = CancellationToken::new();
        token.cancel();
        c.publish_with_cancel(21, token.clone()).await;
        c.publish_with_cancel(22, token).await;
        c.start().unwrap();
        result.insert(
            "nonblocking_ready_cancelled_context".into(),
            json!([receive(&mut sub).await, receive(&mut sub).await]),
        );
        c.close();
        empty(&c).await;
    }
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/stats_channel/channel.json"
    ))
    .unwrap();
    assert_eq!(serde_json::Value::Object(result), expected);
}
