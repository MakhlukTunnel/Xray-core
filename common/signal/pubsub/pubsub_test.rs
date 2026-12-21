#[cfg(test)]
mod tests {
    use super::super::pubsub::Service;

    #[tokio::test]
    async fn test_pubsub() {
        let service = Service::new(16);
        let mut sub = service.subscribe("a");
        service.publish("a", "1").unwrap();

        assert_eq!(sub.try_recv(), Some("1".to_string()));

        sub.close().unwrap();
        service.publish("a", "2").unwrap();

        service.cleanup();
    }
}

// Matches TestPubsub in /root/Xray-core/common/signal/pubsub/pubsub_test.go.
#[tokio::test]
async fn closed_subscriber_receives_no_new_publications() {
    let service = super::pubsub::Service::<u32>::new_service();
    let mut sub = service.subscribe("a");
    service.publish("a", 1u32).unwrap();
    assert_eq!(sub.try_recv(), Some(1));
    sub.close().unwrap();
    service.publish("a", 2u32).unwrap();
    assert_eq!(sub.try_recv(), None);
    service.cleanup();
}

#[tokio::test]
async fn full_subscriber_preserves_first_sixteen_and_isolates_other_topics() {
    let service = super::pubsub::Service::<u32>::new_service();
    let mut slow = service.subscribe("slow");
    let mut other = service.subscribe("other");
    for i in 0u32..32 {
        service.publish("slow", i).unwrap();
    }
    service.publish("other", 99u32).unwrap();
    assert_eq!(other.try_recv(), Some(99));
    for i in 0..16 {
        assert_eq!(slow.try_recv(), Some(i));
    }
    assert_eq!(slow.try_recv(), None);
    service.publish("slow", 32u32).unwrap();
    assert_eq!(slow.try_recv(), Some(32));
}
