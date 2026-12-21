//! Port of Go `congestion/brutal/brutal_test.go`.

use super::brutal::{BrutalSender, MIN_ACK_RATE};

fn feed_ack_rate(disable_loss_compensation: bool, ack_count: u64, loss_count: u64) -> f64 {
    let mut b = BrutalSender::new(1_000_000, disable_loss_compensation);
    // eventTime lands in a fixed slot; a single event carries
    // enough samples (Go: monotime 5s).
    b.on_congestion_event_ex(5, ack_count, loss_count);
    b.ack_rate
}

#[test]
fn test_brutal_loss_compensation() {
    let cases = [
        ("no loss", 100, 0, 1.0),
        ("20% loss", 80, 20, 0.8),
        ("50% loss clamps to floor", 50, 50, MIN_ACK_RATE),
        ("few samples stays 1", 10, 5, 1.0),
    ];
    for (name, ack, loss, want) in cases {
        assert_eq!(
            feed_ack_rate(false, ack, loss),
            want,
            "{name}: compensation on"
        );
        assert_eq!(
            feed_ack_rate(true, ack, loss),
            1.0,
            "{name}: compensation off"
        );
    }
}
