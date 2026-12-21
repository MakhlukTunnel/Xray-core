//! Port of Go `congestion/brutal/brutal.go` as a quinn
//! congestion controller.
//!
//! Quinn adaptation: quic-go paces Brutal at `bps / ackRate`
//! with a congestion window of `2 * bps * RTT / ackRate`.
//! The vendored quinn-proto patch (vendor/quinn-proto) makes
//! quinn's pacer honor the controller pacing rate, so the
//! rate is enforced exactly; the window here is
//! `bps * RTT / ackRate` floored at two datagrams (quinn
//! blocks a send when `in_flight + segment >= window`, so
//! Go's one-datagram floor would deadlock at low rates).
//! `HYSTERIA_BRUTAL_DEBUG` prints the same ack-rate lines
//! as Go.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};

use super::super::common::pacer::{INITIAL_PACKET_SIZE, Pacer};

pub const PKT_INFO_SLOT_COUNT: usize = 5;
pub const MIN_SAMPLE_COUNT: u64 = 50;
pub const MIN_ACK_RATE: f64 = 0.8;
pub const CONGESTION_WINDOW_MULTIPLIER: f64 = 2.0;
const DEBUG_ENV: &str = "HYSTERIA_BRUTAL_DEBUG";
const DEBUG_PRINT_INTERVAL: i64 = 2;

#[derive(Debug, Clone, Copy, Default)]
pub struct PktInfo {
    pub timestamp: i64,
    pub ack_count: u64,
    pub loss_count: u64,
}

#[derive(Debug, Clone)]
pub struct BrutalSender {
    pub bps: u64, // bytes/s, Go `bps`
    pub max_datagram_size: u64,
    pub pacer: Pacer,
    pub pkt_info_slots: [PktInfo; PKT_INFO_SLOT_COUNT],
    pub ack_rate: f64,
    pub disable_loss_compensation: bool,
    smoothed_rtt: Duration,
    created: Instant,
    debug: bool,
    last_ack_print_timestamp: i64,
}

impl BrutalSender {
    pub fn new(bps: u64, disable_loss_compensation: bool) -> Self {
        let debug = std::env::var(DEBUG_ENV)
            .map(|v| matches!(v.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True"))
            .unwrap_or(false);
        Self {
            bps,
            max_datagram_size: INITIAL_PACKET_SIZE,
            pacer: Pacer::new(bps),
            pkt_info_slots: [PktInfo::default(); PKT_INFO_SLOT_COUNT],
            ack_rate: 1.0,
            disable_loss_compensation,
            smoothed_rtt: Duration::ZERO,
            created: Instant::now(),
            debug,
            last_ack_print_timestamp: 0,
        }
    }

    /// Go pacer bandwidth: `bps / ackRate` bytes/s.
    pub fn pacing_rate(&self) -> u64 {
        (self.bps as f64 / self.ack_rate) as u64
    }

    pub fn congestion_window(&self) -> u64 {
        if self.smoothed_rtt.is_zero() {
            return 10240;
        }
        // See module doc: pacing enforces the rate; the
        // two-datagram floor keeps quinn's send check
        // (`in_flight + segment >= window`) from deadlocking.
        let cwnd = (self.bps as f64 * self.smoothed_rtt.as_secs_f64() / self.ack_rate) as u64;
        cwnd.max(2 * self.max_datagram_size)
    }

    /// Go `GetCongestionWindow` formula, kept for parity
    /// checks; quinn pacing makes it 2x the enforced rate.
    pub fn go_congestion_window(&self) -> u64 {
        if self.smoothed_rtt.is_zero() {
            return 10240;
        }
        let cwnd =
            (self.bps as f64 * self.smoothed_rtt.as_secs_f64() * CONGESTION_WINDOW_MULTIPLIER
                / self.ack_rate) as u64;
        cwnd.max(self.max_datagram_size)
    }

    pub fn set_smoothed_rtt(&mut self, rtt: Duration) {
        self.smoothed_rtt = rtt;
    }

    pub fn smoothed_rtt(&self) -> Duration {
        self.smoothed_rtt
    }

    /// Go `OnCongestionEventEx` accounting core. `timestamp`
    /// is whole seconds on the connection's monotonic clock.
    pub fn on_congestion_event_ex(&mut self, timestamp: i64, ack_count: u64, loss_count: u64) {
        let slot = timestamp.rem_euclid(PKT_INFO_SLOT_COUNT as i64) as usize;
        if self.pkt_info_slots[slot].timestamp == timestamp {
            self.pkt_info_slots[slot].loss_count += loss_count;
            self.pkt_info_slots[slot].ack_count += ack_count;
        } else {
            self.pkt_info_slots[slot] = PktInfo {
                timestamp,
                ack_count,
                loss_count,
            };
        }
        self.update_ack_rate(timestamp);
    }

    fn update_ack_rate(&mut self, current_timestamp: i64) {
        if self.disable_loss_compensation {
            self.ack_rate = 1.0;
            return;
        }
        let min_timestamp = current_timestamp - PKT_INFO_SLOT_COUNT as i64;
        let (mut ack_count, mut loss_count) = (0u64, 0u64);
        for info in &self.pkt_info_slots {
            if info.timestamp < min_timestamp {
                continue;
            }
            ack_count += info.ack_count;
            loss_count += info.loss_count;
        }
        if ack_count + loss_count < MIN_SAMPLE_COUNT {
            self.ack_rate = 1.0;
            if self.can_print_ack_rate(current_timestamp) {
                self.last_ack_print_timestamp = current_timestamp;
                self.debug_print(&format!(
                    "Not enough samples (total={}, ack={}, loss={}, rtt={})",
                    ack_count + loss_count,
                    ack_count,
                    loss_count,
                    self.smoothed_rtt.as_millis()
                ));
            }
            return;
        }
        let rate = ack_count as f64 / (ack_count + loss_count) as f64;
        if rate < MIN_ACK_RATE {
            self.ack_rate = MIN_ACK_RATE;
            if self.can_print_ack_rate(current_timestamp) {
                self.last_ack_print_timestamp = current_timestamp;
                self.debug_print(&format!(
                    "ACK rate too low: {rate:.2}, clamped to {MIN_ACK_RATE:.2} (total={}, ack={}, loss={}, rtt={})",
                    ack_count + loss_count,
                    ack_count,
                    loss_count,
                    self.smoothed_rtt.as_millis()
                ));
            }
            return;
        }
        self.ack_rate = rate;
        if self.can_print_ack_rate(current_timestamp) {
            self.last_ack_print_timestamp = current_timestamp;
            self.debug_print(&format!(
                "ACK rate: {rate:.2} (total={}, ack={}, loss={}, rtt={})",
                ack_count + loss_count,
                ack_count,
                loss_count,
                self.smoothed_rtt.as_millis()
            ));
        }
    }

    fn can_print_ack_rate(&self, current_timestamp: i64) -> bool {
        self.debug && current_timestamp - self.last_ack_print_timestamp >= DEBUG_PRINT_INTERVAL
    }

    fn debug_print(&self, message: &str) {
        eprintln!("[BrutalSender] {message}");
    }

    fn timestamp(&self, now: Instant) -> i64 {
        // Offset so early slots never alias the zero-initialized
        // slot timestamps, like Go's monotime seconds.
        now.saturating_duration_since(self.created).as_secs() as i64 + PKT_INFO_SLOT_COUNT as i64
    }

    pub fn set_max_datagram_size(&mut self, size: u64) {
        self.max_datagram_size = size;
        self.pacer.set_max_datagram_size(size);
        if self.debug {
            self.debug_print(&format!("SetMaxDatagramSize: {size}"));
        }
    }
}

impl Controller for BrutalSender {
    fn on_sent(&mut self, now: Instant, bytes: u64, _last_packet_number: u64) {
        self.pacer.set_bandwidth(self.pacing_rate());
        self.pacer.sent_packet(now, bytes);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.smoothed_rtt = rtt.get();
        let ts = self.timestamp(now);
        self.on_congestion_event_ex(ts, 1, 0);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes == 0 {
            return; // ECN mark, not a loss
        }
        let ts = self.timestamp(now);
        self.on_congestion_event_ex(ts, 0, 1);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.set_max_datagram_size(new_mtu as u64);
    }

    fn window(&self) -> u64 {
        self.congestion_window()
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.pacing_rate() * 8);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        10240
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug, Clone)]
pub struct BrutalConfig {
    pub bps: u64,
    pub disable_loss_compensation: bool,
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mut sender = BrutalSender::new(self.bps, self.disable_loss_compensation);
        sender.set_max_datagram_size(current_mtu as u64);
        Box::new(sender)
    }
}
