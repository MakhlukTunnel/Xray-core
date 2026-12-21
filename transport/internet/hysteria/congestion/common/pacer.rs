//! Port of Go `congestion/common/pacer.go`: token-bucket pacer.
//! Bandwidth is in bytes per second (Go `getBandwidth`); the
//! caller refreshes it with [`Pacer::set_bandwidth`] where Go
//! reads it through the closure.

use std::time::{Duration, Instant};

pub const MAX_BURST_PACKETS: u64 = 10;
pub const MAX_BURST_PACING_DELAY_MULTIPLIER: u64 = 4;
/// quic-go `congestion.InitialPacketSize`.
pub const INITIAL_PACKET_SIZE: u64 = 1252;
/// quic-go `congestion.MinInitialPacketSize`.
pub const MIN_INITIAL_PACKET_SIZE: u64 = 1200;
/// quic-go `congestion.MinPacingDelay`.
pub const MIN_PACING_DELAY: Duration = Duration::from_micros(200);

#[derive(Debug, Clone)]
pub struct Pacer {
    budget_at_last_sent: u64,
    max_datagram_size: u64,
    last_sent_time: Option<Instant>,
    bandwidth: u64, // bytes/s
}

impl Pacer {
    pub fn new(bandwidth: u64) -> Self {
        Self {
            budget_at_last_sent: MAX_BURST_PACKETS * INITIAL_PACKET_SIZE,
            max_datagram_size: INITIAL_PACKET_SIZE,
            last_sent_time: None,
            bandwidth,
        }
    }

    pub fn set_bandwidth(&mut self, bandwidth: u64) {
        self.bandwidth = bandwidth;
    }

    pub fn bandwidth(&self) -> u64 {
        self.bandwidth
    }

    pub fn sent_packet(&mut self, send_time: Instant, size: u64) {
        let budget = self.budget(send_time);
        self.budget_at_last_sent = budget.saturating_sub(size);
        self.last_sent_time = Some(send_time);
    }

    pub fn budget(&self, now: Instant) -> u64 {
        let Some(last) = self.last_sent_time else {
            return self.max_burst_size();
        };
        let elapsed_ns = now.saturating_duration_since(last).as_nanos();
        let accrued = (self.bandwidth as u128 * elapsed_ns / 1_000_000_000) as u64;
        self.budget_at_last_sent
            .saturating_add(accrued)
            .min(self.max_burst_size())
    }

    pub fn max_burst_size(&self) -> u64 {
        let by_delay = (MAX_BURST_PACING_DELAY_MULTIPLIER * MIN_PACING_DELAY.as_nanos() as u64)
            .saturating_mul(self.bandwidth)
            / 1_000_000_000;
        by_delay.max(MAX_BURST_PACKETS * self.max_datagram_size)
    }

    /// Go `TimeUntilSend`: zero duration when a packet may go now.
    pub fn time_until_send(&self, now: Instant) -> Duration {
        if self.budget_at_last_sent >= self.max_datagram_size {
            return Duration::ZERO;
        }
        let diff = 1_000_000_000u128 * (self.max_datagram_size - self.budget_at_last_sent) as u128;
        let bw = (self.bandwidth as u128).max(1);
        let mut d = diff / bw;
        if !diff.is_multiple_of(bw) {
            d += 1;
        }
        let last = self.last_sent_time.unwrap_or(now);
        let at = last + Duration::from_nanos(d as u64).max(MIN_PACING_DELAY);
        at.saturating_duration_since(now)
    }

    pub fn set_max_datagram_size(&mut self, size: u64) {
        self.max_datagram_size = size;
    }

    pub fn max_datagram_size(&self) -> u64 {
        self.max_datagram_size
    }
}
