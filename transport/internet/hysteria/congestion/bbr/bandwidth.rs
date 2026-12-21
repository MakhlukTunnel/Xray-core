//! Port of Go `congestion/bbr/bandwidth.go`: bandwidth in
//! bits per second.

use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Bandwidth(pub u64);

impl Bandwidth {
    pub const ZERO: Self = Self(0);
    pub const INF: Self = Self(u64::MAX);
    pub const BITS_PER_SECOND: Self = Self(1);
    pub const BYTES_PER_SECOND: Self = Self(8);

    /// Go `BandwidthFromDelta`.
    pub fn from_delta(bytes: u64, delta: Duration) -> Self {
        if delta.is_zero() {
            return Self::INF;
        }
        let bits = bytes as u128 * 8 * 1_000_000_000 / delta.as_nanos().max(1);
        Self(bits.min(u64::MAX as u128) as u64)
    }

    pub fn from_bytes_and_duration(bytes: u64, duration: Duration) -> Self {
        if duration.is_zero() {
            return Self::ZERO;
        }
        Self::from_delta(bytes, duration)
    }

    pub fn bps(&self) -> u64 {
        self.0
    }

    pub fn bytes_per_sec(&self) -> u64 {
        self.0 / 8
    }
}

/// Go `bytesFromBandwidthAndTimeDelta` (bandwidth_sampler.go).
pub fn bytes_from_bandwidth_and_time_delta(bandwidth: Bandwidth, delta: Duration) -> u64 {
    ((bandwidth.0 as u128 * delta.as_nanos()) / (1_000_000_000u128 * 8)) as u64
}
