//! Port of Go `congestion/bbr/clock.go`.

use std::time::Instant;

pub trait Clock {
    fn now(&self) -> Instant;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultClock;

impl Clock for DefaultClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}
