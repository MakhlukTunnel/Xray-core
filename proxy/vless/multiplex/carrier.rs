use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

pub(super) const SERVER_IDLE_INTERVAL: Duration = Duration::from_secs(60);

/// Go samples active logical children and its wrapping uint16 admission count
/// together. Bytes, control frames, and retained relay tasks do not reset it.
#[derive(Clone, Copy, Default)]
pub(super) struct ActivitySnapshot {
    pub(super) active: usize,
    pub(super) admissions: u16,
}

#[derive(Default)]
pub(super) struct CarrierActivity(Mutex<ActivitySnapshot>);

impl CarrierActivity {
    pub(super) fn admit(self: &Arc<Self>) -> ActiveChild {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        state.active += 1;
        state.admissions = state.admissions.wrapping_add(1);
        ActiveChild(Arc::new(ChildActivity {
            carrier: self.clone(),
            live: AtomicBool::new(true),
        }))
    }

    pub(super) fn snapshot(&self) -> ActivitySnapshot {
        *self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn idle_monitor(self: &Arc<Self>) -> IdleMonitor {
        IdleMonitor {
            activity: self.clone(),
            previous: self.snapshot(),
            deadline: Instant::now() + SERVER_IDLE_INTERVAL,
        }
    }
}

#[derive(Clone)]
pub(super) struct ActiveChild(Arc<ChildActivity>);

impl ActiveChild {
    pub(super) fn release(&self) {
        self.0.release();
    }
}

struct ChildActivity {
    carrier: Arc<CarrierActivity>,
    live: AtomicBool,
}

impl ChildActivity {
    fn release(&self) {
        if self.live.swap(false, Ordering::AcqRel) {
            let mut state = self
                .carrier
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.active -= 1;
        }
    }
}

impl Drop for ChildActivity {
    fn drop(&mut self) {
        self.release();
    }
}

pub(super) struct IdleMonitor {
    activity: Arc<CarrierActivity>,
    previous: ActivitySnapshot,
    deadline: Instant,
}

impl IdleMonitor {
    pub(super) async fn wait(mut self) {
        loop {
            tokio::time::sleep_until(self.deadline).await;
            let current = self.activity.snapshot();
            if current.active == 0
                && self.previous.active == 0
                && current.admissions == self.previous.admissions
            {
                return;
            }
            self.previous = current;
            // Like Go Timer.Reset in its callback, delayed scheduling starts
            // a fresh interval; it does not replay missed samples in a burst.
            self.deadline = Instant::now() + SERVER_IDLE_INTERVAL;
        }
    }
}
