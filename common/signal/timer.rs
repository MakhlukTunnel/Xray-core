use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

pub trait ActivityUpdater: Send + Sync {
    fn update(&self);
}

type Callback = Box<dyn FnOnce() + Send + 'static>;

struct State {
    updated: Arc<AtomicBool>,
    armed_flag: Arc<AtomicBool>,
    consumed: bool,
    generation: u64,
    timeout: Duration,
    last_activity: Instant,
    armed: bool,
    on_timeout: Option<Callback>,
    task: Option<tokio::task::AbortHandle>,
}

pub struct ActivityTimer {
    state: Arc<Mutex<State>>,
    updated: Arc<AtomicBool>,
    armed_flag: Arc<AtomicBool>,
}

impl ActivityTimer {
    // An unarmed timer for legacy elapsed-time observations. Production timers
    // are armed by with_callback / cancel_after_inactivity / set_timeout.
    pub fn new(timeout: Duration) -> Self {
        let updated = Arc::new(AtomicBool::new(false));
        let armed_flag = Arc::new(AtomicBool::new(false));
        Self {
            updated: updated.clone(),
            armed_flag: armed_flag.clone(),
            state: Arc::new(Mutex::new(State {
                updated,
                armed_flag,
                consumed: false,
                generation: 0,
                timeout,
                last_activity: Instant::now(),
                armed: false,
                on_timeout: None,
                task: None,
            })),
        }
    }

    pub fn with_callback<F: FnOnce() + Send + 'static>(
        timeout: Duration,
        on_timeout: F,
    ) -> Arc<Self> {
        let timer = Arc::new(Self::new(timeout));
        timer.state.lock().unwrap().on_timeout = Some(Box::new(on_timeout));
        timer.set_timeout(timeout);
        timer
    }

    pub fn update(&self) {
        // Go uses a channel of capacity one: any number of updates in one
        // interval supplies exactly one token for the next check. Armed
        // timers take the lock-free path (no Mutex/Instant per chunk);
        // unarmed legacy timers still record last_activity.
        if self.armed_flag.load(Ordering::Relaxed) {
            self.updated.store(true, Ordering::Relaxed);
            return;
        }
        let mut state = self.state.lock().unwrap();
        state.updated.store(true, Ordering::Relaxed);
        state.last_activity = Instant::now();
    }

    pub fn is_timeout(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.consumed || (!state.armed && state.last_activity.elapsed() >= state.timeout)
    }

    pub fn is_timed_out(&self) -> bool {
        self.is_timeout()
    }

    fn finish_locked(state: &mut State) -> Option<Callback> {
        if state.consumed {
            return None;
        }
        state.consumed = true;
        if let Some(task) = state.task.take() {
            task.abort();
        }
        state.on_timeout.take()
    }

    pub fn finish(&self) {
        let callback = Self::finish_locked(&mut self.state.lock().unwrap());
        if let Some(callback) = callback {
            callback();
        }
    }

    pub fn set_timeout(self: &Arc<Self>, timeout: Duration) {
        let mut state = self.state.lock().unwrap();
        if state.consumed {
            return;
        }
        if timeout.is_zero() {
            let callback = Self::finish_locked(&mut state);
            drop(state);
            if let Some(callback) = callback {
                callback();
            }
            return;
        }
        if let Some(task) = state.task.take() {
            task.abort();
        }
        state.timeout = timeout;
        state.armed = true;
        state.armed_flag.store(true, Ordering::Relaxed);
        state.generation = state.generation.wrapping_add(1);
        let generation = state.generation;
        // Go #7519: drop stale activity so the new timeout is not
        // extended by an update from before it was set.
        state.updated.store(false, Ordering::Relaxed);
        let mut next_check = Instant::now() + timeout;
        let shared = self.state.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep_until(next_check).await;
                {
                    let mut state = shared.lock().unwrap();
                    if state.consumed || state.generation != generation {
                        return;
                    }
                    if state.updated.swap(false, Ordering::Relaxed) {
                    } else {
                        let callback = Self::finish_locked(&mut state);
                        // Run the callback even when this task has just marked
                        // itself aborted; there is no suspension before it.
                        drop(state);
                        if let Some(callback) = callback {
                            callback();
                        }
                        return;
                    }
                }
                // Periodic schedules the next check after Execute completes.
                next_check = Instant::now() + timeout;
            }
        });
        state.task = Some(task.abort_handle());
    }
}

impl ActivityUpdater for ActivityTimer {
    fn update(&self) {
        ActivityTimer::update(self);
    }
}

// The scheduled task owns its state, as time.AfterFunc does in Go. Dropping the
// caller's timer handle does not cancel the scheduled timeout callback.
pub fn cancel_after_inactivity<F>(on_timeout: F, timeout: Duration) -> Arc<ActivityTimer>
where
    F: FnOnce() + Send + 'static,
{
    ActivityTimer::with_callback(timeout, on_timeout)
}
