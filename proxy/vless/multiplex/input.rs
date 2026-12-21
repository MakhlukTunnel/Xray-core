use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Notify;

/// Native request admission uses a soft byte limit: a whole offer is accepted
/// while the existing queue is at or below the limit, even when it overshoots.
/// A read claims the entire queue, releasing admission capacity before its
/// claimed bytes have all been copied into the caller's byte-stream buffers.
struct InputState {
    queue: VecDeque<Vec<u8>>,
    queued: usize,
    sealed: bool,
    interrupted: bool,
    reader: Option<Waker>,
}

struct InputShared {
    state: Mutex<InputState>,
    capacity: Notify,
    limit: i32,
}

#[derive(Clone)]
pub(super) struct InputSender(Arc<InputShared>);

pub(super) struct InputReader {
    shared: Arc<InputShared>,
    claimed: VecDeque<Vec<u8>>,
    offset: usize,
}

pub(super) fn channel(limit: i32) -> (InputSender, InputReader) {
    let shared = Arc::new(InputShared {
        state: Mutex::new(InputState {
            queue: VecDeque::new(),
            queued: 0,
            sealed: false,
            interrupted: false,
            reader: None,
        }),
        capacity: Notify::new(),
        limit,
    });
    (
        InputSender(shared.clone()),
        InputReader {
            shared,
            claimed: VecDeque::new(),
            offset: 0,
        },
    )
}

impl InputSender {
    pub(super) async fn send(&self, data: Vec<u8>) -> io::Result<()> {
        loop {
            let capacity = self.0.capacity.notified();
            tokio::pin!(capacity);
            capacity.as_mut().enable();
            {
                let mut state = self
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if state.sealed || state.interrupted {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                if self.0.limit < 0 || state.queued <= self.0.limit as usize {
                    state.queued += data.len();
                    if !data.is_empty() {
                        state.queue.push_back(data);
                    }
                    if let Some(reader) = state.reader.take() {
                        reader.wake();
                    }
                    return Ok(());
                }
            }
            capacity.await;
        }
    }

    /// Ordinary local completion preserves everything already accepted.
    pub(super) fn seal(&self) {
        self.close(false);
    }

    /// Native request interruption discards queued bytes and wakes offers.
    pub(super) fn interrupt(&self) {
        self.close(true);
    }

    fn close(&self, interrupted: bool) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.sealed = true;
        if interrupted {
            state.interrupted = true;
            state.queue.clear();
            state.queued = 0;
        }
        if let Some(reader) = state.reader.take() {
            reader.wake();
        }
        drop(state);
        self.0.capacity.notify_waiters();
    }

    #[cfg(test)]
    pub(super) fn queued(&self) -> usize {
        self.0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .queued
    }
}

impl AsyncRead for InputReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.claimed.is_empty() {
            let shared = self.shared.clone();
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if !state.queue.is_empty() {
                self.claimed = std::mem::take(&mut state.queue);
                state.queued = 0;
                drop(state);
                shared.capacity.notify_waiters();
            } else if state.interrupted {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            } else if state.sealed {
                return Poll::Ready(Ok(()));
            } else {
                state.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        while output.remaining() > 0 {
            let Some(chunk) = self.claimed.front() else {
                break;
            };
            let chunk_length = chunk.len();
            let length = (chunk_length - self.offset).min(output.remaining());
            output.put_slice(&chunk[self.offset..self.offset + length]);
            self.offset += length;
            if self.offset == chunk_length {
                self.claimed.pop_front();
                self.offset = 0;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for InputReader {
    fn drop(&mut self) {
        InputSender(self.shared.clone()).interrupt();
    }
}
