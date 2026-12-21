//! Keep a full application channel from suspending the SSH transport event loop.
//! Payload is limited to one advertised receive window per channel. Window
//! credit must not be replenished until that channel's pending queue drains.
use std::collections::{HashMap, VecDeque};
use std::fmt;

use futures::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use tokio::sync::mpsc::{
    OwnedPermit, Sender,
    error::{SendError, TrySendError},
};

use crate::{ChannelId, ChannelMsg, Error};

const MAX_PENDING_MESSAGES: usize = 4096;
type Waiting = BoxFuture<'static, (ChannelId, Result<OwnedPermit<ChannelMsg>, SendError<()>>)>;

struct Queue {
    sender: Sender<ChannelMsg>,
    messages: VecDeque<ChannelMsg>,
    bytes: usize,
}
fn payload_len(message: &ChannelMsg) -> usize {
    match message {
        ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => data.len(),
        _ => 0,
    }
}
impl Queue {
    fn push(&mut self, message: ChannelMsg, window: usize) -> Result<(), Error> {
        let bytes = self
            .bytes
            .checked_add(payload_len(&message))
            .ok_or(Error::Pending)?;
        if bytes > window || self.messages.len() >= MAX_PENDING_MESSAGES {
            return Err(Error::Pending);
        }
        self.bytes = bytes;
        self.messages.push_back(message);
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct PendingChannels {
    queues: HashMap<ChannelId, Queue>,
    waiting: FuturesUnordered<Waiting>,
    window_updates: Vec<ChannelId>,
}
impl fmt::Debug for PendingChannels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingChannels")
            .field("channels", &self.queues.len())
            .finish()
    }
}
impl PendingChannels {
    pub fn is_pending(&self, id: ChannelId) -> bool {
        self.queues.contains_key(&id)
    }
    pub fn has_waiters(&self) -> bool {
        !self.waiting.is_empty()
    }
    fn wait_for_capacity(&mut self, id: ChannelId, sender: Sender<ChannelMsg>) {
        self.waiting
            .push(Box::pin(async move { (id, sender.reserve_owned().await) }));
    }
    /// Preserve message order, including EOF/CLOSE behind pending data.
    pub fn send(
        &mut self,
        id: ChannelId,
        sender: &Sender<ChannelMsg>,
        message: ChannelMsg,
        window: usize,
    ) -> Result<(), Error> {
        if let Some(queue) = self.queues.get_mut(&id) {
            return queue.push(message, window);
        }
        match sender.try_send(message) {
            Ok(()) | Err(TrySendError::Closed(_)) => Ok(()),
            Err(TrySendError::Full(message)) => {
                let mut queue = Queue {
                    sender: sender.clone(),
                    messages: VecDeque::new(),
                    bytes: 0,
                };
                queue.push(message, window)?;
                self.wait_for_capacity(id, sender.clone());
                self.queues.insert(id, queue);
                Ok(())
            }
        }
    }
    /// Wait for capacity without retaining a borrow of the SSH session itself.
    pub async fn next(&mut self) -> Option<ChannelId> {
        let (id, permit) = self.waiting.next().await?;
        if let Some(mut queue) = self.queues.remove(&id) {
            if let Ok(permit) = permit {
                if let Some(message) = queue.messages.pop_front() {
                    queue.bytes -= payload_len(&message);
                    permit.send(message);
                }
                // Drain the immediately available slots in one batch. Allocate
                // another reservation future only if this channel is still full.
                while let Some(message) = queue.messages.pop_front() {
                    let bytes = payload_len(&message);
                    match queue.sender.try_send(message) {
                        Ok(()) => queue.bytes -= bytes,
                        Err(TrySendError::Closed(_)) => {
                            queue.messages.clear();
                            break;
                        }
                        Err(TrySendError::Full(message)) => {
                            queue.messages.push_front(message);
                            break;
                        }
                    }
                }
                if !queue.messages.is_empty() {
                    self.wait_for_capacity(id, queue.sender.clone());
                    self.queues.insert(id, queue);
                }
            }
        }
        Some(id)
    }
    pub fn defer_window_update(&mut self, id: ChannelId) {
        if !self.window_updates.contains(&id) {
            self.window_updates.push(id);
        }
    }
    pub fn take_window_updates(&mut self) -> Vec<ChannelId> {
        std::mem::take(&mut self.window_updates)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use futures::FutureExt;
    use tokio::sync::mpsc;

    fn data(bytes: &'static [u8]) -> ChannelMsg {
        ChannelMsg::Data {
            data: Bytes::from_static(bytes),
        }
    }

    #[tokio::test]
    async fn full_channel_preserves_data_eof_and_close_order() {
        let id = ChannelId(1);
        let (sender, mut receiver) = mpsc::channel(1);
        let mut pending = PendingChannels::default();
        pending.send(id, &sender, data(b"first"), 16).unwrap();
        pending.send(id, &sender, data(b"second"), 16).unwrap();
        pending.send(id, &sender, ChannelMsg::Eof, 16).unwrap();
        pending.send(id, &sender, ChannelMsg::Close, 16).unwrap();
        assert!(pending.next().now_or_never().is_none());
        for expected in [b"first".as_slice(), b"second".as_slice()] {
            assert!(
                matches!(receiver.recv().await, Some(ChannelMsg::Data { data }) if data.as_ref() == expected)
            );
            assert_eq!(pending.next().await, Some(id));
        }
        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Eof)));
        assert_eq!(pending.next().await, Some(id));
        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Close)));
        assert!(!pending.is_pending(id));
        assert!(!pending.has_waiters());
    }

    #[tokio::test]
    async fn stalled_channel_does_not_block_another_or_lose_capacity_on_cancel() {
        let (blocked, _blocked_receiver) = mpsc::channel(1);
        let (ready, mut receiver) = mpsc::channel(1);
        let mut pending = PendingChannels::default();
        for (id, sender) in [(ChannelId(1), &blocked), (ChannelId(2), &ready)] {
            pending.send(id, sender, data(b"first"), 16).unwrap();
            pending.send(id, sender, data(b"second"), 16).unwrap();
        }
        // Dropping a pending select branch must retain its queued reservations.
        assert!(pending.next().now_or_never().is_none());
        receiver.recv().await.unwrap();
        assert_eq!(pending.next().await, Some(ChannelId(2)));
        assert!(
            matches!(receiver.recv().await, Some(ChannelMsg::Data { data }) if data.as_ref() == b"second")
        );
        assert!(pending.is_pending(ChannelId(1)));
        assert!(!pending.is_pending(ChannelId(2)));
    }

    #[tokio::test]
    async fn payload_and_message_limits_reject_overflow_without_losing_queued_data() {
        let id = ChannelId(1);
        let (sender, mut receiver) = mpsc::channel(1);
        let mut pending = PendingChannels::default();
        pending.send(id, &sender, data(b"first"), 3).unwrap();
        pending.send(id, &sender, data(b"abc"), 3).unwrap();
        assert!(matches!(
            pending.send(id, &sender, data(b"d"), 3),
            Err(Error::Pending)
        ));
        receiver.recv().await.unwrap();
        pending.next().await.unwrap();
        assert!(
            matches!(receiver.recv().await, Some(ChannelMsg::Data { data }) if data.as_ref() == b"abc")
        );
        assert!(!pending.has_waiters());

        sender.try_send(ChannelMsg::Eof).unwrap();
        for _ in 0..MAX_PENDING_MESSAGES {
            pending.send(id, &sender, ChannelMsg::Eof, 3).unwrap();
        }
        assert!(matches!(
            pending.send(id, &sender, ChannelMsg::Close, 3),
            Err(Error::Pending)
        ));
        drop(receiver);
        assert_eq!(pending.next().await, Some(id));
        assert!(!pending.is_pending(id));
        assert!(!pending.has_waiters());
    }

    #[tokio::test]
    async fn dropping_pending_delivery_releases_its_sender_and_deferred_updates_deduplicate() {
        let id = ChannelId(1);
        let (sender, mut receiver) = mpsc::channel(1);
        let mut pending = PendingChannels::default();
        pending.send(id, &sender, data(b"first"), 16).unwrap();
        pending.send(id, &sender, data(b"second"), 16).unwrap();
        pending.defer_window_update(id);
        pending.defer_window_update(id);
        assert_eq!(pending.take_window_updates(), vec![id]);
        assert!(pending.take_window_updates().is_empty());
        drop(sender);
        drop(pending);
        assert!(matches!(
            receiver.recv().await,
            Some(ChannelMsg::Data { .. })
        ));
        assert!(receiver.recv().await.is_none());
    }
}
