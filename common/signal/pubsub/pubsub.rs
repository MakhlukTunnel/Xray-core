use crate::common::errors::{Error, Result};
use crate::common::signal::done::Instance as DoneInstance;
use std::{
    collections::HashMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;

pub struct Subscriber<T = String> {
    rx: mpsc::Receiver<T>,
    done: Arc<DoneInstance>,
}
impl<T> Subscriber<T> {
    pub async fn recv(&mut self) -> Result<T> {
        self.rx.recv().await.ok_or(Error::Closed)
    }
    pub async fn wait(&mut self) -> Option<T> {
        self.rx.recv().await
    }
    pub fn try_recv(&mut self) -> Option<T> {
        self.rx.try_recv().ok()
    }
    pub fn close(&self) -> Result<()> {
        self.done.close();
        Ok(())
    }
    pub fn is_closed(&self) -> bool {
        self.done.done()
    }
}
impl<T> Drop for Subscriber<T> {
    fn drop(&mut self) {
        self.done.close();
    }
}
struct Listener<T> {
    sender: mpsc::Sender<T>,
    done: Arc<DoneInstance>,
}
struct Topics<T> {
    listeners: RwLock<HashMap<String, Vec<Listener<T>>>>,
    cleaning: AtomicBool,
}
#[derive(Clone)]
pub struct Service<T = String> {
    topics: Arc<Topics<T>>,
    capacity: usize,
}
impl<T: Clone + Send + Sync + 'static> Service<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            topics: Arc::new(Topics {
                listeners: RwLock::new(HashMap::new()),
                cleaning: AtomicBool::new(false),
            }),
            capacity: capacity.max(16),
        }
    }
    pub fn new_service() -> Self {
        Self::new(16)
    }
    pub fn subscribe(&self, topic: &str) -> Subscriber<T> {
        let (sender, rx) = mpsc::channel(self.capacity);
        let done = Arc::new(DoneInstance::new());
        {
            let mut listeners = self.topics.listeners.write().unwrap();
            match listeners.get_mut(topic) {
                Some(existing) => existing.push(Listener {
                    sender,
                    done: done.clone(),
                }),
                None => {
                    listeners.insert(
                        topic.into(),
                        vec![Listener {
                            sender,
                            done: done.clone(),
                        }],
                    );
                }
            }
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current()
            && !self.topics.cleaning.swap(true, Ordering::SeqCst)
        {
            let topics = Arc::downgrade(&self.topics);
            runtime.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let Some(topics) = topics.upgrade() else {
                        return;
                    };
                    let mut listeners = topics.listeners.write().unwrap();
                    if listeners.is_empty() {
                        topics.cleaning.store(false, Ordering::SeqCst);
                        return;
                    }
                    cleanup(&mut listeners);
                }
            });
        }
        Subscriber { rx, done }
    }
    pub fn publish(&self, topic: &str, message: impl Into<T>) -> Result<usize> {
        let message = message.into();
        let topics = self.topics.listeners.read().unwrap();
        let mut sent = 0;
        if let Some(listeners) = topics.get(topic) {
            for listener in listeners {
                // The Go subscriber drops the incoming message when its own
                // buffer is full. Existing buffered events remain intact.
                if !listener.done.done() && listener.sender.try_send(message.clone()).is_ok() {
                    sent += 1;
                }
            }
        }
        Ok(sent)
    }
    pub fn cleanup(&self) {
        cleanup(&mut self.topics.listeners.write().unwrap());
    }
}
fn cleanup<T>(topics: &mut HashMap<String, Vec<Listener<T>>>) {
    topics.retain(|_, listeners| {
        listeners.retain(|listener| !listener.done.done());
        !listeners.is_empty()
    });
}
impl<T: Clone + Send + Sync + 'static> Default for Service<T> {
    fn default() -> Self {
        Self::new(16)
    }
}
pub type PubSubService = Service<String>;
