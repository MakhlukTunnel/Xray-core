use crate::common::errors::{Error, Result};
use crate::features::outbound::{HandlerSelector, OutboundHandler, OutboundManager};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;

#[derive(Default)]
struct Handlers {
    tagged: HashMap<String, Arc<dyn OutboundHandler>>,
    order: Vec<String>,
    untagged: Vec<Arc<dyn OutboundHandler>>,
    default: Option<Arc<dyn OutboundHandler>>,
    running: bool,
}

#[derive(Default)]
pub struct DefaultOutboundManager {
    handlers: RwLock<Handlers>,
    // Serialize lifecycle changes without holding a registry lock across awaits.
    lifecycle: Mutex<()>,
    context: RwLock<Option<std::sync::Weak<dyn OutboundManager>>>,
    dispatcher: RwLock<Option<std::sync::Weak<crate::app::dispatcher::DefaultDispatcher>>>,
    counters: Option<crate::app::stats::SystemCounters>,
}

impl DefaultOutboundManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_handlers(
        tagged: HashMap<String, Arc<dyn OutboundHandler>>,
        default_tag: Option<&str>,
    ) -> Self {
        let default = default_tag.and_then(|tag| tagged.get(tag)).cloned();
        let mut order: Vec<_> = tagged.keys().cloned().collect();
        order.sort();
        Self {
            handlers: RwLock::new(Handlers {
                tagged,
                order,
                default,
                ..Handlers::default()
            }),
            lifecycle: Mutex::new(()),
            context: RwLock::new(None),
            dispatcher: RwLock::new(None),
            counters: None,
        }
    }

    pub(crate) fn with_system_counters(
        mut self,
        counters: crate::app::stats::SystemCounters,
    ) -> Self {
        for tag in self.handlers.get_mut().unwrap().tagged.keys() {
            counters.outbound(tag);
        }
        self.counters = Some(counters);
        self
    }

    pub fn lookup(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
        self.handlers.read().unwrap().tagged.get(tag).cloned()
    }
    pub fn bind(self: &Arc<Self>) {
        let manager: Arc<dyn OutboundManager> = self.clone();
        let weak = Arc::downgrade(&manager);
        *self.context.write().unwrap() = Some(weak.clone());
        for handler in self.snapshot() {
            handler.attach_outbound_manager(weak.clone());
        }
    }

    pub fn bind_dispatcher(&self, dispatcher: &Arc<crate::app::dispatcher::DefaultDispatcher>) {
        let weak = Arc::downgrade(dispatcher);
        *self.dispatcher.write().unwrap() = Some(weak.clone());
        for handler in self.snapshot() {
            handler.attach_dispatcher(weak.clone());
        }
    }

    fn snapshot(&self) -> Vec<Arc<dyn OutboundHandler>> {
        let state = self.handlers.read().unwrap();
        state
            .order
            .iter()
            .filter_map(|tag| state.tagged.get(tag).cloned())
            .chain(state.untagged.iter().cloned())
            .collect()
    }

    pub fn shutdown(&self) {
        for handler in self.snapshot() {
            handler.shutdown();
        }
    }

    pub async fn select_handlers(
        &self,
        selector: &dyn HandlerSelector,
    ) -> Vec<Arc<dyn OutboundHandler>> {
        let state = self.handlers.read().unwrap();
        let tags: Vec<_> = state.tagged.keys().cloned().collect();
        selector
            .select(&tags)
            .iter()
            .filter_map(|tag| state.tagged.get(tag).cloned())
            .collect()
    }

    pub async fn start(&self) -> Result<()> {
        let _change = self.lifecycle.lock().await;
        self.handlers.write().unwrap().running = true;
        for handler in self.snapshot() {
            handler.start().await?;
        }
        Ok(())
    }

    async fn add_handler_inner(
        &self,
        handler: Arc<dyn OutboundHandler>,
        make_default: bool,
    ) -> Result<()> {
        let _change = self.lifecycle.lock().await;
        if let Some(manager) = self.context.read().unwrap().clone() {
            handler.attach_outbound_manager(manager);
        }
        if let Some(dispatcher) = self.dispatcher.read().unwrap().clone() {
            handler.attach_dispatcher(dispatcher);
        }
        let tag = handler.tag().to_string();
        if let Some(counters) = &self.counters {
            counters.outbound(&tag);
        }
        let running = {
            let mut state = self.handlers.write().unwrap();
            if !tag.is_empty() && state.tagged.contains_key(&tag) {
                return Err(Error::Config(format!("existing tag found: {tag}")));
            }
            if make_default && state.default.is_none() {
                state.default = Some(handler.clone());
            }
            if tag.is_empty() {
                state.untagged.push(handler.clone());
            } else {
                state.order.push(tag.clone());
                state.tagged.insert(tag, handler.clone());
            }
            state.running
        };
        if running {
            handler.start().await?;
        }
        Ok(())
    }

    /// Synchronous removal for sync Close paths (metrics handler);
    /// same registry semantics as the async trait method.
    pub fn remove_handler_sync(&self, tag: &str) {
        if tag.is_empty() {
            return;
        }
        let mut state = self.handlers.write().unwrap();
        state.tagged.remove(tag);
        state.order.retain(|entry| entry != tag);
        if state
            .default
            .as_ref()
            .is_some_and(|handler| handler.tag() == tag)
        {
            state.default = None;
        }
    }

    pub async fn close(&self) -> Result<()> {
        let _change = self.lifecycle.lock().await;
        self.handlers.write().unwrap().running = false;
        let mut first_error = None;
        for handler in self.snapshot() {
            if let Err(error) = handler.close().await {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl HandlerSelector for DefaultOutboundManager {
    fn select(&self, selectors: &[String]) -> Vec<String> {
        let state = self.handlers.read().unwrap();
        let mut tags: Vec<_> = state
            .tagged
            .keys()
            .filter(|tag| selectors.iter().any(|prefix| tag.starts_with(prefix)))
            .cloned()
            .collect();
        tags.sort();
        tags
    }
}

#[async_trait]
impl OutboundManager for DefaultOutboundManager {
    fn get_handler_sync(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
        self.lookup(tag)
    }
    fn shutdown(&self) {
        DefaultOutboundManager::shutdown(self);
    }
    async fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
        self.lookup(tag)
    }
    async fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
        self.handlers.read().unwrap().default.clone()
    }
    async fn add_handler(&self, handler: Arc<dyn OutboundHandler>) -> Result<()> {
        self.add_handler_inner(handler, true).await
    }
    async fn add_handler_non_default(&self, handler: Arc<dyn OutboundHandler>) -> Result<()> {
        self.add_handler_inner(handler, false).await
    }
    async fn remove_handler(&self, tag: &str) -> Result<()> {
        if tag.is_empty() {
            return Err(Error::NotFound("empty outbound tag".into()));
        }
        let _change = self.lifecycle.lock().await;
        let mut state = self.handlers.write().unwrap();
        state.tagged.remove(tag);
        state.order.retain(|entry| entry != tag);
        if state
            .default
            .as_ref()
            .is_some_and(|handler| handler.tag() == tag)
        {
            state.default = None;
        }
        // Xray outbound removal detaches the handler without closing active flows.
        Ok(())
    }
    async fn list_handlers(&self) -> Vec<Arc<dyn OutboundHandler>> {
        self.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{net::BoxStream, protocol::SessionContext};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct Probe {
        tag: &'static str,
        starts: AtomicUsize,
        closes: AtomicUsize,
        fail_start: AtomicBool,
        fail_close: AtomicBool,
    }

    impl Probe {
        fn new(tag: &'static str) -> Arc<Self> {
            Arc::new(Self {
                tag,
                starts: AtomicUsize::new(0),
                closes: AtomicUsize::new(0),
                fail_start: AtomicBool::new(false),
                fail_close: AtomicBool::new(false),
            })
        }
    }

    #[async_trait]
    impl OutboundHandler for Probe {
        fn tag(&self) -> &str {
            self.tag
        }
        async fn connect(&self, _: &SessionContext) -> Result<BoxStream> {
            Err(Error::Closed)
        }
        async fn start(&self) -> Result<()> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            if self.fail_start.load(Ordering::SeqCst) {
                Err(Error::Closed)
            } else {
                Ok(())
            }
        }
        async fn close(&self) -> Result<()> {
            self.closes.fetch_add(1, Ordering::SeqCst);
            if self.fail_close.load(Ordering::SeqCst) {
                Err(Error::Closed)
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn mutations_match_xray_default_duplicate_and_lifecycle_rules() {
        let manager = DefaultOutboundManager::new();
        let first = Probe::new("first");
        let second = Probe::new("second");
        manager.add_handler(first.clone()).await.unwrap();
        manager.add_handler(second.clone()).await.unwrap();
        assert_eq!(manager.get_default_handler().await.unwrap().tag(), "first");
        assert!(manager.add_handler(Probe::new("first")).await.is_err());
        assert_eq!(manager.list_handlers().await.len(), 2);
        assert_eq!(first.starts.load(Ordering::SeqCst), 0);
        manager.start().await.unwrap();
        assert_eq!(first.starts.load(Ordering::SeqCst), 1);
        manager.remove_handler("first").await.unwrap();
        // Upstream clears the default instead of silently promoting another tag.
        assert!(manager.get_default_handler().await.is_none());
        assert_eq!(first.closes.load(Ordering::SeqCst), 0);
        manager.remove_handler("missing").await.unwrap();
        assert!(manager.remove_handler("").await.is_err());
        let untagged = Probe::new("");
        manager.add_handler(untagged.clone()).await.unwrap();
        assert_eq!(untagged.starts.load(Ordering::SeqCst), 1);
        assert_eq!(manager.get_default_handler().await.unwrap().tag(), "");
        second.fail_close.store(true, Ordering::SeqCst);
        assert!(manager.close().await.is_err());
        assert_eq!(untagged.closes.load(Ordering::SeqCst), 1);
        assert_eq!(second.closes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn failed_start_keeps_the_outbound_registered_like_xray() {
        let manager = DefaultOutboundManager::new();
        manager.start().await.unwrap();
        let failing = Probe::new("failing");
        failing.fail_start.store(true, Ordering::SeqCst);
        assert!(manager.add_handler(failing.clone()).await.is_err());
        assert_eq!(
            manager.get_default_handler().await.unwrap().tag(),
            "failing"
        );
        assert!(manager.get_handler("failing").await.is_some());
        assert_eq!(failing.starts.load(Ordering::SeqCst), 1);
        assert_eq!(failing.closes.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn concurrent_duplicate_add_has_only_one_winner() {
        let manager = Arc::new(DefaultOutboundManager::new());
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let manager = manager.clone();
            tasks.push(tokio::spawn(async move {
                manager.add_handler(Probe::new("same")).await
            }));
        }
        let mut successes = 0;
        for task in tasks {
            if task.await.unwrap().is_ok() {
                successes += 1;
            }
        }
        assert_eq!(successes, 1);
        assert_eq!(manager.list_handlers().await.len(), 1);
    }
}
