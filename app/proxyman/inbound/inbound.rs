use super::listener::ListeningInbound;
use crate::app::dispatcher::DefaultDispatcher;
use crate::common::errors::{Error, Result};
use crate::features::inbound::{InboundHandler, InboundManager};
use async_trait::async_trait;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
};
use tokio::sync::RwLock as AsyncRwLock;

pub use super::listener::ListenEndpoint;

#[derive(Default)]
struct Handlers {
    tagged: HashMap<String, Arc<dyn InboundHandler>>,
    untagged: Vec<Arc<dyn InboundHandler>>,
    running: bool,
}

// The lifecycle writer is held until this guard drops. Even a cancelled RPC
// must undo the provisional insertion before readers can observe it.
struct PendingStart<'a> {
    handlers: &'a RwLock<Handlers>,
    tag: &'a str,
    handler: Option<&'a dyn InboundHandler>,
}

impl PendingStart<'_> {
    fn rollback(&mut self) {
        let mut state = self.handlers.write().unwrap();
        if self.tag.is_empty() {
            state.untagged.pop();
        } else {
            state.tagged.remove(self.tag);
        }
        self.handler = None;
    }
}

impl Drop for PendingStart<'_> {
    fn drop(&mut self) {
        if let Some(handler) = self.handler {
            self.rollback();
            handler.shutdown();
        }
    }
}

#[derive(Default)]
pub struct DefaultInboundManager {
    handlers: RwLock<Handlers>,
    lifecycle: AsyncRwLock<()>,
}

impl DefaultInboundManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_listeners(
        inbounds: Vec<(SocketAddr, Arc<dyn InboundHandler>)>,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<Self> {
        Self::from_endpoints(
            inbounds
                .into_iter()
                .map(|(address, handler)| (ListenEndpoint::Socket(address), handler))
                .collect(),
            dispatcher,
        )
    }

    pub fn from_endpoints(
        inbounds: Vec<(ListenEndpoint, Arc<dyn InboundHandler>)>,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<Self> {
        let mut state = Handlers::default();
        for (endpoint, handler) in inbounds {
            let tag = handler.tag().to_string();
            let handler: Arc<dyn InboundHandler> = match endpoint {
                ListenEndpoint::Group(addresses) => Arc::new(super::listener::ListeningGroup::new(
                    addresses,
                    handler,
                    dispatcher.clone(),
                )),
                single => Arc::new(ListeningInbound::new_endpoint(
                    single,
                    handler,
                    dispatcher.clone(),
                )),
            };
            if tag.is_empty() {
                state.untagged.push(handler);
            } else if state.tagged.insert(tag.clone(), handler).is_some() {
                return Err(Error::Message(format!(
                    "app/proxyman/inbound: existing tag found: {tag}"
                )));
            }
        }
        Ok(Self {
            handlers: RwLock::new(state),
            lifecycle: AsyncRwLock::new(()),
        })
    }

    // Start and Close visit tagged handlers first. ListHandlers does the reverse.
    fn lifecycle_snapshot(&self) -> Vec<Arc<dyn InboundHandler>> {
        let state = self.handlers.read().unwrap();
        state
            .tagged
            .values()
            .chain(state.untagged.iter())
            .cloned()
            .collect()
    }

    pub async fn add_listener(
        &self,
        address: SocketAddr,
        handler: Arc<dyn InboundHandler>,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<Arc<ListeningInbound>> {
        let listener = Arc::new(ListeningInbound::new(address, handler, dispatcher));
        self.add_handler(listener.clone()).await?;
        Ok(listener)
    }

    pub async fn add_unix_listener(
        &self,
        path: impl Into<String>,
        handler: Arc<dyn InboundHandler>,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<Arc<ListeningInbound>> {
        let listener = Arc::new(ListeningInbound::new_unix(path, handler, dispatcher));
        self.add_handler(listener.clone()).await?;
        Ok(listener)
    }

    pub async fn start(&self) -> Result<()> {
        let _change = self.lifecycle.write().await;
        self.handlers.write().unwrap().running = true;
        for handler in self.lifecycle_snapshot() {
            handler.start().await?;
        }
        Ok(())
    }

    pub async fn close(&self) -> Result<()> {
        let _change = self.lifecycle.write().await;
        self.handlers.write().unwrap().running = false;
        let mut failures = Vec::new();
        for handler in self.lifecycle_snapshot() {
            if let Err(error) = handler.close().await {
                failures.push(error.to_string());
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Error::Message(format!(
                "app/proxyman/inbound: failed to close all handlers > app/proxyman/inbound: {}",
                failures.concat()
            )))
        }
    }

    pub fn shutdown(&self) {
        self.handlers.write().unwrap().running = false;
        for handler in self.lifecycle_snapshot() {
            handler.shutdown();
        }
    }
}

fn no_clue() -> Error {
    Error::Message(format!("common: {}", crate::common::common::ERR_NO_CLUE))
}

#[async_trait]
impl InboundManager for DefaultInboundManager {
    async fn get_handler(&self, tag: &str) -> Result<Arc<dyn InboundHandler>> {
        let _access = self.lifecycle.read().await;
        self.handlers
            .read()
            .unwrap()
            .tagged
            .get(tag)
            .cloned()
            .ok_or_else(|| {
                Error::Message(format!("app/proxyman/inbound: handler not found: {tag}"))
            })
    }
    async fn add_handler(&self, handler: Arc<dyn InboundHandler>) -> Result<()> {
        let _change = self.lifecycle.write().await;
        let tag = handler.tag().to_string();
        let running = {
            let mut state = self.handlers.write().unwrap();
            if !tag.is_empty() && state.tagged.contains_key(&tag) {
                return Err(Error::Message(format!(
                    "app/proxyman/inbound: existing tag found: {tag}"
                )));
            }
            if tag.is_empty() {
                state.untagged.push(handler.clone());
            } else {
                state.tagged.insert(tag.clone(), handler.clone());
            }
            state.running
        };
        if running {
            let mut pending = PendingStart {
                handlers: &self.handlers,
                tag: &tag,
                handler: Some(handler.as_ref()),
            };
            if let Err(error) = handler.start().await {
                pending.rollback();
                if let Err(close_error) = handler.close().await {
                    crate::common::errors::log_warning_inner(
                        close_error,
                        format!("failed to close handler {tag}"),
                    );
                }
                return Err(error);
            }
            pending.handler = None;
        }
        Ok(())
    }
    async fn remove_handler(&self, tag: &str) -> Result<()> {
        if tag.is_empty() {
            return Err(no_clue());
        }
        let _change = self.lifecycle.write().await;
        let handler = self
            .handlers
            .read()
            .unwrap()
            .tagged
            .get(tag)
            .cloned()
            .ok_or_else(no_clue)?;
        if let Err(error) = handler.close().await {
            crate::common::errors::log_warning_inner(
                error,
                format!("failed to close handler {tag}"),
            );
        }
        self.handlers.write().unwrap().tagged.remove(tag);
        Ok(())
    }
    async fn list_handlers(&self) -> Vec<Arc<dyn InboundHandler>> {
        let _access = self.lifecycle.read().await;
        let state = self.handlers.read().unwrap();
        state
            .untagged
            .iter()
            .chain(state.tagged.values())
            .cloned()
            .collect()
    }
}
