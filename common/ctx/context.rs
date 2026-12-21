use std::any::Any;
use std::collections::HashMap;
use std::sync::RwLock;

pub type ID = u32;

#[derive(Default)]
pub struct Context {
    values: RwLock<HashMap<String, Box<dyn Any + Send + Sync>>>,
}

impl Context {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set<T: 'static + Send + Sync>(&self, key: impl Into<String>, val: T) {
        let mut guard = self.values.write().unwrap();
        guard.insert(key.into(), Box::new(val));
    }
    pub fn get<T: 'static + Clone + Send + Sync>(&self, key: &str) -> Option<T> {
        let guard = self.values.read().unwrap();
        guard.get(key)?.downcast_ref::<T>().cloned()
    }
    pub fn with_id(&self, id: ID) -> &Self {
        self.set("session_id", id);
        self
    }
    pub fn id(&self) -> ID {
        self.get::<ID>("session_id").unwrap_or(0)
    }
}

pub fn context_with_id(ctx: &Context, id: ID) -> Context {
    let new_ctx = Context::new();
    if let Ok(guard) = ctx.values.read()
        && let Ok(mut new_guard) = new_ctx.values.write()
    {
        for k in guard.keys() {
            if let Some(val) = ctx.get::<ID>(k) {
                new_guard.insert(k.clone(), Box::new(val));
            }
        }
    }
    new_ctx.set("session_id", id);
    new_ctx
}

pub fn id_from_context(ctx: &Context) -> ID {
    ctx.id()
}

// Go carries the session ID in context.Context from the inbound
// worker through proxy/dispatcher/outbound; errors.doLog reads it
// back for the `[id]` prefix. The Rust runtime has no ctx parameter
// threading, so the ID rides a tokio task-local set at the same
// worker points (stream/packet/unix callback) and read by do_log.
// Spawned subtasks do not inherit it: use `spawn_with_session_id`
// (or capture `current_session_id` and re-scope) where Go would
// pass the same ctx into a goroutine.
tokio::task_local! {
    static SESSION_ID: ID;
}

/// Session ID of the connection being processed on this task,
/// or 0 outside a session scope (Go IDFromContext default).
pub fn current_session_id() -> ID {
    SESSION_ID.try_with(|id| *id).unwrap_or(0)
}

/// Run `fut` with `id` as the session ID, like
/// `c.ContextWithID(ctx, sid)` in the inbound worker.
pub async fn scope_session_id<F: std::future::Future>(id: ID, fut: F) -> F::Output {
    SESSION_ID.scope(id, fut).await
}

/// Spawn a task that keeps the current session ID, mirroring a Go
/// goroutine receiving the session ctx.
pub fn spawn_with_session_id<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let id = current_session_id();
    tokio::spawn(scope_session_id(id, fut))
}

/// Scope a fresh session ID only when none is active. Internal
/// dispatch entry points (MASQUE/Hysteria/TUN/reverse flows) are
/// not reached through an inbound worker in Rust, while Go still
/// processes them under a worker-created ID.
pub async fn scope_session_id_if_absent<F: std::future::Future>(fut: F) -> F::Output {
    if current_session_id() != 0 {
        fut.await
    } else {
        scope_session_id(crate::common::session::new_id(), fut).await
    }
}
