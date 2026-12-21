use super::log_pb::Severity;
use std::any::Any;
use std::sync::{Arc, OnceLock, RwLock};

pub type LogLevel = Severity;

pub trait Message: Send + Sync + 'static {
    fn to_log_string(&self) -> String;
    fn severity(&self) -> Option<Severity> {
        None
    }
    fn as_any(&self) -> &dyn Any;
}

pub trait Handler: Send + Sync {
    fn handle(&self, msg: &dyn Message);
    /// Go `SeverityLogger.Severity`; `None` logs everything.
    fn severity(&self) -> Option<Severity> {
        None
    }
}

#[derive(Debug, Clone)]
pub struct GeneralMessage {
    pub severity: Severity,
    pub content: String,
}

impl GeneralMessage {
    pub fn new(severity: Severity, content: impl Into<String>) -> Self {
        Self {
            severity,
            content: content.into(),
        }
    }
}

impl Message for GeneralMessage {
    fn to_log_string(&self) -> String {
        format!("[{}] {}", self.severity, self.content)
    }
    fn severity(&self) -> Option<Severity> {
        Some(self.severity)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub struct SyncHandler {
    handler: RwLock<Option<Arc<dyn Handler>>>,
}

impl SyncHandler {
    pub fn new() -> Self {
        Self {
            handler: RwLock::new(None),
        }
    }
    pub fn handle(&self, msg: &dyn Message) {
        if let Ok(guard) = self.handler.read()
            && let Some(ref h) = *guard
        {
            h.handle(msg);
        }
    }
    pub fn set(&self, handler: Arc<dyn Handler>) {
        if let Ok(mut guard) = self.handler.write() {
            *guard = Some(handler);
        }
    }
}

impl Default for SyncHandler {
    fn default() -> Self {
        Self::new()
    }
}

static LOG_HANDLER: OnceLock<SyncHandler> = OnceLock::new();

pub fn get_log_handler() -> &'static SyncHandler {
    LOG_HANDLER.get_or_init(SyncHandler::new)
}

/// Extra log sink for embedders (Android FFI logcat/callback):
/// invoked with the rendered line in addition to the
/// registered handler, so config log routing/masking/level
/// behavior is unchanged.
pub type LogSink = Arc<dyn Fn(&str) + Send + Sync>;

static LOG_SINK: RwLock<Option<LogSink>> = RwLock::new(None);

pub fn set_log_sink(sink: Option<LogSink>) {
    if let Ok(mut guard) = LOG_SINK.write() {
        *guard = sink;
    }
}

pub fn record(msg: &dyn Message) {
    get_log_handler().handle(msg);
    if let Ok(guard) = LOG_SINK.read()
        && let Some(sink) = &*guard
    {
        sink(&msg.to_log_string());
    }
}

pub fn register_handler(handler: Arc<dyn Handler>) {
    get_log_handler().set(handler);
}

/// Go `log.GetSeverity`: severity of the registered handler, or
/// Debug (log everything) when it does not filter.
pub fn get_severity() -> Severity {
    get_log_handler()
        .handler
        .read()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|h| h.severity()))
        .unwrap_or(Severity::Debug)
}
