use super::log_pb::Severity;
use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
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
    /// Whether access messages are rendered anywhere; lets
    /// callers skip building them when nobody listens.
    fn accepts_access(&self) -> bool {
        true
    }
    fn accepts_dns(&self) -> bool {
        true
    }
}

/// Cached handler state so the hot log path is one atomic load,
/// not an RwLock read per call. Updated on handler registration.
static HANDLER_SEVERITY: AtomicU8 = AtomicU8::new(4); // Debug: log all
static HANDLER_ACCESS: AtomicBool = AtomicBool::new(false);
static HANDLER_DNS: AtomicBool = AtomicBool::new(false);
static SINK_PRESENT: AtomicBool = AtomicBool::new(false);

/// Is a general message at `severity` rendered anywhere?
pub fn severity_enabled(severity: Severity) -> bool {
    HANDLER_SEVERITY.load(Ordering::Relaxed) >= severity.number() as u8
}

/// Is an access message rendered (handler or embedder sink)?
pub fn access_log_enabled() -> bool {
    HANDLER_ACCESS.load(Ordering::Relaxed) || SINK_PRESENT.load(Ordering::Relaxed)
}

/// Is a DNS log message rendered (handler or embedder sink)?
pub fn dns_log_enabled() -> bool {
    HANDLER_DNS.load(Ordering::Relaxed) || SINK_PRESENT.load(Ordering::Relaxed)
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
        HANDLER_SEVERITY.store(
            handler.severity().unwrap_or(Severity::Debug).number() as u8,
            Ordering::Relaxed,
        );
        HANDLER_ACCESS.store(handler.accepts_access(), Ordering::Relaxed);
        HANDLER_DNS.store(handler.accepts_dns(), Ordering::Relaxed);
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
    SINK_PRESENT.store(sink.is_some(), Ordering::Relaxed);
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
    match HANDLER_SEVERITY.load(Ordering::Relaxed) {
        0 => Severity::Unknown,
        1 => Severity::Error,
        2 => Severity::Warning,
        3 => Severity::Info,
        _ => Severity::Debug,
    }
}
