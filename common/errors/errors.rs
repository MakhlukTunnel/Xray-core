use crate::common::log::Severity;
use std::fmt;

#[derive(Debug, Clone)]
pub struct ErrorDetail {
    pub prefix: Vec<String>,
    pub message: String,
    pub caller: String,
    pub inner: Option<Box<ErrorDetail>>,
    pub severity: Severity,
}

impl ErrorDetail {
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            prefix: Vec::new(),
            message: msg.into(),
            caller: String::new(),
            inner: None,
            severity: Severity::Info,
        }
    }
    pub fn with_caller(msg: impl Into<String>, caller: impl Into<String>) -> Self {
        Self {
            prefix: Vec::new(),
            message: msg.into(),
            caller: caller.into(),
            inner: None,
            severity: Severity::Info,
        }
    }
    pub fn base(mut self, inner: ErrorDetail) -> Self {
        self.inner = Some(Box::new(inner));
        self
    }
    pub fn at_severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }
    pub fn at_debug(self) -> Self {
        self.at_severity(Severity::Debug)
    }
    pub fn at_info(self) -> Self {
        self.at_severity(Severity::Info)
    }
    pub fn at_warning(self) -> Self {
        self.at_severity(Severity::Warning)
    }
    pub fn at_error(self) -> Self {
        self.at_severity(Severity::Error)
    }
    pub fn severity(&self) -> Severity {
        if let Some(ref inner) = self.inner {
            let inner_sev = inner.severity();
            let cur = self.severity as u8;
            let inn = inner_sev as u8;
            if inn > 0 && (cur == 0 || inn < cur) {
                return inner_sev;
            }
        }
        self.severity
    }
    pub fn unwrap(&self) -> Option<&ErrorDetail> {
        self.inner.as_deref()
    }
}

impl fmt::Display for ErrorDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for p in &self.prefix {
            write!(f, "[{}] ", p)?;
        }
        if !self.caller.is_empty() {
            write!(f, "{}: ", self.caller)?;
        }
        write!(f, "{}", self.message)?;
        if let Some(ref inner) = self.inner {
            write!(f, " > {}", inner)?;
        }
        Ok(())
    }
}

impl std::error::Error for ErrorDetail {}

impl From<ErrorDetail> for Error {
    fn from(detail: ErrorDetail) -> Self {
        Error::Other(detail.to_string())
    }
}

pub fn new_error(msg: impl Into<String>) -> Error {
    Error::Other(msg.into())
}

pub fn new(msg: impl Into<String>) -> ErrorDetail {
    ErrorDetail::new(msg)
}

pub fn cause(mut err: &ErrorDetail) -> &ErrorDetail {
    while let Some(ref inner) = err.inner {
        err = inner;
    }
    err
}

pub fn get_severity(err: &ErrorDetail) -> Severity {
    err.severity()
}

/// Go `errors.doLog`: record a GeneralMessage whose content is
/// `[session-id] package/path: message [> inner]`, where the
/// package is the caller's (Go trims `github.com/xtls/xray-core/`
/// and cuts at the first dot) and the session-id prefix appears
/// only when the ctx carries an ID > 0. Rust carries that ID in a
/// task-local set by the inbound worker (see common/ctx).
/// Messages above the registered severity are dropped before
/// formatting, like Go.
#[track_caller]
fn do_log(severity: Severity, inner: Option<&dyn fmt::Display>, msg: &dyn fmt::Display) {
    if !crate::common::log::severity_enabled(severity) {
        return;
    }
    let file = std::panic::Location::caller().file();
    do_log_package(severity, &caller_package(file), inner, msg);
}

/// Like do_log with an explicit Go package, for call sites whose
/// Rust file lives in a different directory than the Go package
/// that owns the log line (e.g. transport/internet dialer lines
/// emitted from transport/internet/tcp).
pub(crate) fn do_log_package(
    severity: Severity,
    package: &str,
    inner: Option<&dyn fmt::Display>,
    msg: &dyn fmt::Display,
) {
    if !crate::common::log::severity_enabled(severity) {
        return;
    }
    use std::fmt::Write as _;
    let session_id = crate::common::ctx::current_session_id();
    let mut content = String::with_capacity(package.len() + 64);
    if session_id > 0 {
        let _ = write!(content, "[{session_id}] ");
    }
    if !package.is_empty() {
        content.push_str(package);
        content.push_str(": ");
    }
    let _ = write!(content, "{msg}");
    if let Some(inner) = inner {
        let _ = write!(content, " > {inner}");
    }
    crate::common::log::record(&crate::common::log::GeneralMessage::new(severity, content));
}

/// Map a Rust source path to the Go package path of its directory:
/// `app/dispatcher/default.rs` -> `app/dispatcher`,
/// `proxy/socks/server.rs` -> `proxy/socks`, `core/xray.rs` -> `core`.
/// Borrowed from the static file path whenever it is already a
/// clean relative path (the common case): no allocation.
fn caller_package(file: &'static str) -> std::borrow::Cow<'static, str> {
    if !file.contains('\\') {
        if let Some(slash) = file.rfind('/') {
            let dir = &file[..slash];
            let clean = !dir.starts_with("./")
                && !dir.starts_with("../")
                && !dir.contains("/./")
                && !dir.contains("/../")
                && !dir.ends_with("/.")
                && !dir.ends_with("/..");
            if clean {
                for marker in [
                    "app/",
                    "common/",
                    "core",
                    "features/",
                    "infra/",
                    "main/",
                    "proxy/",
                    "transport/",
                ] {
                    if let Some(pos) = dir.find(marker)
                        && (pos == 0 || dir.as_bytes()[pos - 1] == b'/')
                        && (marker.ends_with('/') || pos + marker.len() == dir.len())
                    {
                        return std::borrow::Cow::Borrowed(&dir[pos..]);
                    }
                }
                return std::borrow::Cow::Borrowed(dir);
            }
        } else {
            return std::borrow::Cow::Borrowed("");
        }
    }
    std::borrow::Cow::Owned(caller_package_owned(file))
}

fn caller_package_owned(file: &str) -> String {
    let normalized = file.replace('\\', "/");
    let Some(dir) = normalized.rsplit_once('/').map(|(dir, _)| dir) else {
        return String::new();
    };
    // Resolve `.`/`..` components (paths look like `src/../core`).
    let mut parts: Vec<&str> = Vec::new();
    for part in dir.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let dir = parts.join("/");
    for marker in [
        "app/",
        "common/",
        "core",
        "features/",
        "infra/",
        "main/",
        "proxy/",
        "transport/",
    ] {
        if let Some(pos) = dir.find(marker)
            && (pos == 0 || dir.as_bytes()[pos - 1] == b'/')
            && (marker.ends_with('/') || pos + marker.len() == dir.len())
        {
            return dir[pos..].to_string();
        }
    }
    dir
}

#[track_caller]
pub fn log_debug(msg: impl fmt::Display) {
    do_log(Severity::Debug, None, &msg);
}

/// Lazy-format variant: `format_args!` is only rendered when the
/// severity is enabled.
#[track_caller]
pub fn log_debug_fmt(args: fmt::Arguments<'_>) {
    do_log(Severity::Debug, None, &args);
}

#[track_caller]
pub fn log_debug_inner(inner: impl fmt::Display, msg: impl fmt::Display) {
    do_log(Severity::Debug, Some(&inner), &msg);
}

#[track_caller]
pub fn log_info(msg: impl fmt::Display) {
    do_log(Severity::Info, None, &msg);
}

#[track_caller]
pub fn log_info_fmt(args: fmt::Arguments<'_>) {
    do_log(Severity::Info, None, &args);
}

#[track_caller]
pub fn log_info_inner(inner: impl fmt::Display, msg: impl fmt::Display) {
    do_log(Severity::Info, Some(&inner), &msg);
}

#[track_caller]
pub fn log_warning(msg: impl fmt::Display) {
    do_log(Severity::Warning, None, &msg);
}

#[track_caller]
pub fn log_warning_fmt(args: fmt::Arguments<'_>) {
    do_log(Severity::Warning, None, &args);
}

#[track_caller]
pub fn log_warning_inner(inner: impl fmt::Display, msg: impl fmt::Display) {
    do_log(Severity::Warning, Some(&inner), &msg);
}

#[track_caller]
pub fn log_error(msg: impl fmt::Display) {
    do_log(Severity::Error, None, &msg);
}

#[track_caller]
pub fn log_error_fmt(args: fmt::Arguments<'_>) {
    do_log(Severity::Error, None, &args);
}

#[track_caller]
pub fn log_error_inner(inner: impl fmt::Display, msg: impl fmt::Display) {
    do_log(Severity::Error, Some(&inner), &msg);
}

// Hand-written Display/Error/From (formerly thiserror derive):
// messages and source() chains are identical, including the
// transparent variants forwarding source() to the wrapped error.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    SocketOp {
        message: String,
        source: std::sync::Arc<Error>,
    },
    AddressParse(String),
    Protocol(String),
    AuthFailed(String),
    Crypto(String),
    Config(String),
    Unsupported(String),
    NotFound(String),
    Closed,
    DnsEmptyDomain,
    Context(std::sync::Arc<ContextError>),
    DnsRecordNotFound,
    Multi(super::multi_error::MultiError),
    DnsRCode(u16),
    DnsEmptyResponse,
    Eof,
    Timeout,
    BufferOverflow,
    Message(String),
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "IO error: {error}"),
            Self::SocketOp { message, .. } => write!(f, "{message}"),
            Self::AddressParse(value) => write!(f, "Address parse error: {value}"),
            Self::Protocol(value) => write!(f, "Invalid protocol: {value}"),
            Self::AuthFailed(value) => write!(f, "Authentication failed: {value}"),
            Self::Crypto(value) => write!(f, "Crypto error: {value}"),
            Self::Config(value) => write!(f, "Configuration error: {value}"),
            Self::Unsupported(value) => write!(f, "Unsupported feature: {value}"),
            Self::NotFound(value) => write!(f, "Handler not found: {value}"),
            Self::Closed => write!(f, "Connection closed"),
            Self::DnsEmptyDomain => write!(f, "app/dns: empty domain name"),
            Self::Context(context) => write!(f, "{context}"),
            Self::DnsRecordNotFound => write!(f, "app/dns: record not found"),
            Self::Multi(multi) => write!(f, "{multi}"),
            Self::DnsRCode(value) => write!(f, "rcode: {value}"),
            Self::DnsEmptyResponse => write!(f, "features/dns: empty response"),
            Self::Eof => write!(f, "End of file"),
            Self::Timeout => write!(f, "Timeout"),
            Self::BufferOverflow => write!(f, "Buffer overflow"),
            Self::Message(value) => write!(f, "{value}"),
            Self::Other(value) => write!(f, "Other error: {value}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::SocketOp { source, .. } => Some(&**source),
            // Transparent: forward to the wrapped error's source.
            Self::Context(context) => std::error::Error::source(&**context),
            Self::Multi(multi) => std::error::Error::source(multi),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<super::multi_error::MultiError> for Error {
    fn from(multi: super::multi_error::MultiError) -> Self {
        Self::Multi(multi)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl Clone for Error {
    fn clone(&self) -> Self {
        match self {
            Self::Io(error) => Self::Io(
                error
                    .raw_os_error()
                    .map(std::io::Error::from_raw_os_error)
                    .unwrap_or_else(|| std::io::Error::new(error.kind(), error.to_string())),
            ),
            Self::AddressParse(value) => Self::AddressParse(value.clone()),
            Self::SocketOp { message, source } => Self::SocketOp {
                message: message.clone(),
                source: source.clone(),
            },
            Self::Protocol(value) => Self::Protocol(value.clone()),
            Self::AuthFailed(value) => Self::AuthFailed(value.clone()),
            Self::Crypto(value) => Self::Crypto(value.clone()),
            Self::Config(value) => Self::Config(value.clone()),
            Self::Unsupported(value) => Self::Unsupported(value.clone()),
            Self::NotFound(value) => Self::NotFound(value.clone()),
            Self::Other(value) => Self::Other(value.clone()),
            Self::Message(value) => Self::Message(value.clone()),
            Self::Multi(value) => Self::Multi(value.clone()),
            Self::Context(value) => Self::Context(value.clone()),
            Self::DnsEmptyDomain => Self::DnsEmptyDomain,
            Self::DnsRCode(value) => Self::DnsRCode(*value),
            Self::DnsEmptyResponse => Self::DnsEmptyResponse,
            Self::DnsRecordNotFound => Self::DnsRecordNotFound,
            Self::Closed => Self::Closed,
            Self::Eof => Self::Eof,
            Self::Timeout => Self::Timeout,
            Self::BufferOverflow => Self::BufferOverflow,
        }
    }
}

#[derive(Debug)]
pub struct ContextError {
    pub message: String,
    pub inner: Error,
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} > {}", self.message, self.inner)
    }
}

impl std::error::Error for ContextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.inner)
    }
}

impl Error {
    pub fn context(self, message: impl Into<String>) -> Self {
        Self::Context(std::sync::Arc::new(ContextError {
            message: message.into(),
            inner: self,
        }))
    }
    pub fn root_cause(&self) -> &Self {
        match self {
            Self::Context(context) => context.inner.root_cause(),
            Self::SocketOp { source, .. } => source.root_cause(),
            _ => self,
        }
    }
}

// Go errors.Is follows wrappers, but multiError is intentionally opaque.
// Context clones share identity, as copies of a Go error interface do.
pub fn error_is(actual: &Error, expected: &Error) -> bool {
    if std::ptr::eq(actual, expected) {
        return true;
    }
    match (actual, expected) {
        (Error::DnsRecordNotFound, Error::DnsRecordNotFound)
        | (Error::DnsEmptyResponse, Error::DnsEmptyResponse) => true,
        (Error::DnsRCode(a), Error::DnsRCode(b)) => a == b,
        (Error::Context(a), Error::Context(b)) if std::sync::Arc::ptr_eq(a, b) => true,
        (Error::Context(context), expected) => error_is(&context.inner, expected),
        (Error::SocketOp { source, .. }, expected) => error_is(source, expected),
        _ => false,
    }
}
