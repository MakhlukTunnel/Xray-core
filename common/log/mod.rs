pub mod access;
pub mod dns;
pub mod log;
pub mod logger;
pub(crate) mod lua;

#[path = "log.pb.rs"]
pub mod log_pb;

#[cfg(test)]
pub mod log_test;
#[cfg(test)]
pub mod logger_test;
#[cfg(test)]
mod lua_test;

pub use access::{
    ACCESS_ACCEPTED, ACCESS_REJECTED, AccessLogMessage, AccessMessage, AccessStatus,
    access_message_from_context, context_with_access_message,
};
pub use dns::{DNS_CACHE_HIT, DNS_CACHE_OPTIMISTE, DNS_QUERIED, DnsLog, DnsStatus, format_dns_log};
pub use log::{
    GeneralMessage, Handler, LogLevel, LogSink, Message, SyncHandler, access_log_enabled,
    dns_log_enabled, get_log_handler, get_severity, record, register_handler, set_log_sink,
    severity_enabled,
};
pub use log_pb::Severity;
pub use logger::{
    GeneralLogger, Logger, SeverityLogger, Writer, WriterCreator, create_file_log_writer,
    create_stderr_log_writer, create_stdout_log_writer, log_timestamp, new_logger,
    replace_with_severity_logger,
};
