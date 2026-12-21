use crate::common::errors::{Error, Result};

pub type Instance = LogManager;

pub fn parse_mask_address(c: &str) -> Result<(u8, u8)> {
    match c.to_lowercase().as_str() {
        "half" => Ok((16, 32)),
        "quarter" => Ok((8, 16)),
        "full" => Ok((0, 0)),
        "" => Ok((0, 0)),
        custom => {
            let parse_part = |s: Option<&str>, def: u8, label: &str| -> Result<u8> {
                match s
                    .map(|x| x.trim().trim_start_matches('/'))
                    .filter(|x| !x.is_empty())
                {
                    Some(t) => t.parse().map_err(|e| {
                        Error::Config(format!("Invalid {} mask in mask_address: {}", label, e))
                    }),
                    None => Ok(def),
                }
            };
            let mut it = custom.split('+');
            // Go: an absent part stays 0.
            let (m4, m6) = (
                parse_part(it.next(), 0, "IPv4")?,
                parse_part(it.next(), 0, "IPv6")?,
            );
            if !m4.is_multiple_of(8) || m4 > 32 {
                return Err(Error::Config(
                    "Log Mask: ipv4 mask must be divisible by 8 and between 0-32".into(),
                ));
            }
            Ok((m4, m6))
        }
    }
}

pub struct MaskedMsgWrapper {
    pub mask4: u8,
    pub mask6: u8,
}

impl MaskedMsgWrapper {
    pub fn new(mask4: u8, mask6: u8) -> Self {
        Self { mask4, mask6 }
    }
    pub fn mask_ipv4_string(&self, s: &str) -> String {
        if self.mask4 == 32 {
            return s.to_string();
        }
        if self.mask4 == 0 {
            return "[Masked IPv4]".into();
        }
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 4 {
            return s.to_string();
        }
        let keep = (self.mask4 / 8) as usize;
        parts
            .iter()
            .enumerate()
            .map(|(i, p)| if i < keep { *p } else { "*" })
            .collect::<Vec<_>>()
            .join(".")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_parse_mask_address_presets() {
        assert_eq!(parse_mask_address("half").unwrap(), (16, 32));
        assert_eq!(parse_mask_address("quarter").unwrap(), (8, 16));
        assert_eq!(parse_mask_address("full").unwrap(), (0, 0));
        assert_eq!(parse_mask_address("").unwrap(), (0, 0));
    }
    #[test]
    fn test_parse_mask_address_custom() {
        assert_eq!(parse_mask_address("/16+/64").unwrap(), (16, 64));
        assert_eq!(parse_mask_address("/24").unwrap(), (24, 0));
        assert!(parse_mask_address("/15").is_err());
    }
    #[test]
    fn test_masked_msg_wrapper() {
        let wrapper = MaskedMsgWrapper::new(16, 32);
        assert_eq!(wrapper.mask_ipv4_string("192.168.1.100"), "192.168.*.*");
        let full_mask = MaskedMsgWrapper::new(0, 0);
        assert_eq!(full_mask.mask_ipv4_string("1.2.3.4"), "[Masked IPv4]");
        let no_mask = MaskedMsgWrapper::new(32, 128);
        assert_eq!(no_mask.mask_ipv4_string("1.2.3.4"), "1.2.3.4");
    }
}

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU8, Ordering};
use tracing_subscriber::{EnvFilter, fmt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    None = 0,
    Error = 1,
    Warning = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "debug" => LogLevel::Debug,
            "info" => LogLevel::Info,
            "warning" | "warn" => LogLevel::Warning,
            "error" => LogLevel::Error,
            "none" => LogLevel::None,
            _ => LogLevel::Warning,
        }
    }
}

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct MultiWriter {
    file: Option<Arc<Mutex<std::fs::File>>>,
}

impl MultiWriter {
    pub fn new(path: Option<&str>) -> Self {
        let file = path.and_then(|p| {
            if let Some(parent) = std::path::Path::new(p).parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .ok()
                .map(|f| Arc::new(Mutex::new(f)))
        });
        Self { file }
    }
}

impl Write for MultiWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stdout().write_all(buf);
        if let Some(ref f) = self.file
            && let Ok(mut file) = f.lock()
        {
            let _ = file.write_all(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stdout().flush();
        if let Some(ref f) = self.file
            && let Ok(mut file) = f.lock()
        {
            let _ = file.flush();
        }
        Ok(())
    }
}

pub fn init_logger(level_str: &str) {
    init_logger_ext(level_str, None);
}

pub fn init_logger_ext(level_str: &str, file_path: Option<&str>) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level_str));
    if let Some(path) = file_path {
        let writer = MultiWriter::new(Some(path));
        let _ = fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .try_init();
    } else {
        let _ = fmt().with_env_filter(filter).with_target(false).try_init();
    }
}

pub struct LogManager {
    level: AtomicU8,
    mask4: u8,
    mask6: u8,
}

impl LogManager {
    pub fn new(level: LogLevel, mask4: u8, mask6: u8) -> Self {
        Self {
            level: AtomicU8::new(level as u8),
            mask4,
            mask6,
        }
    }
    pub fn start(&self) {}
    pub fn get_level(&self) -> LogLevel {
        match self.level.load(Ordering::Relaxed) {
            0 => LogLevel::None,
            1 => LogLevel::Error,
            2 => LogLevel::Warning,
            3 => LogLevel::Info,
            4 => LogLevel::Debug,
            _ => LogLevel::Warning,
        }
    }
    pub fn set_level(&self, level: LogLevel) {
        self.level.store(level as u8, Ordering::Relaxed);
    }
    pub fn mask_ip(&self, ip: &IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(v4) if self.mask4 > 0 => {
                let mask = !0u32 << (32 - self.mask4.min(32));
                IpAddr::V4(Ipv4Addr::from(u32::from_be_bytes(v4.octets()) & mask))
            }
            IpAddr::V6(v6) if self.mask6 > 0 => {
                let mask = !0u128 << (128 - self.mask6.min(128));
                IpAddr::V6(Ipv6Addr::from(u128::from_be_bytes(v6.octets()) & mask))
            }
            _ => *ip,
        }
    }
    pub fn format_access_log(
        &self,
        from_ip: Option<&IpAddr>,
        dest: &str,
        status: &str,
        outbound: &str,
    ) -> String {
        let from_str = match from_ip {
            Some(ip) => self.mask_ip(ip).to_string(),
            None => "unknown".to_string(),
        };
        format!("{} [{}] {} -> [{}]", from_str, status, dest, outbound)
    }
}

/// Go `app/log.Instance`: routes AccessMessage/DNSLog to the access
/// logger (DNS only when dnsLog is on) and GeneralMessage at or
/// below the error level to the error logger, masking IP addresses
/// in the rendered line when maskAddress is set.
pub struct LogInstance {
    access_logger: Option<Arc<crate::common::log::GeneralLogger>>,
    error_logger: Option<Arc<crate::common::log::GeneralLogger>>,
    error_level: crate::common::log::Severity,
    dns: bool,
    mask4: u8,
    mask6: u8,
    mask: bool,
    active: std::sync::atomic::AtomicBool,
}

struct MaskedMessage {
    text: String,
    severity: Option<crate::common::log::Severity>,
}

impl crate::common::log::Message for MaskedMessage {
    fn to_log_string(&self) -> String {
        self.text.clone()
    }
    fn severity(&self) -> Option<crate::common::log::Severity> {
        self.severity
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl LogInstance {
    /// Build from the JSON `log` section values, mirroring Go
    /// `infra/conf.LogConfig.Build` + `DefaultLogConfig`:
    /// no log section at all means access none / error console /
    /// warning; a present section defaults both to console.
    pub fn from_json_config(
        present: bool,
        access: Option<&str>,
        error: Option<&str>,
        loglevel: Option<&str>,
        dns_log: bool,
        mask_address: Option<&str>,
    ) -> crate::common::errors::Result<Arc<Self>> {
        use crate::common::log::Severity;
        let (mask4, mask6) = parse_mask_address(mask_address.unwrap_or(""))?;
        let mut access_type = if present { "console" } else { "none" };
        let mut error_type = "console";
        let mut access_path = String::new();
        let mut error_path = String::new();
        if let Some(access) = access {
            if access == "none" {
                access_type = "none";
            } else if !access.is_empty() {
                access_type = "file";
                access_path = access.to_string();
            }
        }
        if let Some(error) = error {
            if error == "none" {
                error_type = "none";
            } else if !error.is_empty() {
                error_type = "file";
                error_path = error.to_string();
            }
        }
        let mut error_level = Severity::Warning;
        match loglevel.unwrap_or("").to_lowercase().as_str() {
            "debug" => error_level = Severity::Debug,
            "info" => error_level = Severity::Info,
            "error" => error_level = Severity::Error,
            "none" => {
                error_type = "none";
                access_type = "none";
            }
            _ => {}
        }
        let make = |kind: &str,
                    path: &str|
         -> crate::common::errors::Result<
            Option<Arc<crate::common::log::GeneralLogger>>,
        > {
            use crate::common::log::{
                create_file_log_writer, create_stdout_log_writer, new_logger,
            };
            Ok(match kind {
                "none" => None,
                "file" => Some(new_logger(create_file_log_writer(path).map_err(|e| {
                    crate::common::errors::Error::Config(format!(
                        "failed to initialize log file {path}: {e}"
                    ))
                })?)),
                _ => Some(new_logger(create_stdout_log_writer())),
            })
        };
        let instance = Arc::new(Self {
            access_logger: make(access_type, &access_path)?,
            error_logger: make(error_type, &error_path)?,
            error_level,
            dns: dns_log,
            mask4,
            mask6,
            mask: mask_address.is_some_and(|m| !m.is_empty()),
            active: std::sync::atomic::AtomicBool::new(true),
        });
        crate::common::log::register_handler(instance.clone());
        crate::common::errors::log_debug("Logger started");
        Ok(instance)
    }

    pub fn close(&self) {
        if self.active.load(std::sync::atomic::Ordering::SeqCst) {
            crate::common::errors::log_debug("Logger closing");
            self.active
                .store(false, std::sync::atomic::Ordering::SeqCst);
            if let Some(logger) = &self.access_logger {
                logger.close();
            }
            if let Some(logger) = &self.error_logger {
                logger.close();
            }
        }
    }

    fn masked(&self, msg: &dyn crate::common::log::Message) -> MaskedMessage {
        let text = msg.to_log_string();
        MaskedMessage {
            text: if self.mask {
                mask_addresses(&text, self.mask4, self.mask6)
            } else {
                text
            },
            severity: msg.severity(),
        }
    }
}

impl crate::common::log::Handler for LogInstance {
    fn severity(&self) -> Option<crate::common::log::Severity> {
        Some(self.error_level)
    }
    fn handle(&self, msg: &dyn crate::common::log::Message) {
        if !self.active.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        use crate::common::log::{AccessMessage, DnsLog, GeneralMessage};
        let any = msg.as_any();
        if any.is::<AccessMessage>() {
            if let Some(logger) = &self.access_logger {
                logger.handle(&self.masked(msg));
            }
        } else if any.is::<DnsLog>() {
            if self.dns
                && let Some(logger) = &self.access_logger
            {
                logger.handle(&self.masked(msg));
            }
        } else if let Some(general) = any.downcast_ref::<GeneralMessage>() {
            if general.severity.number() <= self.error_level.number()
                && let Some(logger) = &self.error_logger
            {
                logger.handle(&self.masked(msg));
            }
        }
        // Go swallows other message types.
    }
}

/// Go `MaskedMsgWrapper.String`: mask IPv4/IPv6 literals in the
/// rendered line.
pub fn mask_addresses(text: &str, mask4: u8, mask6: u8) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        // IPv4 literal at i
        if bytes[i].is_ascii_digit() {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            let candidate = text[i..end].trim_end_matches('.');
            let parts: Vec<&str> = candidate.split('.').collect();
            if parts.len() == 4
                && parts.iter().all(|part| {
                    !part.is_empty()
                        && part.len() <= 3
                        && part.parse::<u16>().is_ok_and(|value| value <= 255)
                })
            {
                if mask4 == 32 {
                    out.push_str(candidate);
                } else if mask4 == 0 {
                    out.push_str("[Masked IPv4]");
                } else {
                    let keep = (mask4 / 8) as usize;
                    let masked: Vec<&str> = parts
                        .iter()
                        .enumerate()
                        .map(|(idx, part)| if idx < keep { *part } else { "*" })
                        .collect();
                    out.push_str(&masked.join("."));
                }
                i += candidate.len();
                continue;
            }
        }
        // IPv6 literal at i (must parse, at least two colons)
        if bytes[i].is_ascii_hexdigit() || bytes[i] == b':' {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_hexdigit() || bytes[end] == b':') {
                end += 1;
            }
            let candidate = &text[i..end];
            if candidate.matches(':').count() >= 2
                && let Ok(ip) = candidate.parse::<std::net::Ipv6Addr>()
            {
                if mask6 == 128 {
                    out.push_str(candidate);
                } else if mask6 == 0 {
                    out.push_str("Masked IPv6");
                } else {
                    let shift = 128 - mask6.min(128);
                    let masked = std::net::Ipv6Addr::from(u128::from(ip) >> shift << shift);
                    out.push_str(&format!("{masked}/{mask6}"));
                }
                i = end;
                continue;
            }
        }
        let ch_len = text[i..].chars().next().map_or(1, |c| c.len_utf8());
        out.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    out
}
