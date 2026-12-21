use crate::common::log::Message;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsStatus {
    Queried,
    CacheHit,
    CacheOptimiste,
}

impl DnsStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsStatus::Queried => "got answer:",
            DnsStatus::CacheHit => "cache HIT:",
            DnsStatus::CacheOptimiste => "cache OPTIMISTE:",
        }
    }
}

impl fmt::Display for DnsStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

pub const DNS_QUERIED: &str = "got answer:";
pub const DNS_CACHE_HIT: &str = "cache HIT:";
pub const DNS_CACHE_OPTIMISTE: &str = "cache OPTIMISTE:";

#[derive(Debug, Clone)]
pub struct DnsLog {
    pub server: String,
    pub domain: String,
    pub result: Vec<IpAddr>,
    pub status: DnsStatus,
    pub elapsed: Duration,
    pub error: Option<String>,
}

impl DnsLog {
    pub fn new(server: impl Into<String>, domain: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            domain: domain.into(),
            result: Vec::new(),
            status: DnsStatus::Queried,
            elapsed: Duration::ZERO,
            error: None,
        }
    }
}

impl Message for DnsLog {
    fn to_log_string(&self) -> String {
        use std::fmt::Write;
        let mut s = format!(
            "{} {} {} -> [",
            self.server,
            self.status.as_str(),
            self.domain
        );
        for (i, ip) in self.result.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            let _ = write!(s, "{}", ip);
        }
        s.push(']');
        if self.elapsed > Duration::ZERO {
            let _ = write!(s, " {}", go_duration(self.elapsed));
        }
        if let Some(ref err) = self.error {
            let _ = write!(s, " <{}>", err);
        }
        s
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

pub fn format_dns_log(domain: &str, ip: &str, rtt_ms: u64) -> String {
    format!("DNS Query: {} -> {} ({}ms)", domain, ip, rtt_ms)
}

/// Go `time.Duration.String()` (e.g. `23ms`, `1.2s`, `1m0.5s`,
/// `500µs`, `0s`).
pub fn go_duration(d: Duration) -> String {
    let mut ns = d.as_nanos() as u128;
    if ns == 0 {
        return "0s".to_string();
    }
    // Largest unit with value >= 1, like Go.
    let (unit_ns, unit) = if ns >= 1_000_000_000 {
        (1_000_000_000u128, "s")
    } else if ns >= 1_000_000 {
        (1_000_000, "ms")
    } else if ns >= 1_000 {
        (1_000, "µs")
    } else {
        (1, "ns")
    };
    if unit != "s" {
        let whole = ns / unit_ns;
        let frac = ns % unit_ns;
        if frac == 0 {
            return format!("{whole}{unit}");
        }
        let digits = unit_ns.to_string().len() - 1;
        let frac_str = format!("{frac:0digits$}");
        return format!("{whole}.{}{unit}", frac_str.trim_end_matches('0'));
    }
    // Seconds and above: Go prints h/m/s components.
    let mut out = String::new();
    let hours = ns / 3_600_000_000_000;
    if hours > 0 {
        out.push_str(&format!("{hours}h"));
        ns %= 3_600_000_000_000;
    }
    let mins = ns / 60_000_000_000;
    if mins > 0 || hours > 0 {
        out.push_str(&format!("{mins}m"));
        ns %= 60_000_000_000;
    }
    let secs = ns / 1_000_000_000;
    let frac = ns % 1_000_000_000;
    if frac == 0 {
        out.push_str(&format!("{secs}s"));
    } else {
        let frac_str = format!("{frac:09}");
        out.push_str(&format!("{secs}.{}s", frac_str.trim_end_matches('0')));
    }
    out
}
