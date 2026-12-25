//! HTTP Custom carrier, split like the other transports:
//! `dialer` is the outbound payload/response layer, `hub` is the
//! inbound prelude classification/response layer. Settings and
//! validation live here; both sides then carry the stream
//! protocol's raw bytes. TLS and PROXY protocol stay in their
//! generic layers (security / listener), not here.
use crate::common::errors::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

pub mod config_pb;
pub mod dialer;
pub mod hub;

pub use dialer::Config;
pub use hub::{Accepted, ClientStream, Hub};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    #[serde(default = "default_path")]
    pub path: String,
    pub host: Option<String>,
    /// Outbound payload template. Inbound httpcustom settings
    /// carry only `response` (rust_proxy: inbound TCP header
    /// accepts response, not request).
    #[serde(default)]
    pub raw_request: Option<RawRequest>,
    #[serde(default = "default_read_response")]
    pub read_response: bool,
    /// Inbound custom response for legacy HTTP Upgrade /
    /// other preludes (rust_proxy TCP header response, max
    /// 16 KiB). Rejected on outbounds.
    #[serde(default)]
    pub response: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RawRequest {
    Text(String),
    Options(RequestOptions),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestOptions {
    pub template: String,
    #[serde(default = "default_timeout")]
    pub response_timeout_ms: u32,
}

fn default_path() -> String {
    "/".into()
}
fn default_read_response() -> bool {
    true
}
fn default_timeout() -> u32 {
    10_000
}

impl RawRequest {
    fn template(&self) -> &str {
        match self {
            Self::Text(text) => text,
            Self::Options(options) => &options.template,
        }
    }
    fn timeout_ms(&self) -> u32 {
        match self {
            Self::Text(_) => default_timeout(),
            Self::Options(options) => options.response_timeout_ms,
        }
    }
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpCustomSettings")
            .field("path", &self.path)
            .field("host", &self.host)
            .field("raw_request", &"<redacted>")
            .field("read_response", &self.read_response)
            .finish()
    }
}

impl Settings {
    /// Outbound validation: rawRequest required, response
    /// rejected (rust_proxy outbound TCP header accepts
    /// request, not response).
    pub fn validate(&self) -> Result<()> {
        if self.response.is_some() {
            return Err(Error::Config(
                "HTTP Custom outbound accepts rawRequest, not response".into(),
            ));
        }
        if self.path.is_empty()
            || self.path.len() > 2048
            || self.path.chars().any(char::is_control)
            || self
                .host
                .as_ref()
                .is_some_and(|host| host.len() > 255 || host.chars().any(char::is_control))
        {
            return Err(Error::Config("Invalid HTTP Custom path or host".into()));
        }
        let raw_request = self.raw_request.as_ref().ok_or_else(|| {
            Error::Config("HTTP Custom requires httpcustomSettings.rawRequest".into())
        })?;
        let template = raw_request.template();
        if template.is_empty() || template.len() > 16 * 1024 || template.contains('\0') {
            return Err(Error::Config(
                "HTTP Custom rawRequest requires 1..16384 bytes without NUL".into(),
            ));
        }
        if !(100..=30_000).contains(&raw_request.timeout_ms()) {
            return Err(Error::Config(
                "HTTP Custom responseTimeoutMs must be 100..30000".into(),
            ));
        }
        split_parts(template)?;
        Ok(())
    }

    /// Inbound validation: only the custom prelude response;
    /// rawRequest is an outbound payload and is rejected.
    pub fn validate_inbound(&self) -> Result<()> {
        if self.raw_request.is_some() {
            return Err(Error::Config(
                "HTTP Custom inbound accepts response, not rawRequest".into(),
            ));
        }
        if self
            .response
            .as_ref()
            .is_some_and(|response| response.len() > 16 * 1024 || response.contains('\0'))
        {
            return Err(Error::Config("HTTP Custom response exceeds 16 KiB".into()));
        }
        Ok(())
    }
}

// Each delay belongs to its own write boundary. Unknown placeholders stay literal.
pub(crate) fn split_parts(text: &str) -> Result<Vec<(&str, u32)>> {
    let invalid =
        || Error::Config("HTTP Custom requires [split_delay=N], integer N in 0..2000".into());
    let mut parts = Vec::new();
    let mut start = 0;
    for (at, _) in text.match_indices('[') {
        let rest = &text[at + 1..];
        let Some(end) = rest.find(']') else {
            if ["split_delay", "delay_split"].iter().any(|name| {
                rest.eq_ignore_ascii_case(name)
                    || rest.to_ascii_lowercase().starts_with(&format!("{name}="))
            }) {
                return Err(invalid());
            }
            continue;
        };
        let token = &rest[..end];
        let delay = if token.eq_ignore_ascii_case("split") {
            0
        } else {
            if token.eq_ignore_ascii_case("split_delay")
                || token.eq_ignore_ascii_case("delay_split")
            {
                return Err(invalid());
            }
            let Some((name, value)) = token.split_once('=') else {
                continue;
            };
            if name.eq_ignore_ascii_case("delay_split") {
                return Err(invalid());
            }
            if !name.eq_ignore_ascii_case("split_delay") {
                continue;
            }
            if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
                return Err(invalid());
            }
            value
                .parse::<u32>()
                .ok()
                .filter(|n| *n <= 2000)
                .ok_or_else(invalid)?
        };
        parts.push((&text[start..at], delay));
        start = at + end + 2;
    }
    parts.push((&text[start..], 0));
    Ok(parts)
}

#[cfg(test)]
mod tests;
