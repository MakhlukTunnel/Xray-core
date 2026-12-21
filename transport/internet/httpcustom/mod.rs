//! MT-Box HTTP Custom carrier: payload, response consumption, then raw SSH bytes.
use crate::common::{
    errors::{Error, Result},
    net::BoxStream,
};
use crate::transport::internet::httpupgrade::UpgradedStream;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub mod config_pb;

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

#[derive(Clone)]
pub struct Config {
    settings: Settings,
    target_host: String,
    target_port: u16,
    sni: String,
    rotation: Arc<AtomicUsize>,
}

impl Config {
    pub fn new(
        settings: Settings,
        target_host: String,
        target_port: u16,
        sni: String,
    ) -> Result<Self> {
        settings.validate()?;
        Ok(Self {
            settings,
            target_host,
            target_port,
            sni,
            rotation: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn render(&self) -> String {
        let attempt = self.rotation.fetch_add(1, Ordering::Relaxed);
        let mut text = self
            .settings
            .raw_request
            .as_ref()
            .map(|raw| raw.template().to_owned())
            .unwrap_or_default();
        for kind in ["rotate", "random"] {
            let marker = format!("[{kind}=");
            let mut start = 0;
            while let Some(at) = text[start..]
                .to_ascii_lowercase()
                .find(&marker)
                .map(|at| at + start)
            {
                let values_start = at + marker.len();
                let Some(end) = text[values_start..].find(']').map(|end| end + values_start) else {
                    break;
                };
                let values: Vec<_> = text[values_start..end]
                    .split(';')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .collect();
                let chosen = if values.is_empty() {
                    self.target_host.clone()
                } else {
                    let index = if kind == "rotate" {
                        attempt % values.len()
                    } else {
                        rand::thread_rng().gen_range(0..values.len())
                    };
                    values[index].to_owned()
                };
                text.replace_range(at..=end, &chosen);
                start = at + chosen.len();
            }
        }
        let authority = if self.target_host.contains(':') && !self.target_host.starts_with('[') {
            format!("[{}]:{}", self.target_host, self.target_port)
        } else {
            format!("{}:{}", self.target_host, self.target_port)
        };
        let sni = if self.sni.is_empty() {
            &self.target_host
        } else {
            &self.sni
        };
        let host = self
            .settings
            .host
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(sni);
        let port = self.target_port.to_string();
        for (marker, value) in [
            ("[host_port]", authority.as_str()),
            ("[ssh]", authority.as_str()),
            ("[host]", host),
            ("[ip]", self.target_host.as_str()),
            ("[sni]", sni.as_str()),
            ("[port]", port.as_str()),
            ("[path]", self.settings.path.as_str()),
            ("[method]", "CONNECT"),
            ("[protocol]", "HTTP/1.1"),
            ("[ua]", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"),
            ("[auth]", ""),
            ("[proxy_auth]", ""),
            ("[real_raw]", "\r\n\r\n"),
            ("[crlf*2]", "\r\n\r\n"),
            ("[crlf]", "\r\n"),
            ("[cr]", "\r"),
            ("[lf]", "\n"),
            ("[lfcr]", "\n\r"),
        ] {
            text = replace_marker(&text, marker, value);
        }
        text.replace("\\r", "\r").replace("\\n", "\n")
    }

    pub async fn connect(&self, mut stream: BoxStream) -> Result<BoxStream> {
        let mut phase = "payload write";
        let pending = tokio::time::timeout(
            Duration::from_millis(u64::from(
                self.settings
                    .raw_request
                    .as_ref()
                    .map(|raw| raw.timeout_ms())
                    .unwrap_or_else(default_timeout),
            )),
            async {
                let rendered = self.render();
                // Validate rendered delimiters too, before sending any payload bytes.
                for (part, delay) in split_parts(&rendered)? {
                    if !part.is_empty() {
                        stream.write_all(part.as_bytes()).await?;
                        stream.flush().await?;
                    }
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
                    }
                }
                phase = "response read";
                if self.settings.read_response {
                    read_responses(&mut stream).await
                } else {
                    Ok(Vec::new())
                }
            },
        )
        .await
        .map_err(|_| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("HTTP Custom timed out during {phase}"),
            ))
        })??;
        Ok(Box::pin(UpgradedStream::new(stream, pending)))
    }
}

fn replace_marker(text: &str, marker: &str, value: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut start = 0;
    for (at, _) in text.to_ascii_lowercase().match_indices(marker) {
        output.push_str(&text[start..at]);
        output.push_str(value);
        start = at + marker.len();
    }
    output.push_str(&text[start..]);
    output
}

// Each delay belongs to its own write boundary. Unknown placeholders stay literal.
fn split_parts(text: &str) -> Result<Vec<(&str, u32)>> {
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

fn protocol(message: &str) -> Error {
    Error::Protocol(format!("HTTP Custom: {message}"))
}

async fn more(stream: &mut BoxStream, pending: &mut Vec<u8>) -> Result<()> {
    let mut chunk = [0; 512];
    let count = stream.read(&mut chunk).await?;
    if count == 0 {
        return Err(protocol("connection closed before response completed"));
    }
    pending.extend_from_slice(&chunk[..count]);
    Ok(())
}

async fn head(
    stream: &mut BoxStream,
    pending: &mut Vec<u8>,
    delimiter: &[u8],
    limit: usize,
) -> Result<Vec<u8>> {
    loop {
        if let Some(end) = pending
            .windows(delimiter.len())
            .position(|w| w == delimiter)
            .map(|at| at + delimiter.len())
        {
            if end > limit {
                return Err(protocol("response header or chunk line exceeds limit"));
            }
            return Ok(pending.drain(..end).collect());
        }
        if pending.len() >= limit {
            return Err(protocol("response header or chunk line exceeds limit"));
        }
        more(stream, pending).await?;
    }
}

async fn discard(stream: &mut BoxStream, pending: &mut Vec<u8>, count: usize) -> Result<()> {
    while pending.len() < count {
        more(stream, pending).await?;
    }
    pending.drain(..count);
    Ok(())
}

async fn body(stream: &mut BoxStream, pending: &mut Vec<u8>, header: &str) -> Result<()> {
    let mut length = None;
    let mut chunked = false;
    for line in header.split("\r\n").skip(1).filter(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return Err(protocol("invalid response header"));
        };
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(protocol("duplicate content length"));
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| protocol("invalid content length"))?,
            );
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(protocol("invalid transfer encoding"));
            }
            chunked = true;
        }
    }
    if chunked {
        if length.is_some() {
            return Err(protocol(
                "both content length and transfer encoding present",
            ));
        }
        let mut total = 0usize;
        loop {
            let line = head(stream, pending, b"\r\n", 8192).await?;
            let size = line[..line.len() - 2]
                .split(|b| *b == b';')
                .next()
                .unwrap_or_default();
            let size = usize::from_str_radix(
                std::str::from_utf8(size).map_err(|_| protocol("invalid chunk size"))?,
                16,
            )
            .map_err(|_| protocol("invalid chunk size"))?;
            if size == 0 {
                let mut trailers = 0;
                loop {
                    let line = head(stream, pending, b"\r\n", 8192).await?;
                    trailers += line.len();
                    if trailers > 16 * 1024 {
                        return Err(protocol("response trailers exceed 16 KiB"));
                    }
                    if line == b"\r\n" {
                        return Ok(());
                    }
                }
            }
            total = total
                .checked_add(size)
                .filter(|total| *total <= 32 * 1024)
                .ok_or_else(|| protocol("response body exceeds 32 KiB"))?;
            while pending.len() < size + 2 {
                more(stream, pending).await?;
            }
            if &pending[size..size + 2] != b"\r\n" {
                return Err(protocol("invalid chunk terminator"));
            }
            pending.drain(..size + 2);
        }
    }
    let length = length.unwrap_or(0);
    if length > 32 * 1024 {
        return Err(protocol("response body exceeds 32 KiB"));
    }
    discard(stream, pending, length).await
}

async fn read_responses(stream: &mut BoxStream) -> Result<Vec<u8>> {
    let mut pending = Vec::new();
    for _ in 0..4 {
        if pending.is_empty() {
            pending.push(stream.read_u8().await?);
        }
        if !matches!(pending[0], b'H' | b'h' | b'I') {
            return Ok(pending);
        }
        let header = head(stream, &mut pending, b"\r\n\r\n", 16 * 1024).await?;
        let header =
            std::str::from_utf8(&header).map_err(|_| protocol("invalid HTTP response encoding"))?;
        let code = header
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .filter(|code| (100..=599).contains(code))
            .ok_or_else(|| protocol("invalid HTTP response status"))?;
        body(stream, &mut pending, header).await?;
        if code == 101 {
            break;
        }
    }
    Ok(pending)
}

#[cfg(test)]
mod tests;
