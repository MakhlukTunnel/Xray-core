//! XDrive transport (Go transport/internet/xdrive): a byte stream
//! carried as WAL segments in a named-object store.
//!
//! Wire layout matches Go for the WAL backends (local, S3,
//! template): announce `sessions/<unixnano>-<id>`, segments
//! `streams/<id>/c2s| s2c/%09d.seg`, terminator `%09d.end`,
//! failure `%09d.err`, template commit `%09d.commit`
//! (`XDWALC01` + len + sha256).
//!
//! Google Drive in Go uses a slot ring instead of WAL; here Drive
//! is carried over the same WAL file layout (flattened names in
//! the folder / appDataFolder), which is functional Rust-to-Rust
//! but does not interop with Go's Drive slot protocol.

use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const PROTOCOL_NAME: &str = "xdrive";
const SESSIONS_DIR: &str = "sessions";
const STREAMS_DIR: &str = "streams";
const FLAT_SEPARATOR: &str = "__";
const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct S3Config {
    #[prost(string, tag = "1")]
    pub endpoint: String,
    #[prost(string, tag = "2")]
    pub region: String,
    #[prost(string, tag = "3")]
    pub bucket: String,
    #[prost(bool, tag = "4")]
    pub path_style: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RangeConfig {
    #[prost(int32, tag = "1")]
    pub from: i32,
    #[prost(int32, tag = "2")]
    pub to: i32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct XmuxConfig {
    #[prost(message, optional, tag = "1")]
    pub max_concurrency: Option<RangeConfig>,
    #[prost(message, optional, tag = "2")]
    pub max_connections: Option<RangeConfig>,
    #[prost(message, optional, tag = "3")]
    pub c_max_reuse_times: Option<RangeConfig>,
    #[prost(message, optional, tag = "4")]
    pub h_max_request_times: Option<RangeConfig>,
    #[prost(message, optional, tag = "5")]
    pub h_max_reusable_secs: Option<RangeConfig>,
    #[prost(int64, tag = "6")]
    pub h_keep_alive_period: i64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Config {
    #[prost(string, tag = "1")]
    pub remote_folder: String,
    #[prost(string, tag = "2")]
    pub service: String,
    #[prost(string, repeated, tag = "3")]
    pub secrets: Vec<String>,
    #[prost(uint32, tag = "4")]
    pub segment_bytes: u32,
    #[prost(uint32, tag = "5")]
    pub flush_interval_ms: u32,
    #[prost(uint32, tag = "6")]
    pub poll_interval_ms: u32,
    #[prost(uint32, tag = "7")]
    pub max_poll_interval_ms: u32,
    #[prost(uint32, tag = "8")]
    pub session_ttl_seconds: u32,
    #[prost(uint32, tag = "9")]
    pub concurrency: u32,
    #[prost(uint32, tag = "10")]
    pub eager_window_ms: u32,
    #[prost(uint32, tag = "11")]
    pub hole_timeout_ms: u32,
    #[prost(string, tag = "12")]
    pub template: String,
    #[prost(message, optional, tag = "13")]
    pub xmux: Option<XmuxConfig>,
    #[prost(message, optional, tag = "14")]
    pub s3: Option<S3Config>,
}

#[derive(Clone, Debug)]
pub struct Params {
    pub segment_bytes: usize,
    pub flush_interval: Duration,
    pub min_poll: Duration,
    pub max_poll: Duration,
    pub eager_window: Duration,
    pub hole_timeout: Duration,
    pub session_ttl: Duration,
    pub concurrency: usize,
}

impl Params {
    pub fn from_config(config: &Config) -> Self {
        fn millis(value: u32, fallback: Duration) -> Duration {
            if value == 0 {
                fallback
            } else {
                Duration::from_millis(value as u64)
            }
        }
        let min_poll = millis(config.poll_interval_ms, Duration::from_millis(50));
        let max_poll = millis(config.max_poll_interval_ms, Duration::from_millis(500));
        Self {
            segment_bytes: if config.segment_bytes == 0 {
                512 * 1024
            } else {
                (config.segment_bytes as usize).min(MAX_SEGMENT_BYTES)
            },
            flush_interval: millis(config.flush_interval_ms, Duration::from_millis(20)),
            min_poll,
            max_poll: max_poll.max(min_poll),
            eager_window: millis(config.eager_window_ms, Duration::from_secs(2)),
            hole_timeout: millis(config.hole_timeout_ms, Duration::from_secs(30)),
            session_ttl: if config.session_ttl_seconds == 0 {
                Duration::from_secs(300)
            } else {
                Duration::from_secs(config.session_ttl_seconds as u64)
            },
            concurrency: if config.concurrency == 0 {
                8
            } else {
                (config.concurrency as usize).min(256)
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
}

#[async_trait]
pub trait Storage: Send + Sync {
    async fn put(&self, name: &str, data: &[u8]) -> Result<()>;
    /// Err(NotFound) when the object does not exist.
    async fn get(&self, name: &str) -> Result<Vec<u8>>;
    async fn list(&self, prefix: &str) -> Result<Vec<Entry>>;
    async fn delete(&self, name: &str) -> Result<()>;
    fn requires_commit(&self) -> bool {
        false
    }
}

pub type BoxStorage = Arc<dyn Storage>;

fn not_found() -> Error {
    Error::NotFound("object not found".into())
}
fn is_not_found(error: &Error) -> bool {
    matches!(error, Error::NotFound(_))
}

pub fn new_storage(config: &Config) -> Result<BoxStorage> {
    match config.service.as_str() {
        "local" => Ok(Arc::new(LocalStorage::new(&config.remote_folder)?)),
        "s3" => Ok(Arc::new(S3Storage::new(config)?)),
        "template" => Ok(Arc::new(TemplateStorage::new(config)?)),
        "google-drive" | "Google Drive" => Ok(Arc::new(DriveStorage::new(config)?)),
        other => Err(Error::Config(format!("unsupported service: {other}"))),
    }
}

// ---------------------------------------------------------------------
// Local storage (Go local.go)

pub struct LocalStorage {
    root: PathBuf,
}

impl LocalStorage {
    pub fn new(root: &str) -> Result<Self> {
        if root.is_empty() {
            return Err(Error::Config("empty \"remoteFolder\"".into()));
        }
        std::fs::create_dir_all(root)
            .map_err(|e| Error::Message(format!("failed to create remote folder: {e}")))?;
        Ok(Self {
            root: PathBuf::from(root),
        })
    }
    fn resolve(&self, name: &str) -> Result<PathBuf> {
        let mut path = self.root.clone();
        for part in name.split('/') {
            if part.is_empty() || part == "." || part == ".." {
                return Err(Error::Config(format!("invalid object name: {name}")));
            }
            if part.starts_with(".xdrive-tmp-") {
                return Err(Error::Config(format!("reserved object name: {name}")));
            }
            path.push(part);
        }
        Ok(path)
    }
}

#[async_trait]
impl Storage for LocalStorage {
    async fn put(&self, name: &str, data: &[u8]) -> Result<()> {
        let full = self.resolve(name)?;
        let dir = full.parent().unwrap_or(Path::new(".")).to_path_buf();
        let data = data.to_vec();
        tokio::task::spawn_blocking(move || -> Result<()> {
            std::fs::create_dir_all(&dir)?;
            let tmp = dir.join(format!(".xdrive-tmp-{}", rand::random::<u64>()));
            std::fs::write(&tmp, &data)?;
            std::fs::rename(&tmp, &full)?;
            Ok(())
        })
        .await
        .map_err(|e| Error::Message(e.to_string()))?
    }
    async fn get(&self, name: &str) -> Result<Vec<u8>> {
        let full = self.resolve(name)?;
        match tokio::fs::read(&full).await {
            Ok(data) => Ok(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(not_found()),
            Err(e) => Err(Error::Io(e)),
        }
    }
    async fn list(&self, prefix: &str) -> Result<Vec<Entry>> {
        let full = self.resolve(prefix)?;
        let mut entries = Vec::new();
        let mut dir = match tokio::fs::read_dir(&full).await {
            Ok(dir) => dir,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(entries),
            Err(e) => return Err(Error::Io(e)),
        };
        while let Some(entry) = dir.next_entry().await? {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".xdrive-tmp-") {
                continue;
            }
            entries.push(Entry { name });
        }
        Ok(entries)
    }
    async fn delete(&self, name: &str) -> Result<()> {
        let full = self.resolve(name)?;
        let result = if full.is_dir() {
            tokio::fs::remove_dir_all(&full).await
        } else {
            tokio::fs::remove_file(&full).await
        };
        match result {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Io(e)),
        }
    }
}

// ---------------------------------------------------------------------
// Minimal HTTP/1.1 client (TLS via webpki roots, like XMC Yggdrasil)

pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub async fn http_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    limit: usize,
) -> Result<HttpResponse> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| Error::Config(format!("invalid URL {url}")))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_authority(authority, scheme == "https");
    let mut stream: BoxStream = if scheme == "https" {
        let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| Error::Config(format!("xdrive TLS: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
        Box::pin(connector.connect(server_name, tcp).await?)
    } else if scheme == "http" {
        Box::pin(tokio::net::TcpStream::connect((host.as_str(), port)).await?)
    } else {
        return Err(Error::Config(format!("unsupported URL scheme {scheme}")));
    };
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    if let Some(body) = body {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    tokio::time::timeout(Duration::from_secs(60), async {
        stream.write_all(request.as_bytes()).await?;
        if let Some(body) = body {
            stream.write_all(body).await?;
        }
        let mut raw = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.len() > limit + 1024 * 1024 {
                return Err(Error::Message("xdrive: response exceeds cap".into()));
            }
            if let Some(response) = try_parse_http(&raw, limit) {
                return Ok(response);
            }
        }
        try_parse_http(&raw, limit)
            .ok_or_else(|| Error::Message("xdrive: incomplete HTTP response".into()))
    })
    .await
    .map_err(|_| Error::Timeout)?
}

fn parse_authority(authority: &str, https: bool) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            return (host.to_string(), port.parse().unwrap_or(443));
        }
        return (
            rest.trim_end_matches(']').to_string(),
            if https { 443 } else { 80 },
        );
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => {
            (host.to_string(), port.parse().unwrap_or(80))
        }
        _ => (authority.to_string(), if https { 443 } else { 80 }),
    }
}

fn try_parse_http(raw: &[u8], limit: usize) -> Option<HttpResponse> {
    let header_end = find_subslice(raw, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = head.lines();
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            headers.push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    let body_raw = &raw[header_end + 4..];
    let response = HttpResponse {
        status,
        headers,
        body: Vec::new(),
    };
    if let Some(length) = response
        .header("content-length")
        .and_then(|value| value.parse::<usize>().ok())
    {
        if body_raw.len() < length {
            return None;
        }
        let mut body = body_raw[..length.min(limit + 1)].to_vec();
        body.truncate(limit + 1);
        return Some(HttpResponse { body, ..response });
    }
    if response
        .header("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        let body = decode_chunked(body_raw)?;
        return Some(HttpResponse { body, ..response });
    }
    // No length: body runs to close; caller retries at EOF.
    None
}

fn decode_chunked(raw: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    let mut offset = 0usize;
    loop {
        let line_end = find_subslice(&raw[offset..], b"\r\n")? + offset;
        let size_text = std::str::from_utf8(&raw[offset..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.trim().split(';').next()?, 16).ok()?;
        offset = line_end + 2;
        if size == 0 {
            return Some(body);
        }
        if offset + size + 2 > raw.len() {
            return None;
        }
        body.extend_from_slice(&raw[offset..offset + size]);
        offset += size + 2;
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub fn url_escape(value: &str, keep_slash: bool) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn form_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn json_path_string(payload: &[u8], path: &str) -> Option<String> {
    let mut node: serde_json::Value = serde_json::from_slice(payload).ok()?;
    for part in path.split('.').filter(|part| !part.is_empty()) {
        node = match node {
            serde_json::Value::Object(mut map) => map.remove(part)?,
            serde_json::Value::Array(mut items) => {
                let index: usize = part.parse().ok()?;
                if index >= items.len() {
                    return None;
                }
                items.remove(index)
            }
            _ => return None,
        };
    }
    match node {
        serde_json::Value::String(text) => Some(text),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------
// S3 storage (Go s3.go, SigV4)

pub struct S3Storage {
    base: String,
    prefix: String,
    region: String,
    bucket: String,
    path_style: bool,
    access_key: String,
    secret_key: String,
    token: String,
}

pub fn validate_s3_config(config: &Config) -> Result<()> {
    let Some(s3) = &config.s3 else {
        return Err(Error::Config(
            "service \"s3\" needs an \"s3\" object".into(),
        ));
    };
    let (scheme, rest) = s3
        .endpoint
        .split_once("://")
        .ok_or_else(|| Error::Config("S3 endpoint must be an http(s) URL".into()))?;
    if (scheme != "https" && scheme != "http")
        || rest.is_empty()
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
    {
        return Err(Error::Config(
            "S3 endpoint must be an http(s) URL without credentials, query or fragment".into(),
        ));
    }
    if s3.bucket.is_empty() || s3.bucket.contains('/') || !valid_s3_name(&s3.bucket) {
        return Err(Error::Config(
            "S3 needs a bucket name without path separators".into(),
        ));
    }
    if !valid_s3_name(config.remote_folder.trim_end_matches('/')) {
        return Err(Error::Config(
            "S3 remoteFolder must be a nonempty relative prefix without empty, '.' or '..' components"
                .into(),
        ));
    }
    if config.secrets.len() < 2
        || config.secrets.len() > 3
        || config.secrets[0].is_empty()
        || config.secrets[1].is_empty()
    {
        return Err(Error::Config(
            "S3 needs AccessKeyID, SecretAccessKey and optionally SessionToken in secrets".into(),
        ));
    }
    Ok(())
}

fn valid_s3_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && !part.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    })
}

impl S3Storage {
    pub fn new(config: &Config) -> Result<Self> {
        validate_s3_config(config)?;
        let s3 = config.s3.as_ref().unwrap();
        Ok(Self {
            base: s3.endpoint.trim_end_matches('/').to_string(),
            prefix: config.remote_folder.trim_end_matches('/').to_string(),
            region: if s3.region.is_empty() {
                "us-east-1".into()
            } else {
                s3.region.clone()
            },
            bucket: s3.bucket.clone(),
            path_style: s3.path_style,
            access_key: config.secrets[0].clone(),
            secret_key: config.secrets[1].clone(),
            token: config.secrets.get(2).cloned().unwrap_or_default(),
        })
    }

    fn object_url(&self, name: &str) -> String {
        let key = format!("{}/{}", self.prefix, name);
        if self.path_style {
            format!("{}/{}/{}", self.base, self.bucket, url_escape(&key, true))
        } else {
            let (scheme, rest) = self.base.split_once("://").unwrap();
            format!(
                "{scheme}://{}.{}/{}",
                self.bucket,
                rest,
                url_escape(&key, true)
            )
        }
    }

    async fn do_request(
        &self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        limit: usize,
    ) -> Result<HttpResponse> {
        let payload_hash = crate::common::hex::encode(Sha256::digest(body.unwrap_or(&[])));
        let (date, datetime) = aws_dates();
        let (scheme, rest) = url.split_once("://").unwrap();
        let (authority, path_query) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        let (path, query) = match path_query.split_once('?') {
            Some((path, query)) => (path, query),
            None => (path_query, ""),
        };
        let mut canonical_query: Vec<&str> = query.split('&').filter(|p| !p.is_empty()).collect();
        canonical_query.sort();
        let canonical_query = canonical_query.join("&");
        let mut signed_headers = "host;x-amz-content-sha256;x-amz-date".to_string();
        let mut canonical_headers = format!(
            "host:{authority}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{datetime}\n"
        );
        if !self.token.is_empty() {
            signed_headers.push_str(";x-amz-security-token");
            canonical_headers.push_str(&format!("x-amz-security-token:{}\n", self.token));
        }
        let canonical_request = format!(
            "{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{datetime}\n{scope}\n{}",
            crate::common::hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let k_date = hmac_sha256(format!("AWS4{}", self.secret_key).as_bytes(), &date);
        let k_region = hmac_sha256(&k_date, &self.region);
        let k_service = hmac_sha256(&k_region, "s3");
        let k_signing = hmac_sha256(&k_service, "aws4_request");
        let signature = crate::common::hex::encode(hmac_sha256(&k_signing, &string_to_sign));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key
        );
        let mut headers = vec![
            ("Authorization".to_string(), authorization),
            ("x-amz-content-sha256".to_string(), payload_hash),
            ("x-amz-date".to_string(), datetime),
        ];
        if !self.token.is_empty() {
            headers.push(("x-amz-security-token".to_string(), self.token.clone()));
        }
        let _ = scheme;
        http_request(method, url, &headers, body, limit).await
    }
}

fn hmac_sha256(key: &[u8], data: &str) -> Vec<u8> {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        block[..32].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).chain(data.bytes()).collect();
    let inner_hash = Sha256::digest(&inner);
    let outer: Vec<u8> = block
        .iter()
        .map(|b| b ^ 0x5c)
        .chain(inner_hash.iter().copied())
        .collect();
    Sha256::digest(&outer).to_vec()
}

fn aws_dates() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let (year, month, day, hour, minute, second) = civil_from_unix(secs);
    (
        format!("{year:04}{month:02}{day:02}"),
        format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z"),
    )
}

fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    let (hour, minute, second) = (
        (tod / 3600) as u32,
        ((tod % 3600) / 60) as u32,
        (tod % 60) as u32,
    );
    // Howard Hinnant civil_from_days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day, hour, minute, second)
}

#[async_trait]
impl Storage for S3Storage {
    async fn put(&self, name: &str, data: &[u8]) -> Result<()> {
        let response = self
            .do_request("PUT", &self.object_url(name), Some(data), 1024 * 1024)
            .await?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(Error::Message(format!(
                "s3 put {name} answered {}",
                response.status
            )))
        }
    }
    async fn get(&self, name: &str) -> Result<Vec<u8>> {
        let response = self
            .do_request("GET", &self.object_url(name), None, MAX_SEGMENT_BYTES)
            .await?;
        match response.status {
            200..=299 => Ok(response.body),
            404 => Err(not_found()),
            status => Err(Error::Message(format!("s3 get {name} answered {status}"))),
        }
    }
    async fn list(&self, prefix: &str) -> Result<Vec<Entry>> {
        let full_prefix = format!("{}/{}/", self.prefix, prefix);
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        let mut continuation = String::new();
        loop {
            let mut query = format!(
                "list-type=2&delimiter=%2F&prefix={}",
                url_escape(&full_prefix, false)
            );
            if !continuation.is_empty() {
                query.push_str(&format!(
                    "&continuation-token={}",
                    url_escape(&continuation, false)
                ));
            }
            let url = if self.path_style {
                format!("{}/{}?{}", self.base, self.bucket, query)
            } else {
                let (scheme, rest) = self.base.split_once("://").unwrap();
                format!("{scheme}://{}.{}?{}", self.bucket, rest, query)
            };
            let response = self.do_request("GET", &url, None, 32 * 1024 * 1024).await?;
            if !(200..300).contains(&response.status) {
                return Err(Error::Message(format!(
                    "s3 list {prefix} answered {}",
                    response.status
                )));
            }
            let text = String::from_utf8_lossy(&response.body);
            for key in xml_values(&text, "Key") {
                if let Some(rest) = key.strip_prefix(&full_prefix) {
                    let name = rest.split('/').next().unwrap_or("");
                    if !name.is_empty() && seen.insert(name.to_string()) {
                        entries.push(Entry {
                            name: name.to_string(),
                        });
                    }
                }
            }
            for common in xml_values(&text, "Prefix") {
                if let Some(rest) = common.strip_prefix(&full_prefix) {
                    let name = rest.trim_end_matches('/').split('/').next().unwrap_or("");
                    if !name.is_empty() && seen.insert(name.to_string()) {
                        entries.push(Entry {
                            name: name.to_string(),
                        });
                    }
                }
            }
            continuation = xml_values(&text, "NextContinuationToken")
                .into_iter()
                .next()
                .unwrap_or_default();
            if continuation.is_empty() {
                return Ok(entries);
            }
        }
    }
    async fn delete(&self, name: &str) -> Result<()> {
        // Delete the object and everything under it (session prefix).
        let _ = self
            .do_request("DELETE", &self.object_url(name), None, 1024 * 1024)
            .await;
        let full_prefix = format!("{}/{}/", self.prefix, name);
        let query = format!("list-type=2&prefix={}", url_escape(&full_prefix, false));
        let url = if self.path_style {
            format!("{}/{}?{}", self.base, self.bucket, query)
        } else {
            let (scheme, rest) = self.base.split_once("://").unwrap();
            format!("{scheme}://{}.{}?{}", self.bucket, rest, query)
        };
        if let Ok(response) = self.do_request("GET", &url, None, 32 * 1024 * 1024).await {
            let text = String::from_utf8_lossy(&response.body).into_owned();
            for key in xml_values(&text, "Key") {
                if let Some(rest) = key.strip_prefix(&format!("{}/", self.prefix)) {
                    let _ = self
                        .do_request("DELETE", &self.object_url(rest), None, 1024 * 1024)
                        .await;
                }
            }
        }
        Ok(())
    }
}

fn xml_values(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut values = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else { break };
        values.push(
            after[..end]
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&amp;", "&"),
        );
        rest = &after[end + close.len()..];
    }
    values
}

// ---------------------------------------------------------------------
// Template storage (Go template.go)

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct AuthTemplate {
    #[serde(rename = "type")]
    kind: String,
    header: HashMap<String, String>,
    username: String,
    password: String,
    token_url: String,
    form: HashMap<String, String>,
    token_path: String,
    expiry_path: String,
}

#[derive(serde::Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
struct OpTemplate {
    method: String,
    url: String,
    headers: HashMap<String, String>,
    body: String,
    names_regex: String,
    next_page_path: String,
    href_path: String,
    href_method: String,
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct RetryTemplate {
    status: Vec<u16>,
    rate_reason: String,
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct StorageTemplate {
    flatten: bool,
    concurrency: usize,
    auth: AuthTemplate,
    put: OpTemplate,
    get: OpTemplate,
    delete: OpTemplate,
    list: OpTemplate,
    retry: RetryTemplate,
}

pub struct TemplateStorage {
    template: StorageTemplate,
    names: regex::Regex,
    folder: String,
    secrets: Vec<String>,
    token: Mutex<Option<(String, Instant)>>,
}

impl TemplateStorage {
    pub fn new(config: &Config) -> Result<Self> {
        let template: StorageTemplate = serde_json::from_str(&config.template)
            .map_err(|e| Error::Config(format!("invalid template: {e}")))?;
        if template.put.url.is_empty()
            || template.get.url.is_empty()
            || template.list.url.is_empty()
            || template.delete.url.is_empty()
        {
            return Err(Error::Config(
                "template needs put, get, list and delete operations".into(),
            ));
        }
        if template.list.names_regex.is_empty() {
            return Err(Error::Config("template list needs a namesRegex".into()));
        }
        if !template.list.next_page_path.is_empty() && !template.list.url.contains("{pageToken}") {
            return Err(Error::Config(
                "paginated template list URL needs {pageToken}".into(),
            ));
        }
        let names = regex::Regex::new(&template.list.names_regex)
            .map_err(|e| Error::Config(format!("bad namesRegex: {e}")))?;
        if names.captures_len() < 2 {
            return Err(Error::Config("namesRegex needs one capture group".into()));
        }
        Ok(Self {
            template,
            names,
            folder: config.remote_folder.clone(),
            secrets: config.secrets.clone(),
            token: Mutex::new(None),
        })
    }

    fn base_vars(&self) -> HashMap<String, String> {
        let mut vars = HashMap::new();
        vars.insert("folder".to_string(), self.folder.clone());
        for (index, secret) in self.secrets.iter().enumerate() {
            vars.insert(format!("secret{index}"), secret.clone());
        }
        vars
    }

    fn stored_name(&self, name: &str) -> String {
        if self.template.flatten {
            name.replace('/', FLAT_SEPARATOR)
        } else {
            name.to_string()
        }
    }

    async fn access_token(&self) -> Result<String> {
        if let Some((token, expiry)) = self.token.lock().unwrap().clone()
            && Instant::now() < expiry
        {
            return Ok(token);
        }
        let vars = self.base_vars();
        let form: Vec<String> = self
            .template
            .auth
            .form
            .iter()
            .map(|(key, value)| {
                format!("{}={}", form_escape(key), form_escape(&subst(value, &vars)))
            })
            .collect();
        let response = http_request(
            "POST",
            &self.template.auth.token_url,
            &[(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            )],
            Some(form.join("&").as_bytes()),
            1024 * 1024,
        )
        .await?;
        if response.status != 200 {
            return Err(Error::Message(format!(
                "the token endpoint answered {}",
                response.status
            )));
        }
        let path = if self.template.auth.token_path.is_empty() {
            "access_token"
        } else {
            &self.template.auth.token_path
        };
        let token = json_path_string(&response.body, path)
            .ok_or_else(|| Error::Message(format!("the token response has no token at {path}")))?;
        let mut lifetime = 3600u64;
        if !self.template.auth.expiry_path.is_empty()
            && let Some(value) = json_path_string(&response.body, &self.template.auth.expiry_path)
                .and_then(|text| text.parse::<u64>().ok())
            && value > 0
        {
            lifetime = value;
        }
        if lifetime > 60 {
            lifetime -= 60;
        }
        *self.token.lock().unwrap() = Some((
            token.clone(),
            Instant::now() + Duration::from_secs(lifetime),
        ));
        Ok(token)
    }

    async fn auth_headers(
        &self,
        vars: &mut HashMap<String, String>,
    ) -> Result<Vec<(String, String)>> {
        match self.template.auth.kind.as_str() {
            "" | "none" => Ok(Vec::new()),
            "static" | "oauth2" => {
                if self.template.auth.kind == "oauth2" {
                    let token = self.access_token().await?;
                    vars.insert("token".to_string(), token);
                }
                Ok(self
                    .template
                    .auth
                    .header
                    .iter()
                    .map(|(key, value)| (key.clone(), subst(value, vars)))
                    .collect())
            }
            "basic" => {
                let user = subst(&self.template.auth.username, vars);
                let pass = subst(&self.template.auth.password, vars);
                Ok(vec![(
                    "Authorization".to_string(),
                    format!(
                        "Basic {}",
                        crate::common::base64::encode(format!("{user}:{pass}").as_bytes(), false)
                            .unwrap_or_default()
                    ),
                )])
            }
            other => Err(Error::Config(format!("unsupported auth type: {other}"))),
        }
    }

    async fn run_op(
        &self,
        op: &OpTemplate,
        vars: &HashMap<String, String>,
        body: Option<&[u8]>,
        limit: usize,
    ) -> Result<HttpResponse> {
        if !op.href_path.is_empty() {
            let first = self.do_op(op, vars, None, 1024 * 1024).await?;
            if !(200..300).contains(&first.status) {
                return Ok(first);
            }
            let href = json_path_string(&first.body, &op.href_path).ok_or_else(|| {
                Error::Message(format!("the response has no href at {}", op.href_path))
            })?;
            let method = if op.href_method.is_empty() {
                "GET"
            } else {
                &op.href_method
            };
            return http_request(method, &href, &[], body, limit).await;
        }
        self.do_op(op, vars, body, limit).await
    }

    async fn do_op(
        &self,
        op: &OpTemplate,
        vars: &HashMap<String, String>,
        body: Option<&[u8]>,
        limit: usize,
    ) -> Result<HttpResponse> {
        let mut backoff = Duration::from_millis(200);
        let mut last_error = None;
        for attempt in 0..6 {
            if attempt > 0 {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
            }
            let mut vars = vars.clone();
            let mut headers = match self.auth_headers(&mut vars).await {
                Ok(headers) => headers,
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };
            for (key, value) in &op.headers {
                headers.push((key.clone(), subst(value, &vars)));
            }
            let method = if op.method.is_empty() {
                "GET"
            } else {
                &op.method
            };
            match http_request(method, &subst(&op.url, &vars), &headers, body, limit).await {
                Ok(response) => {
                    if response.status == 401 && self.template.auth.kind == "oauth2" {
                        *self.token.lock().unwrap() = None;
                        last_error = Some(Error::Message("the service rejected the token".into()));
                        continue;
                    }
                    if self.template.retry.status.contains(&response.status)
                        || (response.status == 403
                            && !self.template.retry.rate_reason.is_empty()
                            && json_path_string(&response.body, &self.template.retry.rate_reason)
                                .is_some_and(|text| !text.is_empty()))
                    {
                        last_error = Some(Error::Message(format!(
                            "the service answered {}",
                            response.status
                        )));
                        continue;
                    }
                    return Ok(response);
                }
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| Error::Message("template request failed".into())))
    }

    async fn list_stored(&self, prefix: &str) -> Result<Vec<String>> {
        let mut vars = self.base_vars();
        vars.insert("prefix".to_string(), prefix.to_string());
        vars.insert("pageToken".to_string(), String::new());
        let mut names = Vec::new();
        let mut seen_tokens = HashSet::new();
        loop {
            let response = self
                .run_op(&self.template.list, &vars, None, 32 * 1024 * 1024)
                .await?;
            if response.status == 404 && vars["pageToken"].is_empty() {
                return Ok(names);
            }
            if !(200..300).contains(&response.status) {
                return Err(Error::Message(format!(
                    "list of {prefix} answered {}",
                    response.status
                )));
            }
            let text = String::from_utf8_lossy(&response.body);
            for captures in self.names.captures_iter(&text) {
                if let Some(name) = captures.get(1) {
                    names.push(name.as_str().to_string());
                }
            }
            if self.template.list.next_page_path.is_empty() {
                return Ok(names);
            }
            let token = json_path_string(&response.body, &self.template.list.next_page_path)
                .unwrap_or_default();
            if token.is_empty() {
                return Ok(names);
            }
            if !seen_tokens.insert(token.clone()) {
                return Err(Error::Message(
                    "template list pagination did not advance".into(),
                ));
            }
            vars.insert("pageToken".to_string(), form_escape(&token));
        }
    }

    async fn delete_stored(&self, name: &str) -> Result<()> {
        let mut vars = self.base_vars();
        vars.insert("name".to_string(), name.to_string());
        let response = self
            .run_op(&self.template.delete, &vars, None, 1024 * 1024)
            .await?;
        if response.status == 404 || (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(Error::Message(format!(
                "delete of {name} answered {}",
                response.status
            )))
        }
    }
}

fn subst(template: &str, vars: &HashMap<String, String>) -> String {
    let mut out = template.to_string();
    for (key, value) in vars {
        out = out.replace(&format!("{{{key}}}"), value);
    }
    out
}

#[async_trait]
impl Storage for TemplateStorage {
    async fn put(&self, name: &str, data: &[u8]) -> Result<()> {
        let mut vars = self.base_vars();
        vars.insert("name".to_string(), self.stored_name(name));
        let body;
        let payload: &[u8] = if self.template.put.body.is_empty() {
            data
        } else {
            vars.insert(
                "data".to_string(),
                crate::common::base64::encode(data, false).unwrap_or_default(),
            );
            body = subst(&self.template.put.body, &vars).into_bytes();
            &body
        };
        let response = self
            .run_op(&self.template.put, &vars, Some(payload), 1024 * 1024)
            .await?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(Error::Message(format!(
                "put of {name} answered {}",
                response.status
            )))
        }
    }
    async fn get(&self, name: &str) -> Result<Vec<u8>> {
        let mut vars = self.base_vars();
        vars.insert("name".to_string(), self.stored_name(name));
        let response = self
            .run_op(&self.template.get, &vars, None, MAX_SEGMENT_BYTES)
            .await?;
        match response.status {
            200..=299 => Ok(response.body),
            404 => Err(not_found()),
            status => Err(Error::Message(format!("get of {name} answered {status}"))),
        }
    }
    async fn list(&self, prefix: &str) -> Result<Vec<Entry>> {
        let flat = self.stored_name(prefix);
        let names = self.list_stored(&flat).await?;
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        for name in names {
            if !self.template.flatten {
                entries.push(Entry { name });
                continue;
            }
            let want = format!("{flat}{FLAT_SEPARATOR}");
            let Some(rest) = name.strip_prefix(&want) else {
                continue;
            };
            let first = rest.split(FLAT_SEPARATOR).next().unwrap_or("");
            if !first.is_empty() && seen.insert(first.to_string()) {
                entries.push(Entry {
                    name: first.to_string(),
                });
            }
        }
        Ok(entries)
    }
    async fn delete(&self, name: &str) -> Result<()> {
        let flat = self.stored_name(name);
        if self.template.flatten {
            let want = format!("{flat}{FLAT_SEPARATOR}");
            for stored in self.list_stored(&want).await? {
                if stored.starts_with(&want) && stored.len() > want.len() {
                    self.delete_stored(&stored).await?;
                }
            }
        }
        self.delete_stored(&flat).await
    }
    fn requires_commit(&self) -> bool {
        true
    }
}

// ---------------------------------------------------------------------
// Google Drive storage over WAL files (see module note)

pub struct DriveStorage {
    folder: String,
    space: String,
    client_id: String,
    client_secret: String,
    refresh_token: String,
    token: Mutex<Option<(String, Instant)>>,
    ids: Mutex<HashMap<String, String>>,
}

impl DriveStorage {
    pub fn new(config: &Config) -> Result<Self> {
        if config.remote_folder.is_empty()
            || config.secrets.len() != 3
            || config.secrets.iter().any(|secret| secret.is_empty())
        {
            return Err(Error::Config(
                "Drive requires a folder ID, client ID, client secret and refresh token".into(),
            ));
        }
        let space = if config.remote_folder == "appDataFolder" {
            "appDataFolder".to_string()
        } else {
            "drive".to_string()
        };
        Ok(Self {
            folder: config.remote_folder.clone(),
            space,
            client_id: config.secrets[0].clone(),
            client_secret: config.secrets[1].clone(),
            refresh_token: config.secrets[2].clone(),
            token: Mutex::new(None),
            ids: Mutex::new(HashMap::new()),
        })
    }

    async fn access_token(&self) -> Result<String> {
        if let Some((token, expiry)) = self.token.lock().unwrap().clone()
            && Instant::now() < expiry
        {
            return Ok(token);
        }
        let form = format!(
            "client_id={}&client_secret={}&refresh_token={}&grant_type=refresh_token",
            form_escape(&self.client_id),
            form_escape(&self.client_secret),
            form_escape(&self.refresh_token)
        );
        let response = http_request(
            "POST",
            "https://oauth2.googleapis.com/token",
            &[(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            )],
            Some(form.as_bytes()),
            1024 * 1024,
        )
        .await?;
        if response.status != 200 {
            return Err(Error::Message(format!(
                "the token endpoint answered {}",
                response.status
            )));
        }
        let token = json_path_string(&response.body, "access_token")
            .ok_or_else(|| Error::Message("invalid access token response".into()))?;
        let lifetime = json_path_string(&response.body, "expires_in")
            .and_then(|text| text.parse::<u64>().ok())
            .unwrap_or(3600);
        *self.token.lock().unwrap() = Some((
            token.clone(),
            Instant::now() + Duration::from_secs(lifetime.saturating_sub(60).max(1)),
        ));
        Ok(token)
    }

    async fn api(
        &self,
        method: &str,
        url: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
        limit: usize,
    ) -> Result<HttpResponse> {
        for attempt in 0..4 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(300 << attempt)).await;
            }
            let token = self.access_token().await?;
            let mut headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
            if let Some(content_type) = content_type {
                headers.push(("Content-Type".to_string(), content_type.to_string()));
            }
            let response = http_request(method, url, &headers, body, limit).await?;
            if response.status == 401 {
                *self.token.lock().unwrap() = None;
                continue;
            }
            if matches!(response.status, 429 | 500 | 502 | 503 | 504) && attempt < 3 {
                continue;
            }
            return Ok(response);
        }
        Err(Error::Message("drive request failed".into()))
    }

    fn flat(name: &str) -> String {
        name.replace('/', FLAT_SEPARATOR)
    }

    async fn find_id(&self, flat_name: &str) -> Result<Option<String>> {
        if let Some(id) = self.ids.lock().unwrap().get(flat_name) {
            return Ok(Some(id.clone()));
        }
        let query = format!(
            "name = '{}' and '{}' in parents and trashed = false",
            flat_name.replace('\\', "\\\\").replace('\'', "\\'"),
            self.folder
        );
        let url = format!(
            "https://www.googleapis.com/drive/v3/files?q={}&spaces={}&fields=files(id,name)&supportsAllDrives=true&includeItemsFromAllDrives=true",
            form_escape(&query),
            self.space
        );
        let response = self.api("GET", &url, None, None, 1024 * 1024).await?;
        if !(200..300).contains(&response.status) {
            return Err(Error::Message(format!(
                "drive list answered {}",
                response.status
            )));
        }
        let parsed: serde_json::Value =
            serde_json::from_slice(&response.body).map_err(|e| Error::Message(e.to_string()))?;
        let id = parsed["files"]
            .as_array()
            .and_then(|files| files.first())
            .and_then(|file| file["id"].as_str())
            .map(|id| id.to_string());
        if let Some(id) = &id {
            self.ids
                .lock()
                .unwrap()
                .insert(flat_name.to_string(), id.clone());
        }
        Ok(id)
    }
}

#[async_trait]
impl Storage for DriveStorage {
    async fn put(&self, name: &str, data: &[u8]) -> Result<()> {
        let flat = Self::flat(name);
        let boundary = format!("xdrive{}", rand::random::<u64>());
        let metadata = serde_json::json!({
            "name": flat,
            "parents": [self.folder],
        })
        .to_string();
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let existing = self.find_id(&flat).await?;
        let (method, url) = match &existing {
            Some(id) => (
                "PATCH",
                format!(
                    "https://www.googleapis.com/upload/drive/v3/files/{}?uploadType=multipart&supportsAllDrives=true",
                    url_escape(id, false)
                ),
            ),
            None => (
                "POST",
                "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&supportsAllDrives=true"
                    .to_string(),
            ),
        };
        let response = self
            .api(
                method,
                &url,
                Some(&format!("multipart/related; boundary={boundary}")),
                Some(&body),
                1024 * 1024,
            )
            .await?;
        if !(200..300).contains(&response.status) {
            return Err(Error::Message(format!(
                "drive put {name} answered {}",
                response.status
            )));
        }
        if let Some(id) = json_path_string(&response.body, "id") {
            self.ids.lock().unwrap().insert(flat, id);
        }
        Ok(())
    }
    async fn get(&self, name: &str) -> Result<Vec<u8>> {
        let flat = Self::flat(name);
        let Some(id) = self.find_id(&flat).await? else {
            return Err(not_found());
        };
        let url = format!(
            "https://www.googleapis.com/drive/v3/files/{}?alt=media&supportsAllDrives=true",
            url_escape(&id, false)
        );
        let response = self.api("GET", &url, None, None, MAX_SEGMENT_BYTES).await?;
        match response.status {
            200..=299 => Ok(response.body),
            404 => Err(not_found()),
            status => Err(Error::Message(format!(
                "drive get {name} answered {status}"
            ))),
        }
    }
    async fn list(&self, prefix: &str) -> Result<Vec<Entry>> {
        let flat_prefix = format!("{}{}", Self::flat(prefix), FLAT_SEPARATOR);
        let query = format!("'{}' in parents and trashed = false", self.folder);
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        let mut page_token = String::new();
        loop {
            let mut url = format!(
                "https://www.googleapis.com/drive/v3/files?q={}&spaces={}&fields=nextPageToken,files(id,name)&pageSize=1000&supportsAllDrives=true&includeItemsFromAllDrives=true",
                form_escape(&query),
                self.space
            );
            if !page_token.is_empty() {
                url.push_str(&format!("&pageToken={}", form_escape(&page_token)));
            }
            let response = self.api("GET", &url, None, None, 32 * 1024 * 1024).await?;
            if !(200..300).contains(&response.status) {
                return Err(Error::Message(format!(
                    "drive list answered {}",
                    response.status
                )));
            }
            let parsed: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|e| Error::Message(e.to_string()))?;
            if let Some(files) = parsed["files"].as_array() {
                for file in files {
                    let (Some(id), Some(name)) = (file["id"].as_str(), file["name"].as_str())
                    else {
                        continue;
                    };
                    self.ids
                        .lock()
                        .unwrap()
                        .insert(name.to_string(), id.to_string());
                    if let Some(rest) = name.strip_prefix(&flat_prefix) {
                        let first = rest.split(FLAT_SEPARATOR).next().unwrap_or("");
                        if !first.is_empty() && seen.insert(first.to_string()) {
                            entries.push(Entry {
                                name: first.to_string(),
                            });
                        }
                    }
                }
            }
            page_token = parsed["nextPageToken"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if page_token.is_empty() {
                return Ok(entries);
            }
        }
    }
    async fn delete(&self, name: &str) -> Result<()> {
        let flat = Self::flat(name);
        let want = format!("{flat}{FLAT_SEPARATOR}");
        // Collect descendants first.
        let query = format!("'{}' in parents and trashed = false", self.folder);
        let url = format!(
            "https://www.googleapis.com/drive/v3/files?q={}&spaces={}&fields=files(id,name)&pageSize=1000&supportsAllDrives=true&includeItemsFromAllDrives=true",
            form_escape(&query),
            self.space
        );
        let mut targets: Vec<String> = Vec::new();
        if let Ok(response) = self.api("GET", &url, None, None, 32 * 1024 * 1024).await
            && let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&response.body)
            && let Some(files) = parsed["files"].as_array()
        {
            for file in files {
                if let (Some(id), Some(file_name)) = (file["id"].as_str(), file["name"].as_str())
                    && (file_name == flat || file_name.starts_with(&want))
                {
                    targets.push(id.to_string());
                }
            }
        }
        for id in targets {
            let url = format!(
                "https://www.googleapis.com/drive/v3/files/{}?supportsAllDrives=true",
                url_escape(&id, false)
            );
            let _ = self.api("DELETE", &url, None, None, 1024 * 1024).await;
        }
        self.ids
            .lock()
            .unwrap()
            .retain(|key, _| key != &flat && !key.starts_with(&want));
        Ok(())
    }
}

// ---------------------------------------------------------------------
// WAL stream

fn object_name(prefix: &str, seq: u64, suffix: &str) -> String {
    format!("{prefix}/{seq:09}{suffix}")
}

fn parse_entry(name: &str) -> Option<(u64, &str)> {
    let dot = name.rfind('.')?;
    let suffix = &name[dot..];
    if !matches!(suffix, ".seg" | ".end" | ".err") {
        return None;
    }
    let seq: u64 = name[..dot].parse().ok()?;
    Some((seq, suffix))
}

fn encode_commit(data: &[u8]) -> Vec<u8> {
    let mut commit = Vec::with_capacity(48);
    commit.extend_from_slice(b"XDWALC01");
    commit.extend_from_slice(&(data.len() as u64).to_be_bytes());
    commit.extend_from_slice(&Sha256::digest(data));
    commit
}

fn valid_commit(commit: &[u8], data: &[u8]) -> bool {
    commit.len() == 48
        && &commit[..8] == b"XDWALC01"
        && !data.is_empty()
        && data.len() <= MAX_SEGMENT_BYTES
        && u64::from_be_bytes(commit[8..16].try_into().unwrap()) == data.len() as u64
        && commit[16..] == Sha256::digest(data)[..]
}

pub fn new_session_id() -> String {
    let mut id = [0u8; 16];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut id);
    crate::common::hex::encode(id)
}

fn announce_name(session: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{SESSIONS_DIR}/{nanos}-{session}")
}

fn announce_parts(entry: &str) -> Option<&str> {
    let (stamp, session) = entry.split_once('-')?;
    stamp.parse::<i64>().ok()?;
    if session.is_empty() {
        None
    } else {
        Some(session)
    }
}

fn safe_session_id(session: &str) -> bool {
    !session.is_empty()
        && session.len() <= 255
        && !session.starts_with('.')
        && !session.ends_with('.')
        && session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// One WAL direction pair over a duplex stream. Writer flushes
/// segments; reader polls and delivers in order.
pub fn wal_stream(
    storage: BoxStorage,
    write_prefix: String,
    read_prefix: String,
    params: Params,
    discard: bool,
) -> BoxStream {
    let (stream, peer) = tokio::io::duplex(1024 * 1024);
    let (mut peer_read, mut peer_write) = tokio::io::split(peer);
    // Writer task: peer -> segments.
    {
        let storage = storage.clone();
        let params = params.clone();
        tokio::spawn(async move {
            let mut seq = 0u64;
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = vec![0u8; 64 * 1024];
            let semaphore = Arc::new(tokio::sync::Semaphore::new(params.concurrency));
            let mut uploads = tokio::task::JoinSet::new();
            let mut failed = false;
            'outer: loop {
                let read =
                    tokio::time::timeout(params.flush_interval, peer_read.read(&mut chunk)).await;
                match read {
                    Ok(Ok(0)) | Ok(Err(_)) => break,
                    Ok(Ok(n)) => {
                        buf.extend_from_slice(&chunk[..n]);
                        while buf.len() >= params.segment_bytes {
                            let segment: Vec<u8> = buf.drain(..params.segment_bytes).collect();
                            if !upload_segment(
                                &storage,
                                &write_prefix,
                                seq,
                                segment,
                                &semaphore,
                                &mut uploads,
                            )
                            .await
                            {
                                failed = true;
                                break 'outer;
                            }
                            seq += 1;
                        }
                    }
                    Err(_) => {
                        if !buf.is_empty() {
                            let segment = std::mem::take(&mut buf);
                            if !upload_segment(
                                &storage,
                                &write_prefix,
                                seq,
                                segment,
                                &semaphore,
                                &mut uploads,
                            )
                            .await
                            {
                                failed = true;
                                break;
                            }
                            seq += 1;
                        }
                    }
                }
            }
            if !failed && !buf.is_empty() {
                let segment = std::mem::take(&mut buf);
                if upload_segment(
                    &storage,
                    &write_prefix,
                    seq,
                    segment,
                    &semaphore,
                    &mut uploads,
                )
                .await
                {
                    seq += 1;
                } else {
                    failed = true;
                }
            }
            while uploads.join_next().await.is_some() {}
            if failed {
                let _ = storage
                    .put(&object_name(&write_prefix, seq, ".err"), &[])
                    .await;
            } else {
                let _ = storage
                    .put(&object_name(&write_prefix, seq, ".end"), &[])
                    .await;
            }
        });
    }
    // Reader task: segments -> peer.
    tokio::spawn(async move {
        let mut seq = 0u64;
        let mut delay = params.min_poll;
        let mut active = Instant::now();
        let mut hole_since: Option<Instant> = None;
        loop {
            let listed = match storage.list(&read_prefix).await {
                Ok(listed) => listed,
                Err(_) => {
                    tokio::time::sleep(delay).await;
                    continue;
                }
            };
            let mut pending: HashMap<u64, String> = HashMap::new();
            let mut observed_through: Option<u64> = None;
            for entry in &listed {
                if let Some((entry_seq, suffix)) = parse_entry(&entry.name) {
                    observed_through =
                        Some(observed_through.map_or(entry_seq, |v| v.max(entry_seq)));
                    let previous = pending.get(&entry_seq);
                    if previous.is_some_and(|name| name.ends_with(".err")) {
                        continue;
                    }
                    let _ = suffix;
                    pending.insert(entry_seq, entry.name.clone());
                } else if storage.requires_commit()
                    && let Some(stem) = entry.name.strip_suffix(".commit")
                    && let Ok(entry_seq) = stem.parse::<u64>()
                {
                    observed_through =
                        Some(observed_through.map_or(entry_seq, |v| v.max(entry_seq)));
                }
            }
            let mut advanced = false;
            let mut done = false;
            loop {
                let Some(name) = pending.get(&seq).cloned() else {
                    break;
                };
                if name.ends_with(".err") {
                    if discard {
                        let storage = storage.clone();
                        let full = format!("{read_prefix}/{name}");
                        tokio::spawn(async move {
                            let _ = storage.delete(&full).await;
                        });
                    }
                    done = true;
                    break;
                }
                if name.ends_with(".end") {
                    if discard {
                        let storage = storage.clone();
                        let full = format!("{read_prefix}/{name}");
                        tokio::spawn(async move {
                            let _ = storage.delete(&full).await;
                        });
                    }
                    done = true;
                    break;
                }
                // Fetch a batch of consecutive segments.
                let mut batch = Vec::new();
                for offset in 0..params.concurrency as u64 {
                    match pending.get(&(seq + offset)) {
                        Some(batch_name) if batch_name.ends_with(".seg") => {
                            batch.push(batch_name.clone())
                        }
                        _ => break,
                    }
                }
                if batch.is_empty() {
                    break;
                }
                let mut progressed = false;
                for batch_name in &batch {
                    let data = match storage.get(&format!("{read_prefix}/{batch_name}")).await {
                        Ok(data) if !data.is_empty() && data.len() <= MAX_SEGMENT_BYTES => data,
                        Ok(_) => break,
                        Err(e) if is_not_found(&e) => break,
                        Err(_) => break,
                    };
                    if storage.requires_commit() {
                        let commit = storage
                            .get(&object_name(&read_prefix, seq, ".commit"))
                            .await;
                        match commit {
                            Ok(commit) if valid_commit(&commit, &data) => {}
                            _ => break,
                        }
                    }
                    if peer_write.write_all(&data).await.is_err() {
                        return;
                    }
                    let _ = peer_write.flush().await;
                    if discard {
                        let storage = storage.clone();
                        let full = format!("{read_prefix}/{batch_name}");
                        let commit_name = object_name(&read_prefix, seq, ".commit");
                        let requires = storage.requires_commit();
                        tokio::spawn(async move {
                            let _ = storage.delete(&full).await;
                            if requires {
                                let _ = storage.delete(&commit_name).await;
                            }
                        });
                    }
                    seq += 1;
                    advanced = true;
                    progressed = true;
                    hole_since = None;
                }
                if !progressed {
                    break;
                }
            }
            if done {
                let _ = peer_write.shutdown().await;
                return;
            }
            if advanced {
                active = Instant::now();
                delay = params.min_poll;
            } else if active.elapsed() >= params.eager_window {
                delay = (delay * 2).min(params.max_poll);
            }
            // Hole timeout.
            if observed_through.is_some_and(|through| through >= seq) && !advanced {
                let since = *hole_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= params.hole_timeout {
                    let _ = peer_write.shutdown().await;
                    return;
                }
            }
            tokio::time::sleep(delay).await;
        }
    });
    Box::pin(stream)
}

async fn upload_segment(
    storage: &BoxStorage,
    prefix: &str,
    seq: u64,
    segment: Vec<u8>,
    semaphore: &Arc<tokio::sync::Semaphore>,
    uploads: &mut tokio::task::JoinSet<bool>,
) -> bool {
    let permit = match semaphore.clone().acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => return false,
    };
    let storage = storage.clone();
    let prefix = prefix.to_string();
    uploads.spawn(async move {
        let _permit = permit;
        if storage
            .put(&object_name(&prefix, seq, ".seg"), &segment)
            .await
            .is_err()
        {
            return false;
        }
        if storage.requires_commit()
            && storage
                .put(
                    &object_name(&prefix, seq, ".commit"),
                    &encode_commit(&segment),
                )
                .await
                .is_err()
        {
            return false;
        }
        true
    });
    // Reap finished uploads; a failure stops the writer.
    while let Some(result) = uploads.try_join_next() {
        if !matches!(result, Ok(true)) {
            return false;
        }
    }
    true
}

/// Go xdrive.Dial: announce a session and return the stream.
pub async fn dial(config: &Config) -> Result<BoxStream> {
    let storage = new_storage(config)?;
    let session = new_session_id();
    storage
        .put(&announce_name(&session), &[])
        .await
        .map_err(|e| Error::Message(format!("failed to announce session {session}: {e}")))?;
    crate::common::errors::log_info_fmt(format_args!("xdrive: opened session {session}"));
    let params = Params::from_config(config);
    Ok(wal_stream(
        storage,
        format!("{STREAMS_DIR}/{session}/c2s"),
        format!("{STREAMS_DIR}/{session}/s2c"),
        params,
        false,
    ))
}

/// Carrier for outbound protocols (ByteStreamCarrier).
pub struct XDriveCarrier {
    config: Config,
}

impl XDriveCarrier {
    pub fn new(config: Config) -> Arc<Self> {
        Arc::new(Self { config })
    }
}

#[async_trait]
impl crate::transport::internet::ByteStreamCarrier for XDriveCarrier {
    async fn open_stream(&self) -> Result<BoxStream> {
        dial(&self.config).await
    }
}

/// Go xdrive.Serve accept loop: poll announcements, hand streams
/// to `add_conn`.
pub fn serve(
    config: Config,
    add_conn: Arc<dyn Fn(BoxStream) + Send + Sync>,
) -> Result<tokio_util::sync::CancellationToken> {
    let storage = new_storage(&config)?;
    let params = Params::from_config(&config);
    let cancel = tokio_util::sync::CancellationToken::new();
    let stop = cancel.clone();
    tokio::spawn(async move {
        let mut handled: HashMap<String, Instant> = HashMap::new();
        let mut delay = params.min_poll;
        let mut active = Instant::now();
        loop {
            if stop.is_cancelled() {
                return;
            }
            let mut accepted = false;
            if let Ok(sessions) = storage.list(SESSIONS_DIR).await {
                for entry in sessions {
                    let Some(id) = announce_parts(&entry.name) else {
                        continue;
                    };
                    if !safe_session_id(id) || handled.contains_key(id) {
                        continue;
                    }
                    // Session TTL from announcement timestamp.
                    if let Some((stamp, _)) = entry.name.split_once('-')
                        && let Ok(nanos) = stamp.parse::<i128>()
                    {
                        let announced = UNIX_EPOCH + Duration::from_nanos(nanos.max(0) as u64);
                        if let Ok(age) = SystemTime::now().duration_since(announced)
                            && age > params.session_ttl
                        {
                            let storage = storage.clone();
                            let name = format!("{SESSIONS_DIR}/{}", entry.name);
                            tokio::spawn(async move {
                                let _ = storage.delete(&name).await;
                            });
                            continue;
                        }
                    }
                    handled.insert(id.to_string(), Instant::now());
                    accepted = true;
                    crate::common::errors::log_info_fmt(format_args!(
                        "xdrive: accepted session {id}"
                    ));
                    let stream = wal_stream(
                        storage.clone(),
                        format!("{STREAMS_DIR}/{id}/s2c"),
                        format!("{STREAMS_DIR}/{id}/c2s"),
                        params.clone(),
                        true,
                    );
                    add_conn(stream);
                    let storage = storage.clone();
                    let name = format!("{SESSIONS_DIR}/{}", entry.name);
                    tokio::spawn(async move {
                        let _ = storage.delete(&name).await;
                    });
                }
            }
            if accepted {
                active = Instant::now();
                delay = params.min_poll;
            } else if active.elapsed() >= params.eager_window {
                delay = (delay * 2).min(params.max_poll);
            }
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    });
    Ok(cancel)
}

/// Inbound wrapper: XDrive listener feeding the inner protocol
/// handler (Go internet.Listen xdrive + ConnHandler).
pub struct XDriveInbound {
    inner: Arc<dyn crate::features::inbound::InboundHandler>,
    config: Config,
    cancel: Mutex<Option<tokio_util::sync::CancellationToken>>,
}

impl XDriveInbound {
    pub fn new(inner: Arc<dyn crate::features::inbound::InboundHandler>, config: Config) -> Self {
        Self {
            inner,
            config,
            cancel: Mutex::new(None),
        }
    }
}

#[async_trait]
impl crate::features::inbound::InboundHandler for XDriveInbound {
    fn tag(&self) -> &str {
        self.inner.tag()
    }
    fn supports_stream(&self) -> bool {
        false
    }
    async fn start_udp_stream_listener(
        &self,
        address: std::net::SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<Option<(std::net::SocketAddr, tokio_util::sync::CancellationToken)>> {
        let inner = self.inner.clone();
        let cancel = serve(
            self.config.clone(),
            Arc::new(move |stream| {
                let inner = inner.clone();
                let dispatcher = dispatcher.clone();
                tokio::spawn(async move {
                    let remote = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
                    if let Err(e) = inner.serve_connection(stream, remote, dispatcher).await {
                        crate::common::errors::log_debug_fmt(format_args!(
                            "xdrive inbound connection closed: {e}"
                        ));
                    }
                });
            }),
        )?;
        *self.cancel.lock().unwrap() = Some(cancel.clone());
        Ok(Some((address, cancel)))
    }
    async fn close(&self) -> Result<()> {
        if let Some(cancel) = self.cancel.lock().unwrap().take() {
            cancel.cancel();
        }
        self.inner.close().await
    }
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote_addr: std::net::SocketAddr,
    ) -> Result<crate::features::inbound::InboundResult> {
        self.inner.handle_connection(stream, remote_addr).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn local_wal_roundtrip() {
        let dir = std::env::temp_dir().join(format!("xdrive-test-{}", rand::random::<u64>()));
        let config = Config {
            remote_folder: dir.to_string_lossy().into_owned(),
            service: "local".into(),
            poll_interval_ms: 10,
            flush_interval_ms: 5,
            ..Default::default()
        };
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<BoxStream>();
        let cancel = serve(
            config.clone(),
            Arc::new(move |stream| {
                let _ = tx.send(stream);
            }),
        )
        .unwrap();
        let mut client = dial(&config).await.unwrap();
        let mut server = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        client.write_all(b"hello xdrive").await.unwrap();
        let mut buf = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello xdrive");
        server.write_all(b"world xdrive").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"world xdrive");
        cancel.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
