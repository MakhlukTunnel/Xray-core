//! Mirrors Go app/geodata/download.go: staged asset downloads over
//! HTTPS/HTTP2 through the dispatcher (pinned to the configured
//! outbound), the Lua guard header, gzip sniffing, the 256 MiB cap,
//! and the swap/rollback/commit transaction over asset files.

use super::Asset;
use crate::common::errors::{Error, Result, log_info_fmt};
use crate::common::net::{BoxStream, Destination};
use crate::common::platform::filesystem::resolve_asset;
use crate::common::protocol::SessionContext;
use crate::features::routing::Dispatcher;
use bytes::Bytes;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_DOWNLOAD_SIZE: u64 = 256 * 1024 * 1024;

// DO NOT EDIT. Ignored by geodata, rejected by Lua.
pub(crate) const LUA_GUARD_HEADER: &[u8] = b"\x12\x01\x00";

#[derive(Debug)]
pub(crate) struct Stage {
    pub target: PathBuf,
    pub temp: PathBuf,
}

/// One HTTP response, mirroring the parts of Go's http.Response the
/// downloader reads. Redirects are followed by `Downloader::fetch`,
/// like Go's http.Client CheckRedirect.
pub(crate) struct HttpResponse {
    pub status: u16,
    pub content_length: Option<u64>,
    pub location: Option<String>,
    pub body: Pin<Box<dyn AsyncRead + Send>>,
}

#[async_trait::async_trait]
pub(crate) trait HttpClient: Send + Sync {
    async fn get(&self, url: &str) -> Result<HttpResponse>;
}

pub(crate) type AssetResolver = Arc<dyn Fn(&str) -> Result<PathBuf> + Send + Sync>;

pub(crate) struct Downloader {
    client: Arc<dyn HttpClient>,
    resolve: AssetResolver,
}

impl Downloader {
    /// Go newDownloader: HTTPS client dialing through the dispatcher,
    /// pinned to `outbound` when set.
    pub fn new(dispatcher: Arc<dyn Dispatcher>, outbound: String) -> Self {
        Self {
            client: Arc::new(H2Client {
                dispatcher,
                outbound,
                roots: Vec::new(),
            }),
            resolve: Arc::new(resolve_asset),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_parts(client: Arc<dyn HttpClient>, resolve: AssetResolver) -> Self {
        Self { client, resolve }
    }

    pub async fn download(&self, assets: &[Asset]) -> Result<Vec<Stage>> {
        let mut staged = Vec::with_capacity(assets.len());
        for asset in assets {
            match self.download_one(asset).await {
                Ok(stage) => staged.push(stage),
                Err(err) => {
                    clean(&staged);
                    return Err(err);
                }
            }
        }
        Ok(staged)
    }

    pub(crate) async fn download_one(&self, asset: &Asset) -> Result<Stage> {
        let target = (self.resolve)(&asset.file)?;
        log_info_fmt(format_args!(
            "downloading geodata asset from {} to {}",
            asset.url,
            target.display()
        ));

        let mut temp = temp_file(&target, ".tmp")?;
        let temp_name = temp.1.clone();
        let result = async {
            temp.0.write_all(LUA_GUARD_HEADER)?;
            self.fetch(&asset.url, &mut temp.0).await?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                temp.0.set_permissions(fs::Permissions::from_mode(0o644))?;
            }
            temp.0.flush()?;
            Ok::<(), Error>(())
        }
        .await;
        drop(temp.0);
        if let Err(err) = result {
            let _ = fs::remove_file(&temp_name);
            return Err(err);
        }
        Ok(Stage {
            target,
            temp: temp_name,
        })
    }

    async fn fetch(&self, raw_url: &str, writer: &mut File) -> Result<()> {
        let mut url = raw_url.to_string();
        let mut via = 0usize;
        let response = loop {
            let response = self.client.get(&url).await?;
            if !(300..400).contains(&response.status) {
                break response;
            }
            let Some(location) = response.location.clone() else {
                break response;
            };
            via += 1;
            // Go CheckRedirect: via holds the requests already made.
            let next = resolve_redirect(&url, &location)?;
            if !next.to_ascii_lowercase().starts_with("https://") {
                return Err(Error::Message(format!(
                    "redirected to non-https URL: {next}"
                )));
            }
            if via >= 20 {
                return Err(Error::Message("stopped after 20 redirects".into()));
            }
            url = next;
        };

        if !(200..300).contains(&response.status) {
            return Err(Error::Message(format!(
                "unexpected status code: {}",
                response.status
            )));
        }
        if response
            .content_length
            .is_some_and(|length| length > MAX_DOWNLOAD_SIZE)
        {
            return Err(Error::Message("geodata download exceeds 256 MiB".into()));
        }

        let mut body = IdleReader {
            inner: response.body,
        };
        // Peek the gzip magic like Go's bufio.Reader.Peek(2).
        let mut prefix = [0u8; 2];
        let mut prefix_len = 0usize;
        while prefix_len < 2 {
            let read = body
                .read(&mut prefix[prefix_len..])
                .await
                .map_err(Error::Io)?;
            if read == 0 {
                break;
            }
            prefix_len += read;
        }
        let mut sink = CappedWriter { writer, written: 0 };
        if prefix_len == 2 && prefix == [0x1f, 0x8b] {
            let mut gunzip = Gunzip::new();
            gunzip.feed(&prefix, &mut sink)?;
            let mut chunk = [0u8; 32 * 1024];
            loop {
                let read = body.read(&mut chunk).await.map_err(Error::Io)?;
                if read == 0 {
                    break;
                }
                gunzip.feed(&chunk[..read], &mut sink)?;
            }
            gunzip.finish()?;
        } else {
            sink.write(&prefix[..prefix_len])?;
            let mut chunk = [0u8; 32 * 1024];
            loop {
                let read = body.read(&mut chunk).await.map_err(Error::Io)?;
                if read == 0 {
                    break;
                }
                sink.write(&chunk[..read])?;
            }
        }
        if sink.written > MAX_DOWNLOAD_SIZE {
            return Err(Error::Message("geodata download exceeds 256 MiB".into()));
        }
        if sink.written == 0 {
            return Err(Error::Message("empty response body".into()));
        }
        Ok(())
    }
}

/// Streaming gzip decoder mirroring Go compress/gzip with
/// multistream enabled: concatenated members, header fields, and
/// CRC32/ISIZE trailer verification.
struct Gunzip {
    phase: GunzipPhase,
    buffer: Vec<u8>,
    decoder: flate2::Decompress,
    crc: flate2::Crc,
    member_out: u64,
    members: usize,
}

#[derive(PartialEq)]
enum GunzipPhase {
    Header,
    Deflate,
    Trailer,
}

impl Gunzip {
    fn new() -> Self {
        Self {
            phase: GunzipPhase::Header,
            buffer: Vec::new(),
            decoder: flate2::Decompress::new(false),
            crc: flate2::Crc::new(),
            member_out: 0,
            members: 0,
        }
    }

    fn feed(&mut self, data: &[u8], sink: &mut CappedWriter<'_>) -> Result<()> {
        self.buffer.extend_from_slice(data);
        loop {
            match self.phase {
                GunzipPhase::Header => {
                    let Some(consumed) = parse_gzip_header(&self.buffer)? else {
                        return Ok(());
                    };
                    self.buffer.drain(..consumed);
                    self.decoder = flate2::Decompress::new(false);
                    self.crc = flate2::Crc::new();
                    self.member_out = 0;
                    self.phase = GunzipPhase::Deflate;
                }
                GunzipPhase::Deflate => {
                    if self.buffer.is_empty() {
                        return Ok(());
                    }
                    let mut out = [0u8; 32 * 1024];
                    let before_in = self.decoder.total_in();
                    let before_out = self.decoder.total_out();
                    let status = self
                        .decoder
                        .decompress(&self.buffer, &mut out, flate2::FlushDecompress::None)
                        .map_err(|err| Error::Message(format!("gzip: {err}")))?;
                    let consumed = (self.decoder.total_in() - before_in) as usize;
                    let produced = (self.decoder.total_out() - before_out) as usize;
                    self.crc.update(&out[..produced]);
                    self.member_out += produced as u64;
                    sink.write(&out[..produced])?;
                    self.buffer.drain(..consumed);
                    if status == flate2::Status::StreamEnd {
                        self.phase = GunzipPhase::Trailer;
                    } else if consumed == 0 && produced == 0 {
                        return Ok(());
                    }
                }
                GunzipPhase::Trailer => {
                    if self.buffer.len() < 8 {
                        return Ok(());
                    }
                    let crc = u32::from_le_bytes(self.buffer[0..4].try_into().unwrap());
                    let isize = u32::from_le_bytes(self.buffer[4..8].try_into().unwrap());
                    if crc != self.crc.sum() || isize as u64 != self.member_out % (1 << 32) {
                        return Err(Error::Message("gzip: invalid checksum".into()));
                    }
                    self.buffer.drain(..8);
                    self.members += 1;
                    self.phase = GunzipPhase::Header;
                    if self.buffer.is_empty() {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn finish(&self) -> Result<()> {
        if self.phase == GunzipPhase::Header && self.buffer.is_empty() && self.members > 0 {
            Ok(())
        } else {
            Err(Error::Message("unexpected end of gzip stream".into()))
        }
    }
}

/// Returns the header length, or None when more bytes are needed.
fn parse_gzip_header(data: &[u8]) -> Result<Option<usize>> {
    if data.len() < 10 {
        return Ok(None);
    }
    if data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err(Error::Message("gzip: invalid header".into()));
    }
    let flags = data[3];
    let mut at = 10;
    if flags & 0x04 != 0 {
        if data.len() < at + 2 {
            return Ok(None);
        }
        let extra = u16::from_le_bytes(data[at..at + 2].try_into().unwrap()) as usize;
        at += 2 + extra;
        if data.len() < at {
            return Ok(None);
        }
    }
    for flag in [0x08, 0x10] {
        if flags & flag != 0 {
            match data[at..].iter().position(|byte| *byte == 0) {
                Some(end) => at += end + 1,
                None => return Ok(None),
            }
        }
    }
    if flags & 0x02 != 0 {
        at += 2;
        if data.len() < at {
            return Ok(None);
        }
    }
    Ok(Some(at))
}

/// Writes at most MAX_DOWNLOAD_SIZE+1 bytes (Go io.LimitReader) while
/// counting the full amount the limit lets through.
struct CappedWriter<'a> {
    writer: &'a mut File,
    written: u64,
}

impl CappedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        let room = (MAX_DOWNLOAD_SIZE + 1).saturating_sub(self.written) as usize;
        let take = data.len().min(room);
        self.writer.write_all(&data[..take])?;
        self.written += take as u64;
        Ok(())
    }
}

/// Go idleConn: every read gets a fresh 30s idle deadline.
struct IdleReader {
    inner: Pin<Box<dyn AsyncRead + Send>>,
}

impl IdleReader {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match tokio::time::timeout(IDLE_TIMEOUT, self.inner.read(buf)).await {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connection idle timeout",
            )),
        }
    }
}

fn resolve_redirect(base: &str, location: &str) -> Result<String> {
    let base = crate::common::url::Url::parse(base)
        .map_err(|err| Error::Message(format!("parse \"{base}\": {err}")))?;
    base.join(location)
        .map(|joined| joined.to_string())
        .map_err(|err| Error::Message(format!("parse \"{location}\": {err}")))
}

pub(crate) fn clean(assets: &[Stage]) {
    for asset in assets {
        if !asset.temp.as_os_str().is_empty() {
            let _ = fs::remove_file(&asset.temp);
        }
    }
}

pub(crate) struct Tx {
    swaps: Vec<Swap>,
}

struct Swap {
    target: PathBuf,
    backup: PathBuf,
    had_original: bool,
}

pub(crate) fn swap_all(assets: &[Stage]) -> Result<Tx> {
    let mut tx = Tx { swaps: Vec::new() };
    for asset in assets {
        match swap_one(asset) {
            Ok(swap) => tx.swaps.push(swap),
            Err(err) => {
                let rollback = tx.rollback();
                return Err(combine(err, rollback));
            }
        }
    }
    Ok(tx)
}

fn swap_one(asset: &Stage) -> Result<Swap> {
    let backup = backup_file(&asset.target)?;
    let mut swap = Swap {
        target: asset.target.clone(),
        backup: backup.clone(),
        had_original: false,
    };
    match fs::rename(&asset.target, &backup) {
        Ok(()) => swap.had_original = true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Err(err) = fs::remove_file(&backup)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(Error::Io(err));
            }
        }
        Err(err) => return Err(Error::Io(err)),
    }
    if let Err(err) = fs::rename(&asset.temp, &asset.target) {
        if swap.had_original
            && let Err(restore_err) = fs::rename(&backup, &asset.target)
        {
            return Err(combine(Error::Io(err), Some(Error::Io(restore_err))));
        }
        return Err(Error::Io(err));
    }
    Ok(swap)
}

impl Tx {
    pub fn rollback(&self) -> Option<Error> {
        let mut errs = Vec::new();
        for swap in self.swaps.iter().rev() {
            if let Some(err) = swap.rollback() {
                errs.push(err);
            }
        }
        combine_all(errs)
    }

    pub fn commit(&self) -> Result<()> {
        let mut errs = Vec::new();
        for swap in &self.swaps {
            if let Err(err) = fs::remove_file(&swap.backup)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                errs.push(Error::Io(err));
            }
        }
        match combine_all(errs) {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl Swap {
    fn rollback(&self) -> Option<Error> {
        let mut errs = Vec::new();
        if let Err(err) = fs::remove_file(&self.target)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            errs.push(Error::Io(err));
        }
        if self.had_original {
            if let Err(err) = fs::rename(&self.backup, &self.target) {
                errs.push(Error::Io(err));
            }
        } else if let Err(err) = fs::remove_file(&self.backup)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            errs.push(Error::Io(err));
        }
        combine_all(errs)
    }
}

fn combine(err: Error, other: Option<Error>) -> Error {
    match other {
        Some(other) => combine_all(vec![err, other]).unwrap(),
        None => err,
    }
}

fn combine_all(errs: Vec<Error>) -> Option<Error> {
    crate::common::errors::combine(errs.into_iter().map(Some).collect()).map(Error::Multi)
}

/// Go tempFile: os.CreateTemp(dir, "."+base+".*"+suffix) after
/// MkdirAll(dir, 0755). CreateTemp creates the file 0600.
fn temp_file(target: &Path, suffix: &str) -> Result<(File, PathBuf)> {
    let dir = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let base = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    for _ in 0..10_000 {
        let random: u64 = rand::random();
        let path = dir.join(format!(".{base}.{random}{suffix}"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
                }
                return Ok((file, path));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(Error::Io(err)),
        }
    }
    Err(Error::Message("cannot create temporary file".into()))
}

fn backup_file(target: &Path) -> Result<PathBuf> {
    let (file, name) = temp_file(target, ".bak")?;
    drop(file);
    fs::remove_file(&name)?;
    Ok(name)
}

/// Production client mirroring Go newClient: HTTP/2 over uTLS Chrome
/// (rustls with the chrome fingerprint profile here), dialed through
/// the dispatcher with the outbound forced when configured.
pub(crate) struct H2Client {
    dispatcher: Arc<dyn Dispatcher>,
    outbound: String,
    /// Extra root certificates (tests with a local TLS fixture; the
    /// production client uses system roots like Go).
    roots: Vec<Vec<u8>>,
}

impl H2Client {
    #[cfg(test)]
    pub(crate) fn with_roots(
        dispatcher: Arc<dyn Dispatcher>,
        outbound: String,
        roots: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            dispatcher,
            outbound,
            roots,
        }
    }
}

#[async_trait::async_trait]
impl HttpClient for H2Client {
    async fn get(&self, raw_url: &str) -> Result<HttpResponse> {
        let parsed = crate::common::url::Url::parse(raw_url)
            .map_err(|err| Error::Message(format!("parse \"{raw_url}\": {err}")))?;
        if parsed.scheme() != "https" {
            return Err(Error::Message(format!(
                "unsupported protocol scheme \"{}\"",
                parsed.scheme()
            )));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| Error::Message(format!("parse \"{raw_url}\": missing host")))?
            .to_string();
        let port = parsed.port().unwrap_or(443);
        let destination = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => Destination::from_ip_port(ip, port),
            Err(_) => Destination::from_domain_port(host.clone(), port),
        };
        let (client, server) = tokio::io::duplex(64 * 1024);
        let dispatcher = self.dispatcher.clone();
        let outbound = self.outbound.clone();
        let dispatch = tokio::spawn(async move {
            let mut session = SessionContext::new("", destination);
            session.skip_dns_resolve = !outbound.is_empty();
            if !outbound.is_empty() {
                session.forced_outbound_tag = Some(outbound);
            }
            let _ = dispatcher.dispatch(session, Box::pin(server)).await;
        });
        let stream: BoxStream = Box::pin(DispatchStream {
            inner: Box::pin(client),
            task: dispatch,
        });
        let tls = crate::transport::internet::TlsClient::new_with_fingerprint_and_roots(
            false,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "chrome",
            &self.roots,
        )?;
        let (stream, alpn) =
            tokio::time::timeout(IDLE_TIMEOUT, tls.connect_with_alpn(&host, stream))
                .await
                .map_err(|_| Error::Message("connection idle timeout".into()))??;
        if alpn.as_deref() != Some(b"h2".as_slice()) {
            return Err(Error::Message(format!(
                "http2: unexpected ALPN protocol {:?}; want \"h2\"",
                alpn.map(|value| String::from_utf8_lossy(&value).into_owned())
                    .unwrap_or_default()
            )));
        }
        let (mut send_request, connection) = h2::client::handshake(stream)
            .await
            .map_err(|err| Error::Message(err.to_string()))?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let authority = if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let path = if parsed.path().is_empty() {
            "/".to_string()
        } else {
            match parsed.query() {
                Some(query) => format!("{}?{query}", parsed.path()),
                None => parsed.path().to_string(),
            }
        };
        let mut request = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://{authority}{path}"));
        let mut headers = std::collections::HashMap::new();
        crate::common::utils::browser::try_default_headers_with(&mut headers, "nav");
        let mut names: Vec<_> = headers.keys().collect();
        names.sort();
        for name in names {
            request = request.header(name.as_str(), headers[name].as_str());
        }
        let request = request
            .body(())
            .map_err(|err| Error::Message(err.to_string()))?;
        let (response, _stream) = send_request
            .send_request(request, true)
            .map_err(|err| Error::Message(err.to_string()))?;
        let response = tokio::time::timeout(IDLE_TIMEOUT, response)
            .await
            .map_err(|_| Error::Message("connection idle timeout".into()))?
            .map_err(|err| Error::Message(err.to_string()))?;
        let status = response.status().as_u16();
        let content_length = response
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        let location = response
            .headers()
            .get(http::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        Ok(HttpResponse {
            status,
            content_length,
            location,
            body: Box::pin(H2Body {
                recv: response.into_body(),
                buffer: Bytes::new(),
                _driver: driver,
            }),
        })
    }
}

/// Keeps the dispatch task alive for the connection's lifetime;
/// dropping the stream aborts it, like closing Go's net.Conn.
struct DispatchStream {
    inner: BoxStream,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for DispatchStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AsyncRead for DispatchStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for DispatchStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}

struct H2Body {
    recv: h2::RecvStream,
    buffer: Bytes,
    _driver: tokio::task::JoinHandle<()>,
}

impl AsyncRead for H2Body {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.buffer.is_empty() {
            let take = self.buffer.len().min(buf.remaining());
            buf.put_slice(&self.buffer[..take]);
            self.buffer = self.buffer.slice(take..);
            return Poll::Ready(Ok(()));
        }
        match self.recv.poll_data(cx) {
            Poll::Ready(Some(Ok(data))) => {
                let _ = self.recv.flow_control().release_capacity(data.len());
                self.buffer = data;
                self.poll_read(cx, buf)
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(std::io::Error::other(err.to_string()))),
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}
