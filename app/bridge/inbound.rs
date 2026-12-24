use crate::common::base64::Engine;
use crate::common::base64::engine::general_purpose::STANDARD;
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, CncConnection, Destination};
use crate::common::protocol::{SessionContext, User};
use crate::common::uuid::Uuid;
use crate::features::inbound::{InboundHandler, InboundResult};
use crate::proxy::http::PrefixedStream;
use crate::proxy::http::config::ServerConfig;
use crate::proxy::http::server::plain;
use async_trait::async_trait;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};

/// HTTP proxy inbound mirroring Go `proxy/http/server.go`
/// `ProcessWithFirstbyte`: read request, authenticate, log,
/// CONNECT tunnel or plain-HTTP handling with the keep-alive
/// loop (`errWaitAnother` + `Proxy-Connection: keep-alive`
/// re-reads and re-routes the next request on the same conn).
pub struct HttpInbound {
    tag: String,
    settings: ServerConfig,
}

type ClientReader = plain::BufferedReader<tokio::io::ReadHalf<BoxStream>>;

impl HttpInbound {
    pub fn new(tag: impl Into<String>) -> Self {
        Self::with_settings(tag, ServerConfig::default())
    }

    pub fn with_settings(tag: impl Into<String>, settings: ServerConfig) -> Self {
        Self {
            tag: tag.into(),
            settings,
        }
    }

    fn authenticate(&self, request: &plain::Request) -> Option<Option<String>> {
        if self.settings.accounts.is_empty() {
            return Some(None);
        }
        let auth = plain::header_get(&request.headers, "Proxy-Authorization")?;
        let (username, password) = parse_basic_auth(auth)?;
        self.settings
            .accounts
            .get(&username)
            .is_some_and(|expected| expected.as_bytes() == password.as_slice())
            .then_some(Some(username))
    }

    fn build_session(
        &self,
        request: &plain::Request,
        destination: Destination,
        username: Option<String>,
        remote_addr: SocketAddr,
        sniffing: Option<crate::common::session::SniffingRequest>,
        content_headers: Option<&plain::HeaderMap>,
    ) -> SessionContext {
        let mut session = SessionContext::new(&self.tag, destination).with_inbound_name("http");
        // Go access message To is request.URL.
        session
            .attributes
            .insert("xray.access_to".into(), request.url_string.clone());
        session.source = Some(remote_addr);
        session.sniffing_request = sniffing;
        if let Some(headers) = content_headers {
            session.sniffed_protocol = Some("http/1.1".into());
            session
                .attributes
                .insert(":method".into(), request.method.to_uppercase());
            session
                .attributes
                .insert(":path".into(), request.url_path.clone());
            for (name, values) in headers {
                if let Some(value) = values.first() {
                    session
                        .attributes
                        .entry(name.to_lowercase())
                        .or_insert_with(|| value.clone());
                }
            }
        }
        session.user = Some(User::with_email(
            Uuid::nil(),
            username.unwrap_or_default(),
            self.settings.user_level,
        ));
        session
    }

    async fn serve_loop(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: Option<crate::common::session::SniffingRequest>,
    ) -> Result<()> {
        let local = dispatcher.inbound_local();
        let (read_half, write_half) = tokio::io::split(stream);
        let mut client_reader = plain::BufferedReader::new(read_half);
        let mut client_writer = write_half;
        loop {
            let handshake = dispatcher
                .timeouts_for_level(self.settings.user_level)
                .handshake;
            let request = match tokio::time::timeout(
                handshake,
                plain::read_request(&mut client_reader),
            )
            .await
            {
                Ok(Ok(request)) => request,
                Ok(Err(error)) => {
                    return Err(Error::Message(format!(
                        "proxy/http: failed to read http request > {error}"
                    )));
                }
                Err(_) => {
                    let inner = match local {
                        Some(local) => {
                            format!("read tcp {local}->{remote_addr}: read: i/o timeout")
                        }
                        None => "read: i/o timeout".to_owned(),
                    };
                    return Err(Error::Message(format!(
                        "proxy/http: failed to read http request > {inner}"
                    )));
                }
            };

            let Some(username) = self.authenticate(&request) else {
                // Go returns the write result directly.
                return match client_writer
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n")
                    .await
                {
                    Ok(()) => {
                        let _ = client_writer.flush().await;
                        Ok(())
                    }
                    Err(error) => Err(Error::Message(plain::write_error_string(
                        &error,
                        local,
                        remote_addr,
                    ))),
                };
            };

            crate::common::errors::do_log_package(
                crate::common::log::Severity::Info,
                "proxy/http",
                None,
                format!(
                    "request to Method [{}] Host [{}] with URL [{}]",
                    request.method, request.host, request.url_string
                ),
            );

            let default_port = if request.scheme.eq_ignore_ascii_case("https") {
                443
            } else {
                80
            };
            let destination = match parse_host(&request.host, default_port) {
                Ok(destination) => destination,
                Err(error) => {
                    return Err(Error::Message(format!(
                        "proxy/http: malformed proxy host: {} > {error}",
                        request.host
                    )));
                }
            };

            if request.method.eq_ignore_ascii_case("CONNECT") {
                if let Err(error) = client_writer
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                {
                    return Err(Error::Message(format!(
                        "proxy/http: failed to write back OK response > {}",
                        plain::write_error_string(&error, local, remote_addr)
                    )));
                }
                let _ = client_writer.flush().await;
                let session = self.build_session(
                    &request,
                    destination,
                    username,
                    remote_addr,
                    sniffing,
                    None,
                );
                // Reassemble the raw conn (plus any buffered
                // payload) so the dispatcher relay can splice
                // like Go's CopyRawConn.
                let (leftover, read_half) = client_reader.into_inner();
                let stream: BoxStream = read_half.unsplit(client_writer);
                let stream: BoxStream = if leftover.is_empty() {
                    stream
                } else {
                    Box::pin(PrefixedStream::new(leftover, stream))
                };
                return dispatcher.dispatch(stream, session).await;
            }

            let keep_alive = plain::header_get(&request.headers, "Proxy-Connection")
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("keep-alive"));

            if !self.settings.allow_transparent && request.url_host.is_empty() {
                let lines = plain::synthetic_response_lines(400);
                return match plain::write_lines(&mut client_writer, &lines).await {
                    Ok(()) => Ok(()),
                    Err(error) => Err(Error::Message(plain::write_error_string(
                        &error,
                        local,
                        remote_addr,
                    ))),
                };
            }

            // handlePlainHTTP: clean headers, prevent default UA,
            // content attributes, dispatch link, run request and
            // response concurrently.
            let mut headers = request.headers.clone();
            plain::remove_hop_by_hop_headers(&mut headers);
            if plain::header_get(&headers, "User-Agent").is_none_or(|ua| ua.is_empty()) {
                plain::header_set(&mut headers, "User-Agent", "");
            }
            plain::header_set(&mut headers, "Connection", "close");
            let session = self.build_session(
                &request,
                destination,
                username,
                remote_addr,
                sniffing.clone(),
                Some(&headers),
            );
            let link = dispatcher.dispatch_link(session);
            let (link_read, link_write) = tokio::io::split(link);

            let request_task = {
                let method = request.method.clone();
                let request_uri = request.request_uri.clone();
                let host = request.host.clone();
                let transfer = request.transfer.clone();
                crate::common::ctx::spawn_with_session_id(async move {
                    let mut reader = client_reader;
                    let mut writer = link_write;
                    let lines = plain::request_header_lines(
                        &method,
                        &request_uri,
                        &host,
                        &headers,
                        &transfer,
                    );
                    let result: std::result::Result<(), String> = async {
                        plain::write_lines(&mut writer, &lines)
                            .await
                            .map_err(|error| plain::io_error_string(&error))?;
                        plain::copy_body(
                            &mut reader,
                            &mut writer,
                            plain::request_body_kind(&transfer),
                            &transfer.trailer_keys,
                        )
                        .await
                        .map_err(|error| match error {
                            plain::BodyError::Read(text) => text,
                            plain::BodyError::Write(error) => plain::io_error_string(&error),
                        })?;
                        writer
                            .shutdown()
                            .await
                            .map_err(|error| plain::io_error_string(&error))
                    }
                    .await;
                    if result.is_err() {
                        let _ = writer.shutdown().await;
                    }
                    (reader, writer, result)
                })
            };
            let response_task = {
                let method = request.method.clone();
                let host = request.host.clone();
                crate::common::ctx::spawn_with_session_id(async move {
                    let mut reader = plain::BufferedReader::new(link_read);
                    let mut writer = client_writer;
                    let result: std::result::Result<bool, String> = async {
                        let mut response = match plain::read_response(
                            &mut reader,
                            &method,
                            &mut writer,
                            local,
                            remote_addr,
                        )
                        .await
                        {
                            Ok(response) => response,
                            Err(error) => {
                                crate::common::errors::do_log_package(
                                    crate::common::log::Severity::Warning,
                                    "proxy/http",
                                    Some(error),
                                    format!("failed to read response from {host}"),
                                );
                                let lines = plain::synthetic_response_lines(503);
                                plain::write_lines(&mut writer, &lines)
                                    .await
                                    .map_err(|error| {
                                        plain::write_error_string(&error, local, remote_addr)
                                    })?;
                                // Go keeps errWaitAnother after a 503.
                                return Ok(true);
                            }
                        };
                        plain::remove_hop_by_hop_headers(&mut response.headers);
                        let (close, wait_another) = if response.transfer.content_length >= 0 {
                            plain::header_set(
                                &mut response.headers,
                                "Proxy-Connection",
                                "keep-alive",
                            );
                            plain::header_set(&mut response.headers, "Connection", "keep-alive");
                            plain::header_set(&mut response.headers, "Keep-Alive", "timeout=60");
                            (false, true)
                        } else {
                            (true, false)
                        };
                        let lines = plain::response_header_lines(
                            response.proto_major,
                            response.proto_minor,
                            response.status_code,
                            &response.status,
                            &response.headers,
                            &response.transfer,
                            &method,
                            close,
                        );
                        plain::write_lines(&mut writer, &lines)
                            .await
                            .map_err(|error| {
                                plain::write_error_string(&error, local, remote_addr)
                            })?;
                        let kind = plain::response_body_kind(&method, &response);
                        plain::copy_body(
                            &mut reader,
                            &mut writer,
                            kind,
                            &response.transfer.trailer_keys,
                        )
                        .await
                        .map_err(|error| match error {
                            plain::BodyError::Write(error) => {
                                plain::write_error_string(&error, local, remote_addr)
                            }
                            plain::BodyError::Read(text) => {
                                // Go's io.Copy into the client conn
                                // surfaces a truncated fixed-length
                                // body as a readfrom error.
                                if text == "unexpected EOF"
                                    && matches!(kind, plain::BodyKind::Length(_))
                                    && let Some(local) = local
                                {
                                    format!("readfrom tcp {local}->{remote_addr}: unexpected EOF")
                                } else {
                                    text
                                }
                            }
                        })?;
                        Ok(wait_another)
                    }
                    .await;
                    (writer, reader, result)
                })
            };

            // task.Run: first error wins and interrupts the link.
            // The surviving side gets a short grace period so an
            // in-flight response/503 still lands, then is aborted.
            let mut request_task = request_task;
            let mut response_task = response_task;
            let mut request_outcome = None;
            let mut response_outcome = None;
            let mut request_done = false;
            let mut response_done = false;
            let mut first_error: Option<(&'static str, String)> = None;
            let mut grace_deadline: Option<tokio::time::Instant> = None;
            loop {
                if request_done && response_done {
                    break;
                }
                if let Some(deadline) = grace_deadline
                    && tokio::time::Instant::now() >= deadline
                {
                    if !request_done {
                        request_task.abort();
                    }
                    if !response_done {
                        response_task.abort();
                    }
                    break;
                }
                tokio::select! {
                    outcome = &mut request_task, if !request_done => {
                        request_done = true;
                        match outcome {
                            Ok(outcome) => {
                                if let Err(error) = &outcome.2
                                    && first_error.is_none()
                                {
                                    first_error = Some(("whole request", error.clone()));
                                    grace_deadline = Some(
                                        tokio::time::Instant::now()
                                            + std::time::Duration::from_millis(250),
                                    );
                                }
                                request_outcome = Some(outcome);
                            }
                            Err(_) => {
                                if first_error.is_none() {
                                    first_error = Some((
                                        "whole request",
                                        "unexpected EOF".to_owned(),
                                    ));
                                }
                            }
                        }
                    }
                    outcome = &mut response_task, if !response_done => {
                        response_done = true;
                        match outcome {
                            Ok(outcome) => {
                                if let Err(error) = &outcome.2
                                    && first_error.is_none()
                                {
                                    first_error = Some(("response", error.clone()));
                                    grace_deadline = Some(
                                        tokio::time::Instant::now()
                                            + std::time::Duration::from_millis(250),
                                    );
                                }
                                response_outcome = Some(outcome);
                            }
                            Err(_) => {
                                if first_error.is_none() {
                                    first_error =
                                        Some(("response", "unexpected EOF".to_owned()));
                                }
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(
                        grace_deadline.unwrap_or_else(|| {
                            tokio::time::Instant::now() + std::time::Duration::from_secs(3600)
                        })
                    ), if grace_deadline.is_some() => {}
                }
            }

            if let Some((what, error)) = first_error {
                return Err(Error::Message(format!(
                    "proxy/http: connection ends > proxy/http: failed to write {what} > {error}"
                )));
            }
            let (reader, _link_writer, _) = request_outcome.expect("request task finished");
            let (writer, _link_reader, wait) = response_outcome.expect("response task finished");
            let wait_another = wait.unwrap_or(false);
            if wait_another && keep_alive {
                client_reader = reader;
                client_writer = writer;
                continue;
            }
            return Ok(());
        }
    }
}

#[async_trait]
impl InboundHandler for HttpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    /// Single-request direct path (tests and internal callers
    /// without a dispatcher): parses one request Go-style,
    /// returns the normalized request stream for plain HTTP.
    /// The runtime serve path above owns the full loop.
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = plain::BufferedReader::new(read_half);
        let request = plain::read_request(&mut reader).await.map_err(|error| {
            Error::Message(format!("proxy/http: failed to read http request > {error}"))
        })?;
        let Some(username) = self.authenticate(&request) else {
            write_half
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n")
                .await?;
            write_half.flush().await?;
            return Err(Error::Closed);
        };
        crate::common::errors::do_log_package(
            crate::common::log::Severity::Info,
            "proxy/http",
            None,
            format!(
                "request to Method [{}] Host [{}] with URL [{}]",
                request.method, request.host, request.url_string
            ),
        );
        let default_port = if request.scheme.eq_ignore_ascii_case("https") {
            443
        } else {
            80
        };
        let destination = parse_host(&request.host, default_port).map_err(|error| {
            Error::Message(format!(
                "proxy/http: malformed proxy host: {} > {error}",
                request.host
            ))
        })?;
        if request.method.eq_ignore_ascii_case("CONNECT") {
            write_half
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
            write_half.flush().await?;
            let session =
                self.build_session(&request, destination, username, remote_addr, None, None);
            let (leftover, read_half) = reader.into_inner();
            let stream: BoxStream = read_half.unsplit(write_half);
            let stream: BoxStream = if leftover.is_empty() {
                stream
            } else {
                Box::pin(PrefixedStream::new(leftover, stream))
            };
            return Ok(InboundResult { stream, session });
        }
        if !self.settings.allow_transparent && request.url_host.is_empty() {
            let lines = plain::synthetic_response_lines(400);
            plain::write_lines(&mut write_half, &lines).await?;
            return Err(Error::Closed);
        }
        let mut headers = request.headers.clone();
        plain::remove_hop_by_hop_headers(&mut headers);
        if plain::header_get(&headers, "User-Agent").is_none_or(|ua| ua.is_empty()) {
            plain::header_set(&mut headers, "User-Agent", "");
        }
        plain::header_set(&mut headers, "Connection", "close");
        let session = self.build_session(
            &request,
            destination,
            username,
            remote_addr,
            None,
            Some(&headers),
        );
        let lines = plain::request_header_lines(
            &request.method,
            &request.request_uri,
            &request.host,
            &headers,
            &request.transfer,
        );
        let prefix: Vec<u8> = lines.concat();
        Ok(InboundResult {
            stream: Box::pin(CncConnection::new(
                PrefixedReader {
                    prefix,
                    prefix_pos: 0,
                    inner: reader,
                },
                write_half,
                None,
                Some(remote_addr),
            )),
            session,
        })
    }

    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.serve_loop(stream, remote_addr, dispatcher, None).await
    }

    async fn serve_connection_with_sniffing(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: crate::common::session::SniffingRequest,
    ) -> Result<()> {
        self.serve_loop(stream, remote_addr, dispatcher, Some(sniffing))
            .await
    }
}

struct PrefixedReader {
    prefix: Vec<u8>,
    prefix_pos: usize,
    inner: ClientReader,
}

impl AsyncRead for PrefixedReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_pos < self.prefix.len() {
            let n = buffer.remaining().min(self.prefix.len() - self.prefix_pos);
            let bytes = self.prefix[self.prefix_pos..self.prefix_pos + n].to_vec();
            buffer.put_slice(&bytes);
            self.prefix_pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

fn parse_basic_auth(value: &str) -> Option<(String, Vec<u8>)> {
    let encoded = value.strip_prefix("Basic ")?;
    let decoded = STANDARD.decode(encoded).ok()?;
    let separator = decoded.iter().position(|byte| *byte == b':')?;
    let username = std::str::from_utf8(&decoded[..separator]).ok()?.to_owned();
    Some((username, decoded[separator + 1..].to_vec()))
}

/// Go `common/protocol/http.ParseHost`.
fn parse_host(raw_host: &str, default_port: u16) -> std::result::Result<Destination, String> {
    let (host, port) = split_host_port(raw_host, default_port)?;
    let address = if host.is_empty() {
        Address::Domain(String::new())
    } else {
        Address::from_str(&host).unwrap_or_else(|_| Address::Domain(host.clone()))
    };
    Ok(Destination::tcp(address, port))
}

fn split_host_port(raw: &str, default_port: u16) -> std::result::Result<(String, u16), String> {
    if let Some(rest) = raw.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(format!("address {raw}: missing ']' in address"));
        };
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Ok((host.to_owned(), default_port));
        }
        let Some(port_text) = tail.strip_prefix(':') else {
            return Err(format!("address {raw}: too many colons in address"));
        };
        return Ok((host.to_owned(), parse_port(port_text, default_port)?));
    }
    match raw.matches(':').count() {
        0 => Ok((raw.to_owned(), default_port)),
        1 => {
            let (host, port_text) = raw.split_once(':').unwrap();
            Ok((host.to_owned(), parse_port(port_text, default_port)?))
        }
        _ => Err(format!("address {raw}: too many colons in address")),
    }
}

fn parse_port(text: &str, default_port: u16) -> std::result::Result<u16, String> {
    if text.is_empty() {
        return Ok(default_port);
    }
    // Go: strconv.Atoi then net.Port(intPort) truncation.
    let value: i64 = text
        .parse()
        .map_err(|_| format!("strconv.Atoi: parsing \"{text}\": invalid syntax"))?;
    Ok(value as u16)
}
