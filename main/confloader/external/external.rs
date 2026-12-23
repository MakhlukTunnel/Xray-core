//! Port of `main/confloader/external/external.go`: the external config
//! loader, fetching configuration over HTTP(S) or HTTP over a Unix
//! socket (`/path/to/socket.sock[:/api]`, `@abstract[:/api]`,
//! `@@padded[:/api]`), with the deprecated `http+unix://` form still
//! accepted.

use crate::common::errors::{Error, Result};
use crate::common::utils::unixsocket::{resolve_socket_path, split_http_unix_url};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

pub use crate::main::confloader::set_effective_config_file_loader;

pub use config_loader as load_external_config;

pub fn config_loader(arg: &str) -> Result<Vec<u8>> {
    if arg.starts_with("http+unix://") {
        crate::common::errors::print_deprecated_feature_warning(
            "\"http+unix://\" prefix",
            "direct Unix socket path (e.g. /path/socket.sock:/api or @abstract:/api)",
        );
        fetch_http_content(&http_unix_to_canonical(arg))
    } else if is_remote_source(arg) {
        fetch_http_content(arg)
    } else if arg == "stdin:" || arg == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf).map_err(Error::Io)?;
        Ok(buf)
    } else {
        read_config_file(arg)
    }
}

/// Port of Go `readConfigFile`: when the running command is `run`, a
/// regular config file must carry a known config extension, whatever
/// `-format` says; other commands read any file.
fn go_open_error(arg: &str, err: std::io::Error) -> Error {
    use std::io::ErrorKind;
    let reason = match err.kind() {
        ErrorKind::NotFound => "no such file or directory".to_string(),
        ErrorKind::PermissionDenied => "permission denied".to_string(),
        ErrorKind::IsADirectory => "is a directory".to_string(),
        _ => err.to_string(),
    };
    Error::Message(format!("open {arg}: {reason}"))
}

pub fn read_config_file(arg: &str) -> Result<Vec<u8>> {
    if crate::main::commands::base::command_name() != "run" {
        return std::fs::read(arg).map_err(|err| go_open_error(arg, err));
    }
    let info = std::fs::metadata(arg).map_err(|err| go_open_error(arg, err))?;
    if info.is_file() {
        let file_name = arg.rsplit('/').next().unwrap_or(arg);
        let extension = match file_name.rfind('.') {
            Some(idx) => file_name[idx..].to_lowercase(),
            None => String::new(),
        };
        match extension.as_str() {
            ".jsonc" | ".json" | ".yml" | ".yaml" | ".toml" | ".pb" | ".protobuf" => {}
            _ => {
                return Err(Error::Message(format!(
                    "main/confloader/external: unsupported config file extension: {arg}"
                )));
            }
        }
    }
    std::fs::read(arg).map_err(|err| go_open_error(arg, err))
}

/// Reports whether arg should be fetched via HTTP (regular network or
/// Unix socket) rather than read from the local filesystem. Recognized
/// forms:
///
///   - http(s)://...           regular HTTP(S)
///   - @abstract[:/api]        abstract socket (Linux/Android)
///   - /abs/path:/api          filesystem socket, explicit HTTP path
///   - /abs/path               filesystem socket detected via file type
pub fn is_remote_source(arg: &str) -> bool {
    if arg.is_empty() {
        return false;
    }
    if arg.starts_with("http://") || arg.starts_with("https://") {
        return true;
    }
    if arg.starts_with('@') {
        return true;
    }
    if !arg.starts_with('/') {
        return false;
    }
    if arg.contains(":/") {
        return true;
    }
    is_socket_path(arg)
}

#[cfg(unix)]
fn is_socket_path(arg: &str) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(arg)
        .map(|info| info.file_type().is_socket())
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_socket_path(_arg: &str) -> bool {
    false
}

/// Converts the deprecated `http+unix:///path/to/socket.sock/api` URL
/// into the canonical `/path/to/socket.sock:/api` form by inserting `:`
/// between the `.sock` extension and the HTTP path. Inputs without a
/// path after `.sock` are returned with just the `http+unix://` prefix
/// stripped.
pub fn http_unix_to_canonical(target: &str) -> String {
    let raw = target.strip_prefix("http+unix://").unwrap_or(target);
    if let Some(i) = raw.find(".sock/") {
        return format!("{}:{}", &raw[..i + 5], &raw[i + 5..]);
    }
    raw.to_string()
}

/// Issues an HTTP GET against either a regular HTTP(S) URL or a Unix
/// socket HTTP endpoint, following Go's `FetchHTTPContent`: a 30 second
/// client timeout, redirects followed as `http.Client` does (at most
/// 10), only status 200 accepted.
pub fn fetch_http_content(target: &str) -> Result<Vec<u8>> {
    let (http_url, socket_path) = split_http_unix_url(target);
    // Go parses the URL before dialing anything.
    let mut url = crate::common::url::Url::parse(&http_url)
        .map_err(|e| Error::Message(format!("invalid URL: {target} > {e}")))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    for redirect in 0..=10 {
        let response = fetch_once(&url, &socket_path, deadline)
            .map_err(|e| Error::Message(format!("failed to dial to {target} > {e}")))?;
        if [301, 302, 303, 307, 308].contains(&response.status)
            && let Some(location) = response.header("location")
        {
            if redirect == 10 {
                return Err(Error::Message(format!(
                    "failed to dial to {target} > stopped after 10 redirects"
                )));
            }
            url = url
                .join(location)
                .map_err(|e| Error::Message(format!("failed to dial to {target} > {e}")))?;
            continue;
        }
        if response.status != 200 {
            return Err(Error::Message(format!(
                "unexpected HTTP status code: {}",
                response.status
            )));
        }
        return Ok(response.body);
    }
    unreachable!("redirect loop returns within 11 iterations")
}

/// Deprecated `http+unix://` entry point, kept for existing callers;
/// converts to the canonical socket form and fetches it.
pub fn fetch_unix_socket_http_content(target: &str) -> Result<Vec<u8>> {
    fetch_http_content(&http_unix_to_canonical(target))
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn remaining(deadline: Instant) -> std::io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "client timeout exceeded"))
}

fn fetch_once(
    url: &crate::common::url::Url,
    socket_path: &str,
    deadline: Instant,
) -> std::io::Result<Response> {
    let mut stream: Box<dyn ReadWrite> = if !socket_path.is_empty() {
        Box::new(connect_unix(&resolve_socket_path(socket_path), deadline)?)
    } else {
        let host = url
            .host_str()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no host"))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no port"))?;
        let tcp = connect_tcp(host, port, deadline)?;
        if url.scheme() == "https" {
            Box::new(connect_tls(tcp, host)?)
        } else if url.scheme() == "http" {
            Box::new(tcp)
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unsupported protocol scheme \"{}\"", url.scheme()),
            ));
        }
    };

    let mut path = if url.path().is_empty() {
        "/".to_string()
    } else {
        url.path().to_string()
    };
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let host_header = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or("localhost")),
        None => url.host_str().unwrap_or("localhost").to_string(),
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(std::io::Error::new(
                    error.kind(),
                    format!("failed to read HTTP response > {error}"),
                ));
            }
        }
        // Stop early once a complete body has arrived so a peer that
        // keeps the connection open cannot stall the fetch; the
        // `Connection: close` request normally ends it anyway.
        if response_complete(&raw) {
            break;
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "client timeout exceeded",
            ));
        }
    }
    parse_response(&raw)
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn connect_tcp(host: &str, port: u16, deadline: Instant) -> std::io::Result<std::net::TcpStream> {
    use std::net::ToSocketAddrs;
    let mut last_error = None;
    for addr in (host, port).to_socket_addrs()? {
        match std::net::TcpStream::connect_timeout(&addr, remaining(deadline)?) {
            Ok(stream) => {
                stream.set_read_timeout(Some(remaining(deadline)?))?;
                stream.set_write_timeout(Some(remaining(deadline)?))?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address for host")
    }))
}

fn connect_tls(
    tcp: std::net::TcpStream,
    host: &str,
) -> std::io::Result<rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let connection = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok(rustls::StreamOwned::new(connection, tcp))
}

#[cfg(unix)]
fn connect_unix(path: &str, deadline: Instant) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::os::unix::ffi::OsStrExt;
    // Go dials the resolved address verbatim; a leading `@` names the
    // Linux abstract namespace, which is a leading NUL byte on the wire.
    let name = if let Some(name) = path.strip_prefix('@') {
        let mut bytes = Vec::with_capacity(name.len() + 1);
        bytes.push(0);
        bytes.extend_from_slice(name.as_bytes());
        std::ffi::OsStr::from_bytes(&bytes).to_owned()
    } else {
        std::ffi::OsString::from(path)
    };
    // socket2 preserves the full abstract name length, including the
    // NUL padding of the @@ form, where std's path-based connect would
    // stop at the first NUL.
    let sockaddr = socket2::SockAddr::unix(std::path::Path::new(&name))?;
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.connect(&sockaddr)?;
    let stream: std::os::unix::net::UnixStream = socket.into();
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    Ok(stream)
}

#[cfg(not(unix))]
fn connect_unix(_path: &str, _deadline: Instant) -> std::io::Result<std::net::TcpStream> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "unix sockets are not supported on this platform",
    ))
}

fn split_head(raw: &[u8]) -> Option<(usize, u16, Vec<(String, String)>)> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut lines = head.lines();
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_string(), value.trim().to_string()))
        })
        .collect();
    Some((head_end + 4, status, headers))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn response_complete(raw: &[u8]) -> bool {
    let Some((body_start, _, headers)) = split_head(raw) else {
        return false;
    };
    let body = &raw[body_start..];
    if header_value(&headers, "transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        return decode_chunked(body).is_some();
    }
    if let Some(length) =
        header_value(&headers, "content-length").and_then(|value| value.parse::<usize>().ok())
    {
        return body.len() >= length;
    }
    false
}

fn decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(decoded);
        }
        if rest.len() < size + 2 {
            return None;
        }
        decoded.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn parse_response(raw: &[u8]) -> std::io::Result<Response> {
    let (body_start, status, headers) = split_head(raw).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "failed to read HTTP response > malformed HTTP response",
        )
    })?;
    let body = &raw[body_start..];
    let body = if header_value(&headers, "transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(body).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "failed to read HTTP response > unexpected EOF",
            )
        })?
    } else if let Some(length) =
        header_value(&headers, "content-length").and_then(|value| value.parse::<usize>().ok())
    {
        if body.len() < length {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "failed to read HTTP response > unexpected EOF",
            ));
        }
        body[..length].to_vec()
    } else {
        body.to_vec()
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}

pub fn init_external_loader() {
    set_effective_config_file_loader(config_loader);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_unix_to_canonical() {
        assert_eq!(
            http_unix_to_canonical("http+unix:///run/xray.sock/api/v1"),
            "/run/xray.sock:/api/v1"
        );
        assert_eq!(
            http_unix_to_canonical("http+unix:///run/xray.sock"),
            "/run/xray.sock"
        );
        assert_eq!(
            http_unix_to_canonical("/run/xray.sock:/api"),
            "/run/xray.sock:/api"
        );
    }

    #[test]
    fn test_is_remote_source() {
        assert!(is_remote_source("http://example.com/conf"));
        assert!(is_remote_source("https://example.com/conf"));
        assert!(is_remote_source("@abstract"));
        assert!(is_remote_source("@abstract:/api"));
        assert!(is_remote_source("@@padded:/api"));
        assert!(is_remote_source("/run/xray.sock:/api"));
        assert!(!is_remote_source(""));
        assert!(!is_remote_source("config.json"));
        assert!(!is_remote_source("relative/path.json"));
        assert!(!is_remote_source("/nonexistent/config.json"));
        assert!(!is_remote_source("stdin:"));
    }

    #[cfg(unix)]
    #[test]
    fn test_fetch_http_content_over_unix_socket() {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("xray-utils191-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("conf.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 1024];
                let n = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..n]).into_owned();
                if request.starts_with("GET /missing ") {
                    stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else {
                    assert!(request.starts_with("GET /api/v1 "), "{request}");
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                              8\r\n{\"ok\":1}\r\n0\r\n\r\n",
                        )
                        .unwrap();
                }
            }
        });
        let target = format!("{}:/api/v1", socket.display());
        assert_eq!(fetch_http_content(&target).unwrap(), br#"{"ok":1}"#);
        // The deprecated http+unix:// form reaches the same socket.
        let legacy = format!("http+unix://{}/missing", socket.display());
        let err = fetch_unix_socket_http_content(&legacy).unwrap_err();
        assert!(
            err.to_string().contains("unexpected HTTP status code: 404"),
            "{err}"
        );
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_fetch_http_content_over_abstract_socket() {
        // Both the single-@ and padded @@ forms must reach a listener
        // bound through the same resolve_socket_path convention.
        for prefix in ["@", "@@"] {
            let name = format!("{prefix}xray-utils191-{}-{prefix}", std::process::id());
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let target = format!("{name}:/api");
            let fetch = runtime.block_on(async {
                let listener =
                    crate::transport::internet::system_listener::SystemListener::bind_unix(&name)
                        .unwrap();
                let fetch = std::thread::spawn(move || fetch_http_content(&target));
                let (mut stream, _) = listener.accept().await.unwrap();
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut request = [0u8; 1024];
                let n = stream.read(&mut request).await.unwrap();
                assert!(String::from_utf8_lossy(&request[..n]).starts_with("GET /api "));
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await
                    .unwrap();
                fetch
            });
            assert_eq!(fetch.join().unwrap().unwrap(), b"{}");
        }
    }

    #[test]
    fn test_fetch_http_content_over_tcp() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let n = stream.read(&mut request).unwrap();
            assert!(String::from_utf8_lossy(&request[..n]).starts_with("GET /conf "));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
        });
        assert_eq!(
            fetch_http_content(&format!("http://{addr}/conf")).unwrap(),
            b"{}"
        );
        server.join().unwrap();
    }
}
