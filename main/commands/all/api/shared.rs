pub struct ApiClientConfig {
    pub server: String,
    pub timeout: u64,
}

// Executable commands stream progress; the string command-tree adapter
// collects it. A failed executable RPC must preserve previously written bytes.
pub(super) struct Output {
    stream: bool,
    text: String,
}
impl Output {
    pub(super) fn new(stream: bool) -> Self {
        Self {
            stream,
            text: String::new(),
        }
    }
    pub(super) fn write(&mut self, text: &str) -> Result<(), super::cli::Failure> {
        use std::io::Write;
        if self.stream {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(text.as_bytes())
                .and_then(|()| stdout.flush())
                .map_err(|error| super::cli::Failure::fatal(format!("writing output: {error}")))?;
        } else {
            self.text.push_str(text);
        }
        Ok(())
    }
    pub(super) fn finish(self) -> String {
        self.text
    }
}

impl ApiClientConfig {
    pub fn parse(args: &[&str]) -> Self {
        let mut server = "127.0.0.1:8080".to_string();
        for arg in args {
            if let Some(s) = arg.strip_prefix("-s=") {
                server = s.to_string();
            }
        }
        Self { server, timeout: 3 }
    }
}

pub(super) async fn load_arg(arg: &str) -> Result<Vec<u8>, String> {
    if arg.starts_with("http://") || arg.starts_with("https://") {
        return tokio::time::timeout(std::time::Duration::from_secs(30), fetch(arg))
            .await
            .map_err(|_| format!("failed to dial to {arg}"))?;
    }
    if arg == "stdin:" {
        use std::io::Read;
        let mut data = Vec::new();
        std::io::stdin()
            .read_to_end(&mut data)
            .map_err(|error| error.to_string())?;
        return Ok(data);
    }
    std::fs::read(arg).map_err(|error| error.to_string())
}

async fn fetch(target: &str) -> Result<Vec<u8>, String> {
    use crate::common::http_body::{BodyExt, Empty};
    use crate::common::hyper_rt::TokioIo;
    use bytes::Bytes;
    let mut url = crate::common::url::Url::parse(target).map_err(|error| error.to_string())?;
    // Go's http.Client follows at most ten redirects by default.
    for redirect in 0..=10 {
        if !matches!(url.scheme(), "http" | "https") {
            return Err("invalid redirect scheme".into());
        }
        let host = url.host_str().ok_or("missing URL host")?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port = url.port_or_known_default().ok_or("missing URL port")?;
        let tcp = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|_| format!("failed to dial to {target}"))?;
        let stream: crate::common::net::BoxStream = if url.scheme() == "https" {
            // Native hello, not the Chrome fingerprint: its ALPN
            // extension offers h2+http/1.1, an h2 server selects
            // h2, and rustls aborts (UnexpectedMessage) because
            // the config asked http/1.1 only.
            crate::transport::internet::TlsClient::new_with_fingerprint(
                host,
                false,
                vec![b"http/1.1".to_vec()],
                "unsafe",
            )
            .map_err(|error| error.to_string())?
            .connect(host, Box::pin(tcp))
            .await
            .map_err(|_| format!("failed to dial to {target}"))?
        } else {
            Box::pin(tcp)
        };
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|error| error.to_string())?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        struct Abort(tokio::task::JoinHandle<()>);
        impl Drop for Abort {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _driver = Abort(driver);
        let mut path = url.path().to_owned();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        let authority = url.authority();
        let request = http::Request::builder()
            .uri(path)
            .header("host", &authority)
            .header("connection", "close")
            .header("user-agent", "Go-http-client/1.1")
            .header("accept-encoding", "gzip")
            .body(Empty::<Bytes>::new())
            .map_err(|error| error.to_string())?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| format!("failed to dial to {target}"))?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308)
            && let Some(location) = response.headers().get("location")
        {
            if redirect >= 9 {
                return Err("stopped after 10 redirects".into());
            }
            url = url
                .join(location.to_str().map_err(|error| error.to_string())?)
                .map_err(|error| error.to_string())?;
            continue;
        }
        if response.status() != 200 {
            return Err(format!(
                "unexpected HTTP status code: {}",
                response.status().as_u16()
            ));
        }
        let gzip = response
            .headers()
            .get("content-encoding")
            .is_some_and(|v| v == "gzip");
        let data = response
            .into_body()
            .collect()
            .await
            .map_err(|_| "failed to read HTTP response")?
            .to_bytes();
        if gzip {
            use std::io::Read;
            let mut decoded = Vec::new();
            flate2::read::MultiGzDecoder::new(data.as_ref())
                .read_to_end(&mut decoded)
                .map_err(|_| "failed to read HTTP response")?;
            return Ok(decoded);
        }
        return Ok(data.to_vec());
    }
    Err("stopped after 10 redirects".into())
}

pub(super) fn removal_tags(data: &[u8], inbound: bool) -> Result<Vec<String>, String> {
    use serde::Deserialize;
    #[derive(Default, Deserialize)]
    struct Entry {
        #[serde(default)]
        tag: Option<String>,
    }
    #[derive(Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Config {
        #[serde(default)]
        inbounds: Option<Vec<Option<Entry>>>,
        #[serde(default)]
        outbounds: Option<Vec<Option<Entry>>>,
    }
    let filtered = crate::infra::conf::json::reader::filter_comments(data);
    // json.Decoder.Decode consumes one value and accepts trailing input.
    let mut decoder = serde_json::Deserializer::from_slice(&filtered).into_iter::<Option<Config>>();
    let config = decoder
        .next()
        .unwrap_or_else(|| Err(<serde_json::Error as serde::de::Error>::custom("EOF")))
        .map_err(|error| {
            let message = if filtered.iter().all(u8::is_ascii_whitespace) {
                "EOF".into()
            } else if error.is_eof() {
                "unexpected EOF".into()
            } else {
                error.to_string()
            };
            format!("infra/conf/serial: failed to read config file > {message}")
        })?
        .unwrap_or_default();
    Ok(if inbound {
        config.inbounds
    } else {
        config.outbounds
    }
    .unwrap_or_default()
    .into_iter()
    .map(|entry| entry.unwrap_or_default().tag.unwrap_or_default())
    .collect())
}
