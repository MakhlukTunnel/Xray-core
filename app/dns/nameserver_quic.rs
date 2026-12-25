use super::{
    CachedNameServer, NameServer,
    dnscommon::{IPRecord, build_query, parse_response},
    nameserver::QueryBatch,
};
use crate::{
    common::{
        buf::buffer::DEFAULT_BUFFER_SIZE,
        errors::{Error, Result, log_error_inner, log_info_fmt},
    },
    transport::internet::tls::TrustRoots,
};
use async_trait::async_trait;
use quinn::{ClientConfig, Connection, Endpoint, crypto::rustls::QuicClientConfig};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

pub const NEXT_PROTO_DOQ: &str = "doq";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

// Standalone callers and DnsClient use the same cache and fetch machinery.
// DnsClient applies per-server options when wrapping the transport itself.
pub struct QuicNameServer {
    url: String,
    cached: CachedNameServer,
}

impl QuicNameServer {
    pub fn new(url: impl Into<String>) -> Self {
        let url = url.into();
        let name = if url.contains("://") {
            url.clone()
        } else {
            format!("quic://{url}")
        };
        log_info_fmt(format_args!(
            "DNS: created Local DNS-over-QUIC client for {name}"
        ));
        Self::with_transport(url, QuicTransport::new(name, None))
    }
    fn with_transport(url: String, transport: QuicTransport) -> Self {
        let server = Arc::new(transport);
        Self {
            url,
            cached: CachedNameServer::with_options(server, false, false, Duration::ZERO),
        }
    }
    #[cfg(test)]
    pub(super) fn with_root(url: String, root: rustls::RootCertStore) -> Self {
        let mut transport = QuicTransport::new(url.clone(), None);
        transport.config = client_config(Arc::new(root));
        Self::with_transport(url, transport)
    }
    pub fn url(&self) -> &str {
        &self.url
    }

    pub(super) fn from_address(
        address: &str,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<Arc<dyn NameServer>>> {
        let Some((scheme, rest)) = address.split_once("://") else {
            return Ok(None);
        };
        if !scheme.eq_ignore_ascii_case("quic+local") {
            return Ok(None);
        }
        let server = QuicTransport::new(format!("quic+local://{rest}"), client_ip);
        server.destination.as_ref().map_err(Clone::clone)?;
        log_info_fmt(format_args!(
            "DNS: created Local DNS-over-QUIC client for quic+local://{rest}"
        ));
        Ok(Some(Arc::new(server)))
    }
}

#[async_trait]
impl NameServer for QuicNameServer {
    fn name(&self) -> &str {
        self.cached.name()
    }
    fn shutdown(&self) {
        self.cached.shutdown()
    }
    fn cached_ips(&self, domain: &str, ipv4: bool, ipv6: bool) -> Option<Vec<IpAddr>> {
        self.cached.cached_ips(domain, ipv4, ipv6)
    }
    async fn query_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.query_ip_with_opt(domain, true, true)
            .await
            .map(|v| v.0)
    }
    async fn query_ip_with_opt(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
    ) -> Result<(Vec<IpAddr>, u32)> {
        self.query_ip_until(domain, ipv4, ipv6, Instant::now() + QUERY_TIMEOUT)
            .await
    }
    async fn query_ip_until(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        deadline: Instant,
    ) -> Result<(Vec<IpAddr>, u32)> {
        self.cached
            .query_ip_until(domain, ipv4, ipv6, deadline)
            .await
    }
}

struct Session {
    connection: Connection,
    _endpoint: Endpoint,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

struct QuicTransport {
    name: String,
    destination: Result<(String, u16)>,
    client_ip: Option<IpAddr>,
    config: Result<ClientConfig>,
    dialing: tokio::sync::Mutex<()>,
    session: Mutex<Option<Session>>,
    shutdown: CancellationToken,
}

pub(super) fn destination(address: &str) -> Result<(String, u16)> {
    // net/url permits an empty hostname with or without an explicit port.
    // Keep it as a configured resolver so DNS cannot fall back to localhost.
    let (scheme, rest) = address
        .split_once("://")
        .ok_or_else(|| Error::Config("invalid DoQ scheme".into()))?;
    let empty = rest.starts_with(':');
    let normalized = if empty {
        format!("{scheme}://localhost{rest}")
    } else {
        address.to_owned()
    };
    let url = crate::common::url::Url::parse(&normalized)
        .map_err(|e| Error::Config(format!("invalid DoQ URL: {e}")))?;
    let host = if empty {
        ""
    } else {
        url.host_str().unwrap_or_default()
    };
    for (index, byte) in url.path().bytes().enumerate() {
        if byte == b'%'
            && !url
                .path()
                .as_bytes()
                .get(index + 1..index + 3)
                .is_some_and(|v| v.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(Error::Config("invalid DoQ URL escape".into()));
        }
    }
    Ok((
        host.trim_matches(['[', ']']).to_owned(),
        url.port().unwrap_or(853),
    ))
}

fn quic_error(e: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("DNS over QUIC: {e}"))
}

fn client_config(roots: Arc<rustls::RootCertStore>) -> Result<ClientConfig> {
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(quic_error)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.resumption = rustls::client::Resumption::disabled();
    tls.alpn_protocols = ["http/1.1", "h2", NEXT_PROTO_DOQ]
        .map(|p| p.as_bytes().to_vec())
        .into();
    Ok(ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(quic_error)?,
    )))
}

impl QuicTransport {
    fn new(name: String, client_ip: Option<IpAddr>) -> Self {
        Self {
            destination: destination(&name),
            name,
            client_ip,
            config: TrustRoots::Bundled.store().and_then(client_config),
            dialing: tokio::sync::Mutex::new(()),
            session: Mutex::new(None),
            shutdown: CancellationToken::new(),
        }
    }
    async fn dial(&self, config: ClientConfig) -> Result<Session> {
        let (host, port) = self.destination.as_ref().map_err(Clone::clone)?;
        if host.is_empty() {
            return Err(Error::AddressParse("empty DoQ server host".into()));
        }
        // Resolve only the local resolver's address. The requested name is
        // always encoded in the QUIC stream and never sent to lookup_host.
        let remote = if let Ok(ip) = host.parse() {
            SocketAddr::new(ip, *port)
        } else {
            let addresses = tokio::net::lookup_host((host.as_str(), *port)).await?;
            addresses
                .min_by_key(|addr| addr.is_ipv6())
                .ok_or_else(|| Error::NotFound(host.clone()))?
        };
        let bind = if remote.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let endpoint =
            crate::transport::internet::finalmask::quinn_client_endpoint(SocketAddr::new(bind, 0))?;
        let connect = endpoint
            .connect_with(config, remote, host)
            .map_err(quic_error)?;
        let connection = timeout(HANDSHAKE_TIMEOUT, connect)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(quic_error)?;
        Ok(Session {
            connection,
            _endpoint: endpoint,
        })
    }
    async fn connection(&self) -> Result<Connection> {
        // Serialize handshakes while allowing synchronous shutdown to take
        // the active session at any time, even during a new handshake.
        let _dialing = self.dialing.lock().await;
        {
            let mut guard = self.session.lock().unwrap();
            if let Some(session) = guard.as_ref()
                && session.connection.close_reason().is_none()
            {
                return Ok(session.connection.clone());
            }
            *guard = None;
        }
        let config = self.config.clone()?;
        // Xray repeats connection establishment once. It never replays a
        // request after opening a bidirectional stream.
        let session = match self.dial(config.clone()).await {
            Ok(session) => session,
            Err(_) => self.dial(config).await?,
        };
        let connection = session.connection.clone();
        let mut guard = self.session.lock().unwrap();
        if self.shutdown.is_cancelled() {
            return Err(Error::Closed);
        }
        *guard = Some(session);
        Ok(connection)
    }
    async fn exchange(&self, domain: &str, qtype: u16, batch: &QueryBatch) -> Result<IPRecord> {
        let query = build_query(domain, qtype, 0, self.client_ip, 0).inspect_err(|error| {
            batch.log_once("build", || {
                log_error_inner(
                    error,
                    format!(
                        "failed to build dns query for {}",
                        super::dnscommon::fqdn(domain)
                    ),
                )
            });
        })?;
        let conn = self.connection().await.inspect_err(|error| {
            log_error_inner(error, "failed to open quic connection");
        })?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|error| {
            let error = quic_error(error);
            log_error_inner(&error, "failed to open quic connection");
            error
        })?;
        let len = u16::try_from(query.len()).map_err(|_| Error::BufferOverflow)?;
        let mut request = Vec::with_capacity(2 + query.len());
        request.extend_from_slice(&len.to_be_bytes());
        request.extend_from_slice(&query);
        send.write_all(&request).await.map_err(|error| {
            let error = quic_error(error);
            log_error_inner(&error, "failed to send query");
            error
        })?;
        send.finish().map_err(|error| {
            let error = quic_error(error);
            log_error_inner(&error, "failed to send query");
            error
        })?;
        let mut header = [0; 2];
        recv.read_exact(&mut header).await.map_err(|error| {
            let error = quic_error(error);
            log_error_inner(&error, "failed to read response length");
            error
        })?;
        let len = usize::from(u16::from_be_bytes(header));
        if len > DEFAULT_BUFFER_SIZE {
            return Err(Error::BufferOverflow);
        }
        let mut data = vec![0; len];
        // Go parses any bytes already read on an early FIN, and does not
        // require a FIN after the declared message length.
        match recv.read_exact(&mut data).await {
            Ok(()) => {}
            Err(quinn::ReadExactError::FinishedEarly(n)) if n > 0 => data.truncate(n),
            Err(e) => {
                let error = quic_error(e);
                log_error_inner(&error, "failed to read response length");
                return Err(error);
            }
        }
        parse_response(&data).inspect_err(|error| {
            log_error_inner(error, "failed to handle response");
        })
    }
}

#[async_trait]
impl NameServer for QuicTransport {
    fn name(&self) -> &str {
        &self.name
    }
    fn shutdown(&self) {
        self.shutdown.cancel();
        *self.session.lock().unwrap() = None;
    }
    async fn query_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.query_record(domain, 1)
            .await?
            .into_result()
            .map(|v| v.0)
    }
    async fn query_record(&self, domain: &str, qtype: u16) -> Result<IPRecord> {
        self.query_batch_record(
            domain,
            qtype,
            &QueryBatch::new(Instant::now() + QUERY_TIMEOUT),
        )
        .await
    }
    async fn query_batch_record(
        &self,
        domain: &str,
        qtype: u16,
        batch: &QueryBatch,
    ) -> Result<IPRecord> {
        batch.log_once("querying", || {
            log_info_fmt(format_args!(
                "{} querying: {}",
                self.name,
                super::dnscommon::fqdn(domain)
            ))
        });
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => Err(Error::Closed),
            result = timeout_at(batch.deadline,self.exchange(domain,qtype,batch)) => result.map_err(|_| Error::Timeout)?,
        }
    }
}
