use crate::app::dns::dnscommon::{build_query, parse_response};
use crate::common::errors::{Error, Result, combine};
use crate::features::dns::client::{DEFAULT_TTL, DnsClient, IPOption};
use crate::features::feature::{Feature, TYPE_DNS_CLIENT};
use crate::transport::internet::{
    dns_skip,
    system_dialer::{DialerController, canonical_addr, controlled_socket},
};
use async_trait::async_trait;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Default, Clone, Debug)]
pub struct LocalDnsClient;

impl LocalDnsClient {
    pub fn new() -> Self {
        Self
    }
}

impl Feature for LocalDnsClient {
    fn feature_type(&self) -> &'static str {
        TYPE_DNS_CLIENT
    }
}

#[async_trait]
impl DnsClient for LocalDnsClient {
    async fn lookup_ip_with_option(
        &self,
        domain: &str,
        option: IPOption,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let controllers = crate::transport::internet::system_dialer::dialer_controllers();
        let ips = if let Ok(ip) = domain.parse::<IpAddr>() {
            vec![ip]
        } else if controllers.is_empty() {
            tokio::net::lookup_host((domain, 0))
                .await?
                .map(|addr| addr.ip())
                .collect()
        } else {
            ControlledResolver::new(controllers)
                .lookup(domain, None)
                .await?
        };
        select_addresses(ips, option)
    }
}

pub(super) fn select_addresses(ips: Vec<IpAddr>, option: IPOption) -> Result<(Vec<IpAddr>, u32)> {
    let mut ips: Vec<_> = ips
        .into_iter()
        .map(|ip| ip.to_canonical())
        .filter(|ip| {
            if ip.is_ipv4() {
                option.ipv4_enable
            } else {
                option.ipv6_enable
            }
        })
        .collect();
    if ips.is_empty() {
        return Err(Error::DnsEmptyResponse);
    }
    super::address_selection::order(&mut ips);
    Ok((ips, DEFAULT_TTL))
}

/// One upstream DNS endpoint for the controller-aware resolver.
#[derive(Clone, Debug)]
pub(super) struct NameServerConfig {
    pub addr: SocketAddr,
    pub protocol: Protocol,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(any(not(test), windows), allow(dead_code))]
pub(super) enum Protocol {
    Udp,
    Tcp,
    /// DNS over TLS (RFC 7858), server name for SNI/verification.
    Tls(String),
    /// DNS over HTTPS (RFC 8484), server name and request path.
    Https(String, String),
}

impl NameServerConfig {
    #[cfg_attr(any(not(test), windows), allow(dead_code))]
    pub(super) fn tls(addr: SocketAddr, server_name: &str) -> Self {
        Self {
            addr,
            protocol: Protocol::Tls(server_name.to_owned()),
        }
    }

    #[cfg_attr(any(not(test), windows), allow(dead_code))]
    pub(super) fn https(addr: SocketAddr, server_name: &str, path: &str) -> Self {
        Self {
            addr,
            protocol: Protocol::Https(server_name.to_owned(), path.to_owned()),
        }
    }

    pub(super) fn udp_and_tcp(ip: IpAddr, port: u16) -> Vec<Self> {
        [Protocol::Udp, Protocol::Tcp]
            .into_iter()
            .map(|protocol| Self {
                addr: SocketAddr::new(ip, port),
                protocol,
            })
            .collect()
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct ResolverConfig {
    pub servers: Vec<NameServerConfig>,
    pub search: Vec<String>,
    pub ndots: usize,
}

impl ResolverConfig {
    #[cfg_attr(any(not(test), windows), allow(dead_code))]
    pub(super) fn from_name_servers(servers: Vec<NameServerConfig>) -> Self {
        Self {
            servers,
            search: Vec::new(),
            ndots: 1,
        }
    }

    /// System resolver configuration: /etc/resolv.conf on Unix-like
    /// systems, adapter DNS servers on Windows. Each nameserver is
    /// queried over UDP with TCP fallback on truncation, like
    /// net.Resolver with a custom Dial.
    pub(super) fn system() -> io::Result<Self> {
        #[cfg(windows)]
        {
            let servers = xray_rs_windows_dns::dns_servers()
                .into_iter()
                .flat_map(|ip| NameServerConfig::udp_and_tcp(ip, 53))
                .collect::<Vec<_>>();
            if servers.is_empty() {
                return Err(io::Error::other("no system DNS servers"));
            }
            Ok(Self::from_name_servers(servers))
        }
        #[cfg(not(windows))]
        {
            let text = std::fs::read_to_string("/etc/resolv.conf")?;
            Self::parse_resolv_conf(&text)
        }
    }

    #[cfg(not(windows))]
    fn parse_resolv_conf(text: &str) -> io::Result<Self> {
        let mut config = Self {
            ndots: 1,
            ..Self::default()
        };
        for line in text.lines() {
            let line = line.split(['#', ';']).next().unwrap_or("").trim();
            let mut fields = line.split_whitespace();
            match fields.next() {
                Some("nameserver") => {
                    if let Some(ip) = fields.next().and_then(|value| {
                        value
                            .split('%')
                            .next()
                            .and_then(|value| value.parse::<IpAddr>().ok())
                    }) {
                        config.servers.extend(NameServerConfig::udp_and_tcp(ip, 53));
                    }
                }
                Some("search") => {
                    config.search = fields.map(str::to_owned).collect();
                }
                Some("domain") => {
                    if config.search.is_empty() {
                        config.search = fields.map(str::to_owned).collect();
                    }
                }
                Some("options") => {
                    for option in fields {
                        if let Some(value) = option.strip_prefix("ndots:") {
                            config.ndots = value.parse().unwrap_or(1).min(15);
                        }
                    }
                }
                _ => {}
            }
        }
        if config.servers.is_empty() {
            return Err(io::Error::other("no nameserver in /etc/resolv.conf"));
        }
        Ok(config)
    }

    fn candidates(&self, domain: &str) -> Vec<String> {
        if domain.ends_with('.') || self.search.is_empty() {
            return vec![domain.to_owned()];
        }
        let expanded: Vec<String> = self
            .search
            .iter()
            .map(|suffix| format!("{domain}.{suffix}"))
            .collect();
        if domain.matches('.').count() >= self.ndots {
            let mut candidates = vec![domain.to_owned()];
            candidates.extend(expanded);
            candidates
        } else {
            let mut candidates = expanded;
            candidates.push(domain.to_owned());
            candidates
        }
    }
}

/// Only the controller-aware resolver dials the system's DNS endpoints itself.
/// It speaks plain DNS over the project's own wire codec (app/dns/dnscommon)
/// instead of an external resolver crate.
#[derive(Clone)]
pub(super) struct ControlledResolver {
    controllers: Vec<DialerController>,
}

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const ATTEMPTS: usize = 2;

impl ControlledResolver {
    pub(super) fn new(controllers: Vec<DialerController>) -> Self {
        Self { controllers }
    }

    pub(super) async fn lookup(
        self,
        domain: &str,
        config: Option<ResolverConfig>,
    ) -> Result<Vec<IpAddr>> {
        let config = match config {
            Some(config) => config,
            None => ResolverConfig::system()?,
        };
        // Like net.Resolver, ask for both families before applying IPOption.
        let mut last_error = None;
        for candidate in config.candidates(domain) {
            match self.lookup_candidate(&config, &candidate).await {
                Ok(ips) if !ips.is_empty() => return Ok(ips),
                Ok(_) => last_error = Some(Error::DnsEmptyResponse),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or(Error::DnsEmptyResponse))
    }

    async fn lookup_candidate(&self, config: &ResolverConfig, domain: &str) -> Result<Vec<IpAddr>> {
        let mut last_error = None;
        for _ in 0..ATTEMPTS {
            for server in &config.servers {
                // UDP entries get their TCP sibling as truncation fallback
                // inside query(); explicit Tcp entries are only reached
                // when every UDP attempt failed.
                match self.query_both_families(server, domain).await {
                    Ok(ips) => return Ok(ips),
                    Err(error) => last_error = Some(error),
                }
            }
        }
        Err(last_error.unwrap_or(Error::DnsEmptyResponse))
    }

    async fn query_both_families(
        &self,
        server: &NameServerConfig,
        domain: &str,
    ) -> Result<Vec<IpAddr>> {
        let (a, aaaa) = tokio::join!(
            self.query(server, domain, 1),
            self.query(server, domain, 28)
        );
        let mut ips = Vec::new();
        let mut last_error = None;
        for result in [a, aaaa] {
            match result {
                Ok(record) => {
                    if record.rcode != 0 {
                        last_error = Some(Error::DnsRCode(record.rcode.into()));
                    }
                    for ip in record.ips {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                Err(error) => last_error = Some(error),
            }
        }
        if ips.is_empty()
            && let Some(error) = last_error
        {
            return Err(error);
        }
        Ok(ips)
    }

    async fn query(
        &self,
        server: &NameServerConfig,
        domain: &str,
        qtype: u16,
    ) -> Result<crate::app::dns::IPRecord> {
        let id: u16 = rand::random();
        let wire = build_query(domain, qtype, id, None, 0)?;
        let response = tokio::time::timeout(QUERY_TIMEOUT, self.exchange(server, &wire))
            .await
            .map_err(|_| Error::Timeout)??;
        let record = parse_response(&response)?;
        if record.req_id != id {
            return Err(Error::Protocol("DNS response id mismatch".into()));
        }
        if record.truncated && server.protocol == Protocol::Udp {
            let tcp = NameServerConfig {
                addr: server.addr,
                protocol: Protocol::Tcp,
            };
            return Box::pin(self.query(&tcp, domain, qtype)).await;
        }
        Ok(record)
    }

    async fn exchange(&self, server: &NameServerConfig, wire: &[u8]) -> Result<Vec<u8>> {
        match &server.protocol {
            Protocol::Udp => {
                let local = if server.addr.is_ipv4() {
                    SocketAddr::from(([0; 4], 0))
                } else {
                    SocketAddr::from(([0; 16], 0))
                };
                let socket = self.bind_udp(local, server.addr).await?;
                socket.connect(server.addr).await?;
                socket.send(wire).await?;
                let mut buffer = vec![0; 4096];
                loop {
                    let length = socket.recv(&mut buffer).await?;
                    // Ignore stray datagrams that are not our response.
                    if length >= 12 && buffer[2] & 0x80 != 0 {
                        buffer.truncate(length);
                        return Ok(buffer);
                    }
                }
            }
            Protocol::Tcp => {
                let mut stream = self.connect_tcp(server.addr, None, None).await?;
                write_framed(&mut stream, wire).await?;
                read_framed(&mut stream).await
            }
            Protocol::Tls(server_name) => {
                let mut stream = self.tls_connect(server, server_name, b"dot").await?;
                write_framed(&mut stream, wire).await?;
                read_framed(&mut stream).await
            }
            Protocol::Https(server_name, path) => {
                let mut stream = self.tls_connect(server, server_name, b"http/1.1").await?;
                let request = format!(
                    "POST {path} HTTP/1.1\r\nhost: {server_name}\r\ncontent-type: application/dns-message\r\naccept: application/dns-message\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    wire.len()
                );
                stream.write_all(request.as_bytes()).await?;
                stream.write_all(wire).await?;
                read_http_response(&mut stream).await
            }
        }
    }

    async fn tls_connect(
        &self,
        server: &NameServerConfig,
        server_name: &str,
        alpn: &[u8],
    ) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = rustls::pki_types::ServerName::try_from(server_name.to_owned())
            .map_err(io::Error::other)?;
        let stream = self.connect_tcp(server.addr, None, None).await?;
        Ok(connector.connect(name, stream).await?)
    }

    fn socket(&self, server: SocketAddr, tcp: bool) -> io::Result<socket2::Socket> {
        if dns_skip::is_skipped(server) {
            return Err(io::Error::other(format!(
                "features/dns/localdns: skipped DNS server {server}"
            )));
        }
        let (socket, network) = controlled_socket(server, tcp)?;
        let address = server.to_string();
        let errors = self
            .controllers
            .iter()
            .map(|ctl| ctl(network, &address, &socket).err())
            .collect();
        if let Some(error) = combine(errors) {
            crate::common::errors::log_info_inner(&error, "failed to apply external controller");
            return Err(io::Error::other(error));
        }
        Ok(socket)
    }

    pub(super) async fn connect_tcp(
        &self,
        server: SocketAddr,
        bind: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> io::Result<tokio::net::TcpStream> {
        let server = canonical_addr(server);
        let socket = self.socket(server, true)?;
        if let Some(local) = bind {
            socket.bind(&local_addr(local, server).into())?;
        }
        socket.set_tcp_nodelay(true)?;
        let socket = tokio::net::TcpSocket::from_std_stream(socket.into());
        let timeout = timeout.unwrap_or(DIAL_TIMEOUT).min(DIAL_TIMEOUT);
        tokio::time::timeout(timeout, socket.connect(server)).await?
    }

    pub(super) async fn bind_udp(
        &self,
        local: SocketAddr,
        server: SocketAddr,
    ) -> io::Result<tokio::net::UdpSocket> {
        let server = canonical_addr(server);
        let socket = self.socket(server, false)?;
        socket.bind(&local_addr(local, server).into())?;
        tokio::net::UdpSocket::from_std(socket.into())
    }
}

async fn write_framed<S: AsyncWriteExt + Unpin>(stream: &mut S, wire: &[u8]) -> Result<()> {
    stream.write_all(&(wire.len() as u16).to_be_bytes()).await?;
    stream.write_all(wire).await?;
    Ok(())
}

async fn read_framed<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let length = usize::from(stream.read_u16().await?);
    let mut buffer = vec![0; length];
    stream.read_exact(&mut buffer).await?;
    Ok(buffer)
}

async fn read_http_response<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    let mut chunk = [0; 4096];
    let header_end = loop {
        if let Some(position) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        let length = stream.read(&mut chunk).await?;
        if length == 0 {
            return Err(Error::Protocol("DoH response closed early".into()));
        }
        raw.extend_from_slice(&chunk[..length]);
        if raw.len() > 64 * 1024 {
            return Err(Error::Protocol("DoH response header too large".into()));
        }
    };
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_lowercase();
    if !headers.starts_with("http/1.1 200") && !headers.starts_with("http/1.0 200") {
        return Err(Error::Protocol(format!(
            "DoH status: {}",
            headers.lines().next().unwrap_or("")
        )));
    }
    let mut body = raw.split_off(header_end);
    if headers.contains("transfer-encoding: chunked") {
        loop {
            if let Some(decoded) = decode_chunked(&body) {
                return Ok(decoded);
            }
            let length = stream.read(&mut chunk).await?;
            if length == 0 {
                return Err(Error::Protocol("DoH chunked body truncated".into()));
            }
            body.extend_from_slice(&chunk[..length]);
        }
    }
    let content_length = headers
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok());
    if let Some(length) = content_length {
        while body.len() < length {
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(length);
    } else {
        loop {
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
    }
    Ok(body)
}

fn decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.windows(2).position(|window| window == b"\r\n")?;
        let size =
            usize::from_str_radix(std::str::from_utf8(&rest[..line_end]).ok()?.trim(), 16).ok()?;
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

const DIAL_TIMEOUT: Duration = Duration::from_secs(16);
fn local_addr(local: SocketAddr, server: SocketAddr) -> SocketAddr {
    if server.is_ipv4() && local.ip().is_unspecified() {
        SocketAddr::from(([0; 4], local.port()))
    } else {
        canonical_addr(local)
    }
}

#[cfg(all(test, not(windows)))]
mod resolv_conf_test {
    use super::{NameServerConfig, Protocol, ResolverConfig};

    #[test]
    fn parses_nameservers_search_and_ndots() {
        let config = ResolverConfig::parse_resolv_conf(
            "# comment\nnameserver 1.1.1.1\nnameserver 2001:db8::53 ; v6\nsearch corp.example example\n options ndots:2\n",
        )
        .unwrap();
        assert_eq!(config.servers.len(), 4);
        assert_eq!(config.ndots, 2);
        assert_eq!(
            config.candidates("host"),
            ["host.corp.example", "host.example", "host"]
        );
        assert_eq!(config.candidates("a.b.c")[0], "a.b.c");
        assert_eq!(config.candidates("a.b.c."), ["a.b.c."]);
    }

    #[test]
    fn dot_and_doh_configs_and_chunked_decode() {
        let addr = "1.1.1.1:853".parse().unwrap();
        assert_eq!(
            NameServerConfig::tls(addr, "cloudflare-dns.com").protocol,
            Protocol::Tls("cloudflare-dns.com".into())
        );
        assert_eq!(
            NameServerConfig::https(addr, "cloudflare-dns.com", "/dns-query").protocol,
            Protocol::Https("cloudflare-dns.com".into(), "/dns-query".into())
        );
        assert_eq!(
            super::decode_chunked(b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"),
            Some(b"Wikipedia".to_vec())
        );
        assert_eq!(super::decode_chunked(b"4\r\nWi"), None);
    }
}
