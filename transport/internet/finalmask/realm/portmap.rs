//! Port of Go `realm/portmap.go`. Go uses libp2p/go-nat, which
//! discovers the gateway via UPnP (SSDP) or NAT-PMP; this
//! implementation speaks both protocols directly. Renewal is the
//! caller's job (typically every Lifetime/2), as in Go.

use crate::common::errors::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const DEFAULT_PORT_MAP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PORT_MAP_LIFETIME: Duration = Duration::from_secs(10 * 60);

const PORT_MAP_DESCRIPTION: &str = "hysteria-realm";

#[derive(Debug, Clone, Copy, Default)]
pub struct PortMapConfig {
    pub timeout: Duration,
    pub lifetime: Duration,
}

impl PortMapConfig {
    fn with_defaults(self) -> Result<Self> {
        let mut c = self;
        if c.timeout.is_zero() {
            c.timeout = DEFAULT_PORT_MAP_TIMEOUT;
        }
        if c.lifetime.is_zero() {
            c.lifetime = DEFAULT_PORT_MAP_LIFETIME;
        }
        Ok(c)
    }
}

enum Gateway {
    NatPmp {
        gateway: Ipv4Addr,
    },
    Upnp {
        control_url: String,
        service_type: String,
    },
}

impl Gateway {
    fn gateway_type(&self) -> &'static str {
        match self {
            Gateway::NatPmp { .. } => "NAT-PMP",
            Gateway::Upnp { .. } => "UPnP",
        }
    }
}

pub struct PortMapper {
    gateway: Gateway,
    internal_port: u16,
    config: PortMapConfig,
    external_addr: Mutex<Option<SocketAddr>>,
}

impl PortMapper {
    /// Discover the local gateway and map `internal_port` for UDP.
    /// Blocks for up to 2x config timeout (discovery + mapping).
    pub async fn new(internal_port: u16, config: PortMapConfig) -> Result<Self> {
        if internal_port == 0 {
            return Err(Error::Message(format!(
                "invalid port mapping config: invalid internal port {internal_port}"
            )));
        }
        let config = config.with_defaults()?;
        let gateway = discover_gateway(config.timeout)
            .await
            .map_err(|e| Error::Message(format!("gateway discovery failed: {e}")))?;
        let mapper = Self {
            gateway,
            internal_port,
            config,
            external_addr: Mutex::new(None),
        };
        mapper.renew().await?;
        Ok(mapper)
    }

    /// (Re-)request the mapping; reports whether the external
    /// address changed.
    pub async fn renew(&self) -> Result<bool> {
        let lifetime_secs = self.config.lifetime.as_secs().min(u32::MAX as u64) as u32;
        let (external_port, external_ip) = match &self.gateway {
            Gateway::NatPmp { gateway } => natpmp_map(
                *gateway,
                self.internal_port,
                lifetime_secs,
                self.config.timeout,
            )
            .await
            .map_err(|e| Error::Message(format!("add port mapping failed: {e}")))?,
            Gateway::Upnp {
                control_url,
                service_type,
            } => {
                let local_ip = local_ipv4().await?;
                upnp_add_mapping(
                    control_url,
                    service_type,
                    self.internal_port,
                    local_ip,
                    lifetime_secs,
                    self.config.timeout,
                )
                .await
                .map_err(|e| Error::Message(format!("add port mapping failed: {e}")))?;
                let ip = upnp_external_ip(control_url, service_type, self.config.timeout)
                    .await
                    .map_err(|e| Error::Message(format!("get external address failed: {e}")))?;
                (self.internal_port, ip)
            }
        };
        if external_ip.is_unspecified() || external_ip.is_loopback() {
            return Err(Error::Message(format!(
                "gateway returned unusable external address: {external_ip}"
            )));
        }
        let addr = SocketAddr::new(IpAddr::V4(external_ip), external_port);
        let mut guard = self.external_addr.lock().unwrap();
        let changed = *guard != Some(addr);
        *guard = Some(addr);
        Ok(changed)
    }

    pub fn external_addr(&self) -> Option<SocketAddr> {
        *self.external_addr.lock().unwrap()
    }

    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    pub fn lifetime(&self) -> Duration {
        self.config.lifetime
    }

    pub fn gateway_type(&self) -> &'static str {
        self.gateway.gateway_type()
    }

    /// Remove the mapping. Best-effort.
    pub async fn close(&self) -> Result<()> {
        match &self.gateway {
            Gateway::NatPmp { gateway } => {
                natpmp_map(*gateway, self.internal_port, 0, self.config.timeout)
                    .await
                    .map(|_| ())
            }
            Gateway::Upnp {
                control_url,
                service_type,
            } => {
                upnp_delete_mapping(
                    control_url,
                    service_type,
                    self.internal_port,
                    self.config.timeout,
                )
                .await
            }
        }
    }
}

async fn discover_gateway(timeout: Duration) -> Result<Gateway> {
    // NAT-PMP first (cheap unicast to the default gateway), then
    // UPnP SSDP multicast, mirroring go-nat's combined discovery.
    if let Some(gw) = default_gateway_ipv4() {
        if natpmp_external_address(gw, timeout.min(Duration::from_secs(2)))
            .await
            .is_ok()
        {
            return Ok(Gateway::NatPmp { gateway: gw });
        }
    }
    upnp_discover(timeout).await
}

fn default_gateway_ipv4() -> Option<Ipv4Addr> {
    // Linux /proc/net/route: default route gateway, little-endian hex.
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in routes.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() > 2 && fields[1] == "00000000" {
            let gw = u32::from_str_radix(fields[2], 16).ok()?;
            if gw != 0 {
                return Some(Ipv4Addr::from(gw.to_le_bytes()));
            }
        }
    }
    None
}

async fn local_ipv4() -> Result<Ipv4Addr> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(io_err)?;
    socket.connect("8.8.8.8:80").await.map_err(io_err)?;
    match socket.local_addr().map_err(io_err)?.ip() {
        IpAddr::V4(ip) => Ok(ip),
        _ => Err(Error::Message("no local IPv4 address".into())),
    }
}

fn io_err(e: std::io::Error) -> Error {
    Error::Message(e.to_string())
}

// ---- NAT-PMP (RFC 6886) ----

async fn natpmp_request(gateway: Ipv4Addr, request: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(io_err)?;
    socket
        .connect(SocketAddr::new(IpAddr::V4(gateway), 5351))
        .await
        .map_err(io_err)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = Duration::from_millis(250);
    loop {
        socket.send(request).await.map_err(io_err)?;
        let mut buf = [0u8; 64];
        match tokio::time::timeout(delay, socket.recv(&mut buf)).await {
            Ok(Ok(n)) => return Ok(buf[..n].to_vec()),
            Ok(Err(e)) => return Err(io_err(e)),
            Err(_) => {
                if tokio::time::Instant::now() + delay > deadline {
                    return Err(Error::Message("NAT-PMP request timed out".into()));
                }
                delay *= 2;
            }
        }
    }
}

async fn natpmp_external_address(gateway: Ipv4Addr, timeout: Duration) -> Result<Ipv4Addr> {
    let resp = natpmp_request(gateway, &[0, 0], timeout).await?;
    if resp.len() < 12 || resp[0] != 0 || resp[1] != 128 {
        return Err(Error::Message("invalid NAT-PMP response".into()));
    }
    let result = u16::from_be_bytes([resp[2], resp[3]]);
    if result != 0 {
        return Err(Error::Message(format!("NAT-PMP error {result}")));
    }
    Ok(Ipv4Addr::new(resp[8], resp[9], resp[10], resp[11]))
}

async fn natpmp_map(
    gateway: Ipv4Addr,
    internal_port: u16,
    lifetime_secs: u32,
    timeout: Duration,
) -> Result<(u16, Ipv4Addr)> {
    // Opcode 1 = map UDP. Suggested external port = internal.
    let mut req = Vec::with_capacity(12);
    req.push(0);
    req.push(1);
    req.extend_from_slice(&0u16.to_be_bytes());
    req.extend_from_slice(&internal_port.to_be_bytes());
    req.extend_from_slice(&internal_port.to_be_bytes());
    req.extend_from_slice(&lifetime_secs.to_be_bytes());
    let resp = natpmp_request(gateway, &req, timeout).await?;
    if resp.len() < 16 || resp[0] != 0 || resp[1] != 129 {
        return Err(Error::Message("invalid NAT-PMP mapping response".into()));
    }
    let result = u16::from_be_bytes([resp[2], resp[3]]);
    if result != 0 {
        return Err(Error::Message(format!("NAT-PMP error {result}")));
    }
    let external_port = u16::from_be_bytes([resp[10], resp[11]]);
    let ip = natpmp_external_address(gateway, timeout).await?;
    Ok((external_port, ip))
}

// ---- UPnP IGD (SSDP + SOAP) ----

async fn upnp_discover(timeout: Duration) -> Result<Gateway> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(io_err)?;
    let search = "M-SEARCH * HTTP/1.1\r\n\
        HOST: 239.255.255.250:1900\r\n\
        MAN: \"ssdp:discover\"\r\n\
        MX: 2\r\n\
        ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    socket
        .send_to(search.as_bytes(), "239.255.255.250:1900")
        .await
        .map_err(io_err)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(Error::Message("no UPnP gateway found".into()));
        }
        let (n, _) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
            .await
            .map_err(|_| Error::Message("no UPnP gateway found".into()))?
            .map_err(io_err)?;
        let text = String::from_utf8_lossy(&buf[..n]);
        let Some(location) = header_value(&text, "location") else {
            continue;
        };
        if let Ok(gateway) = upnp_fetch_description(&location, timeout).await {
            return Ok(gateway);
        }
    }
}

fn header_value<'a>(text: &'a str, name: &str) -> Option<String> {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

async fn upnp_fetch_description(location: &str, timeout: Duration) -> Result<Gateway> {
    let body = http_get(location, timeout).await?;
    // Find WANIPConnection / WANPPPConnection service control URL.
    for service_type in [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
    ] {
        if let Some(pos) = body.find(service_type) {
            if let Some(control) = xml_tag_after(&body[pos..], "controlURL") {
                let control_url = resolve_url(location, &control);
                return Ok(Gateway::Upnp {
                    control_url,
                    service_type: service_type.to_string(),
                });
            }
        }
    }
    Err(Error::Message(
        "no WAN connection service in UPnP description".into(),
    ))
}

fn xml_tag_after(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    Some(text[start..end].trim().to_string())
}

fn resolve_url(base: &str, rel: &str) -> String {
    if rel.starts_with("http://") || rel.starts_with("https://") {
        return rel.to_string();
    }
    let Some(scheme_end) = base.find("://") else {
        return rel.to_string();
    };
    let after = &base[scheme_end + 3..];
    let authority = after.split('/').next().unwrap_or("");
    if let Some(stripped) = rel.strip_prefix('/') {
        format!("{}://{}/{}", &base[..scheme_end], authority, stripped)
    } else {
        let dir = base.rsplit_once('/').map(|(d, _)| d).unwrap_or(base);
        format!("{dir}/{rel}")
    }
}

async fn http_get(url: &str, timeout: Duration) -> Result<String> {
    let (host, port, path) = parse_http_url(url)?;
    let mut stream = tokio::time::timeout(
        timeout,
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| Error::Message("UPnP description fetch timed out".into()))?
    .map_err(io_err)?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.map_err(io_err)?;
    let mut resp = Vec::new();
    tokio::time::timeout(timeout, stream.read_to_end(&mut resp))
        .await
        .map_err(|_| Error::Message("UPnP description fetch timed out".into()))?
        .map_err(io_err)?;
    let text = String::from_utf8_lossy(&resp).into_owned();
    Ok(text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or(text))
}

fn parse_http_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| Error::Message(format!("unsupported UPnP URL {url}")))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(80)),
        None => (authority.to_string(), 80),
    };
    Ok((host, port, path))
}

async fn upnp_soap(
    control_url: &str,
    service_type: &str,
    action: &str,
    args: &str,
    timeout: Duration,
) -> Result<String> {
    let (host, port, path) = parse_http_url(control_url)?;
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{action} xmlns:u=\"{service_type}\">{args}</u:{action}>\
         </s:Body></s:Envelope>"
    );
    let mut stream = tokio::time::timeout(
        timeout,
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| Error::Message("UPnP SOAP timed out".into()))?
    .map_err(io_err)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{service_type}#{action}\"\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.map_err(io_err)?;
    let mut resp = Vec::new();
    tokio::time::timeout(timeout, stream.read_to_end(&mut resp))
        .await
        .map_err(|_| Error::Message("UPnP SOAP timed out".into()))?
        .map_err(io_err)?;
    let text = String::from_utf8_lossy(&resp).into_owned();
    if text.contains("UPnPError") || text.contains("<s:Fault>") {
        let code = xml_tag_after(&text, "errorCode").unwrap_or_default();
        let desc = xml_tag_after(&text, "errorDescription").unwrap_or_default();
        return Err(Error::Message(format!("UPnP error {code}: {desc}")));
    }
    Ok(text)
}

async fn upnp_add_mapping(
    control_url: &str,
    service_type: &str,
    port: u16,
    local_ip: Ipv4Addr,
    lifetime_secs: u32,
    timeout: Duration,
) -> Result<()> {
    let args = format!(
        "<NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         <NewInternalPort>{port}</NewInternalPort>\
         <NewInternalClient>{local_ip}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>{PORT_MAP_DESCRIPTION}</NewPortMappingDescription>\
         <NewLeaseDuration>{lifetime_secs}</NewLeaseDuration>"
    );
    upnp_soap(control_url, service_type, "AddPortMapping", &args, timeout)
        .await
        .map(|_| ())
}

async fn upnp_delete_mapping(
    control_url: &str,
    service_type: &str,
    port: u16,
    timeout: Duration,
) -> Result<()> {
    let args = format!(
        "<NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>"
    );
    upnp_soap(
        control_url,
        service_type,
        "DeletePortMapping",
        &args,
        timeout,
    )
    .await
    .map(|_| ())
}

async fn upnp_external_ip(
    control_url: &str,
    service_type: &str,
    timeout: Duration,
) -> Result<Ipv4Addr> {
    let text = upnp_soap(
        control_url,
        service_type,
        "GetExternalIPAddress",
        "",
        timeout,
    )
    .await?;
    let ip = xml_tag_after(&text, "NewExternalIPAddress")
        .ok_or_else(|| Error::Message("UPnP external IP not in response".into()))?;
    ip.parse()
        .map_err(|_| Error::Message(format!("invalid UPnP external IP {ip}")))
}

/// Go `portMapLoop`: renew every Lifetime/2 until cancelled, then
/// remove the mapping.
pub async fn port_map_loop(
    mut cancel: tokio::sync::watch::Receiver<bool>,
    mapper: std::sync::Arc<PortMapper>,
) {
    let mut interval = mapper.lifetime() / 2;
    if interval.is_zero() {
        interval = Duration::from_secs(60);
    }
    let mut ticker = tokio::time::interval(interval);
    ticker.tick().await;
    let mut failing = false;
    loop {
        tokio::select! {
            _ = cancel.changed() => break,
            _ = ticker.tick() => {
                match mapper.renew().await {
                    Ok(changed) => {
                        crate::common::errors::log_debug(format!(
                            "[realm] [port mapping] [{}] external {:?}, changed {}",
                            mapper.internal_port(),
                            mapper.external_addr(),
                            changed
                        ));
                        if failing {
                            crate::common::errors::log_error(format!(
                                "[realm] [port mapping] [{}] recovered",
                                mapper.internal_port()
                            ));
                            failing = false;
                        }
                    }
                    Err(_) => {
                        if *cancel.borrow() {
                            break;
                        }
                        if !failing {
                            crate::common::errors::log_error(format!(
                                "[realm] [port mapping] [{}] renewal failed",
                                mapper.internal_port()
                            ));
                            failing = true;
                        }
                    }
                }
            }
        }
    }
    let err = mapper.close().await;
    crate::common::errors::log_debug(format!(
        "[realm] [port mapping] [{}] removed with {:?}",
        mapper.internal_port(),
        err
    ));
}
