//! MASQUE transport dialer, mirroring Go
//! `transport/internet/masque/dialer.go`: QUIC + HTTP/3 by default,
//! HTTP/2 when ALPN asks for h2 without h3, WARP client identity,
//! address assignment, and the tunnel [`Conn`].

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::config_pb::Config;
use super::conn::{Conn, HttpConn, QuicHttpConn};
use super::connectip::capsule::AssignedAddress;
use super::connectip::{self, Prefix};
use super::http2::Http2ClientConn;
use super::warp::use_warp;
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Destination};
use crate::transport::internet::config_pb::QuicParams;
use crate::transport::internet::finalmask::FinalMask;
use crate::transport::internet::finalmask::finalmask::{quinn_socket, system_dial_udp};
use crate::transport::internet::hysteria::congestion::utils::{
    CongestionHandle, effective_params, masque_choice,
};
use crate::transport::internet::tls::TlsClient;

pub const MIN_PACKET_SIZE: usize = 1280;
pub const INITIAL_PACKET_SIZE: u16 = 1350;
const CHROME_H2_KEEP_ALIVE: Duration = Duration::from_secs(45);
const QUICGO_H3_KEEP_ALIVE: Duration = Duration::from_secs(10);

/// Dial inputs, mirroring Go's `MemoryStreamConfig` slice the
/// dialer reads: protocol settings, TLS config + server name, and
/// the configured ALPN list (`tlsSettings.alpn`).
pub struct DialSettings {
    pub config: Config,
    pub tls: Option<Arc<TlsClient>>,
    pub server_name: String,
    pub alpn: Vec<String>,
    pub quic_params: Option<QuicParams>,
    pub finalmask: Option<Arc<FinalMask>>,
}

/// Resolved MASQUE QUIC values, Go masque dialer/hub
/// quic.Config construction (increment 237). Masque is native
/// (no ChromeParrot), so caller quicParams land on the wire;
/// zero windows fall to quic-go populateConfig defaults
/// (stream 2,097,152 / conn 3,145,728, same as splithttp —
/// the 8/20 MiB fill is hysteria-only). Max windows have no
/// quinn equivalent (quinn grows receive windows itself).
#[derive(Debug, PartialEq)]
pub(crate) struct MasqueQuicValues {
    pub stream_window: u64,
    pub conn_window: u64,
    pub idle_secs: u64,
    pub keep_alive: Option<Duration>,
    pub bidi_streams: u64,
    pub uni_streams: u64,
}

fn nonzero(value: u64, default: u64) -> u64 {
    if value == 0 { default } else { value }
}

pub(crate) fn client_values(params: &QuicParams, config: &Config) -> MasqueQuicValues {
    // Go dialer.go: MaxIdleTimeout 0 -> 30s; KeepAlivePeriod
    // quicParams wins over xmux HKeepAlivePeriod, both zero ->
    // QuicgoH3KeepAlivePeriod 10s, xmux negative disables;
    // MaxIncomingStreams -1 (no server-initiated bidi, uni
    // stays at the quic-go default 100 for H3 control/QPACK).
    let keep_alive = if params.keep_alive_period > 0 {
        Some(Duration::from_secs(params.keep_alive_period as u64))
    } else if params.keep_alive_period < 0 {
        None
    } else {
        config.keep_alive_period().resolve(QUICGO_H3_KEEP_ALIVE)
    };
    MasqueQuicValues {
        stream_window: nonzero(params.init_stream_receive_window, 2_097_152),
        conn_window: nonzero(params.init_conn_receive_window, 3_145_728),
        idle_secs: nonzero(params.max_idle_timeout.max(0) as u64, 30),
        keep_alive,
        bidi_streams: 0,
        uni_streams: 100,
    }
}

pub(crate) fn server_values(params: &QuicParams) -> MasqueQuicValues {
    // Go hub.go listenHTTP3: MaxIdleTimeout 0 -> 30s,
    // keepalive purely from quicParams (0 -> none),
    // MaxIncomingStreams as configured (0 -> quic-go
    // default 100 bidi/uni).
    MasqueQuicValues {
        stream_window: nonzero(params.init_stream_receive_window, 2_097_152),
        conn_window: nonzero(params.init_conn_receive_window, 3_145_728),
        idle_secs: nonzero(params.max_idle_timeout.max(0) as u64, 30),
        keep_alive: (params.keep_alive_period > 0)
            .then(|| Duration::from_secs(params.keep_alive_period as u64)),
        bidi_streams: nonzero(params.max_incoming_streams.max(0) as u64, 100),
        uni_streams: 100,
    }
}

pub(crate) fn transport_from_values(
    params: &QuicParams,
    values: &MasqueQuicValues,
    handle: &CongestionHandle,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window((values.stream_window.min(u32::MAX as u64) as u32).into());
    transport.receive_window((values.conn_window.min(u32::MAX as u64) as u32).into());
    transport.max_idle_timeout(
        Duration::from_secs(values.idle_secs)
            .try_into()
            .ok()
            .map(Some)
            .unwrap_or(None),
    );
    transport.keep_alive_interval(values.keep_alive);
    transport.max_concurrent_bidi_streams((values.bidi_streams.min(u32::MAX as u64) as u32).into());
    transport.max_concurrent_uni_streams((values.uni_streams.min(u32::MAX as u64) as u32).into());
    if params.disable_path_mtu_discovery
        || !cfg!(any(
            target_os = "linux",
            target_os = "windows",
            target_os = "macos"
        ))
    {
        transport.mtu_discovery_config(None);
    }
    // Go EnableDatagrams: quic-go advertises
    // max_datagram_frame_size 16383 (probe-verified) while
    // queueing far more; a 16 KiB receive buffer drops
    // CONNECT-IP datagrams under BBR pacing and stalls the
    // tunnel, so buffer 1 MiB and override the advertised
    // frame size (vendor quinn-proto patch, increment 237).
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.max_datagram_frame_size(Some(16383));
    transport.initial_mtu(INITIAL_PACKET_SIZE);
    transport.enable_segmentation_offload(!params.disable_gso);
    transport.congestion_controller_factory(handle.factory());
    transport
}

/// Go quic-go endpoint: max_udp_payload_size TP 1452
/// (1500 MTU minus IPv6+UDP headers; quinn default 1472).
pub(crate) fn endpoint_config() -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    let _ = config.max_udp_payload_size(1452);
    config
}

fn client_endpoint(bind: SocketAddr) -> Result<quinn::Endpoint> {
    let socket = std::net::UdpSocket::bind(bind)
        .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        crate::transport::internet::system_dialer::protect_outbound_socket(socket.as_raw_fd())?;
    }
    let runtime =
        quinn::default_runtime().ok_or_else(|| Error::Message("no async runtime found".into()))?;
    quinn::Endpoint::new(endpoint_config(), None, socket, runtime)
        .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))
}

/// Go `usesHTTP2`.
pub fn uses_http2(alpn: &[String]) -> bool {
    alpn.iter().any(|p| p == "h2") && !alpn.iter().any(|p| p == "h3")
}

async fn resolve(dest: &Destination) -> Result<SocketAddr> {
    match &dest.address {
        Address::Ipv4(ip) => Ok(SocketAddr::new(IpAddr::V4(*ip), dest.port)),
        Address::Ipv6(ip) => Ok(SocketAddr::new(IpAddr::V6(*ip), dest.port)),
        Address::Domain(domain) => {
            let addrs =
                crate::transport::internet::dialer::lookup_for_ip(domain, dest.port).await?;
            addrs.into_iter().next().ok_or_else(|| {
                Error::Message(format!("failed to dial to dest > no address for {domain}"))
            })
        }
    }
}

/// Go `masque.Dial`.
pub async fn dial(dest: &Destination, settings: &DialSettings) -> Result<Arc<Conn>> {
    let Some(tls) = &settings.tls else {
        return Err(Error::Message("tls config is nil".into()));
    };
    if uses_http2(&settings.alpn) {
        return dial_http2(dest, settings, tls).await;
    }
    dial_http3(dest, settings, tls).await
}

fn server_name_of(dest: &Destination, settings: &DialSettings) -> String {
    if settings.server_name.is_empty() {
        match &dest.address {
            Address::Domain(domain) => domain.clone(),
            Address::Ipv4(ip) => ip.to_string(),
            Address::Ipv6(ip) => ip.to_string(),
        }
    } else {
        settings.server_name.clone()
    }
}

async fn client_tls_config(
    settings: &DialSettings,
    tls: &TlsClient,
    alpn: &[u8],
    server_name: &str,
) -> Result<rustls::ClientConfig> {
    // Go GetTLSConfig applies ECH on both the H3 and H2 paths.
    let mut config = tls
        .dial_client_config(server_name, alpn == b"h3", false)
        .await?;
    config.alpn_protocols = vec![alpn.to_vec()];
    // QUIC requires TLS 1.3; the HTTP/2 path keeps configured
    // versions like Go.
    use_warp(&settings.config, tls.allow_insecure(), &mut config)?;
    Ok(config)
}

async fn dial_http3(
    dest: &Destination,
    settings: &DialSettings,
    tls: &TlsClient,
) -> Result<Arc<Conn>> {
    let remote = resolve(dest).await?;
    let server_name = server_name_of(dest, settings);
    let mut tls_config = client_tls_config(settings, tls, b"h3", &server_name).await?;
    tls_config.enable_early_data = false;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| Error::Message(e.to_string()))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    // Go dialer.go: quicParams nil -> BbrProfile standard;
    // native QUIC (no ChromeParrot), disableChromeParrot has
    // no effect here exactly like Go.
    let params = effective_params(settings.quic_params.as_ref());
    let handle = CongestionHandle::new();
    let transport =
        transport_from_values(&params, &client_values(&params, &settings.config), &handle);
    client_config.transport_config(Arc::new(transport));

    // Go QUIC dialers go through DialSystem: bind the
    // sendThrough gateway when one is installed.
    let bind = crate::transport::internet::system_dialer::gateway_bind_addr(remote);
    // Go dialer.go: finalMask.DialUDP packet conn under quic-go.
    let mut endpoint = match settings.finalmask.as_ref().filter(|mask| mask.has_udp()) {
        Some(mask) => {
            let conn = mask.dial_udp(remote, system_dial_udp()).await?;
            let runtime = quinn::default_runtime()
                .ok_or_else(|| Error::Message("no async runtime found".into()))?;
            quinn::Endpoint::new_with_abstract_socket(
                endpoint_config(),
                None,
                quinn_socket(conn, bind),
                runtime,
            )
            .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?
        }
        None => client_endpoint(bind)?,
    };
    endpoint.set_default_client_config(client_config);
    let quic_conn = endpoint
        .connect(remote, &server_name)
        .map_err(|e| Error::Message(e.to_string()))?
        .await
        .map_err(|e| Error::Message(e.to_string()))?;

    // Go congestion switch runs after Dial: unknown
    // congestion closes with H3_NO_ERROR and errors, so the
    // handshake is observable on the wire first.
    match masque_choice(&params) {
        Ok(choice) => handle.apply(choice),
        Err(message) => {
            quic_conn.close(quinn::VarInt::from_u32(0x100), b"");
            return Err(Error::Message(message));
        }
    }

    let datagrams = h3_quinn::Connection::new(quic_conn.clone()).datagram_handle();
    let mut builder = h3::client::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    if settings.config.warp.is_some() {
        builder.additional_setting(connectip::client::SETTING_DATAGRAM_DRAFT_00, 1);
    }
    let (mut driver, send_request) = builder
        .build(h3_quinn::Connection::new(quic_conn.clone()))
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    let client = if settings.config.warp.is_some() {
        connectip::client::ClientConn::new_cloudflare(send_request, datagrams)
    } else {
        connectip::client::ClientConn::new(send_request, datagrams)
    };
    let host = authority(&settings.config, &server_name, dest.port);
    let http_conn: Arc<dyn HttpConn> = Arc::new(QuicHttpConn {
        conn: quic_conn,
        local: endpoint.local_addr().ok(),
        // Dropping the endpoint would close the QUIC connection.
        _endpoint: endpoint,
    });
    establish(Arc::new(client), http_conn, &settings.config, &host).await
}

async fn dial_http2(
    dest: &Destination,
    settings: &DialSettings,
    tls: &TlsClient,
) -> Result<Arc<Conn>> {
    let remote = resolve(dest).await?;
    // Go dialer.go: finalMask.DialTCP under the TLS handshake. The
    // raw socket's local address is captured before wrapping.
    let local_slot = Arc::new(std::sync::Mutex::new(None));
    let raw_local = local_slot.clone();
    let raw_dial = move || {
        let raw_local = raw_local.clone();
        async move {
            let tcp = tokio::net::TcpStream::connect(remote)
                .await
                .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?;
            *raw_local.lock().unwrap() = tcp.local_addr().ok();
            Ok(Box::pin(tcp) as BoxStream)
        }
    };
    let tcp: BoxStream = match settings.finalmask.as_ref().filter(|mask| mask.has_tcp()) {
        Some(mask) => mask.dial_tcp(dest, None, raw_dial).await?,
        None => raw_dial().await?,
    };
    let local = *local_slot.lock().unwrap();
    let server_name = server_name_of(dest, settings);
    // Rebuild a TlsClient view with h2 ALPN + WARP identity.
    let tls_config = client_tls_config(settings, tls, b"h2", &server_name).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let name = rustls::pki_types::ServerName::try_from(server_name.clone())
        .map_err(|e| Error::Message(format!("Invalid TLS server name '{server_name}': {e}")))?;
    let tls_stream = connector
        .connect(name, tcp)
        .await
        .map_err(|e| Error::Message(format!("TLS handshake failed with '{server_name}': {e}")))?;
    let protocol = tls_stream.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    if protocol.as_deref() != Some(b"h2".as_slice())
        && (settings.config.warp.is_none() || protocol.is_some())
    {
        let shown = protocol
            .as_deref()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_default();
        return Err(Error::Message(format!(
            "the server negotiated {shown:?} instead of h2"
        )));
    }
    let keep_alive = settings
        .config
        .keep_alive_period()
        .resolve(CHROME_H2_KEEP_ALIVE)
        .unwrap_or(Duration::ZERO);
    let http_conn =
        Http2ClientConn::new(Box::pin(tls_stream), local, Some(remote), keep_alive).await?;
    let client = if settings.config.warp.is_some() {
        connectip::http2::Http2ClientConn::new_cloudflare(http_conn.take_send_request()?)
    } else {
        connectip::http2::Http2ClientConn::new(http_conn.take_send_request()?)
    };
    let host = authority(&settings.config, &server_name, dest.port);
    establish_h2(Arc::new(client), http_conn, &settings.config, &host).await
}

trait TunnelClient {
    async fn dial_tunnel(
        &self,
        req: &connectip::request::Request,
    ) -> Result<(Arc<connectip::conn::Conn>, http::Response<()>)>;
}

impl TunnelClient for connectip::client::ClientConn {
    async fn dial_tunnel(
        &self,
        req: &connectip::request::Request,
    ) -> Result<(Arc<connectip::conn::Conn>, http::Response<()>)> {
        self.dial(req).await
    }
}

impl TunnelClient for connectip::http2::Http2ClientConn {
    async fn dial_tunnel(
        &self,
        req: &connectip::request::Request,
    ) -> Result<(Arc<connectip::conn::Conn>, http::Response<()>)> {
        self.dial(req).await
    }
}

async fn establish(
    client: Arc<connectip::client::ClientConn>,
    http_conn: Arc<dyn HttpConn>,
    config: &Config,
    host: &str,
) -> Result<Arc<Conn>> {
    establish_inner(client, http_conn, config, host).await
}

async fn establish_h2(
    client: Arc<connectip::http2::Http2ClientConn>,
    http_conn: Arc<Http2ClientConn>,
    config: &Config,
    host: &str,
) -> Result<Arc<Conn>> {
    establish_inner(client, http_conn, config, host).await
}

/// Go `establish`.
async fn establish_inner<C: TunnelClient + Send + Sync + 'static>(
    client: Arc<C>,
    http_conn: Arc<dyn HttpConn>,
    config: &Config,
    host: &str,
) -> Result<Arc<Conn>> {
    let mut req = connectip::request::new_request(&format!("https://{host}{}", config.path))?;
    for (key, value) in &config.headers {
        req.headers.push((key.clone(), value.clone()));
    }
    set_user_agent(&mut req.headers);

    let (ip_conn, _response) = client
        .dial_tunnel(&req)
        .await
        .map_err(|e| Error::Message(format!("CONNECT-IP request failed > {e}")))?;

    let max = ip_conn.max_packet_size();
    if max < MIN_PACKET_SIZE {
        let _ = ip_conn.close().await;
        return Err(Error::Message(format!(
            "the tunnel can only carry {max}-byte packets, less than {MIN_PACKET_SIZE}"
        )));
    }

    let mut local: Vec<IpAddr> = Vec::new();
    if let Some(warp) = &config.warp {
        let mut prefixes = Vec::with_capacity(warp.address.len());
        for address in &warp.address {
            let prefix: Prefix = address.parse().map_err(|e: String| {
                Error::Message(format!("invalid WARP address {address} > {e}"))
            })?;
            prefixes.push(prefix);
            local.push(prefix.addr());
        }
        if local.is_empty() {
            let _ = ip_conn.close().await;
            return Err(Error::Message("WARP needs an address".into()));
        }
        ip_conn.set_assigned_addresses(prefixes);
    } else {
        ip_conn
            .request_addresses(&[
                Prefix::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 32),
                Prefix::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 128),
            ])
            .await?;
        while local.is_empty() {
            let assigned = ip_conn
                .receive_address_assignment()
                .await
                .map_err(|e| Error::Message(format!("no address assigned > {e}")))?;
            local = local_addrs(&assigned);
        }
    }
    Ok(Conn::new(ip_conn, http_conn, client, local))
}

/// Go `localAddrs`: first usable address per family; a prefix
/// wider than a host route yields network+1.
pub fn local_addrs(assigned: &[AssignedAddress]) -> Vec<IpAddr> {
    let mut local = Vec::new();
    let (mut has4, mut has6) = (false, false);
    for assignment in assigned {
        if assignment.rejected() {
            continue;
        }
        let prefix = assignment.ip_prefix;
        let mut addr = prefix.addr();
        if prefix.bits() as u32 != prefix.addr_bit_len() {
            addr = match prefix.masked().addr() {
                IpAddr::V4(v4) => IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) + 1)),
                IpAddr::V6(v6) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) + 1)),
            };
        }
        match addr {
            IpAddr::V4(_) if !has4 => {
                has4 = true;
                local.push(addr);
            }
            IpAddr::V6(_) if !has6 => {
                has6 = true;
                local.push(addr);
            }
            _ => {}
        }
    }
    local
}

/// Go `authority`.
pub fn authority(config: &Config, server_name: &str, port: u16) -> String {
    if !config.host.is_empty() {
        return config.host.clone();
    }
    let host = server_name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(server_name);
    if port == 443 {
        if let Ok(addr) = host.parse::<IpAddr>()
            && addr.is_ipv6()
        {
            return format!("[{host}]");
        }
        return host.to_string();
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]:{port}"),
        _ => format!("{host}:{port}"),
    }
}

/// Go `setUserAgent` on the request header list. `None` in the
/// returned list semantics: an empty value stays present-but-empty
/// (Go `header["User-Agent"] = nil`), `golang` removes it.
pub fn set_user_agent(headers: &mut Vec<(String, String)>) {
    let position = headers
        .iter()
        .position(|(k, _)| k.eq_ignore_ascii_case("User-Agent"));
    let current = match position {
        Some(index) => headers[index].1.clone(),
        None => {
            headers.push(("User-Agent".into(), "chrome".into()));
            "chrome".into()
        }
    };
    let replacement: Option<Option<String>> = match current.as_str() {
        "" => Some(None),
        "chrome" => Some(Some(crate::common::utils::browser::chrome_ua())),
        "firefox" => Some(Some(crate::common::utils::browser::firefox_ua())),
        "safari" => Some(Some(crate::common::utils::browser::safari_ua())),
        "edge" => Some(Some(crate::common::utils::browser::msedge_ua())),
        "curl" => Some(Some(crate::common::utils::browser::curl_ua())),
        "golang" => None,
        _ => return,
    };
    let index = headers
        .iter()
        .position(|(k, _)| k.eq_ignore_ascii_case("User-Agent"))
        .unwrap();
    match replacement {
        None => {
            headers.remove(index);
        }
        Some(None) => headers[index].1 = String::new(),
        Some(Some(value)) => headers[index].1 = value,
    }
}
