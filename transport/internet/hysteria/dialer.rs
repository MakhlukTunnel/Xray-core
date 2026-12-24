//! Port of Go `transport/internet/hysteria/dialer.go`: QUIC dial,
//! HTTP/3 auth, TCP streams and UDP sessions over one connection.
//! Congestion (reno/bbr/brutal) and quicParams are applied via
//! `congestion::utils` (see its module doc for quinn limits).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Destination};
use crate::transport::internet::tls::TlsClient;

use super::config::{CLOSE_ERR_CODE_OK, Config};
use super::congestion::utils::{
    CongestionHandle, client_choice, effective_params, transport_config, validate,
};
use super::conn::{
    InterConn, TcpStream, UdpSessionManager, boxed_tcp, client_authenticate, open_control_streams,
};
use crate::transport::internet::config_pb::QuicParams;
use crate::transport::internet::finalmask::FinalMask;
use crate::transport::internet::finalmask::finalmask::{quinn_socket, system_dial_udp};

pub struct DialSettings {
    pub config: Config,
    pub tls: Option<Arc<TlsClient>>,
    pub server_name: String,
    pub quic_params: Option<QuicParams>,
    pub finalmask: Option<Arc<FinalMask>>,
}

/// One authenticated QUIC connection (Go `clientImpl`).
pub struct Client {
    // Retained for the connection lifetime; dropping the endpoint
    // closes the QUIC connection.
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _control: Vec<quinn::SendStream>,
    udp: Arc<UdpSessionManager>,
    pub udp_enabled: bool,
    pub remote: SocketAddr,
}

impl Client {
    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }
    /// Go client `TCP()`: open a stream; frame type is prepended
    /// on first write.
    pub async fn tcp(&self) -> Result<BoxStream> {
        let (send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        Ok(boxed_tcp(TcpStream::client(send, recv, self.remote)))
    }
    /// Go client `UDP()`.
    pub fn udp(&self) -> InterConn {
        self.udp.udp(None)
    }
    pub fn close(&self) {
        self.conn.close(CLOSE_ERR_CODE_OK.into(), b"");
    }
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

/// Go `Dial` (without the manager cache; the proxy client caches
/// one Client and redials when closed, like Go's cleanup ticker
/// outcome).
pub async fn dial(dest: &Destination, settings: &DialSettings) -> Result<Arc<Client>> {
    let Some(tls) = &settings.tls else {
        return Err(Error::Message("tls config is nil".into()));
    };
    let remote = resolve(dest).await?;
    let server_name = if settings.server_name.is_empty() {
        match &dest.address {
            Address::Domain(domain) => domain.clone(),
            Address::Ipv4(ip) => ip.to_string(),
            Address::Ipv6(ip) => ip.to_string(),
        }
    } else {
        settings.server_name.clone()
    };
    // Go GetTLSConfig applies ECH to the QUIC TLS config too.
    let chrome_parrot = !settings
        .quic_params
        .as_ref()
        .is_some_and(|params| params.disable_chrome_parrot);
    let mut tls_config = tls
        .dial_client_config(&server_name, true, chrome_parrot)
        .await?;
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    tls_config.enable_early_data = false;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| Error::Message(e.to_string()))?;
    let params = effective_params(settings.quic_params.as_ref());
    validate(&params).map_err(Error::Message)?;
    let handle = CongestionHandle::new();
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    client_config.transport_config(Arc::new(transport_config(&params, false, &handle)));
    if chrome_parrot {
        crate::transport::internet::finalmask::chrome_parrot_client_config(&mut client_config);
    }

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
                if chrome_parrot {
                    crate::transport::internet::finalmask::chrome_parrot_endpoint_config()
                } else {
                    quinn::EndpointConfig::default()
                },
                None,
                quinn_socket(conn, bind),
                runtime,
            )
            .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?
        }
        None => {
            crate::transport::internet::finalmask::quinn_client_endpoint_parrot(bind, chrome_parrot)
                .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?
        }
    };
    endpoint.set_default_client_config(client_config);
    let conn = endpoint
        .connect(remote, &server_name)
        .map_err(|e| Error::Message(e.to_string()))?
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    let control = open_control_streams(&conn).await?;
    // Drain peer uni streams (control/QPACK).
    let uni_conn = conn.clone();
    tokio::spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(Some(_)) = recv.read(&mut buf).await {}
            });
        }
    });
    let (udp_enabled, cc_rx) =
        client_authenticate(&conn, &settings.config.auth, params.brutal_down).await?;
    // Go dialer.go congestion switch, now that the server's
    // Hysteria-CC-RX rate is known.
    let choice = client_choice(&params, cc_rx).map_err(Error::Message)?;
    handle.apply(choice);
    let udp = UdpSessionManager::new(conn.clone());
    udp.spawn_recv_loop(None, None);
    Ok(Arc::new(Client {
        _endpoint: endpoint,
        conn,
        _control: control,
        udp,
        udp_enabled,
        remote,
    }))
}

/// One QUIC handshake that only reads the leaf certificate
/// fingerprint (Android FFI certificate inspection for
/// Hysteria profiles); no auth or application data. The
/// salamander finalmask is applied when a password is given,
/// exactly as a profile dial would wrap the UDP socket.
pub async fn inspect_certificate(
    dest: &Destination,
    server_name: &str,
    salamander_password: Option<&str>,
) -> Result<[u8; 32]> {
    let remote = resolve(dest).await?;
    let name = if server_name.is_empty() {
        match &dest.address {
            Address::Domain(domain) => domain.clone(),
            Address::Ipv4(ip) => ip.to_string(),
            Address::Ipv6(ip) => ip.to_string(),
        }
    } else {
        server_name.to_string()
    };
    let tls = TlsClient::new(&name, true, vec![b"h3".to_vec()])?;
    let mut tls_config = tls.dial_client_config(&name, true, false).await?;
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    tls_config.enable_early_data = false;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| Error::Message(e.to_string()))?;
    let client_config = quinn::ClientConfig::new(Arc::new(crypto));
    let bind = crate::transport::internet::system_dialer::gateway_bind_addr(remote);
    let mask = salamander_password
        .filter(|password| !password.is_empty())
        .map(|password| {
            Arc::new(FinalMask::new(
                Vec::new(),
                vec![
                    crate::transport::internet::finalmask::UdpMaskLayer::Salamander(
                        crate::transport::internet::finalmask::salamander::Config {
                            password: password.to_string(),
                        },
                    ),
                ],
            ))
        });
    let mut endpoint = match mask.as_ref() {
        Some(mask) => {
            let conn = mask.dial_udp(remote, system_dial_udp()).await?;
            let runtime = quinn::default_runtime()
                .ok_or_else(|| Error::Message("no async runtime found".into()))?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                quinn_socket(conn, bind),
                runtime,
            )
            .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?
        }
        None => crate::transport::internet::finalmask::quinn_client_endpoint_parrot(bind, false)
            .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?,
    };
    endpoint.set_default_client_config(client_config);
    let conn = endpoint
        .connect(remote, &name)
        .map_err(|e| Error::Message(e.to_string()))?
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    let chain = conn
        .peer_identity()
        .ok_or_else(|| Error::Message("peer sent no certificate".into()))?
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .map_err(|_| Error::Message("peer identity is unsupported".into()))?;
    let leaf = chain
        .first()
        .ok_or_else(|| Error::Message("peer sent no certificate".into()))?;
    let digest = crate::transport::internet::tls::generate_cert_hash(leaf.as_ref());
    conn.close(CLOSE_ERR_CODE_OK.into(), b"");
    endpoint.close(CLOSE_ERR_CODE_OK.into(), b"");
    Ok(digest)
}
