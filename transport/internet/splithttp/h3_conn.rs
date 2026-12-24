//! HTTP/3 (QUIC) client connection + server stream glue for XHTTP.
//! Mirrors Go `createHTTPClient`'s http3.Transport branch and
//! `ListenXH`'s http3.Server: one QUIC connection carries many
//! request streams (stream-one / stream-up / packet-up alike), and
//! packet admission waits for the request FIN, like net/http's
//! WroteRequest trace on the H2 path.
use super::http::{Body, Reader};
use crate::common::http_body::BodyExt;
use crate::{
    common::{
        errors::{Error, Result},
        net::{Address, Destination},
    },
    transport::internet::{
        TlsClient,
        config_pb::QuicParams,
        finalmask::{self, FinalMask},
        hysteria::congestion::utils::{CongestionHandle, effective_params, validate, xhttp_choice},
    },
};
use bytes::{Buf, Bytes};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, ReadBuf};
use tokio_util::sync::CancellationToken;

type SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type ClientStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

#[derive(Clone)]
pub(super) struct Client {
    send_request: SendRequest,
    conn: quinn::Connection,
    // Dropping the endpoint closes the QUIC connection.
    _endpoint: quinn::Endpoint,
    pub local: Option<SocketAddr>,
    pub remote: Option<SocketAddr>,
    pub dead: CancellationToken,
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

/// Resolved XHTTP QUIC values, Go splithttp dialer/hub
/// quic.Config construction (increment 236). Unlike hysteria,
/// splithttp does not fill window defaults itself, so zero
/// windows land on quic-go populateConfig defaults (stream
/// 2,097,152 / conn 3,145,728, probe-verified against the Go
/// binary); max windows have no quinn equivalent (quinn grows
/// receive windows itself), same recorded limit as hysteria.
#[derive(Debug, PartialEq)]
pub(crate) struct XhttpQuicValues {
    pub chrome_parrot: bool,
    pub stream_window: u64,
    pub conn_window: u64,
    pub idle_secs: u64,
    pub keep_alive_secs: Option<u64>,
    pub bidi_streams: u64,
    pub uni_streams: u64,
}

pub(crate) fn client_values(params: &QuicParams, xmux_keep_alive: i64) -> XhttpQuicValues {
    // Go dialer.go: MaxIdleTimeout 0 -> ConnIdleTimeout 300s;
    // KeepAlivePeriod 0 -> xmux HKeepAlivePeriod, itself 0 ->
    // QuicgoH3KeepAlivePeriod 10s, negative -> disabled;
    // MaxIncomingStreams 0 -> -1 (no server-initiated bidi,
    // uni stays 100 for H3 control/QPACK). ChromeParrot
    // pinning overrides idle/windows/streams on the wire.
    let keep_alive_secs = if params.keep_alive_period > 0 {
        Some(params.keep_alive_period as u64)
    } else if xmux_keep_alive > 0 {
        Some(xmux_keep_alive as u64)
    } else if xmux_keep_alive < 0 {
        None
    } else {
        Some(10)
    };
    XhttpQuicValues {
        chrome_parrot: !params.disable_chrome_parrot,
        stream_window: nonzero(params.init_stream_receive_window, 2_097_152),
        conn_window: nonzero(params.init_conn_receive_window, 3_145_728),
        idle_secs: nonzero(params.max_idle_timeout.max(0) as u64, 300),
        keep_alive_secs,
        bidi_streams: params.max_incoming_streams.max(0) as u64,
        uni_streams: 100,
    }
}

pub(crate) fn server_values(params: &QuicParams) -> XhttpQuicValues {
    // Go hub.go ListenXH: no ChromeParrot, no keepalive, no
    // idle/stream default fill (quic-go defaults apply: idle
    // 30s, bidi/uni 100).
    XhttpQuicValues {
        chrome_parrot: false,
        stream_window: nonzero(params.init_stream_receive_window, 2_097_152),
        conn_window: nonzero(params.init_conn_receive_window, 3_145_728),
        idle_secs: nonzero(params.max_idle_timeout.max(0) as u64, 30),
        keep_alive_secs: None,
        bidi_streams: nonzero(params.max_incoming_streams.max(0) as u64, 100),
        uni_streams: 100,
    }
}

fn nonzero(value: u64, default: u64) -> u64 {
    if value == 0 { default } else { value }
}

fn transport_from_values(
    params: &QuicParams,
    values: &XhttpQuicValues,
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
    transport.keep_alive_interval(values.keep_alive_secs.map(Duration::from_secs));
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
    // Go splithttp does not EnableDatagrams; native TP carries
    // no max_datagram_frame_size.
    transport.datagram_receive_buffer_size(None);
    transport.enable_segmentation_offload(!params.disable_gso);
    transport.congestion_controller_factory(handle.factory());
    if values.chrome_parrot {
        // ChromeParrot pinning (increment 235) overrides caller
        // quicParams exactly like Go populateConfig: idle 30s,
        // windows 6,291,456/15,728,640, bidi 100, uni 103,
        // initial packet size 1250. Keepalive is not a
        // transport parameter and stays as configured.
        transport.chrome_parrot(true);
        transport.stream_receive_window(6_291_456u32.into());
        transport.receive_window(15_728_640u32.into());
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        transport.max_concurrent_bidi_streams(100u32.into());
        transport.max_concurrent_uni_streams(103u32.into());
        transport.initial_mtu(1250);
        transport.min_mtu(1250);
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
    }
    transport
}

/// Client transport + congestion preset. Go applies the
/// congestion switch after DialEarly; presetting the handle
/// before connect is equivalent on the wire. "brutal" errors
/// here where Go panics.
pub(crate) fn client_transport_config(
    params: &QuicParams,
    xmux_keep_alive: i64,
) -> Result<quinn::TransportConfig> {
    validate(params).map_err(Error::Message)?;
    let handle = CongestionHandle::new();
    handle.apply(xhttp_choice(params).map_err(Error::Message)?);
    Ok(transport_from_values(
        params,
        &client_values(params, xmux_keep_alive),
        &handle,
    ))
}

/// Server transport + congestion preset (Go QListener.Accept
/// switch per connection; one preset handle is equivalent
/// because the choice is config-fixed).
pub(crate) fn server_transport_config(params: &QuicParams) -> Result<quinn::TransportConfig> {
    validate(params).map_err(Error::Message)?;
    let handle = CongestionHandle::new();
    handle.apply(xhttp_choice(params).map_err(Error::Message)?);
    let mut transport = transport_from_values(params, &server_values(params), &handle);
    transport.disable_stateless_reset(params.disable_stateless_reset);
    Ok(transport)
}

impl Client {
    pub fn is_closed(&self) -> bool {
        self.dead.is_cancelled() || self.conn.close_reason().is_some()
    }

    /// Go http3.Transport.Dial: finalmask DialUDP below QUIC when UDP
    /// masks are configured, plain system UDP otherwise. TLS comes
    /// from the same TlsClient as the TCP paths, ALPN forced to h3.
    pub async fn connect(
        dest: &Destination,
        tls: &Arc<TlsClient>,
        server_name: &str,
        finalmask: &Option<Arc<FinalMask>>,
        quic_params: Option<&QuicParams>,
        xmux_keep_alive: i64,
        lifetime: CancellationToken,
    ) -> Result<Self> {
        let remote = resolve(dest).await?;
        let server_name = if server_name.is_empty() {
            match &dest.address {
                Address::Domain(domain) => domain.clone(),
                Address::Ipv4(ip) => ip.to_string(),
                Address::Ipv6(ip) => ip.to_string(),
            }
        } else {
            server_name.to_string()
        };
        // Go dialer.go: quicParams nil -> BbrProfile standard;
        // ChromeParrot unless disableChromeParrot. Go
        // GetTLSConfig applies ECH to the QUIC TLS config too.
        let params = effective_params(quic_params);
        let chrome_parrot = !params.disable_chrome_parrot;
        let mut tls_config = tls
            .dial_client_config(&server_name, true, chrome_parrot)
            .await?;
        tls_config.alpn_protocols = vec![b"h3".to_vec()];
        tls_config.enable_early_data = false;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
            .map_err(|e| Error::Message(e.to_string()))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        client_config
            .transport_config(Arc::new(client_transport_config(&params, xmux_keep_alive)?));
        if chrome_parrot {
            finalmask::chrome_parrot_client_config(&mut client_config);
        }

        // Go QUIC dialers go through DialSystem: bind the
        // sendThrough gateway when one is installed.
        let bind = crate::transport::internet::system_dialer::gateway_bind_addr(remote);
        let mut endpoint = match finalmask {
            Some(mask) if mask.has_udp() => {
                let conn = mask.dial_udp(remote, finalmask::system_dial_udp()).await?;
                let local = conn.local_addr().unwrap_or(bind);
                let socket = finalmask::quinn_socket(conn, local);
                let runtime = quinn::default_runtime()
                    .ok_or_else(|| Error::Message("no async runtime found".into()))?;
                quinn::Endpoint::new_with_abstract_socket(
                    if chrome_parrot {
                        finalmask::chrome_parrot_endpoint_config()
                    } else {
                        quinn::EndpointConfig::default()
                    },
                    None,
                    socket,
                    runtime,
                )
                .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?
            }
            _ => finalmask::quinn_client_endpoint_parrot(bind, chrome_parrot)
                .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?,
        };
        endpoint.set_default_client_config(client_config);
        let local = endpoint.local_addr().ok();
        let conn = endpoint
            .connect(remote, &server_name)
            .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?
            .await
            .map_err(|e| Error::Message(format!("failed to dial to dest > {e}")))?;
        let (mut driver, send_request) = h3::client::builder()
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        let dead = CancellationToken::new();
        let finished = dead.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = lifetime.cancelled() => {}
                _ = driver.wait_idle() => {}
            }
            finished.cancel();
        });
        Ok(Self {
            send_request,
            conn,
            _endpoint: endpoint,
            local,
            remote: Some(remote),
            dead,
        })
    }

    /// One request stream. The upload body is pumped on its own task
    /// so a streaming request (stream-one/stream-up) can flow while
    /// the response is still pending; `wrote` is released once the
    /// request FIN is queued (packet-up admission), or on error.
    pub async fn request(
        &self,
        request: http::Request<Body>,
        wrote: Option<CancellationToken>,
        stop: CancellationToken,
    ) -> io::Result<http::Response<Reader>> {
        let (mut parts, mut body) = request.into_parts();
        // Connection-specific headers are invalid in HTTP/3; the
        // authority travels in the URI.
        for name in [
            "host",
            "connection",
            "keep-alive",
            "transfer-encoding",
            "upgrade",
        ] {
            parts.headers.remove(name);
        }
        let request = http::Request::from_parts(parts, ());
        let mut send_request = self.send_request.clone();
        let stream: ClientStream = tokio::select! {
            _ = stop.cancelled() => return Err(io::Error::other("H3 request canceled")),
            stream = send_request.send_request(request) => {
                stream.map_err(io::Error::other)?
            }
        };
        let (mut send, mut recv) = stream.split();
        let upload = tokio::spawn(async move {
            let _wrote = wrote.map(|token| token.drop_guard());
            let result = async {
                while let Some(frame) = body.frame().await {
                    let frame = frame?;
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        send.send_data(data).await.map_err(io::Error::other)?;
                    }
                }
                send.finish().await.map_err(io::Error::other)
            }
            .await;
            if result.is_err() {
                send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            }
            result
        });
        let mut upload = AbortUpload(Some(upload));
        let response = tokio::select! {
            _ = stop.cancelled() => Err(io::Error::other("H3 request canceled")),
            response = recv.recv_response() => response.map_err(io::Error::other),
        };
        match response {
            Ok(response) => {
                let (parts, ()) = response.into_parts();
                let reader: Reader = Box::pin(ResponseReader {
                    recv,
                    chunk: Bytes::new(),
                    done: false,
                    stop,
                    upload: upload.0.take(),
                });
                Ok(http::Response::from_parts(parts, reader))
            }
            Err(err) => {
                recv.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                Err(err)
            }
        }
    }
}

struct AbortUpload(Option<tokio::task::JoinHandle<io::Result<()>>>);
impl Drop for AbortUpload {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

struct ResponseReader {
    recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    chunk: Bytes,
    done: bool,
    stop: CancellationToken,
    upload: Option<tokio::task::JoinHandle<io::Result<()>>>,
}
impl Drop for ResponseReader {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = &self.upload {
            task.abort();
        }
        if !self.done {
            self.recv
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}
impl AsyncRead for ResponseReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.chunk.is_empty() {
                let n = buf.remaining().min(self.chunk.len());
                let data = self.chunk.split_to(n);
                buf.put_slice(&data);
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Ok(None)) => {
                    self.done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(Some(mut data))) => {
                    self.chunk = data.copy_to_bytes(data.remaining());
                }
            }
        }
    }
}

/// Server side: split one accepted request stream into the upload
/// reader handed to the hub logic and a responder that pumps the
/// hub's response body back out.
pub(super) fn split_server(
    stream: ServerStream,
) -> (
    Reader,
    h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
) {
    let (send, recv) = stream.split();
    (
        Box::pin(ServerReader {
            recv,
            chunk: Bytes::new(),
            done: false,
        }),
        send,
    )
}

struct ServerReader {
    recv: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    chunk: Bytes,
    done: bool,
}
impl Drop for ServerReader {
    fn drop(&mut self) {
        if !self.done {
            self.recv
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}
impl AsyncRead for ServerReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.chunk.is_empty() {
                let n = buf.remaining().min(self.chunk.len());
                let data = self.chunk.split_to(n);
                buf.put_slice(&data);
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Ok(None)) => {
                    self.done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(Some(mut data))) => {
                    self.chunk = data.copy_to_bytes(data.remaining());
                }
            }
        }
    }
}

pub(super) async fn respond(
    mut send: h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    response: http::Response<Body>,
) {
    let (mut parts, mut body) = response.into_parts();
    for name in ["connection", "keep-alive", "transfer-encoding", "upgrade"] {
        parts.headers.remove(name);
    }
    if send
        .send_response(http::Response::from_parts(parts, ()))
        .await
        .is_err()
    {
        send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        return;
    }
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => {
                if let Ok(data) = frame.into_data()
                    && !data.is_empty()
                    && send.send_data(data).await.is_err()
                {
                    // Client went away; dropping `body` cancels the
                    // session stop token via ResponseReader.
                    send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                    return;
                }
            }
            Err(_) => {
                send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return;
            }
        }
    }
    let _ = send.finish().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xhttp_quic_values_match_go_dialer_hub() {
        let params = effective_params(None);
        assert_eq!(
            client_values(&params, 0),
            XhttpQuicValues {
                chrome_parrot: true,
                stream_window: 2_097_152,
                conn_window: 3_145_728,
                idle_secs: 300,
                keep_alive_secs: Some(10),
                bidi_streams: 0,
                uni_streams: 100,
            }
        );
        // xmux keepalive wins over the 10s default, negative
        // xmux disables, explicit quicParams wins over xmux.
        assert_eq!(client_values(&params, 25).keep_alive_secs, Some(25));
        assert_eq!(client_values(&params, -1).keep_alive_secs, None);
        let custom = QuicParams {
            congestion: "reno".into(),
            init_stream_receive_window: 1_048_576,
            init_conn_receive_window: 2_097_152,
            max_idle_timeout: 45,
            keep_alive_period: 5,
            max_incoming_streams: 16,
            disable_chrome_parrot: true,
            ..Default::default()
        };
        assert_eq!(
            client_values(&custom, 25),
            XhttpQuicValues {
                chrome_parrot: false,
                stream_window: 1_048_576,
                conn_window: 2_097_152,
                idle_secs: 45,
                keep_alive_secs: Some(5),
                bidi_streams: 16,
                uni_streams: 100,
            }
        );
        assert_eq!(
            server_values(&params),
            XhttpQuicValues {
                chrome_parrot: false,
                stream_window: 2_097_152,
                conn_window: 3_145_728,
                idle_secs: 30,
                keep_alive_secs: None,
                bidi_streams: 100,
                uni_streams: 100,
            }
        );
        // Server ignores disableChromeParrot/keepalive (Go hub
        // has neither field).
        assert_eq!(server_values(&custom).keep_alive_secs, None);
        assert_eq!(server_values(&custom).bidi_streams, 16);
        // "brutal" errors instead of Go's panic.
        let brutal = QuicParams {
            congestion: "brutal".into(),
            brutal_up: 1_000_000,
            ..Default::default()
        };
        assert!(client_transport_config(&brutal, 0).is_err());
        assert!(server_transport_config(&brutal).is_err());
    }
}
