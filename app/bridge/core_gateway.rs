//! TCP connector and inbound listener gateway, implemented
//! directly on tokio. Replaces the former pingora-core
//! dependency: plain TCP dial (TUN-aware on Windows/Android)
//! and an accept loop handing each connection to the inbound
//! handler + dispatcher.
use crate::app::dispatcher::DefaultDispatcher;
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, LocalAddrStream};
use crate::features::inbound::InboundHandler;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub struct TcpConnector;

impl TcpConnector {
    pub async fn dial_tcp(addr: SocketAddr) -> Result<BoxStream> {
        #[cfg(any(target_os = "windows", target_os = "android"))]
        let tcp = {
            let iface = crate::proxy::tun::DEFAULT_OUTBOUND_INTERFACE.read().await;
            crate::proxy::tun::socket_helpers::new_tcp_stream(addr, iface.as_ref())
                .await
                .map_err(Error::Io)?
        };
        #[cfg(not(any(target_os = "windows", target_os = "android")))]
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let local_addr = tcp.local_addr().ok();
        Ok(Box::pin(LocalAddrStream {
            inner: Box::pin(tcp),
            local_addr,
        }))
    }
}

pub fn spawn_inbound(
    addr: SocketAddr,
    handler: Arc<dyn InboundHandler>,
    dispatcher: Arc<DefaultDispatcher>,
) -> Option<JoinHandle<()>> {
    let std_listener = match std::net::TcpListener::bind(addr) {
        Ok(listener) => listener,
        Err(e) => {
            crate::common::errors::log_warning_fmt(format_args!(
                "Inbound [{}] could not bind to {} ({}). Continuing other inbounds...",
                handler.tag(),
                addr,
                e
            ));
            return None;
        }
    };
    let _ = std_listener.set_nonblocking(true);
    let listener = TcpListener::from_std(std_listener).ok()?;
    crate::common::errors::log_info_fmt(format_args!(
        "Inbound [{}] listening on {}",
        handler.tag(),
        addr
    ));
    Some(tokio::spawn(async move {
        loop {
            let (stream, remote_addr) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    crate::common::errors::log_warning_fmt(format_args!(
                        "Inbound [{}] accept failed: {}",
                        handler.tag(),
                        e
                    ));
                    // Avoid a busy loop on persistent accept errors
                    // (e.g. fd exhaustion).
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let (h, d) = (handler.clone(), dispatcher.clone());
            tokio::spawn(async move {
                match h.serve_connection(Box::pin(stream), remote_addr, d).await {
                    Ok(()) => {}
                    Err(Error::Closed) => {}
                    Err(e) => crate::common::errors::log_warning_fmt(format_args!(
                        "[{}] Handshake failed from {}: {}",
                        h.tag(),
                        remote_addr,
                        e
                    )),
                }
            });
        }
    }))
}
