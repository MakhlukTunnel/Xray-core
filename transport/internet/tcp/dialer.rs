use crate::app::pingora_bridge::PingoraCoreConnector;
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Destination};
pub use crate::transport::internet::dialer::init_system_dialer_dns;
use crate::transport::internet::dialer::lookup_for_ip;
use std::net::SocketAddr;

pub struct TcpDialer;

impl TcpDialer {
    pub async fn dial(dest: &Destination) -> Result<BoxStream> {
        Self::dial_with_peer(dest).await.map(|(stream, _)| stream)
    }
    pub async fn dial_with_peer(dest: &Destination) -> Result<(BoxStream, SocketAddr)> {
        Self::dial_for_relay(dest, false)
            .await
            .map(|(stream, peer, _)| (stream, peer))
    }
    pub(crate) async fn dial_for_relay(
        dest: &Destination,
        raw: bool,
    ) -> Result<(BoxStream, SocketAddr, Option<SocketAddr>)> {
        crate::common::errors::log_info(format!("dialing TCP to {}", dest.go_string()));
        // Go transport/internet system dialer debug line.
        crate::common::errors::do_log_package(
            crate::common::log::Severity::Debug,
            "transport/internet",
            None,
            format!("dialing to {}", dest.go_string()),
        );
        let connect = |addr: SocketAddr| async move {
            // Go: transport/internet/tcp: failed to dial to dest >
            // dial tcp <addr>: connect: <os error>
            let dial_err = |e: Error| {
                Error::Message(format!(
                    "dial tcp {addr}: connect: {}",
                    go_connect_error(&e)
                ))
                .context("transport/internet/tcp: failed to dial to dest")
            };
            // Go DialSystem binds the outbound gateway (sendThrough);
            // the pingora pool cannot, so dial raw when it is set.
            if raw || crate::transport::internet::system_dialer::outbound_gateway().is_some() {
                let tcp = crate::transport::internet::system_dialer::SystemDialer::dial_addr(addr)
                    .await
                    .map_err(dial_err)?;
                let local = tcp.local_addr().ok();
                Ok((Box::pin(tcp) as BoxStream, local))
            } else {
                let stream = PingoraCoreConnector::dial_tcp(addr)
                    .await
                    .map_err(dial_err)?;
                Ok((stream, None))
            }
        };
        if let Some(ip) = dest.address.as_ip() {
            let addr = SocketAddr::new(ip, dest.port);
            let (stream, local) = connect(addr).await?;
            return Ok((stream, addr, local));
        }
        let Address::Domain(domain) = &dest.address else {
            unreachable!()
        };
        let addrs = lookup_for_ip(domain, dest.port).await?;
        let mut last_err = None;
        for addr in addrs {
            match connect(addr).await {
                Ok((stream, local)) => return Ok((stream, addr, local)),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Failed to resolve or connect to {}:{}", domain, dest.port),
            ))
        }))
    }
}

/// Render a connect failure the way Go's net.OpError does inside
/// `dial tcp <addr>: connect: <err>`.
fn go_connect_error(error: &Error) -> String {
    let text = error.to_string();
    let text = text.strip_prefix("IO error: ").unwrap_or(&text).to_string();
    // Rust io errors end with " (os error N)"; Go prints the bare
    // errno string, lower-case.
    let text = match text.rfind(" (os error ") {
        Some(pos) => text[..pos].to_string(),
        None => text,
    };
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
        None => text,
    }
}
