//! JSON build for the dns-router extension inbound: one UDP
//! listener routing SlowDNS queries by QNAME suffix to local
//! SlowDNS backends. UDP only; no stream security/sniffing.

use crate::common::errors::{Error, Result};
use crate::proxy as p;
use std::net::SocketAddr;
use std::sync::Arc;

pub fn build_inbound(
    tag: &str,
    settings: Option<serde_json::Value>,
    bind_addr: Option<SocketAddr>,
    network: Option<&str>,
    security: Option<&str>,
    sniffing: bool,
) -> Result<Arc<dyn crate::features::inbound::InboundHandler>> {
    let Some(bind_addr) = bind_addr else {
        return Err(Error::Unsupported(
            "dns-router does not support Unix-domain listeners".into(),
        ));
    };
    if let Some(network) = network
        && !matches!(network, "udp" | "raw" | "tcp" | "")
    {
        return Err(Error::Unsupported(
            "dns-router is UDP only; streamSettings network must be udp".into(),
        ));
    }
    if sniffing || security.is_some_and(|s| s != "none" && !s.is_empty()) {
        return Err(Error::Unsupported(
            "dns-router does not accept stream security or sniffing".into(),
        ));
    }
    let settings: p::dns_router::Settings =
        serde_json::from_value(settings.unwrap_or_else(|| serde_json::json!({})))
            .map_err(|e| Error::Config(format!("Invalid dns-router settings: {e}")))?;
    settings.validate()?;
    for route in &settings.routes {
        let backend = SocketAddr::new(route.address.parse().expect("validated"), route.port);
        if backend.port() == bind_addr.port()
            && (backend.ip() == bind_addr.ip()
                || bind_addr.ip().is_unspecified()
                    && bind_addr.is_ipv4() == backend.is_ipv4())
        {
            return Err(Error::Config(
                "dns-router backend points to the router listener".into(),
            ));
        }
    }
    Ok(Arc::new(p::dns_router::Server::new(tag, settings)?))
}
