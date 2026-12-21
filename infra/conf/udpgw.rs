//! JSON build for the UDPGW protocol, following the infra/conf
//! per-protocol convention. The standalone listener is loopback
//! only; remote access goes through authenticated SSH channels.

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
            "UDPGW does not support Unix-domain listeners".into(),
        ));
    };
    if !bind_addr.ip().is_loopback() {
        return Err(Error::Config("UDPGW listener must bind a loopback IP; use authenticated SSH channels for remote access".into()));
    }
    if let Some(network) = network
        && network != "tcp"
        && network != "raw"
    {
        return Err(Error::Unsupported(
            "UDPGW listener currently accepts raw TCP only".into(),
        ));
    }
    if sniffing || security.is_some_and(|security| security != "none" && !security.is_empty()) {
        return Err(Error::Unsupported("UDPGW loopback listener does not accept stream security or sniffing; protect remote access with SSH".into()));
    }
    let settings: p::udpgw::server::Settings =
        serde_json::from_value(settings.unwrap_or_else(|| serde_json::json!({})))
            .map_err(|error| Error::Config(format!("Invalid UDPGW settings: {error}")))?;
    Ok(Arc::new(p::udpgw::server::Server::new(tag, settings)?))
}
