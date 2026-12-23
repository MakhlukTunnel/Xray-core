//! JSON build for the SSH protocol (inbound server + outbound
//! client), following the infra/conf per-protocol convention.
//! Inbound host keys are generated automatically (rust_proxy
//! `create_ssh_config` pattern); JSON has no hostKey field and
//! `deny_unknown_fields` rejects the removed fields.

use crate::common::errors::{Error, Result};
use crate::proxy as p;
use std::sync::Arc;

pub fn build_inbound(
    tag: &str,
    settings: Option<serde_json::Value>,
    network: Option<&str>,
    httpcustom: Option<&crate::transport::internet::httpcustom::Settings>,
) -> Result<Arc<dyn crate::features::inbound::InboundHandler>> {
    let network = network.unwrap_or("tcp").to_ascii_lowercase();
    if !matches!(
        network.as_str(),
        "tcp" | "raw" | "httpcustom" | "slowdns" | "ws" | "websocket" | "httpupgrade"
    ) {
        return Err(Error::Unsupported(
            "SSH inbound accepts raw/tcp/websocket/httpupgrade/httpcustom/slowdns carriers".into(),
        ));
    }
    let settings: p::ssh::InboundSettings = serde_json::from_value(
        settings
            .filter(|value| !value.is_null())
            .unwrap_or_else(|| serde_json::json!({})),
    )
    .map_err(|error| Error::Config(format!("Invalid SSH inbound settings: {error}")))?;
    let server = p::ssh::InboundServer::new(tag, settings)?;
    // User/clients stay per inbound/transport like every other
    // protocol; only the prelude layer differs by network.
    let server = if network == "httpcustom" {
        let custom = match httpcustom {
            Some(settings) => {
                settings.validate_inbound()?;
                settings.response.clone().unwrap_or_default()
            }
            None => String::new(),
        };
        server.with_httpcustom_prelude(custom.into_bytes())
    } else {
        server
    };
    Ok(Arc::new(server))
}

pub fn build_outbound_settings(settings: Option<serde_json::Value>) -> Result<p::ssh::Settings> {
    serde_json::from_value(settings.unwrap_or_default())
        .map_err(|e| Error::Config(format!("Invalid SSH settings: {e}")))
}

pub fn validate_outbound_stream(network: &str, security: Option<&str>) -> Result<()> {
    if !matches!(
        network.to_ascii_lowercase().as_str(),
        "tcp" | "raw" | "httpcustom" | "slowdns" | "ws" | "websocket" | "httpupgrade"
    ) {
        return Err(Error::Unsupported(
            "SSH currently supports raw/tcp, websocket, httpupgrade, HTTP Custom and SlowDNS carriers".into(),
        ));
    }
    if !matches!(security.unwrap_or("none"), "" | "none" | "tls") {
        return Err(Error::Unsupported(
            "SSH supports none or tls stream security".into(),
        ));
    }
    Ok(())
}
