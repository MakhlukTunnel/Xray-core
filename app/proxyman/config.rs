use crate::common::errors::Result;
use crate::common::geodata::domain_registry::DOMAIN_REG;
use crate::common::geodata::ip_registry::IP_REG;
use crate::common::geodata::{DomainRule, IpRule};
use crate::common::session::SniffingRequest;
use crate::transport::internet::StreamSettings;

/// Go `proxyman.BuildSniffingRequest` (app/proxyman/config.go): compile
/// the excluded domain/IP rules through the geodata registries so
/// geosite:/geoip: entries resolve and reload like routing rules.
pub fn build_sniffing_request(
    enabled: bool,
    destination_override: Vec<String>,
    domains_excluded: &[DomainRule],
    ips_excluded: &[IpRule],
    metadata_only: bool,
    route_only: bool,
) -> Result<SniffingRequest> {
    Ok(SniffingRequest {
        enabled,
        metadata_only,
        route_only,
        exclude_for_domain: DOMAIN_REG.optional(domains_excluded)?,
        exclude_for_ip: if ips_excluded.is_empty() {
            None
        } else {
            Some(IP_REG.build_ip_matcher(ips_excluded)?)
        },
        override_destination_for_protocol: destination_override,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownProtocols {
    Http,
    Tls,
    Quic,
    Bittorrent,
    Fakedns,
}

impl KnownProtocols {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "http" => Some(KnownProtocols::Http),
            "tls" => Some(KnownProtocols::Tls),
            "quic" => Some(KnownProtocols::Quic),
            "bittorrent" => Some(KnownProtocols::Bittorrent),
            "fakedns" => Some(KnownProtocols::Fakedns),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SniffingConfig {
    pub enabled: bool,
    pub dest_override: Vec<String>,
    pub metadata_only: bool,
    pub route_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct InboundHandlerConfig {
    pub tag: String,
    pub listen: String,
    pub port: u16,
    pub protocol: String,
    pub sniffing: Option<SniffingConfig>,
    pub stream_settings: Option<StreamSettings>,
}

#[derive(Debug, Clone, Default)]
pub struct OutboundHandlerConfig {
    pub tag: String,
    pub protocol: String,
    pub stream_settings: Option<StreamSettings>,
}
