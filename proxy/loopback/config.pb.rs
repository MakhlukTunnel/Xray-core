//! Go `proxy/loopback/config.proto`: inbound_tag + sniffing
//! (xray.app.proxyman.SniffingConfig).

pub const TYPE_NAME: &str = "xray.proxy.loopback.Config";

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Config {
    #[prost(string, tag = "1")]
    pub inbound_tag: String,
    #[prost(message, optional, tag = "2")]
    pub sniffing: Option<crate::core::wire::app::proxyman::SniffingConfig>,
}
