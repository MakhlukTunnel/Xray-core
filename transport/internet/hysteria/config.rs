//! Port of Go `transport/internet/hysteria/config.go` constants
//! and the protocol `Config` (config.proto).

use std::collections::HashMap;

use super::padding::Padding;

pub const CLOSE_ERR_CODE_OK: u32 = 0x100;
pub const CLOSE_ERR_CODE_PROTOCOL_ERROR: u32 = 0x101;
pub const URL_HOST: &str = "hysteria";
pub const URL_PATH: &str = "/auth";
pub const REQUEST_HEADER_AUTH: &str = "hysteria-auth";
pub const RESPONSE_HEADER_UDP_ENABLED: &str = "hysteria-udp";
pub const COMMON_HEADER_CC_RX: &str = "hysteria-cc-rx";
pub const COMMON_HEADER_PADDING: &str = "hysteria-padding";
pub const STATUS_AUTH_OK: u16 = 233;
pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
pub const MAX_DATAGRAM_FRAME_SIZE: usize = 1200;
pub const UDP_MESSAGE_CHAN_SIZE: usize = 1024;

pub const AUTH_REQUEST_PADDING: Padding = Padding {
    min: 256,
    max: 2048,
};
pub const AUTH_RESPONSE_PADDING: Padding = Padding {
    min: 256,
    max: 2048,
};
pub const TCP_REQUEST_PADDING: Padding = Padding { min: 64, max: 512 };
pub const TCP_RESPONSE_PADDING: Padding = Padding {
    min: 128,
    max: 1024,
};

/// Go transport `Config` proto message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub auth: String,
    pub udp_idle_timeout: i64,
    pub masq_type: String,
    pub masq_file: String,
    pub masq_url: String,
    pub masq_url_rewrite_host: bool,
    pub masq_url_x_forwarded: bool,
    pub masq_url_insecure: bool,
    pub masq_string: String,
    pub masq_string_headers: HashMap<String, String>,
    pub masq_string_status_code: i32,
}

impl Config {
    /// Go registered creator default: UdpIdleTimeout 60.
    pub fn new() -> Self {
        Self {
            udp_idle_timeout: 60,
            ..Self::default()
        }
    }
}
