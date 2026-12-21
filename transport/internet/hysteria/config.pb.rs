//! Wire type for transport/internet/hysteria/config.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Config {
    #[prost(string, tag = "2")]
    pub auth: String,
    #[prost(int64, tag = "3")]
    pub udp_idle_timeout: i64,
    #[prost(string, tag = "4")]
    pub masq_type: String,
    #[prost(string, tag = "5")]
    pub masq_file: String,
    #[prost(string, tag = "6")]
    pub masq_url: String,
    #[prost(bool, tag = "7")]
    pub masq_url_rewrite_host: bool,
    #[prost(bool, tag = "8")]
    pub masq_url_x_forwarded: bool,
    #[prost(bool, tag = "9")]
    pub masq_url_insecure: bool,
    #[prost(string, tag = "10")]
    pub masq_string: String,
    #[prost(map = "string, string", tag = "11")]
    pub masq_string_headers: std::collections::HashMap<String, String>,
    #[prost(int32, tag = "12")]
    pub masq_string_status_code: i32,
}

impl From<&super::config::Config> for Config {
    fn from(c: &super::config::Config) -> Self {
        Self {
            auth: c.auth.clone(),
            udp_idle_timeout: c.udp_idle_timeout,
            masq_type: c.masq_type.clone(),
            masq_file: c.masq_file.clone(),
            masq_url: c.masq_url.clone(),
            masq_url_rewrite_host: c.masq_url_rewrite_host,
            masq_url_x_forwarded: c.masq_url_x_forwarded,
            masq_url_insecure: c.masq_url_insecure,
            masq_string: c.masq_string.clone(),
            masq_string_headers: c.masq_string_headers.clone(),
            masq_string_status_code: c.masq_string_status_code,
        }
    }
}

impl From<Config> for super::config::Config {
    fn from(c: Config) -> Self {
        Self {
            auth: c.auth,
            udp_idle_timeout: c.udp_idle_timeout,
            masq_type: c.masq_type,
            masq_file: c.masq_file,
            masq_url: c.masq_url,
            masq_url_rewrite_host: c.masq_url_rewrite_host,
            masq_url_x_forwarded: c.masq_url_x_forwarded,
            masq_url_insecure: c.masq_url_insecure,
            masq_string: c.masq_string,
            masq_string_headers: c.masq_string_headers,
            masq_string_status_code: c.masq_string_status_code,
        }
    }
}
