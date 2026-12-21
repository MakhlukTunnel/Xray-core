//! Wire types for proxy/vmess/account.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SecurityConfig {
    #[prost(int32, tag = "1")]
    pub r#type: i32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Account {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(message, optional, tag = "3")]
    pub security_settings: Option<SecurityConfig>,
    #[prost(string, tag = "4")]
    pub tests_enabled: String,
}
