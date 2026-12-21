//! Wire type for proxy/hysteria/account/config.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Account {
    #[prost(string, tag = "1")]
    pub auth: String,
}
