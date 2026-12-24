use super::config_pb::Account;
use crate::common::{errors::Result, protocol::user_pb::User, serial::TypedMessage};
use prost::Message;

pub const ACCOUNT: &str = "xray.proxy.trojan.Account";
pub const INBOUND: &str = "xray.proxy.trojan.ServerConfig";
pub const OUTBOUND: &str = "xray.proxy.trojan.ClientConfig";

impl Account {
    pub fn from_user(user: &User) -> Result<Self> {
        user.decode_account(ACCOUNT, "Trojan")
    }
    pub fn typed(&self) -> TypedMessage {
        TypedMessage::new(ACCOUNT, self.encode_to_vec())
    }
}
