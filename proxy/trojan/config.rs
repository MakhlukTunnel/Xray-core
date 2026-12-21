use super::config_pb::Account;
use crate::common::{
    errors::{Error, Result},
    protocol::user_pb::User,
    serial::TypedMessage,
};
use prost::Message;

pub const ACCOUNT: &str = "xray.proxy.trojan.Account";
pub const INBOUND: &str = "xray.proxy.trojan.ServerConfig";
pub const OUTBOUND: &str = "xray.proxy.trojan.ClientConfig";

impl Account {
    pub fn from_user(user: &User) -> Result<Self> {
        let account = user
            .account
            .as_ref()
            .ok_or_else(|| Error::Config("Account is missing".into()))?;
        if account.type_name() != ACCOUNT {
            return Err(Error::Config(format!(
                "Unknown account type: {}",
                account.type_name()
            )));
        }
        Self::decode(account.value.as_slice())
            .map_err(|e| Error::Config(format!("invalid Trojan account: {e}")))
    }
    pub fn typed(&self) -> TypedMessage {
        TypedMessage::new(ACCOUNT, self.encode_to_vec())
    }
}
