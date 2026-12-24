use crate::common::serial::TypedMessage;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct User {
    #[serde(default)]
    #[prost(uint32, tag = "1")]
    pub level: u32,
    #[serde(default)]
    #[prost(string, tag = "2")]
    pub email: String,
    #[serde(default)]
    #[prost(message, optional, tag = "3")]
    pub account: Option<TypedMessage>,
}

impl User {
    /// Generic protocol user carrying a protocol account proto,
    /// e.g. `xray.proxy.ssh.Account` / `xray.proxy.trojan.Account`.
    pub fn with_account<M: prost::Message>(
        email: String,
        level: u32,
        account_type: &str,
        account: &M,
    ) -> Self {
        Self {
            level,
            email,
            account: Some(TypedMessage::new(
                account_type,
                prost::Message::encode_to_vec(account),
            )),
        }
    }

    /// Decode the protocol account, rejecting a missing or
    /// foreign account type. `label` names the protocol in the
    /// decode error (`invalid {label} account: ...`).
    pub fn decode_account<M: prost::Message + Default>(
        &self,
        account_type: &str,
        label: &str,
    ) -> crate::common::errors::Result<M> {
        let account = self
            .account
            .as_ref()
            .ok_or_else(|| crate::common::errors::Error::Config("Account is missing".into()))?;
        if account.type_name() != account_type {
            return Err(crate::common::errors::Error::Config(format!(
                "Unknown account type: {}",
                account.type_name()
            )));
        }
        M::decode(account.value.as_slice()).map_err(|error| {
            crate::common::errors::Error::Config(format!("invalid {label} account: {error}"))
        })
    }
}
