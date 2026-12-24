//! Conversion helpers for using SSH protobuf configs with API/gRPC services.
use super::{config_pb, inbound, outbound};
use crate::common::{
    errors::{Error, Result},
    serial::TypedMessage,
};
use prost::Message;

pub const INBOUND_TYPE_URL: &str = "xray.proxy.ssh.InboundConfig";
pub const OUTBOUND_TYPE_URL: &str = "xray.proxy.ssh.OutboundConfig";
/// Account type carried by `xray.common.protocol.User` in the
/// HandlerService user manager, mirroring trojan's Account.
pub const ACCOUNT_TYPE_URL: &str = "xray.proxy.ssh.Account";

impl config_pb::Account {
    pub fn from_user(user: &crate::common::protocol::user_pb::User) -> Result<Self> {
        user.decode_account(ACCOUNT_TYPE_URL, "SSH")
    }

    pub fn typed(&self) -> TypedMessage {
        TypedMessage::new(ACCOUNT_TYPE_URL, self.encode_to_vec())
    }

    /// Wrap this account in the generic `xray.common.protocol.User`
    /// used by the inbound config and the HandlerService user
    /// manager alike; `email` is the SSH login username.
    pub fn to_user(&self, email: String, level: u32) -> crate::common::protocol::user_pb::User {
        crate::common::protocol::user_pb::User::with_account(email, level, ACCOUNT_TYPE_URL, self)
    }
}

impl TryFrom<config_pb::InboundConfig> for inbound::InboundSettings {
    type Error = Error;

    fn try_from(config: config_pb::InboundConfig) -> Result<Self> {
        Ok(Self {
            clients: config.users,
            max_channels: config
                .max_channels
                .unwrap_or_else(|| inbound::default_max_channels() as u32)
                .try_into()
                .map_err(|_| Error::Config("SSH protobuf maxChannels is outside usize".into()))?,
            authentication_timeout: config
                .authentication_timeout
                .unwrap_or_else(inbound::default_authentication_timeout),
            idle_timeout: config
                .idle_timeout
                .unwrap_or_else(inbound::default_idle_timeout),
            banner: config.banner,
            ssh_id: config.ssh_id,
        })
    }
}

impl TryFrom<config_pb::OutboundConfig> for outbound::Settings {
    type Error = Error;

    fn try_from(config: config_pb::OutboundConfig) -> Result<Self> {
        let port = config
            .port
            .unwrap_or_else(|| outbound::default_port() as u32);
        let port = u16::try_from(port)
            .map_err(|_| Error::Config("SSH protobuf port is outside the u16 range".into()))?;
        let udp_gateway_ports = if config.udp_gateway_ports.is_empty() {
            outbound::default_udpgw_ports()
        } else {
            config
                .udp_gateway_ports
                .into_iter()
                .map(|port| {
                    u16::try_from(port).map_err(|_| {
                        Error::Config(
                            "SSH protobuf UDP gateway port is outside the u16 range".into(),
                        )
                    })
                })
                .collect::<Result<Vec<_>>>()?
        };
        Ok(Self {
            address: config.address,
            port,
            username: config.username,
            password: config.password,
            host_key: config.host_key,
            connect_timeout: config
                .connect_timeout
                .unwrap_or_else(outbound::default_timeout),
            keep_alive: config
                .keep_alive
                .unwrap_or_else(outbound::default_keepalive),
            compression: config.compression.unwrap_or(false),
            udp_gateway_host: config
                .udp_gateway_host
                .unwrap_or_else(outbound::default_udpgw_host),
            udp_gateway_ports,
            udp_enabled: config
                .udp_enabled
                .unwrap_or_else(outbound::default_udp_enabled),
            dns_over_tcp: config
                .dns_over_tcp
                .unwrap_or_else(outbound::default_dns_over_tcp),
        })
    }
}

pub fn inbound_typed_message(config: &config_pb::InboundConfig) -> TypedMessage {
    TypedMessage::new(INBOUND_TYPE_URL, config.encode_to_vec())
}

pub fn outbound_typed_message(config: &config_pb::OutboundConfig) -> TypedMessage {
    TypedMessage::new(OUTBOUND_TYPE_URL, config.encode_to_vec())
}

pub fn decode_inbound_typed_message(message: &TypedMessage) -> Result<config_pb::InboundConfig> {
    decode_typed_message(message, INBOUND_TYPE_URL)
}

pub fn decode_outbound_typed_message(message: &TypedMessage) -> Result<config_pb::OutboundConfig> {
    decode_typed_message(message, OUTBOUND_TYPE_URL)
}

fn decode_typed_message<M: Message + Default>(message: &TypedMessage, expected: &str) -> Result<M> {
    if message.type_name() != expected {
        return Err(Error::Config(format!(
            "Expected SSH typed-message type {expected}, got {}",
            message.type_name()
        )));
    }
    M::decode(message.value.as_slice())
        .map_err(|error| Error::Config(format!("Invalid SSH protobuf settings: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_roundtrip_preserves_ssh_settings_and_defaults() {
        let proto = config_pb::OutboundConfig {
            address: "ssh.example.test".into(),
            port: Some(443),
            username: "alice".into(),
            password: "secret".into(),
            host_key: Some("SHA256:pin".into()),
            ..Default::default()
        };
        let message = outbound_typed_message(&proto);
        let decoded = decode_outbound_typed_message(&message).unwrap();
        assert_eq!(decoded, proto);
        let settings: outbound::Settings = decoded.try_into().unwrap();
        assert_eq!(settings.address, "ssh.example.test");
        assert_eq!(settings.port, 443);
        assert_eq!(settings.keep_alive, 30);
        assert_eq!(
            settings.udp_gateway_ports,
            vec![7300, 7200, 7100, 7400, 7500]
        );
    }

    #[test]
    fn inbound_users_are_generic_protocol_users() {
        // InboundConfig.users is repeated xray.common.protocol.User
        // carrying xray.proxy.ssh.Account, like trojan ServerConfig.
        let proto = config_pb::InboundConfig {
            users: vec![
                config_pb::Account {
                    password: "secret".into(),
                }
                .to_user("alice@example.com".into(), 5),
            ],
            ssh_id: Some("SSH-2.0-OpenSSH_9.6".into()),
            ..Default::default()
        };
        let decoded = decode_inbound_typed_message(&inbound_typed_message(&proto)).unwrap();
        assert_eq!(decoded, proto);
        let settings: inbound::InboundSettings = decoded.try_into().unwrap();
        assert_eq!(settings.clients.len(), 1);
        assert_eq!(settings.clients[0].email, "alice@example.com");
        assert_eq!(settings.clients[0].level, 5);
        assert_eq!(
            config_pb::Account::from_user(&settings.clients[0])
                .unwrap()
                .password,
            "secret"
        );
        // JSON clients deserialize to the same generic users,
        // level included.
        let settings: inbound::InboundSettings = serde_json::from_value(serde_json::json!({
            "clients": [{"email": "bob@example.com", "password": "hunter2", "level": 2}]
        }))
        .unwrap();
        assert_eq!(settings.clients[0].email, "bob@example.com");
        assert_eq!(settings.clients[0].level, 2);
        assert_eq!(
            settings.clients[0].account.as_ref().unwrap().type_name(),
            ACCOUNT_TYPE_URL
        );
    }

    #[test]
    fn protobuf_type_url_is_checked_before_decoding() {
        let message = TypedMessage::new("xray.proxy.other.Config", vec![]);
        assert!(decode_inbound_typed_message(&message).is_err());
    }
}
