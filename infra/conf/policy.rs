use crate::{app::policy::config_pb as pb, common::errors::Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyLevelConfig {
    pub handshake: Option<u32>,
    pub conn_idle: Option<u32>,
    pub uplink_only: Option<u32>,
    pub downlink_only: Option<u32>,
    #[serde(default)]
    pub stats_user_uplink: bool,
    #[serde(default)]
    pub stats_user_downlink: bool,
    #[serde(default)]
    pub stats_user_online: bool,
    pub buffer_size: Option<i32>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemPolicyConfig {
    #[serde(default)]
    pub stats_inbound_uplink: bool,
    #[serde(default)]
    pub stats_inbound_downlink: bool,
    #[serde(default)]
    pub stats_outbound_uplink: bool,
    #[serde(default)]
    pub stats_outbound_downlink: bool,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub levels: Option<HashMap<u32, Option<PolicyLevelConfig>>>,
    pub system: Option<SystemPolicyConfig>,
}
impl PolicyLevelConfig {
    pub fn build(&self) -> pb::Policy {
        pb::Policy {
            timeout: Some(pb::PolicyTimeout {
                handshake: self.handshake.map(pb::Second::new),
                connection_idle: self.conn_idle.map(pb::Second::new),
                uplink_only: self.uplink_only.map(pb::Second::new),
                downlink_only: self.downlink_only.map(pb::Second::new),
            }),
            stats: Some(pb::PolicyStats {
                user_uplink: self.stats_user_uplink,
                user_downlink: self.stats_user_downlink,
                user_online: self.stats_user_online,
            }),
            buffer: self.buffer_size.map(|value| pb::PolicyBuffer {
                connection: if value < 0 {
                    -1
                } else {
                    value.wrapping_mul(1024)
                },
            }),
        }
    }
}
impl PolicyConfig {
    pub fn build(&self) -> Result<pb::Config> {
        Ok(pb::Config {
            level: self
                .levels
                .iter()
                .flat_map(|levels| levels.iter())
                .filter_map(|(level, policy)| {
                    policy.as_ref().map(|policy| (*level, policy.build()))
                })
                .collect(),
            system: self.system.as_ref().map(|policy| pb::SystemPolicy {
                stats: Some(pb::SystemPolicyStats {
                    inbound_uplink: policy.stats_inbound_uplink,
                    inbound_downlink: policy.stats_inbound_downlink,
                    outbound_uplink: policy.stats_outbound_uplink,
                    outbound_downlink: policy.stats_outbound_downlink,
                }),
            }),
        })
    }
}
