use super::config_pb::{Policy, PolicyBuffer, PolicyTimeout, Second, SystemPolicy};
use crate::features::policy::{
    SessionPolicy as CoreSessionPolicy, SystemPolicy as CoreSystemPolicy,
    SystemStats as CoreSystemStats, session_default,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

impl Second {
    pub fn duration(&self) -> Duration {
        Duration::from_secs(self.value as u64)
    }
}

pub fn default_policy() -> Policy {
    let p = session_default();
    let sec = |d: Duration| {
        Some(Second {
            value: d.as_secs() as u32,
        })
    };
    Policy {
        timeout: Some(PolicyTimeout {
            handshake: sec(p.timeouts.handshake),
            connection_idle: sec(p.timeouts.connection_idle),
            uplink_only: sec(p.timeouts.uplink_only),
            downlink_only: sec(p.timeouts.downlink_only),
        }),
        stats: None,
        buffer: Some(PolicyBuffer {
            connection: p.buffer.per_connection,
        }),
    }
}

impl PolicyTimeout {
    pub fn override_with(&mut self, another: &PolicyTimeout) {
        if let Some(h) = &another.handshake {
            self.handshake = Some(Second { value: h.value });
        }
        if let Some(ci) = &another.connection_idle {
            self.connection_idle = Some(Second { value: ci.value });
        }
        if let Some(uo) = &another.uplink_only {
            self.uplink_only = Some(Second { value: uo.value });
        }
        if let Some(do_only) = &another.downlink_only {
            self.downlink_only = Some(Second {
                value: do_only.value,
            });
        }
    }
}

impl Policy {
    pub fn override_with(&mut self, another: &Policy) {
        if let Some(at) = &another.timeout {
            match &mut self.timeout {
                Some(t) => t.override_with(at),
                None => {
                    // A nil Go timeout receiver can accept an empty override,
                    // but assigning any member dereferences that receiver.
                    assert!(
                        at.handshake.is_none()
                            && at.connection_idle.is_none()
                            && at.uplink_only.is_none()
                            && at.downlink_only.is_none(),
                        "cannot override members of an absent policy timeout"
                    );
                }
            }
        }
        if self.stats.is_none()
            && let Some(s) = &another.stats
        {
            self.stats = Some(s.clone());
        }
        if let Some(b) = &another.buffer {
            self.buffer = Some(PolicyBuffer {
                connection: b.connection,
            });
        }
    }
    pub fn to_core_policy(&self) -> CoreSessionPolicy {
        let mut cp = session_default();
        if let Some(t) = &self.timeout {
            // Second.Duration returns zero for nil pointers in the baseline.
            // Manager construction merges defaults first; direct conversion
            // of a partial message intentionally has different semantics.
            cp.timeouts.connection_idle = t
                .connection_idle
                .as_ref()
                .map_or(Duration::ZERO, Second::duration);
            cp.timeouts.handshake = t
                .handshake
                .as_ref()
                .map_or(Duration::ZERO, Second::duration);
            cp.timeouts.downlink_only = t
                .downlink_only
                .as_ref()
                .map_or(Duration::ZERO, Second::duration);
            cp.timeouts.uplink_only = t
                .uplink_only
                .as_ref()
                .map_or(Duration::ZERO, Second::duration);
        }
        if let Some(s) = &self.stats {
            (
                cp.stats.user_uplink,
                cp.stats.user_downlink,
                cp.stats.user_online,
            ) = (s.user_uplink, s.user_downlink, s.user_online);
        }
        if let Some(b) = &self.buffer {
            cp.buffer.per_connection = b.connection;
        }
        cp
    }
}

impl SystemPolicy {
    pub fn to_core_policy(&self) -> CoreSystemPolicy {
        let s = self
            .stats
            .as_ref()
            .expect("system policy stats must be present");
        let stats = CoreSystemStats {
            inbound_uplink: s.inbound_uplink,
            inbound_downlink: s.inbound_downlink,
            outbound_uplink: s.outbound_uplink,
            outbound_downlink: s.outbound_downlink,
        };
        CoreSystemPolicy {
            stats,
            ..CoreSystemPolicy::default()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLevelConfig {
    #[serde(default)]
    pub handshake_timeout: Option<u32>,
    #[serde(default)]
    pub conn_idle: Option<u32>,
    #[serde(default)]
    pub uplink_only: Option<u32>,
    #[serde(default)]
    pub downlink_only: Option<u32>,
    #[serde(default)]
    pub stats_user_uplink: bool,
    #[serde(default)]
    pub stats_user_downlink: bool,
    #[serde(default)]
    pub buffer_size: Option<i32>,
}
