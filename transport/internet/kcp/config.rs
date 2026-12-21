use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KcpConfig {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub congestion: bool,
    pub read_buffer_size: u32,
    pub write_buffer_size: u32,
    pub seed: Option<String>,
}

impl Default for KcpConfig {
    fn default() -> Self {
        Self {
            mtu: 1350,
            tti: 50,
            uplink_capacity: 5,
            downlink_capacity: 20,
            congestion: false,
            read_buffer_size: 2 * 1024 * 1024,
            write_buffer_size: 2 * 1024 * 1024,
            seed: None,
        }
    }
}

impl KcpConfig {
    pub fn new() -> Self {
        Self::default()
    }
    /// Fill zero fields with the Go protocol-config defaults
    /// (Mtu 1350, Tti 50, MaxSendingWindow 2MiB) so downstream math
    /// never divides by zero.
    pub fn normalized(&self) -> Self {
        let mut c = self.clone();
        if c.mtu == 0 {
            c.mtu = 1350;
        }
        if c.tti == 0 {
            c.tti = 50;
        }
        if c.read_buffer_size == 0 {
            c.read_buffer_size = 2 * 1024 * 1024;
        }
        if c.write_buffer_size == 0 {
            c.write_buffer_size = 2 * 1024 * 1024;
        }
        c
    }
    pub fn sending_in_flight_size(&self) -> u32 {
        let c = self.normalized();
        let size = c.uplink_capacity * 1024 * 1024 / c.mtu / (1000 / c.tti).max(1);
        size.max(8)
    }
    pub fn receiving_in_flight_size(&self) -> u32 {
        let c = self.normalized();
        let size = c.downlink_capacity * 1024 * 1024 / c.mtu / (1000 / c.tti).max(1);
        size.max(8)
    }
}
