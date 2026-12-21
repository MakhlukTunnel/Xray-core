pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod conn;
pub mod gecko;
pub mod salamander;

#[cfg(test)]
pub mod salamander_test;

pub use config::SalamanderConfig;
pub use config_pb::{Config, GeckoConfig};
pub use conn::{GeckoConn, PacketSink, SalamanderConn, SalamanderPacketConn};
pub use salamander::{SM_KEY_LEN, SM_SALT_LEN, SalamanderObfuscator};
