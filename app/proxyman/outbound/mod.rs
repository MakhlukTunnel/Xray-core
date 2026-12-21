pub mod handler;
#[cfg(test)]
pub mod handler_test;
pub mod outbound;
pub mod uot;

pub use handler::DefaultOutboundHandler;
pub use outbound::*;
pub use uot::{
    UOT_LEGACY_MAGIC_ADDRESS, UOT_MAGIC_ADDRESS, UotPacket, UotVersion, is_uot_destination,
};
