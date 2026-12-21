pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod intranet;
pub mod public;

pub use config::{INTERNAL_DOMAIN, is_internal_domain};
pub use config_pb::{Control, ControlState};
pub use intranet::{IntranetHandle, OpenCarrier, start_intranet};
pub use public::PublicEndpoint;
