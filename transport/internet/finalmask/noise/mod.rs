pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod conn;
pub(crate) mod lua;
pub mod script;

#[cfg(test)]
mod conn_test;
#[cfg(test)]
mod lua_benchmark_test;
#[cfg(test)]
mod script_test;

pub use config_pb::{Config, Item, Segment, SegmentKind};
pub use conn::{
    NoiseConn, PacketSink, new_conn_client, new_conn_client_with_sink, new_conn_server,
};
