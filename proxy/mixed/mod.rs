// The SOCKS server already dispatches HTTP on the same listener.
pub mod config_pb;
pub use crate::proxy::http::PrefixedStream;
pub use crate::proxy::socks::Server;

#[cfg(test)]
mod mixed_test;
