mod carrier;
pub mod client;
pub mod client_pool;
mod connection;
pub mod frame;
mod input;
#[cfg(test)]
mod input_test;
mod output;
#[cfg(test)]
mod output_test;
pub mod reader;
pub mod server;
mod session;
mod writer;
mod xudp;

pub(crate) use client::establish_carrier;
pub use client_pool::ClientWorker;
pub use server::ServerWorker;

/// Association ID for a UDP session, Go `xudp.GetGlobalID`.
pub fn xudp_global_id(session: &crate::common::protocol::SessionContext) -> [u8; 8] {
    xudp::global_id(session.inbound_name.as_deref(), session.source)
}

#[cfg(test)]
mod carrier_test;
#[cfg(test)]
mod client_test;
#[cfg(test)]
mod frame_test;
#[cfg(test)]
mod interop_test;
#[cfg(test)]
mod multiplex_test;
#[cfg(test)]
mod reader_test;
#[cfg(test)]
pub(crate) mod server_test;
#[cfg(test)]
mod session_test;
#[cfg(test)]
mod test_util;
