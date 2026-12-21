pub mod client;
pub mod common;
pub mod server;
pub mod xor;

#[cfg(test)]
pub mod common_test;

pub use client::ClientInstance;
pub use common::{
    AeadConn, CommonConn, MAX_NONCE, create_padding, decode_header, decode_length, encode_header,
    encode_length, has_aes_gcm_hardware_support, increase_nonce, parse_padding,
};
pub use server::ServerInstance;
pub use xor::{CtrStream, XorState, new_ctr};
#[cfg(test)]
mod vless_encryption_test;
