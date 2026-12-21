pub mod base64;
pub mod decode;
pub mod encode;

pub use base64::{GZIP_PREFIX, PREFIX};
pub use decode::decode;
pub use encode::encode;

#[cfg(test)]
mod decode_test;
#[cfg(test)]
mod encode_test;
