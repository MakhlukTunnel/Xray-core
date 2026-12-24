//! Shadowsocks 2022 (SIP022), Go `proxy/shadowsocks_2022`.
//! Selected through the `shadowsocks` protocol with a
//! `2022-blake3-*` method, exactly like Go infra/conf.

pub mod codec;
#[path = "config.pb.rs"]
pub mod config_pb;

pub use codec::{
    ClientUdpSession, DecodedPacket, Method, ServerUdpCodec, SharedSaltFilter, aes_block_decrypt,
    aes_block_encrypt, client_stream, decrypt_eih, parse_key, parse_psk_list, read_request_header,
    server_stream, user_psk_hash,
};
