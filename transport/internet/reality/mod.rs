pub mod config;
pub mod reality;

#[cfg(test)]
pub mod reality_test;

pub use config::{LimitFallbackConfig, RealityConfig};
pub use reality::{
    EphemeralKeys, MLDSA65_SIGNATURE_LEN, MLDSA65_VERIFY_LEN, RealityAuthSession, RealityClient,
    RealityServer, RecordingX25519, ResolvedDest, decode_reality_b64_exact, derive_auth_key,
    ephemeral_keys, kyber_draft_group, open_session_id, parse_spider_x, proxy_protocol_header,
    rand_between, recording_x25519, recording_x25519_mlkem768, resolve_reality_dest,
    seal_session_id, spider_href_paths, verify_reality_cert, x25519_key_share,
};
#[cfg(test)]
mod config_test;
#[cfg(test)]
mod scen_reality_test;
