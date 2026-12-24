//! uTLS ClientHello fingerprint profiles, 1:1 with the Go
//! `transport/internet/tls.GetFingerprint` mapping and the uTLS
//! ClientHelloSpecs it selects.
//!
//! The static table below was extracted from the exact uTLS
//! version in the baseline go.mod
//! (v1.8.3-0.20261108164504-a13c59ffe98b) by building each
//! ClientHelloID's handshake state and parsing the raw hello;
//! the interop probe in testing/interop/tls-fingerprint
//! verifies every profile against the Go binary.
//!
//! `0` in a cipher/group/signature/version list is a GREASE
//! placeholder, and `E::Raw(0, ..)` a GREASE extension slot;
//! the vendor rustls profile builder substitutes per-connection
//! GREASE values like uTLS does.

use std::sync::OnceLock;

use rand::RngExt;
use rustls::client::{UtlsExtension, UtlsHelloProfile};

enum E {
    Raw(u16, &'static [u8]),
    ServerName,
    Alpn,
    Groups(&'static [u16]),
    SigAlgs(&'static [u16]),
    Versions(&'static [u16]),
    KeyShares(&'static [u16]),
    EchGrease(&'static [u16], &'static [u16]),
    Padding,
    SessionTicket,
}

struct ProfileSpec {
    ciphers: &'static [u16],
    extensions: &'static [E],
    alpn: &'static [&'static [u8]],
    shuffle: bool,
    tls13: bool,
    cert_compression: &'static [u16],
}

/// A resolved fingerprint ready to install on a rustls
/// ClientConfig.
pub struct FingerprintProfile {
    pub hello: UtlsHelloProfile,
    /// Whether the profile can negotiate TLS 1.3.
    pub tls13: bool,
    /// Advertised certificate compression algorithms.
    pub cert_compression: Vec<u16>,
}

impl ProfileSpec {
    fn build(&self, alpn_override: Option<Vec<Vec<u8>>>) -> FingerprintProfile {
        let alpn = alpn_override.unwrap_or_else(|| self.alpn.iter().map(|p| p.to_vec()).collect());
        FingerprintProfile {
            hello: UtlsHelloProfile {
                ciphers: self.ciphers.to_vec(),
                extensions: self
                    .extensions
                    .iter()
                    .map(|ext| match ext {
                        E::Raw(typ, body) => UtlsExtension::Raw(*typ, body.to_vec()),
                        E::ServerName => UtlsExtension::ServerName,
                        E::Alpn => UtlsExtension::Alpn,
                        E::Groups(groups) => UtlsExtension::Groups(groups.to_vec()),
                        E::SigAlgs(schemes) => UtlsExtension::SigAlgs(schemes.to_vec()),
                        E::Versions(versions) => UtlsExtension::Versions(versions.to_vec()),
                        E::KeyShares(groups) => UtlsExtension::KeyShares(groups.to_vec()),
                        E::EchGrease(lens, aeads) => {
                            UtlsExtension::EchGrease(lens.to_vec(), aeads.to_vec())
                        }
                        E::Padding => UtlsExtension::Padding,
                        E::SessionTicket => UtlsExtension::SessionTicket,
                    })
                    .collect(),
                shuffle_extensions: self.shuffle,
                alpn,
                ech_inner_psk_modes: false,
                quic: false,
            },
            tls13: self.tls13,
            cert_compression: self.cert_compression.to_vec(),
        }
    }
}

/// Chrome trust_anchors (0xca34) body, shared by the TCP
/// chrome_auto profile and the QUIC ChromeParrot profile
/// (identical pinned ID list in Go uTLS / apernet quic-go).
const TRUST_ANCHORS_BODY: &[u8] = &[
    0, 184, 5, 130, 223, 19, 2, 1, 5, 130, 223, 19, 2, 6, 5, 130, 223, 19, 2, 13, 5, 130, 223, 19,
    2, 14, 5, 130, 223, 19, 2, 15, 5, 130, 223, 19, 2, 18, 5, 130, 223, 19, 2, 19, 5, 130, 223, 19,
    2, 20, 8, 131, 154, 100, 140, 155, 45, 1, 7, 8, 131, 154, 100, 140, 155, 45, 1, 8, 8, 131, 154,
    100, 140, 155, 45, 1, 9, 8, 131, 154, 100, 140, 155, 45, 1, 10, 8, 131, 154, 100, 140, 155, 45,
    1, 11, 8, 131, 154, 100, 140, 155, 45, 1, 12, 8, 131, 154, 100, 140, 155, 45, 1, 13, 8, 131,
    154, 100, 140, 155, 45, 1, 18, 8, 131, 154, 100, 140, 155, 45, 1, 19, 4, 214, 121, 9, 1, 4,
    214, 121, 9, 4, 4, 214, 121, 9, 5, 4, 214, 121, 9, 6, 4, 214, 121, 9, 7, 4, 214, 121, 9, 8, 4,
    214, 121, 9, 10, 4, 214, 121, 9, 11, 4, 214, 121, 9, 12, 4, 214, 121, 9, 13, 4, 214, 121, 9,
    15,
];

fn spec_table(key: &str) -> Option<ProfileSpec> {
    match key {
        "chrome_auto" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0xca34, TRUST_ANCHORS_BODY),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x11ec, 0x1d, 0x17, 0x18]),
                E::SessionTicket,
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Alpn,
                E::Raw(0x12, &[]),
                E::Raw(0xb, &[1, 0]),
                E::Raw(0x44cd, &[0, 3, 2, 104, 50]),
                E::EchGrease(&[144, 176, 208, 240], &[1]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::KeyShares(&[0, 0x11ec, 0x1d]),
                E::SigAlgs(&[
                    0, 0x904, 0x905, 0x906, 0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601,
                ]),
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: true,
            tls13: true,
            cert_compression: &[2],
        }),
        "firefox_auto" => Some(ProfileSpec {
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x11ec, 0x1d, 0x17, 0x18, 0x19, 0x100, 0x101]),
                E::Raw(0xb, &[1, 0]),
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x22, &[0, 8, 4, 3, 5, 3, 6, 3, 2, 3]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0x11ec, 0x1d, 0x17]),
                E::Versions(&[0x304, 0x303]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
                E::Raw(0x1c, &[64, 1]),
                E::Raw(0x1b, &[6, 0, 1, 0, 2, 0, 3]),
                E::EchGrease(&[239], &[1, 3]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[1, 2, 3],
        }),
        "safari_auto" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
                0xc009, 0xc014, 0xc013, 0x9d, 0x9c, 0x35, 0x2f, 0xc008, 0xc012, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x11ec, 0x1d, 0x17, 0x18, 0x19]),
                E::Raw(0xb, &[1, 0]),
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x805, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x11ec, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x1b, &[2, 0, 1]),
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[1],
        }),
        "ios_auto" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
                0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x9d, 0x9c, 0x3d, 0x3c,
                0x35, 0x2f, 0xc008, 0xc012, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18, 0x19]),
                E::Raw(0xb, &[1, 0]),
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x203, 0x805, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "android11" => Some(ProfileSpec {
            ciphers: &[
                0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xc013, 0xc014, 0x9c, 0x9d, 0x2f,
                0x35,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
            ],
            alpn: &[],
            shuffle: false,
            tls13: false,
            cert_compression: &[],
        }),
        "edge_auto" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "360_auto" => Some(ProfileSpec {
            ciphers: &[
                0xc00a, 0xc014, 0x39, 0x6b, 0x35, 0x3d, 0xc007, 0xc009, 0xc023, 0xc011, 0xc013,
                0xc027, 0x33, 0x67, 0x32, 0x5, 0x4, 0x2f, 0x3c, 0xa,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x17, 0x18, 0x19]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Raw(0x3374, &[]),
                E::Alpn,
                E::Raw(0x754f, &[]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x401, 0x501, 0x201, 0x403, 0x503, 0x203, 0x402, 0x202]),
            ],
            alpn: &[b"spdy/2", b"spdy/3", b"spdy/3.1", b"http/1.1"],
            shuffle: false,
            tls13: false,
            cert_compression: &[],
        }),
        "qq_auto" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "firefox148" => Some(ProfileSpec {
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x11ec, 0x1d, 0x17, 0x18, 0x19, 0x100, 0x101]),
                E::Raw(0xb, &[1, 0]),
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x22, &[0, 8, 4, 3, 5, 3, 6, 3, 2, 3]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0x11ec, 0x1d, 0x17]),
                E::Versions(&[0x304, 0x303]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
                E::Raw(0x1c, &[64, 1]),
                E::Raw(0x1b, &[6, 0, 1, 0, 2, 0, 3]),
                E::EchGrease(&[239], &[1, 3]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[1, 2, 3],
        }),
        "chrome131" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x12, &[]),
                E::SessionTicket,
                E::Raw(0xb, &[1, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0xff01, &[0]),
                E::ServerName,
                E::Groups(&[0, 0x11ec, 0x1d, 0x17, 0x18]),
                E::KeyShares(&[0, 0x11ec, 0x1d]),
                E::EchGrease(&[144, 176, 208, 240], &[1]),
                E::Alpn,
                E::Raw(0x17, &[]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: true,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome133" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Groups(&[0, 0x11ec, 0x1d, 0x17, 0x18]),
                E::Raw(0xff01, &[0]),
                E::KeyShares(&[0, 0x11ec, 0x1d]),
                E::SessionTicket,
                E::EchGrease(&[144, 176, 208, 240], &[1]),
                E::Raw(0x44cd, &[0, 3, 2, 104, 50]),
                E::Raw(0x12, &[]),
                E::Raw(0xb, &[1, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x17, &[]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Alpn,
                E::Versions(&[0, 0x304, 0x303]),
                E::ServerName,
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: true,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome155" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::SessionTicket,
                E::EchGrease(&[144, 176, 208, 240], &[1]),
                E::Raw(0xb, &[1, 0]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0, 0x904, 0x905, 0x906, 0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601,
                ]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::KeyShares(&[0, 0x11ec, 0x1d]),
                E::Raw(0x44cd, &[0, 3, 2, 104, 50]),
                E::Raw(0xff01, &[0]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x17, &[]),
                E::Raw(0xca34, TRUST_ANCHORS_BODY),
                E::ServerName,
                E::Raw(0x12, &[]),
                E::Groups(&[0, 0x11ec, 0x1d, 0x17, 0x18]),
                E::Alpn,
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: true,
            tls13: true,
            cert_compression: &[2],
        }),
        "safari26_3" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
                0xc009, 0xc014, 0xc013, 0x9d, 0x9c, 0x35, 0x2f, 0xc008, 0xc012, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x11ec, 0x1d, 0x17, 0x18, 0x19]),
                E::Raw(0xb, &[1, 0]),
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x805, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x11ec, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x1b, &[2, 0, 1]),
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[1],
        }),
        "firefox55" => Some(ProfileSpec {
            ciphers: &[
                0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014,
                0x33, 0x39, 0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: false,
            cert_compression: &[],
        }),
        "firefox56" => Some(ProfileSpec {
            ciphers: &[
                0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014,
                0x33, 0x39, 0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: false,
            cert_compression: &[],
        }),
        "firefox63" => Some(ProfileSpec {
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x33, 0x39, 0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19, 0x100, 0x101]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::KeyShares(&[0x1d, 0x17]),
                E::Versions(&[0x304, 0x303, 0x302, 0x301]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x1c, &[64, 1]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "firefox65" => Some(ProfileSpec {
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x33, 0x39, 0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19, 0x100, 0x101]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::KeyShares(&[0x1d, 0x17]),
                E::Versions(&[0x304, 0x303, 0x302, 0x301]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x1c, &[64, 1]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "firefox99" => Some(ProfileSpec {
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19, 0x100, 0x101]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x22, &[0, 8, 4, 3, 5, 3, 6, 3, 2, 3]),
                E::KeyShares(&[0x1d, 0x17]),
                E::Versions(&[0x304, 0x303, 0x302, 0x301]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x1c, &[64, 1]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "firefox102" => Some(ProfileSpec {
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19, 0x100, 0x101]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x22, &[0, 8, 4, 3, 5, 3, 6, 3, 2, 3]),
                E::KeyShares(&[0x1d, 0x17]),
                E::Versions(&[0x304, 0x303]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x1c, &[64, 1]),
                E::Padding,
            ],
            alpn: &[b"h2"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "firefox105" => Some(ProfileSpec {
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19, 0x100, 0x101]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x22, &[0, 8, 4, 3, 5, 3, 6, 3, 2, 3]),
                E::KeyShares(&[0x1d, 0x17]),
                E::Versions(&[0x304, 0x303]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x1c, &[64, 1]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "firefox120" => Some(ProfileSpec {
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19, 0x100, 0x101]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x22, &[0, 8, 4, 3, 5, 3, 6, 3, 2, 3]),
                E::KeyShares(&[0x1d, 0x17]),
                E::Versions(&[0x304, 0x303]),
                E::SigAlgs(&[
                    0x403, 0x503, 0x603, 0x804, 0x805, 0x806, 0x401, 0x501, 0x601, 0x203, 0x201,
                ]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x1c, &[64, 1]),
                E::EchGrease(&[239], &[1, 3]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "chrome58" => Some(ProfileSpec {
            ciphers: &[
                0, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x9c, 0x9d,
                0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::Raw(0xff01, &[0]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::SessionTicket,
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x12, &[]),
                E::Alpn,
                E::Raw(0x7550, &[]),
                E::Raw(0xb, &[1, 0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: false,
            cert_compression: &[],
        }),
        "chrome62" => Some(ProfileSpec {
            ciphers: &[
                0, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x9c, 0x9d,
                0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::Raw(0xff01, &[0]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::SessionTicket,
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x12, &[]),
                E::Alpn,
                E::Raw(0x7550, &[]),
                E::Raw(0xb, &[1, 0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: false,
            cert_compression: &[],
        }),
        "chrome70" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::Raw(0xff01, &[0]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::SessionTicket,
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x12, &[]),
                E::Alpn,
                E::Raw(0x7550, &[]),
                E::Raw(0xb, &[1, 0]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome72" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome83" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome87" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome96" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome100" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome102" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome106shuffle" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0xb, &[1, 0]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::SessionTicket,
                E::KeyShares(&[0, 0x1d]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x12, &[]),
                E::Raw(0xff01, &[0]),
                E::Raw(0x17, &[]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Alpn,
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: true,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome120" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x17, &[]),
                E::Raw(0x12, &[]),
                E::Raw(0xff01, &[0]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x2d, &[1, 1]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0xb, &[1, 0]),
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::EchGrease(&[144, 176, 208, 240], &[1]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::ServerName,
                E::KeyShares(&[0, 0x1d]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: true,
            tls13: true,
            cert_compression: &[2],
        }),
        "ios11_1" => Some(ProfileSpec {
            ciphers: &[
                0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0xcca9, 0xc030, 0xc02f, 0xc028,
                0xc027, 0xc014, 0xc013, 0xcca8, 0x9d, 0x9c, 0x3d, 0x3c, 0x35, 0x2f,
            ],
            extensions: &[
                E::Raw(0xff01, &[0]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x3374, &[]),
                E::Raw(0x12, &[]),
                E::Alpn,
                E::Raw(0xb, &[1, 0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19]),
            ],
            alpn: &[
                b"h2",
                b"h2-16",
                b"h2-15",
                b"h2-14",
                b"spdy/3.1",
                b"spdy/3",
                b"http/1.1",
            ],
            shuffle: false,
            tls13: false,
            cert_compression: &[],
        }),
        "ios12_1" => Some(ProfileSpec {
            ciphers: &[
                0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0xcca9, 0xc030, 0xc02f, 0xc028,
                0xc027, 0xc014, 0xc013, 0xcca8, 0x9d, 0x9c, 0x3d, 0x3c, 0x35, 0x2f, 0xc008, 0xc012,
                0xa,
            ],
            extensions: &[
                E::Raw(0xff01, &[0]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x203, 0x805, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x3374, &[]),
                E::Raw(0x12, &[]),
                E::Alpn,
                E::Raw(0xb, &[1, 0]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19]),
            ],
            alpn: &[
                b"h2",
                b"h2-16",
                b"h2-15",
                b"h2-14",
                b"spdy/3.1",
                b"spdy/3",
                b"http/1.1",
            ],
            shuffle: false,
            tls13: false,
            cert_compression: &[],
        }),
        "ios13" => Some(ProfileSpec {
            ciphers: &[
                0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0xcca9,
                0xc030, 0xc02f, 0xc028, 0xc027, 0xc014, 0xc013, 0xcca8, 0x9d, 0x9c, 0x3d, 0x3c,
                0x35, 0x2f, 0xc008, 0xc012, 0xa,
            ],
            extensions: &[
                E::Raw(0xff01, &[0]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x203, 0x805, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x12, &[]),
                E::Alpn,
                E::Raw(0xb, &[1, 0]),
                E::KeyShares(&[0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0x304, 0x303, 0x302, 0x301]),
                E::Groups(&[0x1d, 0x17, 0x18, 0x19]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "ios14" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
                0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x9d, 0x9c, 0x3d, 0x3c,
                0x35, 0x2f, 0xc008, 0xc012, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18, 0x19]),
                E::Raw(0xb, &[1, 0]),
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x203, 0x805, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "edge85" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "edge106" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "safari16" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
                0xc009, 0xc014, 0xc013, 0x9d, 0x9c, 0x35, 0x2f, 0xc008, 0xc012, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18, 0x19]),
                E::Raw(0xb, &[1, 0]),
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x203, 0x805, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 1]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[1],
        }),
        "360_7_5" => Some(ProfileSpec {
            ciphers: &[
                0xc00a, 0xc014, 0x39, 0x6b, 0x35, 0x3d, 0xc007, 0xc009, 0xc023, 0xc011, 0xc013,
                0xc027, 0x33, 0x67, 0x32, 0x5, 0x4, 0x2f, 0x3c, 0xa,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0xff01, &[0]),
                E::Groups(&[0x17, 0x18, 0x19]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Raw(0x3374, &[]),
                E::Alpn,
                E::Raw(0x754f, &[]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x401, 0x501, 0x201, 0x403, 0x503, 0x203, 0x402, 0x202]),
            ],
            alpn: &[b"spdy/2", b"spdy/3", b"spdy/3.1", b"http/1.1"],
            shuffle: false,
            tls13: false,
            cert_compression: &[],
        }),
        "360_11" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35, 0xa,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[
                    0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601, 0x201,
                ]),
                E::Raw(0x12, &[]),
                E::Raw(0x7550, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "qq11_1" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::ServerName,
                E::Raw(0x17, &[]),
                E::Raw(0xff01, &[0]),
                E::Groups(&[0, 0x1d, 0x17, 0x18]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Alpn,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0x12, &[]),
                E::KeyShares(&[0, 0x1d]),
                E::Raw(0x2d, &[1, 1]),
                E::Versions(&[0, 0x304, 0x303, 0x302, 0x301]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::Raw(0, &[0]),
                E::Padding,
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome115pq" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Groups(&[0, 0x6399, 0x1d, 0x17, 0x18]),
                E::SessionTicket,
                E::Raw(0xb, &[1, 0]),
                E::Raw(0xff01, &[0]),
                E::Raw(0x17, &[]),
                E::Raw(0x12, &[]),
                E::ServerName,
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Alpn,
                E::Raw(0x2d, &[1, 1]),
                E::KeyShares(&[0, 0x6399, 0x1d]),
                E::Versions(&[0, 0x304, 0x303]),
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: true,
            tls13: true,
            cert_compression: &[2],
        }),
        "chrome120pq" => Some(ProfileSpec {
            ciphers: &[
                0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: &[
                E::Raw(0, &[]),
                E::Raw(0xb, &[1, 0]),
                E::SessionTicket,
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Raw(0x2d, &[1, 1]),
                E::Raw(0x17, &[]),
                E::Raw(0x1b, &[2, 0, 2]),
                E::Alpn,
                E::SigAlgs(&[0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]),
                E::Raw(0xff01, &[0]),
                E::Raw(0x12, &[]),
                E::Versions(&[0, 0x304, 0x303]),
                E::EchGrease(&[144, 176, 208, 240], &[1]),
                E::Groups(&[0, 0x6399, 0x1d, 0x17, 0x18]),
                E::ServerName,
                E::Raw(0x4469, &[0, 3, 2, 104, 50]),
                E::KeyShares(&[0, 0x6399, 0x1d]),
                E::Raw(0, &[0]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: true,
            tls13: true,
            cert_compression: &[2],
        }),
        "golang" => Some(ProfileSpec {
            ciphers: &[
                0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014,
                0x1301, 0x1302, 0x1303,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0xb, &[1, 0]),
                E::Raw(0xff01, &[0]),
                E::Raw(0x17, &[]),
                E::Raw(0x12, &[]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Groups(&[0x11ec, 0x11eb, 0x11ed, 0x1d, 0x17, 0x18, 0x19]),
                E::SigAlgs(&[
                    0x904, 0x905, 0x906, 0x804, 0x403, 0x807, 0x805, 0x806, 0x401, 0x501, 0x601,
                    0x503, 0x603,
                ]),
                E::Raw(
                    0x32,
                    &[
                        0, 30, 9, 4, 9, 5, 9, 6, 8, 4, 4, 3, 8, 7, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1, 5,
                        3, 6, 3, 2, 1, 2, 3,
                    ],
                ),
                E::Alpn,
                E::Versions(&[0x304, 0x303]),
                E::KeyShares(&[0x11ec, 0x1d]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),
        "gonative" => Some(ProfileSpec {
            ciphers: &[
                0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014,
                0x1301, 0x1302, 0x1303,
            ],
            extensions: &[
                E::ServerName,
                E::Raw(0xb, &[1, 0]),
                E::Raw(0xff01, &[0]),
                E::Raw(0x17, &[]),
                E::Raw(0x12, &[]),
                E::Raw(0x5, &[1, 0, 0, 0, 0]),
                E::Groups(&[0x11ec, 0x11eb, 0x11ed, 0x18, 0x19, 0x1d, 0x17]),
                E::SigAlgs(&[
                    0x904, 0x905, 0x906, 0x804, 0x403, 0x807, 0x805, 0x806, 0x401, 0x501, 0x601,
                    0x503, 0x603,
                ]),
                E::Raw(
                    0x32,
                    &[
                        0, 24, 8, 4, 4, 3, 8, 7, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1, 5, 3, 6, 3, 2, 1, 2,
                        3,
                    ],
                ),
                E::Alpn,
                E::Versions(&[0x304, 0x303]),
                E::KeyShares(&[0x11ec, 0x18]),
            ],
            alpn: &[b"h2", b"http/1.1"],
            shuffle: false,
            tls13: true,
            cert_compression: &[],
        }),

        _ => None,
    }
}

/// Fingerprint names whose uTLS spec carries a PSK extension.
/// Xray's copyConfig drops the session cache, so building the
/// handshake fails in Go with "tls: empty psk detected; remove
/// the psk extension for this connection or set OmitEmptyPsk to
/// true to conceal it in utls" before anything is sent.
pub fn is_empty_psk(name: &str) -> bool {
    matches!(
        name,
        "hellochrome_100_psk"
            | "hellochrome_112_psk_shuf"
            | "hellochrome_114_padding_psk_shuf"
            | "hellochrome_115_pq_psk"
    )
}

/// (Client, Version) of the uTLS ClientHelloID, for the REALITY
/// "does not support TLS 1.3" error text.
pub fn client_version(name: &str) -> Option<(&'static str, &'static str)> {
    Some(match name {
        "" | "chrome" | "hellochrome_auto" => ("Chrome", "155"),
        "hellochrome_58" => ("Chrome", "58"),
        "hellochrome_62" => ("Chrome", "62"),
        "hellochrome_70" => ("Chrome", "70"),
        "hellochrome_72" => ("Chrome", "72"),
        "hellochrome_83" => ("Chrome", "83"),
        "hellochrome_87" => ("Chrome", "87"),
        "hellochrome_96" => ("Chrome", "96"),
        "hellochrome_100" => ("Chrome", "100"),
        "hellochrome_100_psk" => ("Chrome", "100_PSK"),
        "hellochrome_102" => ("Chrome", "102"),
        "hellochrome_106_shuffle" => ("Chrome", "106_shuffle"),
        "hellochrome_112_psk_shuf" => ("Chrome", "112_PSK_shuf"),
        "hellochrome_114_padding_psk_shuf" => ("Chrome", "114_Padding_PSK_shuf"),
        "hellochrome_115_pq" => ("Chrome", "115_PQ"),
        "hellochrome_115_pq_psk" => ("Chrome", "115_PQ_PSK"),
        "hellochrome_120" => ("Chrome", "120"),
        "hellochrome_120_pq" => ("Chrome", "120_PQ"),
        "hellochrome_131" => ("Chrome", "131"),
        "hellochrome_133" => ("Chrome", "133"),
        "hellochrome_155" => ("Chrome", "155"),
        "firefox" | "hellofirefox_auto" => ("Firefox", "148"),
        "hellofirefox_55" => ("Firefox", "55"),
        "hellofirefox_56" => ("Firefox", "56"),
        "hellofirefox_63" => ("Firefox", "63"),
        "hellofirefox_65" => ("Firefox", "65"),
        "hellofirefox_99" => ("Firefox", "99"),
        "hellofirefox_102" => ("Firefox", "102"),
        "hellofirefox_105" => ("Firefox", "105"),
        "hellofirefox_120" => ("Firefox", "120"),
        "hellofirefox_148" => ("Firefox", "148"),
        "safari" | "hellosafari_auto" => ("Safari", "26_3"),
        "hellosafari_16_0" => ("Safari", "16_0"),
        "hellosafari_26_3" => ("Safari", "26_3"),
        "ios" | "helloios_auto" => ("iOS", "14"),
        "helloios_11_1" => ("iOS", "11_1"),
        "helloios_12_1" => ("iOS", "12_1"),
        "helloios_13" => ("iOS", "13"),
        "helloios_14" => ("iOS", "14"),
        "android" | "helloandroid_11_okhttp" => ("Android", "11_OkHttp"),
        "edge" | "helloedge_auto" => ("Edge", "85"),
        "helloedge_85" => ("Edge", "85"),
        "helloedge_106" => ("Edge", "106"),
        "360" | "hello360_auto" => ("360Browser", "7_5"),
        "hello360_7_5" => ("360Browser", "7_5"),
        "hello360_11_0" => ("360Browser", "11_0"),
        "qq" | "helloqq_auto" => ("QQBrowser", "11_1"),
        "helloqq_11_1" => ("QQBrowser", "11_1"),
        "hellogolang" => ("Golang", "0"),
        "random" => ("Randomized", "0"),
        "randomized" | "hellorandomizedalpn" => ("RandomizedALPN", "0"),
        "randomizednoalpn" | "hellorandomizednoalpn" => ("RandomizedNoALPN", "0"),
        "hellorandomized" => ("Randomized", "0"),
        _ => return None,
    })
}

/// Whether Go's GetFingerprint knows this name (already
/// lowercased). `unsafe` is known to the JSON builders but
/// maps to a nil fingerprint (native Go TLS).
pub fn is_known(name: &str) -> bool {
    name == "unsafe" || client_version(name).is_some()
}

fn spec_for(name: &str) -> Option<ProfileSpec> {
    let key = match name {
        "" | "chrome" | "hellochrome_auto" => "chrome_auto",
        "hellochrome_58" => "chrome58",
        "hellochrome_62" => "chrome62",
        "hellochrome_70" => "chrome70",
        "hellochrome_72" => "chrome72",
        "hellochrome_83" => "chrome83",
        "hellochrome_87" => "chrome87",
        "hellochrome_96" => "chrome96",
        "hellochrome_100" => "chrome100",
        "hellochrome_102" => "chrome102",
        "hellochrome_106_shuffle" => "chrome106shuffle",
        "hellochrome_115_pq" => "chrome115pq",
        "hellochrome_120" => "chrome120",
        "hellochrome_120_pq" => "chrome120pq",
        "hellochrome_131" => "chrome131",
        "hellochrome_133" => "chrome133",
        "hellochrome_155" => "chrome155",
        "firefox" | "hellofirefox_auto" => "firefox_auto",
        "hellofirefox_55" => "firefox55",
        "hellofirefox_56" => "firefox56",
        "hellofirefox_63" => "firefox63",
        "hellofirefox_65" => "firefox65",
        "hellofirefox_99" => "firefox99",
        "hellofirefox_102" => "firefox102",
        "hellofirefox_105" => "firefox105",
        "hellofirefox_120" => "firefox120",
        "hellofirefox_148" => "firefox148",
        "safari" | "hellosafari_auto" => "safari_auto",
        "hellosafari_16_0" => "safari16",
        "hellosafari_26_3" => "safari26_3",
        "ios" | "helloios_auto" => "ios_auto",
        "helloios_11_1" => "ios11_1",
        "helloios_12_1" => "ios12_1",
        "helloios_13" => "ios13",
        "helloios_14" => "ios14",
        "android" | "helloandroid_11_okhttp" => "android11",
        "edge" | "helloedge_auto" => "edge_auto",
        "helloedge_85" => "edge85",
        "helloedge_106" => "edge106",
        "360" | "hello360_auto" => "360_auto",
        "hello360_7_5" => "360_7_5",
        "hello360_11_0" => "360_11",
        "qq" | "helloqq_auto" => "qq_auto",
        "helloqq_11_1" => "qq11_1",
        "hellogolang" => "golang",
        "unsafe" => "gonative",
        _ => return None,
    };
    spec_table(key)
}

const MODERN: &[&str] = &[
    "hellofirefox_148",
    "hellochrome_131",
    "hellochrome_133",
    "hellochrome_155",
    "hellosafari_26_3",
];

/// Resolve a fingerprint name (already lowercased) to a
/// profile. `config_alpn` is the configured ALPN list; it is
/// only used for the native-Go profiles (`unsafe`,
/// `hellogolang`), whose ALPN Go takes from the config. All
/// uTLS parrot profiles carry their fixed ALPN like Go; the
/// websocket ALPN rewrite is applied by the caller through
/// `websocket_alpn`.
pub fn profile_for(name: &str, config_alpn: &[Vec<u8>]) -> Option<FingerprintProfile> {
    // Internal OneRing marker (set from the tlsSettings
    // serverName `onering:REAL:BUG` form, never a user-written
    // fingerprint): fixed ClientHello with the bug name in the
    // private 0xff00 extension. See super::onering.
    if let Some(bug) = super::onering::one_ring_bug_domain(name) {
        return Some(super::onering::one_ring_profile(bug, config_alpn));
    }
    match name {
        "random" => {
            // Go picks one ModernFingerprints entry at init.
            static CHOICE: OnceLock<&'static str> = OnceLock::new();
            let choice = *CHOICE.get_or_init(|| MODERN[rand::rng().random_range(0..MODERN.len())]);
            spec_for(choice).map(|spec| spec.build(None))
        }
        "randomized" => Some(randomized_preset(true)),
        "randomizednoalpn" => Some(randomized_preset(false)),
        "hellorandomized" => Some(generate_randomized(None, None)),
        "hellorandomizedalpn" => Some(generate_randomized(Some(true), None)),
        "hellorandomizednoalpn" => Some(generate_randomized(Some(false), None)),
        "hellogolang" | "unsafe" => {
            spec_for(name).map(|spec| spec.build(Some(config_alpn.to_vec())))
        }
        _ => spec_for(name).map(|spec| spec.build(None)),
    }
}

fn randomized_preset(alpn: bool) -> FingerprintProfile {
    // Go generates the randomized/randomizednoalpn spec once at
    // init with TLS 1.3 forced; keep one per process.
    static WITH_ALPN: OnceLock<FingerprintProfile> = OnceLock::new();
    static NO_ALPN: OnceLock<FingerprintProfile> = OnceLock::new();
    let cell = if alpn { &WITH_ALPN } else { &NO_ALPN };
    let profile = cell.get_or_init(|| generate_randomized(Some(alpn), Some(true)));
    FingerprintProfile {
        hello: UtlsHelloProfile {
            ciphers: profile.hello.ciphers.clone(),
            extensions: profile
                .hello
                .extensions
                .iter()
                .map(|ext| match ext {
                    UtlsExtension::Raw(typ, body) => UtlsExtension::Raw(*typ, body.clone()),
                    UtlsExtension::ServerName => UtlsExtension::ServerName,
                    UtlsExtension::Alpn => UtlsExtension::Alpn,
                    UtlsExtension::Groups(groups) => UtlsExtension::Groups(groups.clone()),
                    UtlsExtension::SigAlgs(schemes) => UtlsExtension::SigAlgs(schemes.clone()),
                    UtlsExtension::Versions(versions) => UtlsExtension::Versions(versions.clone()),
                    UtlsExtension::KeyShares(groups) => UtlsExtension::KeyShares(groups.clone()),
                    UtlsExtension::EchGrease(lens, aeads) => {
                        UtlsExtension::EchGrease(lens.clone(), aeads.clone())
                    }
                    UtlsExtension::Padding => UtlsExtension::Padding,
                    UtlsExtension::SessionTicket => UtlsExtension::SessionTicket,
                    UtlsExtension::QuicTransportParameters => {
                        UtlsExtension::QuicTransportParameters
                    }
                })
                .collect(),
            shuffle_extensions: profile.hello.shuffle_extensions,
            alpn: profile.hello.alpn.clone(),
            ech_inner_psk_modes: profile.hello.ech_inner_psk_modes,
            quic: false,
        },
        tls13: profile.tls13,
        cert_compression: profile.cert_compression.clone(),
    }
}

/// uTLS generateRandomizedSpec with DefaultWeights. `alpn` and
/// `tls13` override the weighted coins when set (the
/// RandomizedALPN/NoALPN IDs and Xray's init weight changes).
fn generate_randomized(alpn: Option<bool>, tls13: Option<bool>) -> FingerprintProfile {
    let mut rng = rand::rng();
    let coin = |rng: &mut rand::rngs::ThreadRng, weight: f64| rng.random::<f64>() < weight;

    let tls13 = tls13.unwrap_or_else(|| coin(&mut rng, 0.4));
    let with_alpn = alpn.unwrap_or_else(|| coin(&mut rng, 0.7));

    // Cipher pool: uTLS cipherSuites, TLS 1.2 suites shuffled
    // before obsolete ones (suiteTLS12 flag in uTLS
    // cipher_suites.go; the CBC-SHA and RC4/3DES suites are
    // the obsolete tail).
    let mut ciphers: Vec<u16> = vec![
        0xcca8, 0xcca9, 0xc02f, 0xc02b, 0xc030, 0xc02c, 0xc027, 0xc023, 0x009c, 0x009d, 0x003c,
    ];
    let mut obsolete: Vec<u16> = vec![
        0xc013, 0xc009, 0xc014, 0xc00a, 0x002f, 0x0035, 0xc012, 0x000a, 0x0005, 0xc011, 0xc007,
    ];
    shuffle(&mut rng, &mut ciphers);
    shuffle(&mut rng, &mut obsolete);
    ciphers.extend(obsolete);
    if tls13 {
        ciphers.retain(|c| !matches!(c, 0xc007 | 0xc011 | 0x0005));
        let mut tls13_ciphers = vec![0x1301, 0x1302, 0x1303];
        shuffle(&mut rng, &mut tls13_ciphers);
        tls13_ciphers.extend(ciphers);
        ciphers = tls13_ciphers;
    }
    // removeRandomCiphers always runs (weight 0.4): removal
    // probability grows with position, first cipher never
    // removed.
    {
        let float_len = ciphers.len() as f64;
        let mut i = 1;
        while i < ciphers.len() {
            if coin(&mut rng, 0.4 * i as f64 / float_len) {
                ciphers.remove(i);
            } else {
                i += 1;
            }
        }
    }

    // uTLS base sigalgs, weighted appends, then shuffled.
    // PSSWithSHA256 is appended on its coin or whenever TLS
    // 1.3 is on, with PSS384/512 nested under it.
    let mut sigalgs: Vec<u16> = vec![0x0403, 0x0401, 0x0503, 0x0501, 0x0201, 0x0601];
    if coin(&mut rng, 0.63) {
        sigalgs.push(0x0203);
    }
    if coin(&mut rng, 0.59) {
        sigalgs.push(0x0603);
    }
    if coin(&mut rng, 0.51) || tls13 {
        sigalgs.push(0x0804);
        if coin(&mut rng, 0.9) {
            sigalgs.push(0x0805);
            sigalgs.push(0x0806);
        }
    }
    shuffle(&mut rng, &mut sigalgs);

    // Two independent CurveIDs_Append_X25519 coins: one gates
    // the MLKEM group, the other the X25519 group.
    let mut groups: Vec<u16> = Vec::new();
    if coin(&mut rng, 0.71) && tls13 {
        groups.push(0x11ec);
    }
    if coin(&mut rng, 0.71) || tls13 {
        groups.push(0x001d);
    }
    groups.push(0x0017);
    groups.push(0x0018);
    if coin(&mut rng, 0.46) {
        groups.push(0x0019);
    }

    let mut extensions: Vec<UtlsExtension> = vec![
        UtlsExtension::ServerName,
        UtlsExtension::SessionTicket,
        UtlsExtension::SigAlgs(sigalgs),
        UtlsExtension::Raw(0x000b, vec![1, 0]),
        UtlsExtension::Groups(groups.clone()),
    ];
    let mut profile_alpn: Vec<Vec<u8>> = Vec::new();
    if with_alpn {
        profile_alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        extensions.push(UtlsExtension::Alpn);
    }
    if coin(&mut rng, 0.62) || tls13 {
        // Always present for TLS 1.3 in Go.
        extensions.push(UtlsExtension::Padding);
    }
    if coin(&mut rng, 0.74) {
        extensions.push(UtlsExtension::Raw(0x0005, vec![1, 0, 0, 0, 0]));
    }
    if coin(&mut rng, 0.46) {
        extensions.push(UtlsExtension::Raw(0x0012, Vec::new()));
    }
    if coin(&mut rng, 0.75) {
        extensions.push(UtlsExtension::Raw(0xff01, vec![0]));
    }
    if coin(&mut rng, 0.77) {
        extensions.push(UtlsExtension::Raw(0x0017, Vec::new()));
    }
    if tls13 {
        // KeyShare_Append_RandomGroups coins are independent
        // of the supported_groups coins: the MLKEM share is
        // prepended with probability 0.5 even when the MLKEM
        // group was not offered.
        let mut shares: Vec<u16> = vec![0x001d];
        if coin(&mut rng, 0.5) {
            shares.push(0x0017);
        }
        if coin(&mut rng, 0.5) {
            shares.insert(0, 0x11ec);
        }
        extensions.push(UtlsExtension::KeyShares(shares));
        extensions.push(UtlsExtension::Raw(0x002d, vec![1, 1]));
        // TLSVersMin is a coin between TLS 1.0 and TLS 1.2.
        let versions = if coin(&mut rng, 0.5) {
            vec![0x0304, 0x0303, 0x0302, 0x0301]
        } else {
            vec![0x0304, 0x0303]
        };
        extensions.push(UtlsExtension::Versions(versions));
        if with_alpn && coin(&mut rng, 0.33) {
            extensions.push(UtlsExtension::Raw(0x4469, vec![0, 3, 2, b'h', b'2']));
        }
    }
    shuffle(&mut rng, &mut extensions);

    FingerprintProfile {
        hello: UtlsHelloProfile {
            ciphers,
            extensions,
            shuffle_extensions: false,
            alpn: profile_alpn,
            ech_inner_psk_modes: false,
            quic: false,
        },
        tls13,
        cert_compression: Vec::new(),
    }
}

fn shuffle<T>(rng: &mut rand::rngs::ThreadRng, values: &mut [T]) {
    for i in (1..values.len()).rev() {
        let j = rng.random_range(0..=i);
        values.swap(i, j);
    }
}

/// Go apernet/quic-go `chromeQUICClientHelloSpec` (increment
/// 235): the ChromeParrot QUIC ClientHello. Extension order is
/// shuffled per connection; ALPN is the caller's list (h3 for
/// hysteria/xhttp); ECH GREASE uses BoringGREASEECH candidate
/// payload lengths 128/160/192/224 (wire 144/176/208/240) with
/// HKDF-SHA256/AES-128-GCM only, replaced by real ECH when
/// configured. No GREASE cipher/group/version, no session
/// ticket, no PSK.
pub fn chrome_quic_profile(alpn: Vec<Vec<u8>>) -> FingerprintProfile {
    let alps_body = {
        let list_len: usize = alpn.iter().map(|p| p.len() + 1).sum();
        let mut body = (list_len as u16).to_be_bytes().to_vec();
        for proto in &alpn {
            body.push(proto.len() as u8);
            body.extend_from_slice(proto);
        }
        body
    };
    FingerprintProfile {
        hello: UtlsHelloProfile {
            ciphers: vec![0x1301, 0x1302, 0x1303],
            extensions: vec![
                UtlsExtension::ServerName,
                UtlsExtension::Groups(vec![0x11ec, 0x001d, 0x0017, 0x0018]),
                UtlsExtension::SigAlgs(vec![
                    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
                ]),
                UtlsExtension::Alpn,
                UtlsExtension::Raw(0x001b, vec![2, 0, 2]),
                UtlsExtension::Versions(vec![0x0304]),
                UtlsExtension::Raw(0x002d, vec![1, 1]),
                UtlsExtension::KeyShares(vec![0x11ec, 0x001d]),
                UtlsExtension::QuicTransportParameters,
                UtlsExtension::Raw(0x44cd, alps_body),
                UtlsExtension::EchGrease(vec![144, 176, 208, 240], vec![1]),
                UtlsExtension::Raw(0xca34, TRUST_ANCHORS_BODY.to_vec()),
            ],
            shuffle_extensions: true,
            alpn,
            ech_inner_psk_modes: false,
            quic: true,
        },
        tls13: true,
        cert_compression: vec![2],
    }
}

/// Apply Go's WebsocketHandshakeContext ALPN rewrite to a
/// profile: ALPN becomes the configured list (http/1.1 unless
/// exactly h2+http/1.1), rewriting the existing ALPN extension
/// or appending one when the profile has none.
pub fn apply_websocket_alpn(profile: &mut FingerprintProfile, configured: &[Vec<u8>]) {
    let alpn: Vec<Vec<u8>> = if configured == [b"h2".to_vec(), b"http/1.1".to_vec()] {
        configured.to_vec()
    } else {
        vec![b"http/1.1".to_vec()]
    };
    if !profile
        .hello
        .extensions
        .iter()
        .any(|ext| matches!(ext, UtlsExtension::Alpn))
    {
        // Go appends the new ALPN extension at the end; keep it
        // before a trailing padding extension so padding still
        // pads the whole hello.
        let at = match profile.hello.extensions.last() {
            Some(UtlsExtension::Padding) => profile.hello.extensions.len() - 1,
            _ => profile.hello.extensions.len(),
        };
        profile.hello.extensions.insert(at, UtlsExtension::Alpn);
    }
    // Go #7539: Chrome sends no ALPS extension for h1 requests.
    if alpn == [b"http/1.1".to_vec()] {
        profile.hello.extensions.retain(|ext| {
            !matches!(
                ext,
                UtlsExtension::Raw(0x4469, _) | UtlsExtension::Raw(0x44cd, _)
            )
        });
    }
    profile.hello.alpn = alpn;
}

/// Whether the profile carries an ECH extension slot that real
/// ECH can replace (Go uTLS fails the dial otherwise).
pub fn has_ech_slot(profile: &FingerprintProfile) -> bool {
    profile
        .hello
        .extensions
        .iter()
        .any(|ext| matches!(ext, UtlsExtension::EchGrease(_, _)))
}

/// Go native client (`unsafe`/`hellogolang`) with a real
/// `echConfigList`: makeClientHello forces TLS 1.3-only ciphers
/// and versions, drops the TLS 1.2 extensions (ec_point_formats,
/// renegotiation_info, extended_master_secret), and inserts the
/// outer ECH extension after SCT in typed marshal order.
pub fn apply_ech_native(profile: &mut FingerprintProfile) {
    profile.hello.ciphers = vec![0x1301, 0x1302, 0x1303];
    let mut extensions = Vec::new();
    for ext in profile.hello.extensions.drain(..) {
        match ext {
            UtlsExtension::Raw(0x000b | 0xff01 | 0x0017, _) => {}
            // Go native ECH outer hello carries no
            // session_ticket extension (it belongs to the
            // inner hello); psk_key_exchange_modes stays outer
            // when resumption is enabled.
            UtlsExtension::SessionTicket => {}
            UtlsExtension::SigAlgs(schemes) => {
                // Go native ECH hello drops the PKCS#1 v1.5 schemes.
                let schemes: Vec<u16> = schemes
                    .into_iter()
                    .filter(|s| !matches!(s, 0x0401 | 0x0501 | 0x0601))
                    .collect();
                extensions.push(UtlsExtension::SigAlgs(schemes));
            }
            UtlsExtension::Versions(_) => {
                extensions.push(UtlsExtension::Versions(vec![0x0304]));
            }
            UtlsExtension::Raw(0x0012, body) => {
                extensions.push(UtlsExtension::Raw(0x0012, body));
                extensions.push(UtlsExtension::EchGrease(vec![144], vec![1]));
            }
            other => extensions.push(other),
        }
    }
    profile.hello.extensions = extensions;
}
