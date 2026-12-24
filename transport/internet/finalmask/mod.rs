pub mod filter;
pub mod finalmask;
pub mod fragment;
pub mod header;
pub mod mkcp;
pub mod noise;
pub mod proxyprotocol;
pub mod realm;
pub mod salamander;
#[cfg(not(feature = "client-only"))]
pub mod sudoku;
#[cfg(not(feature = "client-only"))]
pub mod turn;
pub mod udphop;
#[cfg(not(feature = "client-only"))]
pub mod xdns;
#[cfg(not(feature = "client-only"))]
pub mod xicmp;
#[cfg(not(feature = "client-only"))]
pub mod xmc;

#[cfg(test)]
pub mod tcp_test;
#[cfg(test)]
pub mod udp_test;

pub use finalmask::{
    BoxMaskPacketConn, DialUdpFn, FINALMASK_VERSION, FinalMask, HeaderManager, HeaderMask,
    MaskDatagramSocket, MaskPacketAdapter, MaskPacketConn, MkcpLegacyLayer, TcpMask, TcpMaskConn,
    TcpMaskLayer, TcpmaskManager, UDP_SIZE, UdpMask, UdpMaskLayer, UdpmaskManager,
    chrome_parrot_client_config, chrome_parrot_endpoint_config, quinn_client_endpoint,
    quinn_client_endpoint_parrot, quinn_socket, system_dial_udp, unwrap_tcp_mask,
};
pub use fragment::{FragmentConfig, Fragmenter};
pub use noise::Config as NoiseConfig;
pub use salamander::SalamanderObfuscator;
#[cfg(test)]
mod finalmask_test;
#[cfg(all(test, not(feature = "client-only")))]
mod finalmask_xdns_test;
#[cfg(test)]
mod manager_test;
