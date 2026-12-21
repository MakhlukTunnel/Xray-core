pub mod client;
pub mod fakedns;
pub mod localdns;

pub use client::{DEFAULT_TTL, DnsClient, IPOption, RCodeError, client_type, rcode_from_error};
pub use fakedns::{FAKE_IPV4_POOL, FAKE_IPV6_POOL, FakeDnsEngine, FakeDnsFeature, fake_dns_type};
pub use localdns::LocalDnsClient;
