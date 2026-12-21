//! Compare the development client with the official localdns driver.
use xray_transport::{DnsQueryStrategy, DnsResolver, SystemDnsResolver, TransportError};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    for host in [
        "localhost",
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "2001:db8::53",
    ] {
        for (mask, strategy) in [
            (1, DnsQueryStrategy::UseIpv4),
            (2, DnsQueryStrategy::UseIpv6),
            (3, DnsQueryStrategy::UseIp),
        ] {
            let ips = match SystemDnsResolver
                .resolve_all_with_strategy(host, 443, strategy)
                .await
            {
                Ok(lookup) => {
                    assert!(lookup.ttl().is_none());
                    assert!(lookup.socket_addrs().iter().all(|addr| addr.port() == 443));
                    lookup.ips().map(|ip| ip.to_string()).collect::<Vec<_>>()
                }
                Err(TransportError::DnsNoData(_, 443)) => Vec::new(),
                Err(error) => panic!("{host} {mask} {error}"),
            };
            println!("{host} {mask} {}", ips.join(","));
        }
    }
}
