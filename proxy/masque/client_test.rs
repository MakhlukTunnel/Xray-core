//! Mirrors Go `proxy/masque/client_test.go` construction errors.

use super::client::Client;
use super::config_pb::ClientConfig;
use crate::transport::internet::masque::DialSettings;
use crate::transport::internet::masque::config_pb::Config as TransportConfig;

fn settings() -> DialSettings {
    DialSettings {
        config: TransportConfig::default(),
        tls: None,
        server_name: "example.com".into(),
        alpn: vec![],
        quic_params: None,
        finalmask: None,
    }
}

#[test]
fn new_client_errors() {
    let err = Client::new("t", ClientConfig::default(), settings())
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("no target server found"), "{err}");

    let err = Client::new(
        "t",
        ClientConfig {
            server: Some(crate::core::wire::common::protocol::ServerEndpoint {
                address: Some(crate::core::wire::common::net::IpOrDomain {
                    address: Some(
                        crate::core::wire::common::net::ip_or_domain::Address::Domain(
                            "example.com".into(),
                        ),
                    ),
                }),
                port: 443,
                user: None,
            }),
            remote_dns: vec!["not-an-ip".into()],
        },
        settings(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("invalid remote DNS server not-an-ip"), "{err}");
}
