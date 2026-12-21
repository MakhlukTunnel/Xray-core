//! Loopback driver linked against the read-only MT-Box transport library.
use std::{
    env, fs,
    io::{self, BufRead},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use xray_transport::{
    exchange_dns_quic_candidates, DnsConnectionPools, NameServer, NetworkChanges, TlsConnector,
};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let address: SocketAddr = env::args().nth(1).unwrap().parse().unwrap();
    assert!(address.ip().is_loopback());
    let server = NameServer::Domain {
        domain: "localhost".into(),
        port: address.port(),
    };
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(fs::read(env::args().nth(2).unwrap()).unwrap().into())
        .unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::with_pinned_client_config(Arc::new(tls));
    let changes = NetworkChanges::default();
    let pools = DnsConnectionPools::new(changes.clone());
    for input in io::stdin().lock().lines() {
        let line = input.unwrap();
        if line == "change" {
            changes.notify();
            continue;
        }
        let query: Vec<u8> = line
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let result = tokio::time::timeout(
            Duration::from_secs(4),
            exchange_dns_quic_candidates(&pools, &server, &[address], &query, None, &connector),
        )
        .await
        .unwrap();
        match result {
            Ok(answer) => println!(
                "answer {}",
                answer
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ),
            Err(error) => println!("error {:?}", error.kind()),
        }
    }
}
