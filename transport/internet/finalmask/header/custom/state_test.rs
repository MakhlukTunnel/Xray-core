use super::config::{UDPConfig, UDPItem};
use super::state::StateStore;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

fn vars(v: u8) -> HashMap<String, Vec<u8>> {
    HashMap::from([("txid".to_string(), vec![v])])
}

#[test]
fn state_store_isolates_keys() {
    let store = StateStore::new(Duration::from_secs(5));
    store.set("a", &vars(0x01));
    store.set("b", &vars(0x02));
    assert_eq!(store.get("a").unwrap()["txid"], vec![0x01]);
    assert_eq!(store.get("b").unwrap()["txid"], vec![0x02]);
}

#[test]
fn state_store_expires_entries() {
    let store = StateStore::new(Duration::from_millis(10));
    store.set("a", &vars(0x01));
    std::thread::sleep(Duration::from_millis(20));
    assert!(store.get("a").is_none());
}

#[test]
fn state_udp_response_reuses_prior_captured_values() {
    // Packet-level mirror of the Go socket scenario: client header
    // captures txid, server reply reuses it via state, client
    // matches it back.
    let cfg = UDPConfig {
        client: vec![UDPItem {
            rand: 2,
            rand_min: 0x2A,
            rand_max: 0x2A,
            save: "txid".into(),
            ..Default::default()
        }],
        server: vec![UDPItem {
            var: "txid".into(),
            ..Default::default()
        }],
    };
    let client = cfg.wrap_packet_conn_client().unwrap();
    let server = cfg.wrap_packet_conn_server().unwrap();
    let client_addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:40002".parse().unwrap();
    let wire = client
        .wrap_payload_to(b"client->server", Some(client_addr), Some(server_addr))
        .unwrap();
    assert_eq!(
        server
            .unwrap_payload_from(&wire, Some(client_addr))
            .unwrap(),
        b"client->server"
    );
    let wire = server
        .wrap_payload_to(b"server->client", Some(server_addr), Some(client_addr))
        .unwrap();
    assert_eq!(&wire[..2], &[0x2A, 0x2A]);
    assert_eq!(
        client
            .unwrap_payload_from(&wire, Some(server_addr))
            .unwrap(),
        b"server->client"
    );
}
