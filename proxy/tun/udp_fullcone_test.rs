use super::udp_fullcone::UdpNatTable;
use std::time::Duration;

#[test]
fn nat_table_insert_lookup_and_expiry() {
    let table = UdpNatTable::new(Duration::from_millis(50));
    let src: std::net::SocketAddr = "10.0.0.2:12345".parse().unwrap();
    let target: std::net::SocketAddr = "1.1.1.1:53".parse().unwrap();
    assert!(table.lookup(&src).is_none());
    table.insert(src, target);
    assert_eq!(table.lookup(&src), Some(target));
    std::thread::sleep(Duration::from_millis(70));
    assert!(table.lookup(&src).is_none(), "entry must expire after TTL");
}
