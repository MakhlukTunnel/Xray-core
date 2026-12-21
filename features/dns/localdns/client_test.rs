use super::client::{ControlledResolver, LocalDnsClient};
use crate::common::errors::Error;
use crate::features::dns::{DEFAULT_TTL, DnsClient, IPOption};
use crate::transport::internet::dns_skip::{TEST_LOCK, skip_dns_servers};
use hickory_resolver::net::runtime::RuntimeProvider;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

#[tokio::test]
async fn literal_family_and_empty_response() {
    for (host, expected) in [
        ("127.0.0.1", "127.0.0.1"),
        ("::ffff:127.0.0.1", "127.0.0.1"),
        ("::1", "::1"),
    ] {
        let ip: IpAddr = expected.parse().unwrap();
        for mask in 0..8 {
            let option = IPOption {
                ipv4_enable: mask & 1 != 0,
                ipv6_enable: mask & 2 != 0,
                fake_enable: mask & 4 != 0,
            };
            let result = LocalDnsClient.lookup_ip_with_option(host, option).await;
            if if ip.is_ipv4() {
                option.ipv4_enable
            } else {
                option.ipv6_enable
            } {
                assert_eq!(result.unwrap(), (vec![ip], DEFAULT_TTL));
            } else {
                assert!(matches!(result, Err(Error::DnsEmptyResponse)));
            }
        }
    }
}

// features/dns/localdns/client_test.go TestSkippedDNSServers
#[tokio::test]
async fn skipped_dns_servers() {
    let _lock = TEST_LOCK.lock().await;
    let events = Arc::new(Mutex::new(Vec::new()));
    let copy = events.clone();
    let resolver = ControlledResolver::new(vec![Arc::new(move |network, address, socket| {
        // Windows reports an error for local_addr on an unbound socket;
        // where it answers, the port must still be unassigned.
        if let Ok(addr) = socket.local_addr() {
            assert_eq!(addr.as_socket().unwrap().port(), 0);
        }
        copy.lock()
            .unwrap()
            .push((network.to_owned(), address.to_owned()));
        Ok(())
    })]);
    skip_dns_servers(&["203.0.113.53".parse().unwrap()]);
    let local = "0.0.0.0:0".parse().unwrap();
    let skipped: SocketAddr = "203.0.113.53:53".parse().unwrap();
    let err = resolver.bind_udp(local, skipped).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("skipped DNS server 203.0.113.53:53")
    );
    assert!(resolver.connect_tcp(skipped, None, None).await.is_err());
    assert!(events.lock().unwrap().is_empty());
    for ip in ["127.0.0.1", "::1"] {
        let addr = SocketAddr::new(ip.parse().unwrap(), 0);
        let server = tokio::net::TcpListener::bind(addr).await.unwrap();
        let tcp = server.local_addr().unwrap();
        let _stream = resolver.connect_tcp(tcp, None, None).await.unwrap();
        let _udp = resolver
            .bind_udp(addr, SocketAddr::new(addr.ip(), 53))
            .await
            .unwrap();
    }
    let mapped = resolver
        .bind_udp(
            "[::]:0".parse().unwrap(),
            "[::ffff:127.0.0.1]:53".parse().unwrap(),
        )
        .await
        .unwrap();
    // Windows keeps the socket IPv6 for a v4-mapped destination.
    #[cfg(not(windows))]
    assert!(mapped.local_addr().unwrap().is_ipv4());
    #[cfg(windows)]
    let _ = &mapped;
    skip_dns_servers(&[]);
    assert_eq!(
        events
            .lock()
            .unwrap()
            .iter()
            .map(|(network, _)| network.as_str())
            .collect::<Vec<_>>(),
        ["tcp4", "udp4", "tcp6", "udp6", "udp4"]
    );
}

#[tokio::test]
async fn controller_errors_are_combined_before_dns_dial() {
    let resolver = ControlledResolver::new(
        ["first", "last"]
            .into_iter()
            .map(|name| {
                let callback: crate::transport::internet::system_dialer::DialerController =
                    Arc::new(move |_, _, _| Err(Error::Message(name.into())));
                callback
            })
            .collect(),
    );
    let err = resolver
        .bind_udp(
            "0.0.0.0:0".parse().unwrap(),
            "127.0.0.1:53".parse().unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "multierr: first | last | ");
}

// The process-wide dialer registry is append-only. Run the matrix in its own
// test process so other DNS and transport tests keep the default dialer.
#[tokio::test]
#[ignore = "requires XRAY_LOCALDNS_GO built with the official Go module"]
async fn localdns_matches_official() {
    use crate::app::dns::{LocalNameServer, NameServer};
    use crate::transport::internet::register_dialer_controller;
    if std::env::var_os("XRAY_LOCALDNS_TEST_CHILD").is_none() {
        let name = std::thread::current().name().unwrap().to_owned();
        let child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", &name, "--nocapture"])
            .env("XRAY_LOCALDNS_TEST_CHILD", "1")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            child.status.success()
                && String::from_utf8_lossy(&child.stderr).contains("checked 80 localdns cases"),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    let binary = std::env::var_os("XRAY_LOCALDNS_GO").unwrap();
    let output = tokio::process::Command::new(binary)
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut seen = std::collections::HashSet::new();
    let server = LocalNameServer::new();
    assert!(server.is_disable_cache() && server.uses_system_resolver());
    assert_eq!(server.name(), "localhost");
    let mut controlled = false;
    for line in String::from_utf8(output.stdout).unwrap().lines() {
        let (mode, host, mask, ips, ttl, error): (u8, String, u8, Vec<IpAddr>, u32, String) =
            serde_json::from_str(line).unwrap();
        if mode == 1 && !controlled {
            register_dialer_controller(Arc::new(|_, _, _| {
                Err(Error::Message("unexpected network lookup".into()))
            }));
            controlled = true;
        }
        assert_eq!(mode, controlled as u8);
        assert!(seen.insert((mode, host.clone(), mask)));
        let opt = IPOption {
            ipv4_enable: mask & 1 != 0,
            ipv6_enable: mask & 2 != 0,
            fake_enable: mask & 4 != 0,
        };
        for answer in [
            LocalDnsClient.lookup_ip_with_option(&host, opt).await,
            server
                .query_ip_with_opt(&host, opt.ipv4_enable, opt.ipv6_enable)
                .await,
        ] {
            match answer {
                Ok((actual, seconds)) => assert_eq!(
                    (actual, seconds, "<nil>"),
                    (ips.clone(), ttl, error.as_str()),
                    "{line}"
                ),
                Err(err) => {
                    assert_eq!(err.to_string(), error, "{line}");
                    assert!(ips.is_empty() && ttl == 0);
                }
            }
        }
    }
    assert_eq!(seen.len(), 80);
    eprintln!("checked 80 localdns cases");
}

#[tokio::test]
#[ignore = "requires XRAY_LOCALDNS_GO with independent UDP and TCP servers"]
async fn controlled_dns_over_loopback() {
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader};
    let binary = std::env::var_os("XRAY_LOCALDNS_GO").unwrap();
    for host in ["127.0.0.1", "::1"] {
        let mut peer = tokio::process::Command::new(&binary)
            .arg(host)
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(peer.stdout.take().unwrap())
            .read_line(&mut line)
            .await
            .unwrap();
        let addr: SocketAddr = line.trim().parse().unwrap();
        assert_eq!(addr.ip().to_string(), host);
        let mut ns = NameServerConfig::udp_and_tcp(addr.ip());
        for conn in &mut ns.connections {
            conn.port = addr.port();
        }
        let config = ResolverConfig::from_name_servers(vec![ns]);
        let events = Arc::new(Mutex::new(Vec::new()));
        let copy = events.clone();
        let resolver = ControlledResolver::new(vec![Arc::new(move |network, address, _| {
            assert_eq!(address, addr.to_string());
            copy.lock().unwrap().push(network.to_owned());
            Ok(())
        })]);
        for _ in 0..2 {
            let ips = tokio::time::timeout(
                std::time::Duration::from_secs(6),
                resolver
                    .clone()
                    .lookup("controlled.test.", Some(config.clone())),
            )
            .await
            .unwrap()
            .unwrap();
            let (mut ips, ttl) = super::client::select_addresses(ips, IPOption::default()).unwrap();
            assert_eq!(ttl, 300);
            ips.sort();
            assert_eq!(
                ips,
                [
                    "192.0.2.44".parse::<IpAddr>().unwrap(),
                    "2001:db8::44".parse().unwrap()
                ]
            );
        }
        drop(peer.stdin.take());
        assert!(peer.wait().await.unwrap().success());
        let events = events.lock().unwrap();
        for network in if addr.is_ipv4() {
            ["tcp4", "udp4"]
        } else {
            ["tcp6", "udp6"]
        } {
            assert!(events.iter().any(|n| n == network), "{events:?}");
        }
    }
}

#[test]
fn go_address_selection_preserves_ties_and_avoids_unusable_destinations() {
    use super::address_selection::order_with;
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let mut addresses = [ip("127.0.0.1"), ip("::1")];
    order_with(&mut addresses, Some);
    assert_eq!(addresses, [ip("::1"), ip("127.0.0.1")]);
    order_with(&mut addresses, |addr| addr.is_ipv4().then_some(addr));
    assert_eq!(addresses, [ip("127.0.0.1"), ip("::1")]);
    let mut addresses = [
        ip("2001:db8:2::1"),
        ip("2001:db8:1::2"),
        ip("2001:db8:1::1"),
    ];
    order_with(&mut addresses, |_| Some(ip("2001:db8:1::1")));
    assert_eq!(
        addresses,
        [
            ip("2001:db8:1::2"),
            ip("2001:db8:1::1"),
            ip("2001:db8:2::1")
        ]
    );
    let mut addresses = [ip("192.0.2.3"), ip("192.0.2.1"), ip("2001:db8::2")];
    order_with(&mut addresses, |addr| {
        Some(if addr.is_ipv4() {
            ip("192.0.2.1")
        } else {
            ip("fe80::1")
        })
    });
    assert_eq!(
        addresses,
        [ip("192.0.2.3"), ip("192.0.2.1"), ip("2001:db8::2")]
    );
}

#[tokio::test]
async fn registered_controller_sees_destinations_before_binding() {
    use crate::common::net::{Address, Destination};
    use crate::transport::internet::system_dialer::{
        SystemDialer, dialer_controllers, register_dialer_controller,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if crate::testing::run_listener_test_in_child().await {
        return;
    }
    let events = Arc::new(Mutex::new(Vec::new()));
    let copy = events.clone();
    register_dialer_controller(Arc::new(move |network, remote, socket| {
        // Windows reports an error for local_addr on an unbound socket;
        // where it answers, the port must still be unassigned.
        if let Ok(addr) = socket.local_addr() {
            assert_eq!(addr.as_socket().unwrap().port(), 0);
        }
        copy.lock()
            .unwrap()
            .push((network.to_owned(), remote.to_owned()));
        Ok(())
    }));
    for (ip, tcp, udp) in [("127.0.0.1", "tcp4", "udp4"), ("::1", "tcp6", "udp6")] {
        let local = SocketAddr::new(ip.parse().unwrap(), 0);
        let source = Address::ip(local.ip());
        let listener = tokio::net::TcpListener::bind(local).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dest = Destination::tcp(Address::ip(addr.ip()), addr.port());
        let mut conn = SystemDialer::dial(Some(&source), &dest, None)
            .await
            .unwrap();
        let (mut stream, peer) = listener.accept().await.unwrap();
        assert_eq!(peer.ip(), local.ip());
        conn.write_u8(14).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 14);
        SystemDialer::dial_tcp(&dest).await.unwrap();
        SystemDialer::dial_addr(addr).await.unwrap();
        let server = tokio::net::UdpSocket::bind(local).await.unwrap();
        let remote = server.local_addr().unwrap();
        let dest = Destination::udp(Address::ip(remote.ip()), remote.port());
        let mut client = SystemDialer::dial(Some(&source), &dest, None)
            .await
            .unwrap();
        client.write_u8(57).await.unwrap();
        let mut msg = [0; 10];
        let (len, peer) = server.recv_from(&mut msg).await.unwrap();
        assert_eq!(peer.ip(), local.ip());
        assert_eq!(&msg[..len], &[57]);
        server.send_to(&[42], peer).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 42);
        ControlledResolver::new(dialer_controllers())
            .bind_udp(local, remote)
            .await
            .unwrap();
        let mut expected = vec![(tcp.to_owned(), addr.to_string()); 3];
        expected.extend(vec![(udp.to_owned(), remote.to_string()); 2]);
        assert_eq!(std::mem::take(&mut *events.lock().unwrap()), expected);
    }
    register_dialer_controller(Arc::new(|_, _, _| Err(Error::Message("first".into()))));
    register_dialer_controller(Arc::new(|_, _, _| {
        panic!("dial must stop at first failure")
    }));
    let err = SystemDialer::dial_addr("127.0.0.1:1".parse().unwrap())
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("failed to apply external controller")
    );
}
