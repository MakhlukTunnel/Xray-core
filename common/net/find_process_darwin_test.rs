//! Counterpart of the baseline `common/net/find_process_darwin_test.go`.
//! The socket-info match table is pure logic and runs everywhere; the
//! live scenarios keep the baseline's `darwin && !ios` gate.

#[cfg(test)]
mod tests {
    use super::super::find_process_darwin::{
        DARWIN_IN_SOCK_INFO_F_ADDR_OFF, DARWIN_IN_SOCK_INFO_F_PORT_OFF, DARWIN_IN_SOCK_INFO_IPV4,
        DARWIN_IN_SOCK_INFO_L_ADDR_OFF, DARWIN_IN_SOCK_INFO_L_PORT_OFF,
        DARWIN_IN_SOCK_INFO_V_FLAG_OFF, DARWIN_SOCK_INFO_IN, DARWIN_SOCK_INFO_TCP,
        DARWIN_SOCKET_FD_INFO_SIZE, DARWIN_SOCKET_INFO_FAMILY_OFF, DARWIN_SOCKET_INFO_KIND_OFF,
        DARWIN_SOCKET_INFO_PROTO_OFF, SelectError, SocketMatchLevel, select_best_process,
        socket_info_match_level,
    };
    use std::net::{IpAddr, Ipv4Addr};

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 30;
    const IPPROTO_TCP: u32 = 6;
    const IPPROTO_UDP: u32 = 17;

    fn write_native_u32(info: &mut [u8], offset: usize, value: u32) {
        info[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn copy_ipv4(dst: &mut [u8], addr: Ipv4Addr) {
        dst[12..16].copy_from_slice(&addr.octets());
    }

    fn new_socket_info(
        network: &str,
        local: Ipv4Addr,
        local_port: u16,
        remote: Ipv4Addr,
        remote_port: u16,
    ) -> Vec<u8> {
        let mut info = vec![0u8; DARWIN_SOCKET_FD_INFO_SIZE];
        match network {
            "tcp" => {
                write_native_u32(&mut info, DARWIN_SOCKET_INFO_PROTO_OFF, IPPROTO_TCP);
                write_native_u32(&mut info, DARWIN_SOCKET_INFO_KIND_OFF, DARWIN_SOCK_INFO_TCP);
            }
            "udp" => {
                write_native_u32(&mut info, DARWIN_SOCKET_INFO_PROTO_OFF, IPPROTO_UDP);
                write_native_u32(&mut info, DARWIN_SOCKET_INFO_KIND_OFF, DARWIN_SOCK_INFO_IN);
            }
            _ => {}
        }
        write_native_u32(&mut info, DARWIN_SOCKET_INFO_FAMILY_OFF, AF_INET);
        info[DARWIN_IN_SOCK_INFO_V_FLAG_OFF] = DARWIN_IN_SOCK_INFO_IPV4;
        write_native_u32(
            &mut info,
            DARWIN_IN_SOCK_INFO_L_PORT_OFF,
            u32::from(local_port),
        );
        write_native_u32(
            &mut info,
            DARWIN_IN_SOCK_INFO_F_PORT_OFF,
            u32::from(remote_port),
        );
        copy_ipv4(
            &mut info[DARWIN_IN_SOCK_INFO_L_ADDR_OFF..DARWIN_IN_SOCK_INFO_L_ADDR_OFF + 16],
            local,
        );
        copy_ipv4(
            &mut info[DARWIN_IN_SOCK_INFO_F_ADDR_OFF..DARWIN_IN_SOCK_INFO_F_ADDR_OFF + 16],
            remote,
        );
        info
    }

    #[test]
    fn socket_info_match_level_fallbacks() {
        let src = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
        let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let other_local = Ipv4Addr::new(192, 168, 1, 10);
        let other_remote = Ipv4Addr::new(198, 51, 100, 10);
        let unspecified_local = Ipv4Addr::UNSPECIFIED;
        let src4 = Ipv4Addr::new(198, 18, 0, 2);
        let dst4 = Ipv4Addr::new(203, 0, 113, 10);

        // The baseline table, case for case.
        let cases: [(&str, Ipv4Addr, Ipv4Addr, bool, SocketMatchLevel); 7] = [
            ("exact", src4, dst4, true, SocketMatchLevel::ExactMatch),
            (
                "unspecified local with matching remote",
                unspecified_local,
                dst4,
                true,
                SocketMatchLevel::ExactMatch,
            ),
            (
                "unspecified local without destination",
                unspecified_local,
                other_remote,
                false,
                SocketMatchLevel::ExactMatch,
            ),
            (
                "local match with different remote",
                src4,
                other_remote,
                true,
                SocketMatchLevel::LocalMatch,
            ),
            (
                "remote match with different local",
                other_local,
                dst4,
                true,
                SocketMatchLevel::RemoteMatch,
            ),
            (
                "port only with destination",
                other_local,
                other_remote,
                true,
                SocketMatchLevel::PortMatch,
            ),
            (
                "different local without destination",
                other_local,
                other_remote,
                false,
                SocketMatchLevel::NoMatch,
            ),
        ];
        for (name, local, remote, has_dst, want) in cases {
            let info = new_socket_info("tcp", local, 12345, remote, 443);
            let level =
                socket_info_match_level(&info, "tcp", src, 12345, has_dst.then_some((dst, 443)));
            assert_eq!(level, want, "{name}");
        }
    }

    #[test]
    fn socket_info_match_level_ipv4_mapped() {
        let src = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut info = new_socket_info(
            "tcp",
            Ipv4Addr::LOCALHOST,
            12345,
            Ipv4Addr::new(203, 0, 113, 10),
            443,
        );
        write_native_u32(&mut info, DARWIN_SOCKET_INFO_FAMILY_OFF, AF_INET6);
        assert_eq!(
            socket_info_match_level(&info, "tcp", src, 12345, Some((dst, 443))),
            SocketMatchLevel::ExactMatch
        );
    }

    #[test]
    fn socket_info_match_level_rejections() {
        let src = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
        let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let base = || {
            new_socket_info(
                "tcp",
                Ipv4Addr::new(198, 18, 0, 2),
                12345,
                Ipv4Addr::new(203, 0, 113, 10),
                443,
            )
        };
        // Wrong local port.
        assert_eq!(
            socket_info_match_level(&base(), "tcp", src, 12346, Some((dst, 443))),
            SocketMatchLevel::NoMatch
        );
        // TCP info queried as UDP and vice versa.
        assert_eq!(
            socket_info_match_level(&base(), "udp", src, 12345, Some((dst, 443))),
            SocketMatchLevel::NoMatch
        );
        // Unknown network.
        assert_eq!(
            socket_info_match_level(&base(), "icmp", src, 12345, Some((dst, 443))),
            SocketMatchLevel::NoMatch
        );
        // Missing IPv4 vflag.
        let mut info = base();
        info[DARWIN_IN_SOCK_INFO_V_FLAG_OFF] = 0;
        assert_eq!(
            socket_info_match_level(&info, "tcp", src, 12345, Some((dst, 443))),
            SocketMatchLevel::NoMatch
        );
        // Truncated buffer.
        assert_eq!(
            socket_info_match_level(&base()[..100], "tcp", src, 12345, Some((dst, 443))),
            SocketMatchLevel::NoMatch
        );
        // Byte-swapped stored port still matches (darwinPortMatches).
        let mut info = base();
        write_native_u32(
            &mut info,
            DARWIN_IN_SOCK_INFO_L_PORT_OFF,
            u32::from(12345u16.swap_bytes()),
        );
        assert_eq!(
            socket_info_match_level(&info, "tcp", src, 12345, Some((dst, 443))),
            SocketMatchLevel::ExactMatch
        );
    }

    #[test]
    fn socket_info_match_level_udp_unconnected() {
        // UDP socket with a zero foreign endpoint and matching local
        // address is exact even when a destination is given.
        let src = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
        let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let info = new_socket_info(
            "udp",
            Ipv4Addr::new(198, 18, 0, 2),
            12345,
            Ipv4Addr::UNSPECIFIED,
            0,
        );
        assert_eq!(
            socket_info_match_level(&info, "udp", src, 12345, Some((dst, 443))),
            SocketMatchLevel::ExactMatch
        );
    }

    #[test]
    fn select_best_process_ranking() {
        use SocketMatchLevel::*;
        assert_eq!(select_best_process([]), Err(SelectError::NotFound));
        assert_eq!(
            select_best_process([(10, NoMatch), (0, ExactMatch)]),
            Err(SelectError::NotFound)
        );
        // Exact wins immediately over an earlier weaker candidate.
        assert_eq!(
            select_best_process([(10, LocalMatch), (11, ExactMatch), (12, ExactMatch)]),
            Ok(11)
        );
        // Strictly better replaces; tie at best is ambiguous.
        assert_eq!(
            select_best_process([(10, PortMatch), (11, RemoteMatch)]),
            Ok(11)
        );
        assert_eq!(
            select_best_process([(10, LocalMatch), (11, LocalMatch)]),
            Err(SelectError::Ambiguous)
        );
        // A later exact clears an earlier ambiguity.
        assert_eq!(
            select_best_process([(10, LocalMatch), (11, LocalMatch), (12, ExactMatch)]),
            Ok(12)
        );
    }

    #[test]
    fn find_process_darwin_non_local() {
        let err = super::super::find_process_darwin::find_process("tcp", "203.0.113.1", 80, "", 0)
            .expect_err("non-local source must be rejected");
        assert_eq!(err.to_string(), super::super::net::ERR_NOT_LOCAL);
    }

    #[test]
    #[should_panic(expected = "Unsupported network type for process lookup.")]
    fn find_process_darwin_unsupported_network() {
        let _ = super::super::find_process_darwin::find_process("icmp", "127.0.0.1", 0, "", 0);
    }

    #[cfg(target_os = "macos")]
    mod live {
        use std::net::{TcpListener, TcpStream, UdpSocket};

        fn assert_current_process(pid: u32, name: &str, path: &str) {
            assert_eq!(pid, std::process::id(), "{name} {path}");
            assert!(!name.is_empty() && !path.is_empty(), "{name} {path}");
            let exe = std::env::current_exe().expect("current exe");
            assert_eq!(
                std::fs::canonicalize(&exe).ok(),
                std::fs::canonicalize(path).ok(),
                "expected executable {exe:?}, got {path}"
            );
        }

        fn established_pair() -> (TcpListener, TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("listener addr");
            let client = TcpStream::connect(addr).expect("connect");
            let (server, _) = listener.accept().expect("accept");
            (listener, client, server)
        }

        #[test]
        fn find_process_darwin_tcp() {
            let (_listener, client, _server) = established_pair();
            let local = client.local_addr().expect("local addr");
            let remote = client.peer_addr().expect("remote addr");
            let (pid, name, path) = super::super::super::find_process::find_process(
                "tcp",
                &local.ip().to_string(),
                local.port(),
                &remote.ip().to_string(),
                remote.port(),
            )
            .expect("find tcp process");
            assert_current_process(pid, &name, &path);
        }

        #[test]
        fn find_process_darwin_tcp_without_destination() {
            let (_listener, client, _server) = established_pair();
            let local = client.local_addr().expect("local addr");
            let (pid, name, path) = super::super::super::find_process::find_process(
                "tcp",
                &local.ip().to_string(),
                local.port(),
                "",
                0,
            )
            .expect("find tcp process without destination");
            assert_current_process(pid, &name, &path);
        }

        #[test]
        fn find_process_darwin_tcp_with_different_destination() {
            let (_listener, client, _server) = established_pair();
            let local = client.local_addr().expect("local addr");
            let (pid, name, path) = super::super::super::find_process::find_process(
                "tcp",
                &local.ip().to_string(),
                local.port(),
                "203.0.113.10",
                443,
            )
            .expect("find tcp process with different destination");
            assert_current_process(pid, &name, &path);
        }

        #[test]
        fn find_process_darwin_tcp_ipv4_mapped() {
            // An IPv6 socket connected to an IPv4-mapped address, as in
            // the baseline scenario.
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("listener addr").port();
            let mapped = std::net::SocketAddr::from((
                std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001),
                port,
            ));
            let client = TcpStream::connect(mapped).expect("connect mapped");
            let (_server, _) = listener.accept().expect("accept");
            let local_port = client.local_addr().expect("local addr").port();
            let (pid, name, path) = super::super::super::find_process::find_process(
                "tcp",
                "127.0.0.1",
                local_port,
                "127.0.0.1",
                port,
            )
            .expect("find mapped tcp process");
            assert_current_process(pid, &name, &path);
        }

        #[test]
        fn find_process_darwin_udp() {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
            let local = socket.local_addr().expect("local addr");
            let (pid, name, path) = super::super::super::find_process::find_process(
                "udp",
                &local.ip().to_string(),
                local.port(),
                "",
                0,
            )
            .expect("find udp process");
            assert_current_process(pid, &name, &path);
        }
    }
}
