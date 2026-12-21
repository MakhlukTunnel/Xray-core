//! Counterpart of the baseline `common/net/find_process_linux_test.go`
//! (`linux && !android`): an IPv6 socket connected to an IPv4 address
//! (as Java/.NET sockets are) must still be found by its IPv4 source.

#[cfg(all(test, target_os = "linux", not(target_os = "android")))]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};

    fn mapped_v4(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), port))
    }

    fn assert_found(network: &str, local_port: u16, remote_port: u16) {
        let (pid, _name, _path) = super::super::find_process::find_process(
            network,
            "127.0.0.1",
            local_port,
            "127.0.0.1",
            remote_port,
        )
        .unwrap_or_else(|err| panic!("{network}: {err}"));
        assert_eq!(pid, std::process::id(), "{network}: found PID {pid}");
    }

    #[test]
    fn find_process_ipv4_mapped() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp4");
        let tcp_port = listener.local_addr().expect("listener addr").port();
        let peer = UdpSocket::bind("127.0.0.1:0").expect("bind udp4");
        let udp_port = peer.local_addr().expect("peer addr").port();

        // TCP: IPv6 socket (local IPv6zero, like the baseline dialer)
        // connecting to the IPv4 listener through its mapped form.
        match socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        ) {
            Ok(socket) => {
                let _ = socket.set_only_v6(false);
                match socket.connect_timeout(
                    &mapped_v4(tcp_port).into(),
                    std::time::Duration::from_secs(5),
                ) {
                    Ok(()) => {
                        // Like the baseline, the listener never accepts:
                        // the client socket alone is the lookup target.
                        let local_port = socket
                            .local_addr()
                            .expect("local addr")
                            .as_socket()
                            .expect("socket addr")
                            .port();
                        assert_found("tcp", local_port, tcp_port);
                    }
                    Err(err) if err.raw_os_error() == Some(libc_eafnosupport()) => {
                        eprintln!("no IPv6 sockets here, skipping tcp case");
                    }
                    Err(err) => panic!("tcp connect: {err}"),
                }
            }
            Err(err) if err.raw_os_error() == Some(libc_eafnosupport()) => {
                eprintln!("no IPv6 sockets here, skipping tcp case");
            }
            Err(err) => panic!("tcp socket: {err}"),
        }

        // UDP: same shape. The Muse sandbox blocks UDP with EPERM;
        // that case is skipped there and exercised on the VPS, like
        // the rest of the UDP suite.
        match socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ) {
            Ok(socket) => {
                let _ = socket.set_only_v6(false);
                match socket.connect_timeout(
                    &mapped_v4(udp_port).into(),
                    std::time::Duration::from_secs(5),
                ) {
                    Ok(()) => {
                        let local_port = socket
                            .local_addr()
                            .expect("local addr")
                            .as_socket()
                            .expect("socket addr")
                            .port();
                        assert_found("udp", local_port, udp_port);
                    }
                    Err(err)
                        if err.raw_os_error() == Some(libc_eafnosupport())
                            || err.kind() == std::io::ErrorKind::PermissionDenied =>
                    {
                        eprintln!("udp case skipped here: {err}");
                    }
                    Err(err) => panic!("udp connect: {err}"),
                }
            }
            Err(err)
                if err.raw_os_error() == Some(libc_eafnosupport())
                    || err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                eprintln!("udp case skipped here: {err}");
            }
            Err(err) => panic!("udp socket: {err}"),
        }
    }

    fn libc_eafnosupport() -> i32 {
        // EAFNOSUPPORT on Linux; the baseline skips on syscall.EAFNOSUPPORT.
        97
    }
}
