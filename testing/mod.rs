pub mod mocks;
pub mod scenarios;
pub mod servers;

/// Reserve an ephemeral TCP port for a later inbound bind.
///
/// Inbound listeners always set SO_REUSEPORT, matching Go's
/// `getControlFunc`. Holding this reservation (also SO_REUSEPORT) while the
/// inbound binds removes the drop-then-bind window in which a parallel test
/// could claim the port, or a forked child could retain the reservation
/// socket and make the inbound bind fail with EADDRINUSE (observed as gRPC
/// status 2 from AddInbound). Drop the reservation after the inbound is
/// bound and before sending traffic: while both sockets listen, the kernel
/// load-balances connections between them.
pub(crate) fn reserve_tcp_port() -> (socket2::Socket, std::net::SocketAddr) {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    socket.set_reuse_address(true).unwrap();
    #[cfg(unix)]
    socket.set_reuse_port(true).unwrap();
    let address: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    socket.bind(&address.into()).unwrap();
    socket.listen(128).unwrap();
    let address = socket.local_addr().unwrap().as_socket().unwrap();
    #[cfg(windows)]
    {
        // No SO_REUSEPORT on Windows and inbound listeners are
        // SO_EXCLUSIVEADDRUSE, so holding the reservation would make the
        // inbound bind fail with AddrInUse. Release it and hand back an
        // unbound placeholder; the ephemeral port is unlikely to be
        // claimed in the window before the inbound binds.
        drop(socket);
        let placeholder = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        return (placeholder, address);
    }
    #[cfg(not(windows))]
    (socket, address)
}

/// A fork in an unrelated test can retain a listener until exec, even with
/// CLOEXEC. Give immediate release assertions their own descriptor table.
/// The child must select and enter this exact test, even if it gets renamed.
pub(crate) async fn run_listener_test_in_child() -> bool {
    const KEY: &str = "XRAY_RS_LISTENER_TEST";
    let name = std::thread::current()
        .name()
        .expect("named libtest thread")
        .to_owned();
    let marker = format!("listener fixture entered {name}");
    if std::env::var(KEY).as_deref() == Ok(name.as_str()) {
        eprintln!("{marker}");
        return false;
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(KEY, &name)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("listener test process timed out")
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stderr.lines().any(|line| line == marker),
        "{name} failed to complete in child\n{}\n{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    true
}
