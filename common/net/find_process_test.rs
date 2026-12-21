#[cfg(test)]
mod tests {
    use crate::app::router::condition::Rule;
    #[cfg(any(
        target_os = "windows",
        all(target_os = "linux", not(target_os = "android"))
    ))]
    use crate::common::net::ProcessFinder;
    use crate::common::net::{Address, Destination};
    use crate::common::protocol::SessionContext;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    fn make_established_pair() -> (TcpListener, TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("Failed to bind test TCP socket");
        let addr = listener.local_addr().expect("Failed to get listener addr");
        let client = TcpStream::connect(addr).expect("Failed to connect test TCP socket");
        let (server, _) = listener.accept().expect("Failed to accept test TCP socket");
        (listener, client, server)
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn test_find_process_current_pid() {
        let cur_pid = std::process::id();
        #[cfg(target_os = "windows")]
        {
            let name = crate::common::net::find_process_windows::find_process_name_by_pid(cur_pid);
            assert!(
                name.is_some(),
                "Expected current process name to be resolved"
            );
        }
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn test_find_process_by_listening_tcp_socket() {
        let (_listener, client, _server) = make_established_pair();
        let local_addr = client.local_addr().expect("Failed to get local addr");

        #[cfg(target_os = "windows")]
        {
            let proc_info = ProcessFinder::find_process_by_socket(local_addr, true)
                .expect("Search should succeed");
            assert!(
                proc_info.is_some(),
                "Expected process info for local TCP socket"
            );
            let info = proc_info.unwrap();
            assert_eq!(
                info.pid,
                std::process::id(),
                "Owning PID should match current process"
            );
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    fn test_linux_find_process_by_socket() {
        let (_listener, client, _server) = make_established_pair();
        let local = client.local_addr().unwrap();
        let remote = client.peer_addr().unwrap();
        let (pid, name, path) = crate::common::net::find_process::find_process(
            "tcp",
            &local.ip().to_string(),
            local.port(),
            &remote.ip().to_string(),
            remote.port(),
        )
        .expect("Linux process lookup should find the client socket");
        assert_eq!(pid, std::process::id());
        assert!(!name.is_empty() && !path.is_empty(), "{name} {path}");
        let info = ProcessFinder::find_process_by_socket(local, true)
            .expect("search should succeed")
            .expect("process info for local TCP socket");
        assert_eq!(info.pid, std::process::id());
    }

    #[test]
    fn test_rule_matches_process_self() {
        let (_listener, client, _server) = make_established_pair();
        let local_addr = client.local_addr().expect("Failed to get local addr");

        let mut rule = Rule::new("direct");
        rule.process = vec!["self/".into(), "xray.exe".into(), "v2ray.exe".into()];

        let dest = Destination::new(Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let mut session = SessionContext::new("tun-in", dest);
        session.source = Some(local_addr);

        #[cfg(any(
            target_os = "windows",
            all(target_os = "linux", not(target_os = "android"))
        ))]
        {
            assert!(
                rule.matches(&session),
                "Rule with self/ must match current process socket"
            );
        }
    }

    #[test]
    fn test_rule_rejects_unmatched_process() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("Failed to bind test socket");
        let local_addr = listener.local_addr().expect("Failed to get local addr");

        let mut rule = Rule::new("direct");
        rule.process = vec!["some_nonexistent_process_12345.exe".into()];

        let dest = Destination::new(Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let mut session = SessionContext::new("tun-in", dest);
        session.source = Some(local_addr);

        assert!(
            !rule.matches(&session),
            "Rule with non-matching process must not match"
        );
    }
}
