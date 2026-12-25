#[cfg(test)]
mod tests {
    use super::super::sockopt::SocketOptions;

    #[test]
    fn test_linux_sockopt_builder() {
        let opt = SocketOptions::new().with_mark(255).with_tfo(1);
        assert_eq!(opt.mark, 255);
        assert_eq!(opt.tfo, 1);
        assert_eq!(opt.parse_tfo_value(), 1);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires primary read-only Go baseline for live socket options"]
async fn independent_go_inbound_sockopt_live_tcp_udp_ipv4_ipv6() {
    use crate::transport::internet::system_listener::SystemListener;
    use serde_json::json;
    use std::{process::Stdio, time::Duration};
    use tokio::io::AsyncWriteExt;
    tokio::time::timeout(Duration::from_secs(90), async {
        let dir = std::env::temp_dir().join(format!("xray-inc63-sockopt-{}", crate::common::uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("peer");
        let build = tokio::process::Command::new("go").args(["build", "-mod=readonly", "-o"])
            .arg(&exe).arg(concat!(env!("CARGO_MANIFEST_DIR"), "/transport/internet/testdata/sockopt.go"))
            .current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();
        assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
        let mut cases = Vec::new();
        for address in ["127.0.0.1:0", "[::1]:0"] {
            for network in ["tcp", "udp"] {
                for options in [json!({}), json!({"mark":63}), json!({"mark":-1}),
                    json!({"tcpKeepAliveIdle":17}), json!({"tcpKeepAliveInterval":7}),
                    json!({"tcpKeepAliveIdle":17,"tcpKeepAliveInterval":7}),
                    json!({"tcpKeepAliveIdle":-1}), json!({"tcpKeepAliveInterval":-1}),
                    json!({"tcpKeepAliveIdle":-1,"tcpKeepAliveInterval":7}),
                    json!({"tcpKeepAliveIdle":17,"tcpKeepAliveInterval":-1}),
                    json!({"tcpKeepAliveIdle":50000,"tcpKeepAliveInterval":50000}),
                    json!({"tcpCongestion":"reno"}), json!({"tcpCongestion":"xray_missing_congestion"}),
                    json!({"mark":63,"tcpKeepAliveIdle":17,"tcpKeepAliveInterval":7,"tcpCongestion":"reno"})] {
                    cases.push(json!({"Network":network,"Address":address,"Sockopt":options}));
                }
            }
        }
        let mut peer = tokio::process::Command::new(&exe).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).kill_on_drop(true).spawn().unwrap();
        peer.stdin.take().unwrap().write_all(&serde_json::to_vec(&cases).unwrap()).await.unwrap();
        let output = peer.wait_with_output().await.unwrap();
        assert!(output.status.success());
        // Nonfatal Go option errors may be logged before the JSON result.
        let results: Vec<serde_json::Value> = String::from_utf8(output.stdout).unwrap().lines().find_map(|line| serde_json::from_str(line).ok()).unwrap();
        for (case, expected) in cases.iter().zip(&results) {
            let options = crate::infra::conf::transport_sockopt::build_inbound(&case["Sockopt"]).unwrap().unwrap();
            let addr = case["Address"].as_str().unwrap().parse().unwrap();
            let actual = if case["Network"] == "tcp" {
                match SystemListener::listen_tcp(addr, Some(&options)).await {
                    Err(_) => json!({"error":true}),
                    Ok(listener) => {
                        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                        let (stream, _) = listener.accept().await.unwrap();
                        let socket = socket2::SockRef::from(&stream);
                        json!({"mark":socket.mark().unwrap(),"reuse":socket.reuse_port().unwrap(),
                            "keepalive":socket.keepalive().unwrap(),"idle":socket.tcp_keepalive_time().unwrap().as_secs(),
                            "interval":socket.tcp_keepalive_interval().unwrap().as_secs(),"count":socket.tcp_keepalive_retries().unwrap(),
                            "congestion":String::from_utf8(socket.tcp_congestion().unwrap()).unwrap().trim_end_matches('\0')})
                    }
                }
            } else {
                let socket = SystemListener::listen_packet(addr, Some(&options)).await.unwrap();
                let socket = socket2::SockRef::from(&socket);
                json!({"mark":socket.mark().unwrap(),"reuse":socket.reuse_port().unwrap()})
            };
            assert_eq!(&actual,expected,"{case}");
        }
        eprintln!("Go/Rust live inbound socket option cases matched: {}", cases.len());
        std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("Go socket option observer timed out");
}
