#![cfg(target_os = "linux")]

use super::hub_linux::{read_udp_msg, retrieve_original_dest};
use crate::common::base64::{Engine, engine::general_purpose::STANDARD};
use crate::transport::internet::{sockopt::SocketOptions, system_listener::SystemListener};
use serde_json::{Value, json};
use std::{net::SocketAddr, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UdpSocket,
    time::timeout,
};

#[tokio::test]
#[ignore = "requires primary read-only Go baseline for UDP ancillary interoperability"]
async fn independent_go_udp_original_destination_and_recvmsg() {
    timeout(Duration::from_secs(120), async {
        let dir = std::env::temp_dir().join(format!("xray-inc64-udp-{}", crate::common::uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("peer");
        let build = tokio::process::Command::new("go")
            .args(["build", "-mod=readonly", "-o"]).arg(&exe)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/transport/internet/udp/testdata/original_dest.go"))
            .current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();
        assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
        let mut cases = Vec::new();
        for address in ["127.0.0.1:0", "[::1]:0"] {
            for size in [0, 1, 8192, 8193, 65507] {
                for enabled in [false, true] {
                    for control in [0, 256] {
                        cases.push(json!({"Address":address,"Size":size,"Enabled":enabled,"Control":control}));
                    }
                }
            }
        }
        let mut child = tokio::process::Command::new(&exe).stdin(Stdio::piped())
            .stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&serde_json::to_vec(&cases).unwrap()).await.unwrap();
        let output = child.wait_with_output().await.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let go: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(go.len(), cases.len());
        for (c, expected) in cases.iter().zip(go) {
            let addr: SocketAddr = c["Address"].as_str().unwrap().parse().unwrap();
            let enabled = c["Enabled"].as_bool().unwrap();
            let socket = SystemListener::listen_packet(addr, Some(&SocketOptions {
                receive_original_dest_address: enabled, ..Default::default()
            })).await.unwrap();
            let local = socket.local_addr().unwrap();
            let sender = UdpSocket::bind(addr).await.unwrap();
            let data: Vec<_> = (0..c["Size"].as_u64().unwrap()).map(|i| (i % 251) as u8).collect();
            sender.send_to(&data, local).await.unwrap();
            let mut payload = vec![0;8192];
            let mut oob = vec![0;c["Control"].as_u64().unwrap() as usize];
            let (n, noob, flags, source) = timeout(Duration::from_secs(5), read_udp_msg(&socket, &mut payload, &mut oob)).await.unwrap().unwrap();
            assert_eq!(source, Some(sender.local_addr().unwrap()), "{c}");
            assert_eq!(n as u64, expected["N"].as_u64().unwrap(), "{c}");
            assert_eq!(noob as u64, expected["Noob"].as_u64().unwrap(), "{c}");
            assert_eq!(flags as u64, expected["Flags"].as_u64().unwrap(), "{c}");
            assert_eq!(&payload[..n], STANDARD.decode(expected["Payload"].as_str().unwrap()).unwrap(), "{c}");
            let target = retrieve_original_dest(&oob[..noob]);
            let go_oob = STANDARD.decode(expected["Oob"].as_str().unwrap()).unwrap();
            let go_target = retrieve_original_dest(&go_oob);
            if enabled && noob > 0 {
                assert_eq!(target.unwrap().to_socket_addr(), Some(local), "{c}");
                let go_local: SocketAddr = expected["Local"].as_str().unwrap().parse().unwrap();
                assert_eq!(go_target.unwrap().to_socket_addr(), Some(go_local));
                assert_eq!(expected["Target"].as_str().unwrap().parse::<SocketAddr>().unwrap(), go_local);
                // Exclude only the ephemeral destination port from raw cmsg comparison.
                let port_offset = std::mem::size_of::<usize>() + 8 + 2;
                oob[port_offset..port_offset+2].fill(0);
                let mut go_oob = go_oob;
                go_oob[port_offset..port_offset+2].fill(0);
                assert_eq!(&oob[..noob], go_oob, "{c}");
            } else {
                assert!(target.is_none() && go_target.is_none(), "{c}");
                assert_eq!(expected["Target"], "");
            }
        }
        // Independent peers exchange UDP packets in both directions. Compare
        // actual source/destination metadata, not just separate socket snapshots.
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let addr: SocketAddr = address.parse().unwrap();
            let socket = SystemListener::listen_packet(addr, Some(&SocketOptions {
                receive_original_dest_address:true, ..Default::default()
            })).await.unwrap();
            let local = socket.local_addr().unwrap();
            let output = tokio::process::Command::new(&exe).args(["send", &local.to_string(), "8193"])
                .kill_on_drop(true).output().await.unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            let sent: Value = serde_json::from_slice(&output.stdout).unwrap();
            let mut payload = vec![0;8192];
            let mut oob = vec![0;256];
            let (n,noob,flags,source) = timeout(Duration::from_secs(5),read_udp_msg(&socket,&mut payload,&mut oob)).await.unwrap().unwrap();
            assert_eq!(n,8192);
            assert_eq!(flags & 32,32); // MSG_TRUNC
            assert_eq!(source.unwrap().to_string(),sent["Source"]);
            assert_eq!(retrieve_original_dest(&oob[..noob]).unwrap().to_socket_addr(),Some(local));
            let expected: Vec<u8> = (0..8193).map(|i|(i%251) as u8).collect();
            assert_eq!(payload,&expected[..8192]);

            let mut child = tokio::process::Command::new(&exe).args(["receive",address])
                .stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            let ready: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            let go_local: SocketAddr = ready["Local"].as_str().unwrap().parse().unwrap();
            socket.send_to(&expected,go_local).await.unwrap();
            let received: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(received["N"],8192);
            assert_eq!(received["Flags"].as_u64().unwrap() & 32,32);
            assert_eq!(received["Source"],local.to_string());
            assert_eq!(received["Target"],go_local.to_string());
            assert_eq!(STANDARD.decode(received["Payload"].as_str().unwrap()).unwrap(),&expected[..8192]);
            let go_oob = STANDARD.decode(received["Oob"].as_str().unwrap()).unwrap();
            assert_eq!(retrieve_original_dest(&go_oob).unwrap().to_socket_addr(),Some(go_local));
            let output = child.wait_with_output().await.unwrap();
            assert!(output.status.success(), "{}",String::from_utf8_lossy(&output.stderr));
        }
        eprintln!("4 live peer exchanges Go -> Rust and Rust -> Go over IPv4/IPv6 passed");
        // Feed captured Go ancillary messages and malformed variants back to
        // the actual Go parser. The Rust parser must work on unaligned slices.
        fn cmsg(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
            let word = std::mem::size_of::<usize>();
            let len = word + 8 + data.len();
            let mut out = len.to_ne_bytes().to_vec();
            out.extend(level.to_ne_bytes());
            out.extend(kind.to_ne_bytes());
            out.extend(data);
            out.resize((len + word - 1) & !(word - 1), 0);
            out
        }
        let mut v4 = vec![0;16];
        v4[2..4].copy_from_slice(&443u16.to_be_bytes());
        v4[4..8].copy_from_slice(&[192,0,2,9]);
        let mut v6 = vec![0;28];
        v6[2..4].copy_from_slice(&8443u16.to_be_bytes());
        v6[8..24].copy_from_slice(&"2001:db8::9".parse::<std::net::Ipv6Addr>().unwrap().octets());
        let ipv4 = cmsg(0,20,&v4);
        let ipv6 = cmsg(41,74,&v6);
        let unknown = cmsg(1,1,&[0;8]);
        let mut messages = vec![vec![], vec![0;7], ipv4.clone(), ipv6.clone(), unknown.clone()];
        messages.push([unknown.clone(),ipv4.clone()].concat());
        messages.push([ipv4.clone(),ipv6.clone()].concat());
        messages.push([ipv6.clone(),ipv4.clone()].concat());
        messages.push([ipv4.clone(),vec![0;32]].concat());
        for end in 0..ipv4.len() { messages.push(ipv4[..end].to_vec()); }
        for len in [0usize,1,usize::MAX] {
            let mut bad = ipv4.clone();
            bad[..std::mem::size_of::<usize>()].copy_from_slice(&len.to_ne_bytes());
            messages.push(bad);
        }
        v6[8..24].copy_from_slice(&"::ffff:192.0.2.10".parse::<std::net::Ipv6Addr>().unwrap().octets());
        messages.push(cmsg(41,74,&v6));
        // A syntactically valid cmsghdr with short recognized data panics in
        // Go. Rust returns None; this intentional defensive difference is
        // recorded rather than represented as parity.
        messages.push(cmsg(0,20,&[]));
        let encoded: Vec<_> = messages.iter().map(|m| STANDARD.encode(m)).collect();
        let mut child = tokio::process::Command::new(&exe).arg("parse")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .kill_on_drop(true).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&serde_json::to_vec(&encoded).unwrap()).await.unwrap();
        let output = child.wait_with_output().await.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let parsed: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(parsed.len(),messages.len());
        let mut panics = 0;
        for (msg, expected) in messages.iter().zip(parsed) {
            let mut unaligned = vec![0u8];
            unaligned.extend(msg);
            let got = retrieve_original_dest(&unaligned[1..]);
            if expected["Panic"] == true {
                panics += 1;
                assert!(got.is_none());
            } else {
                assert_eq!(got.map(|d|d.net_addr()).unwrap_or_default(), expected["Target"]);
            }
        }
        assert_eq!(panics,1);
        eprintln!("{} parser cases compared to Go; one documented safe rejection of Go-panic input", messages.len());
        std::fs::remove_dir_all(dir).unwrap();
        eprintln!("80 Go/Rust UDP cases: IPv4/IPv6, original-dest on/off, control 0/256, payload 0/1/8192/8193/65507; bytes, flags and ancillary data agree");
    }).await.unwrap();
}
