//! Mirrors Go transport/internet/finalmask/noise/script_test.go.
use super::config_pb::{Config, Item};
use super::conn::{NoiseConn, new_conn_client_with_sink, new_conn_server};
use super::conn_test::FakePacketConn;
use super::script::new_script_engine;
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

static SEQ: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn write_script(script: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "xray-noise-script-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("noise.lua");
    std::fs::write(&path, script).unwrap();
    path
}

fn script_config(script: &str) -> Arc<Config> {
    Arc::new(Config {
        script: write_script(script).to_string_lossy().into_owned(),
        ..Default::default()
    })
}

fn new_script_conn(script: &str) -> (NoiseConn, Arc<FakePacketConn>) {
    let raw = Arc::new(FakePacketConn::default());
    let conn = new_conn_client_with_sink(script_config(script), raw.clone()).unwrap();
    (conn, raw)
}

fn addr(port: u16) -> SocketAddr {
    format!("1.2.3.4:{port}").parse().unwrap()
}

#[tokio::test]
async fn script_sends_strings_and_order() {
    let (conn, raw) = new_script_conn(
        r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    plan:Add("first")
    plan:Add("second", 0)
    plan:Add("third")
end
"#,
    );
    let n = conn.write_to(b"payload", addr(443)).await.unwrap();
    assert_eq!(n, 7);
    assert_eq!(
        raw.packets(),
        vec![
            b"first".to_vec(),
            b"second".to_vec(),
            b"third".to_vec(),
            b"payload".to_vec()
        ]
    );
}

#[tokio::test]
async fn script_delays_packets() {
    let (conn, raw) =
        new_script_conn(r#"function HandleNoise(plan, address) plan:Add("x", 60) end"#);
    let start = Instant::now();
    conn.write_to(b"p", addr(1)).await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(60));
    assert_eq!(raw.packets(), vec![b"x".to_vec(), b"p".to_vec()]);
}

#[tokio::test]
async fn script_receives_address_and_binary() {
    let (conn, raw) = new_script_conn(
        r#"function HandleNoise(plan, address)
            plan:Add(address)
            plan:Add("\0\1\255")
        end"#,
    );
    let peer: SocketAddr = "203.0.113.7:8443".parse().unwrap();
    conn.write_to(b"p", peer).await.unwrap();
    assert_eq!(
        raw.packets(),
        vec![
            peer.to_string().into_bytes(),
            vec![0x00, 0x01, 0xff],
            b"p".to_vec()
        ]
    );
}

#[tokio::test]
async fn script_sends_no_noise() {
    for script in [
        "function HandleNoise(plan, address) end",
        "function HandleNoise(plan, address) return nil end",
        "function HandleNoise(plan, address) return 0 end",
    ] {
        let (conn, raw) = new_script_conn(script);
        conn.write_to(b"p", addr(1)).await.unwrap();
        assert_eq!(raw.packets(), vec![b"p".to_vec()], "{script}");
    }
}

#[tokio::test]
async fn script_random() {
    let (conn, raw) = new_script_conn(
        r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    local size = noise.RandomBetween(20, 20)
    plan:Add(noise.Random(size))
    plan:Add(noise.Random(0))
    plan:AddRandom(40)
    plan:AddRandom(noise.RandomBetween(16, 16), 1)
end
"#,
    );
    conn.write_to(b"p", addr(1)).await.unwrap();
    let packets = raw.packets();
    assert_eq!(packets.len(), 5);
    assert_eq!(packets[0].len(), 20);
    assert!(packets[1].is_empty());
    assert_eq!(packets[2].len(), 40);
    assert_eq!(packets[3].len(), 16);
    assert_ne!(&packets[2][..16], &packets[3][..]);
}

#[tokio::test]
async fn script_random_between_stays_in_range() {
    let (conn, raw) = new_script_conn(
        r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    for i = 1, 64 do
        plan:Add(string.rep("x", noise.RandomBetween(1, 3)))
    end
end
"#,
    );
    conn.write_to(b"p", addr(1)).await.unwrap();
    let packets = raw.packets();
    assert_eq!(packets.len(), 65);
    let mut sizes = std::collections::HashSet::new();
    for packet in &packets[..64] {
        assert!((1..=3).contains(&packet.len()));
        sizes.insert(packet.len());
    }
    assert_eq!(sizes.len(), 3, "every size in the range should show up");
}

#[tokio::test]
async fn script_keeps_state_between_peers_and_once_per_peer() {
    let (conn, raw) = new_script_conn(
        r#"
local sent = 0
function HandleNoise(plan, address)
    sent = sent + 1
    plan:Add(string.rep("x", sent))
end
"#,
    );
    for i in 1..=3 {
        conn.write_to(b"p", addr(i)).await.unwrap();
    }
    // Same peer again: no noise until reset (reset_max = 0).
    conn.write_to(b"p", addr(1)).await.unwrap();
    assert_eq!(
        raw.packets(),
        vec![
            b"x".to_vec(),
            b"p".to_vec(),
            b"xx".to_vec(),
            b"p".to_vec(),
            b"xxx".to_vec(),
            b"p".to_vec(),
            b"p".to_vec(),
        ]
    );
}

#[tokio::test]
async fn script_runs_again_after_reset() {
    let raw = Arc::new(FakePacketConn::default());
    let config = Arc::new(Config {
        script: write_script(r#"function HandleNoise(plan, address) plan:Add("n") end"#)
            .to_string_lossy()
            .into_owned(),
        reset_min: 0,
        reset_max: 1,
        ..Default::default()
    });
    let conn = new_conn_client_with_sink(config, raw.clone()).unwrap();
    conn.write_to(b"p", addr(1)).await.unwrap();
    // Reset interval is RandBetween(0, 1) = 0 seconds, already due.
    tokio::time::sleep(Duration::from_millis(2)).await;
    conn.write_to(b"p", addr(1)).await.unwrap();
    assert_eq!(
        raw.packets(),
        vec![b"n".to_vec(), b"p".to_vec(), b"n".to_vec(), b"p".to_vec()]
    );
}

#[tokio::test]
async fn script_failure_still_sends_payload() {
    for script in [
        r#"function HandleNoise(plan, address) error("boom") end"#,
        r#"function HandleNoise(plan, address) return "nope" end"#,
        r#"function HandleNoise(plan, address) plan:Add(true) end"#,
        r#"function HandleNoise(plan, address) plan:Add(5) end"#,
        r#"function HandleNoise(plan, address) plan:Add() end"#,
        r#"function HandleNoise(plan, address) plan:Add("x", -1) end"#,
        r#"function HandleNoise(plan, address) plan:Add("x", 65536) end"#,
        r#"function HandleNoise(plan, address) plan:Add("x", "soon") end"#,
        r#"function HandleNoise(plan, address) plan:Add("sent") error("boom") end"#,
        r#"function HandleNoise(plan, address) plan:Add("n") return "not today" end"#,
    ] {
        let (conn, raw) = new_script_conn(script);
        let n = conn.write_to(b"payload", addr(1)).await.unwrap();
        assert_eq!(n, 7);
        assert_eq!(raw.packets(), vec![b"payload".to_vec()], "{script}");
    }
}

#[test]
fn script_fails_to_load() {
    for script in [
        "function Other() end",
        "HandleNoise = 1",
        "function HandleNoise(",
        "error(\"boom\")",
    ] {
        let raw = Arc::new(FakePacketConn::default());
        assert!(
            new_conn_client_with_sink(script_config(script), raw).is_err(),
            "{script}"
        );
    }
    // Errors name the file the script came from.
    let raw = Arc::new(FakePacketConn::default());
    let err = new_conn_client_with_sink(script_config("function HandleNoise("), raw)
        .err()
        .unwrap();
    assert!(err.to_string().contains("noise.lua"), "{err}");
    // Missing file.
    let raw = Arc::new(FakePacketConn::default());
    let config = Arc::new(Config {
        script: "/nonexistent/absent.lua".into(),
        ..Default::default()
    });
    assert!(new_conn_client_with_sink(config, raw).is_err());
}

#[tokio::test]
async fn script_shared_per_config_not_between_configs() {
    let script = r#"
local calls = 0
function HandleNoise(plan, address)
    calls = calls + 1
    plan:Add(string.rep("x", calls))
end
"#;
    let path = write_script(script);
    let config = Arc::new(Config {
        script: path.to_string_lossy().into_owned(),
        ..Default::default()
    });
    // Two conns from the same config share one engine/state.
    let raw = Arc::new(FakePacketConn::default());
    let first = new_conn_client_with_sink(config.clone(), raw.clone()).unwrap();
    let second = new_conn_client_with_sink(config, raw.clone()).unwrap();
    first.write_to(b"p", addr(1)).await.unwrap();
    second.write_to(b"p", addr(2)).await.unwrap();
    assert_eq!(
        raw.packets(),
        vec![b"x".to_vec(), b"p".to_vec(), b"xx".to_vec(), b"p".to_vec()]
    );
    // Another config naming the same file gets its own pool/state.
    let raw2 = Arc::new(FakePacketConn::default());
    let other = new_conn_client_with_sink(
        Arc::new(Config {
            script: path.to_string_lossy().into_owned(),
            ..Default::default()
        }),
        raw2.clone(),
    )
    .unwrap();
    other.write_to(b"p", addr(1)).await.unwrap();
    assert_eq!(raw2.packets(), vec![b"x".to_vec(), b"p".to_vec()]);
}

#[tokio::test]
async fn script_instance_survives_bad_return_dropped_after_exception() {
    let (conn, raw) = new_script_conn(
        r#"
local calls = 0
function HandleNoise(plan, address)
    calls = calls + 1
    if calls == 1 then return "first call refused" end
    plan:Add("call-" .. calls)
end
"#,
    );
    for i in 1..=2 {
        conn.write_to(b"p", addr(i)).await.unwrap();
    }
    assert_eq!(
        raw.packets(),
        vec![b"p".to_vec(), b"call-2".to_vec(), b"p".to_vec()],
        "a refused return value keeps the instance"
    );

    let (conn, raw) = new_script_conn(
        r#"
local calls = 0
function HandleNoise(plan, address)
    calls = calls + 1
    if calls == 1 then error("boom") end
    plan:Add("call-" .. calls)
end
"#,
    );
    for i in 1..=2 {
        conn.write_to(b"p", addr(i)).await.unwrap();
    }
    assert_eq!(
        raw.packets(),
        vec![b"p".to_vec(), b"p".to_vec()],
        "an exception destroys the instance, fresh counter raises again"
    );
}

#[tokio::test]
async fn script_can_log_and_static_still_works() {
    let (conn, raw) = new_script_conn(
        r#"
local log = require("xray.log")
function HandleNoise(plan, address)
    log.Debug("noise for ", address)
    plan:Add("n")
end
"#,
    );
    conn.write_to(b"p", addr(1)).await.unwrap();
    assert_eq!(raw.packets(), vec![b"n".to_vec(), b"p".to_vec()]);

    let raw = Arc::new(FakePacketConn::default());
    let conn = new_conn_client_with_sink(
        Arc::new(Config {
            items: vec![Item {
                packet: b"static".to_vec(),
                ..Default::default()
            }],
            ..Default::default()
        }),
        raw.clone(),
    )
    .unwrap();
    conn.write_to(b"p", addr(1)).await.unwrap();
    assert_eq!(raw.packets(), vec![b"static".to_vec(), b"p".to_vec()]);
}

#[tokio::test]
async fn script_value_and_plan_limits() {
    for script in [
        r#"function HandleNoise(plan, address) require("xray.finalmask.noise").Random(-1) end"#,
        r#"function HandleNoise(plan, address) require("xray.finalmask.noise").Random(65536) end"#,
        r#"function HandleNoise(plan, address) require("xray.finalmask.noise").RandomBetween(5, 1) end"#,
        r#"function HandleNoise(plan, address) require("xray.finalmask.noise").RandomBetween(0, 65536) end"#,
        r#"function HandleNoise(plan, address) require("xray.finalmask.noise").RandomBetween(-1, 1) end"#,
        r#"function HandleNoise(plan, address) require("xray.finalmask.noise").Random(0 / 0) end"#,
        r#"function HandleNoise(plan, address) plan:Add("x", 1e18) end"#,
        r#"function HandleNoise(plan, address) plan:Add("x", 0 / 0) end"#,
        r#"function HandleNoise(plan, address) plan:AddRandom(65536) end"#,
        r#"function HandleNoise(plan, address) plan:AddRandom(-1) end"#,
        r#"function HandleNoise(plan, address) plan:AddRandom(0 / 0) end"#,
        r#"function HandleNoise(plan, address) plan:AddRandom(40000) plan:AddRandom(40000) end"#,
        r#"function HandleNoise(plan, address) plan:AddRandom(8, -1) end"#,
        r#"function HandleNoise(plan, address) for i = 1, 65 do plan:Add("n") end end"#,
        r#"local noise = require("xray.finalmask.noise")
           function HandleNoise(plan, address)
               for i = 1, 2 do plan:Add(noise.Random(40000)) end
           end"#,
        r#"function HandleNoise(plan, address)
               local send = plan.Add
               send("not a plan", "x")
           end"#,
    ] {
        let (conn, raw) = new_script_conn(script);
        conn.write_to(b"p", addr(1)).await.unwrap();
        assert_eq!(raw.packets(), vec![b"p".to_vec()], "{script}");
    }

    // Limits accepted at the boundary, and 64 packets fit.
    let (conn, raw) = new_script_conn(
        r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    plan:Add(noise.Random(65524))
    plan:Add("x", 0)
    plan:Add(tostring(noise.RandomBetween(65535, 65535)))
end
"#,
    );
    conn.write_to(b"p", addr(1)).await.unwrap();
    let packets = raw.packets();
    assert_eq!(packets.len(), 4);
    assert_eq!(packets[0].len(), 65524);
    assert_eq!(packets[2], b"65535".to_vec());

    let (conn, raw) = new_script_conn(
        r#"function HandleNoise(plan, address) for i = 1, 64 do plan:Add("n") end end"#,
    );
    conn.write_to(b"p", addr(1)).await.unwrap();
    assert_eq!(raw.packets().len(), 65);
}

#[tokio::test]
async fn script_drops_handle_noise_and_server_conn() {
    let (conn, raw) = new_script_conn(
        r#"
function HandleNoise(plan, address)
    HandleNoise = nil
    plan:Add("once")
end
"#,
    );
    for i in 1..=2 {
        conn.write_to(b"p", addr(i)).await.unwrap();
    }
    assert_eq!(
        raw.packets(),
        vec![b"once".to_vec(), b"p".to_vec(), b"p".to_vec()]
    );

    // Server conn behaves the same (real socket not needed: fake via
    // client constructor is identical; exercise wrap on a bound
    // socket only where UDP exists).
    let config = script_config(r#"function HandleNoise(plan, address) plan:Add("n") end"#);
    if let Ok(socket) = UdpSocket::bind("127.0.0.1:0").await {
        let _conn = new_conn_server(config, Arc::new(socket)).unwrap();
    }
}

#[test]
fn engine_without_script_and_register_lua_has_no_add() {
    assert!(new_script_engine("").is_err());
    // The module exports Random/RandomBetween only, no Add.
    let (conn, raw) = new_script_conn(
        r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    if noise.Add ~= nil then error("Add should not be exported") end
    assert(#noise.Random(4) == 4)
    assert(noise.RandomBetween(3, 3) == 3)
    plan:Add("ok")
end
"#,
    );
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(conn.write_to(b"p", addr(1))).unwrap();
    assert_eq!(raw.packets(), vec![b"ok".to_vec(), b"p".to_vec()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn script_under_concurrency() {
    let config = script_config(
        r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    plan:Add(noise.Random(8))
    plan:Add(address, 1)
end
"#,
    );
    let raw = Arc::new(FakePacketConn::default());
    let conn = Arc::new(new_conn_client_with_sink(config, raw.clone()).unwrap());
    let mut joins = Vec::new();
    for port in 1..=40u16 {
        let conn = conn.clone();
        joins.push(tokio::spawn(async move {
            conn.write_to(b"p", addr(port)).await.unwrap();
        }));
    }
    for join in joins {
        join.await.unwrap();
    }
    assert_eq!(raw.packets().len(), 40 * 3);
}

/// Interop with the official Go noise conn (driver in
/// testing/interop/finalmask/noise.go): static + script noise from
/// Rust are received by Go and vice versa over real UDP.
#[tokio::test]
#[ignore = "needs XRAY_NOISE_GO driver and UDP"]
async fn noise_interop_go() {
    let driver = std::env::var("XRAY_NOISE_GO").expect("XRAY_NOISE_GO");
    let dir = std::env::temp_dir().join(format!("xray-noise-interop-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("noise.lua");
    std::fs::write(
        &script,
        "function HandleNoise(plan, address) plan:Add(\"script-noise\") end\n",
    )
    .unwrap();

    // Go server echoes payload after recording noise; Rust client
    // sends static noise, then script noise on a fresh socket.
    for (mode, config) in [
        (
            "static",
            Config {
                items: vec![Item {
                    packet: b"static-noise".to_vec(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ),
        (
            "script",
            Config {
                script: script.to_string_lossy().into_owned(),
                ..Default::default()
            },
        ),
    ] {
        let mut child = tokio::process::Command::new(&driver)
            .args(["server", mode, script.to_str().unwrap()])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let port = read_port(&mut stdout).await;
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let conn = new_conn_client_with_sink(Arc::new(config), socket.clone()).unwrap();
        let peer: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        conn.write_to(b"payload", peer).await.unwrap();
        // Go server echo carries its own noise first; skip to payload.
        let mut buf = [0u8; 2048];
        loop {
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if &buf[..n] == b"payload" {
                break;
            }
            let want: &[u8] = if mode == "static" {
                b"static-noise"
            } else {
                b"script-noise"
            };
            assert_eq!(&buf[..n], want);
        }
        let out = child.wait_with_output().await.unwrap();
        assert!(out.status.success(), "go server {mode}: {out:?}");
    }

    // Go client sends noise+payload to a Rust noise server socket;
    // Rust records datagrams and echoes the payload.
    for mode in ["static", "script"] {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = socket.local_addr().unwrap().port();
        let config = Arc::new(match mode {
            "static" => Config {
                items: vec![Item {
                    packet: b"static-noise".to_vec(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            _ => Config {
                script: script.to_string_lossy().into_owned(),
                ..Default::default()
            },
        });
        let server = new_conn_server(config, socket.clone()).unwrap();
        let child = tokio::process::Command::new(&driver)
            .args(["client", mode, &port.to_string(), script.to_str().unwrap()])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Receive noise then payload, echo payload through noise conn
        // (its own noise precedes the echo, Go client skips it).
        let mut buf = [0u8; 2048];
        let mut seen = Vec::new();
        loop {
            let (n, peer) =
                tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            seen.push(buf[..n].to_vec());
            if &buf[..n] == b"payload" {
                server.write_to(b"payload", peer).await.unwrap();
                break;
            }
        }
        let want_noise: &[u8] = if mode == "static" {
            b"static-noise"
        } else {
            b"script-noise"
        };
        assert_eq!(seen, vec![want_noise.to_vec(), b"payload".to_vec()]);
        let out = child.wait_with_output().await.unwrap();
        assert!(out.status.success(), "go client {mode}: {out:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

async fn read_port(stdout: &mut tokio::process::ChildStdout) -> u16 {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stdout.read(&mut byte).await.unwrap();
        assert!(n > 0, "go driver closed stdout");
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    String::from_utf8(buf).unwrap().trim().parse().unwrap()
}
