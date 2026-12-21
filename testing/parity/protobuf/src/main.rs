use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

fn format_generated(content: Vec<u8>) -> Vec<u8> {
    let mut rustfmt = Command::new("rustfmt")
        .args(["--edition", "2024", "--emit", "stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("rustfmt is required to normalize generated Rust");
    rustfmt.stdin.take().unwrap().write_all(&content).unwrap();
    let output = rustfmt.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "rustfmt failed for generated protobuf"
    );
    output.stdout
}
fn main() {
    let check = std::env::args().any(|value| value == "--check");
    let mut args = std::env::args().skip(1).filter(|value| value != "--check");
    let base = PathBuf::from(args.next().unwrap_or_else(|| "/root/Xray-core".into()));
    let target = PathBuf::from(args.next().unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }));
    let temporary = std::env::temp_dir().join(format!(
        "xray-wire-gen-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&temporary).unwrap();
    struct Temporary(PathBuf);
    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Temporary(temporary.clone());
    let sources = [
        "app/proxyman/config.proto",
        "app/dns/config.proto",
        "transport/internet/tls/config.proto",
        "proxy/http/config.proto",
        "proxy/socks/config.proto",
        "proxy/freedom/config.proto",
        "proxy/dns/config.proto",
        "proxy/tun/config.proto",
        "proxy/dokodemo/config.proto",
        "app/router/command/command.proto",
        "app/stats/command/command.proto",
        "app/router/config.proto",
    ]
    .map(|name| base.join(name));
    prost_build::Config::new()
        .out_dir(&temporary)
        .compile_protos(&sources, &[base])
        .unwrap();
    let network = fs::read(temporary.join("xray.common.net.rs")).unwrap();
    let tls = fs::read_to_string(temporary.join("xray.transport.internet.tls.rs"))
        .unwrap()
        .replace(
            "super::SocketConfig",
            "crate::core::wire::transport::internet::SocketConfig",
        );
    let http = fs::read_to_string(temporary.join("xray.proxy.http.rs"))
        .unwrap()
        .replace("super::super::common::", "crate::core::wire::common::");
    let app_dns = fs::read_to_string(temporary.join("xray.app.dns.rs"))
        .unwrap()
        .replace("super::super::super::common::", "crate::core::wire::common::")
        .replace("super::super::common::", "crate::core::wire::common::");
    let dns = fs::read_to_string(temporary.join("xray.proxy.dns.rs"))
        .unwrap()
        .replace("super::super::common::", "crate::core::wire::common::");
    let dokodemo = fs::read_to_string(temporary.join("xray.proxy.dokodemo.rs"))
        .unwrap()
        .replace("super::super::common::", "crate::core::wire::common::");
    let routing_command = fs::read_to_string(temporary.join("xray.app.router.command.rs"))
        .unwrap()
        .replace(
            "super::super::super::common::",
            "crate::core::wire::common::",
        );
    let stats_command = fs::read(temporary.join("xray.app.stats.command.rs")).unwrap();
    let router = fs::read_to_string(temporary.join("xray.app.router.rs"))
        .unwrap()
        .replace("super::super::common::", "crate::core::wire::common::");
    for (path, content) in [
        (
            "app/stats/command/command.pb.rs",
            format_generated(stats_command),
        ),
        ("core/wire/xray.common.net.rs", format_generated(network)),
        (
            "transport/internet/tls/config.pb.rs",
            format_generated(tls.into_bytes()),
        ),
        (
            "proxy/http/config.pb.rs",
            format_generated(http.into_bytes()),
        ),
        ("app/dns/config.pb.rs", format_generated(app_dns.into_bytes())),
        ("proxy/dns/config.pb.rs", format_generated(dns.into_bytes())),
        (
            "proxy/tun/config.pb.rs",
            format_generated(fs::read(temporary.join("xray.proxy.tun.rs")).unwrap()),
        ),
        (
            "proxy/dokodemo/config.pb.rs",
            format_generated(dokodemo.into_bytes()),
        ),
        (
            "app/router/command/command.pb.rs",
            format_generated(routing_command.into_bytes()),
        ),
        (
            "app/router/config.pb.rs",
            format_generated(router.into_bytes()),
        ),
    ] {
        let path = target.join(path);
        if check {
            assert_eq!(
                fs::read(&path).unwrap(),
                content,
                "{} differs from generated schemas",
                path.display()
            );
        } else {
            fs::write(path, content).unwrap();
        }
    }
    println!(
        "Generated TLS, HTTP, app DNS, proxy DNS/TUN/dokodemo config, routing/stats commands and shared network messages from canonical protobuf schemas"
    );
}
