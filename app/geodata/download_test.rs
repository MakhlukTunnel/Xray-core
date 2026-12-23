//! Mirrors Go app/geodata/download_test.go (Lua guard download and
//! protobuf config validation) plus cron schedule, fetch, swap,
//! scheduler, reload, and production HTTP/2 client scenarios.

use super::download::{Downloader, H2Client, HttpClient, HttpResponse, Stage, clean, swap_all};
use super::geodata::{Instance, Schedule, Tz};
use super::{Asset, Config};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::common::platform::filesystem::file::resolve_asset_in;
use crate::common::protocol::SessionContext;
use crate::features::feature::Feature;
use crate::features::routing::Dispatcher;
use prost::Message;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "xray-geodata-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn resolver(dir: &Path) -> super::download::AssetResolver {
    let dir = dir.to_path_buf();
    Arc::new(move |file| resolve_asset_in(&dir, file))
}

/// Local HTTP/1.1 fixture server, the counterpart of Go's
/// httptest.NewTLSServer + server.Client() swap in download_test.go:
/// the production client is replaced, fetch/swap logic is shared.
fn serve(
    handler: impl Fn(&str) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + Sync + 'static,
) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let handler = handler.clone();
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                let text = String::from_utf8_lossy(&request);
                let path = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let (status, headers, body) = handler(&path);
                let mut response = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n");
                if !headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                {
                    response.push_str(&format!("Content-Length: {}\r\n", body.len()));
                }
                for (name, value) in headers {
                    response.push_str(&format!("{name}: {value}\r\n"));
                }
                response.push_str("\r\n");
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&body);
            });
        }
    });
    format!("http://{addr}")
}

struct TestClient;

#[async_trait::async_trait]
impl HttpClient for TestClient {
    async fn get(&self, url: &str) -> Result<HttpResponse> {
        let parsed =
            crate::common::url::Url::parse(url).map_err(|err| Error::Message(err.to_string()))?;
        let host = parsed.host_str().unwrap_or_default().to_string();
        let port = parsed.port().unwrap_or(80);
        let stream = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
        let mut reader = BufReader::new(stream);
        let path = if parsed.path().is_empty() {
            "/".to_string()
        } else {
            parsed.path().to_string()
        };
        reader
            .get_mut()
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut head = Vec::new();
        loop {
            let read = reader.read_until(b'\n', &mut head).await?;
            if read == 0 || head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let status: u16 = text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        let header = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name))
                .map(|value| value.trim().to_string())
        };
        Ok(HttpResponse {
            status,
            content_length: header("content-length:").and_then(|v| v.parse().ok()),
            location: header("location:"),
            body: Box::pin(reader),
        })
    }
}

fn test_downloader(dir: &Path) -> Downloader {
    Downloader::with_parts(Arc::new(TestClient), resolver(dir))
}

struct FakeDispatcher;

impl Feature for FakeDispatcher {
    fn feature_type(&self) -> &'static str {
        crate::features::feature::TYPE_DISPATCHER
    }
}

#[async_trait::async_trait]
impl Dispatcher for FakeDispatcher {
    async fn dispatch(&self, _session: SessionContext, _stream: BoxStream) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn download_one_lua_guard() {
    for (name, body, code) in [
        ("geodata", b"\x0a\x03\x0a\x01A".to_vec(), "A"),
        (
            "prefixed geodata",
            b"\x12\x01\x00\x0a\x03\x0a\x01A".to_vec(),
            "A",
        ),
        ("Lua", b"function HandleRoute() end".to_vec(), ""),
    ] {
        let dir = TempDir::new("guard");
        std::fs::write(dir.path().join("asset.lua"), []).unwrap();
        let served = body.clone();
        let base = serve(move |_| (200, Vec::new(), served.clone()));
        let downloader = test_downloader(dir.path());
        let staged = downloader
            .download_one(&Asset {
                url: base,
                file: "asset.lua".into(),
            })
            .await
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        let tx = swap_all(std::slice::from_ref(&staged)).unwrap();
        tx.commit().unwrap();
        let data = std::fs::read(&staged.target).unwrap();
        let mut expected = b"\x12\x01\x00".to_vec();
        expected.extend_from_slice(&body);
        assert_eq!(data, expected, "{name}");
        // The guard header makes the file invalid Lua from byte one.
        let compile =
            crate::common::lua::program::Program::compile(staged.target.to_str().unwrap());
        assert!(compile.is_err(), "{name}: Lua must reject the guard");
        if !code.is_empty() {
            let list =
                crate::core::wire::common::geodata::GeoSiteList::decode(data.as_slice()).unwrap();
            assert_eq!(list.entry.len(), 1, "{name}");
            assert_eq!(list.entry[0].code, code, "{name}");
            crate::common::geodata::rule_parser::parse_domain_rules(
                &[format!("ext:asset.lua:{code}")],
                Some(dir.path()),
            )
            .unwrap_or_else(|err| panic!("{name}: loader rejected header: {err}"));
        }
    }
}

#[test]
fn protobuf_config_validation() {
    let dir = TempDir::new("validate");
    for name in ["asset.dat", "asset.DAT"] {
        std::fs::write(dir.path().join(name), []).unwrap();
    }
    std::fs::create_dir(dir.path().join("directory.dat")).unwrap();
    let asset = |file: &str| Asset {
        url: "https://example.com/asset.dat".into(),
        file: file.into(),
    };
    let cases: Vec<(&str, Config, &str)> = vec![
        (
            "minutely cron",
            Config {
                cron: "* * * * *".into(),
                ..Default::default()
            },
            "",
        ),
        (
            "minimum interval",
            Config {
                cron: "@every 1m".into(),
                ..Default::default()
            },
            "",
        ),
        (
            "short interval",
            Config {
                cron: "@every 59s".into(),
                ..Default::default()
            },
            "interval must be at least 1 minute",
        ),
        (
            "fractional interval",
            Config {
                cron: "@every 59.999s".into(),
                ..Default::default()
            },
            "interval must be at least 1 minute",
        ),
        (
            "invalid cron",
            Config {
                cron: "invalid".into(),
                ..Default::default()
            },
            "invalid geodata cron",
        ),
        (
            "dat extension",
            Config {
                cron: "@daily".into(),
                assets: vec![asset("asset.dat")],
                ..Default::default()
            },
            "",
        ),
        (
            "uppercase extension",
            Config {
                cron: "@daily".into(),
                assets: vec![asset("asset.DAT")],
                ..Default::default()
            },
            "",
        ),
        (
            "invalid extension",
            Config {
                cron: "@daily".into(),
                assets: vec![asset("asset.lua")],
                ..Default::default()
            },
            "extension must be .dat",
        ),
        (
            "missing extension",
            Config {
                cron: "@daily".into(),
                assets: vec![asset("asset")],
                ..Default::default()
            },
            "extension must be .dat",
        ),
        (
            "missing file",
            Config {
                cron: "@daily".into(),
                assets: vec![asset("missing.dat")],
                ..Default::default()
            },
            "invalid geodata asset file",
        ),
        (
            "directory",
            Config {
                cron: "@daily".into(),
                assets: vec![asset("directory.dat")],
                ..Default::default()
            },
            "asset is not a regular file",
        ),
        (
            "empty cron with bad asset",
            Config {
                assets: vec![asset("asset.lua")],
                ..Default::default()
            },
            "",
        ),
        (
            "too many assets",
            Config {
                cron: "@daily".into(),
                assets: (0..101).map(|_| asset("asset.dat")).collect(),
                ..Default::default()
            },
            "at most 100 assets",
        ),
        (
            "escaping asset path",
            Config {
                cron: "@daily".into(),
                assets: vec![asset("../asset.dat")],
                ..Default::default()
            },
            "asset path must stay in asset directory",
        ),
    ];
    for (name, config, want) in cases {
        let result = Instance::with_parts(
            &config,
            Some(Arc::new(FakeDispatcher)),
            resolver(dir.path()),
            None,
            None,
        );
        if want.is_empty() {
            assert!(result.is_ok(), "{name}: {:?}", result.err());
        } else {
            let err = result.err().unwrap_or_else(|| panic!("{name}: want error"));
            assert!(err.to_string().contains(want), "{name}: {err} want {want}");
        }
    }
    // Assets without a dispatcher feature fail like Go RequireFeatures.
    let err = Instance::with_parts(
        &Config {
            cron: "@daily".into(),
            assets: vec![asset("asset.dat")],
            ..Default::default()
        },
        None,
        resolver(dir.path()),
        None,
        None,
    )
    .err()
    .unwrap();
    assert!(
        err.to_string()
            .contains("failed to get dispatcher for geodata downloader"),
        "{err}"
    );
}

#[test]
fn cron_next_matches_robfig() {
    // 2026-12-17T00:07:30Z, a Thursday; expected values from the Go
    // interop driver (testing/interop/geodata) under TZ=UTC.
    let base = 1_797_466_050;
    for (spec, want) in [
        ("*/15 * * * *", 1_797_466_500),
        ("0 4 * * *", 1_797_480_000),
        ("0 0 13 * fri", 1_797_552_000),
        ("0 0 * * fri", 1_797_552_000),
        ("0 0 13 * *", 1_799_798_400),
        ("30 1 * * *", 1_797_471_000),
        ("@daily", 1_797_552_000),
        ("@hourly", 1_797_469_200),
        ("@weekly", 1_797_724_800),
        ("@monthly", 1_798_761_600),
        ("@yearly", 1_798_761_600),
        ("@every 90s", 1_797_466_140),
        ("@every 1h30m", 1_797_471_450),
        ("0 0 29 2 *", 1_835_395_200),
        ("*/15 0-23/2 1,15 jan-mar mon-fri", 1_798_761_600),
        ("0 0 ? * sun", 1_797_724_800),
    ] {
        let schedule = Schedule::parse_standard(spec).unwrap();
        assert_eq!(schedule.next_after(base, &Tz::Utc), Some(want), "{spec}");
    }
    // Leap-day search from 2027-03-01.
    let schedule = Schedule::parse_standard("0 0 29 2 *").unwrap();
    assert_eq!(
        schedule.next_after(1_803_859_200, &Tz::Utc),
        Some(1_835_395_200)
    );
    // Fixed-offset POSIX zone (Asia/Jakarta equivalent, UTC+7):
    // "0 4 * * *" after 00:07Z is 21:00Z the same day.
    let jakarta = Tz::Posix(Box::new(super::geodata::PosixRule::parse("WIB-7").unwrap()));
    let schedule = Schedule::parse_standard("0 4 * * *").unwrap();
    assert_eq!(schedule.next_after(base, &jakarta), Some(1_797_541_200));
    // US DST rule: fall-back fires 01:30 twice, spring-forward skips
    // the nonexistent 02:30 to the next day, like robfig.
    let new_york = Tz::Posix(Box::new(
        super::geodata::PosixRule::parse("EST5EDT,M3.2.0/2,M11.1.0/2").unwrap(),
    ));
    let schedule = Schedule::parse_standard("30 1 * * *").unwrap();
    assert_eq!(
        schedule.next_after(1_793_505_600, &new_york),
        Some(1_793_511_000)
    );
    assert_eq!(
        schedule.next_after(1_793_511_000, &new_york),
        Some(1_793_514_600)
    );
    let schedule = Schedule::parse_standard("30 2 * * *").unwrap();
    assert_eq!(
        schedule.next_after(1_772_946_000, &new_york),
        Some(1_773_037_800)
    );
    // Impossible date never fires.
    let schedule = Schedule::parse_standard("0 0 31 2 *").unwrap();
    assert_eq!(schedule.next_after(base, &Tz::Utc), None);
}

#[tokio::test]
async fn fetch_gzip_redirect_and_errors() {
    let dir = TempDir::new("fetch");
    std::fs::write(dir.path().join("asset.dat"), b"old").unwrap();
    let payload = b"\x0a\x03\x0a\x01A".to_vec();
    let gzipped = {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&payload).unwrap();
        encoder.finish().unwrap()
    };
    let base = serve(move |path| match path {
        "/gzip" => (200, Vec::new(), gzipped.clone()),
        "/redirect" => (
            302,
            vec![("Location".into(), "https://127.0.0.1/final".into())],
            Vec::new(),
        ),
        "/redirect-http" => (
            302,
            vec![("Location".into(), "http://127.0.0.1/final".into())],
            Vec::new(),
        ),
        "/final" => (200, Vec::new(), payload.clone()),
        "/empty" => (200, Vec::new(), Vec::new()),
        "/huge" => (
            200,
            vec![("Content-Length".into(), (256 * 1024 * 1024 + 1).to_string())],
            b"x".to_vec(),
        ),
        _ => (500, Vec::new(), b"boom".to_vec()),
    });
    // The fixture server speaks plain HTTP on the same port for every
    // path; the redirect target port is rewritten by TestClient via
    // the base URL below, so use a client that maps the redirect host
    // back to the fixture.
    let downloader = Downloader::with_parts(
        Arc::new(RedirectClient { base: base.clone() }),
        resolver(dir.path()),
    );
    let download = |path: &str| {
        let downloader = &downloader;
        let url = format!("{base}{path}");
        async move {
            downloader
                .download_one(&Asset {
                    url,
                    file: "asset.dat".into(),
                })
                .await
        }
    };

    let staged = download("/gzip").await.unwrap();
    let data = std::fs::read(&staged.temp).unwrap();
    assert_eq!(data, b"\x12\x01\x00\x0a\x03\x0a\x01A");
    clean(std::slice::from_ref(&staged));

    let staged = download("/redirect").await.unwrap();
    assert_eq!(
        std::fs::read(&staged.temp).unwrap(),
        b"\x12\x01\x00\x0a\x03\x0a\x01A"
    );
    clean(std::slice::from_ref(&staged));

    for (path, want) in [
        ("/redirect-http", "redirected to non-https URL"),
        ("/empty", "empty response body"),
        ("/huge", "geodata download exceeds 256 MiB"),
        ("/boom", "unexpected status code: 500"),
    ] {
        let err = download(path).await.unwrap_err();
        assert!(err.to_string().contains(want), "{path}: {err} want {want}");
    }
    // Failed downloads leave the target untouched and no temp files.
    assert_eq!(std::fs::read(dir.path().join("asset.dat")).unwrap(), b"old");
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// TestClient variant that sends https redirect targets back to the
/// plain-HTTP fixture (the redirect policy itself is in fetch).
struct RedirectClient {
    base: String,
}

#[async_trait::async_trait]
impl HttpClient for RedirectClient {
    async fn get(&self, url: &str) -> Result<HttpResponse> {
        let mapped = if url.starts_with("https://127.0.0.1/") {
            format!("{}{}", self.base, &url["https://127.0.0.1".len()..])
        } else {
            url.to_string()
        };
        TestClient.get(&mapped).await
    }
}

#[test]
fn swap_rollback_and_commit() {
    let dir = TempDir::new("swap");
    let target = dir.path().join("asset.dat");
    std::fs::write(&target, b"old").unwrap();
    let temp = dir.path().join(".asset.dat.1.tmp");
    std::fs::write(&temp, b"new").unwrap();
    let staged = Stage {
        target: target.clone(),
        temp,
    };
    let tx = swap_all(std::slice::from_ref(&staged)).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"new");
    assert!(tx.rollback().is_none());
    assert_eq!(std::fs::read(&target).unwrap(), b"old");

    // Commit drops the backup; a missing original rolls back to absent.
    let temp = dir.path().join(".asset.dat.2.tmp");
    std::fs::write(&temp, b"newer").unwrap();
    let staged = Stage {
        target: target.clone(),
        temp,
    };
    let tx = swap_all(std::slice::from_ref(&staged)).unwrap();
    tx.commit().unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"newer");
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    let missing = dir.path().join("missing.dat");
    let temp = dir.path().join(".missing.dat.1.tmp");
    std::fs::write(&temp, b"fresh").unwrap();
    let staged = Stage {
        target: missing.clone(),
        temp,
    };
    let tx = swap_all(std::slice::from_ref(&staged)).unwrap();
    assert_eq!(std::fs::read(&missing).unwrap(), b"fresh");
    assert!(tx.rollback().is_none());
    assert!(!missing.exists());
}

fn geoip_list(first: u8) -> Vec<u8> {
    use crate::core::wire::common::geodata::{Cidr, GeoIp, GeoIpList};
    GeoIpList {
        entry: vec![GeoIp {
            code: "TEST".into(),
            cidr: vec![Cidr {
                ip: vec![first, 0, 0, 0],
                prefix: 8,
            }],
            reverse_match: false,
        }],
    }
    .encode_to_vec()
}

#[tokio::test]
async fn execute_downloads_swaps_and_reloads() {
    use crate::common::geodata::{ip_registry::IpRegistry, rule_parser::parse_ip_rules};
    let dir = TempDir::new("execute");
    std::fs::write(dir.path().join("geoip.dat"), geoip_list(10)).unwrap();
    let registry = Arc::new(IpRegistry::new(Some(dir.path().to_path_buf())));
    let matcher = registry
        .build_ip_matcher(
            &parse_ip_rules(&["ext:geoip.dat:TEST".to_string()], Some(dir.path())).unwrap(),
        )
        .unwrap();
    assert!(matcher.matches("10.1.1.1".parse().unwrap()));
    assert!(!matcher.matches("12.1.1.1".parse().unwrap()));

    let body = Arc::new(Mutex::new(geoip_list(12)));
    let served = body.clone();
    let base = serve(move |_| (200, Vec::new(), served.lock().unwrap().clone()));
    let reload_registry = registry.clone();
    let instance = Instance::with_parts(
        &Config {
            cron: "@daily".into(),
            assets: vec![Asset {
                url: base.clone(),
                file: "geoip.dat".into(),
            }],
            ..Default::default()
        },
        None,
        resolver(dir.path()),
        Some(test_downloader(dir.path())),
        Some(Arc::new(move || reload_registry.reload())),
    )
    .unwrap();
    instance.execute().await;
    assert!(!matcher.matches("10.1.1.1".parse().unwrap()));
    assert!(matcher.matches("12.1.1.1".parse().unwrap()));
    let on_disk = std::fs::read(dir.path().join("geoip.dat")).unwrap();
    assert!(on_disk.starts_with(b"\x12\x01\x00"));

    // A corrupt download fails reload and rolls the file back.
    *body.lock().unwrap() = b"not geodata".to_vec();
    instance.execute().await;
    assert_eq!(
        std::fs::read(dir.path().join("geoip.dat")).unwrap(),
        on_disk
    );
    assert!(matcher.matches("12.1.1.1".parse().unwrap()));
}

#[tokio::test]
async fn scheduler_fires_and_close_waits() {
    let count = Arc::new(Mutex::new(0usize));
    let counted = count.clone();
    let instance = Instance::new_for_test(
        Schedule::Every(std::time::Duration::from_secs(1)),
        Arc::new(move || {
            *counted.lock().unwrap() += 1;
            Ok(())
        }),
    );
    instance.start();
    instance.start();
    assert!(instance.is_running());
    tokio::time::sleep(std::time::Duration::from_millis(2_200)).await;
    instance.close();
    instance.close();
    assert!(!instance.is_running());
    let fired = *count.lock().unwrap();
    assert!(fired >= 2, "fired {fired}");
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    assert_eq!(*count.lock().unwrap(), fired);
}

/// Production client: HTTP/2 over TLS through the dispatcher, pinned
/// to the configured outbound, against a local h2 fixture.
#[tokio::test]
async fn production_client_h2_through_dispatcher() {
    let dir = TempDir::new("h2");
    std::fs::write(dir.path().join("geoip.dat"), b"old").unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().to_vec();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
        key_der.into(),
    )
    .unwrap();
    server_tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let payload = geoip_list(12);
    let served = payload.clone();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut connection = h2::server::handshake(tls).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), http::Method::GET);
        assert_eq!(request.uri().path(), "/geoip.dat");
        assert!(request.headers().contains_key("user-agent"));
        let response = http::Response::builder()
            .status(200)
            .header("content-length", served.len().to_string())
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        send.send_data(bytes::Bytes::from(served), true).unwrap();
        while connection.accept().await.is_some() {}
    });

    struct CapturingDispatcher {
        server: std::net::SocketAddr,
        seen: Mutex<Vec<(Option<String>, bool, String)>>,
    }
    impl Feature for CapturingDispatcher {
        fn feature_type(&self) -> &'static str {
            crate::features::feature::TYPE_DISPATCHER
        }
    }
    #[async_trait::async_trait]
    impl Dispatcher for CapturingDispatcher {
        async fn dispatch(&self, session: SessionContext, stream: BoxStream) -> Result<()> {
            self.seen.lock().unwrap().push((
                session.forced_outbound_tag.clone(),
                session.skip_dns_resolve,
                session.destination.to_string(),
            ));
            let tcp = tokio::net::TcpStream::connect(self.server).await?;
            let (mut client_read, mut client_write) = tokio::io::split(stream);
            let (mut server_read, mut server_write) = tokio::io::split(tcp);
            let up = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut client_read, &mut server_write).await;
                let _ = server_write.shutdown().await;
            });
            let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
            let _ = client_write.shutdown().await;
            let _ = up.await;
            Ok(())
        }
    }

    let dispatcher = Arc::new(CapturingDispatcher {
        server: server_addr,
        seen: Mutex::default(),
    });
    let client = H2Client::with_roots(dispatcher.clone(), "proxy-out".into(), vec![cert_der]);
    let downloader = Downloader::with_parts(Arc::new(client), resolver(dir.path()));
    let staged = downloader
        .download_one(&Asset {
            url: format!("https://localhost:{}/geoip.dat", server_addr.port()),
            file: "geoip.dat".into(),
        })
        .await
        .unwrap();
    let data = std::fs::read(&staged.temp).unwrap();
    assert!(data.starts_with(b"\x12\x01\x00"));
    assert_eq!(&data[3..], payload.as_slice());
    clean(std::slice::from_ref(&staged));
    let seen = dispatcher.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0.as_deref(), Some("proxy-out"));
    assert!(seen[0].1, "skip_dns_resolve with forced outbound");
}

/// Interop: run testing/interop/geodata/geodata.go built from the Go
/// baseline and point XRAY_GEODATA185_GO at it; compares robfig cron
/// next-fire times (under the TZ the driver was run with, set the
/// same TZ here via XRAY_GEODATA185_TZ as a POSIX rule or UTC) and
/// construction validation error text.
#[test]
#[ignore = "needs Go interop driver via XRAY_GEODATA185_GO"]
fn geodata_interop_go() {
    let driver = std::env::var("XRAY_GEODATA185_GO").expect("XRAY_GEODATA185_GO");
    let tz_name = std::env::var("XRAY_GEODATA185_TZ").unwrap_or_else(|_| "UTC".into());
    let out = std::process::Command::new(driver)
        .env("TZ", &tz_name)
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    let tz = match tz_name.as_str() {
        "UTC" => Tz::Utc,
        "Asia/Jakarta" => Tz::Posix(Box::new(super::geodata::PosixRule::parse("WIB-7").unwrap())),
        "America/New_York" => Tz::Posix(Box::new(
            super::geodata::PosixRule::parse("EST5EDT,M3.2.0/2,M11.1.0/2").unwrap(),
        )),
        other => panic!("unsupported interop TZ {other}"),
    };
    let mut checked = 0;
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("next \"") else {
            continue;
        };
        let (spec, rest) = rest.split_once("\" ").unwrap();
        let (after, want) = rest.split_once(" = ").unwrap();
        let after: i64 = after.parse().unwrap();
        let want: i64 = want.parse().unwrap();
        let schedule = Schedule::parse_standard(spec).unwrap();
        assert_eq!(schedule.next_after(after, &tz), Some(want), "{line}");
        checked += 1;
    }
    assert_eq!(checked, 20, "{text}");
    for needle in [
        "geodata cron interval must be at least 1 minute",
        "invalid geodata cron > expected exactly 5 fields, found 1: [invalid]",
        "geodata asset file extension must be .dat",
        "invalid geodata asset file: missing.dat >",
        "asset is not a regular file",
        "validate empty cron with bad asset err=<nil>",
    ] {
        assert!(text.contains(needle), "missing {needle} in {text}");
    }
}

#[tokio::test]
async fn config_geodata_wired_into_instance_lifecycle() {
    let instance = crate::core::xray::Instance::new(
        serde_json::from_value(serde_json::json!({
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "geodata": {"cron": "@daily", "outbound": "direct", "assets": []}
        }))
        .unwrap(),
    )
    .unwrap();
    let geodata = instance.geodata.clone().expect("geodata feature built");
    assert!(
        instance
            .get_feature(crate::features::feature::TYPE_GEODATA)
            .is_some()
    );
    instance.start().await.unwrap();
    assert!(geodata.is_running());
    instance.close().unwrap();
    assert!(!geodata.is_running());

    // Invalid asset references fail instance creation like Go.
    let err = crate::core::xray::Instance::new(
        serde_json::from_value(serde_json::json!({
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "geodata": {
                "cron": "@daily",
                "assets": [{"url": "https://example.com/geoip.dat", "file": "geoip.lua"}]
            }
        }))
        .unwrap(),
    )
    .err()
    .unwrap();
    assert!(err.to_string().contains("extension must be .dat"), "{err}");
}
