//! Mirrors Go infra/conf/geodata_test.go plus cron/migration cases.
use super::geodata::{GeodataAssetConfig, GeodataConfig};

#[test]
fn geodata_config_builds_like_go() {
    let config: GeodataConfig = serde_json::from_str(
        r#"{
            "cron": "0 4 * * *",
            "outbound": "proxy",
            "assets": [
                {"url": "https://example.com/geoip.dat", "file": "geoip.dat"},
                {"url": "https://example.com/geosite.dat", "file": "geosite.dat"}
            ]
        }"#,
    )
    .unwrap();
    let built = config.build().unwrap();
    assert_eq!(built.cron, "0 4 * * *");
    assert_eq!(built.outbound, "proxy");
    assert_eq!(built.assets.len(), 2);
    assert_eq!(built.assets[0].url, "https://example.com/geoip.dat");
    assert_eq!(built.assets[0].file, "geoip.dat");
    assert_eq!(built.assets[1].url, "https://example.com/geosite.dat");
    // Proto byte shape: field 1 cron, 2 outbound, 3 assets.
    use prost::Message;
    let bytes = built.encode_to_vec();
    let decoded = crate::app::geodata::Config::decode(bytes.as_slice()).unwrap();
    assert_eq!(decoded, built);
}

#[test]
fn geodata_asset_invalid_url() {
    for raw in [
        "",
        "http://example.com/geoip.dat",
        "ftp://example.com/geoip.dat",
        "https:///geoip.dat",
    ] {
        let err = GeodataAssetConfig {
            url: raw.to_string(),
            file: "geoip.dat".into(),
        }
        .build()
        .unwrap_err();
        assert!(
            err.to_string().contains("invalid geodata asset url"),
            "{raw}: {err}"
        );
    }
}

#[test]
fn geodata_cron_validation_and_url_migration() {
    for ok in [
        "0 4 * * *",
        "*/15 0-23/2 1,15 jan-mar mon-fri",
        "@daily",
        "@every 1h30m",
        "0 0 ? * sun",
    ] {
        let config = GeodataConfig {
            cron: Some(ok.into()),
            ..Default::default()
        };
        assert!(config.build().is_ok(), "{ok}");
    }
    for bad in [
        "",
        "0 4 * *",
        "61 * * * *",
        "0 4 * * funday",
        "@sometimes",
        "*/0 * * * *",
    ] {
        let config = GeodataConfig {
            cron: Some(bad.into()),
            ..Default::default()
        };
        let err = config.build().unwrap_err();
        assert!(
            err.to_string().contains("invalid geodata cron"),
            "{bad}: {err}"
        );
    }
    let migrated = GeodataAssetConfig {
        url: "https://github.com/xtls/xray-rules-dat/releases/latest/download/geoip.dat".into(),
        file: "geoip.dat".into(),
    }
    .build()
    .unwrap();
    assert!(migrated.url.ends_with("geoip.dat.gz"));
    let untouched = GeodataAssetConfig {
        url: "https://example.com/geoip.dat".into(),
        file: "geoip.dat".into(),
    }
    .build()
    .unwrap();
    assert_eq!(untouched.url, "https://example.com/geoip.dat");
}

/// Interop: run testing/interop/conf/conf175.go built from the Go
/// baseline and point XRAY_CONF175_GO at it; compares proto bytes and
/// error text for the geodata cases.
#[test]
#[ignore = "needs Go interop driver via XRAY_CONF175_GO"]
fn geodata_interop_go() {
    let driver = std::env::var("XRAY_CONF175_GO").expect("XRAY_CONF175_GO");
    let out = std::process::Command::new(driver).output().unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    let config: GeodataConfig = serde_json::from_str(
        r#"{"cron":"0 4 * * *","outbound":"proxy","assets":[
            {"url":"https://example.com/geoip.dat","file":"geoip.dat"},
            {"url":"https://github.com/xtls/xray-rules-dat/releases/latest/download/geosite.dat","file":"geosite.dat"}]}"#,
    )
    .unwrap();
    use prost::Message;
    let hex: String = config
        .build()
        .unwrap()
        .encode_to_vec()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(text.contains(&format!("geodata proto={hex}")), "{text}");
    for needle in [
        "invalid geodata cron",
        "unrecognized descriptor: @sometimes",
        "invalid geodata asset url",
        "scheme must be https",
        "unknown config id: bogus",
        "PROXY protocol version must be 1 or 2",
        "PacketsFrom can't be 0",
        "unknown <x> in noise exp",
        "gecko: invalid min/max packet size",
        "invalid mode bogus",
        "invalid schemehttps",
        "force-brutal requires up",
        "unknown bbr profile",
        "MTU must be at least 21",
        "version != 2",
    ] {
        assert!(text.contains(needle), "missing {needle} in {text}");
    }
}
