use super::tun::TunConfig;
use serde_json::json;
#[test]
fn tun_config_auto_system_and_guid() {
    let auto = TunConfig::default().build().unwrap();
    assert!(
        (10..=1024).contains(
            &auto
                .name
                .strip_prefix("utun")
                .unwrap()
                .parse::<i32>()
                .unwrap()
        )
    );
    assert_eq!(auto.mtu, 1500);
    assert_eq!(auto.desc, "Wintun");
    assert!(!auto.auto_system_dns_to_gateway);
    let cfg:TunConfig=serde_json::from_value(json!({"name":"dev","gateway":["10.0.0.1/24"],"autoSystemDnsToGateway":true,"autoSystemRoutingTable":["0.0.0.0/0"],"guid":"6BA7B810-9DAD-11D1-80B4-00C04FD430C8"})).unwrap();
    let built = cfg.clone().build().unwrap();
    assert_eq!(built.guid, "6ba7b810-9dad-11d1-80b4-00c04fd430c8");
    assert_eq!(built.auto_outbounds_interface, "auto");
    assert!(built.auto_system_dns_to_gateway);
    assert!(
        TunConfig {
            guid: "6ba7b8109dad11d180b400c04fd430c8".into(),
            ..cfg.clone()
        }
        .build()
        .is_err()
    );
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    assert!(
        TunConfig {
            gateway: vec![],
            ..cfg
        }
        .build()
        .is_err()
    );
}
