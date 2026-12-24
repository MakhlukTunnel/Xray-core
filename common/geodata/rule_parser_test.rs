//! Port of Go common/geodata/rule_parser_test.go
//! (TestParseIPRules, TestParseIPRuleReverse, TestParseDomainRules).
//! The Go test points xray.location.asset at ../../resources, which
//! CI populates with real geoip.dat/geosite.dat; here the same codes
//! (RU/CN/IR, CN/GEOLOCATION-!CN) are written as geodat.pb messages
//! into a temp asset directory, so the check_file path is exercised
//! identically without downloaded assets.
use super::geodat_pb::{
    Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, domain_rule, ip_rule,
};
use super::rule_parser::{
    parse_domain_rule, parse_domain_rules, parse_domain_rules_with_default, parse_ip_rules,
};
use prost::Message;
use std::path::PathBuf;

struct AssetDir(PathBuf);

impl AssetDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "xray-rule-parser-test-{}",
            crate::common::uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let geoip = GeoIpList {
            entry: ["RU", "CN", "IR"]
                .into_iter()
                .map(|code| GeoIp {
                    code: code.into(),
                    cidr: vec![Cidr {
                        ip: vec![192, 168, 0, 0],
                        prefix: 24,
                    }],
                    reverse_match: false,
                })
                .collect(),
        };
        std::fs::write(dir.join("geoip.dat"), geoip.encode_to_vec()).unwrap();
        let geosite = GeoSiteList {
            entry: ["CN", "GEOLOCATION-!CN"]
                .into_iter()
                .map(|code| GeoSite {
                    code: code.into(),
                    domain: vec![Domain {
                        r#type: 2,
                        value: "example.com".into(),
                        attribute: Vec::new(),
                    }],
                })
                .collect(),
        };
        std::fs::write(dir.join("geosite.dat"), geosite.encode_to_vec()).unwrap();
        Self(dir)
    }
}

impl Drop for AssetDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn strings(rules: &[&str]) -> Vec<String> {
    rules.iter().map(|rule| rule.to_string()).collect()
}

#[test]
fn parse_ip_rules_go() {
    let assets = AssetDir::new();
    let rules = strings(&[
        "geoip:ru",
        "geoip:cn",
        "!geoip:cn",
        "!!geoip:cn",
        "geoip:!cn",
        "geoip:!!cn",
        "!geoip:!cn",
        "ext:geoip.dat:!cn",
        "ext:geoip.dat:!!cn",
        "ext:geoip.dat:ir",
        "ext-ip:geoip.dat:!cn",
        "ext-ip:geoip.dat:!ir",
        "192.168.0.0/24",
        "!192.168.0.0/24",
        "!!192.168.0.0/24",
        "!!!192.168.0.0/24",
        "192.168.0.1",
        "fe80::/64",
        "fe80::",
    ]);
    parse_ip_rules(&rules, Some(&assets.0)).expect("parse ip rules");
}

#[test]
fn parse_ip_rule_reverse_go() {
    let assets = AssetDir::new();
    for (rule, reverse) in [
        ("!192.168.0.0/24", true),
        ("!!192.168.0.0/24", false),
        ("!!!192.168.0.0/24", true),
        ("!!!!192.168.0.0/24", false),
        ("geoip:cn", false),
        ("!geoip:cn", true),
        ("!!geoip:cn", false),
        ("geoip:!cn", true),
        ("geoip:!!cn", false),
        ("!geoip:!cn", false),
        ("!!geoip:!cn", true),
        ("!geoip:!!cn", true),
        ("ext:geoip.dat:!!!cn", true),
    ] {
        let rules = parse_ip_rules(&strings(&[rule]), Some(&assets.0))
            .unwrap_or_else(|error| panic!("{rule}: {error}"));
        assert_eq!(rules.len(), 1, "{rule}");
        let got = match rules[0].value.as_ref().expect("ip rule value") {
            ip_rule::Value::Geoip(geoip) => geoip.reverse_match,
            ip_rule::Value::Custom(custom) => custom.reverse_match,
        };
        assert_eq!(got, reverse, "{rule}");
    }
}

#[test]
fn parse_domain_rules_go() {
    let assets = AssetDir::new();
    let rules = strings(&[
        "geosite:cn",
        "geosite:geolocation-!cn",
        "geosite:cn@!cn",
        "ext:geosite.dat:geolocation-!cn",
        "ext:geosite.dat:cn@!cn",
        "ext-site:geosite.dat:geolocation-!cn",
        "ext-site:geosite.dat:cn@!cn",
        "domain:google.com",
    ]);
    // Go passes Domain_Domain as the default type here.
    parse_domain_rules_with_default(&rules, Some(&assets.0), 2).expect("parse domain rules");
}

/// Error chains and custom-rule shapes beyond the Go test matrix,
/// each expectation taken from rule_parser.go.
#[test]
fn rule_parser_errors_and_custom_shapes() {
    let assets = AssetDir::new();
    let ip_err = |rule: &str| {
        parse_ip_rules(&strings(&[rule]), Some(&assets.0))
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        ip_err("ext:geoip.dat"),
        "common/geodata: illegal ip rule: ext:geoip.dat > common/geodata: syntax error"
    );
    assert_eq!(
        ip_err("ext::cn"),
        "common/geodata: illegal ip rule: ext::cn > common/geodata: empty file"
    );
    assert_eq!(
        ip_err("geoip:"),
        "common/geodata: illegal ip rule: geoip: > common/geodata: empty code"
    );
    assert_eq!(
        ip_err("geoip:!!"),
        "common/geodata: illegal ip rule: geoip:!! > common/geodata: empty code"
    );
    assert_eq!(
        ip_err("example.com"),
        "common/geodata: illegal ip rule: example.com > common/geodata: unsupported address family"
    );
    assert_eq!(
        ip_err("192.168.0.0/33"),
        "common/geodata: illegal ip rule: 192.168.0.0/33 > common/geodata: CIDR prefix length 33 exceeds max 32"
    );
    assert_eq!(
        ip_err("fe80::/129"),
        "common/geodata: illegal ip rule: fe80::/129 > common/geodata: CIDR prefix length 129 exceeds max 128"
    );
    assert_eq!(
        ip_err("192.168.0.0/abc"),
        "common/geodata: illegal ip rule: 192.168.0.0/abc > common/geodata: invalid CIDR prefix length: abc > \
         strconv.ParseUint: parsing \"abc\": invalid syntax"
    );
    assert_eq!(
        ip_err("192.168.0.0/4294967296"),
        "common/geodata: illegal ip rule: 192.168.0.0/4294967296 > common/geodata: invalid CIDR prefix length: \
         4294967296 > strconv.ParseUint: parsing \"4294967296\": value out of range"
    );
    // Missing code in an existing file and a missing file both keep
    // the Go checkFile wrapping (the OS base text itself differs).
    assert!(
        ip_err("geoip:zz")
            .starts_with("common/geodata: illegal ip rule: geoip:zz > common/geodata: failed to check code ZZ from geoip.dat > "),
        "{}",
        ip_err("geoip:zz")
    );
    assert!(
        ip_err("ext:missing.dat:cn")
            .starts_with("common/geodata: illegal ip rule: ext:missing.dat:cn > common/geodata: failed to open missing.dat > "),
        "{}",
        ip_err("ext:missing.dat:cn")
    );

    // Bracketed IPv6 and IPv4-mapped forms go through
    // net.ParseAddress like Go parseCIDR.
    let rules = parse_ip_rules(
        &strings(&["[fe80::]/64", "::ffff:192.168.0.1"]),
        Some(&assets.0),
    )
    .unwrap();
    let custom = |index: usize| match rules[index].value.as_ref().unwrap() {
        ip_rule::Value::Custom(custom) => custom.cidr.clone().unwrap(),
        other => panic!("custom expected, got {other:?}"),
    };
    assert_eq!(custom(0).prefix, 64);
    assert_eq!(custom(0).ip.len(), 16);
    assert_eq!(custom(1).ip, vec![192, 168, 0, 1]);
    assert_eq!(custom(1).prefix, 32);
    assert_eq!(
        ip_err("192.168.0.0/+24"),
        "common/geodata: illegal ip rule: 192.168.0.0/+24 > common/geodata: \
         invalid CIDR prefix length: +24 > strconv.ParseUint: parsing \"+24\": invalid syntax"
    );

    let domain_err = |rule: &str| {
        parse_domain_rules(&strings(&[rule]), Some(&assets.0))
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        domain_err("ext:geosite.dat"),
        "common/geodata: illegal domain rule: ext:geosite.dat > common/geodata: syntax error"
    );
    assert_eq!(
        domain_err("ext::cn"),
        "common/geodata: illegal domain rule: ext::cn > common/geodata: empty file"
    );
    assert_eq!(
        domain_err("geosite:cn@"),
        "common/geodata: illegal domain rule: geosite:cn@ > common/geodata: empty attr"
    );
    assert_eq!(
        domain_err("geosite:cn@@ads"),
        "common/geodata: illegal domain rule: geosite:cn@@ads > common/geodata: empty attr"
    );
    assert_eq!(
        domain_err("geosite:@cn"),
        "common/geodata: illegal domain rule: geosite:@cn > common/geodata: empty code"
    );
    assert_eq!(
        domain_err("dotless:a.b"),
        "common/geodata: illegal domain rule: dotless:a.b > common/geodata: substr in dotless rule should not contain a dot"
    );
    // ParseDomainRule (singular) names the rewritten ext: rule in
    // its error, unlike ParseDomainRules above.
    assert_eq!(
        parse_domain_rule("geosite:cn@", Some(&assets.0), 3)
            .unwrap_err()
            .to_string(),
        "common/geodata: illegal domain rule: ext:geosite.dat:cn@ > common/geodata: empty attr"
    );

    let rules = parse_domain_rules(
        &strings(&[
            "keyword:google",
            "regexp:^.*\\.com$",
            "full:www.google.com",
            "dotless:",
            "dotless:google",
            "plain.example.com",
            "geosite:cn@ADS@CN",
        ]),
        Some(&assets.0),
    )
    .unwrap();
    let custom = |index: usize| match rules[index].value.as_ref().unwrap() {
        domain_rule::Value::Custom(domain) => (domain.r#type, domain.value.clone()),
        other => panic!("custom expected, got {other:?}"),
    };
    assert_eq!(custom(0), (0, "google".into()));
    assert_eq!(custom(1), (1, "^.*\\.com$".into()));
    assert_eq!(custom(2), (3, "www.google.com".into()));
    assert_eq!(custom(3), (1, "^[^.]*$".into()));
    assert_eq!(custom(4), (1, "^[^.]*google[^.]*$".into()));
    assert_eq!(custom(5), (0, "plain.example.com".into()));
    match rules[6].value.as_ref().unwrap() {
        domain_rule::Value::Geosite(site) => {
            assert_eq!(site.file, "geosite.dat");
            assert_eq!(site.code, "CN");
            assert_eq!(site.attrs, "ads@cn");
        }
        other => panic!("geosite expected, got {other:?}"),
    }
}

/// geodat.pb messages round-trip through prost with the .proto tags,
/// including the nested Domain.Attribute oneof.
#[test]
fn geodat_pb_round_trip() {
    use super::geodat_pb::{domain, domain::attribute};
    let list = GeoSiteList {
        entry: vec![GeoSite {
            code: "CN".into(),
            domain: vec![Domain {
                r#type: domain::Type::Full as i32,
                value: "www.example.com".into(),
                attribute: vec![
                    domain::Attribute {
                        key: "ads".into(),
                        typed_value: Some(attribute::TypedValue::BoolValue(true)),
                    },
                    domain::Attribute {
                        key: "rank".into(),
                        typed_value: Some(attribute::TypedValue::IntValue(-7)),
                    },
                ],
            }],
        }],
    };
    let bytes = list.encode_to_vec();
    assert_eq!(GeoSiteList::decode(bytes.as_slice()).unwrap(), list);
    // The same types are reachable through core::wire, the path the
    // generated config messages use.
    let wire: crate::core::wire::common::geodata::GeoSiteList =
        crate::core::wire::common::geodata::GeoSiteList::decode(bytes.as_slice()).unwrap();
    assert_eq!(wire, list);
}

const INTEROP_IP_RULES: &[&str] = &[
    "geoip:ru",
    "!geoip:!cn",
    "ext-ip:geoip.dat:!ir",
    "192.168.0.0/24",
    "!!!192.168.0.0/24",
    "192.168.0.1",
    "fe80::/64",
    "[fe80::]/64",
    "::ffff:192.168.0.1",
    "192.168.0.0/+24",
    "ext:geoip.dat",
    "ext::cn",
    "geoip:",
    "example.com",
    "192.168.0.0/33",
    "192.168.0.0/abc",
    "192.168.0.0/4294967296",
];
const INTEROP_DOMAIN_RULES: &[&str] = &[
    "geosite:cn",
    "geosite:geolocation-!cn",
    "geosite:cn@!cn",
    "ext-site:geosite.dat:cn@ADS@CN",
    "domain:google.com",
    "keyword:google",
    "dotless:",
    "dotless:google",
    "plain.example.com",
    "ext:geosite.dat",
    "geosite:cn@",
    "geosite:@cn",
    "dotless:a.b",
];

fn render_ip(rule: &str, assets: &AssetDir) -> String {
    match parse_ip_rules(&strings(&[rule]), Some(&assets.0)) {
        Ok(rules) => match rules[0].value.as_ref().unwrap() {
            ip_rule::Value::Geoip(geoip) => format!(
                "ip {rule} => geoip file={} code={} reverse={}",
                geoip.file, geoip.code, geoip.reverse_match
            ),
            ip_rule::Value::Custom(custom) => {
                let cidr = custom.cidr.as_ref().unwrap();
                let hex: String = cidr.ip.iter().map(|byte| format!("{byte:02x}")).collect();
                format!(
                    "ip {rule} => custom ip={hex} prefix={} reverse={}",
                    cidr.prefix, custom.reverse_match
                )
            }
        },
        Err(error) => format!("ip {rule} => err {error}"),
    }
}

fn render_domain(rule: &str, assets: &AssetDir) -> String {
    // Domain_Domain default, like the Go test and the driver.
    match parse_domain_rules_with_default(&strings(&[rule]), Some(&assets.0), 2) {
        Ok(rules) => match rules[0].value.as_ref().unwrap() {
            domain_rule::Value::Geosite(site) => format!(
                "domain {rule} => geosite file={} code={} attrs={}",
                site.file, site.code, site.attrs
            ),
            domain_rule::Value::Custom(domain) => format!(
                "domain {rule} => custom type={} value={}",
                domain.r#type, domain.value
            ),
        },
        Err(error) => format!("domain {rule} => err {error}"),
    }
}

/// Interop: the Go driver parses the same matrix with the baseline
/// geodata package (assets it writes itself) and prints one canonical
/// line per rule; Rust must render every line identically.
#[test]
#[ignore = "requires Go driver from testing/interop/rule_parser (XRAY_RULE_PARSER_GO)"]
fn rule_parser_interop_go() {
    let driver = std::env::var("XRAY_RULE_PARSER_GO").expect("XRAY_RULE_PARSER_GO");
    let output = std::process::Command::new(driver)
        .output()
        .expect("run Go rule parser driver");
    assert!(
        output.status.success(),
        "driver failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let assets = AssetDir::new();
    let mut expected: Vec<String> = INTEROP_IP_RULES
        .iter()
        .map(|rule| render_ip(rule, &assets))
        .collect();
    expected.extend(
        INTEROP_DOMAIN_RULES
            .iter()
            .map(|rule| render_domain(rule, &assets)),
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let got: Vec<&str> = stdout.lines().collect();
    assert_eq!(got.len(), expected.len(), "driver lines:\n{stdout}");
    for (got, expected) in got.iter().zip(&expected) {
        assert_eq!(got, expected);
    }
}
