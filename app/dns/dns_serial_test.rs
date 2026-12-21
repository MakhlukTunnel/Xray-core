use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

struct Peer {
    name: String,
    ips: Vec<IpAddr>,
    error: Option<Error>,
    called: AtomicBool,
}
impl Peer {
    fn named(name: impl Into<String>, ips: Vec<IpAddr>, error: Option<Error>) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            ips,
            error,
            called: AtomicBool::new(false),
        })
    }
}
#[async_trait::async_trait]
impl NameServer for Peer {
    fn name(&self) -> &str {
        &self.name
    }
    fn is_disable_cache(&self) -> bool {
        true
    }
    async fn query_ip(&self, _: &str) -> Result<Vec<IpAddr>> {
        unreachable!()
    }
    async fn query_ip_with_opt(&self, _: &str, v4: bool, v6: bool) -> Result<(Vec<IpAddr>, u32)> {
        self.called.store(true, Ordering::SeqCst);
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        Ok((
            self.ips
                .iter()
                .copied()
                .filter(|ip| if ip.is_ipv4() { v4 } else { v6 })
                .collect(),
            37,
        ))
    }
}
fn entry(peer: Arc<dyn NameServer>) -> ServerEntry {
    ServerEntry {
        id: String::new(),
        policy_id: 0,
        timeout: std::time::Duration::from_secs(4),
        ns: peer,
        domain_rules: vec![],
        expected_ips: None,
        unexpected_ips: None,
        act_prior: false,
        act_unprior: false,
        final_query: false,
        skip_fallback: false,
        query_strategy: None,
        is_fakedns: false,
    }
}
fn fixtures() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../testing/interop/dns/testdata/xray_resolution.json"
    ))
    .unwrap()
}
fn strategy(value: u64) -> QueryStrategy {
    match value {
        0 => QueryStrategy::UseIP,
        1 => QueryStrategy::UseIPv4,
        2 => QueryStrategy::UseIPv6,
        _ => panic!("bad fixture strategy"),
    }
}
fn bool_field(row: &serde_json::Value, name: &str) -> bool {
    row[name].as_bool().unwrap()
}
fn option(v4: bool, v6: bool) -> IPOption {
    IPOption {
        ipv4_enable: v4,
        ipv6_enable: v6,
        fake_enable: false,
    }
}
fn filters(choice: u64) -> Option<Arc<DynamicIpMatcher>> {
    let values: &[&str] = match choice {
        0 => &[],
        1 => &["192.0.2.8"],
        2 => &["198.51.100.9"],
        3 => &["203.0.113.20"],
        4 => &["192.0.2.8", "198.51.100.9", "2001:db8::8"],
        _ => panic!("bad fixture matcher"),
    };
    let rules = parse_ip_rules(
        &values.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        None,
    )
    .unwrap();
    DnsClient::ip_filter(&rules).unwrap()
}

#[test]
fn error_aggregation_matches_585_actual_go_cases() {
    let mut multi = MultiError::new();
    multi.add(Error::DnsRCode(3));
    multi.add(Error::DnsRCode(3));
    let states = HashMap::from([
        ("missing", Error::DnsRecordNotFound),
        ("empty", Error::DnsEmptyResponse),
        ("rcode2", Error::DnsRCode(2)),
        ("rcode3", Error::DnsRCode(3)),
        ("wrap3", Error::DnsRCode(3).context("app/dns: wrapper")),
        ("wrap3b", Error::DnsRCode(3).context("app/dns: wrapper")),
        (
            "wrapempty",
            Error::DnsEmptyResponse.context("app/dns: wrapper"),
        ),
        ("multi3", Error::Multi(multi)),
    ]);
    for row in fixtures()["errors"].as_array().unwrap() {
        let errors = row["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| states[name.as_str().unwrap()].clone())
            .collect();
        let error = merge_query_errors("domain.test", errors);
        assert_eq!(error.to_string(), row["error"].as_str().unwrap(), "{row}");
        assert_eq!(
            u64::from(crate::features::dns::rcode_from_error(Some(&error))),
            row["rcode"].as_u64().unwrap(),
            "{row}"
        );
        assert_eq!(
            error_is(&error, &Error::DnsEmptyResponse),
            bool_field(row, "empty"),
            "{row}"
        );
        assert_eq!(
            error_is(&error, &Error::DnsRecordNotFound),
            bool_field(row, "missing"),
            "{row}"
        );
    }
}

#[test]
fn server_selection_matches_768_actual_go_cases() {
    for row in fixtures()["selection"].as_array().unwrap() {
        let mut client = DnsClient::new();
        client.disable_fallback = bool_field(row, "disable");
        client.disable_fallback_if_match = bool_field(row, "disable_if_match");
        for index in 0..3 {
            let mut server = entry(Peer::named(index.to_string(), vec![], None));
            server.skip_fallback = row["skip"][index].as_bool().unwrap();
            server.final_query = row["final"][index].as_bool().unwrap();
            if index != 0 {
                server.domain_rules =
                    parse_domain_rules(&["full:match.test".into()], None).unwrap();
            }
            client.entries.push(Arc::new(server));
        }
        client.rebuild_domains().unwrap();
        let name = row["domain"].as_str().unwrap();
        let order: Vec<usize> = client
            .sorted_entries(name.strip_suffix('.').unwrap_or(name), false)
            .iter()
            .map(|entry| entry.ns.name().parse().unwrap())
            .collect();
        assert_eq!(serde_json::json!(order), row["order"], "{row}");
    }
}

#[tokio::test]
async fn client_ip_filters_match_2800_actual_go_cases() {
    for row in fixtures()["filters"].as_array().unwrap() {
        let mut client = DnsClient::new();
        client.query_strategy = strategy(row["root"].as_u64().unwrap());
        let ips = ["192.0.2.8", "198.51.100.9", "2001:db8::8"]
            .into_iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        let peer = Peer::named("filter-peer", ips, None);
        let mut server = entry(peer.clone());
        server.query_strategy = Some(strategy(row["server"].as_u64().unwrap()));
        server.expected_ips = filters(row["expected"].as_u64().unwrap());
        server.unexpected_ips = filters(row["unexpected"].as_u64().unwrap());
        server.act_prior = bool_field(row, "prior");
        server.act_unprior = bool_field(row, "unprior");
        let result = client
            .query_entry(
                &server,
                "filter.test",
                &option(bool_field(row, "v4"), bool_field(row, "v6")),
            )
            .await;
        let (ips, ttl, error) = match result {
            Ok((ips, ttl)) => (ips, ttl, String::new()),
            Err(error) => (vec![], 0, error.to_string()),
        };
        let ips: Vec<String> = ips.iter().map(ToString::to_string).collect();
        assert_eq!(serde_json::json!(ips), row["ips"], "{row}");
        assert_eq!(u64::from(ttl), row["ttl"].as_u64().unwrap(), "{row}");
        assert_eq!(error, row["error"].as_str().unwrap(), "{row}");
        assert_eq!(
            peer.called.load(Ordering::SeqCst),
            bool_field(row, "called"),
            "{row}"
        );
    }
}

#[tokio::test]
async fn lookup_preserves_rcode_fallback_and_static_host_errors() {
    let mut client = DnsClient::new();
    let first = Peer::named("first", vec![], Some(Error::DnsRCode(3)));
    let second = Peer::named("second", vec![], Some(Error::DnsRecordNotFound));
    client.add_nameserver(first).unwrap();
    client.add_nameserver(second).unwrap();
    let error = client.lookup_ip("negative.test.").await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "app/dns: returning nil for domain negative.test > rcode: 3"
    );
    assert_eq!(crate::features::dns::rcode_from_error(Some(&error)), 3);
    client
        .add_nameserver(Peer::named(
            "last",
            vec!["192.0.2.8".parse().unwrap()],
            None,
        ))
        .unwrap();
    assert_eq!(
        client.lookup_ip("negative.test").await.unwrap(),
        vec!["192.0.2.8".parse::<IpAddr>().unwrap()]
    );
    for domain in ["", "."] {
        assert!(matches!(
            client.lookup_ip(domain).await,
            Err(Error::DnsEmptyDomain)
        ));
    }
    client.add_host("static.test", vec!["192.0.2.4".parse().unwrap()]);
    assert!(matches!(
        client
            .lookup_ip_with_option("static.test", option(false, true))
            .await,
        Err(Error::DnsEmptyResponse)
    ));
    assert!(matches!(
        client
            .lookup_ip_with_option("static.test", option(false, false))
            .await,
        Err(Error::DnsEmptyResponse)
    ));
}

#[tokio::test]
async fn final_query_blocks_later_servers_and_empty_selection_uses_first() {
    let first = Peer::named("0", vec![], Some(Error::DnsRCode(3)));
    let last = Peer::named("1", vec!["192.0.2.8".parse().unwrap()], None);
    let mut client = DnsClient::new();
    let mut stop = entry(first.clone());
    stop.final_query = true;
    client.entries.push(Arc::new(stop));
    client.entries.push(Arc::new(entry(last.clone())));
    let error = client.lookup_ip("stop.test").await.unwrap_err();
    assert_eq!(crate::features::dns::rcode_from_error(Some(&error)), 3);
    assert!(!last.called.load(Ordering::SeqCst));
    Arc::get_mut(&mut client.entries[0]).unwrap().skip_fallback = true;
    client.disable_fallback = true;
    let error = client.lookup_ip("no-match.test").await.unwrap_err();
    assert_eq!(crate::features::dns::rcode_from_error(Some(&error)), 3);
    assert!(!last.called.load(Ordering::SeqCst));
}

#[test]
fn local_domains_are_prioritized_with_root_domains_too() {
    let mut client = DnsClient::new();
    client
        .entries
        .push(Arc::new(entry(Peer::named("remote", vec![], None))));
    let mut local = entry(Peer::named("local", vec![], None));
    local.domain_rules = super::super::config::local_rules();
    client.entries.push(Arc::new(local));
    client.rebuild_domains().unwrap();
    for name in ["printer", "printer.local", "lan", "test", "home.arpa"] {
        assert_eq!(
            client.sorted_entries(name, false)[0].ns.name(),
            "local",
            "{name}"
        );
    }
}

#[tokio::test]
async fn parallel_failure_preserves_error_order_and_skips_disabled_fake_dns() {
    let mut client = DnsClient::new();
    client.set_enable_parallel_query(true);
    let fake = Peer::named("FakeDNS", vec!["192.0.2.1".parse().unwrap()], None);
    let mut server = entry(fake.clone());
    server.is_fakedns = true;
    client.entries.push(Arc::new(server));
    for code in [3, 2] {
        client.entries.push(Arc::new(entry(Peer::named(
            code.to_string(),
            vec![],
            Some(Error::DnsRCode(code)),
        ))));
    }
    let err = client
        .lookup_ip_with_option("failure.test", option(true, false))
        .await
        .unwrap_err();
    assert!(!fake.called.load(Ordering::SeqCst));
    let expected = merge_query_errors(
        "failure.test",
        vec![
            Error::DnsEmptyResponse,
            Error::DnsRCode(3),
            Error::DnsRCode(2),
        ],
    );
    assert_eq!(err.to_string(), expected.to_string());
}
