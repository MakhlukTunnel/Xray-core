use super::{domain_matcher::DomainMatcherFactory, domain_registry::DomainRegistry};
use crate::core::wire::common::geodata::{DomainRule, GeoSiteRule};
use prost::Message;
use serde::Deserialize;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Fixture {
    rules: Vec<Vec<u8>>,
    rows: Vec<Row>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    input: String,
    desktop: Option<Vec<u32>>,
    compact: Option<Vec<u32>>,
    desktop_any: bool,
    compact_any: bool,
}
fn fixture() -> (Vec<DomainRule>, Vec<Row>) {
    let f: Fixture = serde_json::from_str(include_str!(
        "../../testing/interop/routing_api/domain_oracle.json"
    ))
    .unwrap();
    (
        f.rules
            .iter()
            .map(|b| DomainRule::decode(b.as_slice()).unwrap())
            .collect(),
        f.rows,
    )
}
fn load(site: &GeoSiteRule, emit: &mut dyn FnMut(i32, &str)) -> crate::common::errors::Result<()> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testing/interop/routing_api/testdata");
    super::geodat_loader::load_site(site, Some(&dir), emit)
}
#[test]
fn mixed_rule_indices_and_concurrent_results_match_go() {
    let (rules, rows) = fixture();
    for compact in [false, true] {
        let mut factory = DomainMatcherFactory::new(compact);
        assert!(factory.build(&[], &load).is_err());
        let matcher = factory.build(&rules, &load).unwrap();
        for row in &rows {
            let (expected, any) = if compact {
                (&row.compact, row.compact_any)
            } else {
                (&row.desktop, row.desktop_any)
            };
            let mut result = matcher.matches(&row.input);
            assert_eq!(
                result,
                expected.as_deref().unwrap_or_default(),
                "compact={compact} {}",
                row.input
            );
            assert_eq!(
                matcher.match_any(&row.input),
                any,
                "compact={compact} {}",
                row.input
            );
            result.fill(u32::MAX);
        }
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..500 {
                        for row in &rows {
                            let mut got = matcher.matches(&row.input);
                            got.sort_unstable();
                            let mut want = if compact { &row.compact } else { &row.desktop }
                                .clone()
                                .unwrap_or_default();
                            want.sort_unstable();
                            assert_eq!(got, want);
                        }
                    }
                });
            }
        });
    }
}
#[test]
fn cache_reuses_live_sites_and_releases_unused_groups() {
    let (rules, _) = fixture();
    for compact in [false, true] {
        let reads = Arc::new(AtomicUsize::new(0));
        let count = reads.clone();
        let read = move |site: &GeoSiteRule, emit: &mut dyn FnMut(i32, &str)| {
            count.fetch_add(1, SeqCst);
            load(site, emit)
        };
        let mut factory = DomainMatcherFactory::new(compact);
        let first = factory.build(&rules, &read).unwrap();
        let second = factory.build(&rules, &read).unwrap();
        let n = if compact { 3 } else { 4 };
        assert_eq!(reads.load(SeqCst), n);
        drop((first, second));
        factory.build(&rules, &read).unwrap();
        assert_eq!(reads.load(SeqCst), n * 2);
    }
}
#[test]
fn reload_retains_all_old_matchers_on_failure_and_skips_dead_ones() {
    let (rules, _) = fixture();
    let version = Arc::new(AtomicUsize::new(0));
    let current = version.clone();
    let registry = DomainRegistry::new(move |site, emit| match current.load(SeqCst) {
        0 => load(site, emit),
        1 if site.code == "OTHER" => {
            Err(crate::common::errors::Error::Config("site missing".into()))
        }
        _ => {
            emit(3, "updated.example");
            Ok(())
        }
    });
    let desktop = registry.build_domain_matcher(&rules).unwrap();
    let other = registry.build_domain_matcher(&rules[3..4]).unwrap();
    let mut missing = rules[3].clone();
    if let Some(crate::core::wire::common::geodata::domain_rule::Value::Geosite(s)) =
        &mut missing.value
    {
        s.code = "OTHER".into();
    }
    version.store(2, SeqCst);
    let transient = registry.build_domain_matcher(&[missing]).unwrap();
    version.store(1, SeqCst);
    assert!(registry.reload().is_err());
    for m in [&desktop, &other] {
        assert!(m.match_any("unfiltered.example"));
        assert!(!m.match_any("updated.example"));
    }
    drop(transient);
    registry.reload().unwrap();
    for m in [&desktop, &other] {
        assert!(!m.match_any("unfiltered.example"));
        assert!(m.match_any("updated.example"));
    }
}
