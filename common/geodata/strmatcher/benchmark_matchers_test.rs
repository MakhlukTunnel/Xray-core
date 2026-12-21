//! Mirrors Go benchmark_matchers_test.go scenarios as correctness loops
//! (Rust has no bench harness in this suite): the same matcher groups,
//! the same prepareMatchers populations and the same Match/MatchAny
//! success and failure shapes, each looped and asserted. The regex
//! benchmark compares the bare regex engine against the prefilter.
use super::matchergroup_ac_automation::ACAutomatonMatcherGroup;
use super::matchergroup_domain::DomainMatcherGroup;
use super::matchergroup_full::FullMatcherGroup;
use super::matchergroup_mph::MphMatcherGroup;
use super::matchergroup_simple::SimpleMatcherGroup;
use super::matchergroup_substr::SubstrMatcherGroup;
use super::{Matcher, RegexMatcher, Type};

pub(super) trait BenchGroup {
    fn add(&mut self, kind: Type, pattern: &str, value: u32);
    fn build(&mut self) {}
    fn matches(&self, input: &str) -> Vec<u32>;
    fn match_any(&self, input: &str) -> bool;
}

impl BenchGroup for SimpleMatcherGroup {
    fn add(&mut self, kind: Type, pattern: &str, value: u32) {
        self.add_matcher(kind.matcher(pattern).unwrap(), value);
    }
    fn matches(&self, input: &str) -> Vec<u32> {
        SimpleMatcherGroup::matches(self, input)
    }
    fn match_any(&self, input: &str) -> bool {
        SimpleMatcherGroup::match_any(self, input)
    }
}

impl BenchGroup for FullMatcherGroup {
    fn add(&mut self, kind: Type, pattern: &str, value: u32) {
        assert_eq!(kind, Type::Full);
        self.add_full_matcher(pattern.to_string(), value);
    }
    fn matches(&self, input: &str) -> Vec<u32> {
        FullMatcherGroup::matches(self, input)
    }
    fn match_any(&self, input: &str) -> bool {
        FullMatcherGroup::match_any(self, input)
    }
}

impl BenchGroup for DomainMatcherGroup {
    fn add(&mut self, kind: Type, pattern: &str, value: u32) {
        assert_eq!(kind, Type::Domain);
        self.add_domain_matcher(pattern, value);
    }
    fn matches(&self, input: &str) -> Vec<u32> {
        DomainMatcherGroup::matches(self, input)
    }
    fn match_any(&self, input: &str) -> bool {
        DomainMatcherGroup::match_any(self, input)
    }
}

impl BenchGroup for SubstrMatcherGroup {
    fn add(&mut self, kind: Type, pattern: &str, value: u32) {
        assert_eq!(kind, Type::Substr);
        self.add_substr_matcher(pattern.to_string(), value);
    }
    fn matches(&self, input: &str) -> Vec<u32> {
        SubstrMatcherGroup::matches(self, input)
    }
    fn match_any(&self, input: &str) -> bool {
        SubstrMatcherGroup::match_any(self, input)
    }
}

impl BenchGroup for ACAutomatonMatcherGroup {
    fn add(&mut self, kind: Type, pattern: &str, value: u32) {
        match kind {
            Type::Full => self.add_full_matcher(pattern, value),
            Type::Domain => self.add_domain_matcher(pattern, value),
            Type::Substr => self.add_substr_matcher(pattern, value),
            Type::Regex => panic!("cannot add matcher to matcher group"),
        }
    }
    fn build(&mut self) {
        ACAutomatonMatcherGroup::build(self);
    }
    fn matches(&self, input: &str) -> Vec<u32> {
        ACAutomatonMatcherGroup::matches(self, input)
    }
    fn match_any(&self, input: &str) -> bool {
        ACAutomatonMatcherGroup::match_any(self, input)
    }
}

impl BenchGroup for MphMatcherGroup {
    fn add(&mut self, kind: Type, pattern: &str, value: u32) {
        match kind {
            Type::Full => self.add_full_matcher(pattern, value),
            Type::Domain => self.add_domain_matcher(pattern, value),
            _ => panic!("cannot add matcher to matcher group"),
        }
    }
    fn build(&mut self) {
        MphMatcherGroup::build(self).unwrap();
    }
    fn matches(&self, input: &str) -> Vec<u32> {
        MphMatcherGroup::matches(self, input)
    }
    fn match_any(&self, input: &str) -> bool {
        MphMatcherGroup::match_any(self, input)
    }
}

/// Go prepareMatchers: populate a group per enabled type, where the bool
/// says whether "0.example.com" should match that type.
pub(super) fn prepare_matchers<G: BenchGroup>(g: &mut G, enabled: &[(Type, bool)]) {
    for &(kind, has_match) in enabled {
        match kind {
            Type::Domain => {
                if has_match {
                    g.add(Type::Domain, "example.com", 0);
                }
                for i in 1..1024 {
                    g.add(Type::Domain, &format!("{i}.example.com"), i);
                }
            }
            Type::Full => {
                if has_match {
                    g.add(Type::Full, "0.example.com", 0);
                }
                for i in 1..64 {
                    g.add(Type::Full, &format!("{i}.example.com"), i);
                }
            }
            Type::Substr => {
                if has_match {
                    g.add(Type::Substr, "example.com", 0);
                }
                for i in 1..4 {
                    g.add(Type::Substr, &format!("{i}.example.com"), i);
                }
            }
            Type::Regex => {
                // Dotless domain matcher automatically inserted in DNS
                // app when "localhost" DNS is used.
                g.add(Type::Regex, r"^[^.]*$", 0);
            }
        }
    }
    g.build();
}

const BENCH_LOOPS: usize = 200;

pub(super) fn benchmark_match<G: BenchGroup>(
    g: &mut G,
    enabled: &[(Type, bool)],
    want_hits: usize,
) {
    prepare_matchers(g, enabled);
    for _ in 0..BENCH_LOOPS {
        assert_eq!(g.matches("0.example.com").len(), want_hits);
    }
}

pub(super) fn benchmark_match_any<G: BenchGroup>(g: &mut G, enabled: &[(Type, bool)], want: bool) {
    prepare_matchers(g, enabled);
    for _ in 0..BENCH_LOOPS {
        assert_eq!(g.match_any("0.example.com"), want);
    }
}

macro_rules! bench_type {
    ($ctor:expr, $kind:expr) => {{
        benchmark_match(&mut $ctor, &[($kind, true)], 1);
        benchmark_match(&mut $ctor, &[($kind, false)], 0);
        benchmark_match_any(&mut $ctor, &[($kind, true)], true);
        benchmark_match_any(&mut $ctor, &[($kind, false)], false);
    }};
}

#[test]
fn benchmark_full_matcher() {
    bench_type!(SimpleMatcherGroup::default(), Type::Full);
    bench_type!(FullMatcherGroup::default(), Type::Full);
    bench_type!(ACAutomatonMatcherGroup::new(), Type::Full);
    bench_type!(MphMatcherGroup::default(), Type::Full);
}

#[test]
fn benchmark_domain_matcher() {
    bench_type!(SimpleMatcherGroup::default(), Type::Domain);
    bench_type!(DomainMatcherGroup::default(), Type::Domain);
    bench_type!(ACAutomatonMatcherGroup::new(), Type::Domain);
    bench_type!(MphMatcherGroup::default(), Type::Domain);
}

#[test]
fn benchmark_substr_matcher() {
    bench_type!(SimpleMatcherGroup::default(), Type::Substr);
    bench_type!(SubstrMatcherGroup::default(), Type::Substr);
    bench_type!(ACAutomatonMatcherGroup::new(), Type::Substr);
}

#[test]
fn benchmark_regex_matcher() {
    // Patterns taken from geosite, as in Go.
    let patterns = [
        r"(^|\.)91porn\.(best|com|cool|fun|group|party|plus|site|tw|work)$",
        r"(^|\.)91porn[0-9]{3}\.me$",
        r"(^|\.)apiproxy-device-prod-nlb-.+\.amazonaws\.com$",
        r"(^|\.)dualstack\.apiproxy-.+\.amazonaws\.com$",
        r"(^|\.)aqdk[0-9]{3}\.com$",
        r"(^|\.)bilibili3(0[1-9]|1[0-2])\.xyz$",
        r"(^|\.)byyum([3589]|2[235689]|3[34]|4[1-9]|5[1-79]|6[0134679])?\.com$",
        r"(^|\.)fiftymvapi\..+$",
        r"(^|\.)gossipfuli[0-9]{3,4}\.xyz$",
        r"(^|\.)kpkuang\.(bond|fun|info|one|us)$",
        r"(^|\.)rule34\.(asia|us|world|xxx|xyz)$",
        r"(^|\.)[a-z][1-9][0-9][a-z]\.com$",
        r".+\.awsdns-[0-9][0-9]\.(co\.uk|com|net|org)$",
        r".+\.dkr\.ecr\.[^\.]+\.amazonaws\.com$",
        r"^(.+\.)*zh\.okaapps\.com$",
        r"^cdn\d-epicgames-\d+\.file\.myqcloud\.com$",
        r"^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$",
        r"^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$",
        r"^speed\.(coe|open)\.ad\.[a-z]{2,6}\.prod\.hosts\.ooklaserver\.net$",
        r"javdb\d+\.com$",
    ];
    let domains = [
        "www.google.com",
        "rr3---sn-4g5edndy.googlevideo.com",
        "r1---sn-2x3abcde.googlevideo.com",
        "i.ytimg.com",
        "graph.facebook.com",
        "api.twitter.com",
        "www.baidu.com",
        "github.com",
        "objects.githubusercontent.com",
        "login.microsoftonline.com",
        "e1234.dscb.akamaiedge.net",
        "d1a2b3c4d5e6f7.cloudfront.net",
        "s3.us-east-1.amazonaws.com",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com",
        "www.wikipedia.org",
        "discord.com",
        "telegram.org",
        "store.steampowered.com",
        "www.91porn.com",
        "ns-1234.awsdns-12.org",
    ];
    // "regexp" arm: bare engine. "prefilter" arm: RegexMatcher. Both must
    // agree on every domain, every loop.
    let bare: Vec<regex::Regex> = patterns
        .iter()
        .map(|p| regex::Regex::new(p).unwrap())
        .collect();
    let prefilter: Vec<RegexMatcher> = patterns
        .iter()
        .map(|p| RegexMatcher::new(p).unwrap())
        .collect();
    let mut hits = 0usize;
    for _ in 0..BENCH_LOOPS {
        for domain in domains {
            for (bare, prefilter) in bare.iter().zip(&prefilter) {
                assert_eq!(bare.is_match(domain), prefilter.is_match(domain));
                hits += prefilter.is_match(domain) as usize;
            }
        }
    }
    assert!(hits > 0, "geosite patterns matched nothing");
    // Matcher::Regex carries the same prefilter.
    let matcher = Matcher::Regex(prefilter[0].clone());
    assert!(matcher.matches("www.91porn.com"));
    assert!(!matcher.matches("www.google.com"));
}
