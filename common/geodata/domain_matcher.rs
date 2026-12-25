use super::strmatcher::{LinearValueMatcher, MphValueMatcherCombiner, Type};
use super::strmatcher::{Matcher, MphValueMatcher, lowercase};
use crate::common::errors::{Error, Result};
use crate::common::utils::weak_cache::WeakCacheMap;
use crate::core::wire::common::geodata::GeoSiteRule;
use crate::core::wire::common::geodata::{DomainRule, domain_rule::Value};
use std::sync::Arc;

fn parse_domain(kind: i32, value: &str) -> Result<Matcher> {
    match kind {
        0 => Type::Substr.matcher(lowercase(value)),
        1 => Type::Regex.matcher(value),
        2 => Type::Domain.matcher(lowercase(value)),
        3 => Type::Full.matcher(lowercase(value)),
        _ => Err(Error::Config("unknown domain matching type".into())),
    }
}

#[derive(Debug)]
pub enum DomainMatcher {
    Mph(Arc<MphValueMatcher>),
    Compact {
        custom: Option<Box<LinearValueMatcher>>,
        sites: MphValueMatcherCombiner,
    },
}
impl DomainMatcher {
    pub fn matches(&self, input: &str) -> Vec<u32> {
        match self {
            Self::Mph(m) => m.matches(input),
            Self::Compact { custom, sites } => {
                let site_hits = sites.matches(input);
                let Some(group) = custom else {
                    return site_hits;
                };
                let mut result = group.matches(input);
                result.extend(site_hits);
                result
            }
        }
    }
    pub fn match_any(&self, input: &str) -> bool {
        match self {
            Self::Mph(m) => m.match_any(input),
            Self::Compact { custom, sites } => {
                custom.as_ref().is_some_and(|g| g.match_any(input)) || sites.match_any(input)
            }
        }
    }
}

pub(super) type Loader =
    dyn Fn(&GeoSiteRule, &mut dyn FnMut(i32, &str)) -> Result<()> + Send + Sync;
fn add_site(
    group: &mut MphValueMatcher,
    site: &GeoSiteRule,
    index: u32,
    load: &Loader,
) -> Result<()> {
    load(site, &mut |kind, value| match parse_domain(kind, value) {
        Ok(m) => group.add(m, index),
        Err(error) => crate::common::errors::log_error_fmt(format_args!(
            "ignore invalid geosite entry in {}:{} at index {index}, {error}",
            site.file, site.code
        )),
    })
}

// Only rulesets containing GeoSite references are shared. Desktop caches
// the full ordered ruleset, mobile caches each GeoSite independently.
#[derive(Default)]
pub(super) struct DomainMatcherFactory {
    pub compact: bool,
    shared: WeakCacheMap<String, MphValueMatcher>,
}
fn site_key(site: &GeoSiteRule) -> String {
    format!("{}:{}@{}", site.file, site.code, site.attrs)
}
fn value(rule: &DomainRule) -> Result<&Value> {
    rule.value
        .as_ref()
        .ok_or_else(|| Error::Config("missing domain rule value".into()))
}
fn rules_key(rules: &[DomainRule]) -> Result<Option<String>> {
    use std::fmt::Write;
    if !rules
        .iter()
        .any(|r| matches!(r.value, Some(Value::Geosite(_))))
    {
        return Ok(None);
    }
    let mut key = String::new();
    for rule in rules {
        match value(rule)? {
            Value::Custom(d) => {
                let kind = crate::core::wire::common::geodata::domain::Type::try_from(d.r#type)
                    .map_err(|_| Error::Config("unknown domain matching type".into()))?;
                write!(key, "{}:{},", kind.as_str_name(), d.value).unwrap();
            }
            Value::Geosite(site) => {
                key.push_str(&site_key(site));
                key.push(',');
            }
        }
    }
    Ok(Some(key))
}
impl DomainMatcherFactory {
    pub fn new(compact: bool) -> Self {
        Self {
            compact,
            ..Self::default()
        }
    }
    fn cached(
        &mut self,
        key: Option<String>,
        fill: impl FnOnce(&mut MphValueMatcher) -> Result<()>,
    ) -> Result<Arc<MphValueMatcher>> {
        if let Some(m) = key.as_ref().and_then(|k| self.shared.load(k)) {
            if let Some(k) = &key {
                crate::common::errors::log_debug_fmt(format_args!(
                    "geodata geosite matcher cache HIT {k}"
                ));
            }
            return Ok(m);
        }
        if let Some(k) = &key {
            crate::common::errors::log_debug_fmt(format_args!(
                "geodata geosite matcher cache MISS {k}"
            ));
        }
        let mut group = MphValueMatcher::default();
        fill(&mut group)?;
        group.build()?;
        let group = Arc::new(group);
        if let Some(k) = key {
            self.shared.store(k, &group);
        }
        Ok(group)
    }
    pub fn build(&mut self, rules: &[DomainRule], load: &Loader) -> Result<DomainMatcher> {
        if rules.is_empty() {
            return Err(Error::Config("empty domain rule list".into()));
        }
        if self.compact {
            let mut custom: Option<Box<LinearValueMatcher>> = None;
            let mut sites = MphValueMatcherCombiner::default();
            for (i, rule) in rules.iter().enumerate() {
                match value(rule)? {
                    Value::Custom(d) => custom
                        .get_or_insert_default()
                        .add(parse_domain(d.r#type, &d.value)?, i as u32),
                    Value::Geosite(site) => sites.add(
                        self.cached(Some(site_key(site)), |g| add_site(g, site, 0, load))?,
                        i as u32,
                    ),
                }
            }
            return Ok(DomainMatcher::Compact { custom, sites });
        }
        self.cached(rules_key(rules)?, |g| {
            for (i, rule) in rules.iter().enumerate() {
                match value(rule)? {
                    Value::Custom(d) => g.add(parse_domain(d.r#type, &d.value)?, i as u32),
                    Value::Geosite(site) => add_site(g, site, i as u32, load)?,
                }
            }
            Ok(())
        })
        .map(DomainMatcher::Mph)
    }
}
