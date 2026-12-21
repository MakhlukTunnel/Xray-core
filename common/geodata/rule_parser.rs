//! Port of Go common/geodata/rule_parser.go: ParseIPRules,
//! ParseDomainRule and ParseDomainRules, including the reverse-match
//! `!` prefix algebra and the `illegal ip/domain rule: <rule> > <base>`
//! error chain. The only adaptation is the explicit asset directory
//! (Go resolves assets through the process-wide asset location; the
//! Rust registries carry their directory), passed through to
//! check_file exactly where Go calls checkFile.
use crate::{
    common::{
        errors::{Error, Result},
        net::parse_address,
    },
    core::wire::common::geodata::{
        Cidr, CidrRule, Domain, DomainRule, GeoIpRule, GeoSiteRule, IpRule, domain_rule, ip_rule,
    },
};
use std::path::Path;

pub const DEFAULT_GEOIP_DAT: &str = "geoip.dat";
pub const DEFAULT_GEOSITE_DAT: &str = "geosite.dat";

fn illegal(kind: &str, rule: &str, base: impl std::fmt::Display) -> Error {
    // Go errors.New prefixes each level with its package:
    // "common/geodata: illegal ip rule: <rule> > common/geodata: <base>".
    // A base that already carries the prefix (check_file) is kept as is.
    let base = base.to_string();
    let base = if base.starts_with("common/geodata: ") {
        base
    } else {
        format!("common/geodata: {base}")
    };
    Error::Message(format!(
        "common/geodata: illegal {kind} rule: {rule} > {base}"
    ))
}

fn cut_reverse_prefix(s: &str) -> (&str, bool) {
    let mut reverse = false;
    let mut s = s;
    while let Some(rest) = s.strip_prefix('!') {
        s = rest;
        reverse = !reverse;
    }
    (s, reverse)
}

pub fn parse_ip_rules(rules: &[String], asset_dir: Option<&Path>) -> Result<Vec<IpRule>> {
    let mut ip_rules = Vec::with_capacity(rules.len());
    for raw in rules {
        let (rule, reverse) = cut_reverse_prefix(raw);
        let rewritten;
        let rule = if let Some(code) = rule.strip_prefix("geoip:") {
            rewritten = format!("ext:{DEFAULT_GEOIP_DAT}:{code}");
            rewritten.as_str()
        } else {
            rule
        };
        let mut prefix = 0;
        for ext in ["ext:", "ext-ip:"] {
            if rule.starts_with(ext) {
                prefix = ext.len();
                break;
            }
        }
        let value = if prefix > 0 {
            parse_geoip_rule(&rule[prefix..], reverse, asset_dir)
                .map(ip_rule::Value::Geoip)
                .map_err(|e| illegal("ip", raw, e))?
        } else {
            parse_custom_ip_rule(rule, reverse)
                .map(ip_rule::Value::Custom)
                .map_err(|e| illegal("ip", raw, e))?
        };
        ip_rules.push(IpRule { value: Some(value) });
    }
    Ok(ip_rules)
}

fn parse_geoip_rule(rule: &str, reverse: bool, asset_dir: Option<&Path>) -> Result<GeoIpRule> {
    let Some((file, code)) = rule.split_once(':') else {
        return Err(Error::Message("syntax error".into()));
    };
    if file.is_empty() {
        return Err(Error::Message("empty file".into()));
    }
    let (code, code_reverse) = cut_reverse_prefix(code);
    let reverse = reverse != code_reverse;
    if code.is_empty() {
        return Err(Error::Message("empty code".into()));
    }
    let code = code.to_uppercase();
    super::geodat_loader::check_file(file, &code, asset_dir)?;
    Ok(GeoIpRule {
        file: file.into(),
        code,
        reverse_match: reverse,
    })
}

fn parse_custom_ip_rule(rule: &str, reverse: bool) -> Result<CidrRule> {
    Ok(CidrRule {
        cidr: Some(parse_cidr(rule)?),
        reverse_match: reverse,
    })
}

fn parse_cidr(s: &str) -> Result<Cidr> {
    let (ip_str, prefix_str) = s.split_once('/').unwrap_or((s, ""));
    let ip_addr = parse_address(ip_str);
    let max_prefix = if ip_addr.is_ipv4() {
        32
    } else if ip_addr.is_ipv6() {
        128
    } else {
        return Err(Error::Message("unsupported address family".into()));
    };
    let mut prefix_bits = max_prefix;
    if !prefix_str.is_empty() {
        // Go strconv.ParseUint(prefixStr, 10, 32): no sign prefix is
        // permitted, non-numeric input is invalid syntax and a value
        // above u32::MAX is out of range.
        let parsed = if prefix_str.starts_with('+') {
            Err("invalid syntax")
        } else {
            prefix_str.parse::<u32>().map_err(|e| {
                if *e.kind() == std::num::IntErrorKind::PosOverflow {
                    "value out of range"
                } else {
                    "invalid syntax"
                }
            })
        };
        prefix_bits = parsed.map_err(|reason| {
            Error::Message(format!(
                "invalid CIDR prefix length: {prefix_str} > \
                 strconv.ParseUint: parsing \"{prefix_str}\": {reason}"
            ))
        })?;
    }
    if prefix_bits > max_prefix {
        return Err(Error::Message(format!(
            "CIDR prefix length {prefix_bits} exceeds max {max_prefix}"
        )));
    }
    Ok(Cidr {
        ip: ip_addr.ip_bytes().unwrap_or_default(),
        prefix: prefix_bits,
    })
}

/// Go ParseDomainRule. Note the upstream quirk kept here: a `geosite:`
/// rule is rewritten to its `ext:` form before parsing, and the error
/// names the rewritten rule, unlike ParseDomainRules which names the
/// original.
pub fn parse_domain_rule(
    rule: &str,
    asset_dir: Option<&Path>,
    default_type: i32,
) -> Result<DomainRule> {
    let rewritten;
    let rule = if let Some(code) = rule.strip_prefix("geosite:") {
        rewritten = format!("ext:{DEFAULT_GEOSITE_DAT}:{code}");
        rewritten.as_str()
    } else {
        rule
    };
    let value = parse_domain_rule_value(rule, asset_dir, default_type)
        .map_err(|e| illegal("domain", rule, e))?;
    Ok(DomainRule { value: Some(value) })
}

pub fn parse_domain_rules(rules: &[String], asset_dir: Option<&Path>) -> Result<Vec<DomainRule>> {
    parse_domain_rules_with_default(rules, asset_dir, 0)
}

pub(crate) fn parse_host_rule(rule: &str) -> Result<DomainRule> {
    // infra/conf/dns.go: ParseDomainRule(rule, Domain_Full).
    parse_domain_rule(rule, None, 3)
}

pub(crate) fn parse_domain_rules_with_default(
    rules: &[String],
    asset_dir: Option<&Path>,
    default_type: i32,
) -> Result<Vec<DomainRule>> {
    let mut domain_rules = Vec::with_capacity(rules.len());
    for raw in rules {
        let rewritten;
        let rule = if let Some(code) = raw.strip_prefix("geosite:") {
            rewritten = format!("ext:{DEFAULT_GEOSITE_DAT}:{code}");
            rewritten.as_str()
        } else {
            raw.as_str()
        };
        let value = parse_domain_rule_value(rule, asset_dir, default_type)
            .map_err(|e| illegal("domain", raw, e))?;
        domain_rules.push(DomainRule { value: Some(value) });
    }
    Ok(domain_rules)
}

fn parse_domain_rule_value(
    rule: &str,
    asset_dir: Option<&Path>,
    default_type: i32,
) -> Result<domain_rule::Value> {
    let mut prefix = 0;
    for ext in ["ext:", "ext-domain:", "ext-site:"] {
        if rule.starts_with(ext) {
            prefix = ext.len();
            break;
        }
    }
    if prefix > 0 {
        parse_geosite_rule(&rule[prefix..], asset_dir).map(domain_rule::Value::Geosite)
    } else {
        parse_custom_domain_rule(rule, default_type).map(domain_rule::Value::Custom)
    }
}

fn parse_geosite_rule(rule: &str, asset_dir: Option<&Path>) -> Result<GeoSiteRule> {
    let Some((file, code_with_attrs)) = rule.split_once(':') else {
        return Err(Error::Message("syntax error".into()));
    };
    if file.is_empty() {
        return Err(Error::Message("empty file".into()));
    }
    if code_with_attrs.ends_with('@') || code_with_attrs.contains("@@") {
        return Err(Error::Message("empty attr".into()));
    }
    let (code, attrs) = code_with_attrs
        .split_once('@')
        .unwrap_or((code_with_attrs, ""));
    if code.is_empty() {
        return Err(Error::Message("empty code".into()));
    }
    let code = code.to_uppercase();
    super::geodat_loader::check_file(file, &code, asset_dir)?;
    Ok(GeoSiteRule {
        file: file.into(),
        code,
        attrs: attrs.to_lowercase(),
    })
}

fn parse_custom_domain_rule(rule: &str, default_type: i32) -> Result<Domain> {
    let (kind, value) = if let Some(value) = rule.strip_prefix("regexp:") {
        (1, value.to_owned())
    } else if let Some(value) = rule.strip_prefix("domain:") {
        (2, value.to_owned())
    } else if let Some(value) = rule.strip_prefix("full:") {
        (3, value.to_owned())
    } else if let Some(value) = rule.strip_prefix("keyword:") {
        (0, value.to_owned())
    } else if let Some(value) = rule.strip_prefix("dotless:") {
        if value.contains('.') {
            return Err(Error::Message(
                "substr in dotless rule should not contain a dot".into(),
            ));
        }
        (
            1,
            if value.is_empty() {
                "^[^.]*$".into()
            } else {
                format!("^[^.]*{value}[^.]*$")
            },
        )
    } else {
        (default_type, rule.to_owned())
    };
    Ok(Domain {
        r#type: kind,
        value,
        attribute: Vec::new(),
    })
}
