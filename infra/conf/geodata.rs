//! Mirrors Go infra/conf/geodata.go: top-level `geodata` asset
//! download configuration build (cron validation, HTTPS asset URLs,
//! legacy rules-dat URL migration).

use crate::app::geodata::{Asset, Config as GeodataProtoConfig};
use crate::common::errors::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeodataAssetConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub file: String,
}

impl GeodataAssetConfig {
    pub fn build(&self) -> Result<Asset> {
        validate_https(&self.url).map_err(|e| {
            Error::Message(format!("invalid geodata asset url: {} > {e}", self.url))
        })?;
        Ok(Asset {
            url: migrate_geodata_url(&self.url),
            file: self.file.clone(),
        })
    }
}

fn migrate_geodata_url(asset_url: &str) -> String {
    let lower = asset_url.to_ascii_lowercase();
    if lower.ends_with(".dat")
        && (lower.starts_with("https://github.com/xtls/xray-rules-dat/")
            || lower.starts_with("https://raw.githubusercontent.com/xtls/xray-rules-dat/"))
    {
        eprintln!(
            "[Warning] This feature {asset_url} is deprecated, will be removed soon and being migrated to {asset_url}.gz. Please update your config(s) according to release note and documentation before removal."
        );
        return format!("{asset_url}.gz");
    }
    asset_url.to_string()
}

/// Mirrors Go validateHTTPS over url.ParseRequestURI.
fn validate_https(s: &str) -> std::result::Result<(), String> {
    // ParseRequestURI rejects spaces, control characters and fragments.
    if s.is_empty() || s.bytes().any(|b| b <= b' ' || b == 0x7f) || s.contains('#') {
        return Err(format!("parse \"{s}\": invalid URI for request"));
    }
    let Some((scheme, rest)) = s.split_once("://") else {
        // Absolute paths parse but carry no scheme/host.
        return Err("scheme must be https".to_string());
    };
    let host = rest.split(['/', '?']).next().unwrap_or("");
    // Strip userinfo and validate an optional port like net/url.
    let hostport = host.rsplit('@').next().unwrap_or("");
    if let Some((_, port)) = hostport.rsplit_once(':')
        && !hostport.starts_with('[')
        && (port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "parse \"{s}\": invalid port \":{port}\" after host"
        ));
    }
    if !scheme.eq_ignore_ascii_case("https") || hostport.is_empty() {
        return Err("scheme must be https".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeodataConfig {
    #[serde(default)]
    pub cron: Option<String>,
    #[serde(default)]
    pub outbound: String,
    #[serde(default)]
    pub assets: Vec<GeodataAssetConfig>,
}

impl GeodataConfig {
    pub fn build(&self) -> Result<GeodataProtoConfig> {
        let mut config = GeodataProtoConfig::default();
        if let Some(cron) = &self.cron {
            parse_standard_cron(cron)
                .map_err(|e| Error::Message(format!("invalid geodata cron > {e}")))?;
            config.cron = cron.clone();
        }
        config.outbound = self.outbound.clone();
        for asset in &self.assets {
            config.assets.push(asset.build()?);
        }
        Ok(config)
    }
}

/// Mirrors robfig/cron ParseStandard: five fields
/// (minute hour day-of-month month day-of-week) or a descriptor.
pub fn parse_standard_cron(spec: &str) -> std::result::Result<(), String> {
    let spec = spec.trim();
    match spec {
        "@yearly" | "@annually" | "@monthly" | "@weekly" | "@daily" | "@midnight" | "@hourly" => {
            return Ok(());
        }
        _ => {}
    }
    if let Some(rest) = spec.strip_prefix("@every ") {
        return parse_go_duration(rest.trim())
            .map(|_| ())
            .map_err(|_| format!("failed to parse duration {rest:?}"));
    }
    if spec.starts_with('@') {
        return Err(format!("unrecognized descriptor: {spec}"));
    }
    let fields: Vec<&str> = spec.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "expected exactly 5 fields, found {}: [{spec}]",
            fields.len()
        ));
    }
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    const DOWS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
    let bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 6)];
    for (i, field) in fields.iter().enumerate() {
        let names: &[&str] = match i {
            3 => &MONTHS,
            4 => &DOWS,
            _ => &[],
        };
        parse_cron_field(field, bounds[i].0, bounds[i].1, names, i == 2 || i == 4)?;
    }
    Ok(())
}

fn cron_value(s: &str, names: &[&str], base: i64) -> std::result::Result<i64, String> {
    if let Ok(v) = s.parse::<i64>() {
        return Ok(v);
    }
    let lower = s.to_ascii_lowercase();
    names
        .iter()
        .position(|n| *n == lower)
        .map(|p| base + p as i64)
        .ok_or_else(|| format!("invalid value {s:?}"))
}

fn parse_cron_field(
    field: &str,
    min: i64,
    max: i64,
    names: &[&str],
    allow_question: bool,
) -> std::result::Result<(), String> {
    if field == "?" && allow_question {
        return Ok(());
    }
    for part in field.split(',') {
        if part.is_empty() {
            return Err(format!("empty list element in {field:?}"));
        }
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: i64 = s.parse().map_err(|_| format!("invalid step {s:?}"))?;
                if step <= 0 {
                    return Err(format!("step must be positive: {s}"));
                }
                (r, Some(step))
            }
            None => (part, None),
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (cron_value(a, names, min)?, cron_value(b, names, min)?)
        } else {
            let v = cron_value(range, names, min)?;
            // robfig: "N/step" means N-max/step.
            (v, if step.is_some() { max } else { v })
        };
        if lo < min || hi > max || lo > hi {
            return Err(format!("value out of range [{min}, {max}]: {part:?}"));
        }
    }
    Ok(())
}

/// Minimal Go time.ParseDuration for `@every` descriptors.
fn parse_go_duration(s: &str) -> std::result::Result<f64, ()> {
    if s == "0" {
        return Ok(0.0);
    }
    let mut rest = s;
    let mut total = 0f64;
    let mut any = false;
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .ok_or(())?;
        if num_len == 0 {
            return Err(());
        }
        let (num, tail) = rest.split_at(num_len);
        let value: f64 = num.parse().map_err(|_| ())?;
        let (unit, next) = ["ns", "us", "µs", "μs", "ms", "s", "m", "h"]
            .iter()
            .find_map(|u| tail.strip_prefix(u).map(|n| (*u, n)))
            .ok_or(())?;
        let mult = match unit {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            _ => 3600.0,
        };
        total += value * mult;
        any = true;
        rest = next;
    }
    if any { Ok(total) } else { Err(()) }
}
