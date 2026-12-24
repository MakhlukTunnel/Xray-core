use super::config_pb::Config;
use crate::common::errors::{Error, Result};

pub const VERSION: &str = "26.12.22";

#[derive(Debug, Clone)]
pub struct Version {
    pub config: Config,
}

impl Version {
    pub fn new(config: Config) -> Result<Self> {
        let cur = if config.core_version.is_empty() {
            VERSION
        } else {
            &config.core_version
        };
        if !config.min_version.is_empty() && compare_versions(&config.min_version, cur)? > 0 {
            return Err(Error::Config(format!(
                "this config must be run on version {} or higher",
                config.min_version
            )));
        }
        if !config.max_version.is_empty() && compare_versions(&config.max_version, cur)? < 0 {
            return Err(Error::Config(format!(
                "this config should be run on version {} or lower",
                config.max_version
            )));
        }
        Ok(Self { config })
    }
}

pub fn compare_versions(v1: &str, v2: &str) -> Result<i32> {
    let parse = |v: &str| {
        v.split('.')
            .map(|s| {
                s.parse::<u32>()
                    .map_err(|_| Error::Config(format!("Invalid version segment: {}", s)))
            })
            .collect::<Result<Vec<_>>>()
    };
    let (mut p1, mut p2) = (parse(v1)?, parse(v2)?);
    let len = p1.len().max(p2.len());
    p1.resize(len, 0);
    p2.resize(len, 0);
    Ok(match p1.cmp(&p2) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Greater => 1,
        std::cmp::Ordering::Equal => 0,
    })
}

pub fn validate_version(core_version: &str, min_version: &str, max_version: &str) -> Result<()> {
    if !min_version.is_empty() {
        let cmp = compare_versions(min_version, core_version)?;
        if cmp > 0 {
            return Err(Error::Config(format!(
                "Config requires Xray version {} or higher, current version is {}",
                min_version, core_version
            )));
        }
    }
    if !max_version.is_empty() {
        let cmp = compare_versions(max_version, core_version)?;
        if cmp < 0 {
            return Err(Error::Config(format!(
                "Config requires Xray version {} or lower, current version is {}",
                max_version, core_version
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::*;
    #[test]
    fn test_version_compare_and_validate() {
        assert_eq!(compare_versions("1.8.0", "1.8.0").unwrap(), 0);
        assert_eq!(compare_versions("1.8.1", "1.8.0").unwrap(), 1);
        assert_eq!(compare_versions("1.7.0", "1.8.0").unwrap(), -1);
        assert!(validate_version("1.8.4", "1.8.0", "1.9.0").is_ok());
        assert!(validate_version("1.7.9", "1.8.0", "1.9.0").is_err());
        assert!(validate_version("1.9.1", "1.8.0", "1.9.0").is_err());
    }
    #[test]
    fn test_version_config_pb() {
        let cfg = VersionConfig {
            core_version: "26.12.22".into(),
            min_version: "25.0.0".into(),
            max_version: "27.0.0".into(),
        };
        assert_eq!(cfg.core_version, "26.12.22");
        assert!(validate_version(&cfg.core_version, &cfg.min_version, &cfg.max_version).is_ok());
        let ver = Version::new(cfg).unwrap();
        assert_eq!(ver.config.core_version, "26.12.22");
        let bad_cfg = VersionConfig {
            core_version: "24.0.0".into(),
            min_version: "25.0.0".into(),
            max_version: "".into(),
        };
        assert!(Version::new(bad_cfg).is_err());
    }
}
