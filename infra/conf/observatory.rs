use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

/// JSON `observatory` section, mirroring Go infra/conf ObservatoryConfig.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservatoryConfig {
    #[serde(default, rename = "subjectSelector")]
    pub subject_selectors: Vec<String>,
    #[serde(default, rename = "probeURL")]
    pub probe_url: Option<String>,
    #[serde(default, rename = "probeInterval")]
    pub probe_interval: Option<String>,
    #[serde(default, rename = "enableConcurrency")]
    pub enable_concurrency: Option<bool>,
}

impl ObservatoryConfig {
    pub fn build(
        &self,
    ) -> crate::common::errors::Result<Arc<crate::app::observatory::Observatory>> {
        let probe_interval = match &self.probe_interval {
            Some(value) => {
                let ns = super::cfgcommon::duration::parse_duration_ns(value).ok_or_else(|| {
                    crate::common::errors::Error::Config(format!(
                        "infra/conf: invalid probeInterval duration: {value}"
                    ))
                })?;
                // Go stores the raw duration; the probe loop falls back to
                // 10s only when it is exactly zero. A negative interval
                // sleeps for no time.
                if ns <= 0 {
                    Duration::ZERO
                } else {
                    Duration::from_nanos(ns as u64)
                }
            }
            None => Duration::ZERO,
        };
        Ok(Arc::new(
            crate::app::observatory::Observatory::with_concurrency(
                self.probe_url.clone().unwrap_or_default(),
                probe_interval,
                self.subject_selectors.clone(),
                self.enable_concurrency.unwrap_or(false),
            ),
        ))
    }
}

/// JSON `burstObservatory.pingConfig`, mirroring Go infra/conf
/// HealthCheckSettings. Durations are Go duration strings; a non-string
/// or unparsable value is a build error, as Go's duration.Duration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckSettings {
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default)]
    pub connectivity: Option<String>,
    #[serde(default)]
    pub interval: Option<serde_json::Value>,
    #[serde(default, rename = "sampling")]
    pub sampling: Option<i64>,
    #[serde(default)]
    pub timeout: Option<serde_json::Value>,
    #[serde(default, rename = "httpMethod")]
    pub http_method: Option<String>,
}

fn parse_go_duration(
    value: &Option<serde_json::Value>,
    field: &str,
) -> crate::common::errors::Result<Duration> {
    let Some(value) = value else {
        return Ok(Duration::ZERO);
    };
    let Some(text) = value.as_str() else {
        return Err(crate::common::errors::Error::Config(format!(
            "infra/conf: invalid duration:{value} for {field}"
        )));
    };
    let ns = super::cfgcommon::duration::parse_duration_ns(text).ok_or_else(|| {
        crate::common::errors::Error::Config(format!(
            "infra/conf: invalid duration:{text} for {field}"
        ))
    })?;
    // Negative durations fall into the NewHealthPing clamps.
    Ok(if ns <= 0 {
        Duration::ZERO
    } else {
        Duration::from_nanos(ns as u64)
    })
}

impl HealthCheckSettings {
    pub fn build(
        &self,
    ) -> crate::common::errors::Result<crate::app::observatory::burst::healthping::HealthPingSettings>
    {
        Ok(
            crate::app::observatory::burst::healthping::HealthPingSettings {
                destination: self.destination.clone().unwrap_or_default(),
                connectivity: self.connectivity.clone().unwrap_or_default(),
                interval: parse_go_duration(&self.interval, "interval")?,
                sampling_count: match self.sampling {
                    Some(value) if value > 0 => value as usize,
                    _ => 0,
                },
                timeout: parse_go_duration(&self.timeout, "timeout")?,
                http_method: self.http_method.clone().unwrap_or_default(),
            }
            .normalized(),
        )
    }
}

/// JSON `burstObservatory` section, mirroring Go infra/conf
/// BurstObservatoryConfig. pingConfig is required.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurstObservatoryConfig {
    #[serde(default, rename = "subjectSelector")]
    pub subject_selectors: Vec<String>,
    #[serde(default, rename = "pingConfig")]
    pub ping_config: Option<HealthCheckSettings>,
}

impl BurstObservatoryConfig {
    pub fn build(
        &self,
    ) -> crate::common::errors::Result<Arc<crate::app::observatory::Observatory>> {
        let Some(ping_config) = &self.ping_config else {
            return Err(crate::common::errors::Error::Config(
                "BurstObservatory requires a valid pingConfig".into(),
            ));
        };
        Ok(Arc::new(crate::app::observatory::Observatory::burst(
            self.subject_selectors.clone(),
            ping_config.build()?,
        )))
    }
}

#[cfg(test)]
mod burst_config_tests {
    use super::*;

    #[test]
    fn burst_requires_ping_config_like_go() {
        let config: BurstObservatoryConfig =
            serde_json::from_value(serde_json::json!({"subjectSelector": ["out-"]})).unwrap();
        let error = config.build().err().unwrap().to_string();
        assert!(
            error.contains("BurstObservatory requires a valid pingConfig"),
            "{error}"
        );
    }

    #[test]
    fn burst_ping_config_builds_normalized_settings() {
        let config: BurstObservatoryConfig = serde_json::from_value(serde_json::json!({
            "subjectSelector": ["out-"],
            "pingConfig": {
                "destination": " http://127.0.0.1:9/generate_204 ",
                "connectivity": " http://127.0.0.1:9/ ",
                "interval": "30s",
                "sampling": 4,
                "timeout": "2s",
                "httpMethod": " GET "
            }
        }))
        .unwrap();
        let observatory = config.build().unwrap();
        assert!(observatory.is_burst());
        let settings = observatory.burst_settings().unwrap();
        assert_eq!(settings.destination, "http://127.0.0.1:9/generate_204");
        assert_eq!(settings.connectivity, "http://127.0.0.1:9/");
        assert_eq!(settings.interval, Duration::from_secs(30));
        assert_eq!(settings.sampling_count, 4);
        assert_eq!(settings.timeout, Duration::from_secs(2));
        assert_eq!(settings.http_method, "GET");
    }

    #[test]
    fn burst_defaults_and_clamps_like_go() {
        let config: BurstObservatoryConfig = serde_json::from_value(serde_json::json!({
            "subjectSelector": ["out-"],
            "pingConfig": {"interval": "1s", "sampling": 0, "timeout": "0s"}
        }))
        .unwrap();
        let settings = config.build().unwrap().burst_settings().unwrap();
        assert_eq!(
            settings.destination,
            "https://connectivitycheck.gstatic.com/generate_204"
        );
        assert_eq!(settings.interval, Duration::from_secs(10));
        assert_eq!(settings.sampling_count, 10);
        assert_eq!(settings.timeout, Duration::from_secs(5));
        assert_eq!(settings.http_method, "HEAD");
    }

    #[test]
    fn burst_rejects_non_string_and_invalid_durations() {
        for ping in [
            serde_json::json!({"interval": 30}),
            serde_json::json!({"interval": "soon"}),
            serde_json::json!({"timeout": 5}),
        ] {
            let config: BurstObservatoryConfig = serde_json::from_value(serde_json::json!({
                "subjectSelector": ["out-"],
                "pingConfig": ping
            }))
            .unwrap();
            assert!(config.build().is_err(), "{ping}");
        }
    }
}
