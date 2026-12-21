use crate::app::metrics::Config as MetricsConfigProto;
use crate::common::errors::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub listen: String,
}

impl MetricsConfig {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            listen: String::new(),
        }
    }
    pub fn build(&self) -> Result<MetricsConfigProto> {
        if self.listen.is_empty() && self.tag.is_empty() {
            return Err(Error::Config(
                "Metrics must have a tag or listen address.".into(),
            ));
        }
        // Go infra/conf/metrics.go: an empty tag with listen set
        // defaults to "Metrics" for compatibility, so the JSON path
        // registers that outbound. Only a proto Config built directly
        // (app/metrics test) can be listen-only without an outbound.
        let tag = if self.tag.is_empty() {
            "Metrics".to_string()
        } else {
            self.tag.clone()
        };
        Ok(MetricsConfigProto {
            tag,
            listen: self.listen.clone(),
        })
    }
}
