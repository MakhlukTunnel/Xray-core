use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub services: Vec<String>,
}

/// Where the Commander gRPC server listens, mirroring Go
/// `app/commander`: TCP address, Unix socket path ("/..." or
/// "@abstract"), or routed through an outbound handler with the
/// api tag when `listen` is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiListen {
    Tcp(std::net::SocketAddr),
    Unix(String),
    Routed,
}

impl ApiConfig {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            listen: String::new(),
            services: Vec::new(),
        }
    }

    /// Go `infra/conf.APIConfig.Build`: empty tag is an error,
    /// unknown service names are silently ignored.
    pub fn validate(&self) -> crate::common::errors::Result<ApiListen> {
        use crate::common::errors::Error;
        if self.tag.is_empty() {
            return Err(Error::Config("API tag can't be empty.".into()));
        }
        if self.listen.is_empty() {
            return Ok(ApiListen::Routed);
        }
        if self.listen.starts_with('/') || self.listen.starts_with('@') {
            return Ok(ApiListen::Unix(self.listen.clone()));
        }
        self.listen
            .parse()
            .map(ApiListen::Tcp)
            .map_err(|_| Error::Config(format!("API listen address invalid: {}", self.listen)))
    }

    pub fn service_enabled(&self, name: &str) -> bool {
        self.services
            .iter()
            .any(|service| service.eq_ignore_ascii_case(name))
    }

    pub fn handler_listen_address(&self) -> crate::common::errors::Result<std::net::SocketAddr> {
        match self.validate()? {
            ApiListen::Tcp(address) => Ok(address),
            _ => Err(crate::common::errors::Error::Unsupported(
                "API listen is not a TCP address".into(),
            )),
        }
    }

    pub fn with_service(mut self, service: impl Into<String>) -> Self {
        self.services.push(service.into());
        self
    }
}
