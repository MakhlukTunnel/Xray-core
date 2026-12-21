//! Burst ping client, mirroring Go app/observatory/burst/ping.go:
//! an HTTP request (method from settings, body discarded for GET)
//! through the dispatcher pinned to the handler tag, or direct for the
//! connectivity check. Any HTTP response counts; redirects not followed.
use std::sync::Arc;
use std::time::Duration;

pub struct PingClient {
    pub destination: String,
    pub timeout: Duration,
}

impl PingClient {
    pub fn new(destination: impl Into<String>, timeout: Duration) -> Self {
        Self {
            destination: destination.into(),
            timeout,
        }
    }

    pub async fn measure_delay(
        &self,
        dispatcher: Option<&Arc<dyn crate::features::routing::Dispatcher>>,
        tag: Option<&str>,
        http_method: &str,
    ) -> Result<Duration, String> {
        measure_delay(
            dispatcher,
            tag,
            http_method,
            &self.destination,
            self.timeout,
        )
        .await
    }
}

pub async fn measure_delay(
    dispatcher: Option<&Arc<dyn crate::features::routing::Dispatcher>>,
    tag: Option<&str>,
    http_method: &str,
    destination: &str,
    timeout: Duration,
) -> Result<Duration, String> {
    if destination.is_empty() {
        return Err("empty destination".into());
    }
    crate::app::observatory::observatory::http_measure(
        dispatcher,
        tag,
        http_method,
        destination,
        timeout,
        http_method.eq_ignore_ascii_case("GET"),
    )
    .await
}
