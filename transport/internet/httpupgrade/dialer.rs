use super::config::HttpUpgradeConfig;
use super::httpupgrade::HttpUpgradeStream;
use crate::common::errors::Result;
use crate::common::net::{BoxStream, Destination};
use crate::transport::internet::tcp::TcpDialer;

pub struct HttpUpgradeDialer;

impl HttpUpgradeDialer {
    pub async fn dial(dest: &Destination, config: &HttpUpgradeConfig) -> Result<BoxStream> {
        crate::common::errors::log_info_fmt(format_args!(
            "creating connection to {}",
            dest.go_string()
        ));
        let tcp_stream = match TcpDialer::dial(dest).await {
            Ok(stream) => stream,
            Err(e) => {
                crate::common::errors::log_error_inner(
                    &e,
                    format!("failed to dial to {}", dest.go_string()),
                );
                return Err(e);
            }
        };
        let host = if config.host.is_empty() {
            dest.address.to_string()
        } else {
            config.host.clone()
        };
        let path = config.get_normalized_path();
        HttpUpgradeStream::client_handshake(&host, &path, tcp_stream, &config.headers).await
    }
}
