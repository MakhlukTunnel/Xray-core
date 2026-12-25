use crate::common::errors::Result;
use crate::common::net::BoxStream;
use crate::transport::internet::sockopt::SocketOptions;
use crate::transport::internet::system_listener::SystemListener;
use std::net::SocketAddr;

pub struct TcpHub {
    listener: SystemListener,
    local_addr: SocketAddr,
}

impl TcpHub {
    pub async fn listen(addr: SocketAddr) -> Result<Self> {
        let hub = Self::listen_with_sockopt(addr, None).await?;
        crate::common::errors::log_info_fmt(format_args!(
            "listening tcp on {}:{}",
            addr.ip(),
            addr.port()
        ));
        Ok(hub)
    }
    /// Listen without the TCP listening log (websocket/httpupgrade
    /// hubs log their own Go listening line instead).
    pub(crate) async fn listen_quiet(addr: SocketAddr) -> Result<Self> {
        Self::listen_with_sockopt(addr, None).await
    }
    pub async fn listen_with_sockopt(
        addr: SocketAddr,
        sockopt: Option<&SocketOptions>,
    ) -> Result<Self> {
        let default_opts = SocketOptions::new();
        let listener =
            SystemListener::listen_tcp(addr, Some(sockopt.unwrap_or(&default_opts))).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
        })
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
    pub async fn accept(&self) -> Result<(BoxStream, SocketAddr)> {
        let (stream, remote_addr) = match self.listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                crate::common::errors::log_warning_inner(&e, "failed to accepted raw connections");
                return Err(e);
            }
        };
        let _ = stream.set_nodelay(true);
        Ok((Box::pin(stream), remote_addr))
    }
}
