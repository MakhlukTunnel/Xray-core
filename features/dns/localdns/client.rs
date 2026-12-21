use crate::common::errors::{Error, Result, combine};
use crate::features::dns::client::{DEFAULT_TTL, DnsClient, IPOption};
use crate::features::feature::{Feature, TYPE_DNS_CLIENT};
use crate::transport::internet::{
    dns_skip,
    system_dialer::{DialerController, canonical_addr, controlled_socket, dialer_controllers},
};
use async_trait::async_trait;
use hickory_resolver::{
    Resolver,
    config::ResolverConfig,
    net::runtime::{RuntimeProvider, TokioRuntimeProvider, iocompat::AsyncIoTokioAsStd},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    time::Duration,
};

#[derive(Default, Clone, Debug)]
pub struct LocalDnsClient;

impl LocalDnsClient {
    pub fn new() -> Self {
        Self
    }
}

impl Feature for LocalDnsClient {
    fn feature_type(&self) -> &'static str {
        TYPE_DNS_CLIENT
    }
}

#[async_trait]
impl DnsClient for LocalDnsClient {
    async fn lookup_ip_with_option(
        &self,
        domain: &str,
        option: IPOption,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let controllers = dialer_controllers();
        let ips = if let Ok(ip) = domain.parse::<IpAddr>() {
            vec![ip]
        } else if controllers.is_empty() {
            tokio::net::lookup_host((domain, 0))
                .await?
                .map(|addr| addr.ip())
                .collect()
        } else {
            ControlledResolver::new(controllers)
                .lookup(domain, None)
                .await?
        };
        select_addresses(ips, option)
    }
}

pub(super) fn select_addresses(ips: Vec<IpAddr>, option: IPOption) -> Result<(Vec<IpAddr>, u32)> {
    let mut ips: Vec<_> = ips
        .into_iter()
        .map(|ip| ip.to_canonical())
        .filter(|ip| {
            if ip.is_ipv4() {
                option.ipv4_enable
            } else {
                option.ipv6_enable
            }
        })
        .collect();
    if ips.is_empty() {
        return Err(Error::DnsEmptyResponse);
    }
    super::address_selection::order(&mut ips);
    Ok((ips, DEFAULT_TTL))
}

/// Only the controller-aware resolver dials the system's DNS endpoints itself.
#[derive(Clone)]
pub(super) struct ControlledResolver {
    runtime: TokioRuntimeProvider,
    controllers: Vec<DialerController>,
}

impl ControlledResolver {
    pub(super) fn new(controllers: Vec<DialerController>) -> Self {
        Self {
            runtime: TokioRuntimeProvider::new(),
            controllers,
        }
    }
    pub(super) async fn lookup(
        self,
        domain: &str,
        config: Option<ResolverConfig>,
    ) -> Result<Vec<IpAddr>> {
        let mut builder = match config {
            Some(config) => Resolver::builder_with_config(config, self),
            None => Resolver::builder(self).map_err(io::Error::other)?,
        };
        // Like net.Resolver, ask for both families before applying IPOption.
        let options = builder.options_mut();
        options.ip_strategy = hickory_resolver::config::LookupIpStrategy::Ipv4AndIpv6;
        options.cache_size = 0;
        let resolver = builder.build().map_err(io::Error::other)?;
        let response = resolver.lookup_ip(domain).await.map_err(io::Error::other)?;
        Ok(response.iter().collect())
    }

    fn socket(&self, server: SocketAddr, tcp: bool) -> io::Result<socket2::Socket> {
        if dns_skip::is_skipped(server) {
            return Err(io::Error::other(format!(
                "features/dns/localdns: skipped DNS server {server}"
            )));
        }
        let (socket, network) = controlled_socket(server, tcp)?;
        let address = server.to_string();
        let errors = self
            .controllers
            .iter()
            .map(|ctl| ctl(network, &address, &socket).err())
            .collect();
        if let Some(error) = combine(errors) {
            crate::common::errors::log_info_inner(&error, "failed to apply external controller");
            return Err(io::Error::other(error));
        }
        Ok(socket)
    }
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(16);
fn local_addr(local: SocketAddr, server: SocketAddr) -> SocketAddr {
    if server.is_ipv4() && local.ip().is_unspecified() {
        SocketAddr::from(([0; 4], local.port()))
    } else {
        canonical_addr(local)
    }
}
type SocketFuture<T> = Pin<Box<dyn Send + Future<Output = io::Result<T>>>>;
impl RuntimeProvider for ControlledResolver {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = <TokioRuntimeProvider as RuntimeProvider>::Timer;
    type Udp = <TokioRuntimeProvider as RuntimeProvider>::Udp;
    type Tcp = <TokioRuntimeProvider as RuntimeProvider>::Tcp;
    fn create_handle(&self) -> Self::Handle {
        self.runtime.create_handle()
    }
    fn connect_tcp(
        &self,
        server: SocketAddr,
        bind: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> SocketFuture<Self::Tcp> {
        let resolver = self.clone();
        let server = canonical_addr(server);
        Box::pin(async move {
            let socket = resolver.socket(server, true)?;
            if let Some(local) = bind {
                socket.bind(&local_addr(local, server).into())?;
            }
            socket.set_nodelay(true)?;
            let socket = tokio::net::TcpSocket::from_std_stream(socket.into());
            let timeout = timeout.unwrap_or(DIAL_TIMEOUT).min(DIAL_TIMEOUT);
            let stream = tokio::time::timeout(timeout, socket.connect(server)).await??;
            Ok(AsyncIoTokioAsStd(stream))
        })
    }
    fn bind_udp(&self, local: SocketAddr, server: SocketAddr) -> SocketFuture<Self::Udp> {
        let resolver = self.clone();
        let server = canonical_addr(server);
        Box::pin(async move {
            let socket = resolver.socket(server, false)?;
            socket.bind(&local_addr(local, server).into())?;
            tokio::net::UdpSocket::from_std(socket.into())
        })
    }
}
