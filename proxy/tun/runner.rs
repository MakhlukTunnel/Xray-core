use super::config::TunConfig;
use super::ipstack::{IpStack, IpStackConfig, IpStackStream, TcpConfig, TcpOptions};
use super::routes;
use crate::app::dispatcher::DefaultDispatcher;
#[cfg(not(target_os = "android"))]
use crate::common::errors::Error;
use crate::common::errors::Result;
use crate::common::net::{Address, Destination, Network};
use crate::common::protocol::SessionContext;
use std::sync::Arc;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

trait TunDeviceIO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> TunDeviceIO for T {}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct ResolverLink {
    state: super::tun_linux::SystemDns,
    index: Option<u32>,
}
#[cfg(target_os = "linux")]
impl ResolverLink {
    fn unset(&mut self) {
        if let Some(index) = self.index {
            if let Err(e) = self
                .state
                .unset(&index.to_string(), super::tun_linux::command)
            {
                crate::common::errors::log_info_inner(
                    e,
                    "[tun] failed to revert system DNS; per-link settings may remain until revert succeeds",
                );
            } else {
                self.index = None;
            }
        }
    }
}
#[cfg(target_os = "linux")]
struct ResolverGuard(Arc<std::sync::Mutex<ResolverLink>>);
#[cfg(target_os = "linux")]
impl Drop for ResolverGuard {
    fn drop(&mut self) {
        self.0.lock().unwrap().unset();
    }
}

/// Go `tun.FlowAdmission` (#7528): decides whether an incoming TUN
/// flow may be dispatched; false closes it before routing.
pub type FlowAdmission = std::sync::Arc<dyn Fn(Destination, Destination) -> bool + Send + Sync>;

pub struct TunRunner {
    flow_admission: std::sync::Mutex<Option<FlowAdmission>>,
    #[cfg(target_os = "linux")]
    resolver: Arc<std::sync::Mutex<ResolverLink>>,
    pub cfg: TunConfig,
    cancellation_token: CancellationToken,
}

impl TunRunner {
    pub fn new(cfg: TunConfig) -> Self {
        Self {
            flow_admission: std::sync::Mutex::new(None),
            cfg,
            #[cfg(target_os = "linux")]
            resolver: Default::default(),
            cancellation_token: CancellationToken::new(),
        }
    }
    /// Go `Handler.SetFlowAdmission`; `None` clears it.
    pub fn set_flow_admission(&self, admission: Option<FlowAdmission>) {
        *self.flow_admission.lock().unwrap() = admission;
    }
    pub fn shutdown(&self) {
        crate::common::errors::log_info("shutting down tun runner");
        self.cancellation_token.cancel();
        #[cfg(target_os = "linux")]
        self.resolver.lock().unwrap().unset();
        let tun_name = if self.cfg.name.is_empty() {
            "xray-tun".to_string()
        } else {
            self.cfg.name.clone()
        };
        let _ = routes::maybe_routes_clean_up(&self.cfg, &tun_name);
    }
    pub async fn start(&self, dispatcher: Arc<DefaultDispatcher>) -> Result<JoinHandle<()>> {
        self.start_inner(dispatcher, None).await
    }
    pub(crate) async fn start_in(
        &self,
        instance: &crate::core::Instance,
    ) -> Result<JoinHandle<()>> {
        self.start_inner(instance.dispatcher.clone(), Some(instance))
            .await
    }
    async fn start_inner(
        &self,
        dispatcher: Arc<DefaultDispatcher>,
        _instance: Option<&crate::core::Instance>,
    ) -> Result<JoinHandle<()>> {
        if !self.cfg.enable {
            crate::common::errors::log_info("tun is disabled, skipping");
            return Ok(tokio::spawn(async {}));
        }
        let cfg = self.cfg.clone();
        let cancellation_token = self.cancellation_token.clone();
        let tun_name = if cfg.name.is_empty() {
            "xray-tun".to_string()
        } else {
            cfg.name.clone()
        };
        #[cfg(target_os = "linux")]
        let takeover = cfg.settings.auto_system_dns_to_gateway;
        #[cfg(target_os = "linux")]
        if takeover && _instance.is_none() {
            return Err(Error::Config(
                "DNS routing probe requires an instance".into(),
            ));
        }
        let mtu = if cfg.mtu > 0 { cfg.mtu as u16 } else { 1500u16 };

        #[cfg(target_os = "windows")]
        let device: std::pin::Pin<Box<dyn TunDeviceIO>> = Box::pin({
            let guid = crate::common::uuid::Uuid::new_v5(
                &crate::common::uuid::Uuid::NAMESPACE_DNS,
                tun_name.as_bytes(),
            )
            .as_u128();
            let dev = super::tun_windows::WintunAsyncDevice::create(&tun_name, guid, 0x800000)
                .map_err(|e| {
                    Error::Io(std::io::Error::other(format!(
                        "failed to create native wintun device {}: {}",
                        tun_name, e
                    )))
                })?;
            for _ in 0..30 {
                if let Some(iface) = super::net::get_interface_by_name(&tun_name) {
                    let _ = super::routes::add_address(&iface, cfg.gateway.into());
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            dev
        });
        #[cfg(target_os = "android")]
        let device: std::pin::Pin<Box<dyn TunDeviceIO>> =
            Box::pin(super::tun_android::AndroidTunDevice::from_env()?);
        #[cfg(all(
            not(target_os = "windows"),
            not(target_os = "android"),
            not(target_os = "linux")
        ))]
        let device: std::pin::Pin<Box<dyn TunDeviceIO>> = Box::pin({
            let mut tun_cfg = tun::Configuration::default();
            tun_cfg.tun_name(&tun_name).mtu(mtu);
            tun_cfg
                .address(cfg.gateway.addr())
                .netmask(cfg.gateway.netmask());
            tun_cfg.up();
            tun::create_as_async(&tun_cfg).map_err(|e| {
                Error::Io(std::io::Error::other(format!(
                    "failed to create tun device {}: {}",
                    tun_name, e
                )))
            })?
        });
        #[cfg(target_os = "linux")]
        let (device, tun_name, tun_index): (
            std::pin::Pin<Box<dyn TunDeviceIO>>,
            String,
            Option<u32>,
        ) = if let Some(fd_device) = super::tun_fd::FdTunDevice::from_env() {
            // TUN handed over by fd (Go openFromEnv): no setup, no routes ownership
            (Box::pin(fd_device?), tun_name.clone(), None)
        } else {
            let mut tun_cfg = tun::Configuration::default();
            tun_cfg.tun_name(&tun_name).mtu(mtu);
            if cfg.settings.gateway.is_empty() {
                tun_cfg
                    .address(cfg.gateway.addr())
                    .netmask(cfg.gateway.netmask());
            }
            tun_cfg.up();
            let device = tun::create_as_async(&tun_cfg).map_err(|e| {
                Error::Io(std::io::Error::other(format!(
                    "failed to create tun device {}: {}",
                    tun_name, e
                )))
            })?;
            use tun::AbstractDevice;
            let name = device
                .tun_name()
                .map_err(|e| Error::Config(format!("interface not available: {e}")))?;
            let index = device
                .tun_index()
                .ok()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n != 0);
            for prefix in &cfg.settings.gateway {
                let addr = prefix
                    .parse::<crate::common::ipnet::IpNet>()
                    .map_err(|_| Error::Config(format!("invalid interface address {prefix}")))?;
                super::tun_linux::command(
                    "ip",
                    &["address", "add", &addr.to_string(), "dev", &name],
                )?;
            }
            (Box::pin(device), name, index)
        };
        crate::common::errors::log_info_fmt(format_args!("{tun_name} created"));
        // Go Handler.Start: autoOutboundsInterface binds every
        // outbound socket to the physical interface (BindToDevice
        // on Linux) so dials do not loop back into the TUN.
        #[cfg(target_os = "linux")]
        if !cfg.settings.auto_outbounds_interface.is_empty() {
            let fixed = if cfg.settings.auto_outbounds_interface == "auto" {
                ""
            } else {
                cfg.settings.auto_outbounds_interface.as_str()
            };
            let iface = super::net::find_outbound_interface(&tun_name, fixed)?;
            super::net::set_outbound_bind_interface(Some(iface));
        }
        #[cfg(not(target_os = "android"))]
        if let Err(e) = routes::maybe_add_routes(&cfg, &tun_name) {
            #[cfg(target_os = "linux")]
            if takeover {
                return Err(e.into());
            }
            crate::common::errors::log_error_fmt(format_args!(
                "failed to configure routes for {}: {}",
                tun_name, e
            ));
        }
        #[cfg(target_os = "linux")]
        let resolver_guard = if takeover {
            let index = tun_index.ok_or_else(|| Error::Config("interface not available".into()))?;
            let instance = _instance.unwrap();
            let mut link = self.resolver.lock().unwrap();
            if cancellation_token.is_cancelled() {
                return Err(Error::Closed);
            }
            link.index = Some(index);
            link.state.configure(
                &cfg.settings,
                &index.to_string(),
                |src, dst| {
                    super::tun_system_dns::verify_dns_routing(instance, &cfg.inbound_tag, src, dst)
                },
                super::tun_linux::command,
            )?;
            Some(ResolverGuard(self.resolver.clone()))
        } else {
            None
        };
        let mut ipstack_cfg = IpStackConfig::default();
        let _ = ipstack_cfg.mtu(mtu);
        let mss = mtu.saturating_sub(40).max(536);
        let tcp_cfg = TcpConfig {
            options: Some(vec![TcpOptions::MaximumSegmentSize(mss)]),
            ..Default::default()
        };
        ipstack_cfg.with_tcp_config(tcp_cfg);
        let ip_stack = IpStack::new(ipstack_cfg, device);
        let cfg_clean = cfg.clone();
        let tun_name_clean = tun_name.clone();
        let cancel_run = cancellation_token.clone();
        let dsp = dispatcher.clone();
        let sniffing = cfg.sniffing.clone();
        let flow_admission = self.flow_admission.lock().unwrap().clone();
        crate::common::errors::log_info_fmt(format_args!("{tun_name} up"));
        let handle = tokio::spawn(async move {
            #[cfg(target_os = "linux")]
            let _resolver_guard = resolver_guard;
            let mut flows = JoinSet::new();
            loop {
                tokio::select! {
                    _ = cancel_run.cancelled() => {
                        crate::common::errors::log_info("tun runner cancelled");
                        break;
                    }
                    _ = flows.join_next(), if !flows.is_empty() => {}
                    res = ip_stack.accept() => match res {
                        Ok(stream) => {
                            if should_drop_tun_addr(stream.local_addr().ip(), stream.peer_addr().ip()) { continue; }
                            if let Some(admit) = &flow_admission {
                                let network = match &stream {
                                    IpStackStream::Udp(_) => Network::Udp,
                                    _ => Network::Tcp,
                                };
                                let source = Destination { network, address: Address::ip(stream.local_addr().ip()), port: stream.local_addr().port() };
                                let destination = Destination { network, address: Address::ip(stream.peer_addr().ip()), port: stream.peer_addr().port() };
                                if !admit(source, destination) { continue; }
                            }
                            let d = dsp.clone();
                            let sniffing = sniffing.clone();
                            let tag = cfg.inbound_tag.clone();
                            flows.spawn(async move {
                                if let Err(e) = dispatch_tagged_stream(stream, d, sniffing, tag).await {
                                    crate::common::errors::log_debug_fmt(format_args!("tun dispatch error: {}", e));
                                }
                            });
                        }
                        Err(e) => {
                            crate::common::errors::log_error_inner(
                                e,
                                "[tun] failed to read a packet, no more are read",
                            );
                            break;
                        }
                    }
                }
            }
            flows.abort_all();
            while flows.join_next().await.is_some() {}
            crate::common::errors::log_info("tun runner exiting, cleaning up routes...");
            let _ = routes::maybe_routes_clean_up(&cfg_clean, &tun_name_clean);
        });
        Ok(handle)
    }
}

#[cfg(test)]
pub(crate) async fn dispatch_tun_stream(
    stream: IpStackStream,
    dispatcher: Arc<DefaultDispatcher>,
    sniffing: Option<crate::common::session::SniffingRequest>,
) -> Result<()> {
    dispatch_tagged_stream(stream, dispatcher, sniffing, "tun".into()).await
}

pub(super) async fn dispatch_tagged_stream(
    stream: IpStackStream,
    dispatcher: Arc<DefaultDispatcher>,
    sniffing: Option<crate::common::session::SniffingRequest>,
    inbound_tag: String,
) -> Result<()> {
    crate::common::ctx::scope_session_id(
        crate::common::session::new_id(),
        Box::pin(dispatch_tagged_stream_inner(
            stream,
            dispatcher,
            sniffing,
            inbound_tag,
        )),
    )
    .await
}

async fn dispatch_tagged_stream_inner(
    stream: IpStackStream,
    dispatcher: Arc<DefaultDispatcher>,
    sniffing: Option<crate::common::session::SniffingRequest>,
    inbound_tag: String,
) -> Result<()> {
    let local = stream.local_addr();
    let peer = stream.peer_addr();
    let network = match &stream {
        IpStackStream::Tcp(_) => Network::Tcp,
        IpStackStream::Udp(_) => Network::Udp,
        _ => return Ok(()),
    };
    let mut session = SessionContext::new(
        inbound_tag,
        Destination {
            network,
            address: Address::ip(peer.ip()),
            port: peer.port(),
        },
    );
    session.inbound_name = Some("tun".into());
    session.source = Some(local);
    if let Some(admission) = super::socket_helpers::tun_admission() {
        let protocol = match network {
            Network::Udp => 17,
            _ => 6,
        };
        let callback = admission.callback.clone();
        let flow_id = i64::from(crate::common::ctx::current_session_id());
        let verdict = tokio::time::timeout(
            std::time::Duration::from_millis(u64::from(admission.timeout_ms.max(1))),
            tokio::task::spawn_blocking(move || callback(flow_id, protocol, local, peer)),
        )
        .await;
        let admitted = match verdict {
            Ok(Ok(Ok(admitted))) => admitted,
            // Callback exception/panic: deny, fail-open does not apply.
            Ok(_) => false,
            // No answer in time: the host fail policy decides.
            Err(_) => admission.fail_open,
        };
        if !admitted {
            crate::common::errors::log_info_fmt(format_args!(
                "tun flow {local} -> {peer} denied by host admission"
            ));
            return Ok(());
        }
    }
    session.sniffing_request = sniffing.map(std::sync::Arc::new);
    crate::common::errors::log_info_fmt(format_args!(
        "processing from {} to {}",
        Destination {
            network,
            address: Address::ip(local.ip()),
            port: local.port(),
        }
        .go_string(),
        session.destination.go_string()
    ));
    let result = match stream {
        IpStackStream::Tcp(stream) => dispatcher.dispatch(Box::pin(stream), session).await,
        IpStackStream::Udp(stream) => {
            let timeouts = dispatcher.packet_timeouts(&session);
            let outbound = tokio::time::timeout(
                timeouts.handshake,
                dispatcher.connect_packet(session.clone()),
            )
            .await
            .map_err(|_| crate::common::errors::Error::Timeout)?;
            match outbound {
                Ok(outbound) => {
                    crate::common::net::packet::relay_packets(
                        stream.into_packet_conn(),
                        outbound,
                        if timeouts.connection_idle.is_zero() {
                            std::time::Duration::from_secs(300)
                        } else {
                            timeouts.connection_idle
                        },
                    )
                    .await
                }
                // Preserve existing protocol-specific UDP stream adapters until they
                // provide packet connectors. SSH never accepts UDP as a byte stream.
                Err(crate::common::errors::Error::Unsupported(_)) => {
                    dispatcher.dispatch(Box::pin(stream), session).await
                }
                Err(error) => Err(error),
            }
        }
        _ => Ok(()),
    };
    if let Err(error) = &result {
        crate::common::errors::log_error_inner(error, "connection closed");
    }
    result
}

fn should_drop_tun_addr(src: std::net::IpAddr, dst: std::net::IpAddr) -> bool {
    if src.is_loopback()
        || dst.is_loopback()
        || dst.is_unspecified()
        || src.is_multicast()
        || dst.is_multicast()
    {
        return true;
    }
    matches!(dst, std::net::IpAddr::V4(v4) if v4.is_broadcast())
}
