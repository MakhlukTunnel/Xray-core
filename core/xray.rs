use crate::app::dispatcher::DefaultDispatcher;
use crate::app::proxyman::DefaultOutboundManager;
use crate::app::proxyman::InboundManager;
use crate::common::errors::{Error, Result};
use crate::features::feature::Feature;
use crate::features::outbound::OutboundManager;
use crate::features::stats::{DefaultStatsManager, NoopStatsManager, StatsManagerTrait};
use crate::infra::conf::Config;
use crate::proxy::tun::WindowsTunDevice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::task::JoinHandle;

pub trait Server: Send + Sync {
    fn start(&self) -> Result<Vec<JoinHandle<()>>>;
    fn close(&self) -> Result<()>;
}

pub fn server_type() -> &'static str {
    "xray.core.Instance"
}

pub struct Instance {
    pub dispatcher: Arc<DefaultDispatcher>,
    pub router: Arc<crate::app::router::Router>,
    pub inbound_manager: Arc<InboundManager>,
    pub outbound_manager: Arc<DefaultOutboundManager>,
    pub tun_devices: Vec<Arc<WindowsTunDevice>>,
    pub stats_manager: Arc<dyn StatsManagerTrait>,
    pub dns_client: Arc<crate::app::dns::DnsClient>,
    pub observatory: Option<Arc<crate::app::observatory::Observatory>>,
    pub burst_observatory: Option<Arc<crate::app::observatory::Observatory>>,
    pub geodata: Option<Arc<crate::app::geodata::Instance>>,
    #[cfg(not(feature = "client-only"))]
    pub metrics: Option<Arc<crate::app::metrics::MetricsHandler>>,
    pub running: Arc<AtomicBool>,
    features: RwLock<Vec<Arc<dyn Feature>>>,
    #[cfg(not(feature = "client-only"))]
    api_shutdowns: RwLock<Vec<crate::app::commander::grpc::ApiShutdown>>,
    api_listen: Option<crate::infra::conf::api::ApiListen>,
    api_tag: String,
    api_services: Vec<String>,
    api_configured: bool,
    #[cfg(not(feature = "client-only"))]
    handler_api: RwLock<Option<crate::app::commander::grpc::HandlerApi>>,
    log_instance: Option<Arc<crate::app::log::LogInstance>>,
}

impl Instance {
    pub fn new(config: Config) -> Result<Self> {
        Self::from_config(config)
    }
    pub fn new_with_context(config: Config) -> Result<Self> {
        Self::from_config(config)
    }
    pub fn from_config(config: Config) -> Result<Self> {
        crate::common::platform::reload_env_settings().map_err(|e| {
            crate::common::errors::Error::Message(format!(
                "core: failed to reload environment settings > {e}"
            ))
        })?;
        #[cfg(feature = "client-only")]
        if config.api.is_some() {
            return Err(Error::Unsupported(
                "api (gRPC server) is not available in the client-only build".into(),
            ));
        }
        let (api_listen, api_tag, api_services, api_configured) = if let Some(api) = &config.api {
            (
                Some(api.validate()?),
                api.tag.clone(),
                api.services.clone(),
                true,
            )
        } else {
            (None, String::new(), Vec::new(), false)
        };
        let stats_manager: Arc<dyn StatsManagerTrait> = if config.stats.is_some() {
            Arc::new(DefaultStatsManager::new())
        } else {
            Arc::new(NoopStatsManager)
        };
        let log_config = config.log.clone();
        let built = config.build()?;
        // Go app/log feature: created during instance construction,
        // after config build (deprecation warnings still go through
        // the default handler), before inbounds start.
        let log_instance = Some(crate::app::log::LogInstance::from_json_config(
            log_config.is_some(),
            log_config.as_ref().and_then(|log| log.access.as_deref()),
            log_config.as_ref().and_then(|log| log.error.as_deref()),
            log_config.as_ref().and_then(|log| log.loglevel.as_deref()),
            log_config.as_ref().is_some_and(|log| log.dns_log),
            log_config
                .as_ref()
                .and_then(|log| log.mask_address.as_deref()),
        )?);
        let outbound_manager = Arc::new(
            DefaultOutboundManager::from_handlers(
                built.outbounds,
                built.default_outbound_tag.as_deref(),
            )
            .with_system_counters(crate::app::stats::SystemCounters::new(
                stats_manager.clone(),
                built.policy_manager.for_system().stats,
            )),
        );
        outbound_manager.bind();
        let router = Arc::new(built.router);
        let selector: Arc<dyn crate::features::outbound::HandlerSelector> =
            outbound_manager.clone();
        router.attach_outbound_selector(Arc::downgrade(&selector));
        let effective_observatory = built
            .observatory
            .clone()
            .or_else(|| built.burst_observatory.clone());
        let dispatcher = Arc::new(
            DefaultDispatcher::new(Default::default(), router.clone())
                .with_outbound_manager(outbound_manager.clone())
                .with_stats(stats_manager.clone())
                .with_policy(built.policy_manager.clone())
                .with_observatory(effective_observatory),
        );
        outbound_manager.bind_dispatcher(&dispatcher);
        // Go app/geodata feature: built with the dispatcher feature
        // available, validated at instance creation.
        let geodata = match &built.geodata {
            Some(config) => Some(crate::app::geodata::Instance::new(
                config,
                Some(dispatcher.clone() as Arc<dyn crate::features::routing::Dispatcher>),
            )?),
            None => None,
        };
        // Go app/metrics feature: requires outbound + stats managers,
        // reads the observatory feature when present.
        #[cfg(feature = "client-only")]
        if built.metrics.is_some() {
            return Err(Error::Unsupported(
                "metrics server is not available in the client-only build".into(),
            ));
        }
        #[cfg(not(feature = "client-only"))]
        let metrics = built.metrics.as_ref().map(|config| {
            Arc::new(crate::app::metrics::MetricsHandler::new(
                config,
                stats_manager.clone(),
                built
                    .observatory
                    .clone()
                    .or_else(|| built.burst_observatory.clone()),
                Some(Arc::downgrade(&outbound_manager)),
            ))
        });
        let inbound_manager = Arc::new(InboundManager::from_endpoints(
            built.inbounds,
            dispatcher.clone(),
        )?);
        built.dns_client.attach_dispatcher(&dispatcher)?;
        let mut features: Vec<Arc<dyn Feature>> = vec![
            dispatcher.clone(),
            stats_manager.clone(),
            built.dns_client.clone(),
            built.policy_manager.clone(),
        ];
        if let Some(geodata) = &geodata {
            features.push(geodata.clone());
        }
        #[cfg(not(feature = "client-only"))]
        if let Some(metrics) = &metrics {
            features.push(metrics.clone());
        }
        Ok(Self {
            dispatcher,
            router,
            inbound_manager,
            outbound_manager,
            tun_devices: built.tun_devices,
            stats_manager,
            dns_client: built.dns_client,
            observatory: built.observatory,
            burst_observatory: built.burst_observatory,
            geodata,
            #[cfg(not(feature = "client-only"))]
            metrics,
            running: Arc::new(AtomicBool::new(false)),
            features: RwLock::new(features),
            #[cfg(not(feature = "client-only"))]
            api_shutdowns: RwLock::new(Vec::new()),
            api_listen,
            api_tag,
            api_services,
            api_configured,
            #[cfg(not(feature = "client-only"))]
            handler_api: RwLock::new(None),
            log_instance,
        })
    }
    fn api_service_enabled(&self, name: &str) -> bool {
        self.api_services
            .iter()
            .any(|service| service.eq_ignore_ascii_case(name))
    }

    #[cfg(not(feature = "client-only"))]
    fn build_api_services(&self) -> Result<crate::app::commander::grpc::ApiServices> {
        // Direct start_handler_api calls without an api config keep
        // the historical HandlerService default; a configured api
        // enables exactly the named services (Go commander).
        let handler_enabled = !self.api_configured || self.api_service_enabled("HandlerService");
        let handler = handler_enabled.then(|| {
            Arc::new(
                crate::app::proxyman::command::HandlerService::new(
                    Some(self.inbound_manager.clone()),
                    Some(self.outbound_manager.clone()),
                )
                .with_dispatcher(self.dispatcher.clone()),
            )
        });
        let routing = self.api_service_enabled("RoutingService").then(|| {
            Arc::new(crate::app::router::command::RoutingService::new(
                self.router.clone(),
            ))
        });
        let stats = self.api_service_enabled("StatsService").then(|| {
            Arc::new(crate::app::stats::command::StatsService::new(
                self.stats_manager.clone(),
            ))
        });
        let observatory = if self.api_service_enabled("ObservatoryService") {
            let effective = self
                .observatory
                .clone()
                .or_else(|| self.burst_observatory.clone())
                .ok_or_else(|| {
                    Error::Config(
                        "ObservatoryService requires an observatory or burstObservatory configuration"
                            .into(),
                    )
                })?;
            Some(Arc::new(
                crate::app::observatory::command::command::ObservatoryCommandServer::new(effective),
            ))
        } else {
            None
        };
        Ok(crate::app::commander::grpc::ApiServices {
            handler,
            routing,
            stats,
            observatory,
            logger: self.api_service_enabled("LoggerService"),
            reflection: self.api_service_enabled("ReflectionService"),
        })
    }

    #[cfg(not(feature = "client-only"))]
    pub async fn start_handler_api(
        &self,
        address: std::net::SocketAddr,
    ) -> Result<crate::app::commander::grpc::HandlerApi> {
        let api =
            crate::app::commander::grpc::HandlerApi::bind_api(address, self.build_api_services()?)
                .await?;
        self.api_shutdowns
            .write()
            .unwrap()
            .push(api.shutdown_handle());
        Ok(api)
    }

    #[cfg(not(feature = "client-only"))]
    pub fn handler_api_addr(&self) -> Option<std::net::SocketAddr> {
        self.handler_api
            .read()
            .unwrap()
            .as_ref()
            .map(|api| api.local_addr())
    }
    pub fn add_feature(&self, feature: Arc<dyn Feature>) -> Result<()> {
        let mut guard = self
            .features
            .write()
            .map_err(|_| Error::Other("feature lock".into()))?;
        let ftype = feature.feature_type();
        guard.retain(|f| f.feature_type() != ftype);
        guard.push(feature);
        Ok(())
    }
    pub fn get_feature(&self, feature_type: &str) -> Option<Arc<dyn Feature>> {
        self.features
            .read()
            .ok()?
            .iter()
            .find(|f| f.feature_type() == feature_type)
            .cloned()
    }
    pub fn require_features<F>(&self, types: &[&str], callback: F) -> Result<()>
    where
        F: FnOnce(Vec<Arc<dyn Feature>>) -> Result<()>,
    {
        let mut resolved = Vec::with_capacity(types.len());
        for t in types {
            let f = self
                .get_feature(t)
                .ok_or_else(|| Error::Other(format!("missing required feature: {}", t)))?;
            resolved.push(f);
        }
        callback(resolved)
    }
    pub fn optional_features<F>(&self, types: &[&str], callback: F) -> Result<()>
    where
        F: FnOnce(Vec<Option<Arc<dyn Feature>>>) -> Result<()>,
    {
        let resolved = types.iter().map(|t| self.get_feature(t)).collect();
        callback(resolved)
    }
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
    pub fn r#type(&self) -> &'static str {
        server_type()
    }
    pub fn type_name(&self) -> &'static str {
        server_type()
    }
    pub async fn start(&self) -> Result<Vec<JoinHandle<()>>> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err(Error::Other("instance is already running".into()));
        }
        match self.start_inner().await {
            Ok(tasks) => Ok(tasks),
            Err(error) => {
                let _ = self.inbound_manager.close().await;
                let _ = self.outbound_manager.close().await;
                let _ = self.close();
                Err(error)
            }
        }
    }
    async fn start_inner(&self) -> Result<Vec<JoinHandle<()>>> {
        crate::proxy::tun::init_net_config(None).await;
        self.stats_manager.start()?;
        self.dns_client.start_scripts().await?;
        if self.router.has_script() {
            let router = self.router.clone();
            tokio::task::spawn_blocking(move || router.start())
                .await
                .map_err(|e| Error::Other(e.to_string()))??;
        }
        self.outbound_manager.start().await?;
        for observatory in [&self.observatory, &self.burst_observatory]
            .into_iter()
            .flatten()
        {
            let selector: Arc<dyn crate::features::outbound::HandlerSelector> =
                self.outbound_manager.clone();
            observatory.start(self.dispatcher.clone(), Arc::downgrade(&selector));
        }
        if let Some(geodata) = &self.geodata {
            geodata.start();
        }
        #[cfg(not(feature = "client-only"))]
        if let Some(metrics) = &self.metrics {
            metrics.start().await?;
        }
        self.inbound_manager.start().await?;
        #[cfg(not(feature = "client-only"))]
        match &self.api_listen {
            Some(crate::infra::conf::api::ApiListen::Tcp(address)) => {
                let api = self.start_handler_api(*address).await?;
                *self.handler_api.write().unwrap() = Some(api);
            }
            Some(crate::infra::conf::api::ApiListen::Unix(path)) => {
                let api = crate::app::commander::grpc::HandlerApi::bind_unix_api(
                    path,
                    self.build_api_services()?,
                )
                .await?;
                self.api_shutdowns
                    .write()
                    .unwrap()
                    .push(api.shutdown_handle());
                *self.handler_api.write().unwrap() = Some(api);
            }
            Some(crate::infra::conf::api::ApiListen::Routed) => {
                // Go Commander registers an outbound handler with the
                // api tag; routed connections feed the gRPC server.
                let outbound = Arc::new(
                    crate::app::commander::outbound::CommanderOutbound::with_services(
                        self.api_tag.clone(),
                        self.build_api_services()?,
                    ),
                );
                let _ = self.outbound_manager.remove_handler(&self.api_tag).await;
                self.outbound_manager.add_handler(outbound).await?;
            }
            None => {}
        }
        let mut tasks = Vec::new();
        for dev in &self.tun_devices {
            tasks.push(dev.start_in(self).await?);
        }
        crate::common::errors::log_warning_fmt(format_args!(
            "Xray {} started",
            crate::core::version()
        ));
        Ok(tasks)
    }
    /// Connection inventory for embedders (Android FFI);
    /// see `app::dispatcher::connections`.
    pub fn connection_snapshot(&self) -> crate::app::dispatcher::connections::ConnectionSnapshot {
        self.dispatcher.connection_snapshot()
    }
    pub fn outbound_accounting_snapshot(
        &self,
    ) -> crate::app::dispatcher::connections::OutboundAccountingSnapshot {
        self.dispatcher.outbound_accounting_snapshot()
    }
    pub fn active_connection_count(&self) -> u64 {
        self.dispatcher.active_connection_count()
    }
    /// Completed plus live payload bytes (uplink, downlink).
    pub fn traffic_totals(&self) -> (u64, u64) {
        self.dispatcher.traffic_totals()
    }
    pub fn close_connection(&self, id: u64) -> bool {
        self.dispatcher.close_connection(id)
    }
    pub fn close(&self) -> Result<()> {
        self.running.store(false, Ordering::SeqCst);
        for observatory in [&self.observatory, &self.burst_observatory]
            .into_iter()
            .flatten()
        {
            observatory.close();
        }
        if let Some(geodata) = &self.geodata {
            geodata.close();
        }
        #[cfg(not(feature = "client-only"))]
        if let Some(metrics) = &self.metrics {
            let _ = metrics.close();
        }
        self.dns_client.shutdown();
        self.router.close()?;
        #[cfg(not(feature = "client-only"))]
        {
            self.handler_api.write().unwrap().take();
            for shutdown in self.api_shutdowns.write().unwrap().drain(..) {
                shutdown.cancel();
            }
        }
        self.stats_manager.close()?;
        self.dispatcher.close()?;
        self.inbound_manager.shutdown();
        if let Some(log_instance) = &self.log_instance {
            log_instance.close();
        }
        for dev in &self.tun_devices {
            dev.shutdown();
        }
        Ok(())
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
