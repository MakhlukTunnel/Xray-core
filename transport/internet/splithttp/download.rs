//! Independent endpoint/pool for XHTTP's stream-down leg.
use super::{
    client::DefaultDialerClient,
    config::SplitHttpConfig,
    mux::{SharedManager, XmuxManager},
};
use crate::{
    common::{
        errors::{Error, Result},
        net::{BoxStream, Destination},
    },
    infra::conf::conf::StreamSettingsConfig,
    transport::internet::{TlsClient, config_pb::QuicParams, finalmask::FinalMask},
};
use std::sync::Arc;

// This JSON bridge is temporary until all canonical StreamConfig protobuf
// builders are reconciled. It uses the same TLS builder as primary outbounds.
pub(crate) fn validate(value: &serde_json::Value) -> Result<StreamSettingsConfig> {
    let mut settings: StreamSettingsConfig = serde_json::from_value(value.clone())
        .map_err(|e| Error::Config(format!("downloadSettings: {e}")))?;
    settings.security = settings.security.map(|s| s.to_ascii_lowercase());
    let network = settings.effective_network().to_ascii_lowercase();
    if !matches!(
        network.as_str(),
        "tcp"
            | "raw"
            | "xhttp"
            | "splithttp"
            | "ws"
            | "websocket"
            | "httpupgrade"
            | "grpc"
            | "kcp"
            | "mkcp"
            | "hysteria"
            | "masque"
    ) {
        return Err(Error::Config(format!(
            "unknown downloadSettings network: {network}"
        )));
    }
    if !matches!(
        settings
            .security
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "" | "none" | "tls" | "reality"
    ) {
        return Err(Error::Config("unknown downloadSettings security".into()));
    }
    if let Some(cfg) = &settings.xhttp_settings {
        cfg.normalized()?;
    }
    Ok(settings)
}
pub struct Endpoint {
    pub config: SplitHttpConfig,
    pub destination: Destination,
    pub(super) manager: SharedManager,
}
fn manager(
    config: SplitHttpConfig,
    destination: Destination,
    tls: Option<Arc<TlsClient>>,
    sni: Option<String>,
    finalmask: Option<Arc<FinalMask>>,
    quic_params: Option<QuicParams>,
) -> SharedManager {
    Arc::new(tokio::sync::Mutex::new(XmuxManager::new(
        config.xmux.clone().unwrap_or_default(),
        Arc::new(move || {
            let mut client = DefaultDialerClient::new(config.clone(), destination.clone(), "1.1")
                .with_finalmask(finalmask.clone())
                .with_quic_params(quic_params.clone());
            if let Some(tls) = &tls {
                client = client.with_tls(
                    tls.clone(),
                    sni.clone()
                        .unwrap_or_else(|| destination.address.to_string()),
                );
            }
            Arc::new(client)
        }),
    )))
}
impl Endpoint {
    pub fn from_settings(value: &serde_json::Value) -> Result<Self> {
        let settings = validate(value)?;
        if !matches!(
            settings.effective_network().to_ascii_lowercase().as_str(),
            "xhttp" | "splithttp"
        ) {
            return Err(Error::Unsupported(
                "XHTTP downloadSettings requires an XHTTP endpoint at runtime".into(),
            ));
        }
        if settings
            .security
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("reality"))
        {
            return Err(Error::Unsupported("XHTTP download REALITY runtime".into()));
        }
        // Go: downloadSettings is a full streamSettings, its
        // finalmask (TCP below TLS, UDP below QUIC) applies to the
        // download leg exactly like the upload leg's.
        let finalmask = match &settings.finalmask {
            Some(finalmask) => crate::infra::conf::transport_finalmask::build_finalmask_manager(
                finalmask.tcp.as_deref(),
                finalmask.udp.as_deref(),
            )?,
            None => None,
        };
        if settings
            .sockopt
            .as_ref()
            .is_some_and(|s| s.as_object().is_none_or(|o| !o.is_empty()))
        {
            return Err(Error::Unsupported(
                "XHTTP download socket options runtime".into(),
            ));
        }
        let address = settings.address.as_deref().ok_or_else(|| {
            Error::Config("downloadSettings.address is required at runtime".into())
        })?;
        let destination = Destination::tcp(address.parse()?, settings.port.unwrap_or(0));
        let cfg = settings
            .xhttp_settings
            .clone()
            .unwrap_or_default()
            .normalized()?;
        let (tls, sni) = crate::infra::conf::conf::build_optional_tls(Some(&settings), address)?;
        // Go: downloadSettings quicParams applies to the
        // download leg's QUIC dial exactly like the upload's.
        let quic_params = crate::infra::conf::conf::quic_params(Some(&settings))?;
        let manager = manager(
            cfg.clone(),
            destination.clone(),
            tls.map(Arc::new),
            sni,
            finalmask,
            quic_params,
        );
        Ok(Self {
            config: cfg,
            destination,
            manager,
        })
    }
}
pub struct ClientRuntime {
    config: SplitHttpConfig,
    destination: Destination,
    upload: SharedManager,
    download: Option<Endpoint>,
}
impl ClientRuntime {
    pub fn new(
        config: SplitHttpConfig,
        destination: Destination,
        tls: Option<Arc<TlsClient>>,
        sni: Option<String>,
        finalmask: Option<Arc<FinalMask>>,
        quic_params: Option<QuicParams>,
    ) -> Result<Self> {
        let config = config.normalized()?;
        let download = config
            .download_settings
            .as_ref()
            .map(Endpoint::from_settings)
            .transpose()?;
        let upload = manager(
            config.clone(),
            destination.clone(),
            tls,
            sni,
            finalmask,
            quic_params,
        );
        Ok(Self {
            config,
            destination,
            upload,
            download,
        })
    }
    pub async fn dial(&self) -> Result<BoxStream> {
        super::dialer::SplitHttpDialer::new(self.config.clone())
            .dial_with_managers(
                self.upload.clone(),
                &self.destination,
                self.download
                    .as_ref()
                    .map(|endpoint| (endpoint, endpoint.manager.clone())),
            )
            .await
    }
    #[cfg(test)]
    pub(super) fn managers(&self) -> (SharedManager, Option<SharedManager>) {
        (
            self.upload.clone(),
            self.download.as_ref().map(|d| d.manager.clone()),
        )
    }
}
