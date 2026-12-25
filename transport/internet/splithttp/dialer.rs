use super::{client::DialerClient, config::SplitHttpConfig, connection::SplitConn};
use crate::{
    common::{
        errors::Result,
        net::{BoxStream, Destination},
    },
    transport::internet::dialer::Dialer,
};
use async_trait::async_trait;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;

pub struct SplitHttpDialer {
    config: SplitHttpConfig,
    download: std::sync::OnceLock<super::download::Endpoint>,
}
impl SplitHttpDialer {
    pub fn new(config: SplitHttpConfig) -> Self {
        Self {
            config,
            download: Default::default(),
        }
    }
    pub fn config(&self) -> &SplitHttpConfig {
        &self.config
    }
    pub async fn dial_with_client(
        &self,
        client: Arc<dyn DialerClient>,
        dest: &Destination,
    ) -> Result<BoxStream> {
        if let Some(endpoint) = self.download_endpoint()? {
            let slot = endpoint.manager.lock().await.get_client();
            let lease = super::mux::RunningLease::new(slot.clone());
            let down = Arc::new(super::mux::ManagedClient {
                manager: endpoint.manager.clone(),
                current: tokio::sync::Mutex::new(slot.clone()),
                initial: slot,
            });
            let close: super::connection::CloseCallback = Arc::new(move || lease.finish());
            self.dial_inner(client, dest, Some((down, endpoint)), Some(close))
                .await
        } else {
            self.dial_inner(client, dest, None, None).await
        }
    }
    pub async fn dial_with_manager(
        &self,
        manager: super::mux::SharedManager,
        dest: &Destination,
    ) -> Result<BoxStream> {
        let download = self.download_endpoint()?;
        self.dial_with_managers(
            manager,
            dest,
            download.map(|endpoint| (endpoint, endpoint.manager.clone())),
        )
        .await
    }
    fn download_endpoint(&self) -> Result<Option<&super::download::Endpoint>> {
        if self.download.get().is_none() {
            if let Some(value) = self.config.normalized()?.download_settings {
                let _ = self
                    .download
                    .set(super::download::Endpoint::from_settings(&value)?);
            } else {
                return Ok(None);
            }
        }
        Ok(self.download.get())
    }
    pub async fn dial_with_managers(
        &self,
        manager: super::mux::SharedManager,
        dest: &Destination,
        download: Option<(&super::download::Endpoint, super::mux::SharedManager)>,
    ) -> Result<BoxStream> {
        let slot = manager.lock().await.get_client();
        let mut leases = vec![super::mux::RunningLease::new(slot.clone())];
        let client = Arc::new(super::mux::ManagedClient {
            manager,
            current: tokio::sync::Mutex::new(slot.clone()),
            initial: slot.clone(),
        });
        let down_client = if let Some((endpoint, manager)) = download {
            let slot = manager.lock().await.get_client();
            leases.push(super::mux::RunningLease::new(slot.clone()));
            Some((
                Arc::new(super::mux::ManagedClient {
                    manager,
                    current: tokio::sync::Mutex::new(slot.clone()),
                    initial: slot,
                }) as Arc<dyn DialerClient>,
                endpoint,
            ))
        } else {
            None
        };
        let close: super::connection::CloseCallback = Arc::new(move || {
            for lease in &leases {
                lease.finish();
            }
        });
        match self
            .dial_inner(client, dest, down_client, Some(close.clone()))
            .await
        {
            Ok(stream) => Ok(stream),
            Err(err) => {
                close();
                Err(err)
            }
        }
    }
    async fn dial_inner(
        &self,
        client: Arc<dyn DialerClient>,
        dest: &Destination,
        download: Option<(Arc<dyn DialerClient>, &super::download::Endpoint)>,
        on_close: Option<super::connection::CloseCallback>,
    ) -> Result<BoxStream> {
        let cfg = self.config.normalized()?;
        let mode = if cfg.mode.is_empty() || cfg.mode == "auto" {
            "packet-up"
        } else {
            &cfg.mode
        };
        let session = if mode == "stream-one" {
            String::new()
        } else {
            cfg.generate_session_id()
        };
        let target = request_url(&cfg, client.as_ref(), dest)?;
        crate::common::errors::log_info_fmt(format_args!(
            "XHTTP is dialing to {}, mode {mode}, HTTP version {}, host {}",
            dest.go_string(),
            client.http_version(),
            url_host(&target)
        ));
        let (down_client, down_target) = if let Some((down_client, endpoint)) = download {
            let target = request_url(
                &endpoint.config,
                down_client.as_ref(),
                &endpoint.destination,
            )?;
            crate::common::errors::log_info_fmt(format_args!(
                "XHTTP is downloading from {}, mode stream-down, HTTP version {}, host {}",
                endpoint.destination.go_string(),
                down_client.http_version(),
                url_host(&target)
            ));
            (down_client, target)
        } else {
            (client.clone(), target.clone())
        };
        let (writer, reader) = tokio::io::duplex(64 * 1024);
        let mut writer: std::pin::Pin<Box<dyn tokio::io::AsyncWrite + Send + Sync>> =
            Box::pin(writer);
        let stop = CancellationToken::new();

        let (down, local, remote) = if mode == "stream-one" {
            client
                .open_stream(&target, &session, Some(Box::pin(reader)), false)
                .await?
        } else {
            let result = down_client
                .open_stream(&down_target, &session, None, false)
                .await?;
            if mode == "stream-up" {
                client
                    .open_stream(&target, &session, Some(Box::pin(reader)), true)
                    .await?;
            } else {
                let max = cfg.get_normalized_sc_max_each_post_bytes().rand().max(1) as usize;
                let interval = cfg.get_normalized_sc_min_posts_interval_ms();
                let (upload_reader, upload_writer) =
                    crate::transport::pipe::new_with_options(vec![
                        crate::transport::pipe::with_size_limit(
                            max.saturating_sub(crate::common::buf::buffer::DEFAULT_BUFFER_SIZE)
                                .min(i32::MAX as usize) as i32,
                        ),
                    ]);
                writer = Box::pin(super::upload_writer::UploadWriter::new(upload_writer));
                tokio::spawn(async move {
                    let mut seq = 0u64;
                    let mut last = None;
                    while let Ok(batch) = upload_reader.read_multi_buffer().await {
                        let splitting = Arc::new(std::sync::atomic::AtomicBool::new(true));
                        for chunk in super::upload_writer::split_packets(batch, max) {
                            if !splitting.load(std::sync::atomic::Ordering::SeqCst) {
                                break;
                            }
                            if interval.from > 0
                                && let Some(last) = last
                            {
                                let deadline = last
                                    + std::time::Duration::from_millis(
                                        interval.rand().max(0) as u64
                                    );
                                tokio::time::sleep_until(deadline).await;
                            }
                            last = Some(tokio::time::Instant::now());
                            let sequence = seq.to_string();
                            seq = seq.wrapping_add(1);
                            let wrote = CancellationToken::new();
                            let wait = wrote.clone();
                            let (upload_client, target, session, payload, error_reader) = (
                                client.clone(),
                                target.clone(),
                                session.clone(),
                                chunk,
                                upload_reader.clone(),
                            );
                            let splitting = splitting.clone();
                            tokio::spawn(async move {
                                let _release = wrote.clone().drop_guard();
                                if let Err(e) = upload_client
                                    .post_packet_traced(
                                        &target, &session, &sequence, payload, wrote,
                                    )
                                    .await
                                {
                                    crate::common::errors::log_info_inner(
                                        &e,
                                        "failed to send upload",
                                    );
                                    error_reader.interrupt().await;
                                    splitting.store(false, std::sync::atomic::Ordering::SeqCst);
                                }
                            });
                            if client.waits_for_packet_write() {
                                wait.cancelled().await;
                            }
                        }
                    }
                });
            }
            result
        };
        Ok(Box::pin(SplitConn::new(
            down,
            writer,
            local,
            remote,
            Some(Arc::new(move || {
                stop.cancel();
                if let Some(close) = &on_close {
                    close();
                }
            })),
        )))
    }
}
fn url_host(url: &str) -> &str {
    let rest = url.split("://").nth(1).unwrap_or(url);
    rest.split('/').next().unwrap_or(rest)
}
fn request_url(
    cfg: &SplitHttpConfig,
    client: &dyn DialerClient,
    dest: &Destination,
) -> Result<String> {
    let host = if cfg.host.is_empty() {
        client
            .server_name()
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| match &dest.address {
                crate::common::net::Address::Ipv6(ip) => format!("[{ip}]"),
                address => address.to_string(),
            })
    } else {
        cfg.host.clone()
    };
    let mut url = crate::common::url::Url::parse(&format!("{}://{host}", client.scheme()))
        .map_err(super::http::error)?;
    url.set_path(&cfg.get_normalized_path());
    url.set_query(Some(&cfg.get_normalized_query()));
    Ok(url.to_string())
}
#[async_trait]
impl Dialer for SplitHttpDialer {
    async fn dial(&self, dest: &Destination) -> Result<BoxStream> {
        super::download::ClientRuntime::new(
            self.config.clone(),
            dest.clone(),
            None,
            None,
            None,
            None,
        )?
        .dial()
        .await
    }
}
