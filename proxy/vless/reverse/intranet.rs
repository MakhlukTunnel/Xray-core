use super::config::is_internal_domain;
use super::config_pb::{Control, ControlState};
use crate::common::errors::Result;
use crate::common::net::BoxStream;
use crate::common::protocol::SessionContext;
use crate::proxy::vless::multiplex::ServerWorker;
use crate::proxy::vless::multiplex::server::{ChildDispatch, ChildRelay, PacketDispatch};
use prost::Message;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

/// Opens one physical Rvs carrier to the public endpoint.
pub type OpenCarrier =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<BoxStream>> + Send>> + Send + Sync>;

/// Go carrier-maintenance interval and per-carrier load threshold.
const INTERVAL: Duration = Duration::from_secs(2);
const MAX_AVERAGE_CONNECTIONS: u32 = 16;

struct IntranetWorker {
    worker: Arc<ServerWorker>,
    state: AtomicI32,
}

impl IntranetWorker {
    fn state(&self) -> ControlState {
        ControlState::try_from(self.state.load(Ordering::Acquire)).unwrap_or(ControlState::Active)
    }
}

/// Handle returned by `start_intranet`; closing it stops carrier
/// maintenance and every live carrier, Go's cancellation function.
pub struct IntranetHandle {
    cancel: CancellationToken,
}

impl IntranetHandle {
    pub fn close(&self) {
        self.cancel.cancel();
    }
}

/// Go `StartIntranet`: maintain reverse carriers until cancelled. Every
/// 2s, prune drained/closed workers; open another carrier when none is
/// active or the average active children per worker exceeds 16. User
/// children go to `dispatch`/`packet_dispatch` with the template session
/// (inbound tag/name/user/sniffing of the reverse outbound); the control
/// session is consumed here.
pub fn start_intranet(
    template: SessionContext,
    dispatch: ChildDispatch,
    packet_dispatch: PacketDispatch,
    open: OpenCarrier,
) -> IntranetHandle {
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    tokio::spawn(async move {
        let mut workers: Vec<Arc<IntranetWorker>> = Vec::new();
        loop {
            tokio::select! {
                _ = task_cancel.cancelled() => break,
                _ = tokio::time::sleep(INTERVAL) => {}
            }
            if task_cancel.is_cancelled() {
                break;
            }
            let mut connections = 0u32;
            workers.retain(|worker| {
                let active = worker.state() == ControlState::Active && !worker.worker.closed();
                if active {
                    connections += worker.worker.active_connections();
                }
                active
            });
            if !workers.is_empty() && connections / workers.len() as u32 <= MAX_AVERAGE_CONNECTIONS
            {
                continue;
            }
            let stream = match open().await {
                Ok(stream) => stream,
                Err(error) => {
                    crate::common::errors::log_warning_inner(
                        error,
                        "failed to create intranet worker",
                    );
                    continue;
                }
            };
            if task_cancel.is_cancelled() {
                break;
            }
            let worker = Arc::new(IntranetWorker {
                worker: ServerWorker::new(),
                state: AtomicI32::new(ControlState::Active as i32),
            });
            workers.push(worker.clone());
            let child_dispatch = wrap_dispatch(dispatch.clone(), worker.clone());
            let server_worker = worker.worker.clone();
            let cancel_worker = server_worker.clone();
            let template = template.clone();
            let packet_dispatch = packet_dispatch.clone();
            let carrier_cancel = task_cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = carrier_cancel.cancelled() => {
                        cancel_worker.close();
                    }
                    result = crate::proxy::vless::multiplex::server::serve_reverse(
                        stream,
                        template,
                        child_dispatch,
                        packet_dispatch,
                        server_worker,
                    ) => {
                        if let Err(error) = result {
                            crate::common::errors::log_debug_fmt(format_args!("reverse carrier ended: {error}"));
                        }
                    }
                }
            });
        }
        for worker in workers {
            worker.worker.close();
        }
    });
    IntranetHandle { cancel }
}

/// Go `intranetWorker.handle`: internal-domain children are the control
/// session; everything else is user traffic for the dispatcher.
fn wrap_dispatch(dispatch: ChildDispatch, worker: Arc<IntranetWorker>) -> ChildDispatch {
    Arc::new(move |stream, session| {
        let dispatch = dispatch.clone();
        let worker = worker.clone();
        Box::pin(async move {
            if !is_internal_domain(&session.destination) {
                return dispatch(stream, session).await;
            }
            let relay: ChildRelay = Box::pin(consume_control(stream, worker));
            Ok(relay)
        })
    })
}

async fn consume_control(mut stream: BoxStream, worker: Arc<IntranetWorker>) -> Result<()> {
    let mut buffer = vec![0u8; 4096];
    loop {
        let length = match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return Ok(()),
            Ok(length) => length,
        };
        // One read may carry several heartbeat messages; protobuf merging
        // keeps the last state, matching Go applying each in order.
        match Control::decode(&buffer[..length]) {
            Ok(control) => {
                worker.state.store(control.state, Ordering::Release);
            }
            Err(error) => {
                crate::common::errors::log_info_inner(error, "failed to parse proto message");
                return Ok(());
            }
        }
    }
}
