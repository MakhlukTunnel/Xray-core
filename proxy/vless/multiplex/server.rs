use super::carrier::{ActiveChild, CarrierActivity};
use super::frame::{FrameMetadata, OPTION_DATA, OPTION_ERROR, SessionStatus, write_payload};
use super::input::{self, InputSender};
use super::output::{self, OutputWriter};
use super::reader::StreamPayload;
use super::session::{ChildCompletion, ChildStream};
use super::xudp::{self, InboundFlow};
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxPacketConn, BoxStream, Destination, Network};
use crate::common::protocol::{RequestCommand, SessionContext};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncRead, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// The accepted route's lifetime. Its error terminates only this child.
pub type ChildRelay = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// Admission is distinct from the route's lifetime: rejection is fatal to the
/// carrier, like Go's ServerWorker.dispatchFlow callback returning an error.
pub type ChildDispatch = Arc<
    dyn Fn(BoxStream, SessionContext) -> Pin<Box<dyn Future<Output = Result<ChildRelay>> + Send>>
        + Send
        + Sync,
>;

pub(super) type CarrierWriter = Arc<Mutex<tokio::io::WriteHalf<BoxStream>>>;

/// Admission for a UDP/XUDP association. Called once per fresh flow; a
/// rebound GlobalID keeps its original relay. Rejection is fatal to the
/// carrier, like Go's dispatchFlow error path.
pub type PacketDispatch = Arc<
    dyn Fn(
            BoxPacketConn,
            SessionContext,
        ) -> Pin<Box<dyn Future<Output = Result<ChildRelay>> + Send>>
        + Send
        + Sync,
>;

struct ChildEntry {
    generation: u64,
    payload_tx: Option<InputSender>,
    flow: Option<Arc<InboundFlow>>,
    shutdown: CancellationToken,
    response_shutdown: CancellationToken,
    input_closed: CancellationToken,
    activity: ActiveChild,
}

/// Observable state of one server carrier, Go `multiplex.ServerWorker`:
/// the intranet reverse loop polls active children and closed state to
/// decide whether another carrier is needed.
pub struct ServerWorker {
    activity: Arc<CarrierActivity>,
    closed: AtomicBool,
    shutdown: CancellationToken,
}

impl ServerWorker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            activity: Arc::new(CarrierActivity::default()),
            closed: AtomicBool::new(false),
            shutdown: CancellationToken::new(),
        })
    }

    pub fn active_connections(&self) -> u32 {
        self.activity.snapshot().active as u32
    }

    pub fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.shutdown.cancel();
    }
}

impl Default for ServerWorker {
    fn default() -> Self {
        Self {
            activity: Arc::new(CarrierActivity::default()),
            closed: AtomicBool::new(false),
            shutdown: CancellationToken::new(),
        }
    }
}

/// Runs a VLESS multiplex carrier without a packet dispatcher: UDP/XUDP
/// children are rejected at admission.
pub async fn serve(
    stream: BoxStream,
    template: SessionContext,
    dispatch: ChildDispatch,
) -> Result<()> {
    let packet_dispatch: PacketDispatch = Arc::new(|_, _| {
        Box::pin(async {
            Err(Error::Unsupported(
                "VLESS multiplex UDP/XUDP runtime is not implemented".into(),
            ))
        })
    });
    serve_with_packet(stream, template, dispatch, packet_dispatch).await
}

/// Runs a VLESS multiplex carrier. Each TCP New frame is handed to the
/// caller's dispatcher as an independent bidirectional stream; each UDP New
/// frame joins (or creates) the GlobalID association handed to the packet
/// dispatcher once per fresh flow.
pub async fn serve_with_packet(
    stream: BoxStream,
    template: SessionContext,
    dispatch: ChildDispatch,
    packet_dispatch: PacketDispatch,
) -> Result<()> {
    serve_inner(
        stream,
        template,
        dispatch,
        packet_dispatch,
        false,
        ServerWorker::new(),
    )
    .await
}

/// Runs one reverse (intranet) carrier: New frames carry the external
/// inbound source/local endpoints, the UDP `reverse:0` control session is a
/// stream child, and user UDP children announce inbound endpoints instead
/// of an XUDP GlobalID. `worker` exposes Go ServerWorker state to the
/// carrier-maintenance loop.
pub async fn serve_reverse(
    stream: BoxStream,
    template: SessionContext,
    dispatch: ChildDispatch,
    packet_dispatch: PacketDispatch,
    worker: Arc<ServerWorker>,
) -> Result<()> {
    serve_inner(stream, template, dispatch, packet_dispatch, true, worker).await
}

async fn serve_inner(
    stream: BoxStream,
    template: SessionContext,
    dispatch: ChildDispatch,
    packet_dispatch: PacketDispatch,
    reverse: bool,
    worker: Arc<ServerWorker>,
) -> Result<()> {
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(writer));
    let (ended_tx, mut ended_rx) = mpsc::unbounded_channel();
    let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
    let shutdown = worker.shutdown.child_token();
    let (write_jobs, queued_writes) = mpsc::unbounded_channel();
    let physical_writes = output::run_jobs(queued_writes, shutdown.clone());
    tokio::pin!(physical_writes);
    let mut children = HashMap::<u16, ChildEntry>::new();
    let mut next_generation = 0u64;
    let mut tasks = JoinSet::new();
    let activity = worker.activity.clone();
    let idle_monitor = activity.idle_monitor();

    let receive = async {
        loop {
            let metadata = {
                // Reading metadata consumes its prefix before awaiting the
                // remaining bytes. Keep this future alive across housekeeping
                // events so a finished child cannot discard a partial frame.
                let pending_metadata = read_metadata_reverse(&mut reader, reverse);
                tokio::pin!(pending_metadata);
                loop {
                    tokio::select! {
                        completed = tasks.join_next(), if !tasks.is_empty() => {
                            let _ = completed;
                        }
                        ended = ended_rx.recv() => {
                            if let Some((session_id, generation)) = ended
                                && children
                                    .get(&session_id)
                                    .is_some_and(|entry| entry.generation == generation)
                            {
                                children.remove(&session_id);
                            }
                        }
                        metadata = &mut pending_metadata => break metadata?,
                    }
                }
            };
            let Some(metadata) = metadata else {
                return Ok(());
            };

            match metadata.session_status {
                SessionStatus::New => {
                    let target = metadata.target.clone().ok_or_else(|| {
                        Error::Protocol("VLESS multiplex New frame has no target".into())
                    })?;
                    abort_child(&mut children, &writer, metadata.session_id).await;
                    crate::common::errors::log_info_fmt(format_args!(
                        "received request for {}",
                        target.go_string()
                    ));
                    // The reverse control session targets UDP reverse:0 but
                    // carries stream-framed Control messages; every other
                    // UDP New is a packet association.
                    let control = reverse
                        && target.network == Network::Udp
                        && crate::proxy::vless::reverse::is_internal_domain(&target);
                    if target.network == Network::Udp && !control {
                        next_generation = next_generation.wrapping_add(1);
                        let generation = next_generation;
                        let limit = template.buffer_policy.unwrap_or_else(|| {
                            crate::features::policy::default_buffer_policy().per_connection
                        });
                        let (flow, fresh) = if metadata.global_id != [0; 8] {
                            xudp::manager().get_or_create(metadata.global_id, limit)
                        } else {
                            (InboundFlow::new([0; 8], limit), true)
                        };
                        if fresh {
                            let mut session = template.clone();
                            session.destination = target.clone();
                            session.original_destination = Some(target.clone());
                            session.request_command = Some(RequestCommand::Udp);
                            apply_inbound_endpoints(&mut session, &metadata);
                            let packet_conn: BoxPacketConn = flow.clone();
                            match packet_dispatch(packet_conn, session).await {
                                Ok(relay) => {
                                    let relay_flow = flow.clone();
                                    // The route outlives this carrier: a
                                    // rebound GlobalID resumes it.
                                    tokio::spawn(async move {
                                        let _ = relay.await;
                                        relay_flow.finish(false);
                                        xudp::manager().remove(&relay_flow);
                                    });
                                }
                                Err(error) => {
                                    crate::common::errors::log_info_inner(
                                        &error,
                                        format!(
                                            "failed to dispatch request to {}",
                                            target.go_string()
                                        ),
                                    );
                                    flow.interrupt();
                                    flow.finish(true);
                                    xudp::manager().remove(&flow);
                                    return Err(error);
                                }
                            }
                        }
                        flow.bind(
                            generation,
                            metadata.session_id,
                            writer.clone(),
                            shutdown.clone(),
                        );
                        let child_activity = activity.admit();
                        let child_shutdown = shutdown.child_token();
                        children.insert(
                            metadata.session_id,
                            ChildEntry {
                                generation,
                                payload_tx: None,
                                flow: Some(flow.clone()),
                                shutdown: child_shutdown.clone(),
                                response_shutdown: child_shutdown.child_token(),
                                input_closed: CancellationToken::new(),
                                activity: child_activity,
                            },
                        );
                        if metadata.option & OPTION_DATA != 0 {
                            let payload = read_packet(&mut reader).await?;
                            flow.accept(generation, target, payload).await?;
                        }
                        continue;
                    }
                    let limit = template.buffer_policy.unwrap_or_else(|| {
                        crate::features::policy::default_buffer_policy().per_connection
                    });
                    let (payload_tx, payload_reader) = input::channel(limit);
                    next_generation = next_generation.wrapping_add(1);
                    let generation = next_generation;
                    let child_shutdown = shutdown.child_token();
                    let response_shutdown = child_shutdown.child_token();
                    let child_activity = activity.admit();
                    let (completion, mut terminal) =
                        ChildCompletion::new(child_activity.clone(), payload_tx.clone());
                    let input_closed = completion.input_closed();
                    let mut session = template.clone();
                    session.destination = target.clone();
                    session.original_destination = Some(target.clone());
                    session.request_command = Some(if target.network == Network::Udp {
                        RequestCommand::Udp
                    } else {
                        RequestCommand::Tcp
                    });
                    apply_inbound_endpoints(&mut session, &metadata);

                    let output = OutputWriter::new(
                        writer.clone(),
                        response_shutdown.clone(),
                        input_closed.clone(),
                        failure_tx.clone(),
                        shutdown.clone(),
                        write_jobs.clone(),
                        metadata.session_id,
                    );
                    let mut output_active = output.active();
                    let dispatch_stream: BoxStream =
                        Box::pin(ChildStream::new(output, payload_reader, completion.clone()));
                    let dispatch_future = dispatch(dispatch_stream, session);
                    let dispatch_target = target.clone();
                    let dispatch_shutdown = child_shutdown.clone();
                    let dispatch_failure = failure_tx.clone();
                    tasks.spawn(async move {
                        tokio::select! {
                            biased;
                            _ = dispatch_shutdown.cancelled() => {}
                            admitted = dispatch_future => match admitted {
                                Ok(relay) => {
                                    tokio::select! {
                                        biased;
                                        _ = dispatch_shutdown.cancelled() => {}
                                        result = relay => {
                                            completion.finish(result.is_err());
                                        }
                                    }
                                }
                                Err(error) => {
                                    crate::common::errors::log_info_inner(
                                        &error,
                                        format!(
                                            "failed to dispatch request to {}",
                                            dispatch_target.go_string()
                                        ),
                                    );
                                    // Suppress a child End when dropping its
                                    // rejected input wakes the response reader.
                                    dispatch_shutdown.cancel();
                                    let _ = dispatch_failure.send(error);
                                }
                            }
                        }
                    });

                    let response_writer = writer.clone();
                    let response_ended = ended_tx.clone();
                    let response_stop = response_shutdown.clone();
                    let response_failure = failure_tx.clone();
                    let carrier_shutdown = shutdown.clone();
                    let session_id = metadata.session_id;
                    tasks.spawn(async move {
                        tokio::select! {
                            biased;
                            _ = response_stop.cancelled() => return,
                            _ = async {
                                let failed = terminal.wait_for(|state| state.is_some()).await
                                    .map(|state| state.unwrap_or(true)).unwrap_or(true);
                                let _ = output_active.wait_for(|active| !*active).await;
                                let mut end = FrameMetadata::new(session_id, SessionStatus::End);
                                if failed { end.option = OPTION_ERROR; }
                                if let Err(error) = write_child_frame(&response_writer, &response_stop, &carrier_shutdown, &end, None).await {
                                    carrier_shutdown.cancel();
                                    let _ = response_failure.send(error);
                                }
                            } => {}
                        }
                        let _ = response_ended.send((session_id, generation));
                    });

                    children.insert(
                        metadata.session_id,
                        ChildEntry {
                            generation,
                            payload_tx: Some(payload_tx.clone()),
                            flow: None,
                            shutdown: child_shutdown,
                            response_shutdown,
                            input_closed,
                            activity: child_activity,
                        },
                    );
                    if metadata.option & OPTION_DATA != 0 {
                        forward_payload(&mut reader, Some(payload_tx)).await?;
                    }
                }
                SessionStatus::Keep => {
                    if let Some(target) = &metadata.target
                        && target.network != Network::Udp
                    {
                        return Err(Error::Protocol(
                            "VLESS multiplex Keep destination must be UDP".into(),
                        ));
                    }
                    if metadata.option & OPTION_DATA == 0 {
                        continue;
                    }
                    if let Some(entry) = children.get(&metadata.session_id)
                        && let Some(flow) = entry.flow.clone()
                    {
                        let generation = entry.generation;
                        let payload = read_packet(&mut reader).await?;
                        let destination =
                            metadata.target.clone().unwrap_or_else(Destination::default);
                        // A failed offer (rebound or sealed flow) drops the
                        // packet; the frame boundary is already consumed.
                        let _ = flow.accept(generation, destination, payload).await;
                        continue;
                    }
                    if metadata.target.is_some() {
                        // UDP Keep for an unknown session: End + discard,
                        // like Go's unknown-ID handling.
                        write_end(&writer, &shutdown, metadata.session_id, false).await?;
                        let _ = read_packet(&mut reader).await?;
                        continue;
                    }
                    let sender = children
                        .get(&metadata.session_id)
                        .and_then(|entry| entry.payload_tx.clone());
                    if sender.is_none() {
                        write_end(&writer, &shutdown, metadata.session_id, false).await?;
                    }
                    forward_payload(&mut reader, sender).await?;
                }
                SessionStatus::End => {
                    abort_child(&mut children, &writer, metadata.session_id).await;
                    if metadata.option & OPTION_DATA != 0 {
                        StreamPayload::read_from(&mut reader)
                            .await?
                            .discard()
                            .await?;
                    }
                }
                SessionStatus::KeepAlive => {
                    if metadata.option & OPTION_DATA != 0 {
                        StreamPayload::read_from(&mut reader)
                            .await?
                            .discard()
                            .await?;
                    }
                }
            }
        }
    };
    // A response writer can fail while the parser is waiting inside metadata,
    // a DATA tail, or a child input offer. Supervise the entire read loop so
    // that failure interrupts all three waits and retains the physical cause.
    // The idle monitor also spans these waits; wire activity does not reset its
    // samples of logical children, including locally closed retained relays.
    let mut writes_finished = false;
    let result = tokio::select! {
        biased;
        Some(error) = failure_rx.recv() => Err(error),
        _ = idle_monitor.wait() => Ok(()),
        _ = &mut physical_writes => { writes_finished = true; failure_rx.recv().await.map_or(Ok(()), Err) },
        result = receive => result,
    };

    worker.closed.store(true, Ordering::Release);
    shutdown.cancel();
    if !writes_finished {
        physical_writes.await;
    }
    for child in children.values() {
        if let Some(flow) = &child.flow {
            flow.unbind(child.generation, false);
        }
    }
    drop(children);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    if let Err(error) = &result {
        crate::common::errors::log_info_inner(error, "failed to process multiplex frame");
    }
    result
}

/// Go handleStatusNew: a reverse New frame's source/local replace the
/// carrier inbound endpoints only when both are present.
fn apply_inbound_endpoints(session: &mut SessionContext, metadata: &FrameMetadata) {
    let Some(inbound) = &metadata.inbound else {
        return;
    };
    let (Some(source), Some(local)) = (&inbound.source, &inbound.local) else {
        return;
    };
    if let Some(source) = source.to_socket_addr() {
        session.source = Some(source);
    }
    if let Some(local) = local.to_socket_addr() {
        session.local = Some(local);
    }
}

#[cfg(test)]
pub(super) async fn read_metadata<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<FrameMetadata>> {
    FrameMetadata::read_from(reader, false).await
}

async fn read_metadata_reverse<R: AsyncRead + Unpin>(
    reader: &mut R,
    reverse: bool,
) -> Result<Option<FrameMetadata>> {
    FrameMetadata::read_from(reader, reverse).await
}

#[cfg(test)]
pub(super) async fn read_payload<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let length = reader.read_u16().await? as usize;
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// One whole UDP packet, Go `readPacket` with its `buf.Size` cap.
pub(super) async fn read_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let length = tokio::io::AsyncReadExt::read_u16(reader).await? as usize;
    if length > 8192 {
        return Err(Error::Protocol(format!("packet size too large: {length}")));
    }
    let mut payload = vec![0; length];
    tokio::io::AsyncReadExt::read_exact(reader, &mut payload).await?;
    Ok(payload)
}

pub(super) async fn forward_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut sender: Option<InputSender>,
) -> Result<()> {
    let mut payload = StreamPayload::read_from(reader).await?;
    while let Some(chunk) = payload.read_chunk().await? {
        if let Some(target) = &sender
            && target.send(chunk).await.is_err()
        {
            // A child can disappear between pieces. Consume the remainder of
            // this frame without offering it to another child or metadata read.
            sender = None;
        }
    }
    // Local completion owns its End through the response task. A failed input
    // offer only changes this frame into discard mode; it is not a second
    // terminal transition or a carrier admission failure.
    Ok(())
}

// The physical writer gates terminal identity too. An already-started frame
// completes before peer abort; a queued frame rechecks the child after acquiring
// the writer and cannot write bytes for an ID that has since been replaced.
async fn abort_child(
    children: &mut HashMap<u16, ChildEntry>,
    writer: &CarrierWriter,
    session_id: u16,
) {
    let _physical = writer.lock().await;
    if let Some(child) = children.remove(&session_id) {
        child.activity.release();
        // A local terminal already sealed the route's input. Preserve its
        // accepted bytes and relay lifetime, but suppress any queued output
        // for this retired ID. A live peer abort cancels the whole child.
        if let Some(flow) = &child.flow {
            flow.unbind(child.generation, false);
        }
        if !child.input_closed.is_cancelled() {
            if let Some(payload_tx) = &child.payload_tx {
                payload_tx.interrupt();
            }
            child.shutdown.cancel();
        }
        child.response_shutdown.cancel();
    }
}

pub(super) async fn write_child_frame(
    writer: &CarrierWriter,
    shutdown: &CancellationToken,
    carrier_shutdown: &CancellationToken,
    metadata: &FrameMetadata,
    payload: Option<&[u8]>,
) -> Result<bool> {
    let mut wire = Vec::new();
    metadata.write_to(&mut wire, false)?;
    if let Some(payload) = payload {
        write_payload(&mut wire, payload)?;
    }
    let mut writer = writer.lock().await;
    if shutdown.is_cancelled() || carrier_shutdown.is_cancelled() {
        return Ok(false);
    }
    let result = async {
        writer.write_all(&wire).await?;
        writer.flush().await
    }
    .await;
    if let Err(error) = result {
        carrier_shutdown.cancel();
        return Err(error.into());
    }
    Ok(true)
}

async fn write_end(
    writer: &CarrierWriter,
    carrier_shutdown: &CancellationToken,
    session_id: u16,
    failed: bool,
) -> Result<()> {
    let wire = super::writer::end_frame(session_id, failed);
    let mut writer = writer.lock().await;
    if carrier_shutdown.is_cancelled() {
        return Ok(());
    }
    let result = async {
        writer.write_all(&wire).await?;
        writer.flush().await
    }
    .await;
    if let Err(error) = result {
        carrier_shutdown.cancel();
        return Err(error.into());
    }
    Ok(())
}
