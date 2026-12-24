use super::connection::{ResponseReader, open_link};
use super::frame::{FrameMetadata, OPTION_DATA, SessionStatus};
use super::reader::StreamPayload;
use super::writer::{Offer, SessionWriter, end_frame};
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, Destination};
use crate::common::uuid::Uuid;
use crate::proxy::vless::encoding::RequestHeader;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

const STREAM_CHUNK_SIZE: usize = 8 * 1024;
const CHILD_PIPE_CAPACITY: usize = 64 * 1024;

/// Opens one TCP child on a VLESS multiplex carrier. The physical carrier is
/// already established by the protocol transport (TCP/TLS/WebSocket/etc.);
/// this function performs only the VLESS Mux handshake and child framing.
pub async fn open(physical: BoxStream, user_id: Uuid, target: Destination) -> Result<BoxStream> {
    if target.network != crate::common::net::Network::Tcp {
        return Err(Error::Unsupported(
            "VLESS multiplex client currently supports TCP children only".into(),
        ));
    }
    let physical = establish_carrier(physical, user_id, None).await?;

    let (physical_reader, physical_writer) = tokio::io::split(physical);
    let physical_writer = Arc::new(Mutex::new(physical_writer));
    let mut encoder = SessionWriter::new(1, target);
    let mut offers = VecDeque::new();
    let wire = encoder.encode_batch(&mut offers)?;
    write_wire(&physical_writer, &wire).await?;

    let (child, carrier_child) = tokio::io::duplex(CHILD_PIPE_CAPACITY);
    tokio::spawn(run_child(
        carrier_child,
        physical_reader,
        physical_writer,
        encoder,
    ));
    let (child_reader, child_writer) = tokio::io::split(child);
    let link = open_link(
        child_writer,
        CancellationToken::new(),
        None,
        move || async move { Ok::<_, Error>(child_reader) },
    )?;
    Ok(Box::pin(link))
}

/// Sends the VLESS Mux request on an established transport. Response decoding
/// stays on the read path: Go buffers its response header until a child replies,
/// so waiting for that header here would prevent the first New frame being sent.
pub(crate) async fn establish_carrier(
    physical: BoxStream,
    user_id: Uuid,
    flow: Option<&str>,
) -> Result<BoxStream> {
    establish_native_carrier(
        physical,
        user_id,
        flow,
        crate::common::protocol::RequestCommand::Mux,
    )
    .await
}

/// Sends the VLESS Rvs request on an established transport; the returned
/// stream carries reverse multiplex frames in both directions.
pub async fn establish_reverse_carrier(
    physical: BoxStream,
    user_id: Uuid,
    flow: Option<&str>,
) -> Result<BoxStream> {
    establish_native_carrier(
        physical,
        user_id,
        flow,
        crate::common::protocol::RequestCommand::Rvs,
    )
    .await
}

async fn establish_native_carrier(
    mut physical: BoxStream,
    user_id: Uuid,
    flow: Option<&str>,
    command: crate::common::protocol::RequestCommand,
) -> Result<BoxStream> {
    let mut request = RequestHeader::new(
        user_id,
        command,
        Destination::tcp(
            crate::common::net::Address::Domain("v1.mux.cool".into()),
            666,
        ),
    );
    if let Some(flow) = flow {
        request.addons = crate::proxy::vless::encoding::Addons::new(
            flow.strip_suffix("-udp443").unwrap_or(flow).to_string(),
        );
    }
    request.encode(&mut physical).await?;
    let physical: BoxStream = Box::pin(crate::proxy::vless::outbound::VlessStream::new(physical));

    Ok(
        if matches!(
            flow,
            Some(crate::proxy::vless::flow::FLOW_VISION)
                | Some(crate::proxy::vless::flow::FLOW_VISION_UDP443)
        ) {
            Box::pin(crate::proxy::vless::flow::VisionStream::new(
                physical,
                crate::proxy::vless::flow::VisionContext::new(user_id.into_bytes().to_vec(), true),
                false,
            ))
        } else {
            physical
        },
    )
}

async fn run_child(
    child: tokio::io::DuplexStream,
    physical_reader: tokio::io::ReadHalf<BoxStream>,
    physical_writer: Arc<Mutex<tokio::io::WriteHalf<BoxStream>>>,
    mut encoder: SessionWriter,
) -> Result<()> {
    // The response side opens lazily on first read, like Go OpenLink: the
    // carrier request is already on the wire and the peer may wait for the
    // first child frame before answering.
    let interrupt = CancellationToken::new();
    let mut physical_reader = ResponseReader::new(
        move || async move { Ok::<_, Error>(physical_reader) },
        interrupt.clone(),
    );
    let (mut child_reader, mut child_writer) = tokio::io::split(child);
    // Keep receive state independent of upload readiness. A metadata prefix or
    // payload read cannot be canceled and restarted after an upload wins select.
    let send = async {
        let mut buffer = vec![0u8; STREAM_CHUNK_SIZE];
        loop {
            let length = child_reader.read(&mut buffer).await?;
            if length == 0 {
                write_wire(&physical_writer, &end_frame(1, false)).await?;
                return Ok::<(), Error>(());
            }
            let mut offers = VecDeque::from([Offer::stream(buffer[..length].to_vec())]);
            while !offers.is_empty() {
                let wire = encoder.encode_batch(&mut offers)?;
                write_wire(&physical_writer, &wire).await?;
            }
        }
    };
    let receive = async {
        loop {
            let Some(frame) = FrameMetadata::read_from(&mut physical_reader, false).await? else {
                let _ = child_writer.shutdown().await;
                return Ok::<(), Error>(());
            };
            let terminal = frame.session_status == SessionStatus::End && frame.session_id == 1;
            if terminal {
                let _ = child_writer.shutdown().await;
            }
            if frame.option & OPTION_DATA != 0 {
                let mut payload = StreamPayload::read_from(&mut physical_reader).await?;
                while let Some(chunk) = payload.read_chunk().await? {
                    if frame.session_status == SessionStatus::Keep && frame.session_id == 1 {
                        child_writer.write_all(&chunk).await?;
                    }
                }
            }
            if terminal {
                return Ok(());
            }
        }
    };
    tokio::pin!(send, receive);
    tokio::select! {
        result = &mut receive => result,
        result = &mut send => result,
    }
}

async fn write_wire(
    writer: &Arc<Mutex<tokio::io::WriteHalf<BoxStream>>>,
    wire: &[u8],
) -> Result<()> {
    let mut writer = writer.lock().await;
    writer.write_all(wire).await?;
    writer.flush().await?;
    Ok(())
}
