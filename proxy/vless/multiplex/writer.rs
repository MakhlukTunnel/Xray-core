use super::frame::{FrameMetadata, OPTION_DATA, OPTION_ERROR, SessionStatus, write_payload};
use crate::common::errors::Result;
use crate::common::net::{Destination, Network};
use crate::common::session::Inbound;
use std::collections::VecDeque;

/// One DATA payload offered to a session writer. Stream payloads are split
/// into 8 KiB frames; packet payloads keep their destination and stay whole,
/// mirroring the `buf.Buffer.UDP` marker in Go.
#[derive(Debug, Clone)]
pub(super) struct Offer {
    pub(super) destination: Option<Destination>,
    pub(super) payload: Vec<u8>,
    pub(super) offset: usize,
}

impl Offer {
    pub(super) fn stream(payload: Vec<u8>) -> Self {
        Self {
            destination: None,
            payload,
            offset: 0,
        }
    }

    pub(super) fn packet(destination: Destination, payload: Vec<u8>) -> Self {
        Self {
            destination: Some(destination),
            payload,
            offset: 0,
        }
    }
}

/// Per-session frame encoder, the counterpart of Go `Session.encodeBatch`.
/// The first batch carries `New` with the target (and the XUDP GlobalID for
/// packet sessions); later batches carry `Keep`, with a per-packet
/// destination for UDP. At most four frames are encoded per batch and any
/// remainder stays in the caller's queue.
pub(super) struct SessionWriter {
    session_id: u16,
    target: Destination,
    global_id: [u8; 8],
    inbound: Option<Inbound>,
    force_stream: bool,
    first: bool,
}

impl SessionWriter {
    pub(super) fn new(session_id: u16, target: Destination) -> Self {
        Self {
            session_id,
            target,
            global_id: [0; 8],
            inbound: None,
            force_stream: false,
            first: true,
        }
    }

    pub(super) fn with_global_id(mut self, global_id: [u8; 8]) -> Self {
        self.global_id = global_id;
        self
    }

    /// Reverse sessions announce the external inbound endpoints instead of
    /// an XUDP GlobalID, Go `Session.inbound` on a reverse mux carrier.
    pub(super) fn with_inbound(mut self, inbound: Option<Inbound>) -> Self {
        self.inbound = inbound;
        self
    }

    /// The reverse control session targets UDP `reverse:0` but its plain
    /// buffers encode as stream chunks, like Go buffers without a UDP marker.
    pub(super) fn force_stream(mut self) -> Self {
        self.force_stream = true;
        self
    }

    /// Server-side sessions never announce: the peer already sent `New`, so
    /// every response batch is `Keep` (with per-packet destinations for UDP).
    pub(super) fn announced(mut self) -> Self {
        self.first = false;
        self
    }

    pub(super) fn is_first(&self) -> bool {
        self.first
    }

    /// Encodes up to four frames from `offers`, consuming what it encodes.
    /// An empty offer queue still produces the initial `New` frame (metadata
    /// only) while the session is unannounced, like Go; afterwards it
    /// produces nothing.
    pub(super) fn encode_batch(&mut self, offers: &mut VecDeque<Offer>) -> Result<Vec<u8>> {
        let stream = self.force_stream || self.target.network != Network::Udp;
        if stream {
            // Go releases empty stream buffers instead of framing them.
            offers.retain(|offer| offer.offset < offer.payload.len());
        }
        let mut wire = Vec::with_capacity(8 * 1024 + 64);
        for _ in 0..4 {
            if !self.first && offers.is_empty() {
                break;
            }
            let mut metadata = FrameMetadata::new(
                self.session_id,
                if self.first {
                    SessionStatus::New
                } else {
                    SessionStatus::Keep
                },
            );
            let packet = !stream;
            if self.first {
                metadata.target = Some(self.target.clone());
                metadata.global_id = self.global_id;
                metadata.inbound = self.inbound.clone();
            }
            if offers.is_empty() {
                // Metadata-only announcement.
                self.first = false;
                metadata.write_to(&mut wire, packet)?;
                return Ok(wire);
            }
            metadata.option = OPTION_DATA;
            self.first = false;
            if stream {
                // Encode directly from offer slices into wire: no
                // intermediate chunk Vec, no drain memmove.
                let mut chunk_len = 0usize;
                for offer in offers.iter() {
                    if chunk_len >= 8 * 1024 {
                        break;
                    }
                    chunk_len += (8 * 1024 - chunk_len).min(offer.payload.len() - offer.offset);
                }
                metadata.write_to(&mut wire, packet)?;
                wire.extend_from_slice(&(chunk_len as u16).to_be_bytes());
                let mut remaining = chunk_len;
                while remaining > 0 {
                    let offer = offers.front_mut().expect("chunk_len from offers");
                    let take = remaining.min(offer.payload.len() - offer.offset);
                    wire.extend_from_slice(&offer.payload[offer.offset..offer.offset + take]);
                    offer.offset += take;
                    remaining -= take;
                    if offer.offset >= offer.payload.len() {
                        offers.pop_front();
                    }
                }
            } else {
                let offer = offers.pop_front().expect("checked non-empty");
                if !self.first {
                    // Keep frames carry the per-packet destination; the New
                    // frame already announced the session target.
                    metadata.target = offer.destination;
                }
                metadata.write_to(&mut wire, packet)?;
                write_payload(&mut wire, &offer.payload[offer.offset..])?;
            }
        }
        Ok(wire)
    }
}

/// The terminal frame for a session, Go `endFrame`. `failed` sets the error
/// option so the peer can distinguish abort from a clean close.
pub(super) fn end_frame(session_id: u16, failed: bool) -> Vec<u8> {
    let mut metadata = FrameMetadata::new(session_id, SessionStatus::End);
    if failed {
        metadata.option = OPTION_ERROR;
    }
    let mut wire = Vec::new();
    metadata
        .write_to(&mut wire, false)
        .expect("End frame metadata always encodes");
    wire
}
