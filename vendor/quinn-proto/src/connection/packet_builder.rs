use bytes::Bytes;
use rand::RngExt;
use tracing::{debug, trace, trace_span};

use super::{Connection, SentFrames, spaces::SentPacket};
use crate::{
    ConnectionId, Instant, TransportError, TransportErrorCode,
    connection::ConnectionSide,
    frame::{self, Close, FrameStruct},
    packet::{FIXED_BIT, Header, InitialHeader, LongType, PacketNumber, PartialEncode, SpaceId},
};

pub(super) struct PacketBuilder {
    pub(super) datagram_start: usize,
    pub(super) space: SpaceId,
    pub(super) partial_encode: PartialEncode,
    pub(super) ack_eliciting: bool,
    pub(super) exact_number: u64,
    pub(super) short_header: bool,
    /// Smallest absolute position in the associated buffer that must be occupied by this packet's
    /// frames
    pub(super) min_size: usize,
    /// Largest absolute position in the associated buffer that may be occupied by this packet's
    /// frames
    pub(super) max_size: usize,
    pub(super) tag_len: usize,
    pub(super) _span: tracing::span::EnteredSpan,
}

impl PacketBuilder {
    /// Write a new packet header to `buffer` and determine the packet's properties
    ///
    /// Marks the connection drained and returns `None` if the confidentiality limit would be
    /// violated, or an Initial token leaves insufficient space for frames.
    pub(super) fn new(
        now: Instant,
        space_id: SpaceId,
        dst_cid: ConnectionId,
        buffer: &mut Vec<u8>,
        buffer_capacity: usize,
        datagram_start: usize,
        ack_eliciting: bool,
        conn: &mut Connection,
    ) -> Option<Self> {
        let version = conn.version;
        // Initiate key update if we're approaching the confidentiality limit
        let sent_with_keys = conn.spaces[space_id].sent_with_keys;
        if space_id == SpaceId::Data {
            if sent_with_keys >= conn.key_phase_size {
                debug!("routine key update due to phase exhaustion");
                conn.force_key_update();
            }
        } else {
            let confidentiality_limit = conn.spaces[space_id]
                .crypto
                .as_ref()
                .map_or_else(
                    || &conn.zero_rtt_crypto.as_ref().unwrap().packet,
                    |keys| &keys.packet.local,
                )
                .confidentiality_limit();
            if sent_with_keys.saturating_add(1) == confidentiality_limit {
                // We still have time to attempt a graceful close
                conn.close_inner(
                    now,
                    Close::Connection(frame::ConnectionClose {
                        error_code: TransportErrorCode::AEAD_LIMIT_REACHED,
                        frame_type: None,
                        reason: Bytes::from_static(b"confidentiality limit reached"),
                    }),
                )
            } else if sent_with_keys > confidentiality_limit {
                // Confidentiality limited violated and there's nothing we can do
                conn.kill(
                    TransportError::AEAD_LIMIT_REACHED("confidentiality limit reached").into(),
                );
                return None;
            }
        }

        let space = &mut conn.spaces[space_id];
        let exact_number = match space_id {
            SpaceId::Data => conn.packet_number_filter.allocate(&mut conn.rng, space),
            _ => space.get_tx_number(),
        };

        let span = trace_span!("send", space = ?space_id, pn = exact_number).entered();

        let number = PacketNumber::new(exact_number, space.largest_acked_packet.unwrap_or(0));
        let header = match space_id {
            SpaceId::Data if space.crypto.is_some() => Header::Short {
                dst_cid,
                number,
                spin: if conn.spin_enabled {
                    conn.spin
                } else {
                    conn.rng.random()
                },
                key_phase: conn.key_phase,
            },
            SpaceId::Data => Header::Long {
                ty: LongType::ZeroRtt,
                src_cid: conn.handshake_cid,
                dst_cid,
                number,
                version,
            },
            SpaceId::Handshake => Header::Long {
                ty: LongType::Handshake,
                src_cid: conn.handshake_cid,
                dst_cid,
                number,
                version,
            },
            SpaceId::Initial => Header::Initial(InitialHeader {
                src_cid: conn.handshake_cid,
                dst_cid,
                token: match &conn.side {
                    ConnectionSide::Client { token, .. } => token.clone(),
                    ConnectionSide::Server { .. } => Bytes::new(),
                },
                number,
                version,
            }),
        };
        let partial_encode = header.encode(buffer);
        if conn.peer_params.grease_quic_bit && conn.rng.random() {
            buffer[partial_encode.start] ^= FIXED_BIT;
        }

        let (sample_size, tag_len) = if let Some(ref crypto) = space.crypto {
            (
                crypto.header.local.sample_size(),
                crypto.packet.local.tag_len(),
            )
        } else if space_id == SpaceId::Data {
            let zero_rtt = conn.zero_rtt_crypto.as_ref().unwrap();
            (zero_rtt.header.sample_size(), zero_rtt.packet.tag_len())
        } else {
            unreachable!();
        };

        // Each packet must be large enough for header protection sampling, i.e. the combined
        // lengths of the encoded packet number and protected payload must be at least 4 bytes
        // longer than the sample required for header protection. Further, each packet should be at
        // least tag_len + 6 bytes larger than the destination CID on incoming packets so that the
        // peer may send stateless resets that are indistinguishable from regular traffic.

        // pn_len + payload_len + tag_len >= sample_size + 4
        // payload_len >= sample_size + 4 - pn_len - tag_len
        let min_size = Ord::max(
            buffer.len() + (sample_size + 4).saturating_sub(number.len() + tag_len),
            partial_encode.start + dst_cid.len() + 6,
        );
        let max_size = buffer_capacity.saturating_sub(tag_len);
        // A peer-provided Initial token can consume the space needed after the header.
        // Leave room for both a CONNECTION_CLOSE and a CRYPTO frame with data. The
        // CRYPTO writer uses a strict `< max_size` check, hence the extra byte;
        // CONNECTION_CLOSE can exactly fill the available space.
        let required_frame_space = Ord::max(
            frame::Crypto::SIZE_BOUND + 1,
            frame::ConnectionClose::SIZE_BOUND,
        );
        if space_id == SpaceId::Initial
            && (max_size < min_size || max_size.saturating_sub(buffer.len()) < required_frame_space)
        {
            buffer.truncate(partial_encode.start);
            // Both Retry and cached address validation tokens originate from the peer.
            conn.kill(
                TransportError::PROTOCOL_VIOLATION(
                    "Initial token leaves insufficient packet space",
                )
                .into(),
            );
            return None;
        }
        debug_assert!(max_size >= min_size);

        Some(Self {
            datagram_start,
            space: space_id,
            partial_encode,
            exact_number,
            short_header: header.is_short(),
            min_size,
            max_size,
            tag_len,
            ack_eliciting,
            _span: span,
        })
    }

    /// Append the minimum amount of padding to the packet such that, after encryption, the
    /// enclosing datagram will occupy at least `min_size` bytes
    pub(super) fn pad_to(&mut self, min_size: u16) {
        // The datagram might already have a larger minimum size than the caller is requesting, if
        // e.g. we're coalescing packets and have populated more than `min_size` bytes with packets
        // already.
        self.min_size = Ord::max(
            self.min_size,
            self.datagram_start + (min_size as usize) - self.tag_len,
        );
    }

    pub(super) fn finish_and_track(
        self,
        now: Instant,
        conn: &mut Connection,
        sent: Option<SentFrames>,
        buffer: &mut Vec<u8>,
    ) {
        let ack_eliciting = self.ack_eliciting;
        let exact_number = self.exact_number;
        let space_id = self.space;
        let (size, padded) = self.finish(conn, now, buffer);
        let sent = match sent {
            Some(sent) => sent,
            None => return,
        };

        let size = match padded || ack_eliciting {
            true => size as u16,
            false => 0,
        };

        let packet = SentPacket {
            path_generation: conn.path.generation(),
            largest_acked: sent.largest_acked,
            time_sent: now,
            size,
            ack_eliciting,
            retransmits: sent.retransmits,
            stream_frames: sent.stream_frames,
        };

        conn.path
            .sent(exact_number, packet, &mut conn.spaces[space_id]);
        conn.stats.path.sent_packets += 1;
        conn.reset_keep_alive(now);
        if size != 0 {
            if ack_eliciting {
                conn.spaces[space_id].time_of_last_ack_eliciting_packet = Some(now);
                if conn.permit_idle_reset {
                    conn.reset_idle_timeout(now, space_id);
                }
                conn.permit_idle_reset = false;
            }
            conn.set_loss_detection_timer(now);
            conn.path.pacing.on_transmit(size);
        }
    }

    /// Encrypt packet, returning the length of the packet and whether padding was added
    pub(super) fn finish(
        self,
        conn: &mut Connection,
        now: Instant,
        buffer: &mut Vec<u8>,
    ) -> (usize, bool) {
        let pad = buffer.len() < self.min_size;
        if pad {
            trace!("PADDING * {}", self.min_size - buffer.len());
            buffer.resize(self.min_size, 0);
        }

        // xray-rs local patch (increment 235): ChromeParrot
        // chaos protection on client Initial packets carrying
        // CRYPTO + padding, mirroring Go packet_packer_chaos:
        // CRYPTO shredded into multiple frames, 2-10 PINGs,
        // padding split into runs, all shuffled; an ACK frame,
        // if present, stays first. Total size preserved.
        if self.space == SpaceId::Initial && conn.config.chrome_parrot && conn.side.is_client() {
            chaos_protect(
                buffer,
                self.partial_encode.start + self.partial_encode.header_len,
                &mut conn.rng,
            );
        }

        let space = &conn.spaces[self.space];
        let (header_crypto, packet_crypto) = if let Some(ref crypto) = space.crypto {
            (&*crypto.header.local, &*crypto.packet.local)
        } else if self.space == SpaceId::Data {
            let zero_rtt = conn.zero_rtt_crypto.as_ref().unwrap();
            (&*zero_rtt.header, &*zero_rtt.packet)
        } else {
            unreachable!("tried to send {:?} packet without keys", self.space);
        };

        debug_assert_eq!(
            packet_crypto.tag_len(),
            self.tag_len,
            "Mismatching crypto tag len"
        );

        buffer.resize(buffer.len() + packet_crypto.tag_len(), 0);
        let encode_start = self.partial_encode.start;
        let packet_buf = &mut buffer[encode_start..];
        self.partial_encode.finish(
            packet_buf,
            header_crypto,
            Some((self.exact_number, packet_crypto)),
        );

        let len = buffer.len() - encode_start;
        conn.config.qlog_sink.emit_packet_sent(
            self.exact_number,
            len,
            self.space,
            self.space == SpaceId::Data && conn.spaces[SpaceId::Data].crypto.is_none(),
            now,
            conn.orig_rem_cid,
        );

        (len, pad)
    }
}

/// xray-rs local patch (increment 235): see call site.
fn chaos_protect(buffer: &mut Vec<u8>, frames_start: usize, rng: &mut impl rand::Rng) {
    use rand::seq::SliceRandom as _;
    fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
        let first = *buf.get(*pos)?;
        let len = 1usize << (first >> 6);
        if *pos + len > buf.len() {
            return None;
        }
        let mut value = u64::from(first & 0x3f);
        for i in 1..len {
            value = (value << 8) | u64::from(buf[*pos + i]);
        }
        *pos += len;
        Some(value)
    }
    fn write_varint(out: &mut Vec<u8>, value: u64) {
        // Minimal encoding, like Go quicvarint.
        if value < 64 {
            out.push(value as u8);
        } else if value < 16384 {
            out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
        } else if value < (1 << 30) {
            out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
        } else {
            out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
        }
    }
    fn varint_len(value: u64) -> usize {
        if value < 64 {
            1
        } else if value < 16384 {
            2
        } else if value < (1 << 30) {
            4
        } else {
            8
        }
    }

    let frames = &buffer[frames_start..];
    // Parse: optional ACK first, then CRYPTO frames, then padding.
    let mut pos = 0usize;
    let mut ack: Vec<u8> = Vec::new();
    let mut crypto: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut padding = 0usize;
    while pos < frames.len() {
        match frames[pos] {
            0x00 => {
                padding += 1;
                pos += 1;
            }
            0x01 => {
                // PING already present: leave packet untouched.
                return;
            }
            0x02 | 0x03 => {
                if !crypto.is_empty() || !ack.is_empty() {
                    return;
                }
                let start = pos;
                pos += 1;
                let mut fields = 4;
                if frames[start] == 0x03 {
                    fields = 7;
                }
                for i in 0..fields {
                    let Some(v) = read_varint(frames, &mut pos) else {
                        return;
                    };
                    if i == 3 {
                        // ACK range count: that many pairs follow.
                        for _ in 0..v * 2 {
                            if read_varint(frames, &mut pos).is_none() {
                                return;
                            }
                        }
                    }
                }
                ack = frames[start..pos].to_vec();
            }
            0x06 => {
                pos += 1;
                let Some(offset) = read_varint(frames, &mut pos) else {
                    return;
                };
                let Some(len) = read_varint(frames, &mut pos) else {
                    return;
                };
                let len = len as usize;
                if pos + len > frames.len() {
                    return;
                }
                crypto.push((offset, frames[pos..pos + len].to_vec()));
                pos += len;
            }
            _ => return,
        }
    }
    if crypto.is_empty() || padding == 0 {
        return;
    }
    // Head/tail split is approximated by the shredding below:
    // when the hello spans packets the first packet already
    // carries a leading slice; shredding preserves offsets.
    let total_crypto: usize = crypto.iter().map(|(_, d)| d.len()).sum();
    // Budget: padding bytes pay for extra frame headers + PINGs.
    let pings = rng.random_range(2..=10usize);
    let mut budget = padding as i64 - pings as i64;
    if budget < 0 {
        return;
    }
    // Shred each CRYPTO frame: 2-10 split attempts overall,
    // random cut points, header cost from the budget.
    let mut pieces: Vec<(u64, Vec<u8>)> = crypto;
    let attempts = rng.random_range(2..=10usize);
    for _ in 0..attempts {
        // Pick a random piece (non-crypto slots waste attempts
        // in Go; approximate by sometimes skipping).
        if rng.random_bool(0.25) {
            continue;
        }
        let candidates: Vec<usize> = pieces
            .iter()
            .enumerate()
            .filter(|(_, (_, d))| d.len() > 1)
            .map(|(i, _)| i)
            .collect();
        if candidates.is_empty() {
            break;
        }
        let idx = candidates[rng.random_range(0..candidates.len())];
        let (offset, data) = pieces[idx].clone();
        let cut = rng.random_range(1..data.len());
        let header_cost =
            1 + varint_len(offset + cut as u64) + varint_len((data.len() - cut) as u64);
        // Original header may shrink; ignore the difference.
        if budget < header_cost as i64 {
            break;
        }
        budget -= header_cost as i64;
        pieces[idx] = (offset, data[..cut].to_vec());
        pieces.push((offset + cut as u64, data[cut..].to_vec()));
    }
    let _ = total_crypto;
    // Items: crypto pieces, PINGs, padding runs.
    enum Item {
        Crypto(u64, Vec<u8>),
        Ping,
        Padding(usize),
    }
    let mut items: Vec<Item> = pieces
        .into_iter()
        .map(|(o, d)| Item::Crypto(o, d))
        .collect();
    for _ in 0..pings {
        items.push(Item::Ping);
    }
    // Remaining budget is padding, split into runs: each run
    // takes a uniform random share of what is left.
    let mut remaining = budget as usize;
    let runs = rng.random_range(1..=8usize);
    for i in 0..runs {
        if remaining == 0 {
            break;
        }
        let take = if i + 1 == runs {
            remaining
        } else {
            rng.random_range(0..=remaining)
        };
        if take > 0 {
            items.push(Item::Padding(take));
            remaining -= take;
        }
    }
    if remaining > 0 {
        items.push(Item::Padding(remaining));
    }
    items.shuffle(rng);

    let mut out: Vec<u8> = Vec::with_capacity(buffer.len() - frames_start);
    out.extend_from_slice(&ack);
    for item in items {
        match item {
            Item::Crypto(offset, data) => {
                out.push(0x06);
                write_varint(&mut out, offset);
                write_varint(&mut out, data.len() as u64);
                out.extend_from_slice(&data);
            }
            Item::Ping => out.push(0x01),
            Item::Padding(n) => out.resize(out.len() + n, 0),
        }
    }
    // Header-cost accounting is approximate (original CRYPTO
    // length varints were reserved as 2 bytes); pad or trim
    // trailing padding to preserve the exact packet size.
    let target = buffer.len() - frames_start;
    if out.len() > target {
        return;
    }
    out.resize(target, 0);
    buffer[frames_start..].copy_from_slice(&out);
}
