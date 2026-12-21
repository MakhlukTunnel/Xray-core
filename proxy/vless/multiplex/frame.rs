use crate::common::errors::{Error, Result};
use crate::common::net::{Address, Destination, Network};
use crate::common::session::Inbound;
use tokio::io::AsyncReadExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionStatus {
    New = 0x01,
    Keep = 0x02,
    End = 0x03,
    KeepAlive = 0x04,
}

impl SessionStatus {
    fn from_u8(value: u8) -> Result<Self> {
        match value {
            0x01 => Ok(Self::New),
            0x02 => Ok(Self::Keep),
            0x03 => Ok(Self::End),
            0x04 => Ok(Self::KeepAlive),
            _ => Err(Error::Protocol(format!(
                "invalid VLESS multiplex session status: {value}"
            ))),
        }
    }
}

pub const OPTION_DATA: u8 = 0x01;
pub const OPTION_ERROR: u8 = 0x02;

const TARGET_NETWORK_TCP: u8 = 0x01;
const TARGET_NETWORK_UDP: u8 = 0x02;
const MAX_METADATA_SIZE: usize = 512;

#[derive(Debug, Clone)]
pub struct FrameMetadata {
    pub target: Option<Destination>,
    pub session_id: u16,
    pub option: u8,
    pub session_status: SessionStatus,
    pub global_id: [u8; 8],
    pub inbound: Option<Inbound>,
}

impl FrameMetadata {
    pub fn new(session_id: u16, session_status: SessionStatus) -> Self {
        Self {
            target: None,
            session_id,
            option: 0,
            session_status,
            global_id: [0; 8],
            inbound: None,
        }
    }

    /// Encodes one length-prefixed VLESS multiplex metadata block.
    /// `packet` selects the per-packet UDP destination and XUDP GlobalID fields.
    pub fn write_to(&self, output: &mut Vec<u8>, packet: bool) -> Result<()> {
        let length_offset = output.len();
        output.extend_from_slice(&[0, 0]);
        let metadata_offset = output.len();
        output.extend_from_slice(&self.session_id.to_be_bytes());
        output.push(self.session_status as u8);
        output.push(self.option);

        if self.session_status == SessionStatus::New {
            let target = self.target.as_ref().ok_or_else(|| {
                Error::Protocol("new VLESS multiplex frame is missing target".into())
            })?;
            write_network_and_destination(output, target)?;
            if let Some(inbound) = &self.inbound {
                for endpoint in [&inbound.source, &inbound.local] {
                    let Some(endpoint) = endpoint else {
                        break;
                    };
                    write_network_and_destination(output, endpoint)?;
                }
            } else if packet {
                output.extend_from_slice(&self.global_id);
            }
        } else if packet {
            let target = self.target.as_ref().ok_or_else(|| {
                Error::Protocol("UDP VLESS multiplex frame is missing target".into())
            })?;
            write_network_and_destination(output, target)?;
        }

        let metadata_length = output.len() - metadata_offset;
        if metadata_length > u16::MAX as usize {
            output.truncate(length_offset);
            return Err(Error::BufferOverflow);
        }
        output[length_offset..length_offset + 2]
            .copy_from_slice(&(metadata_length as u16).to_be_bytes());
        Ok(())
    }

    /// Reads one length-prefixed metadata block from a carrier.
    /// EOF before the next prefix is returned as `None`; EOF after any prefix
    /// byte remains an I/O error, matching the baseline's frame-boundary rule.
    pub async fn read_from<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
        read_source_and_local: bool,
    ) -> Result<Option<Self>> {
        let mut length = [0u8; 2];
        if reader.read(&mut length[..1]).await? == 0 {
            return Ok(None);
        }
        reader.read_exact(&mut length[1..]).await?;
        let metadata_length = u16::from_be_bytes(length) as usize;
        if metadata_length > MAX_METADATA_SIZE {
            return Err(Error::Protocol(format!(
                "VLESS multiplex metadata too large: {metadata_length}"
            )));
        }
        let mut wire = vec![0u8; 2 + metadata_length];
        wire[..2].copy_from_slice(&length);
        reader.read_exact(&mut wire[2..]).await?;
        Self::unmarshal(&wire, read_source_and_local).map(|(metadata, _)| Some(metadata))
    }

    /// Decodes one length-prefixed metadata block and returns its wire length.
    /// Bytes after that block remain available for the following payload.
    pub fn unmarshal(bytes: &[u8], read_source_and_local: bool) -> Result<(Self, usize)> {
        let length_bytes: [u8; 2] = bytes
            .get(..2)
            .and_then(|head| head.try_into().ok())
            .ok_or_else(|| Error::Protocol("truncated VLESS multiplex length".into()))?;
        let metadata_length = u16::from_be_bytes(length_bytes) as usize;
        if metadata_length > MAX_METADATA_SIZE {
            return Err(Error::Protocol(format!(
                "VLESS multiplex metadata too large: {metadata_length}"
            )));
        }
        let wire_length = 2 + metadata_length;
        let mut metadata = bytes
            .get(2..wire_length)
            .ok_or_else(|| Error::Protocol("truncated VLESS multiplex metadata".into()))?;
        if metadata.len() < 4 {
            return Err(Error::Protocol(format!(
                "insufficient VLESS multiplex metadata: {}",
                metadata.len()
            )));
        }

        let session_id = u16::from_be_bytes([metadata[0], metadata[1]]);
        let session_status = SessionStatus::from_u8(metadata[2])?;
        let option = metadata[3];
        metadata = &metadata[4..];
        let mut frame = Self {
            target: None,
            session_id,
            option,
            session_status,
            global_id: [0; 8],
            inbound: None,
        };

        let has_packet_destination =
            session_status == SessionStatus::Keep && metadata.first() == Some(&TARGET_NETWORK_UDP);
        if session_status == SessionStatus::New || has_packet_destination {
            let (target, consumed) = read_network_and_destination(metadata)?;
            frame.target = Some(target);
            metadata = &metadata[consumed..];
        }

        if session_status == SessionStatus::New && read_source_and_local {
            let mut inbound = Inbound::default();
            for endpoint in [&mut inbound.source, &mut inbound.local] {
                if metadata.is_empty() || metadata[0] == 0 {
                    break;
                }
                let (destination, consumed) = read_network_and_destination(metadata)?;
                *endpoint = Some(destination);
                metadata = &metadata[consumed..];
            }
            frame.inbound = Some(inbound);
        } else if session_status == SessionStatus::New
            && option & OPTION_DATA != 0
            && frame
                .target
                .as_ref()
                .is_some_and(|target| target.network == Network::Udp)
            && metadata.len() >= frame.global_id.len()
        {
            frame.global_id.copy_from_slice(&metadata[..8]);
        }

        Ok((frame, wire_length))
    }
}

fn write_network_and_destination(output: &mut Vec<u8>, destination: &Destination) -> Result<()> {
    if matches!(&destination.address, Address::Domain(domain) if domain.len() > u8::MAX as usize) {
        return Err(Error::Protocol(
            "VLESS multiplex domain name exceeds 255 bytes".into(),
        ));
    }
    match destination.network {
        Network::Tcp => output.push(TARGET_NETWORK_TCP),
        Network::Udp => output.push(TARGET_NETWORK_UDP),
    }
    crate::common::xudp::write_address_port(output, &destination.address, destination.port);
    Ok(())
}

/// Appends the 16-bit payload length and payload used after VLESS multiplex
/// metadata when the DATA option is set.
pub fn write_payload(output: &mut Vec<u8>, payload: &[u8]) -> Result<()> {
    let length = u16::try_from(payload.len()).map_err(|_| Error::BufferOverflow)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(payload);
    Ok(())
}

/// Reads one length-prefixed payload and returns its bytes and wire length.
pub fn read_payload(bytes: &[u8]) -> Result<(&[u8], usize)> {
    let length_bytes: [u8; 2] = bytes
        .get(..2)
        .and_then(|head| head.try_into().ok())
        .ok_or_else(|| Error::Protocol("truncated VLESS multiplex payload length".into()))?;
    let length = u16::from_be_bytes(length_bytes) as usize;
    let wire_length = 2 + length;
    let payload = bytes
        .get(2..wire_length)
        .ok_or_else(|| Error::Protocol("truncated VLESS multiplex payload".into()))?;
    Ok((payload, wire_length))
}

fn read_network_and_destination(bytes: &[u8]) -> Result<(Destination, usize)> {
    let network = match bytes.first() {
        Some(&TARGET_NETWORK_TCP) => Network::Tcp,
        Some(&TARGET_NETWORK_UDP) => Network::Udp,
        Some(value) => {
            return Err(Error::Protocol(format!(
                "unknown VLESS multiplex target network: {value}"
            )));
        }
        None => {
            return Err(Error::Protocol(
                "missing VLESS multiplex target network".into(),
            ));
        }
    };
    let (address, port, address_length) = crate::common::xudp::read_address_port(&bytes[1..])?;
    Ok((
        Destination {
            network,
            address,
            port,
        },
        1 + address_length,
    ))
}
