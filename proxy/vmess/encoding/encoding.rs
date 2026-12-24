use crate::common::crypto::md5::{Digest, Md5};
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, Destination};
use crate::common::protocol::RequestCommand;
use crate::common::uuid::Uuid;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VMESS_VERSION: u8 = 1;
const COMMAND_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

pub fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for &b in bytes {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}
pub fn generate_chacha20_key(seed16: &[u8; 16]) -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut h = Md5::new();
    h.update(seed16);
    let first = h.finalize();
    key[..16].copy_from_slice(&first);
    let mut h = Md5::new();
    h.update(first);
    let second = h.finalize();
    key[16..].copy_from_slice(&second);
    key
}
pub(crate) fn command_key(id: &Uuid) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(id.as_bytes());
    h.update(COMMAND_KEY_SUFFIX);
    h.finalize()
}

#[derive(Debug, Clone)]
pub struct RequestHeader {
    pub version: u8,
    pub user_id: Uuid,
    pub request_body_iv: [u8; 16],
    pub request_body_key: [u8; 16],
    pub response_header_byte: u8,
    pub command: RequestCommand,
    pub destination: Destination,
    /// VMess option byte. Xray AES/ChaCha streams use chunk masking and padding.
    pub option: u8,
    /// VMess security nibble (3 = AES-128-GCM, 4 = ChaCha20-Poly1305).
    pub security: u8,
}
impl RequestHeader {
    pub fn new(user_id: Uuid, command: RequestCommand, destination: Destination) -> Self {
        use rand::Rng;
        let mut rng = rand::rng();
        let mut iv = [0u8; 16];
        let mut key = [0u8; 16];
        rng.fill_bytes(&mut iv);
        rng.fill_bytes(&mut key);
        Self {
            version: VMESS_VERSION,
            user_id,
            request_body_iv: iv,
            request_body_key: key,
            response_header_byte: rand::random(),
            command,
            destination,
            option: 0x0d,
            security: 3,
        }
    }

    /// Legacy plaintext header retained for deterministic format tests. Runtime
    /// VMess uses `encode_secure`, which is the Xray AEAD header.
    pub async fn encode<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(self.user_id.as_bytes());
        buf.push(self.version);
        buf.extend_from_slice(&self.request_body_iv);
        buf.extend_from_slice(&self.request_body_key);
        let cmd = command_byte(self.command);
        buf.extend_from_slice(&[
            self.response_header_byte,
            self.option,
            self.security,
            0,
            cmd,
        ]);
        buf.extend_from_slice(&self.destination.port.to_be_bytes());
        append_address(&mut buf, &self.destination.address)?;
        buf.extend_from_slice(&fnv1a_32(&buf).to_be_bytes());
        writer.write_all(&buf).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Encode the authenticated VMess AEAD header used by Xray-core.
    pub async fn encode_secure<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        use rand::Rng;
        let mut plain = Vec::with_capacity(256);
        plain.push(VMESS_VERSION);
        plain.extend_from_slice(&self.request_body_iv);
        plain.extend_from_slice(&self.request_body_key);
        plain.push(self.response_header_byte);
        plain.push(self.option);
        let padding_len = (rand::random::<u8>() % 16) as usize;
        plain.push((padding_len as u8) << 4 | (self.security & 0x0f));
        plain.extend_from_slice(&[0, command_byte(self.command)]);
        if self.command != RequestCommand::Mux {
            plain.extend_from_slice(&self.destination.port.to_be_bytes());
            append_address(&mut plain, &self.destination.address)?;
        }
        let mut padding = vec![0u8; padding_len];
        rand::rng().fill_bytes(&mut padding);
        plain.extend_from_slice(&padding);
        plain.extend_from_slice(&fnv1a_32(&plain).to_be_bytes());
        let key = command_key(&self.user_id);
        let wire = crate::proxy::vmess::aead::encrypt::seal_header(&key, &plain)?;
        writer.write_all(&wire).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Decode the legacy plaintext form (used only by old unit fixtures).
    pub async fn decode<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 57];
        reader.read_exact(&mut hdr).await?;
        let user_id = Uuid::from_bytes(hdr[..16].try_into().unwrap());
        if hdr[16] != VMESS_VERSION {
            return Err(Error::Protocol(format!(
                "Unsupported VMess version: {}",
                hdr[16]
            )));
        }
        let request_body_iv = hdr[17..33].try_into().unwrap();
        let request_body_key = hdr[33..49].try_into().unwrap();
        let command = parse_command(hdr[53])?;
        let port = u16::from_be_bytes([hdr[54], hdr[55]]);
        let address = parse_address_type(reader, hdr[56]).await?;
        Ok(Self {
            version: hdr[16],
            user_id,
            request_body_iv,
            request_body_key,
            response_header_byte: hdr[49],
            command,
            destination: if command == RequestCommand::Udp {
                Destination::udp(address, port)
            } else {
                Destination::tcp(address, port)
            },
            option: hdr[50],
            security: hdr[51],
        })
    }

    /// Decode an Xray AEAD header using the configured UUID candidates.
    pub async fn decode_secure<R: AsyncRead + Unpin>(
        reader: &mut R,
        users: &[Uuid],
    ) -> Result<Self> {
        let mut auth_id = [0u8; 16];
        reader.read_exact(&mut auth_id).await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| Error::Protocol(e.to_string()))?
            .as_secs();
        let mut matched = None;
        for user in users {
            let key = command_key(user);
            if crate::proxy::vmess::aead::authid::AuthIdGenerator::new(&key).matches(
                &auth_id,
                now,
                crate::proxy::vmess::aead::authid::AUTH_TIME_TOLERANCE,
            ) {
                matched = Some((*user, key));
                break;
            }
        }
        let (user_id, key) =
            matched.ok_or_else(|| Error::AuthFailed("VMess AuthID rejected".into()))?;
        let plain = crate::proxy::vmess::aead::encrypt::open_header(&key, &auth_id, reader).await?;
        parse_secure_plain(user_id, &plain)
    }
}

fn command_byte(command: RequestCommand) -> u8 {
    match command {
        RequestCommand::Tcp => 1,
        RequestCommand::Udp => 2,
        RequestCommand::Mux => 3,
        _ => 1,
    }
}
fn parse_command(value: u8) -> Result<RequestCommand> {
    match value {
        1 => Ok(RequestCommand::Tcp),
        2 => Ok(RequestCommand::Udp),
        3 => Ok(RequestCommand::Mux),
        v => Err(Error::Protocol(format!("Invalid VMess command: {v}"))),
    }
}
fn append_address(out: &mut Vec<u8>, address: &Address) -> Result<()> {
    match address {
        Address::Ipv4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(domain) => {
            if domain.is_empty() || domain.len() > 255 {
                return Err(Error::Protocol("Invalid VMess domain".into()));
            }
            out.push(2);
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
        Address::Ipv6(ip) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
    }
    Ok(())
}
async fn parse_address_type<R: AsyncRead + Unpin>(reader: &mut R, ty: u8) -> Result<Address> {
    match ty {
        1 => {
            let mut ip = [0; 4];
            reader.read_exact(&mut ip).await?;
            Ok(Address::Ipv4(ip.into()))
        }
        2 => {
            let len = reader.read_u8().await? as usize;
            let mut d = vec![0; len];
            reader.read_exact(&mut d).await?;
            Ok(Address::Domain(
                String::from_utf8(d).map_err(|e| Error::Protocol(e.to_string()))?,
            ))
        }
        3 => {
            let mut ip = [0; 16];
            reader.read_exact(&mut ip).await?;
            Ok(Address::Ipv6(ip.into()))
        }
        v => Err(Error::Protocol(format!("Invalid VMess address type: {v}"))),
    }
}
fn parse_secure_plain(user_id: Uuid, plain: &[u8]) -> Result<RequestHeader> {
    if plain.len() < 42
        || fnv1a_32(&plain[..plain.len() - 4])
            != u32::from_be_bytes(plain[plain.len() - 4..].try_into().unwrap())
    {
        return Err(Error::Protocol("VMess header checksum mismatch".into()));
    }
    if plain[0] != VMESS_VERSION {
        return Err(Error::Protocol("Unsupported VMess version".into()));
    }
    let request_body_iv = plain[1..17].try_into().unwrap();
    let request_body_key = plain[17..33].try_into().unwrap();
    let response_header_byte = plain[33];
    let option = plain[34];
    let security_byte = plain[35];
    let security = security_byte & 0x0f;
    let padding = (security_byte >> 4) as usize;
    if security != 3 && security != 4 {
        return Err(Error::Protocol("Unsupported VMess security".into()));
    }
    let command = parse_command(plain[37])?;
    let mut cursor = 38;
    let destination;
    if command == RequestCommand::Mux {
        destination = Destination::tcp(Address::Domain(String::new()), 0);
    } else {
        if plain.len() < cursor + 3 {
            return Err(Error::Protocol("Truncated VMess address".into()));
        }
        let port = u16::from_be_bytes([plain[cursor], plain[cursor + 1]]);
        cursor += 2;
        let ty = plain[cursor];
        cursor += 1;
        let (address, next) = match ty {
            1 => {
                if plain.len() < cursor + 4 {
                    return Err(Error::Protocol("Truncated IPv4".into()));
                }
                (
                    Address::Ipv4(std::net::Ipv4Addr::from(
                        <[u8; 4]>::try_from(&plain[cursor..cursor + 4]).unwrap(),
                    )),
                    cursor + 4,
                )
            }
            2 => {
                if plain.len() < cursor + 1 {
                    return Err(Error::Protocol("Truncated domain".into()));
                }
                let n = plain[cursor] as usize;
                cursor += 1;
                if plain.len() < cursor + n {
                    return Err(Error::Protocol("Truncated domain".into()));
                }
                (
                    Address::Domain(
                        String::from_utf8(plain[cursor..cursor + n].to_vec())
                            .map_err(|e| Error::Protocol(e.to_string()))?,
                    ),
                    cursor + n,
                )
            }
            3 => {
                if plain.len() < cursor + 16 {
                    return Err(Error::Protocol("Truncated IPv6".into()));
                }
                (
                    Address::Ipv6(std::net::Ipv6Addr::from(
                        <[u8; 16]>::try_from(&plain[cursor..cursor + 16]).unwrap(),
                    )),
                    cursor + 16,
                )
            }
            _ => return Err(Error::Protocol("Invalid VMess address type".into())),
        };
        cursor = next;
        destination = if command == RequestCommand::Udp {
            Destination::udp(address, port)
        } else {
            Destination::tcp(address, port)
        };
    }
    let checksum_start = plain.len() - 4;
    if checksum_start < cursor + padding {
        return Err(Error::Protocol("Invalid VMess padding".into()));
    }
    Ok(RequestHeader {
        version: VMESS_VERSION,
        user_id,
        request_body_iv,
        request_body_key,
        response_header_byte,
        command,
        destination,
        option,
        security,
    })
}

#[derive(Debug, Clone, Default)]
pub struct ResponseHeader {
    pub response_header_byte: u8,
    pub command: Option<RequestCommand>,
}
impl ResponseHeader {
    pub fn new(response_header_byte: u8) -> Self {
        Self {
            response_header_byte,
            command: None,
        }
    }
    pub async fn encode<W: AsyncWrite + Unpin>(&self, w: &mut W) -> Result<()> {
        w.write_all(&[self.response_header_byte, 0, 0, 0]).await?;
        w.flush().await?;
        Ok(())
    }
    pub async fn decode<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let b = r.read_u8().await?;
        let _ = r.read_u8().await?;
        let _ = r.read_u8().await?;
        let n = r.read_u8().await?;
        if n > 0 {
            let mut d = vec![0; n as usize];
            r.read_exact(&mut d).await?;
        }
        Ok(Self {
            response_header_byte: b,
            command: None,
        })
    }
}
