use crate::common::errors::{Error, Result};
use crate::common::net::{Address, Destination, Network};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const SOCKS5_VERSION: u8 = 0x05;
pub const SOCKS4_VERSION: u8 = 0x04;

pub const CMD_TCP_CONNECT: u8 = 0x01;
pub const CMD_TCP_BIND: u8 = 0x02;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const CMD_TOR_RESOLVE: u8 = 0xF0;
pub const CMD_TOR_RESOLVE_PTR: u8 = 0xF1;

pub const AUTH_NO_AUTH: u8 = 0x00;
pub const AUTH_PASSWORD: u8 = 0x02;
pub const AUTH_NO_MATCH: u8 = 0xFF;

pub const STATUS_SUCCESS: u8 = 0x00;
pub const STATUS_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const STATUS_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;
pub const STATUS_GENERAL_FAILURE: u8 = 0x01;

pub struct SocksProtocol;

/// Read a SOCKS5 username/password message. The primary Go implementation
/// consumes but does not validate the subnegotiation version byte.
pub async fn read_username_password<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut header = [0; 2];
    stream.read_exact(&mut header).await?;
    let mut username = vec![0; header[1] as usize];
    stream.read_exact(&mut username).await?;
    let password_length = stream.read_u8().await? as usize;
    let mut password = vec![0; password_length];
    stream.read_exact(&mut password).await?;
    Ok((username, password))
}

pub(super) async fn read_address_port<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(Address, u16)> {
    let address_type = stream.read_u8().await?;
    let address = match address_type {
        1 => {
            let mut ip = [0; 4];
            stream.read_exact(&mut ip).await?;
            Address::Ipv4(std::net::Ipv4Addr::from(ip))
        }
        3 => {
            let n = stream.read_u8().await? as usize;
            let mut name = vec![0; n];
            stream.read_exact(&mut name).await?;
            parse_socks_domain(&name)?
        }
        4 => {
            let mut ip = [0; 16];
            stream.read_exact(&mut ip).await?;
            Address::ip(std::net::IpAddr::V6(ip.into()))
        }
        _ => {
            // Xray's address parser returns an error before writing a SOCKS reply.
            return Err(Error::Protocol("Unsupported SOCKS address type".into()));
        }
    };
    let port = stream.read_u16().await?;
    Ok((address, port))
}

pub(super) fn parse_socks_domain(bytes: &[u8]) -> Result<Address> {
    let domain = std::str::from_utf8(bytes)
        .map_err(|_| Error::Protocol("SOCKS domain is not UTF-8".into()))?;
    let Some(first) = bytes.first().copied() else {
        // The Go parser indexes this byte before validating an empty domain.
        // Reject it cleanly instead of allowing malformed input to panic.
        return Err(Error::Protocol("SOCKS domain is empty".into()));
    };

    if (first == b'[' || first.is_ascii_digit())
        && let Some(address) = parse_go_ip_address(domain)
    {
        return Ok(address);
    }

    if !bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_'))
    {
        return Err(Error::Protocol("Invalid SOCKS domain name".into()));
    }
    Ok(Address::Domain(domain.to_owned()))
}

fn parse_go_ip_address(value: &str) -> Option<Address> {
    // Xray's ParseAddress removes a complete bracket pair before trimming.
    let mut candidate = value;
    if let Some(unbracketed) = candidate
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
    {
        candidate = unbracketed;
    }
    let first_is_alphanumeric = candidate
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric());
    let last_is_alphanumeric = candidate
        .as_bytes()
        .last()
        .is_some_and(|byte| byte.is_ascii_alphanumeric());
    if !first_is_alphanumeric || !last_is_alphanumeric {
        candidate = candidate.trim();
    }
    candidate.parse::<std::net::IpAddr>().ok().map(Address::ip)
}

impl SocksProtocol {
    pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        target: &Destination,
    ) -> Result<()> {
        Self::client_handshake_with_auth(stream, target, None).await
    }

    pub async fn client_handshake_with_auth<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        target: &Destination,
        account: Option<(&str, &str)>,
    ) -> Result<()> {
        Self::client_request(stream, Some(target), account).await?;
        Ok(())
    }

    pub(super) async fn udp_associate<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        account: Option<(&str, &str)>,
        server: &Address,
    ) -> Result<Destination> {
        let (mut address, port) = Self::client_request(stream, None, account).await?;
        if address.to_ip().is_some_and(|ip| ip.is_unspecified()) {
            address = server.clone();
        }
        Ok(Destination::udp(address, port))
    }

    // UDP ASSOCIATE declares no client address. CONNECT carries the destination.
    async fn client_request<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        target: Option<&Destination>,
        account: Option<(&str, &str)>,
    ) -> Result<(Address, u16)> {
        let auth_method = if account.is_some() {
            AUTH_PASSWORD
        } else {
            AUTH_NO_AUTH
        };
        stream
            .write_all(&[SOCKS5_VERSION, 0x01, auth_method])
            .await?;
        stream.flush().await?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != SOCKS5_VERSION || resp[1] != auth_method {
            return Err(Error::Protocol(format!(
                "SOCKS5 auth negotiation failed: {:?}",
                resp
            )));
        }
        if let Some((username, password)) = account {
            let username = username.as_bytes();
            let password = password.as_bytes();
            let username_len = u8::try_from(username.len())
                .map_err(|_| Error::Protocol("SOCKS5 username exceeds 255 bytes".into()))?;
            let password_len = u8::try_from(password.len())
                .map_err(|_| Error::Protocol("SOCKS5 password exceeds 255 bytes".into()))?;
            stream.write_all(&[0x01, username_len]).await?;
            stream.write_all(username).await?;
            stream.write_all(&[password_len]).await?;
            stream.write_all(password).await?;
            stream.flush().await?;
            let mut auth_response = [0u8; 2];
            stream.read_exact(&mut auth_response).await?;
            if auth_response[1] != 0x00 {
                return Err(Error::Protocol(format!(
                    "SOCKS5 server rejected credentials: {}",
                    auth_response[1]
                )));
            }
        }
        let req = if let Some(target) = target {
            let mut request = vec![SOCKS5_VERSION, CMD_TCP_CONNECT, 0];
            Self::append_address_port(&mut request, target)?;
            request
        } else {
            vec![SOCKS5_VERSION, CMD_UDP_ASSOCIATE, 0, 1, 0, 0, 0, 0, 0, 0]
        };
        stream.write_all(&req).await?;
        stream.flush().await?;
        let mut reply_hdr = [0u8; 3];
        stream.read_exact(&mut reply_hdr).await?;
        // ClientHandshake checks only REP after method negotiation.
        if reply_hdr[1] != STATUS_SUCCESS {
            return Err(Error::Protocol(format!(
                "SOCKS5 server replied error status: 0x{:02X}",
                reply_hdr[1]
            )));
        }
        read_address_port(stream).await
    }

    /// Decode the RFC 1928 UDP relay envelope. Fragmentation is rejected,
    /// matching Xray-core's UDP reader.
    pub fn decode_udp_packet(packet: &[u8]) -> Result<(Destination, Vec<u8>)> {
        if packet.len() < 5 {
            return Err(Error::Protocol("SOCKS5 UDP packet is too short".into()));
        }
        // Xray skips the two reserved octets and checks only FRAG.
        if packet[2] != 0 {
            return Err(Error::Unsupported(
                "SOCKS5 UDP fragmentation is unsupported".into(),
            ));
        }
        let (address, offset) = match packet[3] {
            0x01 => {
                if packet.len() < 10 {
                    return Err(Error::Protocol(
                        "SOCKS5 UDP IPv4 header is truncated".into(),
                    ));
                }
                (
                    Address::Ipv4(std::net::Ipv4Addr::new(
                        packet[4], packet[5], packet[6], packet[7],
                    )),
                    8,
                )
            }
            0x03 => {
                if packet.len() < 5 {
                    return Err(Error::Protocol(
                        "SOCKS5 UDP domain header is truncated".into(),
                    ));
                }
                let length = packet[4] as usize;
                if length == 0 || packet.len() < 5 + length + 2 {
                    return Err(Error::Protocol("SOCKS5 UDP domain is truncated".into()));
                }
                (parse_socks_domain(&packet[5..5 + length])?, 5 + length)
            }
            0x04 => {
                if packet.len() < 22 {
                    return Err(Error::Protocol(
                        "SOCKS5 UDP IPv6 header is truncated".into(),
                    ));
                }
                let ip = <[u8; 16]>::try_from(&packet[4..20]).unwrap();
                (Address::ip(std::net::IpAddr::V6(ip.into())), 20)
            }
            _ => {
                return Err(Error::Unsupported(
                    "SOCKS5 UDP address type is unsupported".into(),
                ));
            }
        };
        if packet.len() < offset + 2 {
            return Err(Error::Protocol("SOCKS5 UDP port is truncated".into()));
        }
        let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        Ok((
            Destination {
                network: Network::Udp,
                address,
                port,
            },
            packet[offset + 2..].to_vec(),
        ))
    }

    pub fn encode_udp_packet(destination: &Destination, payload: &[u8]) -> Result<Vec<u8>> {
        if destination.network != Network::Udp || destination.port == 0 {
            return Err(Error::Config(
                "SOCKS5 UDP reply requires a UDP destination".into(),
            ));
        }
        let mut packet = vec![0, 0, 0];
        Self::append_address_port(&mut packet, destination)?;
        if payload.len() > crate::common::buf::buffer::DEFAULT_BUFFER_SIZE - packet.len() {
            // EncodeUDPPacket clears the entire reply when the body cannot fit.
            return Ok(Vec::new());
        }
        packet.extend_from_slice(payload);
        Ok(packet)
    }

    fn append_address_port(packet: &mut Vec<u8>, destination: &Destination) -> Result<()> {
        match &destination.address {
            Address::Ipv4(ip) => {
                packet.push(0x01);
                packet.extend_from_slice(&ip.octets());
            }
            Address::Ipv6(ip) => {
                packet.push(0x04);
                packet.extend_from_slice(&ip.octets());
            }
            Address::Domain(domain) => {
                let len = u8::try_from(domain.len())
                    .map_err(|_| Error::Protocol("SOCKS5 domain is too long".into()))?;
                if len == 0 {
                    return Err(Error::Protocol("SOCKS5 domain is empty".into()));
                }
                packet.push(0x03);
                packet.push(len);
                packet.extend_from_slice(domain.as_bytes());
            }
        }
        packet.extend_from_slice(&destination.port.to_be_bytes());
        Ok(())
    }
}
