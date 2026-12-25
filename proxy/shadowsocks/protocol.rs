//! Shadowsocks AEAD framing compatible with Xray-core `proxy/shadowsocks`.
use crate::common::{
    errors::{Error, Result},
    net::{Address, BoxStream, Destination},
};
use rand::Rng;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const TAG: usize = 16;
const MAX_CHUNK: usize = 8192 - 2 - 2 * TAG;

pub use super::config::{Account, CipherType, derive_subkey, evp_bytes_to_key};

pub fn write_target_address_bytes(out: &mut Vec<u8>, dest: &Destination) -> Result<()> {
    match &dest.address {
        Address::Ipv4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(domain) => {
            if domain.len() > 255 {
                return Err(Error::Protocol("Domain too long".into()));
            }
            out.extend_from_slice(&[3, domain.len() as u8]);
            out.extend_from_slice(domain.as_bytes());
        }
        Address::Ipv6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&dest.port.to_be_bytes());
    Ok(())
}

pub fn parse_target_address(data: &[u8]) -> Result<(Destination, usize)> {
    if data.is_empty() {
        return Err(Error::Protocol("missing Shadowsocks address".into()));
    }
    let (address, used) = match data[0] & 0x0f {
        1 if data.len() >= 5 => (
            Address::Ipv4(Ipv4Addr::new(data[1], data[2], data[3], data[4])),
            5,
        ),
        3 if data.len() >= 2 && data.len() >= 2 + data[1] as usize => {
            let n = data[1] as usize;
            let domain = String::from_utf8(data[2..2 + n].to_vec())
                .map_err(|_| Error::Protocol("invalid Shadowsocks domain".into()))?;
            (Address::Domain(domain), 2 + n)
        }
        4 if data.len() >= 17 => (
            Address::Ipv6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[1..17]).unwrap())),
            17,
        ),
        _ => {
            return Err(Error::Protocol(
                "unsupported or truncated Shadowsocks address".into(),
            ));
        }
    };
    if data.len() < used + 2 {
        return Err(Error::Protocol("missing Shadowsocks port".into()));
    }
    Ok((
        Destination::tcp(address, u16::from_be_bytes([data[used], data[used + 1]])),
        used + 2,
    ))
}

pub async fn read_target_address<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Destination> {
    let mut head = [0; 2];
    reader.read_exact(&mut head[..1]).await?;
    let remaining = match head[0] & 15 {
        1 => 6,
        3 => {
            reader.read_exact(&mut head[1..2]).await?;
            head[1] as usize + 2
        }
        4 => 18,
        _ => {
            return Err(Error::Protocol(
                "unsupported Shadowsocks address type".into(),
            ));
        }
    };
    let mut bytes = vec![head[0]];
    if head[0] & 15 == 3 {
        bytes.push(head[1]);
    }
    let mut tail = vec![0; remaining];
    reader.read_exact(&mut tail).await?;
    bytes.extend_from_slice(&tail);
    Ok(parse_target_address(&bytes)?.0)
}
pub async fn write_target_address<W: AsyncWrite + Unpin>(
    writer: &mut W,
    dest: &Destination,
) -> Result<()> {
    let mut bytes = Vec::new();
    write_target_address_bytes(&mut bytes, dest)?;
    writer.write_all(&bytes).await?;
    Ok(())
}

fn next_nonce(nonce: &mut [u8; 24], len: usize) -> [u8; 24] {
    for byte in &mut nonce[..len] {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
    *nonce
}

/// Stream prefix reader used to preserve bytes read while identifying a user.
pub struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: BoxStream,
}
impl PrefixedStream {
    pub fn new(prefix: Vec<u8>, inner: BoxStream) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}
impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let n = (self.prefix.len() - self.offset).min(buf.remaining());
            buf.put_slice(&self.prefix[self.offset..self.offset + n]);
            self.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn random_salt(account: &Account) -> Vec<u8> {
    let mut salt = vec![0; account.key_len()];
    rand::rng().fill_bytes(&mut salt);
    salt
}
pub fn make_udp_packet(
    account: &Account,
    destination: Destination,
    payload: Vec<u8>,
) -> Result<Vec<u8>> {
    let salt = random_salt(account);
    let key = account.subkey(&salt)?;
    let cipher = account.cached_cipher(&key)?;
    let mut packet = Vec::with_capacity(salt.len() + payload.len() + 32);
    packet.extend_from_slice(&salt);
    let start = packet.len();
    write_target_address_bytes(&mut packet, &destination)?;
    packet.extend_from_slice(&payload);
    cipher.seal_tail(&[0u8; 24][..account.cipher.nonce_len()], &mut packet, start)?;
    Ok(packet)
}
pub fn parse_udp_packet(account: &Account, packet: &[u8]) -> Result<(Destination, Vec<u8>)> {
    let n = account.key_len();
    if packet.len() < n + TAG {
        return Err(Error::Protocol("short Shadowsocks UDP packet".into()));
    }
    let key = account.subkey(&packet[..n])?;
    let cipher = account.cached_cipher(&key)?;
    let mut plain = packet[n..].to_vec();
    let plain_len = cipher.open_in_place(&[0u8; 24][..account.cipher.nonce_len()], &mut plain)?;
    plain.truncate(plain_len);
    let (mut dest, used) = parse_target_address(&plain)?;
    dest.network = crate::common::net::Network::Udp;
    plain.drain(..used);
    Ok((dest, plain))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowsocksUdpPacket {
    pub destination: Destination,
    pub payload: Vec<u8>,
}
impl ShadowsocksUdpPacket {
    pub fn new(destination: Destination, payload: Vec<u8>) -> Self {
        Self {
            destination,
            payload,
        }
    }
    pub fn encode_with_account(&self, account: &Account) -> Result<Vec<u8>> {
        make_udp_packet(account, self.destination.clone(), self.payload.clone())
    }
    pub fn decode_with_account(bytes: &[u8], account: &Account) -> Result<Self> {
        let (destination, payload) = parse_udp_packet(account, bytes)?;
        Ok(Self {
            destination,
            payload,
        })
    }
    pub async fn encode<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        write_target_address(writer, &self.destination).await?;
        writer.write_all(&self.payload).await?;
        writer.flush().await?;
        Ok(())
    }
    pub async fn decode<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let destination = read_target_address(reader).await?;
        let mut payload = Vec::new();
        reader.read_to_end(&mut payload).await?;
        Ok(Self {
            destination,
            payload,
        })
    }
}

/// AEAD byte stream. Partial frames live in this object across Pending and
/// cancellation; dropping it releases the carrier without background tasks.
pub struct AeadStream {
    inner: BoxStream,
    account: Account,
    rx_cipher: Option<super::config::CachedCipher>,
    rx_nonce: [u8; 24],
    nonce_len: usize,
    rx_wire: Vec<u8>,
    rx_filled: usize,
    rx_stage: ReadStage,
    rx_plain: Vec<u8>,
    rx_offset: usize,
    tx_cipher: super::config::CachedCipher,
    tx_nonce: [u8; 24],
    tx_wire: Vec<u8>,
    tx_offset: usize,
    failed: bool,
    tx_active: bool,
    read_waker: Option<std::task::Waker>,
    write_waker: Option<std::task::Waker>,
}
#[derive(Clone, Copy)]
enum ReadStage {
    Salt,
    Length,
    Payload,
    Done,
}

impl AeadStream {
    pub fn new(inner: BoxStream, account: Account) -> Result<Self> {
        let salt = random_salt(&account);
        let tx_key = account.subkey(&salt)?;
        let tx_cipher = account.cached_cipher(&tx_key)?;
        let nonce_len = account.cipher.nonce_len();
        let salt_len = account.key_len();
        Ok(Self {
            inner,
            account,
            rx_cipher: None,
            rx_nonce: [0xff; 24],
            nonce_len,
            rx_wire: vec![0; salt_len],
            rx_filled: 0,
            rx_stage: ReadStage::Salt,
            rx_plain: Vec::new(),
            rx_offset: 0,
            tx_cipher,
            tx_nonce: [0xff; 24],
            tx_wire: salt,
            tx_offset: 0,
            failed: false,
            tx_active: false,
            read_waker: None,
            write_waker: None,
        })
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_offset < self.tx_wire.len() {
            let n = std::task::ready!(
                self.inner
                    .as_mut()
                    .poll_write(cx, &self.tx_wire[self.tx_offset..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.tx_offset += n;
        }
        self.tx_wire.clear();
        self.tx_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_read_frame(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // The peer can wait for our request before producing any response.
        if self.tx_active {
            std::task::ready!(self.poll_drain(cx))?;
            std::task::ready!(self.inner.as_mut().poll_flush(cx))?;
            // Read may finish a write that was pending in the other half.
            if let Some(waker) = self.write_waker.take() {
                waker.wake();
            }
        }
        loop {
            if self.rx_offset < self.rx_plain.len() {
                let n = (self.rx_plain.len() - self.rx_offset).min(out.remaining());
                out.put_slice(&self.rx_plain[self.rx_offset..self.rx_offset + n]);
                self.rx_offset += n;
                return Poll::Ready(Ok(()));
            }
            if matches!(self.rx_stage, ReadStage::Done) {
                return Poll::Ready(Ok(()));
            }
            while self.rx_filled < self.rx_wire.len() {
                let mut buffer = ReadBuf::new(&mut self.rx_wire[self.rx_filled..]);
                std::task::ready!(self.inner.as_mut().poll_read(cx, &mut buffer))?;
                let n = buffer.filled().len();
                if n == 0 {
                    if self.rx_filled == 0
                        && matches!(self.rx_stage, ReadStage::Salt | ReadStage::Length)
                    {
                        self.rx_stage = ReadStage::Done;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated Shadowsocks frame",
                    )));
                }
                self.rx_filled += n;
            }
            let next = match self.rx_stage {
                ReadStage::Salt => {
                    let key = self.account.subkey(&self.rx_wire).map_err(invalid_data)?;
                    self.rx_cipher = Some(self.account.cached_cipher(&key).map_err(invalid_data)?);
                    self.rx_stage = ReadStage::Length;
                    2 + TAG
                }
                ReadStage::Length => {
                    let nonce_len = self.nonce_len;
                    let nonce = next_nonce(&mut self.rx_nonce, nonce_len);
                    let mut wire = std::mem::take(&mut self.rx_wire);
                    let opened = self
                        .rx_cipher
                        .as_ref()
                        .unwrap()
                        .open_in_place(&nonce[..nonce_len], &mut wire);
                    self.rx_wire = wire;
                    opened.map_err(invalid_data)?;
                    let size = u16::from_be_bytes([self.rx_wire[0], self.rx_wire[1]]) as usize;
                    // Xray's AuthenticationReader treats the empty chunk as EOF.
                    if size == 0 {
                        self.rx_stage = ReadStage::Done;
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_stage = ReadStage::Payload;
                    size + TAG
                }
                ReadStage::Payload => {
                    let nonce_len = self.nonce_len;
                    let nonce = next_nonce(&mut self.rx_nonce, nonce_len);
                    let mut wire = std::mem::take(&mut self.rx_wire);
                    let opened = self
                        .rx_cipher
                        .as_ref()
                        .unwrap()
                        .open_in_place(&nonce[..nonce_len], &mut wire);
                    self.rx_wire = wire;
                    let plain_len = opened.map_err(invalid_data)?;
                    self.rx_wire.truncate(plain_len);
                    // Swap buffers: decrypted wire becomes rx_plain, the
                    // old plain capacity is reused as the next rx_wire.
                    std::mem::swap(&mut self.rx_plain, &mut self.rx_wire);
                    self.rx_offset = 0;
                    self.rx_stage = ReadStage::Length;
                    2 + TAG
                }
                ReadStage::Done => unreachable!(),
            };
            self.rx_wire.resize(next, 0);
            self.rx_filled = 0;
        }
    }
}
fn invalid_data(error: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
impl AsyncRead for AeadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.read_waker = Some(cx.waker().clone());
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let result = self.poll_read_frame(cx, out);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
            if let Some(waker) = self.write_waker.take() {
                waker.wake();
            }
        }
        result
    }
}
impl AsyncWrite for AeadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_waker = Some(cx.waker().clone());
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(self.poll_drain(cx))?;
        self.tx_active = true;
        let n = data.len().min(MAX_CHUNK);
        let nonce_len = self.nonce_len;
        self.tx_wire.reserve(2 + TAG + n + TAG);
        let length_start = self.tx_wire.len();
        self.tx_wire.extend_from_slice(&(n as u16).to_be_bytes());
        let length_nonce = next_nonce(&mut self.tx_nonce, nonce_len);
        let mut wire = std::mem::take(&mut self.tx_wire);
        let sealed = self
            .tx_cipher
            .seal_tail(&length_nonce[..nonce_len], &mut wire, length_start);
        self.tx_wire = wire;
        sealed.map_err(invalid_data)?;
        let body_start = self.tx_wire.len();
        self.tx_wire.extend_from_slice(&data[..n]);
        let body_nonce = next_nonce(&mut self.tx_nonce, nonce_len);
        let mut wire = std::mem::take(&mut self.tx_wire);
        let sealed = self
            .tx_cipher
            .seal_tail(&body_nonce[..nonce_len], &mut wire, body_start);
        self.tx_wire = wire;
        sealed.map_err(invalid_data)?;
        // A concurrent read can already be waiting for the peer's response.
        // Wake it to drain this buffered record even when no next write occurs.
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_waker = Some(cx.waker().clone());
        std::task::ready!(self.poll_drain(cx))?;
        self.inner.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_waker = Some(cx.waker().clone());
        std::task::ready!(self.poll_drain(cx))?;
        self.inner.as_mut().poll_shutdown(cx)
    }
}
