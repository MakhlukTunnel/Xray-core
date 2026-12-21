//! Linux TUN over a file descriptor, following
//! `proxy/tun/tun_fd.go` in official Xray-core: packet read/write,
//! optional virtio_net_hdr (IFF_VNET_HDR) and GSO segment writes.

#![cfg(target_os = "linux")]

use nix::sys::uio::{readv, writev};
use std::fs::File;
use std::io::{self, Read};
use std::io::{IoSlice, IoSliceMut};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::RwLock;

/// Size of the virtio_net_hdr in front of every packet.
pub const VNET_SIZE: usize = 10;
const PACKET_ROOM: usize = 16;
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;

pub struct FdTun {
    file: File,
    vnet: usize,
    closed: RwLock<bool>,
}

impl FdTun {
    /// Takes ownership of a non-blocking TUN fd. `vnet` is the
    /// virtio_net_hdr size, zero if the TUN has none.
    pub fn new(fd: OwnedFd, vnet: usize) -> Self {
        Self {
            file: File::from(fd),
            vnet,
            closed: RwLock::new(false),
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    pub fn segments(&self) -> bool {
        self.vnet != 0
    }

    /// Reads one packet into `b`, stripping the virtio_net_hdr.
    pub fn read_packet<'a>(&self, b: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let n = (&self.file).read(b)?;
        let start = self.vnet.min(n);
        Ok(&mut b[start..n])
    }

    /// Reads one packet scattered over `parts`; returns its size.
    pub fn read_parts(&self, parts: &mut [&mut [u8]]) -> io::Result<usize> {
        let mut header = [0u8; PACKET_ROOM];
        let mut iovecs: Vec<IoSliceMut<'_>> = Vec::with_capacity(parts.len() + 1);
        iovecs.push(IoSliceMut::new(&mut header[..self.vnet]));
        for p in parts.iter_mut() {
            iovecs.push(IoSliceMut::new(p));
        }
        loop {
            match readv(&self.file, &mut iovecs) {
                Ok(n) => return Ok(n.saturating_sub(self.vnet)),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
    }

    pub fn write_packet(&self, header: &[u8], payload: &[u8]) -> io::Result<()> {
        let vnet = [0u8; PACKET_ROOM];
        self.writev(&[&vnet[..self.vnet], header, payload])
    }

    /// Writes a TCP segment whose payload is in `payload`, to be
    /// sent on with at most `mss` bytes in one (GSO). Its checksum
    /// is that of the pseudo-header only, not inverted.
    pub fn write_segment(&self, header: &[u8], payload: &[&[u8]], mss: usize) -> io::Result<()> {
        let mut b = [0u8; PACKET_ROOM + super::packet::IPV6_HEADER_SIZE + 60];
        let (ip, gso) = if header[0] >> 4 == 6 {
            (super::packet::IPV6_HEADER_SIZE, VIRTIO_NET_HDR_GSO_TCPV6)
        } else {
            (super::packet::IPV4_HEADER_SIZE, VIRTIO_NET_HDR_GSO_TCPV4)
        };
        let size: usize = payload.iter().map(|p| p.len()).sum();
        b[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        if size > mss {
            b[1] = gso;
            b[4..6].copy_from_slice(&(mss as u16).to_ne_bytes());
        }
        b[2..4].copy_from_slice(&(header.len() as u16).to_ne_bytes());
        b[6..8].copy_from_slice(&(ip as u16).to_ne_bytes());
        b[8..10].copy_from_slice(&16u16.to_ne_bytes());
        b[self.vnet..self.vnet + header.len()].copy_from_slice(header);
        let mut parts: Vec<&[u8]> = vec![&b[..self.vnet + header.len()]];
        parts.extend_from_slice(payload);
        self.writev(&parts)
    }

    fn writev(&self, parts: &[&[u8]]) -> io::Result<()> {
        let guard = self.closed.read().unwrap();
        if *guard {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let iovecs: Vec<IoSlice<'_>> = parts.iter().map(|p| IoSlice::new(p)).collect();
        loop {
            match writev(&self.file, &iovecs) {
                Ok(_) => return Ok(()),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
    }

    pub fn close(&self) {
        *self.closed.write().unwrap() = true;
    }
}

impl AsRawFd for FdTun {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

/// Async packet device over a TUN fd handed over via
/// `xray.tun.fd`/`XRAY_TUN_FD` (Go `openFromEnv` on Linux).
/// tokio's blocking-pool file keeps one packet per read/write.
pub struct FdTunDevice {
    inner: tokio::fs::File,
}

impl FdTunDevice {
    pub fn from_env() -> Option<io::Result<Self>> {
        let raw = std::env::var("xray.tun.fd")
            .or_else(|_| std::env::var("XRAY_TUN_FD"))
            .ok()?;
        Some((|| {
            let fd: RawFd = raw
                .trim()
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid xray.tun.fd"))?;
            if fd < 3 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid xray.tun.fd: file descriptor must be >= 3",
                ));
            }
            // dup via /proc/self/fd so closing the device does not
            // close the caller's fd
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!("/proc/self/fd/{fd}"))?;
            Ok(Self {
                inner: tokio::fs::File::from_std(file),
            })
        })())
    }
}

impl tokio::io::AsyncRead for FdTunDevice {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for FdTunDevice {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
