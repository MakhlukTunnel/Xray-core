//! WireGuard outbound client (Go proxy/wireguard/client.go):
//! device over finalmask UDP + user-space IP stack. Kernel TUN is
//! not used; the netstack path is always taken (Go falls back to
//! the same netstack when noKernelTun or unsupported).

use super::config::DeviceConfig;
use super::device::Device;
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Network};
use crate::common::protocol::SessionContext;
use crate::features::outbound::OutboundHandler;
use crate::proxy::tun::ipstack::{IpStack, IpStackConfig, PacketDeviceHandle};
use crate::transport::internet::finalmask::{BoxMaskPacketConn, FinalMask, system_dial_udp};
use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

pub struct Client {
    tag: String,
    config: DeviceConfig,
    finalmask: Option<Arc<FinalMask>>,
    inner: tokio::sync::Mutex<Option<Arc<Inner>>>,
}

struct Inner {
    device: Arc<Device>,
    stack: Arc<IpStack>,
}

impl Client {
    pub fn new(tag: impl Into<String>, config: DeviceConfig) -> Self {
        Self {
            tag: tag.into(),
            config,
            finalmask: None,
            inner: tokio::sync::Mutex::new(None),
        }
    }
    pub fn with_finalmask(mut self, manager: Arc<FinalMask>) -> Self {
        self.finalmask = Some(manager);
        self
    }
    pub fn config(&self) -> &DeviceConfig {
        &self.config
    }

    async fn ensure_inner(&self) -> Result<Arc<Inner>> {
        let mut guard = self.inner.lock().await;
        if let Some(inner) = guard.as_ref() {
            return Ok(inner.clone());
        }
        if self.config.peers.is_empty() {
            return Err(Error::Config("no WireGuard peers".into()));
        }
        let mut config = self.config.clone();
        for peer in &mut config.peers {
            if peer.public_key == [0; 32] {
                return Err(Error::Config("WireGuard peer without public key".into()));
            }
            if peer.endpoint.is_empty() {
                return Err(Error::Config("WireGuard peer without endpoint".into()));
            }
            if peer.endpoint_addr.is_none() {
                peer.endpoint_addr = Some(resolve_endpoint(&peer.endpoint).await?);
            }
        }
        let first_endpoint = config.peers[0].endpoint_addr.unwrap();
        let conn: BoxMaskPacketConn = match &self.finalmask {
            Some(manager) => manager.dial_udp(first_endpoint, system_dial_udp()).await?,
            None => {
                let bind: SocketAddr = if first_endpoint.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                Arc::new(UdpSocket::bind(bind).await?)
            }
        };
        let mut stack_config = IpStackConfig::default();
        stack_config.mtu_unchecked(config.mtu.max(576) as u16);
        stack_config.accept_enabled = false;
        let (stack, handle) = IpStack::new_packet_device(stack_config);
        let PacketDeviceHandle {
            inject,
            mut packets,
        } = handle;
        let device = Device::new(&config, conn, inject)?;
        device.spawn();
        let pump_device = device.clone();
        tokio::spawn(async move {
            while let Some(packet) = packets.recv().await {
                let _ = pump_device.send_ip(&packet).await;
            }
        });
        // Kick off handshakes (Go device Up initiates on demand /
        // persistent keepalive).
        for peer in device.peers() {
            let device = device.clone();
            let peer = peer.clone();
            tokio::spawn(async move {
                let _ = device.initiate(&peer).await;
            });
        }
        let inner = Arc::new(Inner {
            device,
            stack: Arc::new(stack),
        });
        *guard = Some(inner.clone());
        Ok(inner)
    }

    fn local_addr(&self, remote: IpAddr) -> SocketAddr {
        let local = self
            .config
            .address
            .iter()
            .find(|addr| addr.is_ipv4() == remote.is_ipv4())
            .copied()
            .unwrap_or(if remote.is_ipv4() {
                IpAddr::from([10, 0, 0, 1])
            } else {
                "fd59:7153:2388:b5fd::1".parse().unwrap()
            });
        SocketAddr::new(local, 0)
    }

    async fn resolve_domain(&self, inner: &Inner, domain: &str) -> Result<IpAddr> {
        // Go netstack DNS through the tunnel (remoteDNS, default
        // Cloudflare). Query A then AAAA.
        let dns_servers: Vec<IpAddr> = if self.config.dns.is_empty() {
            vec![
                "1.1.1.1".parse().unwrap(),
                "1.0.0.1".parse().unwrap(),
                "2606:4700:4700::1111".parse().unwrap(),
                "2606:4700:4700::1001".parse().unwrap(),
            ]
        } else {
            self.config.dns.clone()
        };
        for server in &dns_servers {
            if let Some(peer) = inner.device.peer_for_ip(*server) {
                let _ = inner.device.ensure_session(&peer).await;
            }
            for qtype in [1u16, 28] {
                if let Ok(ip) = self.query_dns(inner, *server, domain, qtype).await {
                    return Ok(ip);
                }
            }
        }
        Err(Error::Message(format!(
            "wireguard: cannot resolve {domain} via remoteDNS"
        )))
    }

    async fn query_dns(
        &self,
        inner: &Inner,
        server: IpAddr,
        domain: &str,
        qtype: u16,
    ) -> Result<IpAddr> {
        let mut query = Vec::new();
        let id: u16 = rand::random();
        query.extend_from_slice(&id.to_be_bytes());
        query.extend_from_slice(&0x0100u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0; 6]);
        for label in domain.trim_end_matches('.').split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&qtype.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        let local = self.local_addr(server);
        let mut stream = inner
            .stack
            .dial_udp(local, SocketAddr::new(server, 53))
            .await
            .map_err(Error::Io)?;
        stream.write_all(&query).await?;
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
            .await
            .map_err(|_| Error::Timeout)??;
        parse_dns_answer(&buf[..n], qtype)
            .ok_or_else(|| Error::Message("wireguard: empty DNS answer".into()))
    }
}

fn parse_dns_answer(packet: &[u8], qtype: u16) -> Option<IpAddr> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12usize;
    let skip_name = |packet: &[u8], mut offset: usize| -> Option<usize> {
        loop {
            let len = *packet.get(offset)? as usize;
            if len == 0 {
                return Some(offset + 1);
            }
            if len & 0xc0 == 0xc0 {
                return Some(offset + 2);
            }
            offset += 1 + len;
        }
    };
    for _ in 0..qdcount {
        offset = skip_name(packet, offset)? + 4;
    }
    for _ in 0..ancount {
        offset = skip_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        let rdata = packet.get(offset + 10..offset + 10 + rdlen)?;
        if rtype == qtype {
            return match (qtype, rdlen) {
                (1, 4) => Some(IpAddr::from(<[u8; 4]>::try_from(rdata).ok()?)),
                (28, 16) => Some(IpAddr::from(<[u8; 16]>::try_from(rdata).ok()?)),
                _ => None,
            };
        }
        offset += 10 + rdlen;
    }
    None
}

pub async fn resolve_endpoint(endpoint: &str) -> Result<SocketAddr> {
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut addrs = tokio::net::lookup_host(endpoint)
        .await
        .map_err(|e| Error::Config(format!("invalid WireGuard endpoint {endpoint}: {e}")))?;
    addrs
        .next()
        .ok_or_else(|| Error::Config(format!("invalid WireGuard endpoint {endpoint}")))
}

#[async_trait]
impl OutboundHandler for Client {
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        let inner = self.ensure_inner().await?;
        let destination = &session.destination;
        let ip = match &destination.address {
            Address::Ipv4(ip) => IpAddr::V4(*ip),
            Address::Ipv6(ip) => IpAddr::V6(*ip),
            Address::Domain(domain) => self.resolve_domain(&inner, domain).await?,
        };
        if let Some(peer) = inner.device.peer_for_ip(ip) {
            // Wait briefly for the handshake so the first packet is
            // not dropped (wireguard-go stages it instead).
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                inner.device.ensure_session(&peer),
            )
            .await;
        }
        let local = self.local_addr(ip);
        let remote = SocketAddr::new(ip, destination.port);
        match destination.network {
            Network::Udp => {
                let stream = inner
                    .stack
                    .dial_udp(local, remote)
                    .await
                    .map_err(Error::Io)?;
                Ok(Box::pin(stream))
            }
            _ => {
                let stream = inner
                    .stack
                    .dial_tcp(local, remote)
                    .await
                    .map_err(Error::Io)?;
                Ok(Box::pin(stream))
            }
        }
    }
    async fn close(&self) -> Result<()> {
        if let Some(inner) = self.inner.lock().await.take() {
            inner.device.close();
        }
        Ok(())
    }
}

pub(crate) fn _unused(_: &Mutex<()>) {}
