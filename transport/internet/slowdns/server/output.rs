//! Adapted from read-only rust_proxy/src/slowdns/server/output.rs; same queue/lifecycle wire flow.
//! DNS response scheduling and bounded output routing.
use super::state::ClientRegistry;
use crate::transport::internet::slowdns::{
    dns::{DnsResponse, RCODE_NOERROR, compute_capacity, encode_downstream_into},
    server::packet::{ClientId, OutboundPacket, PacketBytes},
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, Notify, mpsc},
};
const RESPONSE_DELAY: Duration = Duration::from_secs(1);
// Hold two default KCP windows, including retransmits awaiting DNS polls.
// The shared byte permits still bound all queued payloads across all clients.
const MAX_QUEUED_PACKETS_PER_CLIENT: usize = 2048;
pub(super) async fn route_outbound(
    mut receiver: mpsc::Receiver<OutboundPacket>,
    clients: Arc<ClientRegistry>,
    notify: Arc<Notify>,
) {
    while let Some(packet) = receiver.recv().await {
        let mut map = clients.queues.lock().await;
        // Cleanup removes last_seen before taking the queue lock. A late actor
        // cannot recreate a queue after its client's lifecycle has ended.
        if !clients.contains(&packet.client_id) {
            let _ = packet.ack.send(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DNS client already closed",
            )));
            continue;
        }
        let queue = map.entry(packet.client_id).or_default();
        if queue.len() < MAX_QUEUED_PACKETS_PER_CLIENT {
            let len = packet.packet.len();
            queue.push_back(packet.packet);
            drop(map);
            notify.notify_waiters();
            let _ = packet.ack.send(Ok(len));
        } else {
            let _ = packet.ack.send(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "per-client DNS output queue full",
            )));
        }
    }
}

#[derive(Debug)]
pub(super) struct DnsRecord {
    pub(super) response: DnsResponse,
    pub(super) addr: SocketAddr,
    pub(super) client_id: Option<ClientId>,
}

pub(super) async fn dns_send_loop(
    socket: Arc<UdpSocket>,
    mut records: mpsc::Receiver<DnsRecord>,
    queues: Arc<Mutex<HashMap<ClientId, VecDeque<PacketBytes>>>>,
    clients: Arc<ClientRegistry>,
    notify: Arc<Notify>,
    udp_limit: usize,
) -> io::Result<()> {
    let mut next_record: Option<DnsRecord> = None;
    let mut payload = Vec::with_capacity(udp_limit);
    let mut rdata = Vec::with_capacity(udp_limit);
    let mut wire = Vec::with_capacity(udp_limit);
    loop {
        let record = if let Some(record) = next_record.take() {
            record
        } else {
            match records.recv().await {
                Some(record) => record,
                None => break,
            }
        };

        payload.clear();
        let mut push_sns: Vec<u32> = Vec::new();
        let mut capped_limit = udp_limit;
        if record.response.rcode == RCODE_NOERROR
            && record.response.extended_rcode == 0
            && let Some(client_id) = record.client_id
        {
            // Cap bundling to this query's advertised EDNS size (512
            // without EDNS), bounded by the configured ceiling. Packets
            // that do not fit stay queued for a later, larger poll.
            // Cap to the session's proven response budget, probing
            // upward with bundled small segments (state::SizeState).
            let limit = clients.size_cap(
                &client_id,
                record.response.query.effective_response_limit(udp_limit),
            );
            capped_limit = limit;
            let capacity = compute_capacity(record.response.query.qtype(), limit);
            let deadline = tokio::time::Instant::now() + RESPONSE_DELAY;
            loop {
                // Register the notification before checking the queue to avoid
                // losing a wake-up between the check and select!.
                let notified = notify.notified();
                let packet = {
                    let mut map = queues.lock().await;
                    map.get_mut(&client_id).and_then(|q| q.pop_front())
                };

                if let Some(packet) = packet {
                    let framed_len = packet.len() + 2;
                    if framed_len > capacity || payload.len() + framed_len > capacity {
                        let mut map = queues.lock().await;
                        map.entry(client_id).or_default().push_front(packet);
                        if framed_len > capacity {
                            crate::common::errors::log_debug(format!(
                                "SlowDNS client {} KCP packet {} framed bytes exceeds QTYPE {} capacity {}; check first-carrier MTU",
                                client_id,
                                framed_len,
                                record.response.query.qtype(),
                                capacity
                            ));
                        } else {
                            crate::common::errors::log_debug(format!(
                                "SlowDNS client {} QTYPE {} response full: used {}, next {}, capacity {}; packet retained for next response",
                                client_id,
                                record.response.query.qtype(),
                                payload.len(),
                                framed_len,
                                capacity
                            ));
                        }
                        break;
                    }
                    if packet.len() > u16::MAX as usize {
                        crate::common::errors::log_warning(format!(
                            "SlowDNS dropped oversized KCP packet: {} bytes",
                            packet.len()
                        ));
                        continue;
                    }
                    // Record PUSH segment numbers so the client's
                    // KCP una can prove this response size arrived.
                    let mut offset = 0;
                    while offset + 24 <= packet.len() {
                        let seg_len = u32::from_le_bytes(
                            packet[offset + 20..offset + 24].try_into().unwrap(),
                        ) as usize;
                        if packet[offset + 4] == 81 {
                            push_sns.push(u32::from_le_bytes(
                                packet[offset + 12..offset + 16].try_into().unwrap(),
                            ));
                        }
                        offset += 24 + seg_len;
                    }
                    payload.extend_from_slice(&(packet.len() as u16).to_be_bytes());
                    payload.extend_from_slice(&packet);
                    // As in the Go implementation, after the first packet we
                    // only bundle packets that are already immediately queued.
                    continue;
                }

                if !payload.is_empty() || tokio::time::Instant::now() >= deadline {
                    break;
                }

                // While waiting for the first downstream packet, an incoming
                // DNS poll from the same or another client forces this query
                // to be answered empty instead of blocking the whole response
                // loop for the full one-second delay.
                tokio::select! {
                    _ = notified => {},
                    _ = tokio::time::sleep_until(deadline) => break,
                    incoming = records.recv() => {
                        next_record = incoming;
                        break;
                    }
                }
                if next_record.is_some() {
                    break;
                }
            }
        }

        let answer =
            if record.response.rcode == RCODE_NOERROR && record.response.extended_rcode == 0 {
                encode_downstream_into(record.response.query.qtype(), &payload, &mut rdata)
                    .map(|()| std::mem::take(&mut rdata))
            } else {
                None
            };
        let mut response = record.response;
        response.answer = answer;
        match response.to_wire_into(capped_limit, &mut wire) {
            Ok(()) => {
                if let Some(client_id) = record.client_id {
                    clients.note_sent(&client_id, wire.len(), &push_sns);
                }
                // A resolver-specific send error must not permanently stop
                // all downstream traffic. This matches Go sendLoop's policy.
                if let Err(error) = socket.send_to(&wire, record.addr).await {
                    crate::common::errors::log_warning(format!(
                        "SlowDNS DNS send to {}: {}",
                        record.addr, error
                    ));
                }
            }
            Err(e) => crate::common::errors::log_debug(format!(
                "Drop SlowDNS response to {}: {}",
                record.addr, e
            )),
        }
        if let Some(mut answer) = response.answer.take() {
            answer.clear();
            rdata = answer;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::internet::slowdns::server::packet::DnsKcpTransport;
    use kcp_tokio::transport::Transport;

    #[tokio::test]
    async fn output_queue_absorbs_a_window_preserves_fifo_and_limits_one_client() {
        let queues = Arc::new(Mutex::new(HashMap::new()));
        let clients = Arc::new(ClientRegistry::new(queues.clone(), 1232));
        let first = ClientId([1; 8]);
        let second = ClientId([2; 8]);
        for id in [first, second] {
            assert!(
                clients
                    .observe(id, "192.0.2.1".parse().unwrap(), 16, 2)
                    .await
            );
        }
        let (_input, input) = mpsc::channel(4);
        let (output, receiver) = mpsc::channel(4);
        let transport = DnsKcpTransport::with_budget(input, output, 64 * 1024);
        let router = tokio::spawn(route_outbound(receiver, clients, Arc::new(Notify::new())));
        for index in 0..MAX_QUEUED_PACKETS_PER_CLIENT {
            let bytes = (index as u32).to_be_bytes();
            assert_eq!(transport.send_to(&bytes, &first).await.unwrap(), 4);
        }
        assert_eq!(
            transport
                .send_to(b"overflow", &first)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            transport.send_to(b"other client", &second).await.unwrap(),
            12
        );
        let mut map = queues.lock().await;
        let queue = map.get_mut(&first).unwrap();
        assert_eq!(queue.len(), MAX_QUEUED_PACKETS_PER_CLIENT);
        for index in 0..MAX_QUEUED_PACKETS_PER_CLIENT {
            assert_eq!(&*queue.pop_front().unwrap(), &(index as u32).to_be_bytes());
        }
        assert_eq!(map.get(&second).unwrap().len(), 1);
        drop(map);
        assert_eq!(transport.send_to(b"after drain", &first).await.unwrap(), 11);
        drop(transport);
        router.await.unwrap();
    }

    #[tokio::test]
    async fn shared_byte_budget_still_bounds_payloads_with_a_larger_packet_queue() {
        let queues = Arc::new(Mutex::new(HashMap::new()));
        let clients = Arc::new(ClientRegistry::new(queues.clone(), 1232));
        let id = ClientId([3; 8]);
        clients
            .observe(id, "192.0.2.1".parse().unwrap(), 16, 1)
            .await;
        let (_input, input) = mpsc::channel(4);
        let (output, receiver) = mpsc::channel(4);
        let transport = DnsKcpTransport::with_budget(input, output, 2048);
        let router = tokio::spawn(route_outbound(receiver, clients, Arc::new(Notify::new())));
        assert_eq!(transport.send_to(&[1; 1024], &id).await.unwrap(), 1024);
        assert_eq!(transport.send_to(&[2; 1024], &id).await.unwrap(), 1024);
        assert_eq!(
            transport.send_to(b"x", &id).await.unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let packet = queues
            .lock()
            .await
            .get_mut(&id)
            .unwrap()
            .pop_front()
            .unwrap();
        drop(packet);
        assert_eq!(transport.send_to(&[3; 1024], &id).await.unwrap(), 1024);
        drop(transport);
        router.await.unwrap();
    }
}
