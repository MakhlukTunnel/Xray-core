#[cfg(test)]
mod tests {
    use super::super::config::Config;
    use super::super::congestion::bbr::bandwidth::Bandwidth;
    use super::super::congestion::bbr::packet_number_indexed_queue::PacketNumberIndexedQueue;
    use super::super::congestion::bbr::ringbuffer::RingBuffer;
    use super::super::congestion::bbr::windowed_filter::WindowedFilter;
    use super::super::congestion::brutal::brutal::BrutalSender;
    use super::super::congestion::common::pacer::Pacer;
    use super::super::conn::HysteriaConn;
    use super::super::conn::{auth_ok_headers, decode_headers, encode_headers, header};
    use super::super::padding::padding::{PADDING_CHARS, Padding};
    use super::super::udphop::addr::UDPHopAddr;
    use super::super::udphop::conn::UdpHopPacketConn;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    #[test]
    fn test_hysteria_padding_generation() {
        let p = Padding::new(10, 20);
        let s = p.generate_string();
        assert!(s.len() >= 10 && s.len() < 20);
        for c in s.chars() {
            assert!(PADDING_CHARS.contains(&(c as u8)));
        }
    }

    #[test]
    fn test_udphop_addr_and_conn_cycle() {
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let hop_addr = UDPHopAddr::new(ip, vec![10001, 10002, 10003], "10001-10003");
        assert_eq!(hop_addr.network(), "udphop");
        assert_eq!(hop_addr.addrs().len(), 3);

        let bad = UdpHopPacketConn::new(
            hop_addr.clone(),
            Duration::from_secs(2),
            Duration::from_secs(3),
        );
        assert!(bad.is_err());

        let conn =
            UdpHopPacketConn::new(hop_addr, Duration::from_secs(10), Duration::from_secs(20))
                .expect("valid hop conn");
        assert_eq!(conn.current_addr().port(), 10001);
        assert_eq!(conn.hop().port(), 10002);
        assert_eq!(conn.hop().port(), 10003);
        assert_eq!(conn.hop().port(), 10001);
    }

    #[test]
    fn test_pacer_and_brutal_sender() {
        // Go pacer: bandwidth is bytes/s, burst = 10 * 1252.
        let mut pacer = Pacer::new(8_000_000);
        let now = Instant::now();
        assert_eq!(pacer.budget(now), 12520);
        pacer.sent_packet(now, 5000);
        assert_eq!(pacer.budget(now), 7520);

        let mut brutal = BrutalSender::new(10_000_000, false);
        assert_eq!(brutal.pacing_rate(), 10_000_000);
        brutal.on_congestion_event_ex(5, 80, 20);
        assert!((brutal.ack_rate - 0.8).abs() < 1e-4);
        assert_eq!(brutal.pacing_rate(), 12_500_000);
        // Window enforces bps/ackRate through quinn pacing;
        // Go formula is exactly 2x (see brutal.rs module doc).
        brutal.set_smoothed_rtt(Duration::from_millis(100));
        assert_eq!(brutal.congestion_window(), 1_250_000);
        assert_eq!(brutal.go_congestion_window(), 2_500_000);
    }

    #[test]
    fn test_bbr_data_structures() {
        let bw = Bandwidth::from_bytes_and_duration(1_000_000, Duration::from_secs(1));
        assert_eq!(bw.bps(), 8_000_000);
        assert_eq!(bw.bytes_per_sec(), 1_000_000);

        let mut filter: WindowedFilter<u64, u64> = WindowedFilter::new_max(10);
        filter.update(100, 1);
        assert_eq!(filter.get_best(), 100);
        filter.update(200, 2);
        assert_eq!(filter.get_best(), 200);
        // Window expiry: far-future worse sample resets.
        filter.update(50, 100);
        assert_eq!(filter.get_best(), 50);

        let mut rb = RingBuffer::new(3);
        rb.push_back(1);
        rb.push_back(2);
        rb.push_back(3);
        rb.push_back(4);
        assert_eq!(rb.len(), 4);
        assert_eq!(rb.pop_front(), 1);
        assert_eq!(*rb.front(), 2);
        assert_eq!(*rb.back(), 4);

        let mut queue = PacketNumberIndexedQueue::new(4);
        assert!(queue.emplace(1, "pkt1"));
        assert!(queue.emplace(2, "pkt2"));
        assert!(!queue.emplace(2, "dup"));
        assert_eq!(queue.remove(1), Some("pkt1"));
        assert_eq!(queue.number_of_present_entries(), 1);
    }

    #[tokio::test]
    async fn test_hysteria_conn_tracking_and_hub() {
        let conn = HysteriaConn::new();
        conn.record_sent(1024);
        conn.record_recv(2048);
        assert_eq!(conn.total_sent(), 1024);
        assert_eq!(conn.total_recv(), 2048);

        // Go registered creator default.
        assert_eq!(Config::new().udp_idle_timeout, 60);
        // Auth response headers round-trip through stateless QPACK.
        let headers = auth_ok_headers(true, 100_000_000);
        let decoded = decode_headers(&encode_headers(&headers)).unwrap();
        assert_eq!(header(&decoded, ":status"), Some("233"));
        assert_eq!(header(&decoded, "hysteria-udp"), Some("true"));
        assert_eq!(header(&decoded, "hysteria-cc-rx"), Some("100000000"));
        let padding = header(&decoded, "hysteria-padding").unwrap();
        assert!((256..2048).contains(&padding.len()));
    }
}
