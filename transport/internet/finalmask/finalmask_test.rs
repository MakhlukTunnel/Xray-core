#[cfg(test)]
mod tests {
    use crate::common::errors::Result;
    use crate::transport::internet::finalmask::noise::{
        Item, PacketSink, Segment, SegmentKind, new_conn_client_with_sink,
    };
    use crate::transport::internet::finalmask::{FragmentConfig, Fragmenter, NoiseConfig};
    use std::{net::SocketAddr, sync::Arc, time::Duration};

    struct NullSink;
    #[async_trait::async_trait]
    impl PacketSink for NullSink {
        async fn send_to(&self, payload: &[u8], _addr: SocketAddr) -> Result<usize> {
            Ok(payload.len())
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            Ok((0, "127.0.0.1:0".parse().unwrap()))
        }
    }

    #[tokio::test]
    async fn test_finalmask_fragment_and_noise() {
        let fragmenter = Fragmenter::new(FragmentConfig {
            min_len: 10,
            max_len: 20,
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            packets: "tlshello".into(),
        });

        let mut fake_tls_hello = vec![0x16, 0x03, 0x01, 0x00, 0x50, 0x01];
        fake_tls_hello.extend_from_slice(&[0xaa; 75]);

        let mut output = Vec::new();
        fragmenter
            .write_fragmented(&mut output, &fake_tls_hello)
            .await
            .unwrap();
        assert_eq!(output, fake_tls_hello);

        // Noise segment build (Go buildSegment random size range).
        let conn = new_conn_client_with_sink(Arc::new(NoiseConfig::default()), Arc::new(NullSink))
            .unwrap();
        let noise = conn.build_packet(&Item {
            segments: vec![Segment {
                kind: SegmentKind::Random as i32,
                min_size: 15,
                max_size: 30,
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(noise.len() >= 15 && noise.len() <= 30);
    }
}
