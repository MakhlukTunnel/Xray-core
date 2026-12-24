#[cfg(test)]
mod tests {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn raw_downlink_counts_live_and_preserves_the_upload() {
        use crate::common::net::BoxStream;
        use crate::features::stats::Counter;
        use crate::proxy::proxy::raw_copy::Download;
        use crate::transport::internet::stat::StatStream;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        async fn pair() -> (TcpStream, BoxStream) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            (peer, Box::pin(listener.accept().await.unwrap().0))
        }

        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            let (mut server, outbound) = pair().await;
            let (mut client, inbound) = pair().await;
            let counters = std::array::from_fn::<_, 3, _>(|_| Arc::new(Counter::new()));
            let mut inbound: BoxStream =
                Box::pin(StatStream::new(inbound, None, Some(counters[0].clone())));
            let mut outbound: BoxStream =
                Box::pin(StatStream::new(outbound, Some(counters[1].clone()), None));
            let download = Download::new(&outbound, &inbound).unwrap();
            let task = tokio::spawn(download.copy([counters[2].clone()]));
            let data: Vec<_> = (0u8..=255).cycle().take(2 * 1024 * 1024 + 137).collect();
            let mut received = vec![0; data.len()];
            tokio::try_join!(server.write_all(&data), client.read_exact(&mut received)).unwrap();
            assert_eq!(received, data);
            // Counted per splice chunk, so meters see the
            // bytes before EOF, not only when Download drops.
            assert!(
                counters
                    .iter()
                    .all(|counter| counter.value() == data.len() as i64)
            );
            server.shutdown().await.unwrap();
            assert_eq!(task.await.unwrap().unwrap(), data.len() as u64);
            assert!(
                counters
                    .iter()
                    .all(|counter| counter.value() == data.len() as i64)
            );
            client.write_all(b"ok").await.unwrap();
            let mut upload = [0; 2];
            inbound.read_exact(&mut upload).await.unwrap();
            outbound.write_all(&upload).await.unwrap();
            server.read_exact(&mut upload).await.unwrap();
            assert_eq!(&upload, b"ok");
        })
        .await
        .unwrap();
    }

    use crate::proxy::proxy::{
        COMMAND_PADDING_CONTINUE, COMMAND_PADDING_END, DefaultUserManager,
        TLS_APPLICATION_DATA_START, TLS_CLIENT_HANDSHAKE_START, TLS_SERVER_HANDSHAKE_START,
        TLS13_CIPHER_SUITE_DIC, TrafficState, UserManager, is_complete_record, xtls_filter_tls,
        xtls_padding, xtls_unpadding,
    };

    #[test]
    fn test_constants_and_cipher_dictionary() {
        assert_eq!(TLS_CLIENT_HANDSHAKE_START, &[0x16, 0x03]);
        assert_eq!(TLS_SERVER_HANDSHAKE_START, &[0x16, 0x03, 0x03]);
        assert_eq!(TLS_APPLICATION_DATA_START, &[0x17, 0x03, 0x03]);
        assert_eq!(
            TLS13_CIPHER_SUITE_DIC.get(&0x1301),
            Some(&"TLS_AES_128_GCM_SHA256")
        );
        assert_eq!(
            TLS13_CIPHER_SUITE_DIC.get(&0x1303),
            Some(&"TLS_CHACHA20_POLY1305_SHA256")
        );
    }

    #[test]
    fn test_xtls_padding_and_unpadding_roundtrip() {
        let uuid = [0xabu8; 16];
        let mut traffic_state = TrafficState::new(&uuid);

        let content = b"Hello XTLS Vision Protocol Payload 1234567890!";
        let testseed = [900, 100, 900, 64];

        let padded = xtls_padding(
            Some(content),
            COMMAND_PADDING_CONTINUE,
            Some(&uuid),
            false,
            Some(&testseed),
        );

        // Primary XtlsPadding draws from [0, testseed[3]); zero is valid.
        let padding = u16::from_be_bytes([padded[19], padded[20]]) as usize;
        assert!(padding < testseed[3] as usize);
        assert_eq!(padded.len(), content.len() + 16 + 5 + padding);

        let unpacked = xtls_unpadding(&padded, &mut traffic_state, true);
        assert_eq!(&unpacked, content);

        let content2 = b"Second vision payload block";
        let padded2 = xtls_padding(
            Some(content2),
            COMMAND_PADDING_END,
            None,
            false,
            Some(&testseed),
        );

        let unpacked2 = xtls_unpadding(&padded2, &mut traffic_state, true);
        assert_eq!(&unpacked2, content2);
    }

    #[test]
    fn test_is_complete_record() {
        assert!(!is_complete_record(&[0x17, 0x03]));

        let valid_record = vec![0x17, 0x03, 0x03, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04];
        assert!(is_complete_record(&valid_record));

        let truncated = vec![0x17, 0x03, 0x03, 0x00, 0x04, 0x01, 0x02];
        assert!(!is_complete_record(&truncated));
    }

    #[test]
    fn test_xtls_filter_tls() {
        let uuid = [0xabu8; 16];
        let mut traffic_state = TrafficState::new(&uuid);

        let client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00];
        xtls_filter_tls(&client_hello, &mut traffic_state);
        assert!(traffic_state.is_tls);
        assert_eq!(traffic_state.number_of_packet_to_filter, 7);
    }

    #[test]
    fn test_user_manager() {
        let mgr = DefaultUserManager::new();
        assert_eq!(mgr.get_users_count(), 0);

        assert!(
            mgr.add_user(crate::common::protocol::user_pb::User {
                email: "test@example.com".into(),
                level: 1,
                ..Default::default()
            })
            .is_ok()
        );
        assert_eq!(mgr.get_users_count(), 1);

        assert!(mgr.remove_user("test@example.com").is_ok());
        assert_eq!(mgr.get_users_count(), 0);
    }
}
