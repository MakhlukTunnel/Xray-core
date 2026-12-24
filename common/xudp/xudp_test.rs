#[cfg(test)]
mod tests {
    use super::super::{
        PacketReader, PacketWriter, XUDP_MAGIC, XudpPacket, generate_global_id, read_address_port,
        write_address_port,
    };
    use crate::common::net::{Address, Destination};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use tokio::io::duplex;

    #[test]
    fn test_xudp_magic() {
        assert_eq!(XUDP_MAGIC, 0x5855);
    }

    #[test]
    fn test_global_id_generation() {
        // Go blake3.New(8, key) over "udp:127.0.0.1:12345", key 0x42*32
        // (baseline overlay vector, increment 215).
        let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let base_key = [0x42u8; 32];
        assert_eq!(
            generate_global_id(&addr, &base_key),
            [0x74, 0xb3, 0x48, 0xbe, 0x95, 0x96, 0xbc, 0x7d]
        );
        // IPv6 source string is "udp:[::1]:53", key[i] = i.
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let v6: SocketAddr = "[::1]:53".parse().unwrap();
        assert_eq!(
            generate_global_id(&v6, &key),
            [0x9d, 0xa0, 0x1f, 0xdf, 0x44, 0xa5, 0x62, 0x3d]
        );
        let other_addr: SocketAddr = "127.0.0.1:12346".parse().unwrap();
        assert_ne!(
            generate_global_id(&addr, &base_key),
            generate_global_id(&other_addr, &base_key)
        );
    }

    #[test]
    fn test_reload_env_settings_basekey() {
        use super::super::{decode_raw_url_base64, reload_env_settings};
        // RawURLEncoding partial decode, Go error ignored.
        assert_eq!(decode_raw_url_base64(""), Vec::<u8>::new());
        assert_eq!(decode_raw_url_base64("QQ"), b"A");
        assert_eq!(decode_raw_url_base64("QUI"), b"AB");
        assert_eq!(decode_raw_url_base64("QUJD"), b"ABC");
        assert_eq!(decode_raw_url_base64("QUJD!"), b"ABC");
        assert_eq!(decode_raw_url_base64("-_"), vec![0xfb]);
        // Invalid configured key is rejected with Go's message.
        crate::common::platform::apply_env_overrides(
            &[(
                crate::common::platform::XUDP_BASE_KEY.to_string(),
                "QQ".to_string(),
            )]
            .into_iter()
            .collect(),
        );
        let err = reload_env_settings().unwrap_err().to_string();
        assert_eq!(
            err,
            "xray.xudp.basekey: invalid value (BaseKey must be 32 bytes): QQ len 1"
        );
        // A valid 32-byte key reloads cleanly; restore empty afterwards
        // so other tests keep the random key.
        use crate::common::base64::Engine;
        let valid =
            crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        crate::common::platform::apply_env_overrides(
            &[(crate::common::platform::XUDP_BASE_KEY.to_string(), valid)]
                .into_iter()
                .collect(),
        );
        reload_env_settings().unwrap();
        crate::common::platform::apply_env_overrides(
            &[(
                crate::common::platform::XUDP_BASE_KEY.to_string(),
                String::new(),
            )]
            .into_iter()
            .collect(),
        );
        reload_env_settings().unwrap();
    }

    #[test]
    fn test_address_port_codec_roundtrip() {
        let mut buf = Vec::new();
        let ipv4 = Address::Ipv4(Ipv4Addr::new(192, 168, 1, 100));
        write_address_port(&mut buf, &ipv4, 8080);
        let (parsed_addr, parsed_port, consumed) = read_address_port(&buf).unwrap();
        assert_eq!(parsed_addr, ipv4);
        assert_eq!(parsed_port, 8080);
        assert_eq!(consumed, buf.len());

        let mut buf_dom = Vec::new();
        let domain = Address::Domain("example.com".to_string());
        write_address_port(&mut buf_dom, &domain, 443);
        let (parsed_dom, parsed_dport, d_consumed) = read_address_port(&buf_dom).unwrap();
        assert_eq!(parsed_dom, domain);
        assert_eq!(parsed_dport, 443);
        assert_eq!(d_consumed, buf_dom.len());

        let mut buf_v6 = Vec::new();
        let ipv6 = Address::Ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        write_address_port(&mut buf_v6, &ipv6, 53);
        let (parsed_v6, parsed_v6port, v6_consumed) = read_address_port(&buf_v6).unwrap();
        assert_eq!(parsed_v6, ipv6);
        assert_eq!(parsed_v6port, 53);
        assert_eq!(v6_consumed, buf_v6.len());
    }

    #[tokio::test]
    async fn test_packet_writer_and_reader_streaming() {
        use tokio::io::AsyncReadExt;
        // Writer wire format: first frame New+GlobalID, then Keep with
        // per-packet destination (Go PacketWriter).
        let (client, mut server) = duplex(4096);
        let dest = Destination::udp(Address::Domain("dns.google".to_string()), 53);
        let global_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut writer = PacketWriter::new(client, dest, global_id);
        writer.write_packet(b"query-1", true).await.unwrap();
        writer.write_packet(b"query-2", false).await.unwrap();
        drop(writer);
        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.unwrap();
        // New: meta len, session 0, status 1, opt 1, udp 2, port, domain
        // family+len+name, globalID, payload len+payload.
        let mut want = vec![0, 27, 0, 0, 1, 1, 2, 0, 53, 2, 10];
        want.extend_from_slice(b"dns.google");
        want.extend_from_slice(&global_id);
        want.extend_from_slice(&[0, 7]);
        want.extend_from_slice(b"query-1");
        // Keep: status 2, opt 1, udp 2, same destination, no GlobalID.
        want.extend_from_slice(&[0, 19, 0, 0, 2, 1, 2, 0, 53, 2, 10]);
        want.extend_from_slice(b"dns.google");
        want.extend_from_slice(&[0, 7]);
        want.extend_from_slice(b"query-2");
        assert_eq!(wire, want);

        // Reader yields Keep frames (server responses); a New frame is
        // EOF in Go PacketReader.
        let (mut client, server) = duplex(4096);
        use tokio::io::AsyncWriteExt;
        client.write_all(&want[38..]).await.unwrap();
        drop(client);
        let mut reader = PacketReader::new(server);
        let (dest2, payload2) = reader.read_packet().await.unwrap();
        assert_eq!(dest2.port, 53);
        assert_eq!(payload2, b"query-2");
    }

    #[tokio::test]
    async fn test_packet_reader_end_discard_and_writer_skip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Writer: empty and oversize (>8192-666) packets skipped like Go,
        // so the first frame on the wire carries "first" as New.
        let (client, mut server) = duplex(16384);
        let dest = Destination::udp(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 5353);
        let mut writer = PacketWriter::new(client, dest, [9; 8]);
        writer.write_packet(b"", true).await.unwrap();
        writer.write_packet(&vec![0u8; 7527], true).await.unwrap();
        writer.write_packet(b"first", true).await.unwrap();
        writer.write_packet_to(b"second", None, true).await.unwrap();
        drop(writer);
        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.unwrap();
        assert!(wire.windows(5).any(|w| w == b"first"));
        assert!(wire.windows(6).any(|w| w == b"second"));
        // New frame (meta 2+2+1+1+1+7+8=22... session+status+opt+udp+
        // addrport+globalID) then Keep without destination.
        assert_eq!(&wire[..6], &[0, 20, 0, 0, 1, 1]);

        // Reader: an End frame with payload is discarded, the next
        // Keep frame is yielded.
        let (mut client, server) = duplex(4096);
        client
            .write_all(&[0, 4, 0, 0, 4, 1, 0, 3, b'e', b'n', b'd'])
            .await
            .unwrap();
        // Keep, opt data, UDP flag, 127.0.0.1:53, payload "third".
        client
            .write_all(&[
                0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 127, 0, 0, 1, 0, 5, b't', b'h', b'i', b'r', b'd',
            ])
            .await
            .unwrap();
        drop(client);
        let mut reader = PacketReader::new(server);
        let (d3, p3) = reader.read_packet().await.unwrap();
        assert_eq!((d3.port, p3.as_slice()), (53, b"third".as_slice()));
    }

    #[tokio::test]
    async fn test_xudp_packet_encode_decode() {
        let (mut client, mut server) = duplex(1024);
        let dest = Destination::udp(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        let packet = XudpPacket::new(dest.clone(), b"dns-req".to_vec());

        let writer_task = tokio::spawn(async move {
            packet.encode(&mut client).await.unwrap();
        });

        let reader_task = tokio::spawn(async move {
            let decoded = XudpPacket::decode(&mut server).await.unwrap();
            assert_eq!(decoded.destination, dest);
            assert_eq!(decoded.payload, b"dns-req");
        });

        writer_task.await.unwrap();
        reader_task.await.unwrap();
    }
}
