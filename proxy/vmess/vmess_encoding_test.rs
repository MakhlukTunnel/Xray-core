#[cfg(test)]
mod tests {
    use crate::common::net::{Address, Destination};
    use crate::common::protocol::RequestCommand;
    use crate::common::uuid::Uuid;
    use crate::proxy::vmess::encoding::{
        RequestHeader, ResponseHeader, fnv1a_32, generate_chacha20_key,
    };
    use std::io::Cursor;

    #[test]
    fn test_vmess_fnv1a_and_key_generation() {
        let test_data = b"VMess AEAD Auth Data";
        let hash = fnv1a_32(test_data);
        assert_ne!(hash, 0);

        let seed = [0x7au8; 16];
        let k32 = generate_chacha20_key(&seed);
        assert_eq!(k32.len(), 32);
        assert_ne!(&k32[0..16], &k32[16..32]);
    }

    #[tokio::test]
    async fn test_vmess_request_and_response_header_roundtrip() {
        let user_id = Uuid::new_v4();
        let target = Destination::tcp(Address::Domain("fast.com".into()), 443);
        let header = RequestHeader::new(user_id, RequestCommand::Tcp, target.clone());

        let mut buf = Vec::new();
        header.encode(&mut buf).await.unwrap();

        let mut cursor = Cursor::new(buf);
        let decoded = RequestHeader::decode(&mut cursor).await.unwrap();

        assert_eq!(decoded.command, RequestCommand::Tcp);
        assert_eq!(decoded.destination, target);
        assert_eq!(decoded.request_body_iv, header.request_body_iv);
        assert_eq!(decoded.request_body_key, header.request_body_key);

        let resp = ResponseHeader::new(0x37);
        let mut resp_buf = Vec::new();
        resp.encode(&mut resp_buf).await.unwrap();

        let mut resp_cursor = Cursor::new(resp_buf);
        let dec_resp = ResponseHeader::decode(&mut resp_cursor).await.unwrap();
        assert_eq!(dec_resp.response_header_byte, 0x37);
    }
}

#[cfg(test)]
mod secure_tests {
    use crate::common::net::{Address, Destination};
    use crate::common::protocol::RequestCommand;
    use crate::common::uuid::Uuid;
    use crate::proxy::vmess::encoding::RequestHeader;
    use std::io::Cursor;
    #[tokio::test]
    async fn secure_header_roundtrip() {
        let id = Uuid::new_v4();
        let h = RequestHeader::new(
            id,
            RequestCommand::Tcp,
            Destination::tcp(Address::Domain("example.com".into()), 443),
        );
        let mut b = Vec::new();
        h.encode_secure(&mut b).await.unwrap();
        let d = RequestHeader::decode_secure(&mut Cursor::new(b), &[id])
            .await
            .unwrap();
        assert_eq!(d.user_id, id);
        assert_eq!(d.destination, h.destination);
        assert_eq!(d.request_body_key, h.request_body_key);
        assert_eq!(d.option, 0x0d);
        assert_eq!(d.security, 3);
    }
}

#[cfg(test)]
mod stream_tests {
    use crate::common::net::{Address, Destination};
    use crate::common::protocol::RequestCommand;
    use crate::common::uuid::Uuid;
    use crate::proxy::vmess::encoding::{
        RequestHeader,
        stream::{wrap_client, wrap_server},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::{Duration, timeout};
    #[tokio::test]
    async fn secure_body_roundtrip() {
        let id = Uuid::new_v4();
        let h = RequestHeader::new(
            id,
            RequestCommand::Tcp,
            Destination::tcp(Address::Domain("example.com".into()), 443),
        );
        let (a, b) = duplex(256 * 1024);
        let mut client = wrap_client(a, h.clone());
        let mut server = wrap_server(b, h);
        let msg = b"hello vmess body";
        client.write_all(msg).await.unwrap();
        let mut got = vec![0; msg.len()];
        timeout(Duration::from_secs(3), server.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, msg);
        server.write_all(b"reply").await.unwrap();
        let mut reply = vec![0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    }
}
