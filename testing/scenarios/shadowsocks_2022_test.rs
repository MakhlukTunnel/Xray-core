#[cfg(test)]
mod tests {
    use crate::common::net::{Address, Destination};
    use crate::proxy::shadowsocks_2022::codec::{ClientUdpSession, Method, ServerUdpCodec};

    #[test]
    fn test_ss2022_udp_roundtrip() {
        let method = Method::Aes256Gcm;
        let psk = vec![3u8; 32];
        let mut client = ClientUdpSession::new(method, vec![psk.clone()]).unwrap();
        let server = ServerUdpCodec::new(method, psk.clone(), false);
        let dest = Destination::udp(Address::Domain("api.openai.com".into()), 443);
        let packet = client.encode(&dest, b"ping").unwrap();
        let resolve = |_: Option<[u8; 16]>| {
            Ok::<_, crate::common::errors::Error>((psk.clone(), String::new()))
        };
        let (session_id, _, got, payload) = server.decode(&packet, &resolve).unwrap();
        assert_eq!(got.port, 443);
        assert_eq!(payload, b"ping");
        let reply = server.encode_reply(session_id, &dest, b"pong").unwrap();
        assert_eq!(client.decode(&reply).unwrap().payload, b"pong");
    }
}
