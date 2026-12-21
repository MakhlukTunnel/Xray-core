#[cfg(test)]
mod tests {
    use super::super::common::{
        AeadConn, create_padding, decode_header, encode_header, increase_nonce, parse_padding,
    };
    use super::super::xor::new_ctr;

    #[test]
    fn test_header_encode_decode() {
        let mut header = [0u8; 5];
        encode_header(&mut header, 1024);
        assert_eq!(header, [23, 3, 3, 4, 0]);
        assert_eq!(decode_header(&header).unwrap(), 1024);
        // Go error text, relied on by the 0-RTT expiry check.
        assert_eq!(
            decode_header(&[22, 3, 3, 0, 100]).unwrap_err().to_string(),
            "Invalid protocol: invalid header: [22 3 3 0 100]"
        );
        assert_eq!(
            decode_header(&[23, 3, 3, 0, 10]).unwrap_err().to_string(),
            "Invalid protocol: invalid header: [23 3 3 0 10]"
        );
    }

    #[test]
    fn test_increase_nonce() {
        let mut nonce = [0u8; 12];
        assert_eq!(increase_nonce(&mut nonce)[11], 1);
        nonce[11] = 0xFF;
        increase_nonce(&mut nonce);
        assert_eq!(nonce[11], 0);
        assert_eq!(nonce[10], 1);
    }

    #[test]
    fn test_aead_seal_and_open() {
        for use_aes in [true, false] {
            let mut sender = AeadConn::new(b"ctx", b"key material", use_aes);
            let mut receiver = AeadConn::new(b"ctx", b"key material", use_aes);
            let msg = b"Secret VLESS MLKEM Payload";
            let ciphertext = sender.seal(None, msg, b"header-aad");
            assert_eq!(ciphertext.len(), msg.len() + 16);
            assert_eq!(
                receiver.open(None, &ciphertext, b"header-aad").unwrap(),
                msg
            );
        }
    }

    #[test]
    fn test_ctr_roundtrip_and_header_xor() {
        let mut a = new_ctr(b"united", &[7u8; 16]);
        let mut b = new_ctr(b"united", &[7u8; 16]);
        let mut data = vec![0u8; 100];
        a.xor_key_stream(&mut data);
        assert!(data.iter().any(|byte| *byte != 0));
        b.xor_key_stream(&mut data);
        assert_eq!(data, vec![0u8; 100]);
    }

    #[test]
    fn test_parse_and_create_padding() {
        let (lens, gaps) = parse_padding("100-35-200.75-10-30.50-0-100").unwrap();
        assert_eq!(lens, vec![[100, 35, 200], [50, 0, 100]]);
        assert_eq!(gaps, vec![[75, 10, 30]]);
        let (total, out_lens, out_gaps) = create_padding(&lens, &gaps);
        assert_eq!(total, out_lens.iter().sum::<usize>());
        assert_eq!(out_gaps.len(), 1);
        // Go validation errors.
        assert!(parse_padding("100-10-200").is_err());
        assert!(parse_padding("99-35-200").is_err());
        assert!(parse_padding("100-35").is_err());
        assert!(parse_padding("100-x-200").is_err());
        assert!(parse_padding("").unwrap().0.is_empty());
    }
}
