use super::protocol::read_username_password;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn read_username_password_matches_go_test_vectors() {
    for (input, expected) in [
        (
            &[0x05, 0x01, b'a', 0x02, b'b', b'c'][..],
            Some((&b"a"[..], &b"bc"[..])),
        ),
        (&[0x05, 0x18, b'a', 0x02, b'b', b'c'][..], None),
    ] {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(input).await.unwrap();
        writer.shutdown().await.unwrap();
        let result = read_username_password(&mut reader).await;
        match expected {
            Some((username, password)) => {
                assert_eq!(result.unwrap(), (username.to_vec(), password.to_vec()));
            }
            None => assert!(result.is_err()),
        }
    }
}
