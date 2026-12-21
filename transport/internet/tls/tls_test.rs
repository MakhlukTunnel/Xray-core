use super::TlsClient;

#[test]
fn test_tls_client_fingerprints() {
    assert!(TlsClient::new("example.com", false, vec![]).is_ok());
    assert!(TlsClient::new_with_fingerprint("example.com", false, vec![], "chrome").is_ok());
    assert!(
        TlsClient::new_with_fingerprint("example.com", true, vec![b"h2".to_vec()], "firefox")
            .is_ok()
    );
}

#[test]
fn disable_system_root_wins_over_use_system_ca() {
    use super::TrustRoots;
    use super::TrustRoots::*;
    assert_eq!(TrustRoots::configured(false, false), Bundled);
    assert_eq!(TrustRoots::configured(false, true), System);
    for use_ca in [true, false] {
        assert_eq!(TrustRoots::configured(true, use_ca), ExplicitOnly);
    }
}
