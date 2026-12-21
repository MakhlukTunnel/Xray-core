use super::request::*;

#[test]
fn test_new_request() {
    let request = new_request("https://proxy.example/.well-known/masque/ip/*/*/").unwrap();
    assert_eq!(request.host, "proxy.example");
    assert_eq!(request.path, "/.well-known/masque/ip/*/*/");
    let request = new_request("https://proxy.example:8443/masque?x=1").unwrap();
    assert_eq!(request.host, "proxy.example:8443");
    assert_eq!(request.path, "/masque?x=1");

    for (url, expected) in [
        (
            "https://proxy.example/masque/{target}/{ipproto}/",
            "IP flow forwarding not supported",
        ),
        ("http://proxy.example/masque", "invalid proxy URL"),
        ("https:///masque", "invalid proxy URL"),
        ("not a url", "failed to create request"),
    ] {
        let err = new_request(url).unwrap_err();
        assert!(err.to_string().contains(expected), "{url}: {err}");
    }
}

#[test]
fn test_parse_proxy_request() {
    let enabled = vec!["?1".to_string()];
    assert!(parse_proxy_request("CONNECT", 3, "connect-ip", Some(&enabled)).is_ok());
    assert!(parse_proxy_request("CONNECT", 2, "connect-ip", Some(&enabled)).is_ok());
    let with_params = vec!["?1;foo=bar".to_string()];
    assert!(parse_proxy_request("CONNECT", 3, "connect-ip", Some(&with_params)).is_ok());

    let err = parse_proxy_request("GET", 3, "connect-ip", Some(&enabled)).unwrap_err();
    assert_eq!(err.http_status, 405);
    assert_eq!(err.message, "expected CONNECT request, got GET");

    let err = parse_proxy_request("CONNECT", 3, "connect-udp", Some(&enabled)).unwrap_err();
    assert_eq!(err.http_status, 501);

    let err = parse_proxy_request("CONNECT", 3, "connect-ip", None).unwrap_err();
    assert_eq!(err.http_status, 400);
    assert_eq!(err.message, "missing Capsule-Protocol header");

    let disabled = vec!["?0".to_string()];
    let err = parse_proxy_request("CONNECT", 3, "connect-ip", Some(&disabled)).unwrap_err();
    assert_eq!(err.http_status, 400);
    assert!(err.message.contains("invalid capsule header value"));
}
