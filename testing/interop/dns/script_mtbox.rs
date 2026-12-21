// Link directly to the development snapshot's parser with its own lockfile.
fn main() {
    xray_config::parse_xray_json(
        r#"{"dns":{"servers":["192.0.2.53"]},"outbounds":[{"protocol":"freedom","tag":"direct"}]}"#,
    )
    .unwrap();
    for (key, input) in [
        (
            "$.dns.servers[0]",
            r#"{"dns":{"servers":["localhost"]},"outbounds":[{"protocol":"freedom","tag":"direct"}]}"#,
        ),
        (
            "$.dns.script",
            r#"{"dns":{"servers":["192.0.2.53"],"script":"dns.lua"},"outbounds":[{"protocol":"freedom","tag":"direct"}]}"#,
        ),
        (
            "$.dns.servers[0].id",
            r#"{"dns":{"servers":[{"address":"192.0.2.53","id":"primary"}]},"outbounds":[{"protocol":"freedom","tag":"direct"}]}"#,
        ),
    ] {
        let err = xray_config::parse_xray_json(input).unwrap_err();
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.path.as_deref() == Some(key)),
            "{err:?}"
        );
        println!("{key} rejected {err:?}");
    }
}
