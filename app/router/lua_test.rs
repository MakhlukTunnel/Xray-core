use super::lua::{RouteSnapshot, find_process, read_route_result, register};
use mlua::{Lua, Value};
use std::{collections::HashMap, net::IpAddr, sync::Arc};

fn snapshot() -> RouteSnapshot {
    RouteSnapshot {
        inbound_tag: "in".into(),
        source_ips: vec!["192.0.2.1".parse().unwrap()],
        source_port: 1234,
        target_ips: vec!["198.51.100.2".parse().unwrap()],
        target_port: 443,
        original_target: Some(("198.51.100.2".parse().unwrap(), 443)),
        local_ips: vec!["127.0.0.1".parse().unwrap()],
        local_port: 1080,
        target_domain: "Example.COM".into(),
        network_value: 2,
        protocol: "tls".into(),
        user: "alice".into(),
        vless_route: 7,
        skip_dns_resolve: true,
        attributes: HashMap::from([("k".to_string(), "v".to_string())]),
    }
}

#[test]
fn module_constants_and_pick_outbound() {
    let lua = Lua::new();
    let modules = lua.create_table().unwrap();
    register(
        &lua,
        &modules,
        Arc::new(|tag: &str| match tag {
            "known" => Some(Some("out-a".into())),
            "empty" => Some(None),
            _ => None,
        }),
    )
    .unwrap();
    lua.globals().set("modules", modules).unwrap();
    lua.load(
        r#"
        local router = modules['xray.router']
        assert(router.NetworkUnknown == 0, tostring(router.NetworkUnknown) .. '/' .. type(router.NetworkUnknown))
        assert(router.NetworkTCP == 2, 'tcp')
        assert(router.NetworkUDP == 3, 'udp')
        assert(router.NetworkUNIX == 4, 'unix')
        assert(type(router.LocalOS) == 'string' and router.LocalOS ~= '', 'os')
        local tag, err = router.PickOutbound('known')
        assert(tag == 'out-a', tostring(tag))
        assert(err == nil, tostring(err))
        tag, err = router.PickOutbound('missing')
        assert(tag == nil, 'missing tag ' .. tostring(tag))
        assert(tostring(err):find('balancer missing not found', 1, true), 'missing err ' .. tostring(err))
        tag, err = router.PickOutbound('empty')
        assert(tag == '', 'empty tag ' .. tostring(tag))
        assert(tostring(err):find('balancing strategy returns empty tag', 1, true), 'empty err ' .. tostring(err))
        assert(not pcall(router.PickOutbound, 42), 'pcall')
        "#,
    )
    .exec()
    .unwrap();
}

#[test]
fn route_result_reading_matches_go() {
    let lua = Lua::new();
    let s = |v: &str| Value::String(lua.create_string(v).unwrap());
    // Error wins over invalid tags.
    let err = read_route_result((Value::Integer(1), Value::Integer(2), s("boom"))).unwrap_err();
    assert!(err.to_string().contains("boom"), "{err}");
    // Nil/empty outbound ignores an invalid rule tag.
    for outbound in [Value::Nil, s("")] {
        assert_eq!(
            read_route_result((outbound, Value::Integer(2), Value::Nil)).unwrap(),
            (String::new(), String::new())
        );
    }
    assert_eq!(
        read_route_result((s("out"), Value::Nil, Value::Nil)).unwrap(),
        ("out".into(), String::new())
    );
    assert_eq!(
        read_route_result((s("out"), s("rule"), Value::Nil)).unwrap(),
        ("out".into(), "rule".into())
    );
    let err = read_route_result((Value::Integer(1), Value::Nil, Value::Nil)).unwrap_err();
    assert!(
        err.to_string()
            .contains("routing script outboundTag must be a string or nil"),
        "{err}"
    );
    let err = read_route_result((s("out"), Value::Integer(2), Value::Nil)).unwrap_err();
    assert!(
        err.to_string()
            .contains("routing script ruleTag must be a string"),
        "{err}"
    );
    let err = read_route_result((s("out"), s("rule"), Value::Boolean(false))).unwrap_err();
    assert!(
        err.to_string()
            .contains("routing script error must be an error or string"),
        "{err}"
    );
}

#[test]
fn find_process_argument_derivation() {
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen_clone = seen.clone();
    let finder = move |network: &str, src: &str, sport: u16, dst: &str, dport: u16| {
        seen_clone
            .borrow_mut()
            .push(format!("{network} {src}:{sport} {dst}:{dport}"));
        Ok((42, "proc".into(), "/bin/proc".into()))
    };
    assert_eq!(
        find_process(&snapshot(), &finder).unwrap(),
        (42, "proc".into(), "/bin/proc".into())
    );
    assert_eq!(seen.borrow()[0], "tcp 192.0.2.1:1234 198.51.100.2:443");

    let mut no_target = snapshot();
    no_target.target_ips = Vec::<IpAddr>::new();
    no_target.original_target = None;
    no_target.network_value = 3;
    find_process(&no_target, &finder).unwrap();
    assert_eq!(seen.borrow()[1], "udp 192.0.2.1:1234 :0");

    let mut no_source = snapshot();
    no_source.source_ips.clear();
    let err = find_process(&no_source, &finder).unwrap_err();
    assert!(err.to_string().contains("requires a source IP"), "{err}");

    let mut unknown = snapshot();
    unknown.network_value = 0;
    let err = find_process(&unknown, &finder).unwrap_err();
    assert!(err.to_string().contains("requires TCP or UDP"), "{err}");
}
