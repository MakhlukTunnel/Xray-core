//! Inbound socket fields currently wired to the system listener.
use crate::common::errors::{Error, Result};
use crate::transport::internet::SocketOptions;

pub fn build_inbound(value: &serde_json::Value) -> Result<Option<SocketOptions>> {
    if value.is_null() {
        return Ok(None);
    }
    let object = value
        .as_object()
        .ok_or_else(|| Error::Config("sockopt must be an object".into()))?;
    if let Some(key) = object.keys().find(|key| {
        !matches!(
            key.as_str(),
            "mark"
                | "acceptProxyProtocol"
                | "tcpKeepAliveIdle"
                | "tcpKeepAliveInterval"
                | "tcpCongestion"
                | "trustedXForwardedFor"
        )
    }) {
        return Err(Error::Unsupported(format!("inbound sockopt.{key}")));
    }
    #[cfg(not(target_os = "linux"))]
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "trustedXForwardedFor" | "acceptProxyProtocol"))
    {
        return Err(Error::Unsupported(
            "inbound sockopt on this platform".into(),
        ));
    }
    fn integer(object: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<i32> {
        match object.get(key) {
            None | Some(serde_json::Value::Null) => Ok(0),
            Some(value) => value
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| Error::Config(format!("sockopt.{key} must be an int32"))),
        }
    }
    let congestion = match object.get("tcpCongestion") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| Error::Config("sockopt.tcpCongestion must be a string".into()))?
                .to_string(),
        ),
    };
    // Go passes the marker list through verbatim.
    let trusted_x_forwarded_for = match object.get("trustedXForwardedFor") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(values)) => values
            .iter()
            .map(|value| {
                value.as_str().map(str::to_string).ok_or_else(|| {
                    Error::Config("sockopt.trustedXForwardedFor must be an array of strings".into())
                })
            })
            .collect::<Result<Vec<String>>>()?,
        Some(_) => {
            return Err(Error::Config(
                "sockopt.trustedXForwardedFor must be an array of strings".into(),
            ));
        }
    };
    let accept_proxy_protocol = match object.get("acceptProxyProtocol") {
        None | Some(serde_json::Value::Null) => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| Error::Config("sockopt.acceptProxyProtocol must be a boolean".into()))?,
    };
    Ok(Some(SocketOptions {
        accept_proxy_protocol,
        mark: integer(object, "mark")? as u32,
        tcp_keep_alive_idle: integer(object, "tcpKeepAliveIdle")?,
        tcp_keep_alive_interval: integer(object, "tcpKeepAliveInterval")?,
        tcp_congestion: congestion,
        trusted_x_forwarded_for,
        ..Default::default()
    }))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inbound_socket_json_reaches_transport_wrapper_and_rejects_unwired_fields() {
        for network in ["tcp", "ws", "httpupgrade", "xhttp"] {
            let config: crate::infra::conf::Config = serde_json::from_value(json!({
                "inbounds":[{"listen":"127.0.0.1","port":1080,"protocol":"socks",
                    "streamSettings":{"network":network,"sockopt":{"mark":-1,"tcpKeepAliveIdle":17,"tcpKeepAliveInterval":7,"tcpCongestion":"reno"}}}]
            })).unwrap();
            let built = config.build().unwrap();
            let options = built.inbounds[0].1.socket_options().unwrap();
            assert_eq!(options.mark, u32::MAX);
            assert_eq!(options.tcp_keep_alive_idle, 17);
            assert_eq!(options.tcp_keep_alive_interval, 7);
            assert_eq!(options.tcp_congestion.as_deref(), Some("reno"));
        }
        for value in [
            json!(true),
            json!([]),
            json!({"mark":2147483648i64}),
            json!({"mark":1.5}),
            json!({"tcpKeepAliveIdle":"7"}),
            json!({"tcpCongestion":true}),
            json!({"tcpFastOpen":true}),
            json!({"receiveOriginalDestAddress":true}),
            json!({"v6only":true}),
            json!({"trustedXForwardedFor":"X-Trusted-CDN"}),
            json!({"trustedXForwardedFor":[1]}),
        ] {
            assert!(build_inbound(&value).is_err(), "{value}");
        }
        assert!(build_inbound(&json!(null)).unwrap().is_none());
        assert_eq!(
            build_inbound(&json!({"mark":null,"tcpKeepAliveIdle":null,"tcpCongestion":null}))
                .unwrap(),
            Some(SocketOptions::default())
        );
        // trustedXForwardedFor passes through verbatim (Go []string).
        let options = build_inbound(&json!({
            "trustedXForwardedFor":["X-Trusted-CDN","X-Forwarded-For"]
        }))
        .unwrap()
        .unwrap();
        assert_eq!(
            options.trusted_x_forwarded_for,
            ["X-Trusted-CDN", "X-Forwarded-For"]
        );
    }

    #[test]
    fn inbound_socket_protobuf_reaches_runtime_without_discarding_other_fields() {
        use crate::{
            common::serial::TypedMessage,
            core::{config_pb::InboundHandlerConfig, wire},
        };
        use prost::Message;
        let socket = wire::transport::internet::SocketConfig {
            mark: -1,
            tcp_keep_alive_idle: 17,
            tcp_keep_alive_interval: 7,
            tcp_congestion: "reno".into(),
            trusted_x_forwarded_for: vec!["X-Trusted-CDN".into()],
            ..Default::default()
        };
        let build = |socket| {
            let receiver = wire::app::proxyman::ReceiverConfig {
                port_list: Some(wire::common::net::PortList {
                    range: vec![wire::common::net::PortRange {
                        from: 1080,
                        to: 1080,
                    }],
                }),
                stream_settings: Some(wire::transport::internet::StreamConfig {
                    protocol_name: "tcp".into(),
                    socket_settings: Some(socket),
                    ..Default::default()
                }),
                ..Default::default()
            };
            crate::app::proxyman::command::builder::inbound(InboundHandlerConfig {
                tag: "socket".into(),
                receiver_settings: Some(TypedMessage::new(
                    "xray.app.proxyman.ReceiverConfig",
                    receiver.encode_to_vec(),
                )),
                proxy_settings: Some(TypedMessage::new(
                    "xray.proxy.socks.ServerConfig",
                    wire::proxy::socks::ServerConfig::default().encode_to_vec(),
                )),
            })
        };
        let (_, handler) = build(socket.clone()).unwrap();
        let options = handler.socket_options().unwrap();
        assert_eq!(options.mark, u32::MAX);
        assert_eq!(options.tcp_keep_alive_idle, 17);
        assert_eq!(options.tcp_keep_alive_interval, 7);
        assert_eq!(options.tcp_congestion.as_deref(), Some("reno"));
        assert_eq!(options.trusted_x_forwarded_for, ["X-Trusted-CDN"]);
        assert!(
            build(wire::transport::internet::SocketConfig {
                v6only: true,
                ..socket
            })
            .is_err()
        );
    }
}

/// JSON sockopt -> protobuf SocketConfig (Go
/// `SocketConfig.Build`), shared by convert pb and the ECH
/// `echSockopt` build. `context` prefixes error messages.
pub(crate) fn socket_config_pb(
    value: &serde_json::Value,
    context: &str,
) -> Result<crate::core::wire::transport::internet::SocketConfig> {
    use serde_json::Value;
    let mut socket = crate::core::wire::transport::internet::SocketConfig::default();
    let Some(object) = value.as_object() else {
        return Err(Error::Config(format!("{context}sockopt must be an object")));
    };
    for (key, field) in object {
        match key.as_str() {
            "dialerProxy" => socket.dialer_proxy = field.as_str().unwrap_or_default().to_owned(),
            "domainStrategy" => {
                socket.domain_strategy =
                    match field.as_str().unwrap_or("").to_ascii_lowercase().as_str() {
                        "" | "asis" | "as_is" => 0,
                        "useip" | "use_ip" => 1,
                        "useipv4" | "use_ipv4" | "useip4" => 2,
                        "useipv6" | "use_ipv6" | "useip6" => 3,
                        "useipv46" | "use_ip46" => 4,
                        "useipv64" | "use_ip64" => 5,
                        "forceip" | "force_ip" => 6,
                        "forceipv4" | "force_ipv4" => 7,
                        "forceipv6" | "force_ipv6" => 8,
                        "forceipv46" | "force_ip46" => 9,
                        "forceipv64" | "force_ip64" => 10,
                        other => {
                            return Err(Error::Unsupported(format!(
                                "{context}sockopt domainStrategy {other}"
                            )));
                        }
                    }
            }
            "mark" => socket.mark = field.as_i64().unwrap_or(0) as i32,
            "tcpFastOpen" => {
                socket.tfo = match field {
                    Value::Bool(true) => 1,
                    Value::Bool(false) => 2,
                    _ => field.as_i64().unwrap_or(0) as i32,
                }
            }
            "tproxy" => {
                socket.tproxy = match field.as_str().unwrap_or("").to_ascii_lowercase().as_str() {
                    "" | "off" => 0,
                    "tproxy" => 1,
                    "redirect" => 2,
                    other => {
                        return Err(Error::Unsupported(format!(
                            "{context}sockopt tproxy {other}"
                        )));
                    }
                }
            }
            "trustedXForwardedFor" => {
                let Some(items) = field.as_array() else {
                    return Err(Error::Config(format!(
                        "{context}sockopt.trustedXForwardedFor must be an array of strings"
                    )));
                };
                for item in items {
                    let Some(text) = item.as_str() else {
                        return Err(Error::Config(format!(
                            "{context}sockopt.trustedXForwardedFor must be an array of strings"
                        )));
                    };
                    socket.trusted_x_forwarded_for.push(text.to_owned());
                }
            }
            "acceptProxyProtocol" => {
                socket.accept_proxy_protocol = field.as_bool().unwrap_or(false)
            }
            "tcpKeepAliveInterval" => {
                socket.tcp_keep_alive_interval = field.as_i64().unwrap_or(0) as i32
            }
            "tcpKeepAliveIdle" => socket.tcp_keep_alive_idle = field.as_i64().unwrap_or(0) as i32,
            "tcpCongestion" => {
                socket.tcp_congestion = field.as_str().unwrap_or_default().to_owned()
            }
            "interface" => socket.interface = field.as_str().unwrap_or_default().to_owned(),
            "v6only" => socket.v6only = field.as_bool().unwrap_or(false),
            "tcpWindowClamp" => socket.tcp_window_clamp = field.as_i64().unwrap_or(0) as i32,
            "tcpUserTimeout" => socket.tcp_user_timeout = field.as_i64().unwrap_or(0) as i32,
            "tcpMaxSeg" => socket.tcp_max_seg = field.as_i64().unwrap_or(0) as i32,
            "penetrate" => socket.penetrate = field.as_bool().unwrap_or(false),
            "tcpMptcp" => socket.tcp_mptcp = field.as_bool().unwrap_or(false),
            other => {
                return Err(Error::Unsupported(format!(
                    "{context}sockopt field {other}"
                )));
            }
        }
    }
    Ok(socket)
}

/// Runtime SocketOptions from a protobuf SocketConfig (the
/// fields the ECH DNS dialer applies: mark/interface/keepalive).
pub(crate) fn socket_options_from_pb(
    socket: &crate::core::wire::transport::internet::SocketConfig,
) -> SocketOptions {
    SocketOptions {
        mark: socket.mark as u32,
        tfo: socket.tfo,
        tcp_keep_alive_interval: socket.tcp_keep_alive_interval,
        tcp_keep_alive_idle: socket.tcp_keep_alive_idle,
        tcp_congestion: (!socket.tcp_congestion.is_empty()).then(|| socket.tcp_congestion.clone()),
        interface: (!socket.interface.is_empty()).then(|| socket.interface.clone()),
        receive_original_dest_address: socket.receive_original_dest_address,
        accept_proxy_protocol: socket.accept_proxy_protocol,
        trusted_x_forwarded_for: socket.trusted_x_forwarded_for.clone(),
    }
}
