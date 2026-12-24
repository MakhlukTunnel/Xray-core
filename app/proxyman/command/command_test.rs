#[cfg(test)]
mod tests {
    use super::super::command::ProxymanCommandService;

    #[test]
    fn test_proxyman_command_handler_service() {
        let svc = ProxymanCommandService::new();
        assert!(svc.add_inbound("in-1"));
        assert!(svc.has_inbound("in-1"));
        assert!(svc.remove_inbound("in-1"));
        assert!(!svc.has_inbound("in-1"));

        assert!(svc.add_outbound("out-1"));
        assert!(svc.has_outbound("out-1"));
        assert!(svc.remove_outbound("out-1"));
        assert!(!svc.has_outbound("out-1"));
    }
}

// Baseline: app/dispatcher/default.go routedDispatch and proxyman/outbound's
// AddHandler/RemoveHandler. Route misses use the live default; explicit missing
// tags terminate rather than falling through to it.
#[tokio::test]
async fn api_added_default_routes_tcp_and_udp_and_changes_after_removal() {
    use super::{HandlerService, command_pb::*};
    use crate::{
        common::{
            errors::Error,
            net::{Address, Destination},
            protocol::SessionContext,
            serial::TypedMessage,
        },
        core::{Instance, config_pb::OutboundHandlerConfig, wire},
    };
    use prost::Message;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let instance = Instance::new(serde_json::from_str("{}").unwrap()).unwrap();
        let service = HandlerService::new(None, Some(instance.outbound_manager.clone()));
        let add = |tag: &str| AddOutboundRequest {
            outbound: Some(OutboundHandlerConfig {
                tag: tag.into(),
                proxy_settings: Some(TypedMessage::new(
                    "xray.proxy.freedom.Config",
                    wire::proxy::freedom::Config::default().encode_to_vec(),
                )),
                ..Default::default()
            }),
        };
        service.add_outbound_rpc(add("first")).await.unwrap();
        service.add_outbound_rpc(add("second")).await.unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (mut reader, mut writer) = stream.split();
            tokio::io::copy(&mut reader, &mut writer).await.unwrap();
        });
        let (mut client, inbound) = tokio::io::duplex(64);
        let dispatcher = instance.dispatcher.clone();
        let flow = tokio::spawn(async move {
            dispatcher
                .dispatch(
                    Box::pin(inbound),
                    SessionContext::new("test", target.into()),
                )
                .await
        });
        client.write_all(b"default TCP").await.unwrap();
        let mut reply = [0; 11];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"default TCP");

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = socket.local_addr().unwrap();
        let udp_echo = tokio::spawn(async move {
            let mut payload = [0; 64];
            let (n, peer) = socket.recv_from(&mut payload).await.unwrap();
            socket.send_to(&payload[..n], peer).await.unwrap();
        });
        let session = || {
            SessionContext::new(
                "test",
                Destination::udp(Address::ip(udp_target.ip()), udp_target.port()),
            )
        };
        let packet = instance.dispatcher.connect_packet(session()).await.unwrap();
        packet.send(b"default UDP").await.unwrap();
        assert_eq!(packet.recv().await.unwrap(), b"default UDP");
        packet.close();
        udp_echo.await.unwrap();

        let mut forced = session();
        forced.forced_outbound_tag = Some("absent".into());
        assert!(matches!(
            instance.dispatcher.connect_packet(forced).await,
            Err(Error::NotFound(_))
        ));
        service
            .remove_outbound_rpc(RemoveOutboundRequest {
                tag: "first".into(),
            })
            .await
            .unwrap();
        // The second handler is not promoted automatically by Xray-core.
        assert!(matches!(
            instance.dispatcher.connect_packet(session()).await,
            Err(Error::NotFound(_))
        ));
        client.write_all(b"still alive").await.unwrap();
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"still alive");
        service.add_outbound_rpc(add("replacement")).await.unwrap();
        let replacement = instance.dispatcher.connect_packet(session()).await.unwrap();
        replacement.close();
        drop(client);
        flow.await.unwrap().unwrap();
        echo.await.unwrap();
    })
    .await
    .expect("live default routing timed out");
}

#[cfg(not(feature = "client-only"))]
#[tokio::test]
async fn protobuf_add_shadowsocks_handlers_use_live_registry_and_route_tcp() {
    if crate::testing::run_listener_test_in_child().await {
        return;
    }
    use super::{HandlerService, command_pb::*};
    use crate::{
        common::serial::TypedMessage,
        core::{
            Instance,
            config_pb::{InboundHandlerConfig, OutboundHandlerConfig},
            wire,
        },
        features::{inbound::InboundManager, outbound::OutboundManager},
    };
    use prost::Message;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(std::time::Duration::from_secs(5),async {
        let instance=Instance::new(serde_json::from_value(serde_json::json!({"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8"]}]}}]})).unwrap()).unwrap();
        instance.inbound_manager.start().await.unwrap();
        instance.outbound_manager.start().await.unwrap();
        let service=HandlerService::new(Some(instance.inbound_manager.clone()),Some(instance.outbound_manager.clone())).with_dispatcher(instance.dispatcher.clone());
        let echo=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target=echo.local_addr().unwrap();
        let echo_task=tokio::spawn(async move {
            let (mut stream,_)=echo.accept().await.unwrap();
            let (mut read,mut write)=stream.split();
            tokio::io::copy(&mut read,&mut write).await.unwrap();
        });
        let (reservation,address)=crate::testing::reserve_tcp_port();
        let receiver=wire::app::proxyman::ReceiverConfig {
            port_list:Some(wire::common::net::PortList{range:vec![wire::common::net::PortRange{from:address.port().into(),to:address.port().into()}]}),
            listen:Some(wire::common::net::IpOrDomain{address:Some(wire::common::net::ip_or_domain::Address::Ip(vec![127,0,0,1]))}),..Default::default()
        };
        let settings: crate::infra::conf::shadowsocks::ShadowsocksServerConfig=serde_json::from_value(serde_json::json!({"clients":[{"method":"aes-128-gcm","password":"p","email":"e","level":8}], "network":"tcp,udp"})).unwrap();
        let proxy=TypedMessage::new("xray.proxy.shadowsocks.ServerConfig",settings.build().unwrap().encode_to_vec());
        let config=InboundHandlerConfig {tag:"ss-api".into(),receiver_settings:Some(TypedMessage::new("xray.app.proxyman.ReceiverConfig",receiver.encode_to_vec())),proxy_settings:Some(proxy)};
        service.add_inbound_rpc(AddInboundRequest{inbound:Some(config.clone())}).await.unwrap();
        drop(reservation);
        assert!(service.add_inbound_rpc(AddInboundRequest{inbound:Some(config.clone())}).await.is_err());
        let listed=service.list_inbounds_rpc(ListInboundsRequest::default()).await.unwrap();
        assert_eq!(listed.inbounds,vec![config]);
        let settings:crate::infra::conf::shadowsocks::ShadowsocksClientConfig=serde_json::from_value(serde_json::json!({"address":"127.0.0.1","port":address.port(),"method":"aes-128-gcm","password":"p"})).unwrap();
        service.add_outbound_rpc(AddOutboundRequest{outbound:Some(OutboundHandlerConfig {tag:"ss-client".into(),proxy_settings:Some(TypedMessage::new("xray.proxy.shadowsocks.ClientConfig",settings.build().unwrap().encode_to_vec())),..Default::default()})}).await.unwrap();
        let outbound=instance.outbound_manager.get_handler("ss-client").await.unwrap();
        let mut stream=outbound.connect(&crate::common::protocol::SessionContext::new("test",target.into())).await.unwrap();
        stream.write_all(b"routed API").await.unwrap();stream.flush().await.unwrap();
        let mut reply=[0;10];stream.read_exact(&mut reply).await.unwrap();assert_eq!(&reply,b"routed API");
        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = udp_echo.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut payload = [0; 64];
            let (n, peer) = udp_echo.recv_from(&mut payload).await.unwrap();
            udp_echo.send_to(&payload[..n], peer).await.unwrap();
        });
        let destination = crate::common::net::Destination::udp(udp_target.ip().into(), udp_target.port());
        let packet = outbound.connect_packet(&crate::common::protocol::SessionContext::new("test", destination.clone())).await.unwrap();
        packet.send(b"UDP from AddInbound").await.unwrap();
        let (reply, source) = packet.recv_from().await.unwrap();
        assert_eq!(reply, b"UDP from AddInbound");
        assert_eq!(source, destination);
        packet.close();
        udp_task.await.unwrap();
        service.remove_inbound_rpc(RemoveInboundRequest{tag:"ss-api".into()}).await.unwrap();
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
        drop(stream);echo_task.await.unwrap();
        assert!(instance.inbound_manager.list_handlers().await.is_empty());
    }).await.expect("Shadowsocks API relay timed out");
}
